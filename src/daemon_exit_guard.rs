//! Daemon-level Linux exit-node standby kill-switch (`[H-08]`).
//!
//! Keeps `table 5280` `/1` blackholes + RPDB rules `5240..5267` armed whenever `keelscaled` is
//! configured for kernel TUN mode with `want_running == true` and `exit_node.is_some()` — even
//! before `Device` / `TunActor` exists or across control-plane boot/rebuild retries — and hands off
//! seamlessly to the live `RunningDevice`'s `TunActor` without any transient cleartext leak window.

use core::net::Ipv6Addr;

use ipnet::Ipv6Net;

use crate::{daemon::DaemonArgs, state::PersistedPrefs};

const TAILSCALE_ULA_V6: Ipv6Net =
    Ipv6Net::new_assert(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0), 48);

fn is_safe_local_throw_v4(net: ipnet::Ipv4Net) -> bool {
    net.prefix_len() >= 8 && net.network().is_private() && net.broadcast().is_private()
}

fn is_safe_local_throw_v6(net: ipnet::Ipv6Net) -> bool {
    let trunc = net.trunc();
    let overlaps_ts_ula =
        trunc.contains(&TAILSCALE_ULA_V6.network()) || TAILSCALE_ULA_V6.contains(&trunc.network());
    let net_seg = trunc.network().segments()[0] & 0xfe00;
    let bcast_seg = trunc.broadcast().segments()[0] & 0xfe00;
    trunc.prefix_len() >= 7 && net_seg == 0xfc00 && bcast_seg == 0xfc00 && !overlaps_ts_ula
}

/// Build the pre-TUN [`ts_host_net::HostRoutes`] for daemon standby exit-node isolation when
/// kernel TUN mode, `want_running`, and an exit-node target are active.
pub(crate) fn standby_exit_host_routes(
    args: &DaemonArgs,
    prefs: &PersistedPrefs,
) -> Option<ts_host_net::HostRoutes> {
    let tun_name = args.tun_name.as_ref()?;
    if !prefs.want_running || prefs.advertise_exit_node || prefs.exit_node.is_none() {
        return None;
    }
    let mut routes = ts_host_net::HostRoutes {
        if_name: tun_name.clone(),
        exit_node_configured: true,
        exit_node_allow_lan_access: prefs.exit_node_allow_lan_access,
        ..Default::default()
    };
    for raw in &prefs.advertise_routes {
        let trunc = raw.trunc();
        if ts_control::is_forbidden_non_exit_prefix(&trunc) {
            continue;
        }
        match trunc {
            ipnet::IpNet::V4(v4)
                if is_safe_local_throw_v4(v4) && !routes.local_subnets.contains(&v4) =>
            {
                routes.local_subnets.push(v4);
            }
            ipnet::IpNet::V6(v6)
                if is_safe_local_throw_v6(v6) && !routes.local_subnets_v6.contains(&v6) =>
            {
                routes.local_subnets_v6.push(v6);
            }
            _ => {}
        }
    }
    Some(routes)
}

/// Configure `device` to downgrade `table 5280` in-place to standby exit kill-switch rules when
/// shutting down during a live rebuild or failed startup abort (`[H-04]`).
pub(crate) fn configure_device_standby_on_shutdown(
    device: &keelscale_engine::Device,
    args: &DaemonArgs,
    prefs: Option<&PersistedPrefs>,
) {
    let plan = prefs.and_then(|p| {
        standby_exit_host_routes(args, p).map(|r| keelscale_engine::StandbyExitPlan {
            if_name: r.if_name,
            allow_lan: r.exit_node_allow_lan_access,
            preserve_dns: p.accept_dns,
            local_subnets: r.local_subnets,
            local_subnets_v6: r.local_subnets_v6,
        })
    });
    device.set_preserve_exit_killswitch_on_shutdown(plan);
}

/// Choose the standby exit-guard preferences to keep armed across `shutdown_device` during a
/// live rebuild: prefer `next_prefs` if it enables an exit node; otherwise preserve `prev_prefs`'s
/// exit kill-switch until `next_prefs` actually reaches `Running` (so a failed rebuild that rolls
/// back to `prev_prefs` never opens an unencrypted leak window) (`[H-04]`).
pub(crate) fn transition_standby_prefs(
    prev_running_exit: Option<(&str, bool, bool, &[ipnet::IpNet])>,
    next_prefs: &PersistedPrefs,
) -> Option<PersistedPrefs> {
    if !next_prefs.advertise_exit_node && next_prefs.exit_node.is_some() {
        let mut p = next_prefs.clone();
        p.want_running = true;
        if let Some((_, prev_allow_lan, prev_accept_dns, _)) = prev_running_exit {
            p.exit_node_allow_lan_access = prev_allow_lan && next_prefs.exit_node_allow_lan_access;
            p.accept_dns = prev_accept_dns || next_prefs.accept_dns;
        }
        return Some(p);
    }
    let (prev_exit, prev_allow_lan, prev_accept_dns, prev_routes) = prev_running_exit?;
    let mut p = next_prefs.clone();
    p.want_running = true;
    p.advertise_exit_node = false;
    p.exit_node = Some(prev_exit.to_owned());
    p.exit_node_allow_lan_access = prev_allow_lan;
    p.accept_dns = prev_accept_dns || next_prefs.accept_dns;
    p.advertise_routes = prev_routes.to_vec();
    Some(p)
}

/// Keep `/etc/resolv.conf` pinned to `100.100.100.100` whenever Linux/FreeBSD standby exit-node
/// isolation with `--accept-dns=true` is active, and restore it otherwise (`[M-08]`, `[H-10]`).
pub(crate) fn try_reconcile_standby_dns(
    args: &DaemonArgs,
    prefs: Option<&PersistedPrefs>,
) -> std::io::Result<()> {
    let keep_standby_dns = cfg!(any(target_os = "linux", target_os = "freebsd"))
        && prefs.is_some_and(|p| p.accept_dns && standby_exit_host_routes(args, p).is_some());
    if cfg!(target_os = "freebsd") && ts_host_net::freebsd_resolvconf_available() {
        let res = ts_host_net::set_freebsd_standby_resolvconf(keep_standby_dns)
            .map_err(|e| std::io::Error::other(e.to_string()));
        if !keep_standby_dns {
            drop(crate::resolv::restore_dns(&args.state_dir));
        }
        return res;
    }
    if keep_standby_dns {
        crate::resolv::apply_standby_exit_dns(&args.state_dir)
    } else {
        crate::resolv::restore_dns(&args.state_dir)
    }
}

pub(crate) fn reconcile_standby_dns(args: &DaemonArgs, prefs: Option<&PersistedPrefs>) {
    if let Err(err) = try_reconcile_standby_dns(args, prefs) {
        tracing::warn!(error = %err, "reconciling standby exit resolv.conf failed");
    }
}

/// Pure helper returning the effective standby DNS prefs to reconcile when `killswitch_stuck` is
/// observed, merging `accept_dns_fallback` so partial transitions clearing `accept_dns` never drop
/// the fail-closed standby DNS pin while a kernel exit kill-switch remains active.
pub(crate) fn fail_closed_standby_dns_prefs(
    args: &DaemonArgs,
    prefs: Option<&PersistedPrefs>,
    killswitch_stuck: bool,
    accept_dns_fallback: bool,
) -> Option<PersistedPrefs> {
    if killswitch_stuck {
        let keep_dns = prefs.is_some_and(|p| p.accept_dns) || accept_dns_fallback;
        if keep_dns && args.tun_name.is_some() {
            let mut synth = prefs.cloned().unwrap_or_default();
            synth.want_running = true;
            synth.advertise_exit_node = false;
            synth.accept_dns = true;
            if synth.exit_node.is_none() {
                synth.exit_node = Some("standby".to_owned());
            }
            return Some(synth);
        }
    }
    prefs.cloned()
}

/// Keep standby DNS pinned fail-closed whenever a kernel exit kill-switch remains stuck active and
/// `accept_dns` is enabled on `prefs` (or `accept_dns_fallback` when `prefs` has no exit plan).
pub(crate) fn reconcile_standby_dns_fail_closed(
    args: &DaemonArgs,
    prefs: Option<&PersistedPrefs>,
    killswitch_stuck: bool,
    accept_dns_fallback: bool,
) {
    let eff = fail_closed_standby_dns_prefs(args, prefs, killswitch_stuck, accept_dns_fallback);
    reconcile_standby_dns(args, eff.as_ref());
}

/// Pre-pin `/etc/resolv.conf` (Linux / non-openresolv FreeBSD), OpenWrt `keelscale-standby.conf`,
/// or FreeBSD `openresolv` `keelstandby0` before `HostGuard::drop` tears down transient
/// per-interface DNS, closing the multi-second cleartext leak window (`[H-12]`, `[H-15]`).
pub(crate) fn pre_pin_standby_dns_before_teardown(
    args: &DaemonArgs,
    prefs: Option<&PersistedPrefs>,
) {
    let keep_standby_dns = cfg!(any(target_os = "linux", target_os = "freebsd"))
        && prefs.is_some_and(|p| p.accept_dns && standby_exit_host_routes(args, p).is_some());
    if !keep_standby_dns {
        return;
    }
    if cfg!(target_os = "freebsd") && ts_host_net::freebsd_resolvconf_available() {
        if let Err(err) = ts_host_net::set_freebsd_standby_resolvconf(true) {
            tracing::warn!(error = %err, "pre-pinning FreeBSD openresolv keelstandby0 before teardown failed");
        }
        return;
    }
    if let Err(err) = crate::resolv::apply_standby_exit_dns(&args.state_dir) {
        tracing::warn!(error = %err, "pre-pinning standby exit resolv.conf before teardown failed");
    }
}

/// Compute the standby exit-guard preferences to keep armed after a startup abort (`[H-12]`).
pub(crate) fn standby_prefs_after_abort(
    args: &DaemonArgs,
    persisted: &PersistedPrefs,
    shutting_down: bool,
    auto_cancelled: bool,
    env_auto_boot_active: bool,
) -> Option<PersistedPrefs> {
    let mut out = persisted.clone();
    if shutting_down {
        if !auto_cancelled
            && out.has_logged_in
            && out.want_running
            && standby_exit_host_routes(args, &out).is_some()
        {
            Some(out)
        } else {
            None
        }
    } else {
        if env_auto_boot_active {
            out.want_running = true;
        }
        Some(out)
    }
}

/// Arm the standby exit-node kill-switch BEFORE pinning standby DNS, and restore DNS on error
/// unless a fail-closed kill-switch remains active (`[H-10]`).
pub(crate) fn arm_standby_and_reconcile_dns(
    exit_guard: &DaemonExitGuard,
    args: &DaemonArgs,
    prefs: &PersistedPrefs,
) -> Result<(), String> {
    arm_standby_and_reconcile_dns_with_fallback(exit_guard, args, prefs, false, false)
}

/// Variant of [`arm_standby_and_reconcile_dns`] honoring `accept_dns_fallback` and any
/// externally known stuck kill-switch (such as an unclean device shutdown during abort or a failed
/// offline rebuild that attempted to enable DNS/exit isolation).
pub(crate) fn arm_standby_and_reconcile_dns_with_fallback(
    exit_guard: &DaemonExitGuard,
    args: &DaemonArgs,
    prefs: &PersistedPrefs,
    accept_dns_fallback: bool,
    extra_stuck_killswitch: bool,
) -> Result<(), String> {
    let accept_dns = prefs.accept_dns || accept_dns_fallback;
    match exit_guard.ensure_standby(args, prefs) {
        Ok(()) => {
            if extra_stuck_killswitch {
                reconcile_standby_dns_fail_closed(args, Some(prefs), true, accept_dns);
            } else {
                reconcile_standby_dns(args, Some(prefs));
            }
            Ok(())
        }
        Err(err) => {
            if extra_stuck_killswitch
                || exit_guard.has_active_killswitch_for(args.tun_name.as_deref())
            {
                reconcile_standby_dns_fail_closed(args, Some(prefs), true, accept_dns);
            } else {
                reconcile_standby_dns(args, None);
            }
            Err(err)
        }
    }
}

/// DNS reconciliation action chosen for a standby rollback by
/// [`plan_rollback_standby`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RollbackStandbyDns {
    /// Restore normal DNS (no standby pin).
    None,
    /// Reconcile with `prev_prefs` (a standby exit state with kill-switch is active).
    PrevPrefs,
    /// Fail-closed reconcile with `prev_prefs` (kill-switch stuck while `prev_prefs` still plans an exit).
    FailClosedPrev,
    /// Fail-closed reconcile with `attempted_prefs` (kill-switch stuck while only the attempted prefs planned an exit).
    FailClosedAttempted,
}

/// Outcome (success/failure) of a standby rollback decided by
/// [`plan_rollback_standby`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RollbackStandbyOutcome {
    Ok,
    /// `ensure_standby` failed (its error is returned as-is).
    ErrRollbackFailed,
    /// `ensure_standby` reported success but the previous exit kill-switch is no longer active.
    ErrKillswitchGone,
    /// `ensure_standby` reported success while the kill-switch remains stuck active.
    ErrKillswitchStuck,
}

/// Pure decision helper for [`rollback_offline_standby`] covering all 8
/// `(res_ok, stuck, prev_has_exit)` combinations.
///
/// `accept_dns_fallback` is only armed when `prev_prefs.accept_dns` is set or
/// the attempted prefs actually planned a standby exit (`attempted_has_exit &&
/// attempted_accept_dns`): a rollback to a state without any exit kill-switch
/// must never pin `/etc/resolv.conf` to `100.100.100.100`.
pub(crate) fn plan_rollback_standby(
    res_ok: bool,
    stuck: bool,
    prev_has_exit: bool,
    attempted_has_exit: bool,
    prev_accept_dns: bool,
    attempted_accept_dns: bool,
) -> (RollbackStandbyDns, RollbackStandbyOutcome, bool) {
    let accept_dns_fallback = prev_accept_dns || (attempted_has_exit && attempted_accept_dns);
    match (res_ok, stuck, prev_has_exit) {
        (true, false, false) => (
            RollbackStandbyDns::None,
            RollbackStandbyOutcome::Ok,
            accept_dns_fallback,
        ),
        (true, false, true) => (
            RollbackStandbyDns::None,
            RollbackStandbyOutcome::ErrKillswitchGone,
            accept_dns_fallback,
        ),
        (true, true, true) => (
            RollbackStandbyDns::PrevPrefs,
            RollbackStandbyOutcome::Ok,
            accept_dns_fallback,
        ),
        (false, true, true) => (
            RollbackStandbyDns::FailClosedPrev,
            RollbackStandbyOutcome::ErrRollbackFailed,
            accept_dns_fallback,
        ),
        (true, true, false) => (
            RollbackStandbyDns::FailClosedAttempted,
            RollbackStandbyOutcome::ErrKillswitchStuck,
            accept_dns_fallback,
        ),
        (false, true, false) => (
            RollbackStandbyDns::FailClosedAttempted,
            RollbackStandbyOutcome::ErrRollbackFailed,
            accept_dns_fallback,
        ),
        (false, false, _) => (
            RollbackStandbyDns::None,
            RollbackStandbyOutcome::ErrRollbackFailed,
            accept_dns_fallback,
        ),
    }
}

/// Resolve the DNS policy for the `PrevPrefs` branch of [`rollback_offline_standby`] so a
/// planned `accept_dns_fallback` (attempted exit preferred `accept_dns=true`) is never silently
/// dropped while the kill-switch is still stuck active (`RT4-1`).
pub(crate) fn resolve_rollback_standby_dns(
    dns_action: RollbackStandbyDns,
    accept_dns_fallback: bool,
    prev_accept_dns: bool,
) -> RollbackStandbyDns {
    match dns_action {
        RollbackStandbyDns::PrevPrefs if accept_dns_fallback && !prev_accept_dns => {
            RollbackStandbyDns::FailClosedPrev
        }
        other => other,
    }
}

/// Roll back standby exit/DNS isolation after a failed offline rebuild or `set` update while
/// preserving `attempted_prefs.accept_dns` whenever a kill-switch remains active (`Dual 4A #2`,
/// `RT4 #1`). Fail closed (never pin DNS) when the previous exit kill-switch is expected but no
/// longer active, and never treat a rollback that left a stuck kill-switch as success.
pub(crate) fn rollback_offline_standby(
    exit_guard: &DaemonExitGuard,
    args: &DaemonArgs,
    prev_prefs: &PersistedPrefs,
    attempted_prefs: &PersistedPrefs,
) -> Result<(), String> {
    let res = exit_guard.ensure_standby(args, prev_prefs);
    let stuck = exit_guard.has_active_killswitch_for(args.tun_name.as_deref());
    let prev_has_exit = standby_exit_host_routes(args, prev_prefs).is_some();
    let attempted_has_exit = standby_exit_host_routes(args, attempted_prefs).is_some();
    let (dns_action, outcome, accept_dns_fallback) = plan_rollback_standby(
        res.is_ok(),
        stuck,
        prev_has_exit,
        attempted_has_exit,
        prev_prefs.accept_dns,
        attempted_prefs.accept_dns,
    );
    let dns_action =
        resolve_rollback_standby_dns(dns_action, accept_dns_fallback, prev_prefs.accept_dns);
    match dns_action {
        RollbackStandbyDns::None => reconcile_standby_dns(args, None),
        RollbackStandbyDns::PrevPrefs => reconcile_standby_dns(args, Some(prev_prefs)),
        RollbackStandbyDns::FailClosedPrev => {
            reconcile_standby_dns_fail_closed(args, Some(prev_prefs), true, accept_dns_fallback)
        }
        RollbackStandbyDns::FailClosedAttempted => reconcile_standby_dns_fail_closed(
            args,
            Some(attempted_prefs),
            true,
            accept_dns_fallback,
        ),
    }
    match outcome {
        RollbackStandbyOutcome::Ok => Ok(()),
        RollbackStandbyOutcome::ErrRollbackFailed => res,
        RollbackStandbyOutcome::ErrKillswitchGone => {
            Err("exit-node kill-switch not active after standby rollback".to_string())
        }
        RollbackStandbyOutcome::ErrKillswitchStuck => {
            Err("exit-node kill-switch remained active after standby rollback".to_string())
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
#[derive(Default)]
pub(crate) struct DaemonExitGuard {
    host: std::sync::Mutex<Option<Box<dyn ts_host_net::HostNet>>>,
}

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
impl DaemonExitGuard {
    /// Install or update the Linux pre-TUN exit-node kill-switch when standby exit protection is
    /// required, or tear it down when exit mode / `want_running` is cleared.
    pub(crate) fn ensure_standby(
        &self,
        args: &DaemonArgs,
        prefs: &PersistedPrefs,
    ) -> Result<(), String> {
        let Some(routes) = standby_exit_host_routes(args, prefs) else {
            if self.teardown_and_probe_active(args.tun_name.as_deref()) {
                return Err("failed to tear down active exit-node kill-switch rules".to_string());
            }
            return Ok(());
        };
        let mut guard = self
            .host
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.host.clear_poison();
        if let Some(existing) = guard.as_mut() {
            return existing
                .install_pre_tun_exit_killswitch(&routes)
                .map_err(|e| {
                    format!("TUN configuration failed: Linux exit-node kill-switch failed: {e}")
                });
        }
        let mut fresh = ts_host_net::host_net().map_err(|e| {
            format!("TUN configuration failed: Linux exit-node kill-switch unavailable: {e}")
        })?;
        if let Err(e) = fresh.install_pre_tun_exit_killswitch(&routes) {
            // `[H-14]` Retain `fresh` without calling `teardown()` so any partially installed or
            // pre-crash fail-closed `table 5280` blackholes and RPDB rules remain armed.
            *guard = Some(fresh);
            return Err(format!(
                "TUN configuration failed: Linux exit-node kill-switch failed: {e}"
            ));
        }
        *guard = Some(fresh);
        Ok(())
    }

    /// Whether exit-node kill-switch rules are active, probing a fresh `HostNet` with `tun_name`
    /// hint when no guard handle is held (failing closed `true` on error).
    pub(crate) fn has_active_killswitch_for(&self, tun_name: Option<&str>) -> bool {
        let mut guard = self
            .host
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.host.clear_poison();
        if let Some(host) = guard.as_mut() {
            return host.has_active_exit_killswitch();
        }
        let Some(if_name) = tun_name else {
            return false;
        };
        match ts_host_net::host_net() {
            Ok(mut fresh) => {
                fresh.adopt_exit_killswitch_hint(if_name);
                let active = fresh.has_active_exit_killswitch();
                if active {
                    *guard = Some(fresh);
                }
                active
            }
            Err(err) => {
                tracing::error!(error = %err, "probing exit-node kill-switch failed; assuming active fail-closed");
                true
            }
        }
    }

    /// Tear down any daemon-held standby guard (or adopt and tear down surviving kernel rules when
    /// `tun_name` is `Some` and no handle is held), retaining the handle if rules remain active.
    pub(crate) fn teardown_and_probe_active(&self, tun_name: Option<&str>) -> bool {
        let mut guard = self
            .host
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.host.clear_poison();
        if let Some(mut host) = guard.take() {
            if let Some(if_name) = tun_name {
                host.adopt_exit_killswitch_hint(if_name);
            }
            let _ = host.has_active_exit_killswitch();
            host.teardown();
            let active = host.has_active_exit_killswitch();
            if active {
                tracing::error!(
                    "exit-node kill-switch rules remained active after teardown; retaining guard fail-closed"
                );
                *guard = Some(host);
            }
            return active;
        }
        let Some(if_name) = tun_name else {
            return false;
        };
        match ts_host_net::host_net() {
            Ok(mut fresh) => {
                fresh.adopt_exit_killswitch_hint(if_name);
                if fresh.has_active_exit_killswitch() {
                    fresh.teardown();
                }
                let active = fresh.has_active_exit_killswitch();
                if active {
                    tracing::error!(
                        "exit-node kill-switch rules remained active after device shutdown; retaining fresh guard fail-closed"
                    );
                    *guard = Some(fresh);
                }
                active
            }
            Err(err) => {
                tracing::error!(error = %err, "probing exit-node kill-switch after teardown failed; assuming active fail-closed");
                true
            }
        }
    }

    /// Hand off ownership of `table 5280` + RPDB rules `5240..5267` to a live `RunningDevice`
    /// without invoking `teardown()`.
    pub(crate) fn disarm_handoff_to_running_device(&self) {
        let mut guard = self
            .host
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        drop(guard.take());
        self.host.clear_poison();
    }

    /// Tear down any daemon-held standby kill-switch rules and `table 5280` routes, retaining the
    /// handle under lock if fail-closed kernel rules remain active (`[H-14]`).
    pub(crate) fn teardown(&self) {
        let _ = self.teardown_and_probe_active(None);
    }
}

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
impl Drop for DaemonExitGuard {
    fn drop(&mut self) {
        let guard = self
            .host
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(mut host) = guard.take() {
            host.teardown();
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
#[derive(Default)]
pub(crate) struct DaemonExitGuard {
    _priv: (),
}

#[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
impl DaemonExitGuard {
    pub(crate) fn ensure_standby(
        &self,
        args: &DaemonArgs,
        prefs: &PersistedPrefs,
    ) -> Result<(), String> {
        drop(standby_exit_host_routes(args, prefs));
        Ok(())
    }

    #[allow(dead_code)]
    pub(crate) fn has_active_killswitch_for(&self, _tun_name: Option<&str>) -> bool {
        false
    }

    pub(crate) fn teardown_and_probe_active(&self, _tun_name: Option<&str>) -> bool {
        false
    }

    pub(crate) fn disarm_handoff_to_running_device(&self) {}

    pub(crate) fn teardown(&self) {}
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::state::DEFAULT_TUN_MTU;

    fn tun_args(tun_name: Option<&str>) -> DaemonArgs {
        DaemonArgs {
            state_dir: PathBuf::from("/tmp/ks-exit-guard"),
            socket_path: PathBuf::from("/tmp/ks-exit-guard/k.sock"),
            tun_name: tun_name.map(str::to_owned),
            tun_mtu: DEFAULT_TUN_MTU,
            wg_port: 41641,
            wg_port_pinned: false,
            preferred_derp: None,
            metrics_listen: None,
            metrics_token_file: None,
            allow_insecure_metrics_http: false,
        }
    }

    #[test]
    fn h08_standby_exit_host_routes_filters_to_tun_running_exit_and_private_throws() {
        let mut prefs = PersistedPrefs {
            want_running: true,
            exit_node: Some("hk-exit".to_owned()),
            exit_node_allow_lan_access: true,
            advertise_routes: vec![
                "192.168.10.0/24".parse().unwrap(),
                "198.51.100.0/24".parse().unwrap(),
                "fd12:3456:789a::/64".parse().unwrap(),
                "2001:db8::/64".parse().unwrap(),
                "fd7a:115c:a1e0::/64".parse().unwrap(),
            ],
            ..PersistedPrefs::default()
        };

        assert!(standby_exit_host_routes(&tun_args(None), &prefs).is_none());

        let routes = standby_exit_host_routes(&tun_args(Some("keel0")), &prefs).unwrap();
        assert_eq!(routes.if_name, "keel0");
        assert!(routes.exit_node_configured);
        assert!(routes.exit_node_allow_lan_access);
        assert_eq!(
            routes.local_subnets,
            vec!["192.168.10.0/24".parse().unwrap()]
        );
        assert_eq!(
            routes.local_subnets_v6,
            vec!["fd12:3456:789a::/64".parse().unwrap()]
        );

        prefs.want_running = false;
        assert!(standby_exit_host_routes(&tun_args(Some("keel0")), &prefs).is_none());

        prefs.want_running = true;
        prefs.exit_node = None;
        assert!(standby_exit_host_routes(&tun_args(Some("keel0")), &prefs).is_none());
    }

    fn plan(
        res_ok: bool,
        stuck: bool,
        prev_has_exit: bool,
        attempted_has_exit: bool,
        prev_accept_dns: bool,
        attempted_accept_dns: bool,
    ) -> (RollbackStandbyDns, RollbackStandbyOutcome, bool) {
        plan_rollback_standby(
            res_ok,
            stuck,
            prev_has_exit,
            attempted_has_exit,
            prev_accept_dns,
            attempted_accept_dns,
        )
    }

    #[test]
    fn rollback_plan_all_8_combinations_attempted_without_exit() {
        // attempted prefs never armed an exit: fallback must never force a DNS pin.
        use RollbackStandbyDns::*;
        use RollbackStandbyOutcome::*;

        assert_eq!(
            plan(true, false, false, false, false, true),
            (None, Ok, false)
        );
        assert_eq!(
            plan(true, false, true, false, false, true),
            (None, ErrKillswitchGone, false)
        );
        assert_eq!(
            plan(true, true, true, false, false, true),
            (PrevPrefs, Ok, false)
        );
        assert_eq!(
            plan(true, true, false, false, false, true),
            (FailClosedAttempted, ErrKillswitchStuck, false)
        );
        assert_eq!(
            plan(false, false, false, false, false, true),
            (None, ErrRollbackFailed, false)
        );
        assert_eq!(
            plan(false, false, true, false, false, true),
            (None, ErrRollbackFailed, false)
        );
        assert_eq!(
            plan(false, true, false, false, false, true),
            (FailClosedAttempted, ErrRollbackFailed, false)
        );
        assert_eq!(
            plan(false, true, true, false, false, true),
            (FailClosedPrev, ErrRollbackFailed, false)
        );
    }

    #[test]
    fn rollback_plan_all_8_combinations_attempted_with_exit_and_dns() {
        use RollbackStandbyDns::*;
        use RollbackStandbyOutcome::*;

        assert_eq!(
            plan(true, false, false, true, false, true),
            (None, Ok, true)
        );
        assert_eq!(
            plan(true, false, true, true, false, true),
            (None, ErrKillswitchGone, true)
        );
        assert_eq!(
            plan(true, true, true, true, false, true),
            (PrevPrefs, Ok, true)
        );
        assert_eq!(
            plan(true, true, false, true, false, true),
            (FailClosedAttempted, ErrKillswitchStuck, true)
        );
        assert_eq!(
            plan(false, false, false, true, false, true),
            (None, ErrRollbackFailed, true)
        );
        assert_eq!(
            plan(false, false, true, true, false, true),
            (None, ErrRollbackFailed, true)
        );
        assert_eq!(
            plan(false, true, false, true, false, true),
            (FailClosedAttempted, ErrRollbackFailed, true)
        );
        assert_eq!(
            plan(false, true, true, true, false, true),
            (FailClosedPrev, ErrRollbackFailed, true)
        );
    }

    #[test]
    fn rollback_plan_all_8_combinations_attempted_with_exit_without_dns() {
        use RollbackStandbyDns::*;
        use RollbackStandbyOutcome::*;

        assert_eq!(
            plan(true, false, false, true, false, false),
            (None, Ok, false)
        );
        assert_eq!(
            plan(true, false, true, true, false, false),
            (None, ErrKillswitchGone, false)
        );
        assert_eq!(
            plan(true, true, true, true, false, false),
            (PrevPrefs, Ok, false)
        );
        assert_eq!(
            plan(true, true, false, true, false, false),
            (FailClosedAttempted, ErrKillswitchStuck, false)
        );
        assert_eq!(
            plan(false, false, false, true, false, false),
            (None, ErrRollbackFailed, false)
        );
        assert_eq!(
            plan(false, false, true, true, false, false),
            (None, ErrRollbackFailed, false)
        );
        assert_eq!(
            plan(false, true, false, true, false, false),
            (FailClosedAttempted, ErrRollbackFailed, false)
        );
        assert_eq!(
            plan(false, true, true, true, false, false),
            (FailClosedPrev, ErrRollbackFailed, false)
        );
    }

    #[test]
    fn rollback_plan_all_8_combinations_prev_accept_dns() {
        use RollbackStandbyDns::*;
        use RollbackStandbyOutcome::*;

        assert_eq!(
            plan(true, false, false, false, true, false),
            (None, Ok, true)
        );
        assert_eq!(
            plan(true, false, true, false, true, false),
            (None, ErrKillswitchGone, true)
        );
        assert_eq!(
            plan(true, true, true, false, true, false),
            (PrevPrefs, Ok, true)
        );
        assert_eq!(
            plan(true, true, false, false, true, false),
            (FailClosedAttempted, ErrKillswitchStuck, true)
        );
        assert_eq!(
            plan(false, false, false, false, true, false),
            (None, ErrRollbackFailed, true)
        );
        assert_eq!(
            plan(false, false, true, false, true, false),
            (None, ErrRollbackFailed, true)
        );
        assert_eq!(
            plan(false, true, false, false, true, false),
            (FailClosedAttempted, ErrRollbackFailed, true)
        );
        assert_eq!(
            plan(false, true, true, false, true, false),
            (FailClosedPrev, ErrRollbackFailed, true)
        );
    }

    #[test]
    fn rollback_prev_prefs_honors_accept_dns_fallback() {
        use RollbackStandbyDns::*;
        assert_eq!(
            resolve_rollback_standby_dns(PrevPrefs, true, false),
            FailClosedPrev
        );
        assert_eq!(
            resolve_rollback_standby_dns(PrevPrefs, true, true),
            PrevPrefs
        );
        assert_eq!(
            resolve_rollback_standby_dns(PrevPrefs, false, false),
            PrevPrefs
        );
        assert_eq!(
            resolve_rollback_standby_dns(FailClosedAttempted, true, false),
            FailClosedAttempted
        );
        assert_eq!(resolve_rollback_standby_dns(None, true, false), None);
    }
}
