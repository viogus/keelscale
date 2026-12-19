//! Linux implementation of [`HostNet`].
//!
//! Uses pure-Rust RTNETLINK (`AF_NETLINK` / `NETLINK_ROUTE`) via [`crate::netlink`]
//! for all routing, IPv6 address assignment, and FIB policy rules (zero `ip(8)`
//! subprocess calls), and `resolvectl(1)` (systemd-resolved) when present for
//! split DNS. Rule specifications and the full [`LinuxHostNetCore`] routing/RPDB
//! state machine are platform-independent so unit tests exercise every apply,
//! rollback, legacy cleanup, and teardown invariant on macOS and Linux alike.

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use core::net::{Ipv4Addr, Ipv6Addr};

use ipnet::{Ipv4Net, Ipv6Net};

use crate::HostNetError;
use crate::netlink::{
    DumpedRoute, FR_ACT_TO_TBL, FR_ACT_UNREACHABLE, FibRule, FibRuleSpec, IP6_RT_PRIO_USER,
    IpFamily, IpPrefix, NetlinkBackend, RT_TABLE_DEFAULT, RT_TABLE_MAIN, RTN_BLACKHOLE, RTN_THROW,
    RTN_UNICAST, RouteAction, RuleDump, dumped_route_matches_keep,
};

/// Dedicated Linux policy routing table for Keelscale routes (`table 5280`), keeping
/// Tailscale/Keelscale routes isolated from `main` while `pref 5260` lets non-`/0` `main`
/// routes (LAN, VPC DNS, SSH underlay) win first.
pub(crate) const KEEL_ROUTE_TABLE_ID: u32 = 5280;

/// Underlay fwmark matching `ts_http_util::UNDERLAY_FWMARK` (`0x90000`) so forwarder/magicsock
/// egress sockets bypass `table 5280` via rules `5240`/`5245`.
pub(crate) const UNDERLAY_FWMARK: u32 = 0x90000;
/// Bitmask for [`UNDERLAY_FWMARK`] (`0xff0000`).
pub(crate) const UNDERLAY_FWMASK: u32 = 0xff0000;

/// The two `/1` prefixes covering all of IPv6 space for fail-closed blackhole routing when an IPv4
/// exit node is active without an IPv6 exit default route.
pub(crate) fn ipv6_blackhole_prefixes() -> [Ipv6Net; 2] {
    [crate::IPV6_LOW_HALF, crate::IPV6_HIGH_HALF]
}

/// Underlay fwmark bypass rule `pref 5240 fwmark 0x90000/0xff0000 lookup main`.
pub(crate) fn rule_fwmark_main(family: IpFamily) -> FibRuleSpec {
    FibRuleSpec {
        family,
        priority: 5240,
        action: FR_ACT_TO_TBL,
        table: Some(RT_TABLE_MAIN),
        fwmark: Some((UNDERLAY_FWMARK, UNDERLAY_FWMASK)),
        suppress_prefixlen: None,
    }
}

/// Underlay fwmark bypass rule `pref 5245 fwmark 0x90000/0xff0000 lookup default`.
pub(crate) fn rule_fwmark_default(family: IpFamily) -> FibRuleSpec {
    FibRuleSpec {
        family,
        priority: 5245,
        action: FR_ACT_TO_TBL,
        table: Some(RT_TABLE_DEFAULT),
        fwmark: Some((UNDERLAY_FWMARK, UNDERLAY_FWMASK)),
        suppress_prefixlen: None,
    }
}

/// Policy rule `pref 5260 lookup main suppress_prefixlength 0` (sits ahead of Go's `5270`).
pub(crate) fn rule_suppress_main(family: IpFamily) -> FibRuleSpec {
    FibRuleSpec {
        family,
        priority: 5260,
        action: FR_ACT_TO_TBL,
        table: Some(RT_TABLE_MAIN),
        fwmark: None,
        suppress_prefixlen: Some(0),
    }
}

/// Policy rule `pref 5265 lookup 5280` (sits ahead of Go's `5270`).
pub(crate) fn rule_lookup_table(family: IpFamily) -> FibRuleSpec {
    FibRuleSpec {
        family,
        priority: 5265,
        action: FR_ACT_TO_TBL,
        table: Some(KEEL_ROUTE_TABLE_ID),
        fwmark: None,
        suppress_prefixlen: None,
    }
}

/// Post-table LAN fallback rule `pref 5266 lookup main suppress_prefixlength 0`
/// (lets `RTN_THROW` local-subnet exceptions reach real connected LAN routes in `main` without
/// matching `main`'s `/0` default gateway).
pub(crate) fn rule_post_table_suppress_main(family: IpFamily) -> FibRuleSpec {
    FibRuleSpec {
        family,
        priority: 5266,
        action: FR_ACT_TO_TBL,
        table: Some(RT_TABLE_MAIN),
        fwmark: None,
        suppress_prefixlen: Some(0),
    }
}

/// Post-table fail-closed rule `pref 5267 unreachable` (drops `RTN_THROW` traffic
/// if the advertised LAN interface is down or lacks a matching non-default route in `main`).
pub(crate) fn rule_post_table_unreachable(family: IpFamily) -> FibRuleSpec {
    FibRuleSpec {
        family,
        priority: 5267,
        action: FR_ACT_UNREACHABLE,
        table: None,
        fwmark: None,
        suppress_prefixlen: None,
    }
}

/// Legacy keelscale policy rule `pref 5280 lookup main suppress_prefixlength 0`.
pub(crate) fn legacy_rule_suppress_main(family: IpFamily) -> FibRuleSpec {
    FibRuleSpec {
        family,
        priority: 5280,
        action: FR_ACT_TO_TBL,
        table: Some(RT_TABLE_MAIN),
        fwmark: None,
        suppress_prefixlen: Some(0),
    }
}

/// Legacy keelscale policy rule `pref 5290 lookup 5280`.
pub(crate) fn legacy_rule_lookup_table(family: IpFamily) -> FibRuleSpec {
    FibRuleSpec {
        family,
        priority: 5290,
        action: FR_ACT_TO_TBL,
        table: Some(KEEL_ROUTE_TABLE_ID),
        fwmark: None,
        suppress_prefixlen: None,
    }
}

pub(crate) fn is_go_tailscaled_rule(rule: &FibRule) -> bool {
    rule.priority == 5270 && rule.action == FR_ACT_TO_TBL && rule.table == 52
}

/// Build the argv for `resolvectl dns <if_name> <ns...>`.
pub(crate) fn resolvectl_dns_argv(if_name: &str, ns: &[Ipv4Addr]) -> Vec<String> {
    let mut argv = vec![
        "--no-ask-password".to_owned(),
        "dns".to_owned(),
        if_name.to_owned(),
    ];
    argv.extend(ns.iter().map(Ipv4Addr::to_string));
    argv
}

/// Build the argv for `resolvectl default-route <if_name> <true|false>`.
pub(crate) fn resolvectl_default_route_argv(if_name: &str, enable: bool) -> Vec<String> {
    vec![
        "--no-ask-password".to_owned(),
        "default-route".to_owned(),
        if_name.to_owned(),
        if enable { "true" } else { "false" }.to_owned(),
    ]
}

/// Build the argv for `resolvectl domain <if_name> <dom...>` with optional `~`-prefixed routing-only
/// split-DNS suffixes.
pub(crate) fn resolvectl_domain_argv_scoped(
    if_name: &str,
    domains: &[String],
    route_only_domains: &[String],
) -> Vec<String> {
    let mut argv = vec![
        "--no-ask-password".to_owned(),
        "domain".to_owned(),
        if_name.to_owned(),
    ];
    let is_route_only = |dom: &str| {
        let canon = dom.trim_end_matches('.');
        route_only_domains
            .iter()
            .any(|r| r.trim_end_matches('.').eq_ignore_ascii_case(canon))
    };
    for dom in domains {
        if is_route_only(dom) {
            argv.push(format!("~{dom}"));
        } else {
            argv.push(dom.clone());
        }
    }
    for r in route_only_domains {
        let canon = r.trim_end_matches('.');
        if !domains
            .iter()
            .any(|d| d.trim_end_matches('.').eq_ignore_ascii_case(canon))
        {
            argv.push(format!("~{r}"));
        }
    }
    argv
}

/// Build the argv for `resolvectl domain <if_name> <dom...>`.
#[cfg(test)]
pub(crate) fn resolvectl_domain_argv(if_name: &str, domains: &[String]) -> Vec<String> {
    resolvectl_domain_argv_scoped(if_name, domains, &[])
}

/// Build the argv for `resolvectl revert <if_name>` (DNS teardown).
pub(crate) fn resolvectl_revert_argv(if_name: &str) -> Vec<String> {
    vec![
        "--no-ask-password".to_owned(),
        "revert".to_owned(),
        if_name.to_owned(),
    ]
}

/// Keep `pref 5260 (table main suppress_prefixlength 0)` active ONLY in non-exit mode.
///
/// In exit mode (`has_exit_default == true`), even when `--exit-node-allow-lan-access=true`,
/// rule `5265 (lookup 5280)` always takes precedence over `main` so rogue DHCP Option 121 routes
/// (`0.0.0.0/1`, `128.0.0.0/1`, `100.64.0.0/10`, etc.) in `main` cannot bypass the exit tunnel
/// (`CVE-2024-3661` / TunnelVision). Local LAN exceptions are expressed as explicit `RTN_THROW`
/// routes in `table 5280` that fall through to `pref 5266`.
pub(crate) fn should_suppress_main_non_default(
    has_exit_default: bool,
    _exit_node_allow_lan_access: bool,
) -> bool {
    !has_exit_default
}

/// Compute how many leading rules matching `spec` exactly (`FibRule::matches`) can be deleted via
/// `RTM_DELRULE` without touching an unrelated admin/selector rule ordered ahead in the kernel's
/// `rules_list` (`FibRule::wildcard_matches`), and whether any Keelscale rule sits blocked behind one.
pub(crate) fn safe_deletable_rule_count(existing: &[FibRule], spec: &FibRuleSpec) -> (usize, bool) {
    let mut deletable = 0usize;
    let mut saw_conflict = false;
    let mut blocked = false;
    for r in existing {
        if !r.wildcard_matches(spec) {
            continue;
        }
        if r.matches(spec) {
            if saw_conflict {
                blocked = true;
                break;
            }
            deletable += 1;
        } else {
            saw_conflict = true;
        }
    }
    (deletable, blocked)
}

/// Kernel IPv6 sysfs/procfs capability probe (abstracted for cross-platform unit tests).
pub(crate) trait SysProbe: Send + Sync {
    fn kernel_ipv6_enabled(&self) -> bool;
    fn iface_ipv6_enabled(&self, if_name: &str) -> bool;
    /// Returns `true` when IPv6 is enabled on `lo` (`/proc/sys/net/ipv6/conf/lo/disable_ipv6 != 1`).
    ///
    /// In Linux `net/ipv6/route.c` (`ip6_route_info_create`), IPv6 `RTN_BLACKHOLE` and `RTN_THROW`
    /// routes attach unconditionally to `net->loopback_dev` (`lo`) and fail (`-ENODEV` / `-EACCES`)
    /// whenever `lo` has `disable_ipv6=1`, even if other interfaces have IPv6 enabled.
    fn lo_ipv6_enabled(&self) -> bool {
        self.kernel_ipv6_enabled()
    }
    /// Non-tailnet attached IPv4 interface prefixes for `--exit-node-allow-lan-access=true`
    /// `RTN_THROW` carve-outs inside `table 5280`.
    fn attached_lan_v4(&self, _exclude_if_name: &str) -> Vec<Ipv4Net> {
        Vec::new()
    }
    /// Non-tailnet attached IPv6 interface prefixes for `--exit-node-allow-lan-access=true`
    /// `RTN_THROW` carve-outs inside `table 5280`.
    fn attached_lan_v6(&self, _exclude_if_name: &str) -> Vec<Ipv6Net> {
        Vec::new()
    }
}

/// Extract safe locally attached IPv4 LAN interface prefixes (`8 <= plen < 32` for RFC 1918 /
/// link-local `169.254/16`, `24 <= plen < 32` for public subnets to block rogue DHCP supernets,
/// and excluding loopback, CGNAT overlapping `100.64.0.0/10`, `0/8`, multicast, and `240/4`) for
/// `RTN_THROW` rules when `--exit-node-allow-lan-access=true`.
pub(crate) fn attached_lan_v4_from_ifaces(
    ifaces: &[if_addrs::Interface],
    exclude_if_name: &str,
) -> Vec<Ipv4Net> {
    let mut out = Vec::new();
    for iface in ifaces {
        if iface.name == exclude_if_name || !iface.is_oper_up() {
            continue;
        }
        let if_addrs::IfAddr::V4(v4) = &iface.addr else {
            continue;
        };
        if v4.prefixlen < 8 || v4.prefixlen >= 32 {
            continue;
        }
        let Ok(raw) = Ipv4Net::new(v4.ip, v4.prefixlen) else {
            continue;
        };
        let net = raw.trunc();
        let addr = net.network();
        let bcast = net.broadcast();
        let is_private_or_ll = (addr.is_private() && bcast.is_private())
            || (addr.is_link_local() && bcast.is_link_local());
        if !is_private_or_ll && v4.prefixlen < 24 {
            continue;
        }
        let o0 = addr.octets()[0];
        if addr.is_loopback()
            || addr.is_unspecified()
            || addr.is_multicast()
            || o0 == 0
            || o0 >= 240
            || crate::CGNAT_RANGE.contains(&addr)
            || net.contains(&crate::CGNAT_RANGE.network())
        {
            continue;
        }
        if !out.contains(&net) {
            out.push(net);
        }
    }
    out
}

/// Extract safe locally attached IPv6 LAN interface prefixes (link-local `fe80::/10` or ULA
/// `fc00::/7` with `plen < 128`, excluding global unicast `2000::/3` SLAAC PIOs and Tailscale
/// `fd7a:115c:a1e0::/48`) for `RTN_THROW` rules when `--exit-node-allow-lan-access=true`.
pub(crate) fn attached_lan_v6_from_ifaces(
    ifaces: &[if_addrs::Interface],
    exclude_if_name: &str,
) -> Vec<Ipv6Net> {
    const TAILSCALE_ULA: Ipv6Net =
        Ipv6Net::new_assert(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0), 48);
    let mut out = Vec::new();
    for iface in ifaces {
        if iface.name == exclude_if_name || !iface.is_oper_up() {
            continue;
        }
        let if_addrs::IfAddr::V6(v6) = &iface.addr else {
            continue;
        };
        if v6.prefixlen < 10 || v6.prefixlen >= 128 {
            continue;
        }
        let Ok(raw) = Ipv6Net::new(v6.ip, v6.prefixlen) else {
            continue;
        };
        let net = raw.trunc();
        let addr = net.network();
        let bcast = net.broadcast();
        let is_link_local =
            v6.prefixlen >= 10 && addr.is_unicast_link_local() && bcast.is_unicast_link_local();
        let is_ula = v6.prefixlen >= 16
            && (addr.segments()[0] & 0xfe00) == 0xfc00
            && (bcast.segments()[0] & 0xfe00) == 0xfc00;
        if !is_link_local && !is_ula {
            continue;
        }
        if addr.is_loopback()
            || addr.is_unspecified()
            || addr.is_multicast()
            || TAILSCALE_ULA.contains(&addr)
            || net.contains(&TAILSCALE_ULA.network())
        {
            continue;
        }
        if !out.contains(&net) {
            out.push(net);
        }
    }
    out
}

/// Platform-independent Linux host routing & RPDB state machine driven over [`NetlinkBackend`].
pub(crate) struct LinuxHostNetCore<B: NetlinkBackend, P: SysProbe> {
    backend: B,
    probe: P,
    /// Expanded IPv4 route prefixes currently installed in `table 5280`.
    installed_routes: Vec<Ipv4Net>,
    /// Expanded IPv6 route prefixes currently installed in `table 5280`.
    installed_routes_v6: Vec<Ipv6Net>,
    /// Obsolete IPv4 unicast `(old_oif, prefix)` routes retained after a delete error.
    pending_del_routes: Vec<(u32, Ipv4Net)>,
    /// Obsolete IPv6 unicast `(old_oif, prefix)` routes retained after a delete error.
    pending_del_routes_v6: Vec<(u32, Ipv6Net)>,
    /// Obsolete IPv4 `throw` prefixes retained after a delete error.
    pending_del_throws: Vec<Ipv4Net>,
    /// Obsolete IPv6 `throw` prefixes retained after a delete error.
    pending_del_throws_v6: Vec<Ipv6Net>,
    /// Obsolete IPv6 `blackhole` prefixes retained after a delete error.
    pending_del_v6_blackholes: Vec<Ipv6Net>,
    /// Local advertised IPv4 subnets protected with `throw` in `table 5280`.
    installed_throws: Vec<Ipv4Net>,
    /// Local advertised IPv6 subnets protected with `throw` in `table 5280`.
    installed_throws_v6: Vec<Ipv6Net>,
    /// Whether IPv4 policy rules were ensured.
    rules_v4_installed: bool,
    /// Most recently committed `suppress_main_non_default` mode for IPv4 policy rules.
    rules_v4_suppress_main: Option<bool>,
    /// Whether IPv6 policy rules were ensured.
    rules_v6_installed: bool,
    /// Most recently committed `suppress_main_non_default` mode for IPv6 policy rules.
    rules_v6_suppress_main: Option<bool>,
    /// Fail-closed IPv6 blackhole `/1` prefixes currently installed in `table 5280`.
    installed_v6_blackholes: Vec<Ipv6Net>,
    /// Whether the kernel returned `Unsupported` (`CONFIG_IPV6_MULTIPLE_TABLES=n`) for V6 rules.
    v6_rules_unsupported: bool,
    /// Self tailnet IPv4 `/32` currently assigned on the TUN interface, if any.
    installed_self_v4: Option<(u32, Ipv4Net)>,
    /// Staged IPv4 `/32` intentionally preserved as the sole live address on `if_index` after a
    /// double-fault rollback (when restoring `installed_self_v4` also failed), so `peerapi` and
    /// `up_pump` track the actual kernel address until the next reconcile.
    sole_fallback_self_v4: Option<(u32, Ipv4Net)>,
    /// Obsolete IPv4 `(old_oif, prefix)` addresses retained after an `addr_del_v4` failure.
    pending_del_addrs_v4: Vec<(u32, Ipv4Net)>,
    /// Self tailnet IPv6 `/128` currently assigned on the TUN interface, if any.
    installed_self_v6: Option<(u32, Ipv6Net)>,
    /// Whether stale pre-existing routes in `table 5280` have been pruned after an initial apply.
    table_initialized: bool,
    /// Whether orphaned IPv6 exit policy rules from a prior crash have been cleaned.
    v6_orphans_cleaned: bool,
    /// Whether any route/rule transition has been committed by this instance.
    apply_committed: bool,
    /// Interface name of the most recent route apply.
    if_name: String,
    /// Interface index of the most recent route apply.
    if_index: Option<u32>,
    /// Conflict-safe teardown fallback derived from the committed IPv4 RPDB snapshot.
    v4_teardown_fallback: Option<TeardownFallback>,
    /// Conflict-safe teardown fallback derived from the committed IPv6 RPDB snapshot.
    v6_teardown_fallback: Option<TeardownFallback>,
    /// Whether uncommitted route mutations may have dirtied IPv4 `table 5280` on a clean host.
    v4_table_dirty: bool,
    /// Whether uncommitted route mutations may have dirtied IPv6 `table 5280` on a clean host.
    v6_table_dirty: bool,
    /// Foreign IPv4 `table 5280` routes whose steady-state prune failed, cached until route
    /// configuration changes so `HostTamperSocket` never enters a 1 Hz prune retry loop.
    blocked_foreign_v4: Vec<DumpedRoute>,
    blocked_foreign_v4_overflow: bool,
    /// Foreign IPv6 `table 5280` routes whose steady-state prune failed, cached similarly.
    blocked_foreign_v6: Vec<DumpedRoute>,
    blocked_foreign_v6_overflow: bool,
}

fn ordered_rule_specs(family: IpFamily) -> [FibRuleSpec; 6] {
    [
        rule_post_table_unreachable(family),
        rule_post_table_suppress_main(family),
        rule_lookup_table(family),
        rule_suppress_main(family),
        rule_fwmark_default(family),
        rule_fwmark_main(family),
    ]
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct SafeDelOutcome {
    removed_all: bool,
    saw_conflict: bool,
}

#[derive(Clone, Debug)]
struct RuleRollbackState {
    pre_existing: Vec<FibRule>,
    del_ok: [usize; 6],
    confirmed_absent_5267: bool,
    any_added_remained: bool,
    stuck_added: [bool; 6],
    saw_conflict: [bool; 6],
}

impl RuleRollbackState {
    fn from_preflight(pre_existing: Vec<FibRule>, family: IpFamily) -> Self {
        let specs = ordered_rule_specs(family);
        let mut saw_conflict = [false; 6];
        for (slot, spec) in specs.iter().enumerate() {
            saw_conflict[slot] = pre_existing
                .iter()
                .any(|r| r.wildcard_matches(spec) && !r.matches(spec));
        }
        Self {
            pre_existing,
            del_ok: [0; 6],
            confirmed_absent_5267: false,
            any_added_remained: false,
            stuck_added: [false; 6],
            saw_conflict,
        }
    }
}

#[derive(Clone, Debug)]
enum TeardownFallback {
    SafeSpecs(Vec<FibRuleSpec>),
    BlockedCritical,
}

struct RuleMutationErr {
    err: HostNetError,
    unreachable_risk: bool,
    rollback: RuleRollbackState,
}

/// Exact set of RPDB policy rules added or removed by a single rule transition so a higher-level
/// failure can revert only what this call mutated without wiping crash-recovery rules.
#[derive(Default)]
struct PolicyRuleDelta {
    pre_existing: Vec<FibRule>,
    post_snapshot: Option<Vec<FibRule>>,
    del_ok: [usize; 6],
    has_shadowed_remnants: bool,
    added_5240: bool,
    added_5245: bool,
    added_5260: bool,
    added_5265: bool,
    added_5266: bool,
    added_5267: bool,
    deleted_5240: bool,
    deleted_5245: bool,
    deleted_5260: bool,
    deleted_5265: bool,
    deleted_5266: bool,
    deleted_5267: bool,
}

impl PolicyRuleDelta {
    fn with_pre_existing(pre_existing: Vec<FibRule>) -> Self {
        Self {
            pre_existing,
            ..Self::default()
        }
    }

    fn rollback_state<B: NetlinkBackend, P: SysProbe>(
        self,
        backend: &mut B,
        family: IpFamily,
    ) -> RuleRollbackState {
        let specs = ordered_rule_specs(family);
        let [s5267, s5266, s5265, s5260, s5245, s5240] = specs;

        let any_deleted = self.deleted_5240
            || self.deleted_5245
            || self.deleted_5260
            || self.deleted_5265
            || self.deleted_5266
            || self.deleted_5267;
        let live_dump = if any_deleted {
            backend.list_rules(family).ok()
        } else {
            None
        };
        let has_wildcard_conflict = |rules: &[FibRule], spec: &FibRuleSpec| {
            rules
                .iter()
                .any(|r| r.wildcard_matches(spec) && !r.matches(spec))
        };
        let spec_has_conflict = |spec: &FibRuleSpec| -> bool {
            if has_wildcard_conflict(&self.pre_existing, spec) {
                return true;
            }
            match &live_dump {
                Some(RuleDump::Supported(cur)) => has_wildcard_conflict(cur, spec),
                Some(RuleDump::Unsupported) => true,
                None => false,
            }
        };

        // Restore deleted bypass/table rules FIRST in top-down (`add`) order so an unbypassed
        // `5267 unreachable` catch-all rule is never exposed ahead of missing `5240/5245` fwmark,
        // `5260`/`5266` LAN, or `5265` table-lookup rules, and never append a deleted rule behind
        // a wildcard-conflicting selector rule that would permanently shadow it.
        let mut bypasses_restored = true;
        for (deleted, spec) in [
            (self.deleted_5240, &s5240),
            (self.deleted_5245, &s5245),
            (self.deleted_5260, &s5260),
            (self.deleted_5265, &s5265),
            (self.deleted_5266, &s5266),
        ] {
            if !deleted {
                continue;
            }
            if spec_has_conflict(spec) {
                bypasses_restored = false;
                tracing::warn!(
                    priority = spec.priority,
                    ?family,
                    "conflicting selector rule would shadow restored policy rule during rollback; skipping unsafe add"
                );
                continue;
            }
            if let Err(e) = backend.rule_add(spec) {
                bypasses_restored = false;
                tracing::warn!(
                    error = %e,
                    priority = spec.priority,
                    ?family,
                    "failed to restore bypass policy rule during rollback"
                );
            }
        }
        let mut invoked_add_5267 = false;
        if self.deleted_5267 {
            let had_pre_5266 = self.pre_existing.iter().any(|r| r.matches(&s5266));
            let is_shadowed = |rules: &[FibRule]| {
                safe_deletable_rule_count(rules, &s5240).1
                    || safe_deletable_rule_count(rules, &s5245).1
                    || safe_deletable_rule_count(rules, &s5265).1
                    || (had_pre_5266 && safe_deletable_rule_count(rules, &s5266).1)
            };
            let live_verified = matches!(live_dump, Some(RuleDump::Supported(_)));
            let active_shadowed = is_shadowed(&self.pre_existing)
                || match &live_dump {
                    Some(RuleDump::Supported(cur)) => is_shadowed(cur),
                    Some(RuleDump::Unsupported) | None => true,
                };
            let check_required = |deleted: bool, added: bool, spec: &FibRuleSpec| {
                !added
                    && (deleted
                        || (self.pre_existing.iter().any(|r| r.matches(spec))
                            && match &live_dump {
                                Some(RuleDump::Supported(cur)) => {
                                    cur.iter().any(|r| r.matches(spec))
                                }
                                Some(RuleDump::Unsupported) | None => false,
                            }))
            };
            let non_deleted_present = check_required(self.deleted_5240, self.added_5240, &s5240)
                && check_required(self.deleted_5245, self.added_5245, &s5245)
                && check_required(self.deleted_5265, self.added_5265, &s5265)
                && (!had_pre_5266 || check_required(self.deleted_5266, self.added_5266, &s5266));
            let conflict_5267 = spec_has_conflict(&s5267);
            if bypasses_restored
                && live_verified
                && non_deleted_present
                && !active_shadowed
                && !conflict_5267
            {
                invoked_add_5267 = true;
                if let Err(e) = backend.rule_add(&s5267) {
                    tracing::warn!(
                        error = %e,
                        ?family,
                        "failed to restore pref 5267 unreachable during rollback"
                    );
                }
            } else {
                tracing::warn!(
                    bypasses_restored,
                    live_verified,
                    non_deleted_present,
                    active_shadowed,
                    conflict_5267,
                    ?family,
                    "refusing to restore pref 5267 unreachable during rollback without verified bypasses"
                );
            }
        }
        let confirmed_absent_5267 = self.deleted_5267
            && !invoked_add_5267
            && matches!(
                &live_dump,
                Some(RuleDump::Supported(cur)) if !cur.iter().any(|r| r.matches(&s5267))
            );
        let mut saw_conflict = [false; 6];
        for (slot, spec) in specs.iter().enumerate() {
            saw_conflict[slot] = spec_has_conflict(spec);
        }
        let added_flags = [
            self.added_5267,
            self.added_5266,
            self.added_5265,
            self.added_5260,
            self.added_5245,
            self.added_5240,
        ];
        let mut any_added_remained = false;
        let mut stuck_added = [false; 6];
        let mut stopped = false;
        for (slot, (&added, spec)) in added_flags.iter().zip(specs.iter()).enumerate() {
            if !added {
                continue;
            }
            if stopped {
                any_added_remained = true;
                stuck_added[slot] = true;
                continue;
            }
            let res = LinuxHostNetCore::<B, P>::safe_rule_del_rollback(
                backend,
                family,
                spec,
                Some(&self.pre_existing),
            );
            saw_conflict[slot] |= res.saw_conflict;
            if !res.removed_all {
                any_added_remained = true;
                stuck_added[slot] = true;
                if spec.priority == 5267 || spec.priority == 5265 {
                    tracing::warn!(
                        priority = spec.priority,
                        ?family,
                        "newly-added critical policy rule could not be removed during rollback; preserving bypass rules"
                    );
                    stopped = true;
                }
            }
        }
        RuleRollbackState {
            pre_existing: self.pre_existing,
            del_ok: self.del_ok,
            confirmed_absent_5267,
            any_added_remained,
            stuck_added,
            saw_conflict,
        }
    }

    fn rollback_err<B: NetlinkBackend, P: SysProbe>(
        self,
        backend: &mut B,
        family: IpFamily,
        err: HostNetError,
        unreachable_risk: bool,
    ) -> Box<RuleMutationErr> {
        let rollback = self.rollback_state::<B, P>(backend, family);
        Box::new(RuleMutationErr {
            err,
            unreachable_risk,
            rollback,
        })
    }
}

fn dumped_route_action(r: &DumpedRoute) -> Option<RouteAction> {
    if r.src_len != 0 || r.tos != 0 || r.gateway.is_some() || r.has_extra_nexthop {
        return None;
    }
    let default_metric = match r.family {
        IpFamily::V4 => matches!(r.priority, None | Some(0)),
        IpFamily::V6 => matches!(r.priority, None | Some(IP6_RT_PRIO_USER)),
    };
    if !default_metric {
        return None;
    }
    match r.route_type {
        RTN_UNICAST => Some(RouteAction::Unicast { oif: r.oif? }),
        RTN_THROW => Some(RouteAction::Throw),
        RTN_BLACKHOLE => Some(RouteAction::Blackhole),
        _ => None,
    }
}

fn dumped_route_to_v4_entry(r: &DumpedRoute) -> Option<(Ipv4Net, RouteAction)> {
    if r.family != IpFamily::V4 || r.dst_len > 32 {
        return None;
    }
    let action = dumped_route_action(r)?;
    let bytes: [u8; 4] = if r.dst_len == 0 {
        [0; 4]
    } else {
        r.dst.as_deref()?.try_into().ok()?
    };
    let net = Ipv4Net::new(Ipv4Addr::from(bytes), r.dst_len).ok()?.trunc();
    Some((net, action))
}

fn dumped_route_to_v6_entry(r: &DumpedRoute) -> Option<(Ipv6Net, RouteAction)> {
    if r.family != IpFamily::V6 || r.dst_len > 128 {
        return None;
    }
    let action = dumped_route_action(r)?;
    let bytes: [u8; 16] = if r.dst_len == 0 {
        [0; 16]
    } else {
        r.dst.as_deref()?.try_into().ok()?
    };
    let net = Ipv6Net::new(Ipv6Addr::from(bytes), r.dst_len).ok()?.trunc();
    Some((net, action))
}

fn route_matches_prefix(route: &DumpedRoute, prefix: IpPrefix) -> bool {
    if route.family != prefix.family() {
        return false;
    }
    let (plen, dst_bytes) = prefix.truncated_dst_bytes();
    if route.dst_len != plen {
        return false;
    }
    if plen == 0 {
        route.dst.is_none()
    } else {
        route.dst.as_deref() == Some(dst_bytes.as_slice())
    }
}

#[derive(Clone, Copy, Debug)]
struct StagedEntry<N> {
    net: N,
    replaced_ok: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TeardownRuleOutcome {
    Clean,
    UnknownNoFallback,
    Stuck,
}

impl<B: NetlinkBackend, P: SysProbe> LinuxHostNetCore<B, P> {
    pub(crate) fn new(backend: B, probe: P) -> Self {
        Self {
            backend,
            probe,
            installed_routes: Vec::new(),
            installed_routes_v6: Vec::new(),
            pending_del_routes: Vec::new(),
            pending_del_routes_v6: Vec::new(),
            pending_del_throws: Vec::new(),
            pending_del_throws_v6: Vec::new(),
            pending_del_v6_blackholes: Vec::new(),
            installed_throws: Vec::new(),
            installed_throws_v6: Vec::new(),
            rules_v4_installed: false,
            rules_v4_suppress_main: None,
            rules_v6_installed: false,
            rules_v6_suppress_main: None,
            installed_v6_blackholes: Vec::new(),
            v6_rules_unsupported: false,
            installed_self_v4: None,
            sole_fallback_self_v4: None,
            pending_del_addrs_v4: Vec::new(),
            installed_self_v6: None,
            table_initialized: false,
            v6_orphans_cleaned: false,
            apply_committed: false,
            if_name: String::new(),
            if_index: None,
            v4_teardown_fallback: None,
            v6_teardown_fallback: None,
            v4_table_dirty: false,
            v6_table_dirty: false,
            blocked_foreign_v4: Vec::new(),
            blocked_foreign_v4_overflow: false,
            blocked_foreign_v6: Vec::new(),
            blocked_foreign_v6_overflow: false,
        }
    }

    fn route_del_checked(backend: &mut B, prefix: IpPrefix, action: RouteAction) -> bool {
        match backend.route_del(KEEL_ROUTE_TABLE_ID, prefix, action) {
            Ok(()) => true,
            Err(e) => {
                tracing::debug!(error = %e, ?prefix, "ignoring netlink route delete failure");
                false
            }
        }
    }

    fn route_del_ignore(backend: &mut B, prefix: IpPrefix, action: RouteAction) {
        let _ok = Self::route_del_checked(backend, prefix, action);
    }

    pub(crate) fn active_self_v4s(&self) -> Vec<Ipv4Addr> {
        let Some(cur_idx) = self.if_index else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut push_unique = |ip: Ipv4Addr| {
            if !out.contains(&ip) {
                out.push(ip);
            }
        };
        if let Some((fb_idx, fb_net)) = self.sole_fallback_self_v4
            && fb_idx == cur_idx
        {
            push_unique(fb_net.addr());
        }
        if let Some((idx, net)) = self.installed_self_v4
            && idx == cur_idx
        {
            push_unique(net.addr());
        }
        for &(idx, net) in &self.pending_del_addrs_v4 {
            if idx == cur_idx {
                push_unique(net.addr());
            }
        }
        out
    }

    fn route_flush_ignore(backend: &mut B, family: IpFamily) {
        if let Err(e) = backend.route_flush_table(family, KEEL_ROUTE_TABLE_ID) {
            tracing::debug!(error = %e, ?family, "ignoring netlink route table flush failure");
        }
    }

    fn rule_del_ignore(backend: &mut B, spec: &FibRuleSpec) {
        if let Err(e) = backend.rule_del(spec) {
            tracing::debug!(error = %e, ?spec, "ignoring netlink rule delete failure");
        }
    }

    fn compute_teardown_fallback_from_live(family: IpFamily, live: &[FibRule]) -> TeardownFallback {
        let specs = ordered_rule_specs(family);
        let mut counts = [0usize; 6];
        let mut conflicts = [false; 6];
        for (i, spec) in specs.iter().enumerate() {
            counts[i] = live.iter().filter(|r| r.matches(spec)).count();
            conflicts[i] = live
                .iter()
                .any(|r| r.wildcard_matches(spec) && !r.matches(spec));
        }
        if (counts[0] > 0 && conflicts[0]) || (counts[2] > 0 && conflicts[2]) {
            return TeardownFallback::BlockedCritical;
        }
        let mut out = Vec::with_capacity(counts.iter().sum());
        for (i, spec) in specs.iter().enumerate() {
            if counts[i] > 0 && !conflicts[i] {
                for _ in 0..counts[i] {
                    out.push(*spec);
                }
            }
        }
        TeardownFallback::SafeSpecs(out)
    }

    fn compute_teardown_fallback_from_committed(
        family: IpFamily,
        suppress_main: bool,
        want_post_table_5266: bool,
        pre_existing: &[FibRule],
        post_snapshot: Option<&[FibRule]>,
    ) -> TeardownFallback {
        let specs = ordered_rule_specs(family);
        let has_conflict = |spec: &FibRuleSpec| {
            pre_existing
                .iter()
                .any(|r| r.wildcard_matches(spec) && !r.matches(spec))
                || post_snapshot.is_some_and(|post| {
                    post.iter()
                        .any(|r| r.wildcard_matches(spec) && !r.matches(spec))
                })
        };
        if (!suppress_main && has_conflict(&specs[0])) || has_conflict(&specs[2]) {
            return TeardownFallback::BlockedCritical;
        }
        let active = if !suppress_main {
            [true, want_post_table_5266, true, false, true, true]
        } else {
            [false, false, true, true, true, true]
        };
        let mut out = Vec::with_capacity(5);
        for (i, spec) in specs.iter().enumerate() {
            if active[i] && !has_conflict(spec) {
                out.push(*spec);
            }
        }
        TeardownFallback::SafeSpecs(out)
    }

    fn compute_teardown_fallback_from_rollback(
        family: IpFamily,
        rb: &RuleRollbackState,
    ) -> (TeardownFallback, bool) {
        let specs = ordered_rule_specs(family);
        let mut copies = [0usize; 6];
        for (i, spec) in specs.iter().enumerate() {
            let pre_count = rb.pre_existing.iter().filter(|r| r.matches(spec)).count();
            copies[i] = if pre_count > 0 {
                if i == 0 && rb.confirmed_absent_5267 && !rb.stuck_added[0] {
                    0
                } else {
                    pre_count.saturating_sub(rb.del_ok[i]).max(1)
                }
            } else {
                usize::from(rb.stuck_added[i])
            };
        }
        let may_have_5267 = copies[0] > 0;
        if (copies[0] > 0 && rb.saw_conflict[0]) || (copies[2] > 0 && rb.saw_conflict[2]) {
            return (TeardownFallback::BlockedCritical, may_have_5267);
        }
        let mut out = Vec::with_capacity(copies.iter().sum());
        for (i, spec) in specs.iter().enumerate() {
            if copies[i] > 0 && !rb.saw_conflict[i] {
                for _ in 0..copies[i] {
                    out.push(*spec);
                }
            }
        }
        (TeardownFallback::SafeSpecs(out), may_have_5267)
    }

    fn record_rule_rollback_state(&mut self, family: IpFamily, rb: &RuleRollbackState) {
        let already_installed = match family {
            IpFamily::V4 => self.rules_v4_installed,
            IpFamily::V6 => self.rules_v6_installed,
        };
        let had_pre_5267 = rb
            .pre_existing
            .iter()
            .any(|r| r.matches(&rule_post_table_unreachable(family)));
        let had_pre_5265 = rb
            .pre_existing
            .iter()
            .any(|r| r.matches(&rule_lookup_table(family)));
        if !already_installed
            && ((!self.apply_committed && (had_pre_5267 || had_pre_5265)) || !rb.any_added_remained)
        {
            return;
        }
        let (fallback, may_have_5267) = Self::compute_teardown_fallback_from_rollback(family, rb);
        match family {
            IpFamily::V4 => {
                self.rules_v4_installed = true;
                if may_have_5267 {
                    self.rules_v4_suppress_main = Some(false);
                } else if self.rules_v4_suppress_main.is_none() {
                    self.rules_v4_suppress_main = Some(true);
                }
                self.v4_teardown_fallback = Some(fallback);
            }
            IpFamily::V6 => {
                self.rules_v6_installed = true;
                if may_have_5267 {
                    self.rules_v6_suppress_main = Some(false);
                } else if self.rules_v6_suppress_main.is_none() {
                    self.rules_v6_suppress_main = Some(true);
                }
                self.v6_teardown_fallback = Some(fallback);
            }
        }
    }

    fn safe_rule_del_rollback(
        backend: &mut B,
        family: IpFamily,
        spec: &FibRuleSpec,
        pre_existing: Option<&[FibRule]>,
    ) -> SafeDelOutcome {
        match backend.list_rules(family) {
            Ok(RuleDump::Supported(cur)) => {
                let (deletable, blocked) = safe_deletable_rule_count(&cur, spec);
                let has_conf = cur
                    .iter()
                    .any(|r| r.wildcard_matches(spec) && !r.matches(spec));
                if blocked {
                    tracing::warn!(
                        priority = spec.priority,
                        ?family,
                        "conflicting selector rule shadows rule during rollback; skipping unsafe delete"
                    );
                    return SafeDelOutcome {
                        removed_all: false,
                        saw_conflict: true,
                    };
                }
                for _ in 0..deletable {
                    if let Err(e) = backend.rule_del(spec) {
                        tracing::warn!(
                            error = %e,
                            priority = spec.priority,
                            ?family,
                            "netlink rule delete failed during rollback"
                        );
                        return SafeDelOutcome {
                            removed_all: false,
                            saw_conflict: has_conf,
                        };
                    }
                }
                SafeDelOutcome {
                    removed_all: true,
                    saw_conflict: has_conf,
                }
            }
            Ok(RuleDump::Unsupported) => SafeDelOutcome {
                removed_all: true,
                saw_conflict: false,
            },
            Err(e) => {
                let unsafe_wildcard = pre_existing.is_some_and(|rules| {
                    rules
                        .iter()
                        .any(|r| r.wildcard_matches(spec) && !r.matches(spec))
                });
                if pre_existing.is_some() && !unsafe_wildcard {
                    if let Err(del_err) = backend.rule_del(spec) {
                        tracing::warn!(
                            error = %del_err,
                            priority = spec.priority,
                            ?family,
                            "fallback netlink rule delete failed during rollback"
                        );
                        SafeDelOutcome {
                            removed_all: false,
                            saw_conflict: false,
                        }
                    } else {
                        SafeDelOutcome {
                            removed_all: true,
                            saw_conflict: false,
                        }
                    }
                } else {
                    tracing::warn!(
                        error = %e,
                        priority = spec.priority,
                        ?family,
                        "list_rules failed during rollback; skipping potentially unsafe delete"
                    );
                    SafeDelOutcome {
                        removed_all: false,
                        saw_conflict: unsafe_wildcard,
                    }
                }
            }
        }
    }

    fn cleanup_legacy_rules(backend: &mut B, family: IpFamily, existing: &[FibRule]) {
        for spec in [
            legacy_rule_suppress_main(family),
            legacy_rule_lookup_table(family),
        ] {
            let (n, blocked) = safe_deletable_rule_count(existing, &spec);
            if blocked {
                tracing::warn!(
                    priority = spec.priority,
                    ?family,
                    "conflicting selector rule shadows legacy keelscale rule; skipping unsafe delete"
                );
            }
            for _ in 0..n {
                Self::rule_del_ignore(backend, &spec);
            }
        }
    }

    fn preflight_ensure_policy_rules(
        existing: &[FibRule],
        family: IpFamily,
        suppress_main_non_default: bool,
        want_post_table_5266: bool,
    ) -> Result<(), (HostNetError, bool)> {
        let s5240 = rule_fwmark_main(family);
        let s5245 = rule_fwmark_default(family);
        let s5260 = rule_suppress_main(family);
        let s5265 = rule_lookup_table(family);
        let s5266 = rule_post_table_suppress_main(family);
        let s5267 = rule_post_table_unreachable(family);

        let has_5240 = existing.iter().any(|r| r.matches(&s5240));
        let has_5245 = existing.iter().any(|r| r.matches(&s5245));
        let count_5260 = existing.iter().filter(|r| r.matches(&s5260)).count();
        let has_5265 = existing.iter().any(|r| r.matches(&s5265));
        let count_5266 = existing.iter().filter(|r| r.matches(&s5266)).count();
        let count_5267 = existing.iter().filter(|r| r.matches(&s5267)).count();
        let had_5267 = count_5267 > 0;

        // Preflight BEFORE any RPDB or FIB mutation: Linux `fib_nl_newrule` appends behind existing
        // same-priority rules, while `fib_nl_delrule` deletes the FIRST `wildcard_matches` entry.
        // Refuse if any rule we would add sits behind a wildcard-conflicting selector rule, or if
        // any rule we would delete is shadowed by one.
        let mut to_add: Vec<&FibRuleSpec> = Vec::with_capacity(5);
        if !has_5240 {
            to_add.push(&s5240);
        }
        if !has_5245 {
            to_add.push(&s5245);
        }
        if !has_5265 {
            to_add.push(&s5265);
        }
        if suppress_main_non_default {
            if count_5260 == 0 {
                to_add.push(&s5260);
            }
        } else {
            if want_post_table_5266 && count_5266 == 0 {
                to_add.push(&s5266);
            }
            if count_5267 == 0 {
                to_add.push(&s5267);
            }
        }
        for spec in to_add {
            if existing
                .iter()
                .any(|r| r.wildcard_matches(spec) && !r.matches(spec))
            {
                return Err((
                    HostNetError::Route(format!(
                        "conflicting selector rule at pref {} would shadow newly added keelscale rule; refusing unsafe add",
                        spec.priority
                    )),
                    had_5267,
                ));
            }
        }

        let (_, blocked_5240) = safe_deletable_rule_count(existing, &s5240);
        let (_, blocked_5245) = safe_deletable_rule_count(existing, &s5245);
        let (_, blocked_5260) = safe_deletable_rule_count(existing, &s5260);
        let (_, blocked_5265) = safe_deletable_rule_count(existing, &s5265);
        let (_, blocked_5266) = safe_deletable_rule_count(existing, &s5266);
        let (_, blocked_5267) = safe_deletable_rule_count(existing, &s5267);
        if suppress_main_non_default && blocked_5267 {
            return Err((
                HostNetError::Route(
                    "conflicting selector rule shadows pref 5267 unreachable; refusing unsafe removal"
                        .to_owned(),
                ),
                true,
            ));
        }
        if !suppress_main_non_default
            && (blocked_5260
                || blocked_5267
                || blocked_5266
                || blocked_5265
                || blocked_5245
                || blocked_5240)
        {
            return Err((
                HostNetError::Route(
                    "conflicting selector rule shadows keelscale policy rule; refusing unsafe exit-mode transition"
                        .to_owned(),
                ),
                had_5267 || blocked_5267,
            ));
        }
        Ok(())
    }

    fn ensure_policy_rules_from_snapshot(
        backend: &mut B,
        family: IpFamily,
        suppress_main_non_default: bool,
        want_post_table_5266: bool,
        existing: Vec<FibRule>,
    ) -> Result<PolicyRuleDelta, Box<RuleMutationErr>> {
        let [s5267, s5266, s5265, s5260, s5245, s5240] = ordered_rule_specs(family);

        if let Err((err, unreachable_risk)) = Self::preflight_ensure_policy_rules(
            &existing,
            family,
            suppress_main_non_default,
            want_post_table_5266,
        ) {
            return Err(Box::new(RuleMutationErr {
                err,
                unreachable_risk,
                rollback: RuleRollbackState::from_preflight(existing, family),
            }));
        }
        if existing.iter().any(is_go_tailscaled_rule) {
            tracing::warn!(
                v6 = (family == IpFamily::V6),
                "detected Go tailscaled policy rule pref 5270 (lookup 52); keelscaled pref 5240-5265 rules take precedence"
            );
        }

        let count_5240 = existing.iter().filter(|r| r.matches(&s5240)).count();
        let count_5245 = existing.iter().filter(|r| r.matches(&s5245)).count();
        let count_5260 = existing.iter().filter(|r| r.matches(&s5260)).count();
        let count_5265 = existing.iter().filter(|r| r.matches(&s5265)).count();
        let count_5266 = existing.iter().filter(|r| r.matches(&s5266)).count();
        let count_5267 = existing.iter().filter(|r| r.matches(&s5267)).count();
        let had_5267 = count_5267 > 0;
        let (deletable_5240, _) = safe_deletable_rule_count(&existing, &s5240);
        let (deletable_5245, _) = safe_deletable_rule_count(&existing, &s5245);
        let (deletable_5260, _) = safe_deletable_rule_count(&existing, &s5260);
        let (deletable_5265, _) = safe_deletable_rule_count(&existing, &s5265);
        let (deletable_5266, blocked_5266) = safe_deletable_rule_count(&existing, &s5266);
        let (deletable_5267, _) = safe_deletable_rule_count(&existing, &s5267);

        let mut delta = PolicyRuleDelta::with_pre_existing(existing);

        // Install 5240 (fwmark->main), 5245 (fwmark->default), and 5265 (lookup 5280) BEFORE
        // adding or removing 5260 (main suppress_prefixlength 0), so 5260 is never dropped if rule
        // programming fails mid-way, and deduplicate any excess copies safely ahead of selectors.
        for (slot, count, deletable, spec) in [
            (5usize, count_5240, deletable_5240, &s5240),
            (4usize, count_5245, deletable_5245, &s5245),
            (2usize, count_5265, deletable_5265, &s5265),
        ] {
            if count == 0 {
                // Pre-mark before `rule_add` so an ACK-timeout after kernel insertion is still rolled back.
                match slot {
                    5 => delta.added_5240 = true,
                    4 => delta.added_5245 = true,
                    _ => delta.added_5265 = true,
                }
                match backend.rule_add(spec) {
                    Ok(added) => match slot {
                        5 => delta.added_5240 = added,
                        4 => delta.added_5245 = added,
                        _ => delta.added_5265 = added,
                    },
                    Err(e) => {
                        return Err(delta.rollback_err::<B, P>(backend, family, e, had_5267));
                    }
                }
            } else {
                for _ in 0..deletable.saturating_sub(1) {
                    match backend.rule_del(spec) {
                        Ok(()) => delta.del_ok[slot] += 1,
                        Err(e) => {
                            return Err(delta.rollback_err::<B, P>(backend, family, e, had_5267));
                        }
                    }
                }
            }
        }

        if suppress_main_non_default {
            if count_5260 == 0 {
                delta.added_5260 = true;
                match backend.rule_add(&s5260) {
                    Ok(added) => delta.added_5260 = added,
                    Err(e) => {
                        return Err(delta.rollback_err::<B, P>(backend, family, e, had_5267));
                    }
                }
            } else {
                for _ in 0..deletable_5260.saturating_sub(1) {
                    match backend.rule_del(&s5260) {
                        Ok(()) => delta.del_ok[3] += 1,
                        Err(e) => {
                            return Err(delta.rollback_err::<B, P>(backend, family, e, had_5267));
                        }
                    }
                }
            }
            for _ in 0..deletable_5267 {
                // Pre-mark `deleted_5267` so ACK-loss after kernel delete still attempts restore.
                delta.deleted_5267 = true;
                match backend.rule_del(&s5267) {
                    Ok(()) => delta.del_ok[0] += 1,
                    Err(e) => {
                        return Err(delta.rollback_err::<B, P>(backend, family, e, had_5267));
                    }
                }
            }
            if deletable_5267 > 0 {
                match backend.list_rules(family) {
                    Ok(RuleDump::Supported(post)) if !post.iter().any(|r| r.matches(&s5267)) => {
                        delta.post_snapshot = Some(post);
                    }
                    Ok(_) => {
                        return Err(delta.rollback_err::<B, P>(
                            backend,
                            family,
                            HostNetError::Route(
                                "pref 5267 unreachable rule remained active after removal"
                                    .to_owned(),
                            ),
                            true,
                        ));
                    }
                    Err(e) => {
                        return Err(delta.rollback_err::<B, P>(backend, family, e, true));
                    }
                }
            }
            if blocked_5266 {
                tracing::warn!(
                    priority = s5266.priority,
                    ?family,
                    "conflicting selector rule shadows pref 5266 after 5267 removal; skipping unsafe delete"
                );
            } else {
                for _ in 0..deletable_5266 {
                    delta.deleted_5266 = true;
                    match backend.rule_del(&s5266) {
                        Ok(()) => delta.del_ok[1] += 1,
                        Err(e) => {
                            return Err(delta.rollback_err::<B, P>(backend, family, e, had_5267));
                        }
                    }
                }
            }
        } else {
            // Install post-table 5266 (when `want_post_table_5266` is true) and 5267 (unreachable)
            // BEFORE dropping 5260 (or removing 5266 when `want_post_table_5266` is false).
            if want_post_table_5266 {
                if count_5266 == 0 {
                    delta.added_5266 = true;
                    match backend.rule_add(&s5266) {
                        Ok(added) => delta.added_5266 = added,
                        Err(e) => {
                            return Err(delta.rollback_err::<B, P>(backend, family, e, had_5267));
                        }
                    }
                } else {
                    for _ in 0..deletable_5266.saturating_sub(1) {
                        match backend.rule_del(&s5266) {
                            Ok(()) => delta.del_ok[1] += 1,
                            Err(e) => {
                                return Err(
                                    delta.rollback_err::<B, P>(backend, family, e, had_5267)
                                );
                            }
                        }
                    }
                }
            }
            if count_5267 == 0 {
                delta.added_5267 = true;
                match backend.rule_add(&s5267) {
                    Ok(added) => delta.added_5267 = added,
                    Err(e) => {
                        let risk = had_5267 || delta.added_5267;
                        return Err(delta.rollback_err::<B, P>(backend, family, e, risk));
                    }
                }
            } else {
                for _ in 0..deletable_5267.saturating_sub(1) {
                    match backend.rule_del(&s5267) {
                        Ok(()) => delta.del_ok[0] += 1,
                        Err(e) => {
                            return Err(delta.rollback_err::<B, P>(backend, family, e, had_5267));
                        }
                    }
                }
            }

            if !want_post_table_5266 {
                for _ in 0..deletable_5266 {
                    delta.deleted_5266 = true;
                    match backend.rule_del(&s5266) {
                        Ok(()) => delta.del_ok[1] += 1,
                        Err(e) => {
                            let risk = had_5267 || delta.added_5267;
                            return Err(delta.rollback_err::<B, P>(backend, family, e, risk));
                        }
                    }
                }
            }
            for _ in 0..deletable_5260 {
                delta.deleted_5260 = true;
                match backend.rule_del(&s5260) {
                    Ok(()) => delta.del_ok[3] += 1,
                    Err(e) => {
                        let risk = had_5267 || delta.added_5267;
                        return Err(delta.rollback_err::<B, P>(backend, family, e, risk));
                    }
                }
            }
            if deletable_5260 > 0 || (!want_post_table_5266 && deletable_5266 > 0) {
                match backend.list_rules(family) {
                    Ok(RuleDump::Supported(post))
                        if !post.iter().any(|r| {
                            r.matches(&s5260) || (!want_post_table_5266 && r.matches(&s5266))
                        }) =>
                    {
                        delta.post_snapshot = Some(post);
                    }
                    Ok(_) => {
                        let risk = had_5267 || delta.added_5267;
                        return Err(delta.rollback_err::<B, P>(
                            backend,
                            family,
                            HostNetError::Route(
                                "main-table bypass rule (pref 5260/5266) remained active after removal; refusing exit-mode leak"
                                    .to_owned(),
                            ),
                            risk,
                        ));
                    }
                    Err(e) => {
                        let risk = had_5267 || delta.added_5267;
                        return Err(delta.rollback_err::<B, P>(backend, family, e, risk));
                    }
                }
            }
        }
        Self::cleanup_legacy_rules(backend, family, &delta.pre_existing);
        Ok(delta)
    }

    fn preflight_detach_policy_rules(
        existing: &[FibRule],
        family: IpFamily,
    ) -> Result<(), (HostNetError, bool)> {
        let s5267 = rule_post_table_unreachable(family);
        let s5265 = rule_lookup_table(family);

        let had_5267 = existing.iter().any(|r| r.matches(&s5267));
        let (_, blocked_5267) = safe_deletable_rule_count(existing, &s5267);
        let (_, blocked_5265) = safe_deletable_rule_count(existing, &s5265);

        if blocked_5267 {
            return Err((
                HostNetError::Route(
                    "conflicting selector rule shadows post-table exit rule; refusing unsafe detach"
                        .to_owned(),
                ),
                true,
            ));
        }
        if blocked_5265 {
            return Err((
                HostNetError::Route(
                    "conflicting selector rule shadows pref 5265 lookup 5280; refusing unsafe detach"
                        .to_owned(),
                ),
                had_5267,
            ));
        }
        Ok(())
    }

    fn detach_policy_rules_from_snapshot(
        backend: &mut B,
        family: IpFamily,
        existing: Vec<FibRule>,
    ) -> Result<PolicyRuleDelta, Box<RuleMutationErr>> {
        let [s5267, s5266, s5265, s5260, s5245, s5240] = ordered_rule_specs(family);
        let had_5267 = existing.iter().any(|r| r.matches(&s5267));
        if let Err((err, unreachable_risk)) = Self::preflight_detach_policy_rules(&existing, family)
        {
            return Err(Box::new(RuleMutationErr {
                err,
                unreachable_risk,
                rollback: RuleRollbackState::from_preflight(existing, family),
            }));
        }

        let (del_5267, _) = safe_deletable_rule_count(&existing, &s5267);
        let (del_5266, blocked_5266) = safe_deletable_rule_count(&existing, &s5266);
        let (del_5265, _) = safe_deletable_rule_count(&existing, &s5265);
        let (del_5260, blocked_5260) = safe_deletable_rule_count(&existing, &s5260);
        let (del_5245, blocked_5245) = safe_deletable_rule_count(&existing, &s5245);
        let (del_5240, blocked_5240) = safe_deletable_rule_count(&existing, &s5240);

        let mut delta = PolicyRuleDelta::with_pre_existing(existing);
        for _ in 0..del_5267 {
            delta.deleted_5267 = true;
            match backend.rule_del(&s5267) {
                Ok(()) => delta.del_ok[0] += 1,
                Err(e) => {
                    return Err(delta.rollback_err::<B, P>(backend, family, e, true));
                }
            }
        }
        if del_5267 > 0 {
            match backend.list_rules(family) {
                Ok(RuleDump::Supported(post)) if !post.iter().any(|r| r.matches(&s5267)) => {
                    delta.post_snapshot = Some(post);
                }
                Ok(_) => {
                    return Err(delta.rollback_err::<B, P>(
                        backend,
                        family,
                        HostNetError::Route(
                            "pref 5267 unreachable rule remained active after detach".to_owned(),
                        ),
                        true,
                    ));
                }
                Err(e) => {
                    return Err(delta.rollback_err::<B, P>(backend, family, e, true));
                }
            }
        }

        for (slot, spec, count, blocked) in [
            (1usize, s5266, del_5266, blocked_5266),
            (2usize, s5265, del_5265, false),
            (3usize, s5260, del_5260, blocked_5260),
            (4usize, s5245, del_5245, blocked_5245),
            (5usize, s5240, del_5240, blocked_5240),
        ] {
            if blocked {
                tracing::warn!(
                    priority = spec.priority,
                    ?family,
                    "conflicting selector rule shadows rule during detach; skipping unsafe delete"
                );
                delta.has_shadowed_remnants = true;
                continue;
            }
            for _ in 0..count {
                match slot {
                    1 => delta.deleted_5266 = true,
                    2 => delta.deleted_5265 = true,
                    3 => delta.deleted_5260 = true,
                    4 => delta.deleted_5245 = true,
                    _ => delta.deleted_5240 = true,
                }
                match backend.rule_del(&spec) {
                    Ok(()) => delta.del_ok[slot] += 1,
                    Err(e) => {
                        return Err(delta.rollback_err::<B, P>(backend, family, e, had_5267));
                    }
                }
            }
        }

        Self::cleanup_legacy_rules(backend, family, &delta.pre_existing);
        Ok(delta)
    }

    /// Best-effort teardown rule removal. Returns `TeardownRuleOutcome::Stuck` if `5267 unreachable`
    /// or `5265 lookup 5280` cannot be deleted safely (in which case bypass rules `5260..5240` and
    /// `table 5280` routes must remain untouched), or `TeardownRuleOutcome::UnknownNoFallback` when
    /// `list_rules` fails and no tracked fallback rules are known.
    fn delete_policy_rules(
        backend: &mut B,
        family: IpFamily,
        fallback: Option<&TeardownFallback>,
    ) -> TeardownRuleOutcome {
        match backend.list_rules(family) {
            Ok(RuleDump::Unsupported) => TeardownRuleOutcome::Clean,
            Ok(RuleDump::Supported(rules)) => {
                // Delete post-table `5267 unreachable` FIRST; never strip `5266..5240` ahead of
                // a surviving `5267 unreachable` rule.
                let s5267 = rule_post_table_unreachable(family);
                let (n5267, blocked_5267) = safe_deletable_rule_count(&rules, &s5267);
                if blocked_5267 {
                    tracing::warn!(
                        priority = s5267.priority,
                        ?family,
                        "conflicting selector rule shadows pref 5267 unreachable during teardown; preserving bypass rules and table 5280"
                    );
                    return TeardownRuleOutcome::Stuck;
                }
                for _ in 0..n5267 {
                    if let Err(e) = backend.rule_del(&s5267) {
                        tracing::warn!(
                            error = %e,
                            ?family,
                            "failed to delete pref 5267 unreachable during teardown; preserving bypass rules and table 5280"
                        );
                        return TeardownRuleOutcome::Stuck;
                    }
                }

                let s5266 = rule_post_table_suppress_main(family);
                let (n5266, blocked_5266) = safe_deletable_rule_count(&rules, &s5266);
                if blocked_5266 {
                    tracing::warn!(
                        priority = s5266.priority,
                        ?family,
                        "conflicting selector rule shadows pref 5266 during teardown; skipping unsafe delete"
                    );
                } else {
                    for _ in 0..n5266 {
                        Self::rule_del_ignore(backend, &s5266);
                    }
                }

                // Never strip `5260`/`5245`/`5240` bypasses or flush `table 5280` ahead of an active
                // `5265 lookup 5280` rule!
                let s5265 = rule_lookup_table(family);
                let (n5265, blocked_5265) = safe_deletable_rule_count(&rules, &s5265);
                if blocked_5265 {
                    tracing::warn!(
                        priority = s5265.priority,
                        ?family,
                        "conflicting selector rule shadows pref 5265 lookup 5280 during teardown; preserving bypass rules and table 5280"
                    );
                    return TeardownRuleOutcome::Stuck;
                }
                for _ in 0..n5265 {
                    if let Err(e) = backend.rule_del(&s5265) {
                        tracing::warn!(
                            error = %e,
                            ?family,
                            "failed to delete pref 5265 lookup 5280 during teardown; preserving bypass rules and table 5280"
                        );
                        return TeardownRuleOutcome::Stuck;
                    }
                }

                let bypass_specs = [
                    rule_suppress_main(family),
                    rule_fwmark_default(family),
                    rule_fwmark_main(family),
                ];
                for spec in &bypass_specs {
                    // Never clamp `0.max(1)` when `list_rules` succeeded: Linux `fib_nl_delrule`
                    // wildcard-matches omitted selectors and would delete unrelated admin rules!
                    let (n, blocked) = safe_deletable_rule_count(&rules, spec);
                    if blocked {
                        tracing::warn!(
                            priority = spec.priority,
                            ?family,
                            "conflicting selector rule shadows keelscale rule during teardown; skipping unsafe delete"
                        );
                    }
                    for _ in 0..n {
                        Self::rule_del_ignore(backend, spec);
                    }
                }
                Self::cleanup_legacy_rules(backend, family, &rules);
                TeardownRuleOutcome::Clean
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    ?family,
                    "list_rules failed during policy rule cleanup"
                );
                match fallback {
                    Some(TeardownFallback::BlockedCritical) => {
                        tracing::warn!(
                            ?family,
                            "critical policy rule has known selector conflict from commit snapshot; refusing blind teardown"
                        );
                        TeardownRuleOutcome::Stuck
                    }
                    Some(TeardownFallback::SafeSpecs(specs)) => {
                        for spec in specs {
                            if spec.priority == 5267 || spec.priority == 5265 {
                                if let Err(del_err) = backend.rule_del(spec) {
                                    tracing::warn!(
                                        error = %del_err,
                                        priority = spec.priority,
                                        ?family,
                                        "fallback delete of critical policy rule failed; preserving bypass rules and table 5280"
                                    );
                                    return TeardownRuleOutcome::Stuck;
                                }
                            } else {
                                Self::rule_del_ignore(backend, spec);
                            }
                        }
                        TeardownRuleOutcome::Clean
                    }
                    None => TeardownRuleOutcome::UnknownNoFallback,
                }
            }
        }
    }

    fn prior_v4_action(
        table_init: bool,
        throws_v4_snapshot: &[Ipv4Net],
        installed_v4_snapshot: &[Ipv4Net],
        pre_v4_routes: &[(Ipv4Net, RouteAction)],
        prev_oif: Option<u32>,
        net: &Ipv4Net,
    ) -> Option<(RouteAction, bool)> {
        if throws_v4_snapshot.contains(net) {
            return Some((RouteAction::Throw, true));
        }
        if let Some(old_oif) = prev_oif
            && installed_v4_snapshot.contains(net)
        {
            return Some((RouteAction::Unicast { oif: old_oif }, true));
        }
        if !table_init
            && prev_oif.is_none()
            && let Some((_, prior)) = pre_v4_routes.iter().find(|(p, _)| p == net)
        {
            return Some((*prior, false));
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    fn prior_v6_action(
        table_init: bool,
        v6_table_restorable: bool,
        was_v6_blackholes: &[Ipv6Net],
        throws_v6_snapshot: &[Ipv6Net],
        installed_v6_snapshot: &[Ipv6Net],
        pre_v6_routes: &[(Ipv6Net, RouteAction)],
        prev_oif: Option<u32>,
        net: &Ipv6Net,
    ) -> Option<(RouteAction, bool)> {
        if v6_table_restorable {
            if was_v6_blackholes.contains(net) {
                return Some((RouteAction::Blackhole, true));
            }
            if throws_v6_snapshot.contains(net) {
                return Some((RouteAction::Throw, true));
            }
        }
        if let Some(old_oif) = prev_oif
            && installed_v6_snapshot.contains(net)
        {
            return Some((RouteAction::Unicast { oif: old_oif }, true));
        }
        if !table_init
            && prev_oif.is_none()
            && let Some((_, prior)) = pre_v6_routes.iter().find(|(p, _)| p == net)
        {
            return Some((*prior, false));
        }
        None
    }

    fn undo_staged_prefix(
        backend: &mut B,
        prefix: IpPrefix,
        new_action: RouteAction,
        replaced_ok: bool,
        already_in_pre: bool,
        prior: Option<(RouteAction, bool)>,
    ) -> bool {
        let Some((prior_action, from_committed)) = prior else {
            return Self::route_del_checked(backend, prefix, new_action);
        };
        if prior_action == new_action {
            if replaced_ok || already_in_pre {
                return true;
            }
            return backend
                .route_replace(KEEL_ROUTE_TABLE_ID, prefix, prior_action)
                .is_ok();
        }
        match backend.route_replace(KEEL_ROUTE_TABLE_ID, prefix, prior_action) {
            Ok(()) => true,
            Err(e) => {
                tracing::debug!(
                    error = %e,
                    ?prefix,
                    ?prior_action,
                    "restoring prior route failed; deleting newly installed route"
                );
                let del_ok = Self::route_del_checked(backend, prefix, new_action);
                if from_committed { false } else { del_ok }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn undo_v6_route(
        backend: &mut B,
        table_init: bool,
        v6_table_restorable: bool,
        throws_v6_snapshot: &[Ipv6Net],
        installed_v6_snapshot: &[Ipv6Net],
        pre_v6_routes: &[(Ipv6Net, RouteAction)],
        was_v6_blackholes: &[Ipv6Net],
        prev_oif: Option<u32>,
        if_index: u32,
        entry: StagedEntry<Ipv6Net>,
    ) -> bool {
        let new_action = RouteAction::Unicast { oif: if_index };
        let prior = Self::prior_v6_action(
            table_init,
            v6_table_restorable,
            was_v6_blackholes,
            throws_v6_snapshot,
            installed_v6_snapshot,
            pre_v6_routes,
            prev_oif,
            &entry.net,
        );
        let already_in_pre = pre_v6_routes.contains(&(entry.net, new_action));
        Self::undo_staged_prefix(
            backend,
            IpPrefix::V6(entry.net),
            new_action,
            entry.replaced_ok,
            already_in_pre,
            prior,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn rollback_new(
        backend: &mut B,
        table_init: bool,
        v6_table_restorable: bool,
        throws_v4_snapshot: &[Ipv4Net],
        installed_v4_snapshot: &[Ipv4Net],
        pre_v4_routes: &[(Ipv4Net, RouteAction)],
        throws_v6_snapshot: &[Ipv6Net],
        installed_v6_snapshot: &[Ipv6Net],
        pre_v6_routes: &[(Ipv6Net, RouteAction)],
        was_v6_blackholes: &[Ipv6Net],
        prev_oif: Option<u32>,
        if_index: u32,
        added_v4: &[StagedEntry<Ipv4Net>],
        added_v4_throws: &[StagedEntry<Ipv4Net>],
        added_v6: &[StagedEntry<Ipv6Net>],
        added_v6_throws: &[StagedEntry<Ipv6Net>],
        added_bh: &[StagedEntry<Ipv6Net>],
    ) -> (bool, bool) {
        let mut v6_ok = true;
        for entry in added_v6 {
            v6_ok &= Self::undo_v6_route(
                backend,
                table_init,
                v6_table_restorable,
                throws_v6_snapshot,
                installed_v6_snapshot,
                pre_v6_routes,
                was_v6_blackholes,
                prev_oif,
                if_index,
                *entry,
            );
        }
        for entry in added_v6_throws {
            let prior = Self::prior_v6_action(
                table_init,
                v6_table_restorable,
                was_v6_blackholes,
                throws_v6_snapshot,
                installed_v6_snapshot,
                pre_v6_routes,
                prev_oif,
                &entry.net,
            );
            let already_in_pre = pre_v6_routes.contains(&(entry.net, RouteAction::Throw));
            v6_ok &= Self::undo_staged_prefix(
                backend,
                IpPrefix::V6(entry.net),
                RouteAction::Throw,
                entry.replaced_ok,
                already_in_pre,
                prior,
            );
        }
        for entry in added_bh {
            let prior = Self::prior_v6_action(
                table_init,
                v6_table_restorable,
                was_v6_blackholes,
                throws_v6_snapshot,
                installed_v6_snapshot,
                pre_v6_routes,
                prev_oif,
                &entry.net,
            );
            let already_in_pre = pre_v6_routes.contains(&(entry.net, RouteAction::Blackhole));
            v6_ok &= Self::undo_staged_prefix(
                backend,
                IpPrefix::V6(entry.net),
                RouteAction::Blackhole,
                entry.replaced_ok,
                already_in_pre,
                prior,
            );
        }
        let mut v4_ok = true;
        for entry in added_v4_throws {
            let prior = Self::prior_v4_action(
                table_init,
                throws_v4_snapshot,
                installed_v4_snapshot,
                pre_v4_routes,
                prev_oif,
                &entry.net,
            );
            let already_in_pre = pre_v4_routes.contains(&(entry.net, RouteAction::Throw));
            v4_ok &= Self::undo_staged_prefix(
                backend,
                IpPrefix::V4(entry.net),
                RouteAction::Throw,
                entry.replaced_ok,
                already_in_pre,
                prior,
            );
        }
        let new_v4_unicast = RouteAction::Unicast { oif: if_index };
        for entry in added_v4 {
            let prior = Self::prior_v4_action(
                table_init,
                throws_v4_snapshot,
                installed_v4_snapshot,
                pre_v4_routes,
                prev_oif,
                &entry.net,
            );
            let already_in_pre = pre_v4_routes.contains(&(entry.net, new_v4_unicast));
            v4_ok &= Self::undo_staged_prefix(
                backend,
                IpPrefix::V4(entry.net),
                new_v4_unicast,
                entry.replaced_ok,
                already_in_pre,
                prior,
            );
        }
        let staged_v4_has = |n: &Ipv4Net| {
            added_v4.iter().any(|e| e.net == *n) || added_v4_throws.iter().any(|e| e.net == *n)
        };
        let staged_v6_has = |n: &Ipv6Net| {
            added_v6.iter().any(|e| e.net == *n)
                || added_v6_throws.iter().any(|e| e.net == *n)
                || added_bh.iter().any(|e| e.net == *n)
        };
        if prev_oif == Some(if_index) {
            for net in installed_v4_snapshot {
                if !staged_v4_has(net)
                    && !pre_v4_routes.contains(&(*net, new_v4_unicast))
                    && backend
                        .route_replace(KEEL_ROUTE_TABLE_ID, IpPrefix::V4(*net), new_v4_unicast)
                        .is_err()
                {
                    v4_ok = false;
                }
            }
        }
        if prev_oif.is_some() {
            for net in throws_v4_snapshot {
                if !staged_v4_has(net)
                    && !pre_v4_routes.contains(&(*net, RouteAction::Throw))
                    && backend
                        .route_replace(KEEL_ROUTE_TABLE_ID, IpPrefix::V4(*net), RouteAction::Throw)
                        .is_err()
                {
                    v4_ok = false;
                }
            }
        }
        if v6_table_restorable {
            for bh_net in was_v6_blackholes {
                if !staged_v6_has(bh_net)
                    && !pre_v6_routes.contains(&(*bh_net, RouteAction::Blackhole))
                    && backend
                        .route_replace(
                            KEEL_ROUTE_TABLE_ID,
                            IpPrefix::V6(*bh_net),
                            RouteAction::Blackhole,
                        )
                        .is_err()
                {
                    v6_ok = false;
                }
            }
            for net in throws_v6_snapshot {
                if !staged_v6_has(net)
                    && !pre_v6_routes.contains(&(*net, RouteAction::Throw))
                    && backend
                        .route_replace(KEEL_ROUTE_TABLE_ID, IpPrefix::V6(*net), RouteAction::Throw)
                        .is_err()
                {
                    v6_ok = false;
                }
            }
        }
        if prev_oif == Some(if_index) {
            for net in installed_v6_snapshot {
                if !staged_v6_has(net)
                    && !pre_v6_routes.contains(&(*net, RouteAction::Unicast { oif: if_index }))
                    && backend
                        .route_replace(
                            KEEL_ROUTE_TABLE_ID,
                            IpPrefix::V6(*net),
                            RouteAction::Unicast { oif: if_index },
                        )
                        .is_err()
                {
                    v6_ok = false;
                }
            }
        }
        (v4_ok, v6_ok)
    }

    fn mark_dirty_from_rollback(
        &mut self,
        v4_ok: bool,
        v6_ok: bool,
        v4_had_pre_crash_rules: bool,
        v6_had_pre_crash_rules: bool,
    ) {
        if !v4_ok && !self.apply_committed && !v4_had_pre_crash_rules {
            self.v4_table_dirty = true;
        }
        if !v6_ok && !self.apply_committed && !v6_had_pre_crash_rules {
            self.v6_table_dirty = true;
        }
    }

    fn route_prune_best_effort(
        backend: &mut B,
        family: IpFamily,
        keep: &[(IpPrefix, RouteAction)],
    ) -> bool {
        match backend.route_prune_stale(family, KEEL_ROUTE_TABLE_ID, keep) {
            Ok(()) => true,
            Err(e) => {
                tracing::warn!(error = %e, ?family, "netlink stale route prune failed; will retry on next apply");
                false
            }
        }
    }

    /// Prune stale/foreign routes from `table 5280` and verify/restore any `keep` route that may
    /// have shared a prefix bucket with a deleted entry (e.g. IPv6 `fib6_del` ignoring `rtm_type`
    /// on `(dst, oif=1, prio=1024)` or wildcard nexthop collisions).
    fn prune_and_repair_keep(
        backend: &mut B,
        family: IpFamily,
        keep: &[(IpPrefix, RouteAction)],
        raw_before: Option<&[DumpedRoute]>,
    ) -> Result<bool, HostNetError> {
        let prune_ok = Self::route_prune_best_effort(backend, family, keep);
        let has_prefix_collision = raw_before.is_none_or(|routes| {
            keep.iter().any(|&(prefix, _)| {
                routes
                    .iter()
                    .any(|r| route_matches_prefix(r, prefix) && !dumped_route_matches_keep(r, keep))
            })
        });
        if !keep.is_empty() && (!prune_ok || has_prefix_collision) {
            let post_routes = backend.list_table_routes(family, KEEL_ROUTE_TABLE_ID).ok();
            let mut first_err: Option<HostNetError> = None;
            for &(prefix, action) in keep {
                let missing = match post_routes.as_deref() {
                    Some(routes) => !routes
                        .iter()
                        .any(|r| dumped_route_matches_keep(r, &[(prefix, action)])),
                    None => true,
                };
                if missing
                    && let Err(e) = backend.route_replace(KEEL_ROUTE_TABLE_ID, prefix, action)
                    && first_err.is_none()
                {
                    first_err = Some(e);
                }
            }
            if let Some(e) = first_err {
                return Err(e);
            }
        }
        Ok(prune_ok)
    }

    fn rollback_staged_self_v4(
        &mut self,
        if_index: u32,
        staged: Option<Ipv4Net>,
        live_v4_addrs: &[Ipv4Net],
        has_surviving_routes_on_if: bool,
    ) {
        let Some(net) = staged else {
            return;
        };
        let mut other_addr_present = live_v4_addrs.iter().any(|a| *a != net);
        if let Some((prev_idx, prev_net)) = self.installed_self_v4
            && prev_idx == if_index
            && prev_net != net
            && !live_v4_addrs.contains(&prev_net)
        {
            match self.backend.addr_replace_v4(if_index, prev_net) {
                Ok(()) => other_addr_present = true,
                Err(restore_err) => {
                    tracing::warn!(
                        error = %restore_err,
                        if_index,
                        %prev_net,
                        "failed to restore prior self IPv4 /32 address during rollback"
                    );
                }
            }
        }
        if has_surviving_routes_on_if && !other_addr_present {
            if self.apply_committed {
                self.sole_fallback_self_v4 = Some((if_index, net));
                if !self.pending_del_addrs_v4.contains(&(if_index, net)) {
                    self.pending_del_addrs_v4.push((if_index, net));
                }
            }
            return;
        }
        if other_addr_present {
            self.sole_fallback_self_v4 = None;
        }
        match self.backend.addr_del_v4(if_index, net) {
            Ok(()) => {
                if self.sole_fallback_self_v4 == Some((if_index, net)) {
                    self.sole_fallback_self_v4 = None;
                }
            }
            Err(del_err) => {
                tracing::warn!(
                    error = %del_err,
                    if_index,
                    %net,
                    "failed to roll back staged self IPv4 /32 address; retaining for cleanup"
                );
                if !self.pending_del_addrs_v4.contains(&(if_index, net)) {
                    self.pending_del_addrs_v4.push((if_index, net));
                }
            }
        }
    }
}

mod dns;
mod reconcile;
#[cfg(target_os = "linux")]
pub(crate) use self::dns::{LinuxHostNet, cleanup_crash_net};
#[allow(unused_imports)]
use self::{dns::*, reconcile::*};

#[cfg(test)]
mod tests;
