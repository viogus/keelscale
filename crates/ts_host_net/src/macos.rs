//! macOS implementation of [`HostNet`].
//!
//! Shells out to the system `route(8)` and `scutil(8)` binaries, mirroring Go
//! `tailscaled`'s `router_darwin`. No new crate dependencies: pure `std`.
//!
//! Route programming uses the `-interface` form (point-to-point on the TUN);
//! DNS programming writes a `State:/Network/Service/keelscale/DNS`
//! dictionary via `scutil`. All argv/script construction is factored into pure
//! free functions ([`route_add_argv`], [`route_del_argv`],
//! [`scutil_set_script`], [`scutil_teardown_script`]) so they can be unit-tested
//! without root.

use core::net::Ipv4Addr;
use std::{
    io::Write as _,
    process::{Command, Stdio},
};

use ipnet::{Ipv4Net, Ipv6Net};

use crate::{
    HostDns, HostNet, HostNetError, HostRoutes, IPV4_HIGH_HALF, IPV4_LOW_HALF, IPV6_HIGH_HALF,
    IPV6_LOW_HALF, expand_routes, expand_routes_v6, valid_dns_name, valid_if_name,
};

/// `route(8)` binary path. On macOS `route(8)` lives in `/sbin` (NOT `/usr/sbin`, which is the
/// Linux/iproute2 location and does not exist here) — a wrong path makes `Command::new` fail with
/// ENOENT ("No such file or directory (os error 2)"), which `TunActor` treats as fatal and
/// fail-closes the interface. `scutil(8)` below genuinely is in `/usr/sbin`.
const ROUTE_BIN: &str = "/sbin/route";
/// `scutil(8)` binary path.
const SCUTIL_BIN: &str = "/usr/sbin/scutil";
/// SCDynamicStore DNS key owned by this fork.
const DNS_KEY: &str = "State:/Network/Service/keelscale/DNS";
const MACOS_CMD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// macOS host-networking implementation.
///
/// Tracks exactly what it installed so [`HostNet::teardown`] (and
/// rollback-on-partial-failure) reverses precisely that and nothing else.
pub(crate) struct MacOsHostNet {
    /// IPv4 route prefixes currently installed in the host FIB by this instance.
    installed_routes: Vec<Ipv4Net>,
    /// IPv6 route prefixes currently installed in the host FIB by this instance.
    installed_routes_v6: Vec<Ipv6Net>,
    /// Whether a `scutil` DNS dictionary key is currently installed.
    dns_set: bool,
    /// Whether macOS split-DNS intentionally handled a non-empty `match_domains` request (even
    /// when `effective_domains` became empty after CGNAT `in-addr.arpa` filtering) so
    /// `/etc/resolv.conf` fallback does not overwrite global DNS (`[M-05]`).
    dns_handled: bool,
    /// Interface name of the most recent apply (used for route teardown).
    if_name: String,
}

impl MacOsHostNet {
    /// Construct an empty instance that has installed nothing yet.
    pub(crate) fn new() -> Self {
        Self {
            installed_routes: Vec::new(),
            installed_routes_v6: Vec::new(),
            dns_set: false,
            dns_handled: false,
            if_name: String::new(),
        }
    }
}

/// Build the argv for adding `net` as a point-to-point route via `if_name`.
pub(crate) fn route_add_argv(if_name: &str, net: &Ipv4Net) -> Vec<String> {
    vec![
        "-n".to_owned(),
        "-q".to_owned(),
        "add".to_owned(),
        "-inet".to_owned(),
        net.to_string(),
        "-interface".to_owned(),
        if_name.to_owned(),
    ]
}

/// Build the argv for deleting the `net` point-to-point route via `if_name`.
pub(crate) fn route_del_argv(if_name: &str, net: &Ipv4Net) -> Vec<String> {
    vec![
        "-n".to_owned(),
        "-q".to_owned(),
        "delete".to_owned(),
        "-inet".to_owned(),
        net.to_string(),
        "-interface".to_owned(),
        if_name.to_owned(),
    ]
}

/// Build the argv for adding an IPv6 `net` point-to-point route via `if_name`.
pub(crate) fn route_add_argv_v6(if_name: &str, net: &Ipv6Net) -> Vec<String> {
    vec![
        "-n".to_owned(),
        "-q".to_owned(),
        "add".to_owned(),
        "-inet6".to_owned(),
        net.to_string(),
        "-interface".to_owned(),
        if_name.to_owned(),
    ]
}

/// Build the argv for deleting an IPv6 `net` point-to-point route via `if_name`.
pub(crate) fn route_del_argv_v6(if_name: &str, net: &Ipv6Net) -> Vec<String> {
    vec![
        "-n".to_owned(),
        "-q".to_owned(),
        "delete".to_owned(),
        "-inet6".to_owned(),
        net.to_string(),
        "-interface".to_owned(),
        if_name.to_owned(),
    ]
}

/// Validate and compute `(desired_v4, desired_v6)` for macOS `utun` host routing (`[H-11]`).
///
/// Fails closed if exit-node `/0` or split-default `/1` routes are requested, because macOS
/// lacks `SO_MARK` / multi-FIB underlay socket isolation (`IP_BOUND_IF` dynamic rebinding + `pf`
/// LAN/TunnelVision anti-leak anchors are not yet wired), so installing default routes on `utun`
/// would loop WireGuard/DERP/Control traffic back into `utun` and leave LAN/DHCP `/2..=/32` open.
pub(crate) fn plan_macos_routes(
    routes: &HostRoutes,
) -> Result<(Vec<Ipv4Net>, Vec<Ipv6Net>), HostNetError> {
    let local_v4: Vec<Ipv4Net> = routes.local_subnets.iter().map(|n| n.trunc()).collect();
    let local_v6: Vec<Ipv6Net> = routes.local_subnets_v6.iter().map(|n| n.trunc()).collect();

    let expanded_v4 = expand_routes(&routes.routed);
    let expanded_v6 = expand_routes_v6(&routes.routed_v6);

    let has_split_default_v4 = expanded_v4
        .iter()
        .any(|n| *n == IPV4_LOW_HALF || *n == IPV4_HIGH_HALF);
    let has_split_default_v6 = expanded_v6
        .iter()
        .any(|n| *n == IPV6_LOW_HALF || *n == IPV6_HIGH_HALF);
    if routes.exit_node_configured || has_split_default_v4 || has_split_default_v6 {
        return Err(HostNetError::Route(
            "macOS kernel utun exit-node client routing is not supported without physical-interface socket binding and pf anti-leak anchors (would cause underlay routing loop); run in userspace netstack mode (--tun=userspace-networking) instead"
                .to_owned(),
        ));
    }

    let out_v4 = expanded_v4
        .into_iter()
        .filter(|n| !local_v4.contains(n))
        .collect();
    let out_v6 = expanded_v6
        .into_iter()
        .filter(|n| !local_v6.contains(n))
        .collect();
    Ok((out_v4, out_v6))
}

/// Build the `scutil` script that installs the DNS dictionary.
///
/// `match_domains` originate from the untrusted control server and are
/// interpolated into a newline-delimited `scutil` interpreter script, so each is
/// validated as a strict DNS name first ([`valid_dns_name`]). A domain
/// containing a newline could otherwise inject an arbitrary `scutil` verb (e.g.
/// repoint the system global resolver) — this is the host-side anti-leak
/// chokepoint, so it fails closed (`Err(Dns)`) on any invalid domain rather than
/// feeding the interpreter attacker-shaped input. `nameservers` are
/// `Ipv4Addr`-typed and thus structurally safe.
///
/// # Panics
///
/// Callers must never invoke this with empty `nameservers`: an empty
/// nameserver set is a no-op at the [`HostNet::apply_dns`] layer (fail-closed —
/// never point the resolver at a dead server), so a script must never be built.
pub(crate) fn scutil_set_script(
    nameservers: &[Ipv4Addr],
    match_domains: &[String],
) -> Result<String, HostNetError> {
    debug_assert!(
        !nameservers.is_empty(),
        "scutil_set_script must not be called with empty nameservers"
    );
    let servers = nameservers
        .iter()
        .map(Ipv4Addr::to_string)
        .collect::<Vec<_>>()
        .join(" ");
    let mut script = String::new();
    script.push_str("open\n");
    script.push_str("d.init\n");
    script.push_str(&format!("d.add ServerAddresses * {servers}\n"));
    if !match_domains.is_empty() {
        let mut normalized = Vec::with_capacity(match_domains.len());
        for d in match_domains {
            if !valid_dns_name(d) {
                return Err(HostNetError::Dns(format!("invalid match domain: {d:?}")));
            }
            let clean = d.trim_end_matches('.').to_ascii_lowercase();
            if !clean.is_empty() && !normalized.contains(&clean) {
                normalized.push(clean);
            }
        }
        if !normalized.is_empty() {
            let domains = normalized.join(" ");
            script.push_str(&format!("d.add SupplementalMatchDomains * {domains}\n"));
        }
    }
    script.push_str(&format!("set {DNS_KEY}\n"));
    script.push_str("quit\n");
    Ok(script)
}

/// Build the `scutil` script that removes the DNS dictionary on teardown.
pub(crate) fn scutil_teardown_script() -> String {
    format!("open\nremove {DNS_KEY}\nquit\n")
}

fn wait_child_with_timeout(
    mut child: std::process::Child,
    label: &str,
    timeout: std::time::Duration,
) -> Result<std::process::ExitStatus, String> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) => {
                let now = std::time::Instant::now();
                if now >= deadline {
                    drop(child.kill());
                    drop(child.wait());
                    return Err(format!(
                        "{label} timed out after {}s",
                        timeout.as_secs().max(1)
                    ));
                }
                std::thread::sleep((deadline - now).min(std::time::Duration::from_millis(20)));
            }
            Err(e) => {
                drop(child.kill());
                drop(child.wait());
                return Err(format!("{label}: {e}"));
            }
        }
    }
}

/// Run `route(8)` with `argv`, returning `Err(Route)` on non-zero exit or timeout.
fn run_route(argv: &[String]) -> Result<(), HostNetError> {
    let label = format!("{ROUTE_BIN} {}", argv.join(" "));
    let child = Command::new(ROUTE_BIN)
        .env_clear()
        .env("PATH", "/sbin:/bin:/usr/sbin:/usr/bin")
        .args(argv)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let status =
        wait_child_with_timeout(child, &label, MACOS_CMD_TIMEOUT).map_err(HostNetError::Route)?;
    if status.success() {
        Ok(())
    } else {
        Err(HostNetError::Route(format!("{label} exited with {status}")))
    }
}

/// Best-effort `route delete`: ignore failures (used during rollback/converge).
fn run_route_ignore(argv: &[String]) {
    if let Err(e) = run_route(argv) {
        tracing::debug!(error = %e, "ignoring route delete failure");
    }
}

/// Feed `script` to `scutil` on stdin, mapping failures/timeouts to `Err(Dns)`.
fn run_scutil(script: &str) -> Result<(), HostNetError> {
    let mut child = Command::new(SCUTIL_BIN)
        .env_clear()
        .env("PATH", "/sbin:/bin:/usr/sbin:/usr/bin")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    if let Err(e) = child
        .stdin
        .take()
        .ok_or_else(|| std::io::Error::other("scutil stdin unavailable"))
        .and_then(|mut stdin| stdin.write_all(script.as_bytes()))
    {
        drop(child.kill());
        drop(child.wait());
        return Err(HostNetError::Dns(format!("write scutil stdin: {e}")));
    }
    let status =
        wait_child_with_timeout(child, SCUTIL_BIN, MACOS_CMD_TIMEOUT).map_err(HostNetError::Dns)?;
    if status.success() {
        Ok(())
    } else {
        Err(HostNetError::Dns(format!(
            "{SCUTIL_BIN} exited with {status}"
        )))
    }
}

impl MacOsHostNet {
    fn reconcile_routes_with<F>(
        &mut self,
        if_name: &str,
        desired: &[Ipv4Net],
        desired_v6: &[Ipv6Net],
        mut run: F,
    ) -> Result<(), HostNetError>
    where
        F: FnMut(&[String]) -> Result<(), HostNetError>,
    {
        let rm_if = if self.if_name.is_empty() {
            if_name.to_owned()
        } else {
            self.if_name.clone()
        };
        let same_if = rm_if == if_name;

        // Add newly desired prefixes FIRST; only delete obsolete prefixes once every add succeeds
        // so a partial `route add` failure rolls back cleanly without having torn down prior routes.
        let mut added_this_call: Vec<Ipv4Net> = Vec::new();
        for net in desired {
            if same_if && self.installed_routes.contains(net) {
                continue;
            }
            if let Err(e) = run(&route_add_argv(if_name, net)) {
                for done in added_this_call.iter().rev() {
                    drop(run(&route_del_argv(if_name, done)));
                }
                return Err(e);
            }
            added_this_call.push(*net);
        }

        let mut added_v6_this_call: Vec<Ipv6Net> = Vec::new();
        for net6 in desired_v6 {
            if same_if && self.installed_routes_v6.contains(net6) {
                continue;
            }
            if let Err(e) = run(&route_add_argv_v6(if_name, net6)) {
                for done6 in added_v6_this_call.iter().rev() {
                    drop(run(&route_del_argv_v6(if_name, done6)));
                }
                for done in added_this_call.iter().rev() {
                    drop(run(&route_del_argv(if_name, done)));
                }
                return Err(e);
            }
            added_v6_this_call.push(*net6);
        }

        for net in &self.installed_routes {
            if !(same_if && desired.contains(net)) {
                drop(run(&route_del_argv(&rm_if, net)));
            }
        }
        for net6 in &self.installed_routes_v6 {
            if !(same_if && desired_v6.contains(net6)) {
                drop(run(&route_del_argv_v6(&rm_if, net6)));
            }
        }

        self.installed_routes = desired.to_vec();
        self.installed_routes_v6 = desired_v6.to_vec();
        self.if_name = if_name.to_owned();
        Ok(())
    }
}

impl HostNet for MacOsHostNet {
    fn apply_routes(&mut self, routes: &HostRoutes) -> Result<(), HostNetError> {
        if !valid_if_name(&routes.if_name) {
            return Err(HostNetError::Route(format!(
                "invalid interface name: {:?}",
                routes.if_name
            )));
        }
        // The device is built once per actor and never rebuilt, so the interface
        // name is stable across applies. Teardown deletes `installed_routes` on
        // the stored `if_name`; if that ever changed mid-life the kept set would
        // be torn down on the wrong interface. Pin the invariant.
        debug_assert!(
            self.if_name.is_empty() || self.if_name == routes.if_name,
            "apply_routes if_name changed across applies: {} -> {}",
            self.if_name,
            routes.if_name
        );

        let (desired, desired_v6) = plan_macos_routes(routes)?;
        self.reconcile_routes_with(&routes.if_name, &desired, &desired_v6, run_route)
    }

    fn apply_dns(&mut self, dns: &HostDns) -> Result<(), HostNetError> {
        let has_other_cgnat = if dns.nameservers.is_empty() || dns.match_domains.is_empty() {
            false
        } else {
            crate::has_cgnat_interface(&dns.if_name).unwrap_or(true)
        };
        let effective_domains: Vec<String> = dns
            .match_domains
            .iter()
            .filter(|d| {
                !crate::is_forbidden_broad_reverse_domain(d)
                    && (!has_other_cgnat || !crate::is_cgnat_overlapping_rev_arpa_domain(d))
            })
            .cloned()
            .collect();
        // Never point the resolver at a dead server, and never install a GLOBAL/primary resolver
        // when `match_domains` is empty UNLESS `exit_global_dns` explicitly asked for global DNS
        // capture (`[H-11]`).
        if dns.nameservers.is_empty() || (!dns.exit_global_dns && effective_domains.is_empty()) {
            if effective_domains.is_empty() && !dns.nameservers.is_empty() {
                tracing::debug!(
                    "macOS host DNS: no match domains to scope to; not installing a resolver (avoiding \
                     global capture, Go manager_darwin parity)"
                );
            }
            if self.dns_set {
                run_scutil(&scutil_teardown_script())?;
                self.dns_set = false;
            }
            self.dns_handled = !dns.nameservers.is_empty() && !dns.match_domains.is_empty();
            return Ok(());
        }
        let domains_for_scutil: &[String] = if dns.exit_global_dns {
            &[]
        } else {
            &effective_domains
        };
        let script = scutil_set_script(&dns.nameservers, domains_for_scutil)?;
        run_scutil(&script)?;
        self.dns_set = true;
        self.dns_handled = true;
        Ok(())
    }

    fn dns_backend_active(&self) -> bool {
        self.dns_set || self.dns_handled
    }

    fn teardown(&mut self) {
        self.dns_handled = false;
        // Revert OS split-DNS BEFORE removing `100.100.100.100/32` and peer routes so
        // `mDNSResponder` never sends tailnet DNS queries onto the underlay default route.
        if self.dns_set {
            match run_scutil(&scutil_teardown_script()) {
                Ok(()) => self.dns_set = false,
                Err(e) => tracing::debug!(error = %e, "ignoring scutil DNS teardown failure"),
            }
        }

        for net in &self.installed_routes {
            run_route_ignore(&route_del_argv(&self.if_name, net));
        }
        self.installed_routes.clear();
        for net6 in &self.installed_routes_v6 {
            run_route_ignore(&route_del_argv_v6(&self.if_name, net6));
        }
        self.installed_routes_v6.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_add_argv_exact() {
        let net: Ipv4Net = "100.64.0.0/10".parse().unwrap();
        assert_eq!(
            route_add_argv("utun9", &net),
            vec![
                "-n",
                "-q",
                "add",
                "-inet",
                "100.64.0.0/10",
                "-interface",
                "utun9"
            ]
        );
    }

    #[test]
    fn route_del_argv_exact() {
        let net: Ipv4Net = "100.64.0.0/10".parse().unwrap();
        assert_eq!(
            route_del_argv("utun9", &net),
            vec![
                "-n",
                "-q",
                "delete",
                "-inet",
                "100.64.0.0/10",
                "-interface",
                "utun9"
            ]
        );
    }

    #[test]
    fn route_argv_default_exit_route() {
        let net: Ipv4Net = "0.0.0.0/0".parse().unwrap();
        let argv = route_add_argv("utun9", &net);
        assert_eq!(argv[3], "-inet");
        assert_eq!(argv[4], "0.0.0.0/0");
        // IPv4 only: the family arg is always plain `-inet`, exactly once — never a v6 family.
        // (Asserted positively so this defensive test carries no v6 literal that would trip the
        // IPv4-only checks guard scanning ts_host_net/src/.)
        assert_eq!(argv.iter().filter(|a| a.as_str() == "-inet").count(), 1);
    }

    #[test]
    fn scutil_set_script_with_match_domains() {
        let script = scutil_set_script(
            &[Ipv4Addr::new(100, 100, 100, 100)],
            &["ts.net".to_owned(), "example.com".to_owned()],
        )
        .unwrap();
        assert_eq!(
            script,
            "open\n\
             d.init\n\
             d.add ServerAddresses * 100.100.100.100\n\
             d.add SupplementalMatchDomains * ts.net example.com\n\
             set State:/Network/Service/keelscale/DNS\n\
             quit\n"
        );
    }

    /// The script `scutil_set_script` produces with NO match domains is a `ServerAddresses`-only
    /// dict — which macOS configd treats as the PRIMARY/GLOBAL resolver (it captures all host DNS).
    /// `scutil_set_script` still produces it (it is a pure builder), but `apply_dns` now refuses to
    /// CALL it with empty match domains (see `apply_dns_skips_when_no_match_domains`), so this global
    /// shape is never installed in production. The test pins the shape so the hazard is documented
    /// and a future caller that bypasses the guard is reminded what it would emit.
    #[test]
    fn scutil_set_script_no_match_domains_omits_line() {
        let script = scutil_set_script(
            &[Ipv4Addr::new(100, 100, 100, 100), Ipv4Addr::new(8, 8, 8, 8)],
            &[],
        )
        .unwrap();
        assert_eq!(
            script,
            "open\n\
             d.init\n\
             d.add ServerAddresses * 100.100.100.100 8.8.8.8\n\
             set State:/Network/Service/keelscale/DNS\n\
             quit\n"
        );
        assert!(!script.contains("SupplementalMatchDomains"));
    }

    /// `apply_dns` must NOT install a resolver when there are no match domains: a `ServerAddresses`-
    /// only dict would be the global/primary resolver (all host DNS captured), so with nothing to
    /// scope to we install nothing (Go `manager_darwin.go` writes zero resolver files). This is the
    /// host-side anti-leak invariant — the MagicDNS resolver is split-DNS only. We assert the
    /// early-return: `dns_set` stays false and no `scutil` is run (the call returns `Ok` without
    /// touching the system). With nameservers present but match domains empty, `apply_dns` returns
    /// `Ok(())` and leaves `dns_set == false`.
    #[test]
    fn apply_dns_skips_when_no_match_domains() {
        let dns = HostDns {
            if_name: "utun9".to_owned(),
            nameservers: vec![Ipv4Addr::new(100, 100, 100, 100)],
            match_domains: vec![], // nothing to scope to
            ..Default::default()
        };
        let mut host = MacOsHostNet::new();
        host.apply_dns(&dns)
            .expect("empty match domains is a clean no-op, not an error");
        assert!(
            !host.dns_set,
            "no resolver installed when there is nothing to scope to (no global capture)"
        );
    }

    #[test]
    fn scutil_teardown_script_exact() {
        assert_eq!(
            scutil_teardown_script(),
            "open\nremove State:/Network/Service/keelscale/DNS\nquit\n"
        );
    }

    #[test]
    fn scutil_set_script_rejects_injection_via_match_domain() {
        // A newline in a control-supplied domain would otherwise inject a fresh
        // scutil verb (e.g. repoint the global resolver). It must fail closed.
        let evil = "x\nd.add ServerAddresses * 6.6.6.6\nset State:/Network/Global/DNS";
        let err = scutil_set_script(&[Ipv4Addr::new(100, 100, 100, 100)], &[evil.to_owned()]);
        assert!(matches!(err, Err(HostNetError::Dns(_))));
    }

    #[test]
    fn empty_nameservers_never_builds_script() {
        // apply_dns short-circuits to Ok before constructing any script. Mirror
        // that invariant: callers must not reach scutil_set_script with empty
        // nameservers. We assert the guard precondition holds here so the build
        // path is never exercised with an empty set.
        let dns = HostDns {
            if_name: "utun9".to_owned(),
            nameservers: vec![],
            match_domains: vec!["ts.net".to_owned()],
            ..Default::default()
        };
        let mut net = MacOsHostNet::new();
        assert!(net.apply_dns(&dns).is_ok());
        assert!(!net.dns_set, "no DNS key should be installed on no-op");
    }

    #[test]
    fn h11_macos_tun_rejects_exit_node_default_routes_fail_closed() {
        let mut exit_cfg = HostRoutes {
            if_name: "utun9".to_owned(),
            exit_node_configured: true,
            ..Default::default()
        };
        assert!(
            plan_macos_routes(&exit_cfg).is_err(),
            "macOS utun must fail closed on exit_node_configured to prevent underlay routing loop"
        );
        exit_cfg.exit_node_configured = false;
        exit_cfg.routed = vec!["0.0.0.0/0".parse().unwrap()];
        assert!(
            plan_macos_routes(&exit_cfg).is_err(),
            "macOS utun must fail closed on /0 default route"
        );

        // Ordinary subnet + CGNAT routes succeed and filter local_subnets collisions.
        let subnet_cfg = HostRoutes {
            if_name: "utun9".to_owned(),
            routed: vec![
                "100.64.0.0/10".parse().unwrap(),
                "192.168.50.0/24".parse().unwrap(),
            ],
            local_subnets: vec!["192.168.50.0/24".parse().unwrap()],
            ..Default::default()
        };
        let (v4, v6) = plan_macos_routes(&subnet_cfg).unwrap();
        assert_eq!(v4, vec!["100.64.0.0/10".parse().unwrap()]);
        assert!(v6.is_empty());
    }

    #[test]
    fn m24_macos_dns_backend_active_and_add_before_delete_rollback() {
        let mut net = MacOsHostNet::new();
        assert!(
            !net.dns_backend_active(),
            "macOS dns_backend_active must reflect self.dns_set"
        );

        let r1: Ipv4Net = "100.64.0.0/10".parse().unwrap();
        let r2: Ipv4Net = "10.10.0.0/16".parse().unwrap();
        let r3: Ipv4Net = "10.20.0.0/16".parse().unwrap();
        net.reconcile_routes_with("utun9", &[r1, r2], &[], |_| Ok(()))
            .unwrap();

        let mut log = Vec::new();
        let err = net.reconcile_routes_with("utun9", &[r1, r3], &[], |argv| {
            log.push(argv.join(" "));
            if argv[2] == "add" && argv[4] == "10.20.0.0/16" {
                return Err(HostNetError::Route("add failed".to_owned()));
            }
            Ok(())
        });
        assert!(err.is_err());
        assert_eq!(log, vec!["-n -q add -inet 10.20.0.0/16 -interface utun9"]);
        assert_eq!(net.installed_routes, vec![r1, r2]);

        let script = scutil_set_script(
            &[Ipv4Addr::new(100, 100, 100, 100)],
            &["TS.NET.".to_owned(), "ts.net".to_owned()],
        )
        .unwrap();
        assert!(script.contains("d.add SupplementalMatchDomains * ts.net\n"));
    }
}
