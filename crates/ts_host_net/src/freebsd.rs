//! FreeBSD implementation of [`HostNet`] (FreeBSD 13/14/15, OPNsense, pfSense).
//!
//! Reconciles IPv4/IPv6 addresses on the cloned `tun` interface via `/sbin/ifconfig`, programs
//! point-to-point FIB routes via `/sbin/route`, and integrates with FreeBSD's base `openresolv`
//! (`/sbin/resolvconf -a/-d`) when enabled while reporting [`HostNet::dns_backend_active`]
//! truthfully so daemon `/etc/resolv.conf` backup/restore handles `resolvconf=NO` / appliance hosts.
//!
//! All argv and stdin script builders are pure and compiled unconditionally so unit tests execute
//! on every CI platform (Linux, macOS, FreeBSD).

#![cfg_attr(not(target_os = "freebsd"), allow(dead_code))]

use core::net::{Ipv4Addr, Ipv6Addr};
use std::{
    io::Write as _,
    path::Path,
    process::{Command, Stdio},
};

use ipnet::{Ipv4Net, Ipv6Net};

use crate::{
    HostDns, HostNet, HostNetError, HostRoutes, expand_routes, expand_routes_v6,
    is_cgnat_rev_arpa_domain, valid_dns_name, valid_if_name,
};

const IFCONFIG_BIN: &str = "/sbin/ifconfig";
const ROUTE_BIN: &str = "/sbin/route";
const RESOLVCONF_BIN: &str = "/sbin/resolvconf";
const RESOLVCONF_CONF: &str = "/etc/resolvconf.conf";

/// FreeBSD host-networking state machine.
///
/// Tracks every address, FIB route, and `openresolv` registration installed by this instance so
/// rollback-on-partial-failure and [`HostNet::teardown`] reverse only what we own.
pub(crate) struct FreeBsdHostNet {
    installed_self_v4: Option<Ipv4Net>,
    installed_self_v6: Option<Ipv6Net>,
    installed_routes_v4: Vec<Ipv4Net>,
    installed_routes_v6: Vec<Ipv6Net>,
    resolvconf_if: Option<String>,
    if_name: String,
}

impl FreeBsdHostNet {
    pub(crate) fn new() -> Self {
        Self {
            installed_self_v4: None,
            installed_self_v6: None,
            installed_routes_v4: Vec::new(),
            installed_routes_v6: Vec::new(),
            resolvconf_if: None,
            if_name: String::new(),
        }
    }
}

/// Build `/sbin/ifconfig` argv configuring IPv4 point-to-point self address and bringing link up.
pub(crate) fn ifconfig_v4_set_argv(if_name: &str, self_v4: &Ipv4Net) -> Vec<String> {
    let addr = self_v4.addr().to_string();
    vec![
        if_name.to_owned(),
        "inet".to_owned(),
        addr.clone(),
        addr,
        "netmask".to_owned(),
        self_v4.netmask().to_string(),
        "up".to_owned(),
    ]
}

/// Build `/sbin/ifconfig` argv removing a superseded IPv4 alias on `if_name`.
pub(crate) fn ifconfig_v4_del_argv(if_name: &str, addr: Ipv4Addr) -> Vec<String> {
    vec![
        if_name.to_owned(),
        "inet".to_owned(),
        addr.to_string(),
        "-alias".to_owned(),
    ]
}

/// Build `/sbin/ifconfig` argv configuring an IPv6 overlay address on `if_name`.
pub(crate) fn ifconfig_v6_set_argv(if_name: &str, self_v6: &Ipv6Net) -> Vec<String> {
    vec![
        if_name.to_owned(),
        "inet6".to_owned(),
        self_v6.addr().to_string(),
        "prefixlen".to_owned(),
        self_v6.prefix_len().to_string(),
        "alias".to_owned(),
    ]
}

/// Build `/sbin/ifconfig` argv removing a superseded IPv6 overlay address on `if_name`.
pub(crate) fn ifconfig_v6_del_argv(if_name: &str, addr: Ipv6Addr) -> Vec<String> {
    vec![
        if_name.to_owned(),
        "inet6".to_owned(),
        addr.to_string(),
        "-alias".to_owned(),
    ]
}

/// Build `/sbin/ifconfig` argv destroying a cloned tunnel interface (`keel cleanup-net`).
pub(crate) fn ifconfig_destroy_argv(if_name: &str) -> Vec<String> {
    vec![if_name.to_owned(), "destroy".to_owned()]
}

/// Build `/sbin/route` argv adding (`"add"`), changing (`"change"`), or deleting (`"delete"`) an
/// IPv4 prefix routed into `if_name`.
pub(crate) fn route_v4_argv(verb: &str, if_name: &str, net: &Ipv4Net) -> Vec<String> {
    vec![
        "-n".to_owned(),
        "-q".to_owned(),
        verb.to_owned(),
        "-inet".to_owned(),
        net.to_string(),
        "-interface".to_owned(),
        if_name.to_owned(),
    ]
}

/// Build `/sbin/route` argv adding (`"add"`), changing (`"change"`), or deleting (`"delete"`) an
/// IPv6 prefix routed into `if_name`.
pub(crate) fn route_v6_argv(verb: &str, if_name: &str, net: &Ipv6Net) -> Vec<String> {
    vec![
        "-n".to_owned(),
        "-q".to_owned(),
        verb.to_owned(),
        "-inet6".to_owned(),
        net.to_string(),
        "-interface".to_owned(),
        if_name.to_owned(),
    ]
}

/// Build `/sbin/resolvconf` argv registering (`exclusive == true` adds `-x` for active exit-node
/// global DNS capture) `if_name`'s `resolv.conf` fragment.
pub(crate) fn resolvconf_add_argv(if_name: &str, exclusive: bool) -> Vec<String> {
    let mut argv = Vec::with_capacity(3);
    if exclusive {
        argv.push("-x".to_owned());
    }
    argv.push("-a".to_owned());
    argv.push(if_name.to_owned());
    argv
}

/// Build `/sbin/resolvconf` argv deleting `if_name`'s `resolv.conf` fragment.
pub(crate) fn resolvconf_del_argv(if_name: &str) -> Vec<String> {
    vec!["-d".to_owned(), if_name.to_owned(), "-f".to_owned()]
}

/// Whether `/etc/resolvconf.conf` explicitly disables `openresolv` (`resolvconf=NO` / `false` / `0`).
pub(crate) fn resolvconf_disabled_in_config(contents: &str) -> bool {
    for raw_line in contents.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        if k.trim() == "resolvconf" {
            let val = v.trim().trim_matches('"').trim_matches('\'');
            if matches!(
                val.to_ascii_lowercase().as_str(),
                "no" | "false" | "0" | "off"
            ) {
                return true;
            }
        }
    }
    false
}

/// Build the `resolv.conf(5)` payload piped to `/sbin/resolvconf -a <if_name>`.
///
/// Rejects any invalid domain via [`valid_dns_name`] fail-closed so control-pushed domain names
/// can never inject arbitrary `resolv.conf` directives via newlines or whitespace.
pub(crate) fn resolvconf_stdin(
    nameservers: &[Ipv4Addr],
    search_domains: &[String],
) -> Result<String, HostNetError> {
    if nameservers.is_empty() {
        return Err(HostNetError::Dns(
            "refusing to build resolvconf fragment with empty nameservers".to_owned(),
        ));
    }
    let mut clean_domains = Vec::with_capacity(search_domains.len());
    for dom in search_domains {
        if !valid_dns_name(dom) {
            return Err(HostNetError::Dns(format!(
                "invalid DNS search domain: {dom:?}"
            )));
        }
        let trimmed = dom.trim_end_matches('.');
        if !trimmed.is_empty() && !clean_domains.iter().any(|d: &String| d == trimmed) {
            clean_domains.push(trimmed.to_owned());
        }
    }

    let mut out = String::from("# Generated by keelscaled\n");
    if !clean_domains.is_empty() {
        out.push_str("search ");
        out.push_str(&clean_domains.join(" "));
        out.push('\n');
    }
    for ns in nameservers {
        out.push_str(&format!("nameserver {ns}\n"));
    }
    Ok(out)
}

fn run_cmd(bin: &str, argv: &[String]) -> Result<(), String> {
    let status = Command::new(bin)
        .args(argv)
        .status()
        .map_err(|e| format!("{bin} {}: {e}", argv.join(" ")))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{bin} {} exited with {status}", argv.join(" ")))
    }
}

fn run_ifconfig(argv: &[String]) -> Result<(), HostNetError> {
    run_cmd(IFCONFIG_BIN, argv).map_err(HostNetError::Route)
}

fn run_ifconfig_ignore(argv: &[String]) {
    if let Err(e) = run_ifconfig(argv) {
        tracing::debug!(error = %e, "ignoring FreeBSD ifconfig cleanup failure");
    }
}

fn run_route_add_or_change_v4(if_name: &str, net: &Ipv4Net) -> Result<(), HostNetError> {
    let add = route_v4_argv("add", if_name, net);
    if run_cmd(ROUTE_BIN, &add).is_ok() {
        return Ok(());
    }
    let change = route_v4_argv("change", if_name, net);
    run_cmd(ROUTE_BIN, &change).map_err(HostNetError::Route)
}

fn run_route_add_or_change_v6(if_name: &str, net: &Ipv6Net) -> Result<(), HostNetError> {
    let add = route_v6_argv("add", if_name, net);
    if run_cmd(ROUTE_BIN, &add).is_ok() {
        return Ok(());
    }
    let change = route_v6_argv("change", if_name, net);
    run_cmd(ROUTE_BIN, &change).map_err(HostNetError::Route)
}

fn run_route_del_v4_ignore(if_name: &str, net: &Ipv4Net) {
    if let Err(e) = run_cmd(ROUTE_BIN, &route_v4_argv("delete", if_name, net)) {
        tracing::debug!(error = %e, "ignoring FreeBSD IPv4 route delete failure");
    }
}

fn run_route_del_v6_ignore(if_name: &str, net: &Ipv6Net) {
    if let Err(e) = run_cmd(ROUTE_BIN, &route_v6_argv("delete", if_name, net)) {
        tracing::debug!(error = %e, "ignoring FreeBSD IPv6 route delete failure");
    }
}

fn resolvconf_available() -> bool {
    if !Path::new(RESOLVCONF_BIN).is_file() {
        return false;
    }
    // OPNsense / pfSense manage DNS via `unbound` / `dnsmasq` without `openresolv` even if
    // `/sbin/resolvconf` exists on the base image; also honor `resolvconf=NO` in `/etc/resolvconf.conf`.
    if Path::new("/usr/local/sbin/configctl").is_file() || Path::new("/etc/pf.os").is_file() {
        if let Ok(cfg) = std::fs::read_to_string(RESOLVCONF_CONF)
            && resolvconf_disabled_in_config(&cfg)
        {
            return false;
        }
        if Path::new("/conf/config.xml").is_file() {
            return false;
        }
    }
    if let Ok(cfg) = std::fs::read_to_string(RESOLVCONF_CONF)
        && resolvconf_disabled_in_config(&cfg)
    {
        return false;
    }
    true
}

fn run_resolvconf_add(if_name: &str, exclusive: bool, payload: &str) -> Result<(), HostNetError> {
    let argv = resolvconf_add_argv(if_name, exclusive);
    let mut child = Command::new(RESOLVCONF_BIN)
        .args(&argv)
        .stdin(Stdio::piped())
        .spawn()
        .map_err(|e| HostNetError::Dns(format!("{RESOLVCONF_BIN} {}: {e}", argv.join(" "))))?;
    child
        .stdin
        .take()
        .ok_or_else(|| HostNetError::Dns("resolvconf stdin unavailable".to_owned()))?
        .write_all(payload.as_bytes())
        .map_err(|e| HostNetError::Dns(format!("write resolvconf stdin: {e}")))?;
    let status = child
        .wait()
        .map_err(|e| HostNetError::Dns(format!("wait resolvconf: {e}")))?;
    if status.success() {
        Ok(())
    } else {
        Err(HostNetError::Dns(format!(
            "{RESOLVCONF_BIN} {} exited with {status}",
            argv.join(" ")
        )))
    }
}

fn run_resolvconf_del_ignore(if_name: &str) {
    let argv = resolvconf_del_argv(if_name);
    if let Err(e) = run_cmd(RESOLVCONF_BIN, &argv) {
        tracing::debug!(error = %e, "ignoring FreeBSD resolvconf delete failure");
    }
}

/// Best-effort crash recovery for `keel cleanup-net` on FreeBSD: remove any stale `openresolv`
/// fragment and destroy the orphaned `if_tun` clone (caller already validated `valid_tun_cleanup_name`).
pub(crate) fn cleanup_crash_net(if_name: &str) -> Result<(), HostNetError> {
    if Path::new(RESOLVCONF_BIN).is_file() {
        run_resolvconf_del_ignore(if_name);
    }
    if Path::new(IFCONFIG_BIN).is_file() {
        run_ifconfig_ignore(&ifconfig_destroy_argv(if_name));
    }
    Ok(())
}

impl HostNet for FreeBsdHostNet {
    fn apply_routes(&mut self, routes: &HostRoutes) -> Result<(), HostNetError> {
        if !valid_if_name(&routes.if_name) {
            return Err(HostNetError::Route(format!(
                "invalid interface name: {:?}",
                routes.if_name
            )));
        }
        debug_assert!(
            self.if_name.is_empty() || self.if_name == routes.if_name,
            "apply_routes if_name changed across applies: {} -> {}",
            self.if_name,
            routes.if_name
        );

        let prev_self_v4 = self.installed_self_v4;
        if !routes.self_v4.addr().is_unspecified() && prev_self_v4 != Some(routes.self_v4) {
            run_ifconfig(&ifconfig_v4_set_argv(&routes.if_name, &routes.self_v4))?;
            if let Some(old_v4) = prev_self_v4
                && old_v4.addr() != routes.self_v4.addr()
            {
                run_ifconfig_ignore(&ifconfig_v4_del_argv(&routes.if_name, old_v4.addr()));
            }
            self.installed_self_v4 = Some(routes.self_v4);
        }

        let prev_self_v6 = self.installed_self_v6;
        if prev_self_v6 != routes.self_v6 {
            if let Some(new_v6) = routes.self_v6 {
                run_ifconfig(&ifconfig_v6_set_argv(&routes.if_name, &new_v6))?;
            }
            if let Some(old_v6) = prev_self_v6
                && Some(old_v6.addr()) != routes.self_v6.map(|n| n.addr())
            {
                run_ifconfig_ignore(&ifconfig_v6_del_argv(&routes.if_name, old_v6.addr()));
            }
            self.installed_self_v6 = routes.self_v6;
        }

        let desired_v4 = expand_routes(&routes.routed);
        let desired_v6 = expand_routes_v6(&routes.routed_v6);

        let rm_if = if self.if_name.is_empty() {
            &routes.if_name
        } else {
            &self.if_name
        };
        for net in &self.installed_routes_v4 {
            if !desired_v4.contains(net) {
                run_route_del_v4_ignore(rm_if, net);
            }
        }
        for net in &self.installed_routes_v6 {
            if !desired_v6.contains(net) {
                run_route_del_v6_ignore(rm_if, net);
            }
        }

        let mut kept_v4: Vec<Ipv4Net> = self
            .installed_routes_v4
            .iter()
            .copied()
            .filter(|n| desired_v4.contains(n))
            .collect();
        let mut kept_v6: Vec<Ipv6Net> = self
            .installed_routes_v6
            .iter()
            .copied()
            .filter(|n| desired_v6.contains(n))
            .collect();

        let mut added_v4: Vec<Ipv4Net> = Vec::new();
        for net in &desired_v4 {
            if kept_v4.contains(net) {
                continue;
            }
            if let Err(e) = run_route_add_or_change_v4(&routes.if_name, net) {
                for done in &added_v4 {
                    run_route_del_v4_ignore(&routes.if_name, done);
                }
                self.installed_routes_v4 = kept_v4;
                self.installed_routes_v6 = kept_v6;
                self.if_name.clone_from(&routes.if_name);
                return Err(e);
            }
            added_v4.push(*net);
        }

        let mut added_v6: Vec<Ipv6Net> = Vec::new();
        for net in &desired_v6 {
            if kept_v6.contains(net) {
                continue;
            }
            if let Err(e) = run_route_add_or_change_v6(&routes.if_name, net) {
                for done6 in &added_v6 {
                    run_route_del_v6_ignore(&routes.if_name, done6);
                }
                for done4 in &added_v4 {
                    run_route_del_v4_ignore(&routes.if_name, done4);
                }
                self.installed_routes_v4 = kept_v4;
                self.installed_routes_v6 = kept_v6;
                self.if_name.clone_from(&routes.if_name);
                return Err(e);
            }
            added_v6.push(*net);
        }

        kept_v4.extend(added_v4);
        kept_v6.extend(added_v6);
        self.installed_routes_v4 = kept_v4;
        self.installed_routes_v6 = kept_v6;
        self.if_name.clone_from(&routes.if_name);
        Ok(())
    }

    fn apply_dns(&mut self, dns: &HostDns) -> Result<(), HostNetError> {
        if !dns.if_name.is_empty() && !valid_if_name(&dns.if_name) {
            return Err(HostNetError::Dns(format!(
                "invalid DNS interface name: {:?}",
                dns.if_name
            )));
        }

        let search_domains: Vec<String> = dns
            .match_domains
            .iter()
            .filter(|d| {
                !is_cgnat_rev_arpa_domain(d) && !dns.route_only_domains.iter().any(|ro| ro == *d)
            })
            .cloned()
            .collect();

        let wants_dns =
            !dns.nameservers.is_empty() && (dns.exit_global_dns || !dns.match_domains.is_empty());

        if !wants_dns {
            if let Some(prev_if) = self.resolvconf_if.take() {
                run_resolvconf_del_ignore(&prev_if);
            }
            return Ok(());
        }

        // Validate every domain fail-closed even when `openresolv` is inactive so malformed input
        // never passes unnoticed.
        for d in &dns.match_domains {
            if !valid_dns_name(d) {
                return Err(HostNetError::Dns(format!("invalid match domain: {d:?}")));
            }
        }
        let payload = resolvconf_stdin(&dns.nameservers, &search_domains)?;

        if !resolvconf_available() {
            if let Some(prev_if) = self.resolvconf_if.take() {
                run_resolvconf_del_ignore(&prev_if);
            }
            tracing::debug!(
                "FreeBSD openresolv unavailable or disabled; deferring to /etc/resolv.conf manager"
            );
            return Ok(());
        }

        if let Some(prev_if) = self.resolvconf_if.as_deref()
            && prev_if != dns.if_name
        {
            run_resolvconf_del_ignore(prev_if);
            self.resolvconf_if = None;
        }

        run_resolvconf_add(&dns.if_name, dns.exit_global_dns, &payload)?;
        self.resolvconf_if = Some(dns.if_name.clone());
        Ok(())
    }

    fn active_self_v4s(&self) -> Vec<Ipv4Addr> {
        match self.installed_self_v4 {
            Some(v4) if !v4.addr().is_unspecified() => vec![v4.addr()],
            _ => Vec::new(),
        }
    }

    fn dns_backend_active(&self) -> bool {
        self.resolvconf_if.is_some()
    }

    fn teardown(&mut self) {
        if let Some(prev_if) = self.resolvconf_if.take() {
            run_resolvconf_del_ignore(&prev_if);
        }
        for net in &self.installed_routes_v6 {
            run_route_del_v6_ignore(&self.if_name, net);
        }
        self.installed_routes_v6.clear();
        for net in &self.installed_routes_v4 {
            run_route_del_v4_ignore(&self.if_name, net);
        }
        self.installed_routes_v4.clear();
        self.installed_self_v4 = None;
        self.installed_self_v6 = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ifconfig_argvs_match_freebsd_syntax() {
        let v4: Ipv4Net = "100.64.0.7/32".parse().unwrap();
        assert_eq!(
            ifconfig_v4_set_argv("keel0", &v4),
            vec![
                "keel0",
                "inet",
                "100.64.0.7",
                "100.64.0.7",
                "netmask",
                "255.255.255.255",
                "up",
            ]
        );
        assert_eq!(
            ifconfig_v4_del_argv("keel0", Ipv4Addr::new(100, 64, 0, 7)),
            vec!["keel0", "inet", "100.64.0.7", "-alias"]
        );

        let v6: Ipv6Net = "fd7a:115c:a1e0::7/128".parse().unwrap();
        assert_eq!(
            ifconfig_v6_set_argv("keel0", &v6),
            vec![
                "keel0",
                "inet6",
                "fd7a:115c:a1e0::7",
                "prefixlen",
                "128",
                "alias",
            ]
        );
        assert_eq!(
            ifconfig_v6_del_argv("keel0", v6.addr()),
            vec!["keel0", "inet6", "fd7a:115c:a1e0::7", "-alias"]
        );
        assert_eq!(ifconfig_destroy_argv("keel0"), vec!["keel0", "destroy"]);
    }

    #[test]
    fn route_v4_and_v6_argvs_match_freebsd_syntax() {
        let v4: Ipv4Net = "100.64.0.0/10".parse().unwrap();
        assert_eq!(
            route_v4_argv("add", "keel0", &v4),
            vec![
                "-n",
                "-q",
                "add",
                "-inet",
                "100.64.0.0/10",
                "-interface",
                "keel0"
            ]
        );
        assert_eq!(
            route_v4_argv("change", "keel0", &v4),
            vec![
                "-n",
                "-q",
                "change",
                "-inet",
                "100.64.0.0/10",
                "-interface",
                "keel0"
            ]
        );
        assert_eq!(
            route_v4_argv("delete", "keel0", &v4),
            vec![
                "-n",
                "-q",
                "delete",
                "-inet",
                "100.64.0.0/10",
                "-interface",
                "keel0"
            ]
        );

        let v6: Ipv6Net = "fd7a:115c:a1e0::/48".parse().unwrap();
        assert_eq!(
            route_v6_argv("add", "keel0", &v6),
            vec![
                "-n",
                "-q",
                "add",
                "-inet6",
                "fd7a:115c:a1e0::/48",
                "-interface",
                "keel0"
            ]
        );
    }

    #[test]
    fn resolvconf_builders_validate_domains_and_exclusive_flag() {
        assert_eq!(resolvconf_add_argv("keel0", false), vec!["-a", "keel0"]);
        assert_eq!(
            resolvconf_add_argv("keel0", true),
            vec!["-x", "-a", "keel0"]
        );
        assert_eq!(resolvconf_del_argv("keel0"), vec!["-d", "keel0", "-f"]);

        let body = resolvconf_stdin(
            &[Ipv4Addr::new(100, 100, 100, 100)],
            &["tailnet.ts.net.".to_owned(), "corp.example.com".to_owned()],
        )
        .unwrap();
        assert_eq!(
            body,
            "# Generated by keelscaled\n\
             search tailnet.ts.net corp.example.com\n\
             nameserver 100.100.100.100\n"
        );

        let evil = "ts.net\nnameserver 6.6.6.6".to_owned();
        assert!(matches!(
            resolvconf_stdin(&[Ipv4Addr::new(100, 100, 100, 100)], &[evil]),
            Err(HostNetError::Dns(_))
        ));
    }

    #[test]
    fn resolvconf_config_parser_detects_disabled_knob() {
        assert!(resolvconf_disabled_in_config(
            "# FreeBSD jail\nresolvconf=\"NO\"\n"
        ));
        assert!(resolvconf_disabled_in_config("resolvconf=false # comment"));
        assert!(!resolvconf_disabled_in_config(
            "# resolvconf=NO\nname_servers=127.0.0.1\n"
        ));
        assert!(!resolvconf_disabled_in_config("resolvconf=\"YES\"\n"));
    }

    #[test]
    fn apply_dns_noop_on_empty_nameservers_or_domains_without_exit() {
        let mut host = FreeBsdHostNet::new();
        let no_domains = HostDns {
            if_name: "keel0".to_owned(),
            nameservers: vec![Ipv4Addr::new(100, 100, 100, 100)],
            match_domains: vec![],
            exit_global_dns: false,
            ..Default::default()
        };
        host.apply_dns(&no_domains).unwrap();
        assert!(!host.dns_backend_active());

        let bad_if = HostDns {
            if_name: "-bad".to_owned(),
            nameservers: vec![Ipv4Addr::new(100, 100, 100, 100)],
            match_domains: vec!["ts.net".to_owned()],
            ..Default::default()
        };
        assert!(host.apply_dns(&bad_if).is_err());
    }
}
