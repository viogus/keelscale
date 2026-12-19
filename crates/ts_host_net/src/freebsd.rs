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
    HostDns, HostNet, HostNetError, HostRoutes, IPV4_HIGH_HALF, IPV4_LOW_HALF, IPV6_HIGH_HALF,
    IPV6_LOW_HALF, expand_routes, expand_routes_v6, is_cgnat_rev_arpa_domain, valid_dns_name,
    valid_if_name,
};

const IFCONFIG_BIN: &str = "/sbin/ifconfig";
const ROUTE_BIN: &str = "/sbin/route";
const RESOLVCONF_BIN: &str = "/sbin/resolvconf";
const RESOLVCONF_CONF: &str = "/etc/resolvconf.conf";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RouteTarget {
    Interface,
    Blackhole,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TrackedRouteV4 {
    pub(crate) net: Ipv4Net,
    pub(crate) target: RouteTarget,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TrackedRouteV6 {
    pub(crate) net: Ipv6Net,
    pub(crate) target: RouteTarget,
}

/// Parse a `KEEL_UNDERLAY_FIB` value, accepting only non-zero FIB indices (`>= 1`) because FIB 0
/// is the default tunnel FIB where exit-node split-default routes live.
pub(crate) fn parse_freebsd_underlay_fib(raw: &str) -> Option<u32> {
    raw.trim().parse::<u32>().ok().filter(|&fib| fib > 0)
}

/// Configured non-zero FreeBSD underlay FIB (`KEEL_UNDERLAY_FIB`), if valid.
pub fn configured_freebsd_underlay_fib() -> Option<u32> {
    static UNDERLAY_FIB: std::sync::OnceLock<Option<u32>> = std::sync::OnceLock::new();
    *UNDERLAY_FIB.get_or_init(|| {
        std::env::var("KEEL_UNDERLAY_FIB")
            .ok()
            .and_then(|v| parse_freebsd_underlay_fib(&v))
    })
}

/// Set FreeBSD `SO_USER_COOKIE` (`sockarg` in `ipfw` / `pf`) on an underlay socket descriptor.
#[cfg(target_os = "freebsd")]
pub fn set_freebsd_user_cookie(
    fd: std::os::fd::BorrowedFd<'_>,
    cookie: u32,
) -> std::io::Result<()> {
    use std::os::fd::AsRawFd as _;

    // SAFETY: `fd` is a valid borrowed descriptor and `cookie` is a stack `u32` matching `SO_USER_COOKIE`.
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_USER_COOKIE,
            (&raw const cookie).cast::<libc::c_void>(),
            core::mem::size_of::<u32>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(target_os = "freebsd")]
fn verify_freebsd_underlay_fib_usable(fib: u32) -> Result<(), HostNetError> {
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};

    // SAFETY: `socket(2)` takes integer constants; negative return is checked immediately.
    let raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(HostNetError::Route(format!(
            "probe socket for KEEL_UNDERLAY_FIB={fib} failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: `raw` was just returned >= 0 by `socket(2)`.
    let sock = unsafe { OwnedFd::from_raw_fd(raw) };
    let fib_int = libc::c_int::try_from(fib).map_err(|_| {
        HostNetError::Route(format!(
            "KEEL_UNDERLAY_FIB={fib} exceeds valid FreeBSD FIB range"
        ))
    })?;
    // SAFETY: `sock` is a live `AF_INET` socket and `fib_int` is a valid `c_int` for `SO_SETFIB`.
    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_SETFIB,
            (&raw const fib_int).cast::<libc::c_void>(),
            core::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(HostNetError::Route(format!(
            "KEEL_UNDERLAY_FIB={fib} rejected by kernel SO_SETFIB ({}): configure net.fibs > {fib}",
            std::io::Error::last_os_error()
        )))
    }
}

#[cfg(not(target_os = "freebsd"))]
fn verify_freebsd_underlay_fib_usable(_fib: u32) -> Result<(), HostNetError> {
    Ok(())
}

/// FreeBSD host-networking state machine.
///
/// Tracks every address, FIB route, and `openresolv` registration installed by this instance so
/// rollback-on-partial-failure and [`HostNet::teardown`] reverse only what we own.
pub(crate) struct FreeBsdHostNet {
    installed_self_v4: Option<Ipv4Net>,
    installed_self_v6: Option<Ipv6Net>,
    installed_routes_v4: Vec<TrackedRouteV4>,
    installed_routes_v6: Vec<TrackedRouteV6>,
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

/// Build `/sbin/route` argv adding or deleting an IPv4 route (`Interface` into `if_name` or
/// `Blackhole` via `127.0.0.1 -blackhole` for fail-closed exit-node kill-switch protection).
pub(crate) fn route_v4_target_argv(
    verb: &str,
    if_name: &str,
    route: TrackedRouteV4,
) -> Vec<String> {
    match route.target {
        RouteTarget::Interface => route_v4_argv(verb, if_name, &route.net),
        RouteTarget::Blackhole => vec![
            "-n".to_owned(),
            "-q".to_owned(),
            verb.to_owned(),
            "-inet".to_owned(),
            route.net.to_string(),
            "127.0.0.1".to_owned(),
            "-blackhole".to_owned(),
        ],
    }
}

/// Build `/sbin/route` argv adding or deleting an IPv6 route (`Interface` into `if_name` or
/// `Blackhole` via `::1 -blackhole` for IPv6 leak & exit kill-switch protection).
pub(crate) fn route_v6_target_argv(
    verb: &str,
    if_name: &str,
    route: TrackedRouteV6,
) -> Vec<String> {
    match route.target {
        RouteTarget::Interface => route_v6_argv(verb, if_name, &route.net),
        RouteTarget::Blackhole => vec![
            "-n".to_owned(),
            "-q".to_owned(),
            verb.to_owned(),
            "-inet6".to_owned(),
            route.net.to_string(),
            "::1".to_owned(),
            "-blackhole".to_owned(),
        ],
    }
}

/// Compute desired IPv4 & IPv6 FreeBSD FIB routes and validate exit-node isolation preconditions.
///
/// - Filters out `local_subnets` / `local_subnets_v6` so peer-advertised prefixes matching the
///   host's own advertised LANs never collide with connected routes.
/// - Refuses exit-node default routing (`exit_node_configured` or split-default `/1`) unless
///   `underlay_fib` is `Some(fib >= 1)` (preventing FIB-0 tunnel loops) and
///   `exit_node_allow_lan_access` is `true` (never falsely claiming FIB-0 connected LAN blocking).
/// - When `exit_node_configured` is `true`, fills missing IPv4 or IPv6 split-default `/1` halves
///   with kernel `-blackhole` routes so exit-peer disconnects and IPv4-only exits fail closed.
pub(crate) fn plan_freebsd_routes(
    routes: &HostRoutes,
    underlay_fib: Option<u32>,
) -> Result<(Vec<TrackedRouteV4>, Vec<TrackedRouteV6>), HostNetError> {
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
    let wants_exit = routes.exit_node_configured || has_split_default_v4 || has_split_default_v6;

    if wants_exit {
        let Some(fib) = underlay_fib.filter(|&f| f > 0) else {
            return Err(HostNetError::Route(
                "FreeBSD exit-node client requires multi-FIB underlay isolation to prevent routing loops: configure net.fibs>=2 and set KEEL_UNDERLAY_FIB=<fib> (>=1)"
                    .to_owned(),
            ));
        };
        let _ = fib;
        if !routes.exit_node_allow_lan_access {
            return Err(HostNetError::Route(
                "FreeBSD exit-node client leaves FIB-0 connected LAN / DHCP Option 121 (/2..=/32) routes ahead of /1 tunnel routes; pass --exit-node-allow-lan-access=true (and keep physical DHCP client in KEEL_UNDERLAY_FIB or block physical egress in pf/ipfw)"
                    .to_owned(),
            ));
        }
    }

    let mut out_v4: Vec<TrackedRouteV4> = expanded_v4
        .into_iter()
        .filter(|n| !local_v4.contains(n))
        .map(|net| TrackedRouteV4 {
            net,
            target: RouteTarget::Interface,
        })
        .collect();

    let mut out_v6: Vec<TrackedRouteV6> = expanded_v6
        .into_iter()
        .filter(|n| !local_v6.contains(n))
        .map(|net| TrackedRouteV6 {
            net,
            target: RouteTarget::Interface,
        })
        .collect();

    if wants_exit {
        for half in [IPV4_LOW_HALF, IPV4_HIGH_HALF] {
            if !out_v4.iter().any(|r| r.net == half) {
                out_v4.push(TrackedRouteV4 {
                    net: half,
                    target: RouteTarget::Blackhole,
                });
            }
        }
        for half6 in [IPV6_LOW_HALF, IPV6_HIGH_HALF] {
            if !out_v6.iter().any(|r| r.net == half6) {
                out_v6.push(TrackedRouteV6 {
                    net: half6,
                    target: RouteTarget::Blackhole,
                });
            }
        }
    }

    Ok((out_v4, out_v6))
}

/// Build `/sbin/resolvconf` argv registering (`exclusive == true` adds `-x` for active exit-node
/// global DNS capture, and `-m 0` places `if_name` ahead of un-metriced DHCP NIC entries such as
/// `em0`/`igb0`/`ix0`/`bge0`/`ena0`/`hn0`) `if_name`'s `resolv.conf` fragment.
pub(crate) fn resolvconf_add_argv(if_name: &str, exclusive: bool) -> Vec<String> {
    let mut argv = Vec::with_capacity(5);
    if exclusive {
        argv.push("-x".to_owned());
    }
    argv.push("-m".to_owned());
    argv.push("0".to_owned());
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

fn run_route_add_v4(if_name: &str, route: TrackedRouteV4) -> Result<(), HostNetError> {
    // Never issue `route change` on `EEXIST` for untracked prefixes: overwriting a pre-existing
    // host/WAN/LAN route would hijack it into `keel0` and later delete it on withdrawal/teardown.
    run_cmd(ROUTE_BIN, &route_v4_target_argv("add", if_name, route)).map_err(HostNetError::Route)
}

fn run_route_add_v6(if_name: &str, route: TrackedRouteV6) -> Result<(), HostNetError> {
    run_cmd(ROUTE_BIN, &route_v6_target_argv("add", if_name, route)).map_err(HostNetError::Route)
}

fn run_route_del_v4_ignore(if_name: &str, route: TrackedRouteV4) {
    if let Err(e) = run_cmd(ROUTE_BIN, &route_v4_target_argv("delete", if_name, route)) {
        tracing::debug!(error = %e, "ignoring FreeBSD IPv4 route delete failure");
    }
}

fn run_route_del_v6_ignore(if_name: &str, route: TrackedRouteV6) {
    if let Err(e) = run_cmd(ROUTE_BIN, &route_v6_target_argv("delete", if_name, route)) {
        tracing::debug!(error = %e, "ignoring FreeBSD IPv6 route delete failure");
    }
}

fn resolvconf_available() -> bool {
    if !Path::new(RESOLVCONF_BIN).is_file() {
        return false;
    }
    // OPNsense / pfSense manage DNS via `unbound` / `dnsmasq` with `/conf/config.xml` without
    // `openresolv` even if `/sbin/resolvconf` exists on the base image; also honor `resolvconf=NO`
    // in `/etc/resolvconf.conf`.
    if Path::new("/conf/config.xml").is_file()
        && (Path::new("/usr/local/sbin/configctl").is_file() || Path::new("/etc/pf.os").is_file())
    {
        return false;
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

impl FreeBsdHostNet {
    fn restore_addresses_on_error(
        &mut self,
        if_name: &str,
        prev_self_v4: Option<Ipv4Net>,
        changed_v4: bool,
        prev_self_v6: Option<Ipv6Net>,
        changed_v6: bool,
    ) {
        if changed_v6 {
            if let Some(cur_v6) = self.installed_self_v6
                && Some(cur_v6.addr()) != prev_self_v6.map(|n| n.addr())
            {
                run_ifconfig_ignore(&ifconfig_v6_del_argv(if_name, cur_v6.addr()));
            }
            if let Some(old_v6) = prev_self_v6 {
                if run_ifconfig(&ifconfig_v6_set_argv(if_name, &old_v6)).is_ok() {
                    self.installed_self_v6 = Some(old_v6);
                } else {
                    self.installed_self_v6 = None;
                }
            } else {
                self.installed_self_v6 = None;
            }
        }
        if changed_v4 {
            if let Some(cur_v4) = self.installed_self_v4
                && Some(cur_v4.addr()) != prev_self_v4.map(|n| n.addr())
            {
                run_ifconfig_ignore(&ifconfig_v4_del_argv(if_name, cur_v4.addr()));
            }
            if let Some(old_v4) = prev_self_v4 {
                if run_ifconfig(&ifconfig_v4_set_argv(if_name, &old_v4)).is_ok() {
                    self.installed_self_v4 = Some(old_v4);
                } else {
                    self.installed_self_v4 = None;
                }
            } else {
                self.installed_self_v4 = None;
            }
        }
        if self.installed_self_v4.is_some()
            || self.installed_self_v6.is_some()
            || !self.installed_routes_v4.is_empty()
            || !self.installed_routes_v6.is_empty()
        {
            self.if_name.clone_from(&if_name.to_owned());
        }
    }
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

        let underlay_fib = configured_freebsd_underlay_fib();
        let (desired_v4, desired_v6) = plan_freebsd_routes(routes, underlay_fib)?;
        if (routes.exit_node_configured
            || desired_v4
                .iter()
                .any(|r| r.net == IPV4_LOW_HALF || r.net == IPV4_HIGH_HALF)
            || desired_v6
                .iter()
                .any(|r| r.net == IPV6_LOW_HALF || r.net == IPV6_HIGH_HALF))
            && let Some(fib) = underlay_fib
        {
            verify_freebsd_underlay_fib_usable(fib)?;
        }

        let prev_self_v4 = self.installed_self_v4;
        let mut changed_v4 = false;
        if !routes.self_v4.addr().is_unspecified() && prev_self_v4 != Some(routes.self_v4) {
            run_ifconfig(&ifconfig_v4_set_argv(&routes.if_name, &routes.self_v4))?;
            if let Some(old_v4) = prev_self_v4
                && old_v4.addr() != routes.self_v4.addr()
            {
                run_ifconfig_ignore(&ifconfig_v4_del_argv(&routes.if_name, old_v4.addr()));
            }
            self.installed_self_v4 = Some(routes.self_v4);
            changed_v4 = true;
        }

        let prev_self_v6 = self.installed_self_v6;
        let mut changed_v6 = false;
        if prev_self_v6 != routes.self_v6 {
            if let Some(new_v6) = routes.self_v6
                && let Err(e) = run_ifconfig(&ifconfig_v6_set_argv(&routes.if_name, &new_v6))
            {
                self.restore_addresses_on_error(
                    &routes.if_name,
                    prev_self_v4,
                    changed_v4,
                    prev_self_v6,
                    false,
                );
                return Err(e);
            }
            if let Some(old_v6) = prev_self_v6
                && Some(old_v6.addr()) != routes.self_v6.map(|n| n.addr())
            {
                run_ifconfig_ignore(&ifconfig_v6_del_argv(&routes.if_name, old_v6.addr()));
            }
            self.installed_self_v6 = routes.self_v6;
            changed_v6 = true;
        }

        let rm_if = if self.if_name.is_empty() {
            routes.if_name.clone()
        } else {
            self.if_name.clone()
        };
        let mut removed_v4: Vec<TrackedRouteV4> = Vec::new();
        for &entry in &self.installed_routes_v4 {
            if !desired_v4.contains(&entry) {
                run_route_del_v4_ignore(&rm_if, entry);
                removed_v4.push(entry);
            }
        }
        let mut removed_v6: Vec<TrackedRouteV6> = Vec::new();
        for &entry in &self.installed_routes_v6 {
            if !desired_v6.contains(&entry) {
                run_route_del_v6_ignore(&rm_if, entry);
                removed_v6.push(entry);
            }
        }

        let mut kept_v4: Vec<TrackedRouteV4> = self
            .installed_routes_v4
            .iter()
            .copied()
            .filter(|n| desired_v4.contains(n))
            .collect();
        let mut kept_v6: Vec<TrackedRouteV6> = self
            .installed_routes_v6
            .iter()
            .copied()
            .filter(|n| desired_v6.contains(n))
            .collect();

        let rollback_routes = |this: &mut Self,
                               added4: &[TrackedRouteV4],
                               added6: &[TrackedRouteV6],
                               mut kept4: Vec<TrackedRouteV4>,
                               mut kept6: Vec<TrackedRouteV6>| {
            for &done6 in added6 {
                run_route_del_v6_ignore(&routes.if_name, done6);
            }
            for &done4 in added4 {
                run_route_del_v4_ignore(&routes.if_name, done4);
            }
            for &old4 in &removed_v4 {
                if run_route_add_v4(&rm_if, old4).is_ok() {
                    kept4.push(old4);
                }
            }
            for &old6 in &removed_v6 {
                if run_route_add_v6(&rm_if, old6).is_ok() {
                    kept6.push(old6);
                }
            }
            this.installed_routes_v4 = kept4;
            this.installed_routes_v6 = kept6;
            this.restore_addresses_on_error(
                &routes.if_name,
                prev_self_v4,
                changed_v4,
                prev_self_v6,
                changed_v6,
            );
        };

        let mut added_v4: Vec<TrackedRouteV4> = Vec::new();
        for &entry in &desired_v4 {
            if kept_v4.contains(&entry) {
                continue;
            }
            if let Err(e) = run_route_add_v4(&routes.if_name, entry) {
                rollback_routes(self, &added_v4, &[], kept_v4, kept_v6);
                return Err(e);
            }
            added_v4.push(entry);
        }

        let mut added_v6: Vec<TrackedRouteV6> = Vec::new();
        for &entry in &desired_v6 {
            if kept_v6.contains(&entry) {
                continue;
            }
            if let Err(e) = run_route_add_v6(&routes.if_name, entry) {
                rollback_routes(self, &added_v4, &added_v6, kept_v4, kept_v6);
                return Err(e);
            }
            added_v6.push(entry);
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

        if !valid_if_name(&dns.if_name) {
            return Err(HostNetError::Dns(format!(
                "invalid DNS interface name: {:?}",
                dns.if_name
            )));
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
        for &entry in &self.installed_routes_v6 {
            run_route_del_v6_ignore(&self.if_name, entry);
        }
        self.installed_routes_v6.clear();
        for &entry in &self.installed_routes_v4 {
            run_route_del_v4_ignore(&self.if_name, entry);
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
        assert_eq!(
            resolvconf_add_argv("keel0", false),
            vec!["-m", "0", "-a", "keel0"]
        );
        assert_eq!(
            resolvconf_add_argv("keel0", true),
            vec!["-x", "-m", "0", "-a", "keel0"]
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

        let empty_if = HostDns {
            if_name: String::new(),
            nameservers: vec![Ipv4Addr::new(100, 100, 100, 100)],
            exit_global_dns: true,
            ..Default::default()
        };
        assert!(
            host.apply_dns(&empty_if).is_err(),
            "empty if_name must be rejected when wants_dns is true"
        );
    }

    #[test]
    fn exit_route_planner_enforces_multi_fib_lan_ack_and_blackhole_killswitch() {
        assert_eq!(parse_freebsd_underlay_fib("0"), None);
        assert_eq!(parse_freebsd_underlay_fib(" 1 "), Some(1));

        let mut exit_routes = HostRoutes {
            if_name: "keel0".to_owned(),
            self_v4: "100.64.0.2/32".parse().unwrap(),
            routed: vec![
                "100.64.0.0/10".parse().unwrap(),
                "0.0.0.0/0".parse().unwrap(),
            ],
            local_subnets: vec!["192.168.10.0/24".parse().unwrap()],
            exit_node_configured: true,
            exit_node_allow_lan_access: true,
            ..Default::default()
        };

        // Missing or zero underlay FIB must fail closed before touching FIB 0.
        assert!(plan_freebsd_routes(&exit_routes, None).is_err());
        assert!(plan_freebsd_routes(&exit_routes, Some(0)).is_err());

        // Requesting LAN blocking on single-table FIB 0 must fail closed rather than silently leaking LAN.
        exit_routes.exit_node_allow_lan_access = false;
        assert!(plan_freebsd_routes(&exit_routes, Some(1)).is_err());
        exit_routes.exit_node_allow_lan_access = true;

        // IPv4-only active exit installs IPv4 `/1` interface routes + IPv6 `/1` blackhole routes.
        let (v4, v6) = plan_freebsd_routes(&exit_routes, Some(1)).unwrap();
        assert!(v4.contains(&TrackedRouteV4 {
            net: IPV4_LOW_HALF,
            target: RouteTarget::Interface,
        }));
        assert!(v4.contains(&TrackedRouteV4 {
            net: IPV4_HIGH_HALF,
            target: RouteTarget::Interface,
        }));
        assert_eq!(
            v6,
            vec![
                TrackedRouteV6 {
                    net: IPV6_LOW_HALF,
                    target: RouteTarget::Blackhole,
                },
                TrackedRouteV6 {
                    net: IPV6_HIGH_HALF,
                    target: RouteTarget::Blackhole,
                },
            ]
        );
        assert_eq!(
            route_v6_target_argv("add", "keel0", v6[0]),
            vec!["-n", "-q", "add", "-inet6", "::/1", "::1", "-blackhole"]
        );

        // If exit peer disconnects (`0.0.0.0/0` withdrawn while `exit_node_configured == true`),
        // planner switches IPv4 `/1` halves to fail-closed `-blackhole` kill-switch routes.
        exit_routes.routed = vec![
            "100.64.0.0/10".parse().unwrap(),
            "192.168.10.0/24".parse().unwrap(),
        ];
        let (v4_kill, _) = plan_freebsd_routes(&exit_routes, Some(1)).unwrap();
        assert!(
            !v4_kill
                .iter()
                .any(|r| r.net == "192.168.10.0/24".parse().unwrap()),
            "local_subnets must never be hijacked into keel0"
        );
        assert!(v4_kill.contains(&TrackedRouteV4 {
            net: IPV4_LOW_HALF,
            target: RouteTarget::Blackhole,
        }));
        assert_eq!(
            route_v4_target_argv(
                "add",
                "keel0",
                TrackedRouteV4 {
                    net: IPV4_LOW_HALF,
                    target: RouteTarget::Blackhole,
                }
            ),
            vec![
                "-n",
                "-q",
                "add",
                "-inet",
                "0.0.0.0/1",
                "127.0.0.1",
                "-blackhole",
            ]
        );
    }
}
