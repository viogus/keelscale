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
    IPV6_LOW_HALF, expand_routes, expand_routes_v6, is_cgnat_overlapping_rev_arpa_domain,
    valid_dns_name, valid_if_name,
};

const IFCONFIG_BIN: &str = "/sbin/ifconfig";
const ROUTE_BIN: &str = "/sbin/route";
const RESOLVCONF_BIN: &str = "/sbin/resolvconf";
const RESOLVCONF_CONF: &str = "/etc/resolvconf.conf";
const FREEBSD_CMD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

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
    pending_rm_v4: Vec<(String, TrackedRouteV4)>,
    pending_rm_v6: Vec<(String, TrackedRouteV6)>,
    resolvconf_if: Option<String>,
    resolvconf_handled: bool,
    if_name: String,
}

impl FreeBsdHostNet {
    pub(crate) fn new() -> Self {
        Self {
            installed_self_v4: None,
            installed_self_v6: None,
            installed_routes_v4: Vec::new(),
            installed_routes_v6: Vec::new(),
            pending_rm_v4: Vec::new(),
            pending_rm_v6: Vec::new(),
            resolvconf_if: None,
            resolvconf_handled: false,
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
        let normalized = dom.trim_end_matches('.').to_ascii_lowercase();
        if !normalized.is_empty() && !clean_domains.iter().any(|d: &String| d == &normalized) {
            clean_domains.push(normalized);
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

fn run_route_get_stdout(argv: &[String]) -> Result<Option<String>, HostNetError> {
    use std::io::Read as _;

    let label = format!("{ROUTE_BIN} {}", argv.join(" "));
    let mut child = Command::new(ROUTE_BIN)
        .args(argv)
        .env_clear()
        .env("PATH", "/sbin:/bin:/usr/sbin:/usr/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| HostNetError::Route(format!("{label}: {e}")))?;
    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    let status =
        wait_child_with_timeout(child, &label, FREEBSD_CMD_TIMEOUT).map_err(HostNetError::Route)?;
    let mut out_buf = Vec::new();
    if let Some(ref mut pipe) = stdout_pipe {
        pipe.take(8192)
            .read_to_end(&mut out_buf)
            .map_err(|e| HostNetError::Route(format!("{label} read stdout: {e}")))?;
    }
    let mut err_buf = Vec::new();
    if let Some(ref mut pipe) = stderr_pipe {
        pipe.take(4096)
            .read_to_end(&mut err_buf)
            .map_err(|e| HostNetError::Route(format!("{label} read stderr: {e}")))?;
    }
    let stdout = String::from_utf8_lossy(&out_buf).into_owned();
    if status.success() {
        return Ok(Some(stdout));
    }
    let stderr = String::from_utf8_lossy(&err_buf);
    let combined = format!("{stdout} {stderr}").to_ascii_lowercase();
    if combined.contains("not in table")
        || combined.contains("network is unreachable")
        || combined.contains("no route to host")
        || combined.contains("address family not supported")
    {
        Ok(None)
    } else {
        Err(HostNetError::Route(format!(
            "{label} exited with {status}: {}",
            combined.trim()
        )))
    }
}

fn run_cmd_capture_err(bin: &str, argv: &[String]) -> Result<(), String> {
    use std::io::Read as _;

    let label = format!("{bin} {}", argv.join(" "));
    let mut child = Command::new(bin)
        .args(argv)
        .env_clear()
        .env("PATH", "/sbin:/bin:/usr/sbin:/usr/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{label}: {e}"))?;
    let mut stderr_pipe = child.stderr.take();
    let status = wait_child_with_timeout(child, &label, FREEBSD_CMD_TIMEOUT)?;
    if status.success() {
        Ok(())
    } else {
        let mut err_buf = Vec::new();
        if let Some(ref mut pipe) = stderr_pipe {
            drop(pipe.take(4096).read_to_end(&mut err_buf));
        }
        let stderr = String::from_utf8_lossy(&err_buf);
        Err(format!("{label} exited with {status}: {}", stderr.trim()))
    }
}

fn route_delete_succeeded_or_absent(res: Result<(), HostNetError>) -> bool {
    match res {
        Ok(()) => true,
        Err(err) => err
            .to_string()
            .to_ascii_lowercase()
            .contains("not in table"),
    }
}

fn run_cmd(bin: &str, argv: &[String]) -> Result<(), String> {
    let label = format!("{bin} {}", argv.join(" "));
    let child = Command::new(bin)
        .args(argv)
        .env_clear()
        .env("PATH", "/sbin:/bin:/usr/sbin:/usr/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("{label}: {e}"))?;
    let status = wait_child_with_timeout(child, &label, FREEBSD_CMD_TIMEOUT)?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{label} exited with {status}"))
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

fn run_route_verb_v4(verb: &str, if_name: &str, route: TrackedRouteV4) -> Result<(), HostNetError> {
    // Only `"change"` prefixes already tracked as installed by this `FreeBsdHostNet` instance
    // (never issue `route change` on `EEXIST` for untracked host/WAN/LAN prefixes).
    run_cmd_capture_err(ROUTE_BIN, &route_v4_target_argv(verb, if_name, route))
        .map_err(HostNetError::Route)
}

fn run_route_verb_v6(verb: &str, if_name: &str, route: TrackedRouteV6) -> Result<(), HostNetError> {
    run_cmd_capture_err(ROUTE_BIN, &route_v6_target_argv(verb, if_name, route))
        .map_err(HostNetError::Route)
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
    let label = format!("{RESOLVCONF_BIN} {}", argv.join(" "));
    let mut child = Command::new(RESOLVCONF_BIN)
        .args(&argv)
        .env_clear()
        .env("PATH", "/sbin:/bin:/usr/sbin:/usr/bin")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| HostNetError::Dns(format!("{label}: {e}")))?;
    if let Err(e) = child
        .stdin
        .take()
        .ok_or_else(|| std::io::Error::other("resolvconf stdin unavailable"))
        .and_then(|mut stdin| stdin.write_all(payload.as_bytes()))
    {
        drop(child.kill());
        drop(child.wait());
        return Err(HostNetError::Dns(format!("write resolvconf stdin: {e}")));
    }
    let status =
        wait_child_with_timeout(child, &label, FREEBSD_CMD_TIMEOUT).map_err(HostNetError::Dns)?;
    if status.success() {
        Ok(())
    } else {
        Err(HostNetError::Dns(format!("{label} exited with {status}")))
    }
}

fn run_resolvconf_del_ignore(if_name: &str) {
    let argv = resolvconf_del_argv(if_name);
    if let Err(e) = run_cmd(RESOLVCONF_BIN, &argv) {
        tracing::debug!(error = %e, "ignoring FreeBSD resolvconf delete failure");
    }
}

/// Verify `route -n get` output belongs to a `keelscaled` loopback `-blackhole` split-default
/// `/1` route (`flags:` includes `BLACKHOLE`, `gateway:` matches `127.0.0.1` or `::1`, and the
/// matched prefix is a `/1` rather than a `/0` default fallback) (`[H-06]`).
pub(crate) fn is_keel_freebsd_blackhole_route_get_output(
    stdout: &str,
    expected_gw: &str,
    is_v6: bool,
) -> bool {
    let mut has_blackhole_flag = false;
    let mut gw_matches = false;
    let mut is_slash1_mask = false;
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("flags:") {
            let flags = rest.trim();
            if flags.contains("BLACKHOLE") {
                has_blackhole_flag = true;
            }
        } else if let Some(rest) = trimmed.strip_prefix("gateway:") {
            if rest.trim() == expected_gw {
                gw_matches = true;
            }
        } else if let Some(rest) = trimmed.strip_prefix("mask:") {
            let mask = rest.trim();
            if (!is_v6 && mask == "128.0.0.0")
                || (is_v6 && (mask.starts_with("8000:") || mask == "8000::"))
            {
                is_slash1_mask = true;
            }
        } else if is_v6
            && let Some(rest) = trimmed.strip_prefix("destination:")
            && rest.trim().ends_with("/1")
        {
            is_slash1_mask = true;
        }
    }
    has_blackhole_flag && gw_matches && is_slash1_mask
}

/// Detect a surviving `/1` interface route pointing at a keel/tailscale tunnel interface in
/// `route -n get` output, returning the matched interface name.
pub(crate) fn is_keel_freebsd_slash1_interface_route_get_output(
    stdout: &str,
    expected_if: &str,
    is_v6: bool,
) -> Option<String> {
    let mut is_slash1_mask = false;
    let mut iface: Option<&str> = None;
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("flags:") {
            if rest.trim().contains("BLACKHOLE") {
                return None;
            }
        } else if let Some(rest) = trimmed.strip_prefix("interface:") {
            iface = Some(rest.trim());
        } else if let Some(rest) = trimmed.strip_prefix("mask:") {
            let mask = rest.trim();
            if (!is_v6 && mask == "128.0.0.0")
                || (is_v6 && (mask.starts_with("8000:") || mask == "8000::"))
            {
                is_slash1_mask = true;
            }
        } else if is_v6
            && let Some(rest) = trimmed.strip_prefix("destination:")
            && rest.trim().ends_with("/1")
        {
            is_slash1_mask = true;
        }
    }
    let iface = iface?;
    if !is_slash1_mask {
        return None;
    }
    let matched = if expected_if.is_empty() {
        crate::valid_tun_cleanup_name(iface)
    } else {
        iface == expected_if
    };
    matched.then(|| iface.to_owned())
}

/// Dedicated `openresolv` interface key used to keep FreeBSD DNS pinned fail-closed across
/// exit-node shutdown/rebuild windows without tearing down `keel0` first (`[H-15]`).
pub(crate) const STANDBY_RESOLVCONF_IF: &str = "keelstandby0";

/// Whether FreeBSD `openresolv` (`/sbin/resolvconf`) is installed and enabled.
pub fn freebsd_resolvconf_available() -> bool {
    resolvconf_available()
}

/// Register or remove the FreeBSD `openresolv` fail-closed standby DNS fragment (`keelstandby0`).
pub fn set_freebsd_standby_resolvconf(enable: bool) -> Result<(), HostNetError> {
    if !enable {
        if resolvconf_available() {
            run_resolvconf_del_ignore(STANDBY_RESOLVCONF_IF);
        }
        return Ok(());
    }
    if !resolvconf_available() {
        return Err(HostNetError::Dns(
            "FreeBSD openresolv unavailable or disabled".to_owned(),
        ));
    }
    let payload = resolvconf_stdin(&[Ipv4Addr::new(100, 100, 100, 100)], &[])?;
    run_resolvconf_add(STANDBY_RESOLVCONF_IF, true, &payload)
}

/// Best-effort crash recovery for `keel cleanup-net` on FreeBSD: remove any stale `openresolv`
/// fragment, prune orphaned `/1` loopback `-blackhole` exit kill-switch routes (`[H-06]`), and
/// destroy the orphaned `if_tun` clone (caller already validated `valid_tun_cleanup_name`).
pub(crate) fn cleanup_crash_net(if_name: &str) -> Result<(), HostNetError> {
    if Path::new(ROUTE_BIN).is_file() {
        for half in [IPV4_LOW_HALF, IPV4_HIGH_HALF] {
            let get_args = ["-n", "get", "-inet", &half.to_string()]
                .into_iter()
                .map(str::to_owned)
                .collect::<Vec<_>>();
            if let Some(out) = run_route_get_stdout(&get_args)? {
                if is_keel_freebsd_blackhole_route_get_output(&out, "127.0.0.1", false) {
                    let res = run_route_verb_v4(
                        "delete",
                        if_name,
                        TrackedRouteV4 {
                            net: half,
                            target: RouteTarget::Blackhole,
                        },
                    );
                    if !route_delete_succeeded_or_absent(res) {
                        return Err(HostNetError::Route(format!(
                            "failed to delete FreeBSD IPv4 blackhole route {half}"
                        )));
                    }
                } else if let Some(iface) =
                    is_keel_freebsd_slash1_interface_route_get_output(&out, if_name, false)
                {
                    let res = run_route_verb_v4(
                        "delete",
                        &iface,
                        TrackedRouteV4 {
                            net: half,
                            target: RouteTarget::Interface,
                        },
                    );
                    if !route_delete_succeeded_or_absent(res) {
                        return Err(HostNetError::Route(format!(
                            "failed to delete FreeBSD IPv4 exit route {half} on {iface}"
                        )));
                    }
                }
            }
        }
        for half6 in [IPV6_LOW_HALF, IPV6_HIGH_HALF] {
            let get_args = ["-n", "get", "-inet6", &half6.to_string()]
                .into_iter()
                .map(str::to_owned)
                .collect::<Vec<_>>();
            if let Some(out) = run_route_get_stdout(&get_args)? {
                if is_keel_freebsd_blackhole_route_get_output(&out, "::1", true) {
                    let res = run_route_verb_v6(
                        "delete",
                        if_name,
                        TrackedRouteV6 {
                            net: half6,
                            target: RouteTarget::Blackhole,
                        },
                    );
                    if !route_delete_succeeded_or_absent(res) {
                        return Err(HostNetError::Route(format!(
                            "failed to delete FreeBSD IPv6 blackhole route {half6}"
                        )));
                    }
                } else if let Some(iface) =
                    is_keel_freebsd_slash1_interface_route_get_output(&out, if_name, true)
                {
                    let res = run_route_verb_v6(
                        "delete",
                        &iface,
                        TrackedRouteV6 {
                            net: half6,
                            target: RouteTarget::Interface,
                        },
                    );
                    if !route_delete_succeeded_or_absent(res) {
                        return Err(HostNetError::Route(format!(
                            "failed to delete FreeBSD IPv6 exit route {half6} on {iface}"
                        )));
                    }
                }
            }
        }
    }
    if Path::new(IFCONFIG_BIN).is_file() {
        run_ifconfig_ignore(&ifconfig_destroy_argv(if_name));
    }
    if resolvconf_available() {
        run_resolvconf_del_ignore(if_name);
        run_resolvconf_del_ignore(STANDBY_RESOLVCONF_IF);
    }
    Ok(())
}

impl FreeBsdHostNet {
    fn has_blackhole_or_stuck_exit_killswitch(&mut self) -> bool {
        let if_name = self.if_name.clone();
        if self.adopt_existing_blackhole_routes(&if_name).is_err() {
            return true;
        }
        let v4_blackhole = self
            .installed_routes_v4
            .iter()
            .any(|r| r.net.prefix_len() <= 1 && r.target == RouteTarget::Blackhole);
        let v6_blackhole = self
            .installed_routes_v6
            .iter()
            .any(|r| r.net.prefix_len() <= 1 && r.target == RouteTarget::Blackhole);
        let pending_slash1 = self
            .pending_rm_v4
            .iter()
            .any(|(_, r)| r.net.prefix_len() <= 1)
            || self
                .pending_rm_v6
                .iter()
                .any(|(_, r)| r.net.prefix_len() <= 1);
        let v4_any_live_slash1 = self
            .installed_routes_v4
            .iter()
            .any(|r| r.net.prefix_len() <= 1 && r.target == RouteTarget::Interface);
        let v6_any_live_slash1 = self
            .installed_routes_v6
            .iter()
            .any(|r| r.net.prefix_len() <= 1 && r.target == RouteTarget::Interface);
        let has_live_v4_pair = !v4_blackhole
            && [IPV4_LOW_HALF, IPV4_HIGH_HALF].into_iter().all(|half| {
                self.installed_routes_v4.contains(&TrackedRouteV4 {
                    net: half,
                    target: RouteTarget::Interface,
                })
            });
        let has_live_v6_pair = !v6_blackhole
            && [IPV6_LOW_HALF, IPV6_HIGH_HALF].into_iter().all(|half| {
                self.installed_routes_v6.contains(&TrackedRouteV6 {
                    net: half,
                    target: RouteTarget::Interface,
                })
            });
        let has_full_v4_blackhole_pair = [IPV4_LOW_HALF, IPV4_HIGH_HALF].into_iter().all(|half| {
            self.installed_routes_v4.contains(&TrackedRouteV4 {
                net: half,
                target: RouteTarget::Blackhole,
            })
        });
        let has_full_v6_blackhole_pair = [IPV6_LOW_HALF, IPV6_HIGH_HALF].into_iter().all(|half| {
            self.installed_routes_v6.contains(&TrackedRouteV6 {
                net: half,
                target: RouteTarget::Blackhole,
            })
        });
        pending_slash1
            || (v4_blackhole && v4_any_live_slash1)
            || (v6_blackhole && v6_any_live_slash1)
            || (v4_blackhole && !has_live_v6_pair)
            || (v6_blackhole && !has_live_v4_pair)
            || (v4_blackhole && !has_full_v4_blackhole_pair)
            || (v6_blackhole && !has_full_v6_blackhole_pair)
            || (v4_any_live_slash1 && !has_live_v4_pair)
            || (v6_any_live_slash1 && !has_live_v6_pair)
    }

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
    fn adopt_existing_blackhole_routes_with<G4, G6>(
        &mut self,
        if_name: &str,
        mut get_v4: G4,
        mut get_v6: G6,
    ) -> Result<(), HostNetError>
    where
        G4: FnMut(Ipv4Net) -> Result<Option<String>, HostNetError>,
        G6: FnMut(Ipv6Net) -> Result<Option<String>, HostNetError>,
    {
        for half in [IPV4_LOW_HALF, IPV4_HIGH_HALF] {
            if self.installed_routes_v4.iter().any(|r| r.net == half) {
                continue;
            }
            if let Some(out) = get_v4(half)? {
                if is_keel_freebsd_blackhole_route_get_output(&out, "127.0.0.1", false) {
                    self.installed_routes_v4.push(TrackedRouteV4 {
                        net: half,
                        target: RouteTarget::Blackhole,
                    });
                    if self.if_name.is_empty() {
                        self.if_name.push_str(if_name);
                    }
                } else if let Some(iface) =
                    is_keel_freebsd_slash1_interface_route_get_output(&out, if_name, false)
                {
                    self.installed_routes_v4.push(TrackedRouteV4 {
                        net: half,
                        target: RouteTarget::Interface,
                    });
                    if self.if_name.is_empty() {
                        self.if_name.push_str(&iface);
                    }
                }
            }
        }
        for half in [IPV6_LOW_HALF, IPV6_HIGH_HALF] {
            if self.installed_routes_v6.iter().any(|r| r.net == half) {
                continue;
            }
            if let Some(out) = get_v6(half)? {
                if is_keel_freebsd_blackhole_route_get_output(&out, "::1", true) {
                    self.installed_routes_v6.push(TrackedRouteV6 {
                        net: half,
                        target: RouteTarget::Blackhole,
                    });
                    if self.if_name.is_empty() {
                        self.if_name.push_str(if_name);
                    }
                } else if let Some(iface) =
                    is_keel_freebsd_slash1_interface_route_get_output(&out, if_name, true)
                {
                    self.installed_routes_v6.push(TrackedRouteV6 {
                        net: half,
                        target: RouteTarget::Interface,
                    });
                    if self.if_name.is_empty() {
                        self.if_name.push_str(&iface);
                    }
                }
            }
        }
        Ok(())
    }

    fn adopt_existing_blackhole_routes(&mut self, if_name: &str) -> Result<(), HostNetError> {
        if !cfg!(target_os = "freebsd") || !Path::new(ROUTE_BIN).is_file() {
            return Ok(());
        }
        self.adopt_existing_blackhole_routes_with(
            if_name,
            |half| {
                let args = ["-n", "get", "-inet", &half.to_string()]
                    .into_iter()
                    .map(str::to_owned)
                    .collect::<Vec<_>>();
                run_route_get_stdout(&args)
            },
            |half| {
                let args = ["-n", "get", "-inet6", &half.to_string()]
                    .into_iter()
                    .map(str::to_owned)
                    .collect::<Vec<_>>();
                run_route_get_stdout(&args)
            },
        )
    }

    /// Returns `Err` only when a pre-commit `add`/`change` failed (in which case changes were rolled
    /// back and tracked state was left untouched). Returns `Ok(Some(err))` when desired routes and
    /// `if_name` were committed cleanly, while one or more obsolete-route deletions failed and
    /// remain tracked for retry.
    fn reconcile_routes_with<F4, F6>(
        &mut self,
        if_name: &str,
        desired_v4: &[TrackedRouteV4],
        desired_v6: &[TrackedRouteV6],
        mut run_v4: F4,
        mut run_v6: F6,
    ) -> Result<Option<HostNetError>, HostNetError>
    where
        F4: FnMut(&str, &str, TrackedRouteV4) -> Result<(), HostNetError>,
        F6: FnMut(&str, &str, TrackedRouteV6) -> Result<(), HostNetError>,
    {
        let rm_if = if self.if_name.is_empty() {
            if_name.to_owned()
        } else {
            self.if_name.clone()
        };
        let same_if = rm_if == if_name;

        // Upgrade in-place (`route change` for `Interface <-> Blackhole` on the same prefix) and
        // add brand-new prefixes BEFORE deleting any obsolete prefixes so exit-node `/1`
        // disconnect/reconnect transitions never open a transient default-route leak window and a
        // failed `add`/`change` leaves existing routes intact.
        let mut added_v4: Vec<TrackedRouteV4> = Vec::new();
        let mut changed_v4: Vec<(String, TrackedRouteV4, TrackedRouteV4)> = Vec::new();
        let mut added_v6: Vec<TrackedRouteV6> = Vec::new();
        let mut changed_v6: Vec<(String, TrackedRouteV6, TrackedRouteV6)> = Vec::new();

        let rollback = |added4: &[TrackedRouteV4],
                        changed4: &[(String, TrackedRouteV4, TrackedRouteV4)],
                        added6: &[TrackedRouteV6],
                        changed6: &[(String, TrackedRouteV6, TrackedRouteV6)],
                        run4: &mut F4,
                        run6: &mut F6| {
            for &done6 in added6.iter().rev() {
                drop(run6("delete", if_name, done6));
            }
            for (old_if6, old6, _) in changed6.iter().rev() {
                drop(run6("change", old_if6, *old6));
            }
            for &done4 in added4.iter().rev() {
                drop(run4("delete", if_name, done4));
            }
            for (old_if4, old4, _) in changed4.iter().rev() {
                drop(run4("change", old_if4, *old4));
            }
        };

        for &entry in desired_v4 {
            if self.installed_routes_v4.contains(&entry)
                && (same_if || entry.target == RouteTarget::Blackhole)
            {
                continue;
            }
            if let Some(&old) = self.installed_routes_v4.iter().find(|r| r.net == entry.net) {
                if let Err(e) = run_v4("change", if_name, entry) {
                    rollback(
                        &added_v4,
                        &changed_v4,
                        &added_v6,
                        &changed_v6,
                        &mut run_v4,
                        &mut run_v6,
                    );
                    return Err(e);
                }
                changed_v4.push((rm_if.clone(), old, entry));
            } else if let Some((old_if, old)) = self
                .pending_rm_v4
                .iter()
                .find(|(_, r)| r.net == entry.net)
                .cloned()
            {
                if let Err(e) = run_v4("change", if_name, entry) {
                    rollback(
                        &added_v4,
                        &changed_v4,
                        &added_v6,
                        &changed_v6,
                        &mut run_v4,
                        &mut run_v6,
                    );
                    return Err(e);
                }
                changed_v4.push((old_if, old, entry));
            } else {
                if let Err(e) = run_v4("add", if_name, entry) {
                    rollback(
                        &added_v4,
                        &changed_v4,
                        &added_v6,
                        &changed_v6,
                        &mut run_v4,
                        &mut run_v6,
                    );
                    return Err(e);
                }
                added_v4.push(entry);
            }
        }

        for &entry in desired_v6 {
            if self.installed_routes_v6.contains(&entry)
                && (same_if || entry.target == RouteTarget::Blackhole)
            {
                continue;
            }
            if let Some(&old) = self.installed_routes_v6.iter().find(|r| r.net == entry.net) {
                if let Err(e) = run_v6("change", if_name, entry) {
                    rollback(
                        &added_v4,
                        &changed_v4,
                        &added_v6,
                        &changed_v6,
                        &mut run_v4,
                        &mut run_v6,
                    );
                    return Err(e);
                }
                changed_v6.push((rm_if.clone(), old, entry));
            } else if let Some((old_if, old)) = self
                .pending_rm_v6
                .iter()
                .find(|(_, r)| r.net == entry.net)
                .cloned()
            {
                if let Err(e) = run_v6("change", if_name, entry) {
                    rollback(
                        &added_v4,
                        &changed_v4,
                        &added_v6,
                        &changed_v6,
                        &mut run_v4,
                        &mut run_v6,
                    );
                    return Err(e);
                }
                changed_v6.push((old_if, old, entry));
            } else {
                if let Err(e) = run_v6("add", if_name, entry) {
                    rollback(
                        &added_v4,
                        &changed_v4,
                        &added_v6,
                        &changed_v6,
                        &mut run_v4,
                        &mut run_v6,
                    );
                    return Err(e);
                }
                added_v6.push(entry);
            }
        }

        let mut first_del_err: Option<HostNetError> = None;
        let mut next_pending_v4 = Vec::new();
        for (old_if, entry) in self.pending_rm_v4.drain(..) {
            if desired_v4.iter().any(|d| d.net == entry.net) {
                continue;
            }
            let res = run_v4("delete", &old_if, entry);
            if !route_delete_succeeded_or_absent(
                res.as_ref()
                    .copied()
                    .map_err(|e| HostNetError::Route(e.to_string())),
            ) {
                if let Err(err) = res
                    && first_del_err.is_none()
                {
                    first_del_err = Some(err);
                }
                let pending = (old_if, entry);
                if !next_pending_v4.contains(&pending) {
                    next_pending_v4.push(pending);
                }
            }
        }
        let mut next_pending_v6 = Vec::new();
        for (old_if, entry) in self.pending_rm_v6.drain(..) {
            if desired_v6.iter().any(|d| d.net == entry.net) {
                continue;
            }
            let res = run_v6("delete", &old_if, entry);
            if !route_delete_succeeded_or_absent(
                res.as_ref()
                    .copied()
                    .map_err(|e| HostNetError::Route(e.to_string())),
            ) {
                if let Err(err) = res
                    && first_del_err.is_none()
                {
                    first_del_err = Some(err);
                }
                let pending = (old_if, entry);
                if !next_pending_v6.contains(&pending) {
                    next_pending_v6.push(pending);
                }
            }
        }

        let mut next_v4 = desired_v4.to_vec();
        for &entry in &self.installed_routes_v4 {
            let keep_or_upgraded = desired_v4.iter().any(|d| d.net == entry.net);
            if !keep_or_upgraded {
                let res = run_v4("delete", &rm_if, entry);
                if !route_delete_succeeded_or_absent(
                    res.as_ref()
                        .copied()
                        .map_err(|e| HostNetError::Route(e.to_string())),
                ) {
                    if let Err(err) = res
                        && first_del_err.is_none()
                    {
                        first_del_err = Some(err);
                    }
                    if !same_if || desired_v4.iter().any(|d| d.net == entry.net) {
                        let pending = (rm_if.clone(), entry);
                        if !next_pending_v4.contains(&pending) {
                            next_pending_v4.push(pending);
                        }
                    } else {
                        next_v4.push(entry);
                    }
                }
            }
        }
        let mut next_v6 = desired_v6.to_vec();
        for &entry in &self.installed_routes_v6 {
            let keep_or_upgraded = desired_v6.iter().any(|d| d.net == entry.net);
            if !keep_or_upgraded {
                let res = run_v6("delete", &rm_if, entry);
                if !route_delete_succeeded_or_absent(
                    res.as_ref()
                        .copied()
                        .map_err(|e| HostNetError::Route(e.to_string())),
                ) {
                    if let Err(err) = res
                        && first_del_err.is_none()
                    {
                        first_del_err = Some(err);
                    }
                    if !same_if || desired_v6.iter().any(|d| d.net == entry.net) {
                        let pending = (rm_if.clone(), entry);
                        if !next_pending_v6.contains(&pending) {
                            next_pending_v6.push(pending);
                        }
                    } else {
                        next_v6.push(entry);
                    }
                }
            }
        }

        self.installed_routes_v4 = next_v4;
        self.installed_routes_v6 = next_v6;
        self.pending_rm_v4 = next_pending_v4;
        self.pending_rm_v6 = next_pending_v6;
        self.if_name.clear();
        self.if_name.push_str(if_name);
        Ok(first_del_err)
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

        if let Err(e) = self.adopt_existing_blackhole_routes(&routes.if_name) {
            self.restore_addresses_on_error(
                &routes.if_name,
                prev_self_v4,
                changed_v4,
                prev_self_v6,
                changed_v6,
            );
            return Err(e);
        }
        match self.reconcile_routes_with(
            &routes.if_name,
            &desired_v4,
            &desired_v6,
            run_route_verb_v4,
            run_route_verb_v6,
        ) {
            Ok(None) => Ok(()),
            Ok(Some(del_err)) => Err(del_err),
            Err(e) => {
                self.restore_addresses_on_error(
                    &routes.if_name,
                    prev_self_v4,
                    changed_v4,
                    prev_self_v6,
                    changed_v6,
                );
                Err(e)
            }
        }
    }

    fn install_pre_tun_exit_killswitch(&mut self, routes: &HostRoutes) -> Result<(), HostNetError> {
        if !valid_if_name(&routes.if_name) {
            return Err(HostNetError::Route(format!(
                "invalid interface name: {:?}",
                routes.if_name
            )));
        }
        let underlay_fib = configured_freebsd_underlay_fib();
        let pre_routes = HostRoutes {
            if_name: routes.if_name.clone(),
            exit_node_configured: true,
            exit_node_allow_lan_access: routes.exit_node_allow_lan_access,
            local_subnets: routes.local_subnets.clone(),
            local_subnets_v6: routes.local_subnets_v6.clone(),
            ..Default::default()
        };
        // Adopt any surviving kernel FIB-0 `/1` blackhole routes BEFORE planning/FIB checks so
        // an early error never leaves `has_active_exit_killswitch` reporting `false` (`[H-12]`).
        self.adopt_existing_blackhole_routes(&pre_routes.if_name)?;
        let (desired_v4, desired_v6) = plan_freebsd_routes(&pre_routes, underlay_fib)?;
        if let Some(fib) = underlay_fib {
            verify_freebsd_underlay_fib_usable(fib)?;
        }
        let post_del_err = self.reconcile_routes_with(
            &pre_routes.if_name,
            &desired_v4,
            &desired_v6,
            run_route_verb_v4,
            run_route_verb_v6,
        )?;
        if let Some(old_v4) = self.installed_self_v4.take() {
            run_ifconfig_ignore(&ifconfig_v4_del_argv(&pre_routes.if_name, old_v4.addr()));
        }
        if let Some(old_v6) = self.installed_self_v6.take() {
            run_ifconfig_ignore(&ifconfig_v6_del_argv(&pre_routes.if_name, old_v6.addr()));
        }
        if let Some(err) = post_del_err {
            return Err(err);
        }
        Ok(())
    }

    fn apply_dns(&mut self, dns: &HostDns) -> Result<(), HostNetError> {
        if !dns.if_name.is_empty() && !valid_if_name(&dns.if_name) {
            return Err(HostNetError::Dns(format!(
                "invalid DNS interface name: {:?}",
                dns.if_name
            )));
        }

        let canonical_domain = |raw: &str| raw.trim_end_matches('.').to_ascii_lowercase();
        let search_domains: Vec<String> = dns
            .match_domains
            .iter()
            .filter(|d| {
                let norm = canonical_domain(d);
                !norm.is_empty()
                    && !is_cgnat_overlapping_rev_arpa_domain(&norm)
                    && !dns
                        .route_only_domains
                        .iter()
                        .any(|ro| canonical_domain(ro) == norm)
            })
            .cloned()
            .collect();

        // Validate every domain fail-closed first so malformed input never passes unnoticed.
        for d in &dns.match_domains {
            if !valid_dns_name(d) {
                return Err(HostNetError::Dns(format!("invalid match domain: {d:?}")));
            }
        }

        // `[M-04]`: When `search_domains` is empty (e.g. only `route_only_domains` / `in-addr.arpa`
        // existed) and `exit_global_dns` is `false`, `openresolv` without `search` lines would
        // capture global DNS into `100.100.100.100`! Skip `resolvconf -a` in that case while
        // recording `resolvconf_handled = resolvconf_available()` so `/etc/resolv.conf` fallback
        // does not clobber global DNS either.
        let wants_dns =
            !dns.nameservers.is_empty() && (dns.exit_global_dns || !search_domains.is_empty());

        if !wants_dns {
            if self.has_blackhole_or_stuck_exit_killswitch() {
                return Err(HostNetError::Dns(
                    "refusing to clear openresolv DNS while exit-node kill-switch is active".into(),
                ));
            }
            if let Some(prev_if) = self.resolvconf_if.take() {
                run_resolvconf_del_ignore(&prev_if);
            }
            if resolvconf_available() {
                run_resolvconf_del_ignore(STANDBY_RESOLVCONF_IF);
            }
            self.resolvconf_handled = !dns.nameservers.is_empty()
                && !dns.match_domains.is_empty()
                && resolvconf_available();
            return Ok(());
        }

        if !valid_if_name(&dns.if_name) {
            return Err(HostNetError::Dns(format!(
                "invalid DNS interface name: {:?}",
                dns.if_name
            )));
        }
        let payload = resolvconf_stdin(&dns.nameservers, &search_domains)?;

        if !resolvconf_available() {
            if let Some(prev_if) = self.resolvconf_if.take() {
                run_resolvconf_del_ignore(&prev_if);
            }
            self.resolvconf_handled = false;
            tracing::debug!(
                "FreeBSD openresolv unavailable or disabled; deferring to /etc/resolv.conf manager"
            );
            return Ok(());
        }

        // Add the replacement fragment BEFORE deleting `prev_if` or `keelstandby0` so exit-node
        // transitions never expose a cleartext DNS leak window (`[H-15]`).
        run_resolvconf_add(&dns.if_name, dns.exit_global_dns, &payload)?;
        if let Some(prev_if) = self.resolvconf_if.replace(dns.if_name.clone())
            && prev_if != dns.if_name
        {
            run_resolvconf_del_ignore(&prev_if);
        }
        if dns.if_name != STANDBY_RESOLVCONF_IF {
            run_resolvconf_del_ignore(STANDBY_RESOLVCONF_IF);
        }
        self.resolvconf_handled = true;
        Ok(())
    }

    fn active_self_v4s(&self) -> Vec<Ipv4Addr> {
        match self.installed_self_v4 {
            Some(v4) if !v4.addr().is_unspecified() => vec![v4.addr()],
            _ => Vec::new(),
        }
    }

    fn dns_backend_active(&self) -> bool {
        self.resolvconf_if.is_some() || self.resolvconf_handled
    }

    fn adopt_exit_killswitch_hint(&mut self, if_name: &str) {
        if self.if_name.is_empty() && valid_if_name(if_name) {
            self.if_name.push_str(if_name);
        }
    }

    fn has_active_exit_killswitch(&mut self) -> bool {
        let if_name = self.if_name.clone();
        if self.adopt_existing_blackhole_routes(&if_name).is_err() {
            return true;
        }
        self.installed_routes_v4
            .iter()
            .any(|r| r.net.prefix_len() <= 1)
            || self
                .installed_routes_v6
                .iter()
                .any(|r| r.net.prefix_len() <= 1)
            || self
                .pending_rm_v4
                .iter()
                .any(|(_, r)| r.net.prefix_len() <= 1)
            || self
                .pending_rm_v6
                .iter()
                .any(|(_, r)| r.net.prefix_len() <= 1)
    }

    fn teardown(&mut self) {
        self.resolvconf_handled = false;
        let if_name = self.if_name.clone();
        self.pending_rm_v6.retain(|(old_if, entry)| {
            !route_delete_succeeded_or_absent(run_route_verb_v6("delete", old_if, *entry))
        });
        self.pending_rm_v4.retain(|(old_if, entry)| {
            !route_delete_succeeded_or_absent(run_route_verb_v4("delete", old_if, *entry))
        });
        self.installed_routes_v6.retain(|&entry| {
            !route_delete_succeeded_or_absent(run_route_verb_v6("delete", &if_name, entry))
        });
        self.installed_routes_v4.retain(|&entry| {
            !route_delete_succeeded_or_absent(run_route_verb_v4("delete", &if_name, entry))
        });
        let killswitch_stuck = self.has_active_exit_killswitch();
        if let Some(prev_if) = self.resolvconf_if.take() {
            if !killswitch_stuck {
                run_resolvconf_del_ignore(&prev_if);
            } else if prev_if != STANDBY_RESOLVCONF_IF {
                if resolvconf_available() && set_freebsd_standby_resolvconf(true).is_ok() {
                    run_resolvconf_del_ignore(&prev_if);
                    self.resolvconf_if = Some(STANDBY_RESOLVCONF_IF.to_owned());
                } else {
                    self.resolvconf_if = Some(prev_if);
                }
            } else {
                self.resolvconf_if = Some(prev_if);
            }
        }
        if !killswitch_stuck && resolvconf_available() {
            run_resolvconf_del_ignore(STANDBY_RESOLVCONF_IF);
        }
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

    #[test]
    fn h09_reconcile_routes_uses_in_place_change_adds_before_deletes_and_rolls_back() {
        let mut host = FreeBsdHostNet::new();
        let low_if = TrackedRouteV4 {
            net: IPV4_LOW_HALF,
            target: RouteTarget::Interface,
        };
        let high_if = TrackedRouteV4 {
            net: IPV4_HIGH_HALF,
            target: RouteTarget::Interface,
        };
        let old_sub = TrackedRouteV4 {
            net: "10.10.0.0/16".parse().unwrap(),
            target: RouteTarget::Interface,
        };
        let mut ops = Vec::new();
        assert!(
            host.reconcile_routes_with(
                "keel0",
                &[low_if, high_if, old_sub],
                &[],
                |verb, ifn, r| {
                    ops.push(format!("{verb}:{ifn}:{}:{:?}", r.net, r.target));
                    Ok(())
                },
                |_, _, _| Ok(()),
            )
            .unwrap()
            .is_none()
        );
        ops.clear();

        // Transition `/1` halves to Blackhole + add `10.20.0.0/16` + drop `10.10.0.0/16`:
        // must `change` `/1` halves in place and `add` `10.20.0.0/16` BEFORE deleting `10.10.0.0/16`.
        let low_bh = TrackedRouteV4 {
            net: IPV4_LOW_HALF,
            target: RouteTarget::Blackhole,
        };
        let high_bh = TrackedRouteV4 {
            net: IPV4_HIGH_HALF,
            target: RouteTarget::Blackhole,
        };
        let new_sub = TrackedRouteV4 {
            net: "10.20.0.0/16".parse().unwrap(),
            target: RouteTarget::Interface,
        };
        assert!(
            host.reconcile_routes_with(
                "keel0",
                &[low_bh, high_bh, new_sub],
                &[],
                |verb, ifn, r| {
                    ops.push(format!("{verb}:{ifn}:{}:{:?}", r.net, r.target));
                    Ok(())
                },
                |_, _, _| Ok(()),
            )
            .unwrap()
            .is_none()
        );
        assert_eq!(
            ops,
            vec![
                "change:keel0:0.0.0.0/1:Blackhole",
                "change:keel0:128.0.0.0/1:Blackhole",
                "add:keel0:10.20.0.0/16:Interface",
                "delete:keel0:10.10.0.0/16:Interface",
            ]
        );

        // Failing midway on `add` must revert in-place `change`s and never delete existing routes.
        ops.clear();
        let bad_sub = TrackedRouteV4 {
            net: "10.30.0.0/16".parse().unwrap(),
            target: RouteTarget::Interface,
        };
        let err = host.reconcile_routes_with(
            "keel0",
            &[low_if, high_if, bad_sub],
            &[],
            |verb, ifn, r| {
                ops.push(format!("{verb}:{ifn}:{}:{:?}", r.net, r.target));
                if verb == "add" && r.net == bad_sub.net {
                    return Err(HostNetError::Route("simulated add failure".to_owned()));
                }
                Ok(())
            },
            |_, _, _| Ok(()),
        );
        assert!(err.is_err());
        assert_eq!(
            ops,
            vec![
                "change:keel0:0.0.0.0/1:Interface",
                "change:keel0:128.0.0.0/1:Interface",
                "add:keel0:10.30.0.0/16:Interface",
                "change:keel0:128.0.0.0/1:Blackhole",
                "change:keel0:0.0.0.0/1:Blackhole",
            ]
        );
        assert_eq!(host.installed_routes_v4, vec![low_bh, high_bh, new_sub]);
    }

    #[test]
    fn h18_adopt_existing_blackhole_routes_adopts_loopback_blackholes() {
        let mut host = FreeBsdHostNet::new();
        host.adopt_existing_blackhole_routes_with(
            "keel0",
            |net| {
                if net == IPV4_LOW_HALF || net == IPV4_HIGH_HALF {
                    Ok(Some(
                        "mask: 128.0.0.0\ngateway: 127.0.0.1\nflags: <UP,GATEWAY,STATIC,BLACKHOLE>\n"
                            .to_owned(),
                    ))
                } else {
                    Ok(None)
                }
            },
            |net| {
                if net == IPV6_LOW_HALF || net == IPV6_HIGH_HALF {
                    Ok(Some(
                        "mask: 8000::\ngateway: ::1\nflags: <UP,GATEWAY,STATIC,BLACKHOLE>\n"
                            .to_owned(),
                    ))
                } else {
                    Ok(None)
                }
            },
        )
        .unwrap();
        assert_eq!(host.if_name, "keel0");
        assert_eq!(host.installed_routes_v4.len(), 2);
        assert_eq!(host.installed_routes_v6.len(), 2);
        assert!(
            host.installed_routes_v4
                .iter()
                .all(|r| r.target == RouteTarget::Blackhole)
        );
        assert!(
            host.installed_routes_v6
                .iter()
                .all(|r| r.target == RouteTarget::Blackhole)
        );
    }

    #[test]
    fn h15_standby_resolvconf_if_is_valid() {
        assert!(valid_if_name(STANDBY_RESOLVCONF_IF));
    }

    #[test]
    fn post_b654850_freebsd_adopts_slash1_interface_and_ignores_non_exit_routes() {
        let mut host = FreeBsdHostNet::new();
        host.installed_routes_v4.push(TrackedRouteV4 {
            net: "10.20.0.0/24".parse().unwrap(),
            target: RouteTarget::Interface,
        });
        host.if_name = "keel0".to_owned();
        // Wait: on Linux/macOS `/sbin/route` is absent, so `adopt_existing_blackhole_routes` returns `Ok(())`.
        assert!(
            !host.has_active_exit_killswitch(),
            "non-exit /24 route must not trigger active exit kill-switch"
        );
        host.installed_routes_v4.clear();
        host.if_name.clear();
        host.adopt_existing_blackhole_routes_with(
            "",
            |net| {
                if net == IPV4_LOW_HALF {
                    Ok(Some(
                        "mask: 128.0.0.0\ninterface: keel0\nflags: <UP,STATIC>\n".to_owned(),
                    ))
                } else {
                    Ok(None)
                }
            },
            |_| Ok(None),
        )
        .unwrap();
        assert_eq!(host.if_name, "keel0");
        assert_eq!(
            host.installed_routes_v4,
            vec![TrackedRouteV4 {
                net: IPV4_LOW_HALF,
                target: RouteTarget::Interface,
            }]
        );
        assert!(host.has_active_exit_killswitch());
        assert!(
            host.adopt_existing_blackhole_routes_with(
                "keel0",
                |_| Err(HostNetError::Route("boom".to_owned())),
                |_| Ok(None),
            )
            .is_err()
        );
    }

    #[test]
    fn post_93fc38e_freebsd_route_delete_error_propagates_and_custom_tun_hint() {
        let mut host = FreeBsdHostNet::new();
        host.adopt_exit_killswitch_hint("keelcustom0");
        assert_eq!(host.if_name, "keelcustom0");

        let r4 = TrackedRouteV4 {
            net: IPV4_LOW_HALF,
            target: RouteTarget::Blackhole,
        };
        host.installed_routes_v4.push(r4);
        let err = host
            .reconcile_routes_with(
                "keelcustom0",
                &[],
                &[],
                |op, _, _| {
                    if op == "delete" {
                        Err(HostNetError::Route("permission denied".to_owned()))
                    } else {
                        Ok(())
                    }
                },
                |_, _, _| Ok(()),
            )
            .unwrap()
            .unwrap();
        assert!(err.to_string().contains("permission denied"));
        assert_eq!(host.installed_routes_v4, vec![r4]);

        // "not in table" is treated as already removed and succeeds cleanly.
        assert!(
            host.reconcile_routes_with(
                "keelcustom0",
                &[],
                &[],
                |_, _, _| Err(HostNetError::Route("not in table".to_owned())),
                |_, _, _| Ok(()),
            )
            .unwrap()
            .is_none()
        );
        assert!(host.installed_routes_v4.is_empty());
    }

    #[test]
    fn post_e7ead44_freebsd_post_commit_delete_error_tracks_pending_rm_and_commits_if_name() {
        let mut host = FreeBsdHostNet::new();
        let old_if_route = TrackedRouteV4 {
            net: IPV4_HIGH_HALF,
            target: RouteTarget::Blackhole,
        };
        host.if_name = "keel_old0".to_owned();
        host.installed_routes_v4.push(old_if_route);

        let new_route = TrackedRouteV4 {
            net: IPV4_LOW_HALF,
            target: RouteTarget::Interface,
        };
        // Interface switch where obsolete route deletion on `keel_old0` fails after commit:
        // must return `Ok(Some(err))` (not `Err`), commit `new_route` + `keel_new0`, and track
        // `(keel_old0, old_if_route)` in `pending_rm_v4` for retry.
        let del_err = host
            .reconcile_routes_with(
                "keel_new0",
                &[new_route],
                &[],
                |op, ifn, _| {
                    if op == "delete" && ifn == "keel_old0" {
                        Err(HostNetError::Route("ebusy".to_owned()))
                    } else {
                        Ok(())
                    }
                },
                |_, _, _| Ok(()),
            )
            .unwrap()
            .expect("post-commit delete failure must be returned in Ok(Some(..))");
        assert!(del_err.to_string().contains("ebusy"));
        assert_eq!(host.if_name, "keel_new0");
        assert_eq!(host.installed_routes_v4, vec![new_route]);
        assert_eq!(
            host.pending_rm_v4,
            vec![("keel_old0".to_owned(), old_if_route)]
        );
        assert!(host.has_active_exit_killswitch());

        // Next reconcile retries `pending_rm_v4` and clears it once deletion succeeds.
        let mut retried = Vec::new();
        assert!(
            host.reconcile_routes_with(
                "keel_new0",
                &[new_route],
                &[],
                |op, ifn, r| {
                    retried.push((op.to_owned(), ifn.to_owned(), r));
                    Ok(())
                },
                |_, _, _| Ok(()),
            )
            .unwrap()
            .is_none()
        );
        assert_eq!(
            retried,
            vec![("delete".to_owned(), "keel_old0".to_owned(), old_if_route)]
        );
        assert!(host.pending_rm_v4.is_empty());
    }

    #[test]
    fn post_33064f1_blackhole_preserved_across_if_rename_and_upgraded_via_change() {
        let mut host = FreeBsdHostNet::new();
        let bh = TrackedRouteV4 {
            net: IPV4_LOW_HALF,
            target: RouteTarget::Blackhole,
        };
        let iface_route = TrackedRouteV4 {
            net: IPV4_LOW_HALF,
            target: RouteTarget::Interface,
        };
        host.installed_routes_v4 = vec![bh];
        host.if_name = "keel_old0".to_owned();

        // Keeping Blackhole across interface rename emits zero add/delete calls.
        let mut ops = Vec::new();
        assert!(
            host.reconcile_routes_with(
                "keel_new0",
                &[bh],
                &[],
                |op, ifn, r| {
                    ops.push((op.to_owned(), ifn.to_owned(), r));
                    Ok(())
                },
                |_, _, _| Ok(()),
            )
            .unwrap()
            .is_none()
        );
        assert!(ops.is_empty());
        assert_eq!(host.installed_routes_v4, vec![bh]);

        // Transitioning Blackhole -> Interface across interface rename uses `change` (never `add` / `delete`).
        let mut ops2 = Vec::new();
        assert!(
            host.reconcile_routes_with(
                "keel_final0",
                &[iface_route],
                &[],
                |op, ifn, r| {
                    ops2.push((op.to_owned(), ifn.to_owned(), r));
                    Ok(())
                },
                |_, _, _| Ok(()),
            )
            .unwrap()
            .is_none()
        );
        assert_eq!(
            ops2,
            vec![("change".to_owned(), "keel_final0".to_owned(), iface_route)]
        );
        assert_eq!(host.installed_routes_v4, vec![iface_route]);
    }

    #[test]
    fn post_7f7a06a_pending_rm_readd_uses_change_not_add() {
        let mut host = FreeBsdHostNet::new();
        let entry = TrackedRouteV4 {
            net: IPV4_LOW_HALF,
            target: RouteTarget::Blackhole,
        };
        host.pending_rm_v4.push(("keel_old0".to_owned(), entry));
        let mut ops = Vec::new();
        assert!(
            host.reconcile_routes_with(
                "keel_new0",
                &[entry],
                &[],
                |op, ifn, r| {
                    ops.push((op.to_owned(), ifn.to_owned(), r));
                    Ok(())
                },
                |_, _, _| Ok(()),
            )
            .unwrap()
            .is_none()
        );
        assert_eq!(
            ops,
            vec![("change".to_owned(), "keel_new0".to_owned(), entry)]
        );
    }

    #[test]
    fn post_35f8b10_apply_dns_empty_refuses_while_exit_killswitch_active() {
        let mut host = FreeBsdHostNet::new();
        host.installed_routes_v4.push(TrackedRouteV4 {
            net: IPV4_LOW_HALF,
            target: RouteTarget::Blackhole,
        });
        let err = host
            .apply_dns(&HostDns {
                if_name: "keel0".to_owned(),
                nameservers: vec![],
                match_domains: vec![],
                route_only_domains: vec![],
                exit_global_dns: false,
            })
            .expect_err("must refuse clearing DNS while exit killswitch is active");
        assert!(
            err.to_string().contains("exit-node kill-switch"),
            "got: {err}"
        );
    }

    #[test]
    fn post_44e71b3_apply_dns_empty_allows_live_interface_exit_route_clear() {
        let mut host = FreeBsdHostNet::new();
        host.installed_routes_v4.push(TrackedRouteV4 {
            net: IPV4_LOW_HALF,
            target: RouteTarget::Interface,
        });
        host.installed_routes_v4.push(TrackedRouteV4 {
            net: IPV4_HIGH_HALF,
            target: RouteTarget::Interface,
        });
        assert!(
            !host.has_blackhole_or_stuck_exit_killswitch(),
            "live interface-routed exit default must not block DNS clearing"
        );
        assert!(
            host.has_active_exit_killswitch(),
            "teardown still treats live interface-routed exit default as active"
        );
        assert!(
            host.apply_dns(&HostDns {
                if_name: "keel0".to_owned(),
                nameservers: vec![],
                match_domains: vec![],
                route_only_domains: vec![],
                exit_global_dns: false,
            })
            .is_ok()
        );
    }

    #[test]
    fn post_b9dc61e_v6_live_exit_symmetry_allows_v6_only_live_clear() {
        let mut host = FreeBsdHostNet::new();
        host.installed_routes_v6.push(TrackedRouteV6 {
            net: IPV6_LOW_HALF,
            target: RouteTarget::Blackhole,
        });
        assert!(host.has_blackhole_or_stuck_exit_killswitch());
        host.installed_routes_v6.push(TrackedRouteV6 {
            net: IPV6_HIGH_HALF,
            target: RouteTarget::Interface,
        });
        assert!(
            host.has_blackhole_or_stuck_exit_killswitch(),
            "half-blackholed IPv6 family must still block DNS clear"
        );
        host.installed_routes_v6 = vec![
            TrackedRouteV6 {
                net: IPV6_LOW_HALF,
                target: RouteTarget::Interface,
            },
            TrackedRouteV6 {
                net: IPV6_HIGH_HALF,
                target: RouteTarget::Interface,
            },
        ];
        host.installed_routes_v4 = vec![
            TrackedRouteV4 {
                net: IPV4_LOW_HALF,
                target: RouteTarget::Blackhole,
            },
            TrackedRouteV4 {
                net: IPV4_HIGH_HALF,
                target: RouteTarget::Blackhole,
            },
        ];
        assert!(
            !host.has_blackhole_or_stuck_exit_killswitch(),
            "live IPv6 exit pair allows DNS clear while IPv4 is blackholed"
        );
        host.installed_routes_v4 = vec![
            TrackedRouteV4 {
                net: IPV4_LOW_HALF,
                target: RouteTarget::Interface,
            },
            TrackedRouteV4 {
                net: IPV4_HIGH_HALF,
                target: RouteTarget::Interface,
            },
        ];
        host.installed_routes_v6 = vec![
            TrackedRouteV6 {
                net: IPV6_LOW_HALF,
                target: RouteTarget::Blackhole,
            },
            TrackedRouteV6 {
                net: IPV6_HIGH_HALF,
                target: RouteTarget::Blackhole,
            },
        ];
        assert!(
            !host.has_blackhole_or_stuck_exit_killswitch(),
            "live IPv4 exit pair allows DNS clear while IPv6 is blackholed"
        );
        host.installed_routes_v6 = vec![TrackedRouteV6 {
            net: IPV6_LOW_HALF,
            target: RouteTarget::Blackhole,
        }];
        assert!(
            host.has_blackhole_or_stuck_exit_killswitch(),
            "single-half IPv6 blackhole must block DNS clear"
        );
    }

    #[test]
    fn post_d4ccb32_single_half_live_interface_route_blocks_dns_clear() {
        let mut host = FreeBsdHostNet::new();
        host.installed_routes_v4.push(TrackedRouteV4 {
            net: IPV4_LOW_HALF,
            target: RouteTarget::Interface,
        });
        assert!(host.has_blackhole_or_stuck_exit_killswitch());
        let mut host6 = FreeBsdHostNet::new();
        host6.installed_routes_v6.push(TrackedRouteV6 {
            net: IPV6_HIGH_HALF,
            target: RouteTarget::Interface,
        });
        assert!(host6.has_blackhole_or_stuck_exit_killswitch());
    }
}
