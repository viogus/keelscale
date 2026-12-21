//! Host route + DNS programming for TUN transport mode.
//!
//! In TUN mode the kernel TUN interface exists but the OS has no FIB entries
//! steering tailnet/subnet/exit prefixes into it, and the stub resolver has no
//! MagicDNS pointer. This crate is the single host-integration chokepoint
//! (the host-side analogue of `ts_forwarder`'s `RealDialer`): it programs the
//! routing table and system resolver, and reverses them on teardown.
//!
//! Programs host IPv4 routes (plus optional Linux IPv6 dual-stack routes and
//! fail-closed exit-node kill-switch rules) and split-DNS resolver configuration.
//! Programming is fail-closed — a partial apply must roll back before returning
//! `Err`, and an unsupported platform returns a typed `Unsupported` error (never
//! a silent no-op success that would leave a TUN pumping on an unrouted interface).

#![cfg_attr(not(test), deny(clippy::unwrap_used))]

use core::net::Ipv4Addr;

use ipnet::{Ipv4Net, Ipv6Net};

#[cfg(target_os = "macos")]
mod macos;
// The FreeBSD, Linux, and RTNETLINK modules are compiled everywhere so their pure wire codec,
// rule specs, routing state machines, and resolver argv/stdin builders are exercised on
// every dev box and in CI; only live socket/Command dispatch is OS-gated.
mod freebsd;
mod linux;
mod netlink;
#[cfg(target_os = "freebsd")]
pub use freebsd::{
    configured_freebsd_underlay_fib, freebsd_resolvconf_available, set_freebsd_standby_resolvconf,
    set_freebsd_user_cookie,
};

#[cfg(not(target_os = "freebsd"))]
pub fn freebsd_resolvconf_available() -> bool {
    false
}

#[cfg(not(target_os = "freebsd"))]
pub fn set_freebsd_standby_resolvconf(_enable: bool) -> Result<(), HostNetError> {
    Ok(())
}
#[doc(hidden)]
pub use netlink::fuzz;
// Windows route/DNS programming is a future bead: `host_net()` returns
// `Unsupported` on Windows rather than a silent no-op success.

/// Host-FIB routes to steer into the TUN interface.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct HostRoutes {
    /// Name of the TUN interface routes are steered into (e.g. `keel0`).
    pub if_name: String,
    /// This node's own tailnet IPv4 address, as a host prefix.
    pub self_v4: Ipv4Net,
    /// Tailnet/subnet/exit IPv4 prefixes to route into the interface.
    pub routed: Vec<Ipv4Net>,
    /// Optional dual-stack tailnet IPv6 host prefix (`/128`) assigned to the TUN interface on Linux.
    pub self_v6: Option<Ipv6Net>,
    /// Optional dual-stack tailnet/subnet IPv6 prefixes routed into the TUN interface on Linux.
    pub routed_v6: Vec<Ipv6Net>,
    /// Local IPv4 subnets advertised by this node (protected via `table 5280` `throw` routes when
    /// an exit node is active with `exit_node_allow_lan_access == false` so LAN interfaces such as
    /// `br-lan` are not locked out).
    pub local_subnets: Vec<Ipv4Net>,
    /// Local IPv6 subnets advertised by this node (protected via `table 5280` `throw` routes on exit).
    pub local_subnets_v6: Vec<Ipv6Net>,
    /// Whether non-default LAN routes in the `main` table stay reachable (`pref 5260`) while an
    /// exit-node default route is installed. Defaults to `false` (block LAN access when using exit).
    pub exit_node_allow_lan_access: bool,
    /// Whether an exit node is configured (`env.exit_node().is_some()`), even before peers arrive
    /// or while the selected exit peer's `/0` is absent/expired (keeps Linux fail-closed kill switch).
    pub exit_node_configured: bool,
}

/// System-resolver programming for the TUN interface. IPv4 nameservers only.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct HostDns {
    /// Name of the TUN interface the resolver is programmed for (e.g. `utun9`).
    pub if_name: String,
    /// IPv4 nameservers (typically the MagicDNS address `100.100.100.100`).
    pub nameservers: Vec<Ipv4Addr>,
    /// Domains for which queries are directed to `nameservers`.
    pub match_domains: Vec<String>,
    /// Subset of [`match_domains`](Self::match_domains) representing routing-only split-DNS
    /// suffixes (from `DnsConfig::routes`, not `search_domains`) so `systemd-resolved` can prefix
    /// them with `~` instead of adding them to the search path.
    pub route_only_domains: Vec<String>,
    /// Route ALL non-tailnet DNS queries through `nameservers` (active exit-node anti-leak DNS
    /// capture: `~.` + `default-route true` on `systemd-resolved`, `no-resolv` + `server=` on
    /// OpenWrt `dnsmasq`).
    pub exit_global_dns: bool,
}

/// Errors that may be encountered during host networking operations.
#[derive(Debug, thiserror::Error)]
pub enum HostNetError {
    /// No host-networking implementation exists for this platform yet.
    #[error("host networking not supported on this platform yet")]
    Unsupported,
    /// A route programming command failed.
    #[error("route program command failed: {0}")]
    Route(String),
    /// A DNS programming command failed.
    #[error("dns program command failed: {0}")]
    Dns(String),
    /// Enumerating the host's network interfaces failed.
    #[error("interface enumeration failed: {0}")]
    Interfaces(String),
    /// An IO error was encountered.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// The single host-integration chokepoint. Implementations MUST be reversible
/// and fail-closed: `apply_*` rolls back its own partial state on error, and
/// `teardown` reverses everything installed.
pub trait HostNet: Send + Sync {
    /// Program host-FIB routes steering `routes` into the TUN interface.
    ///
    /// On error the implementation MUST roll back any partial state it
    /// installed before returning.
    fn apply_routes(&mut self, routes: &HostRoutes) -> Result<(), HostNetError>;

    /// Install a fail-closed Linux exit-node kill-switch (`table 5280` `/1` blackholes, optional
    /// LAN `RTN_THROW` carve-outs, and RPDB rules `5240..5267`) BEFORE the TUN interface exists or
    /// `self_v4` is known from control.
    ///
    /// No-op (`Ok(())`) on non-Linux platforms. On error the implementation MUST roll back any
    /// partial state it staged while preserving pre-existing crash-recovery rules.
    fn install_pre_tun_exit_killswitch(
        &mut self,
        _routes: &HostRoutes,
    ) -> Result<(), HostNetError> {
        Ok(())
    }

    /// Program the system resolver for the TUN interface.
    ///
    /// On error the implementation MUST roll back any partial state it
    /// installed before returning.
    fn apply_dns(&mut self, dns: &HostDns) -> Result<(), HostNetError>;

    /// Reverse everything previously installed via `apply_*`.
    fn teardown(&mut self);

    /// Return all self IPv4 addresses currently active on the OS TUN interface, ordered with the
    /// primary `peerapi` bind address first, followed by any retained secondary address still live
    /// on the interface during a pending cleanup or rollback.
    ///
    /// Used by `TunActor` to synchronize `up_pump` MagicDNS source validation and `peerapi`
    /// listeners even when `apply_routes` returns `Err` on a post-commit cleanup step or retains a
    /// staged address during double-fault rollback.
    fn active_self_v4s(&self) -> Vec<Ipv4Addr> {
        Vec::new()
    }

    /// Return the set of `NETLINK_ROUTE` `nl_pid` port IDs owned by this `HostNet` instance so
    /// [`HostTamperSocket`] can ignore self-originated kernel multicast echoes (`0 Hz`).
    #[cfg(target_os = "linux")]
    fn own_netlink_pids(&self) -> Option<std::sync::Arc<OwnNetlinkPids>> {
        None
    }

    /// Whether a host split-DNS backend (`systemd-resolved`, OpenWrt `dnsmasq`, or macOS `scutil`)
    /// is actively programmed right now (`false` when deferred on Linux without an active backend).
    fn dns_backend_active(&self) -> bool {
        true
    }

    /// Whether a fail-closed exit-node kill-switch is currently armed in the host routing table
    /// or RPDB (including partially installed or pre-existing crash-recovery rules).
    fn has_active_exit_killswitch(&mut self) -> bool {
        false
    }

    /// Supply a candidate TUN interface name hint so a fresh `HostNet` handle can probe/adopt
    /// custom `--tun` interface `/1` exit routes (e.g. FreeBSD crash/standby recovery).
    fn adopt_exit_killswitch_hint(&mut self, _if_name: &str) {}
}

/// The tailnet's CGNAT range `100.64.0.0/10` (Go `tsaddr.CGNATRange`).
///
/// Every node address control hands out comes from it, so this is both the range
/// [`has_cgnat_interface`] looks for on interfaces that are not ours and the prefix a caller folds
/// its per-peer `/32`s into. It lives HERE, in the host-integration crate, and is `pub` so the
/// route-building caller uses this one definition rather than spelling the literal again — the
/// same reason this crate's `expand_routes` is shared: the two cannot then drift apart.
pub const CGNAT_RANGE: Ipv4Net = Ipv4Net::new_assert(Ipv4Addr::new(100, 64, 0, 0), 10);

pub(crate) const IPV4_LOW_HALF: Ipv4Net = Ipv4Net::new_assert(Ipv4Addr::new(0, 0, 0, 0), 1);
pub(crate) const IPV4_HIGH_HALF: Ipv4Net = Ipv4Net::new_assert(Ipv4Addr::new(128, 0, 0, 0), 1);
pub(crate) const IPV6_LOW_HALF: Ipv6Net = Ipv6Net::new_assert(core::net::Ipv6Addr::UNSPECIFIED, 1);
pub(crate) const IPV6_HIGH_HALF: Ipv6Net =
    Ipv6Net::new_assert(core::net::Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0), 1);

/// Whether any interface OTHER than `exclude_if_name` is operationally up and carries an IPv4
/// prefix overlapping `100.64.0.0/10`.
///
/// Ports Go `net/netmon`'s `HasCGNATInterface`, which walks the interface list and reports whether
/// a non-Tailscale, up interface uses the CGNAT range. The caller uses it to decide whether the
/// single `/10` host route may replace the per-peer `/32`s: if something else on this host already
/// routes part of CGNAT space, the coarse route would hijack it.
///
/// Enumeration is `if_addrs::get_if_addrs` — the same `getifaddrs(3)` wrapper `ts_magicsock` uses
/// to enumerate local disco candidates, so this adds no crate to the workspace and no process
/// spawn to the apply path. An enumeration failure is an `Err`, never a silent `false`: the caller
/// must be able to tell "nothing else uses CGNAT" from "could not look", and it treats the two
/// differently.
pub fn has_cgnat_interface(exclude_if_name: &str) -> Result<bool, HostNetError> {
    let ifaces = if_addrs::get_if_addrs()
        .map_err(|e| HostNetError::Interfaces(format!("get_if_addrs failed: {e}")))?;
    Ok(any_cgnat_interface(&ifaces, exclude_if_name))
}

/// The predicate half of [`has_cgnat_interface`], over an already-enumerated interface list.
///
/// Split out so the rule is unit-tested against fixed interface sets on every platform rather than
/// against whatever the build host happens to have plugged in (the same pure-core/thin-syscall
/// split the `route`/`scutil` argv builders use).
///
/// Three filters, each Go's:
///
/// * **not us** — our own TUN always holds a CGNAT `/32` (this node's tailnet address), so counting
///   it would make the answer unconditionally "yes" and the check a no-op. The exclusion is the
///   interface name the caller just created, which is exact for OUR interface — the only one it
///   claims to identify. Go excludes a wider set: its `isTailscaleInterface` name/address heuristic
///   matches ANY Tailscale-family interface, so a second `tailscaled` on the same host is skipped
///   there and counted here. The divergence is deliberate and one-directional — it can only make
///   this node DECLINE the coarse route, never install a `/10` that hijacks another interface — and
///   a node sharing a host with a second Tailscale implementation keeping its per-peer `/32`s is
///   the conservative end of that trade.
/// * **up** — Go skips `!i.IsUp()`. A down interface is not carrying anything for the `/10` to
///   steal. `is_oper_up` is POSIX `IFF_RUNNING` rather than Go's `IFF_UP`, so an administratively
///   up interface with no carrier is skipped here and counted there. That difference can only
///   *permit* the coarse route, and only for an interface that is not currently passing traffic.
/// * **overlapping** — Go compares with `Prefix.Overlaps`, not `Contains`, so an interface whose
///   prefix is shorter than `/10` and COVERS the CGNAT range counts as much as one sitting inside
///   it. IPv6 interface addresses cannot overlap a v4 prefix and are skipped.
pub(crate) fn any_cgnat_interface(ifaces: &[if_addrs::Interface], exclude_if_name: &str) -> bool {
    ifaces.iter().any(|iface| {
        if iface.name == exclude_if_name || !iface.is_oper_up() {
            return false;
        }
        let if_addrs::IfAddr::V4(v4) = &iface.addr else {
            return false;
        };
        // A prefix length the kernel reports as out of range is not a reason to answer "nothing
        // else uses CGNAT"; fall back to the address as a host route, which still catches the
        // common case of an address sitting inside the range.
        let net = Ipv4Net::new(v4.ip, v4.prefixlen)
            .unwrap_or_else(|_| Ipv4Net::new_assert(v4.ip, 32))
            .trunc();
        CGNAT_RANGE.contains(&net.network()) || net.contains(&CGNAT_RANGE.network())
    })
}

/// Expand a desired routed set for installation into the host FIB.
///
/// A literal default route `0.0.0.0/0` is NOT installed verbatim. On Linux that
/// would clobber the host's real default and be awkward to reverse; on macOS
/// `route add -inet 0.0.0.0/0` returns `EEXIST` when a default already exists,
/// which (under our fail-closed posture) would prevent the exit-node TUN from
/// coming up at all. Instead `/0` is expanded to the classic VPN split-default
/// pair `0.0.0.0/1` + `128.0.0.0/1`, which together cover the whole address
/// space and win by longest-prefix-match over the real `/0` without deleting it
/// — trivially reversible by removing the two halves. Any non-`/0` prefix passes
/// through unchanged. Shared by both platform impls so the behavior cannot drift.
// Compiled unconditionally because `mod linux` shares these pure route helpers across
// platforms; unit tests also exercise them on every target.
#[cfg_attr(
    not(any(target_os = "macos", target_os = "linux", target_os = "freebsd", test)),
    allow(dead_code)
)]
pub(crate) fn expand_routes(routed: &[Ipv4Net]) -> Vec<Ipv4Net> {
    let mut out = Vec::with_capacity(routed.len() + 1);
    let mut push_unique = |net: Ipv4Net| {
        if !out.contains(&net) {
            out.push(net);
        }
    };
    for raw in routed {
        let net = raw.trunc();
        if net.prefix_len() == 0 {
            push_unique(IPV4_LOW_HALF);
            push_unique(IPV4_HIGH_HALF);
        } else {
            push_unique(net);
        }
    }
    out
}

#[cfg_attr(
    not(any(target_os = "linux", target_os = "freebsd", test)),
    allow(dead_code)
)]
pub(crate) fn expand_routes_v6(routed: &[Ipv6Net]) -> Vec<Ipv6Net> {
    let mut out = Vec::with_capacity(routed.len() + 1);
    let mut push_unique = |net: Ipv6Net| {
        if !out.contains(&net) {
            out.push(net);
        }
    };
    for raw in routed {
        let net = raw.trunc();
        if net.prefix_len() == 0 {
            push_unique(IPV6_LOW_HALF);
            push_unique(IPV6_HIGH_HALF);
        } else {
            push_unique(net);
        }
    }
    out
}

/// Validate a DNS match/search domain before it is placed into a privileged
/// resolver-programming argv or `scutil` stdin script.
///
/// This is the host-side anti-leak chokepoint's input guard: `match_domains`
/// originate from the (untrusted) control server, and the `scutil` script is a
/// newline-delimited interpreter — a domain containing a newline could inject a
/// `scutil` verb (e.g. repoint the system global resolver). A leading `-` could
/// be parsed by `resolvectl`/`ip` as an option, and `~.` is systemd-resolved's
/// "route all DNS here" wildcard. We accept only strict DNS names: non-empty,
/// `<= 253` bytes, dot-separated labels of `[a-z0-9-]` (`1..=63` bytes each),
/// and never a leading `-`. Anything else is rejected so `apply_dns` fails
/// closed rather than feeding the interpreter attacker-shaped input.
// Only the macOS and Linux implementations program routes and DNS, so on any other target
// (Windows) this would be dead code. The unit tests below still run on every target.
#[cfg_attr(
    not(any(target_os = "macos", target_os = "linux", target_os = "freebsd", test)),
    allow(dead_code)
)]
/// Reject broad reverse-DNS apexes that would hijack all IPv4 or IPv6 PTR lookups.
pub fn is_forbidden_broad_reverse_domain(dom: &str) -> bool {
    let norm = dom.trim_end_matches('.');
    norm.eq_ignore_ascii_case("arpa")
        || norm.eq_ignore_ascii_case("in-addr.arpa")
        || norm.eq_ignore_ascii_case("ip6.arpa")
        || norm.eq_ignore_ascii_case("100.in-addr.arpa")
}

pub(crate) fn valid_dns_name(s: &str) -> bool {
    let host = s.strip_suffix('.').unwrap_or(s);
    if s.is_empty()
        || s.len() > 253
        || host.is_empty()
        || host.starts_with('-')
        || !host.contains('.')
        || is_forbidden_broad_reverse_domain(host)
    {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

/// Partition `domains` into `(valid, invalid)` entries per strict DNS name rules, preserving order.
/// Allows runtime split-DNS programming to warn and skip a single malformed control-pushed domain
/// instead of aborting MagicDNS setup for all valid domains.
pub fn filter_valid_dns_domains(domains: Vec<String>) -> (Vec<String>, Vec<String>) {
    let mut valid = Vec::with_capacity(domains.len());
    let mut invalid = Vec::new();
    for dom in domains {
        if valid_dns_name(&dom) {
            valid.push(dom);
        } else {
            invalid.push(dom);
        }
    }
    (valid, invalid)
}

/// Whether `dom` names a reverse DNS zone inside `100.64.0.0/10` (`<64..=127>.100.in-addr.arpa`).
pub fn is_cgnat_rev_arpa_domain(dom: &str) -> bool {
    let trimmed = dom.trim_end_matches('.');
    let Some((prefix, suffix)) = trimmed
        .len()
        .checked_sub(".100.in-addr.arpa".len())
        .and_then(|idx| trimmed.split_at_checked(idx))
    else {
        return false;
    };
    if !suffix.eq_ignore_ascii_case(".100.in-addr.arpa") {
        return false;
    }
    let second_octet = prefix.rsplit('.').next().unwrap_or("");
    !second_octet.starts_with('0')
        && second_octet
            .parse::<u8>()
            .is_ok_and(|oct| (64..=127).contains(&oct))
}

/// Whether `dom` is a CGNAT reverse zone or the covering `100.in-addr.arpa` apex that must be
/// suppressed whenever another interface already uses `100.64.0.0/10` (`Red-Team 4 #3`).
pub fn is_cgnat_overlapping_rev_arpa_domain(dom: &str) -> bool {
    let trimmed = dom.trim_end_matches('.');
    trimmed.eq_ignore_ascii_case("100.in-addr.arpa") || is_cgnat_rev_arpa_domain(trimmed)
}

/// Resolve a Unix network interface name to its non-zero kernel index via `if_nametoindex`.
#[cfg(unix)]
pub fn interface_index(if_name: &str) -> Option<core::num::NonZeroU32> {
    let c_name = std::ffi::CString::new(if_name).ok()?;
    // SAFETY: `c_name` is a valid NUL-terminated C string living for the duration of the call;
    // `if_nametoindex` reads it without retaining the pointer and returns 0 when not found.
    let idx = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
    core::num::NonZeroU32::new(idx)
}

/// Validate a TUN interface name before it is passed to Linux `if_nametoindex`
/// / `resolvectl` or macOS route-programming argv. The name is normally
/// kernel-assigned (`utunN`/`tailscaleN`) but is embedder-influenced via
/// `TunConfig.name`, so guard it: `1..=15` bytes (`IFNAMSIZ - 1`),
/// ASCII `[A-Za-z0-9._-]` only, never a leading `-`/`.` or `..` (which CLI tools or paths
/// could misinterpret). Rejecting keeps `apply_*` fail-closed.
// Compiled unconditionally because `mod linux` imports `valid_if_name`; unit tests also
// exercise it on every target.
#[cfg_attr(
    not(any(target_os = "macos", target_os = "linux", target_os = "freebsd", test)),
    allow(dead_code)
)]
pub(crate) fn valid_if_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 15
        && !s.starts_with('-')
        && !s.starts_with('.')
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Validate a Keelscale / Tailscale TUN interface name for standalone crash cleanup.
pub(crate) fn valid_tun_cleanup_name(s: &str) -> bool {
    valid_if_name(s) && (s.starts_with("keel") || s.starts_with("tailscale"))
}

/// Idempotently remove residual policy routing rules (`5240..=5267`), `table 5280` routes, and the
/// named TUN link after an unclean daemon exit. Refuses interface names not starting with `keel` or
/// `tailscale` and refuses to flush `table 5280` if critical kill-switch rules are shadowed.
pub fn cleanup_host_net(if_name: &str) -> Result<(), HostNetError> {
    if !valid_tun_cleanup_name(if_name) {
        return Err(HostNetError::Route(format!(
            "refusing cleanup-net on invalid interface name {if_name:?} (must be 1..=15 ASCII [A-Za-z0-9._-] starting with 'keel' or 'tailscale')"
        )));
    }
    #[cfg(target_os = "linux")]
    {
        linux::cleanup_crash_net(if_name)
    }
    #[cfg(target_os = "freebsd")]
    {
        freebsd::cleanup_crash_net(if_name)
    }
    #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
    {
        Ok(())
    }
}

#[cfg(target_os = "linux")]
pub use netlink::OwnNetlinkPids;
#[cfg(target_os = "linux")]
pub use netlink::sys::{HostTamperSocket, HostTamperState};

/// Construct the platform implementation. Returns a typed `Unsupported` error
/// (NOT a silent success) on platforms without an implementation yet.
pub fn host_net() -> Result<Box<dyn HostNet>, HostNetError> {
    #[cfg(target_os = "macos")]
    {
        Ok(Box::new(macos::MacOsHostNet::new()))
    }
    #[cfg(target_os = "linux")]
    {
        Ok(Box::new(linux::LinuxHostNet::new()))
    }
    #[cfg(target_os = "freebsd")]
    {
        Ok(Box::new(freebsd::FreeBsdHostNet::new()))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "freebsd")))]
    {
        Err(HostNetError::Unsupported)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn types_construct() {
        let routes = HostRoutes {
            if_name: "utun9".to_owned(),
            self_v4: "100.64.0.1/32".parse().unwrap(),
            routed: vec!["100.64.0.0/10".parse().unwrap()],
            ..Default::default()
        };
        assert_eq!(routes.if_name, "utun9");
        assert_eq!(routes.routed.len(), 1);

        let dns = HostDns {
            if_name: "utun9".to_owned(),
            nameservers: vec![Ipv4Addr::new(100, 100, 100, 100)],
            match_domains: vec!["ts.net".to_owned()],
            ..Default::default()
        };
        assert_eq!(dns.nameservers.len(), 1);
        assert_eq!(dns.match_domains, vec!["ts.net".to_owned()]);

        // Defaults are available for both types.
        let default_routes = HostRoutes::default();
        let default_dns = HostDns::default();
        assert!(default_routes.routed.is_empty());
        assert!(default_dns.nameservers.is_empty());
    }

    /// On macOS the platform implementation is wired (stream S2), so
    /// `host_net()` returns an `Ok` implementation rather than `Unsupported`.
    #[cfg(target_os = "macos")]
    #[test]
    fn host_net_is_supported_on_macos() {
        assert!(host_net().is_ok());
    }

    /// On Linux the platform implementation is wired (stream S3), so
    /// `host_net()` returns an `Ok` implementation rather than `Unsupported`.
    #[cfg(target_os = "linux")]
    #[test]
    fn host_net_is_supported_on_linux() {
        assert!(host_net().is_ok());
    }

    #[cfg(target_os = "freebsd")]
    #[test]
    fn host_net_is_supported_on_freebsd() {
        assert!(host_net().is_ok());
    }

    /// On platforms still without an implementation (e.g. Windows — a future
    /// bead), `host_net()` returns a typed `Unsupported` error, never a silent
    /// success.
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "freebsd")))]
    #[test]
    fn host_net_is_unsupported_for_now() {
        assert!(matches!(host_net().err(), Some(HostNetError::Unsupported)));
    }

    /// Build an up IPv4 interface fixture. `prefixlen` is what the kernel reports; the netmask is
    /// derived from it so the two cannot disagree.
    fn iface(name: &str, ip: &str, prefixlen: u8) -> if_addrs::Interface {
        iface_with_status(name, ip, prefixlen, if_addrs::IfOperStatus::Up)
    }

    /// As [`iface`], with the operational status spelled out.
    fn iface_with_status(
        name: &str,
        ip: &str,
        prefixlen: u8,
        oper_status: if_addrs::IfOperStatus,
    ) -> if_addrs::Interface {
        let ip: Ipv4Addr = ip.parse().unwrap();
        if_addrs::Interface {
            name: name.to_owned(),
            addr: if_addrs::IfAddr::V4(if_addrs::Ifv4Addr {
                ip,
                netmask: Ipv4Net::new(ip, prefixlen).unwrap().netmask(),
                prefixlen,
                broadcast: None,
            }),
            index: None,
            oper_status,
            is_p2p: false,
            #[cfg(windows)]
            adapter_name: String::new(),
        }
    }

    /// A host running this fork: loopback, a LAN interface, and our own TUN holding this node's
    /// tailnet `/32`. Addresses outside CGNAT space come from the RFC 5737 documentation ranges.
    fn host_with_our_tun() -> Vec<if_addrs::Interface> {
        vec![
            iface("lo0", "127.0.0.1", 8),
            iface("en0", "192.0.2.17", 24),
            iface("utun9", "100.64.0.1", 32),
        ]
    }

    /// The base case, and the reason the exclusion exists: our own TUN always holds a CGNAT `/32`,
    /// so without excluding it by name the answer would be "yes" on every node and the coarse
    /// route would never be selected.
    #[test]
    fn cgnat_scan_ignores_our_own_tun() {
        assert!(
            !any_cgnat_interface(&host_with_our_tun(), "utun9"),
            "only our own TUN uses CGNAT space: nothing else can be hijacked by the /10"
        );
        assert!(
            any_cgnat_interface(&host_with_our_tun(), "utun7"),
            "with our TUN not excluded, its own CGNAT /32 reads as someone else's"
        );
    }

    /// Another VPN already routing part of CGNAT space is exactly what the probe is for:
    /// installing `100.64.0.0/10` would steal its traffic.
    ///
    /// The headline fixture is `ppp0`, an interface Go's `isTailscaleInterface` does NOT match
    /// either, so this pins the rule on a case where this code and upstream agree. The `utun3`
    /// fixture below is the deliberate divergence documented on [`any_cgnat_interface`]: a
    /// `utun*` holding a Tailscale address is exactly what `isTailscaleInterface` exists to skip,
    /// so upstream would ignore it and we count it. Pinned so the difference is a decision on
    /// record rather than something a later reader discovers.
    #[test]
    fn cgnat_scan_finds_another_interfaces_cgnat_address() {
        let mut foreign = host_with_our_tun();
        foreign.push(iface("ppp0", "100.72.0.9", 32));
        assert!(
            any_cgnat_interface(&foreign, "utun9"),
            "a non-Tailscale interface inside CGNAT space makes the coarse /10 unsafe"
        );

        let mut second_tailscale = host_with_our_tun();
        second_tailscale.push(iface("utun3", "100.72.0.9", 32));
        assert!(
            any_cgnat_interface(&second_tailscale, "utun9"),
            "a SECOND Tailscale-family interface counts here though `isTailscaleInterface` \
             would skip it upstream: the narrower exclusion can only decline the /10"
        );
    }

    /// A down interface is not using the range (Go skips `!i.IsUp()`), and a SUPERNET of CGNAT
    /// space counts even though none of its own addresses is inside the range (Go compares with
    /// `Prefix.Overlaps`, not `Contains`).
    #[test]
    fn cgnat_scan_honours_oper_status_and_overlapping_supernets() {
        let mut down = host_with_our_tun();
        down.push(iface_with_status(
            "utun3",
            "100.72.0.9",
            32,
            if_addrs::IfOperStatus::Down,
        ));
        assert!(
            !any_cgnat_interface(&down, "utun9"),
            "a down interface is not using the range"
        );

        // A /8 around a CGNAT address: its NETWORK address is outside the /10, so only the
        // second half of the overlap test (the interface prefix covering the range) can catch it.
        let mut supernet = host_with_our_tun();
        supernet.push(iface("en6", "100.64.0.9", 8));
        assert!(
            any_cgnat_interface(&supernet, "utun9"),
            "an interface whose prefix covers CGNAT space overlaps it"
        );
    }

    /// An IPv6 interface address cannot overlap a v4 prefix, and an empty list is simply "no".
    #[test]
    fn cgnat_scan_skips_v6_and_handles_an_empty_list() {
        assert!(!any_cgnat_interface(&[], "utun9"));
        let v6 = vec![if_addrs::Interface {
            name: "en0".to_owned(),
            addr: if_addrs::IfAddr::V6(if_addrs::Ifv6Addr {
                ip: "2001:db8::1".parse().unwrap(),
                netmask: "ffff:ffff:ffff:ffff::".parse().unwrap(),
                prefixlen: 64,
                broadcast: None,
            }),
            index: None,
            oper_status: if_addrs::IfOperStatus::Up,
            is_p2p: false,
            #[cfg(windows)]
            adapter_name: String::new(),
        }];
        assert!(!any_cgnat_interface(&v6, "utun9"));
    }

    /// The syscall half really runs on this host: enumeration succeeds and the answer is a plain
    /// bool, not an error. Asserting only that it is `Ok` keeps the test host-independent (what
    /// the box has plugged in is not ours to pin) while still exercising the real `getifaddrs`
    /// path the caller depends on.
    #[test]
    fn has_cgnat_interface_enumerates_this_host() {
        assert!(
            has_cgnat_interface("ts-rs-no-such-interface").is_ok(),
            "enumerating the host's interfaces must succeed on a supported platform"
        );
    }

    #[test]
    fn expand_routes_splits_default() {
        let routed: Vec<Ipv4Net> = vec!["0.0.0.0/0".parse().unwrap()];
        let split = expand_routes(&routed);
        assert_eq!(
            split,
            vec![
                "0.0.0.0/1".parse::<Ipv4Net>().unwrap(),
                "128.0.0.0/1".parse::<Ipv4Net>().unwrap(),
            ]
        );
        // Never a literal /0 reaches the FIB (would clobber the host default / EEXIST on macOS).
        assert!(!split.iter().any(|n| n.prefix_len() == 0));
    }

    #[test]
    fn expand_routes_passes_through_non_default() {
        let routed: Vec<Ipv4Net> = vec![
            "100.64.0.0/10".parse().unwrap(),
            "192.168.1.0/24".parse().unwrap(),
        ];
        assert_eq!(expand_routes(&routed), routed);
    }

    #[test]
    fn expand_routes_mixed() {
        let routed: Vec<Ipv4Net> =
            vec!["10.0.0.0/24".parse().unwrap(), "0.0.0.0/0".parse().unwrap()];
        assert_eq!(
            expand_routes(&routed),
            vec![
                "10.0.0.0/24".parse::<Ipv4Net>().unwrap(),
                "0.0.0.0/1".parse::<Ipv4Net>().unwrap(),
                "128.0.0.0/1".parse::<Ipv4Net>().unwrap(),
            ]
        );
    }

    #[test]
    fn expand_routes_truncates_host_bits_and_deduplicates() {
        let v4: Vec<Ipv4Net> = vec![
            "128.0.0.1/1".parse().unwrap(),
            "10.99.0.5/24".parse().unwrap(),
            "10.99.0.0/24".parse().unwrap(),
            "0.0.0.0/0".parse().unwrap(),
        ];
        assert_eq!(
            expand_routes(&v4),
            vec![
                "128.0.0.0/1".parse::<Ipv4Net>().unwrap(),
                "10.99.0.0/24".parse::<Ipv4Net>().unwrap(),
                "0.0.0.0/1".parse::<Ipv4Net>().unwrap(),
            ]
        );

        let v6: Vec<Ipv6Net> = vec![
            "fd00::5/64".parse().unwrap(),
            "8000::1/1".parse().unwrap(),
            "::/0".parse().unwrap(),
        ];
        assert_eq!(
            expand_routes_v6(&v6),
            vec![
                "fd00::/64".parse::<Ipv6Net>().unwrap(),
                "8000::/1".parse::<Ipv6Net>().unwrap(),
                "::/1".parse::<Ipv6Net>().unwrap(),
            ]
        );
    }

    #[test]
    fn valid_dns_name_accepts_real_domains() {
        assert!(valid_dns_name("ts.net"));
        assert!(valid_dns_name("user.example.com"));
        assert!(valid_dns_name("user.ts.net."));
        assert!(valid_dns_name("a-b.c-d.example"));
    }

    #[test]
    fn valid_dns_name_rejects_injection_and_wildcards() {
        // Newline (scutil verb injection), space, the `~.` resolved wildcard, leading `-`,
        // empty labels, and overlong input must all be rejected.
        assert!(!valid_dns_name("x\nd.add ServerAddresses * 6.6.6.6"));
        assert!(!valid_dns_name("a b"));
        assert!(!valid_dns_name("~."));
        assert!(!valid_dns_name("."));
        assert!(!valid_dns_name("-evil.com"));
        assert!(!valid_dns_name("com"));
        assert!(!valid_dns_name("com."));
        assert!(!valid_dns_name("a-.example.com"));
        assert!(!valid_dns_name(""));
        assert!(!valid_dns_name("a..b"));
        assert!(!valid_dns_name("a.b.."));
        assert!(!valid_dns_name(&"a".repeat(254)));
    }

    #[test]
    fn valid_if_name_accepts_kernel_names_rejects_garbage() {
        assert!(valid_if_name("utun9"));
        assert!(valid_if_name("tailscale0"));
        assert!(valid_if_name("keel-0"));
        assert!(valid_if_name("keel_wg.1"));
        assert!(!valid_if_name("")); // empty
        assert!(!valid_if_name("-i")); // option injection
        assert!(!valid_if_name(".bad")); // leading dot
        assert!(!valid_if_name("a..b")); // path traversal token
        assert!(!valid_if_name("a/b")); // path separator
        assert!(!valid_if_name("eth 0")); // space splits argv
        assert!(!valid_if_name("0123456789abcdef")); // 16 > IFNAMSIZ-1
    }

    #[test]
    fn valid_tun_cleanup_name_and_guard_enforce_tunnel_prefix() {
        assert!(valid_tun_cleanup_name("keel0"));
        assert!(valid_tun_cleanup_name("tailscale0"));
        assert!(valid_tun_cleanup_name("keel-wg.1_a"));
        for bad in [
            "",
            "eth0",
            "br-lan",
            "lo",
            "-keel0",
            ".keel0",
            "keel..0",
            "keel0/foo",
            "keel 0",
            "tailscale0123456",
        ] {
            assert!(!valid_tun_cleanup_name(bad), "expected reject for {bad:?}");
            assert!(cleanup_host_net(bad).is_err(), "expected Err for {bad:?}");
        }
    }
}
