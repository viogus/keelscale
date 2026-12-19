//! Host interface addresses for local self-endpoints, and the address classes that must never be
//! advertised.
//!
//! A socket bound to the unspecified address (`0.0.0.0:port`) has no address of its own a peer
//! could dial. Go's magicsock replaces such a bind with the host's interface addresses
//! (`wgengine/magicsock/magicsock.go` `determineEndpoints`, using `net/netmon/state.go`
//! `LocalAddresses`); [`local_addresses`] ports that selection.

use core::net::{IpAddr, Ipv6Addr};
use std::{collections::HashMap, io, sync::Arc};

/// One address assigned to a host interface: the parts of a `getifaddrs` entry that
/// [`local_addresses`] needs, in a form a test can build.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct InterfaceAddr {
    /// The interface name, e.g. `en0`.
    pub(crate) name: String,
    /// The address assigned to the interface.
    pub(crate) ip: IpAddr,
    /// The address's prefix length.
    pub(crate) prefix_len: u8,
    /// Whether the interface is administratively up (Go: `net.FlagUp`).
    pub(crate) up: bool,
    /// Whether the interface is a loopback interface (Go: `net.FlagLoopback`), whatever the
    /// class of this address.
    pub(crate) loopback_iface: bool,
}

/// Where [`MagicSock`](crate::MagicSock) reads the host's interface addresses. Production reads
/// `getifaddrs` ([`system_interface_addrs`]); tests inject a fixed list.
pub(crate) type InterfaceAddrSource = Arc<dyn Fn() -> io::Result<Vec<InterfaceAddr>> + Send + Sync>;

/// The host's interface addresses, from `getifaddrs`.
///
/// `if_addrs` reports `IFF_RUNNING` as "up" on Unix and does not expose `IFF_LOOPBACK`, while Go
/// selects on `IFF_UP` and `IFF_LOOPBACK`; on Apple and Linux those two flags are read here
/// directly. Elsewhere (Windows, whose operational status is what Go uses there too) the
/// `if_addrs` view stands, with loopback judged by the address.
pub(crate) fn system_interface_addrs() -> io::Result<Vec<InterfaceAddr>> {
    let flags = interface_flags();
    Ok(if_addrs::get_if_addrs()?
        .into_iter()
        .map(|iface| {
            let (up, loopback_iface) = flags
                .get(&iface.name)
                .copied()
                .unwrap_or((iface.is_oper_up(), iface.is_loopback()));
            InterfaceAddr {
                ip: iface.ip(),
                prefix_len: match &iface.addr {
                    if_addrs::IfAddr::V4(a) => a.prefixlen,
                    if_addrs::IfAddr::V6(a) => a.prefixlen,
                },
                up,
                loopback_iface,
                name: iface.name,
            }
        })
        .collect())
}

/// `(IFF_UP, IFF_LOOPBACK)` for each interface name, from `getifaddrs`. Empty if the call fails;
/// the caller then falls back to the `if_addrs` view.
#[cfg(any(target_vendor = "apple", target_os = "linux", target_os = "freebsd"))]
fn interface_flags() -> HashMap<String, (bool, bool)> {
    let mut out = HashMap::new();
    let mut head: *mut libc::ifaddrs = core::ptr::null_mut();
    // SAFETY: `getifaddrs` writes a list head to `head`, which we free once below.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return out;
    }
    let mut cur = head;
    while !cur.is_null() {
        // SAFETY: `cur` is a node of the list `getifaddrs` returned, live until `freeifaddrs`.
        let ifa = unsafe { &*cur };
        if !ifa.ifa_name.is_null() {
            // SAFETY: `ifa_name` is a NUL-terminated string owned by the list.
            let name = unsafe { core::ffi::CStr::from_ptr(ifa.ifa_name) };
            let flags = ifa.ifa_flags as libc::c_int;
            out.insert(
                name.to_string_lossy().into_owned(),
                (flags & libc::IFF_UP != 0, flags & libc::IFF_LOOPBACK != 0),
            );
        }
        cur = ifa.ifa_next;
    }
    // SAFETY: `head` came from a successful `getifaddrs` and is freed exactly once.
    unsafe { libc::freeifaddrs(head) };
    out
}

#[cfg(not(any(target_vendor = "apple", target_os = "linux", target_os = "freebsd")))]
fn interface_flags() -> HashMap<String, (bool, bool)> {
    HashMap::new()
}

/// Bridges spawned by Docker (`docker network create`) are always `br-` plus 12 hex digits.
/// OpenWrt's LAN bridge is `br-lan` (`"lan"` is 3 non-hex bytes), which must NEVER be skipped.
fn is_docker_bridge(name: &str) -> bool {
    matches!(
        name.strip_prefix("br-"),
        Some(id) if id.len() == 12 && id.bytes().all(|b| b.is_ascii_hexdigit())
    )
}

/// Go's `isProblematicInterface` (`net/netmon/state.go:38-53`), plus container and virtual
/// bridge interfaces (`docker*`, `veth*`, `virbr*`, `cni*`, `podman*`, `flannel*`, `cali*`,
/// `cilium*`, `lxcbr*`, and `br-<12 hex>`) that never carry real peer-reachable underlay traffic
/// (while explicitly keeping OpenWrt's `br-lan`).
pub(crate) fn is_problematic_interface(name: &str) -> bool {
    name.starts_with("zt")
        || name == "wt0"
        || name.starts_with("keel")
        || name.starts_with("tailscale")
        || name.starts_with("docker")
        || is_docker_bridge(name)
        || name.starts_with("veth")
        || name.starts_with("virbr")
        || name.starts_with("cni")
        || name.starts_with("podman")
        || name.starts_with("flannel")
        || name.starts_with("cali")
        || name.starts_with("cilium")
        || name.starts_with("lxcbr")
        || name.starts_with("pflog")
        || name.starts_with("pfsync")
        || name.starts_with("enc")
        || (cfg!(windows) && name.contains("ZeroTier"))
}

/// Go's `tsaddr.IsTailscaleIP`: the CGNAT range `100.64.0.0/10` minus the ChromeOS VM range
/// `100.115.92.0/23`, and the Tailscale ULA `fd7a:115c:a1e0::/48`. A tailnet address is reachable
/// only through the tailnet, so offering it as an underlay endpoint is circular.
pub(crate) fn is_tailscale_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            let cgnat = o[0] == 100 && (o[1] & 0xc0) == 64;
            let chromeos_vm = o[0] == 100 && o[1] == 115 && (o[2] & 0xfe) == 92;
            cgnat && !chromeos_vm
        }
        IpAddr::V6(v6) => is_tailscale_ula(v6),
    }
}

/// Whether `ip` lies in Tailscale's reserved ULA prefix `fd7a:115c:a1e0::/48`.
pub(crate) fn is_tailscale_ula(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    s[0] == 0xfd7a && s[1] == 0x115c && s[2] == 0xa1e0
}

/// The interface addresses a wildcard-bound socket can be reached at, in Go's order: Go's
/// `LocalAddresses` "regular" set.
///
/// Skips down, loopback and problematic interfaces, Tailscale addresses, loopback addresses and
/// IPv6 link-local.
/// IPv4 link-local and IPv6 unique-local addresses are used only when nothing else is (Go: "AWS
/// Lambda and Azure App Services use NAT with these"). At most two IPv6 addresses per subnet are
/// kept. Go's further fallback to loopback when there is no address at all is not ported: a
/// loopback endpoint is useless to every remote peer (see [`is_advertisable`]).
pub(crate) fn local_addresses(ifaces: &[InterfaceAddr]) -> Vec<IpAddr> {
    let mut regular4 = Vec::new();
    let mut regular6 = Vec::new();
    let mut linklocal4 = Vec::new();
    let mut ula6 = Vec::new();
    let mut per_subnet6: HashMap<(String, Ipv6Addr), usize> = HashMap::new();

    for iface in ifaces {
        if !iface.up || is_problematic_interface(&iface.name) {
            continue;
        }
        let ip = iface.ip.to_canonical();
        if is_tailscale_ip(ip) || ip.is_loopback() || iface.loopback_iface {
            continue;
        }
        match ip {
            IpAddr::V4(v4) if v4.is_link_local() => linklocal4.push(ip),
            IpAddr::V6(v6) if v6.is_unicast_link_local() => {}
            IpAddr::V6(v6) if v6.is_unique_local() => ula6.push(ip),
            IpAddr::V4(_) => regular4.push(ip),
            IpAddr::V6(v6) => {
                let count = per_subnet6
                    .entry((iface.name.clone(), mask_v6(v6, iface.prefix_len)))
                    .or_default();
                if *count < 2 {
                    regular6.push(ip);
                }
                *count += 1;
            }
        }
    }
    if regular4.is_empty() && regular6.is_empty() {
        regular4 = linklocal4;
        regular6 = ula6;
    }
    let mut regular: Vec<IpAddr> = regular4.into_iter().chain(regular6).collect();
    regular.sort();
    regular.dedup();
    regular
}

/// `ip` masked to its first `prefix_len` bits.
fn mask_v6(ip: Ipv6Addr, prefix_len: u8) -> Ipv6Addr {
    let bits = u128::from(ip);
    let mask = match prefix_len {
        0 => 0,
        n if n >= 128 => u128::MAX,
        n => u128::MAX << (128 - u32::from(n)),
    };
    Ipv6Addr::from(bits & mask)
}

/// Whether `ip` may appear in an endpoint advertised to control or sent in a `CallMeMaybe`.
///
/// Never: the unspecified address, multicast, IPv4 broadcast. Loopback only when the socket is
/// itself bound to loopback, which only a same-host peer can use; this matches Go, which
/// advertises a concrete bind address as it is (`magicsock.go` `determineEndpoints`) and never
/// takes loopback from interface enumeration while any other address exists.
/// Whether `v6` is a forbidden overlay/translation/IMDS IPv6 target (`fd7a:115c:a1e0::/48`,
/// AWS EC2 IPv6 IMDS `fd00:ec2::254`, well-known NAT64 `64:ff9b::/96`, RFC 8215 local NAT64
/// `64:ff9b:1::/48`, SIIT IPv4-translated `::ffff:0:0:0/96`, Teredo `2001::/32`, 6to4 `2002::/16`,
/// RFC 6666 discard `100::/64`, or IPv4-compatible `::/96` excluding `::1` and `::`) (`[M-14]`).
pub(crate) fn is_forbidden_v6_special(v6: Ipv6Addr) -> bool {
    let seg = v6.segments();
    let is_nat64 = (seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2..6] == [0, 0, 0, 0])
        || (seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001);
    let is_v4_compat = seg[..6] == [0, 0, 0, 0, 0, 0] && !v6.is_loopback() && !v6.is_unspecified();
    let is_siit = seg[..6] == [0, 0, 0, 0, 0xffff, 0];
    let is_teredo = seg[0] == 0x2001 && seg[1] == 0x0000;
    let is_6to4 = seg[0] == 0x2002;
    let is_discard = seg[..4] == [0x0100, 0, 0, 0];
    let is_aws_imds_v6 = seg == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254];
    is_tailscale_ula(v6)
        || is_nat64
        || is_v4_compat
        || is_siit
        || is_teredo
        || is_6to4
        || is_discard
        || is_aws_imds_v6
}

pub(crate) fn is_advertisable(ip: IpAddr, bound_to_loopback: bool) -> bool {
    let ip = ip.to_canonical();
    match ip {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            if v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || oct == [169, 254, 169, 254]
                || oct[0] == 0
                || oct[0] >= 240
                || oct == [168, 63, 129, 16]
                || is_tailscale_ip(IpAddr::V4(v4))
            {
                return false;
            }
            !v4.is_loopback() || bound_to_loopback
        }
        IpAddr::V6(v6) => {
            if v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unicast_link_local()
                || is_forbidden_v6_special(v6)
            {
                return false;
            }
            !v6.is_loopback() || bound_to_loopback
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn iface(name: &str, ip: &str, prefix_len: u8) -> InterfaceAddr {
        InterfaceAddr {
            name: name.into(),
            ip: ip.parse().unwrap(),
            prefix_len,
            up: true,
            loopback_iface: name.starts_with("lo"),
        }
    }

    #[test]
    fn local_addresses_follows_go_selection() {
        let mut down = iface("en7", "192.168.60.5", 24);
        down.up = false;
        let ifaces = [
            iface("lo0", "127.0.0.1", 8),
            iface("lo0", "::1", 128),
            iface("en0", "fe80::1", 64),
            iface("en0", "192.168.50.76", 24),
            iface("en0", "2001:db8:1::1", 64),
            iface("en0", "2001:db8:1::2", 64),
            iface("en0", "2001:db8:1::3", 64),
            iface("en0", "fd00::1", 64),
            iface("en5", "169.254.10.20", 16),
            iface("utun4", "100.101.102.103", 32),
            iface("utun4", "fd7a:115c:a1e0::1", 128),
            iface("zt0", "10.147.17.5", 24),
            // A private service address aliased onto the loopback interface.
            iface("lo0", "10.200.0.1", 32),
            down,
        ];
        let got: Vec<String> = local_addresses(&ifaces)
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(got, ["192.168.50.76", "2001:db8:1::1", "2001:db8:1::2"]);
    }

    #[test]
    fn local_addresses_falls_back_to_link_local_v4_and_ula() {
        let ifaces = [
            iface("lo0", "127.0.0.1", 8),
            iface("en0", "169.254.10.20", 16),
            iface("en0", "fd00::1", 64),
            iface("en0", "fe80::1", 64),
        ];
        let got: Vec<String> = local_addresses(&ifaces)
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(got, ["169.254.10.20", "fd00::1"]);
    }

    #[test]
    fn problematic_interfaces_follow_go() {
        assert!(is_problematic_interface("zt3jnx2ce"));
        assert!(is_problematic_interface("wt0"));
        assert!(!is_problematic_interface("en0"));
        assert_eq!(
            is_problematic_interface("ZeroTier One [8056c2e21c000001]"),
            cfg!(windows)
        );
    }

    #[test]
    fn container_and_virtual_bridges_are_excluded_while_br_lan_is_kept() {
        for blocked in [
            "docker0",
            "docker1",
            "br-0123456789ab",
            "veth99aabb",
            "virbr0",
            "cni0",
            "podman0",
            "flannel.1",
            "cali123",
            "cilium_host",
            "lxcbr0",
        ] {
            assert!(
                is_problematic_interface(blocked),
                "{blocked} must be excluded"
            );
        }
        for kept in ["br-lan", "br0", "pppoe-wan", "eth0", "en0"] {
            assert!(!is_problematic_interface(kept), "{kept} must be kept");
        }

        let ifaces = [
            iface("pppoe-wan", "192.0.2.17", 32),
            iface("docker0", "172.17.0.1", 16),
            iface("br-0123456789ab", "172.18.0.1", 16),
            iface("br-lan", "192.168.10.1", 24),
        ];
        let got: Vec<String> = local_addresses(&ifaces)
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(got, ["192.0.2.17", "192.168.10.1"]);
    }

    /// The production source reports `IFF_UP` and `IFF_LOOPBACK` as Go reads them: the
    /// loopback interface is flagged as such and up. Only that invariant is checked, so the test
    /// does not depend on the host's other interfaces staying put.
    #[cfg(any(target_vendor = "apple", target_os = "linux", target_os = "freebsd"))]
    #[test]
    fn system_source_reads_up_and_loopback_flags() {
        let addrs = system_interface_addrs().unwrap();
        let lo = addrs
            .iter()
            .find(|a| a.ip.is_loopback())
            .expect("a loopback address");
        assert!(lo.loopback_iface && lo.up, "{lo:?}");
    }

    #[test]
    fn chromeos_vm_range_is_not_a_tailscale_ip() {
        assert!(is_tailscale_ip("100.64.0.1".parse().unwrap()));
        assert!(is_tailscale_ip("100.127.255.254".parse().unwrap()));
        assert!(!is_tailscale_ip("100.115.92.7".parse().unwrap()));
        assert!(!is_tailscale_ip("192.0.2.1".parse().unwrap()));
    }

    #[test]
    fn is_advertisable_rejects_unusable_classes() {
        for s in ["0.0.0.0", "::", "224.0.0.1", "ff02::1", "255.255.255.255"] {
            assert!(!is_advertisable(s.parse().unwrap(), true), "{s}");
        }
        assert!(!is_advertisable("127.0.0.1".parse().unwrap(), false));
        assert!(!is_advertisable("::ffff:127.0.0.1".parse().unwrap(), false));
        assert!(is_advertisable("127.0.0.1".parse().unwrap(), true));
        assert!(is_advertisable("192.168.50.76".parse().unwrap(), false));
        assert!(is_advertisable("203.0.113.5".parse().unwrap(), false));
    }
}
