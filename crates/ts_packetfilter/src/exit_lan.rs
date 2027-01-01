//! Exit-Node host-LAN isolation filter (`--advertise-exit-node` default-blocks unadvertised
//! host-local private/special subnets unless `--exit-node-allow-host-lan` is explicitly enabled).

use alloc::vec::Vec;
use core::{
    net::IpAddr,
    sync::atomic::{AtomicU64, Ordering},
};

use crate::{Filter, PacketInfo, filter::CapIter};

static EXIT_LAN_DROPS_TOTAL: AtomicU64 = AtomicU64::new(0);

/// Total inbound transit packets dropped by [`ExitNodeLanFilter`] due to targeting an unadvertised
/// host-local private or special destination.
pub fn exit_lan_drops_total() -> u64 {
    EXIT_LAN_DROPS_TOTAL.load(Ordering::Relaxed)
}

#[inline]
fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

/// Returns `true` if `ip` (after canonicalizing IPv4-mapped IPv6 `::ffff:0:0/96`) falls in a
/// host-local private or special address range:
/// - `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` (RFC 1918)
/// - `169.254.0.0/16` (link-local & cloud metadata `169.254.169.254`)
/// - `127.0.0.0/8` (IPv4 loopback)
/// - `fc00::/7` (IPv6 ULA), `fe80::/10` (IPv6 link-local), `::1/128` (IPv6 loopback)
pub fn is_host_lan_or_special(ip: IpAddr) -> bool {
    match canonicalize_ip(ip) {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            a == 10
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192 && b == 168)
                || (a == 169 && b == 254)
                || a == 127
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || (seg0 & 0xfe00) == 0xfc00
                || (seg0 & 0xffc0) == 0xfe80
        }
    }
}

/// A [`Filter`] wrapper active on exit nodes when `--exit-node-allow-host-lan` is `false`.
///
/// Drops inbound transit packets destined to host-local private/special ranges unless the
/// destination is one of [`self_addrs`](Self::self_addrs) or falls inside an explicitly
/// advertised non-default subnet in [`exempt_prefixes`](Self::exempt_prefixes).
#[derive(Debug, Clone)]
pub struct ExitNodeLanFilter<F> {
    /// Underlying filter consulted for permitted destinations.
    pub inner: F,
    /// This node's own overlay/VIP addresses; always delegated to `inner` (handled by ACL /
    /// [`ShieldsUpFilter`](crate::ShieldsUpFilter)).
    pub self_addrs: Vec<IpAddr>,
    /// Explicitly advertised non-default `--advertise-routes` prefixes exempted from host-LAN
    /// isolation. Default routes (`prefix_len == 0`) are ignored defensively.
    pub exempt_prefixes: Vec<ipnet::IpNet>,
}

impl<F: Filter> Filter for ExitNodeLanFilter<F> {
    fn match_for(&self, info: &PacketInfo, caps: CapIter) -> Option<&str> {
        let canonical = canonicalize_ip(info.dst);
        if self.self_addrs.contains(&info.dst) || self.self_addrs.contains(&canonical) {
            return self.inner.match_for(info, caps);
        }
        if is_host_lan_or_special(canonical) {
            let exempted = self.exempt_prefixes.iter().any(|pfx| {
                pfx.prefix_len() > 0 && (pfx.contains(&info.dst) || pfx.contains(&canonical))
            });
            if !exempted {
                EXIT_LAN_DROPS_TOTAL.fetch_add(1, Ordering::Relaxed);
                tracing::trace!(
                    ?info,
                    "exit-node host-LAN filter: dropping inbound transit packet to unadvertised host-local destination"
                );
                return None;
            }
        }
        self.inner.match_for(info, caps)
    }

    fn shields_up(&self) -> bool {
        self.inner.shields_up()
    }

    fn is_lockdown(&self) -> bool {
        self.inner.is_lockdown()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{IpProto, L4Header, LockdownFilter, ShieldsUpFilter};

    struct AllowAll;
    impl Filter for AllowAll {
        fn match_for(&self, _info: &PacketInfo, _caps: CapIter) -> Option<&str> {
            Some("allow-all")
        }
    }

    fn pkt(dst: &str) -> PacketInfo {
        PacketInfo {
            src: "100.64.0.9".parse().unwrap(),
            dst: dst.parse().unwrap(),
            ip_proto: IpProto::TCP,
            port: 443,
            l4: L4Header::Unknown,
        }
    }

    #[test]
    fn blocks_unadvertised_rfc1918_ula_link_local_metadata_and_v4_mapped_v6() {
        let f = ExitNodeLanFilter {
            inner: AllowAll,
            self_addrs: alloc::vec!["100.64.0.1".parse().unwrap()],
            // Even if a caller passes default routes into exempt_prefixes, they must NEVER
            // exempt host-LAN / special destinations.
            exempt_prefixes: alloc::vec![
                "0.0.0.0/0".parse().unwrap(),
                "::/0".parse().unwrap(),
            ],
        };

        let blocked = [
            "10.0.0.5",
            "172.16.1.1",
            "192.168.1.1",
            "169.254.169.254",
            "127.0.0.1",
            "fd00::1",
            "fe80::1",
            "::1",
            "::ffff:192.168.1.10",
            "::ffff:169.254.169.254",
        ];

        let before = exit_lan_drops_total();
        for addr in blocked {
            assert!(
                is_host_lan_or_special(addr.parse().unwrap()),
                "{addr} must be classified as host-LAN/special"
            );
            assert!(
                f.match_for(&pkt(addr), &mut core::iter::empty()).is_none(),
                "{addr} must be blocked when unadvertised"
            );
        }
        assert!(
            exit_lan_drops_total() >= before + blocked.len() as u64,
            "exit_lan_drops_total must increment on each blocked packet"
        );
    }

    #[test]
    fn allows_public_internet_self_addrs_and_explicitly_advertised_subnets() {
        let f = ExitNodeLanFilter {
            inner: AllowAll,
            self_addrs: alloc::vec![
                "100.64.0.1".parse().unwrap(),
                "192.168.1.1".parse().unwrap(),
            ],
            exempt_prefixes: alloc::vec!["192.168.10.0/24".parse().unwrap()],
        };

        for addr in [
            "1.1.1.1",
            "2606:4700:4700::1111",
            "100.64.0.1",
            "192.168.1.1",
            "192.168.10.50",
            "::ffff:192.168.10.50",
        ] {
            assert_eq!(
                f.match_for(&pkt(addr), &mut core::iter::empty()),
                Some("allow-all"),
                "{addr} must be allowed through to inner filter"
            );
        }

        // Unadvertised sibling subnet remains blocked.
        assert!(
            f.match_for(&pkt("192.168.11.50"), &mut core::iter::empty())
                .is_none()
        );

        // Verify shields_up() and is_lockdown() forwarding.
        let shielded = ShieldsUpFilter {
            inner: ExitNodeLanFilter {
                inner: AllowAll,
                self_addrs: alloc::vec!["100.64.0.1".parse().unwrap()],
                exempt_prefixes: alloc::vec![],
            },
            self_addrs: alloc::vec!["100.64.0.1".parse().unwrap()],
        };
        assert!(shielded.shields_up());
        assert!(!shielded.is_lockdown());

        let inner_shielded = ExitNodeLanFilter {
            inner: ShieldsUpFilter {
                inner: AllowAll,
                self_addrs: alloc::vec!["100.64.0.1".parse().unwrap()],
            },
            self_addrs: alloc::vec!["100.64.0.1".parse().unwrap()],
            exempt_prefixes: alloc::vec![],
        };
        assert!(inner_shielded.shields_up());

        let locked = ExitNodeLanFilter {
            inner: LockdownFilter,
            self_addrs: alloc::vec![],
            exempt_prefixes: alloc::vec![],
        };
        assert!(locked.is_lockdown());
        assert!(!locked.shields_up());
    }
}
