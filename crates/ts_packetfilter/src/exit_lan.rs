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
/// - `0.0.0.0/8` (RFC 1122 "this host"), `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` (RFC 1918)
/// - `100.64.0.0/10` (CGNAT / overlay space; self addresses are exempted via `self_addrs`)
/// - `169.254.0.0/16` (link-local & cloud metadata `169.254.169.254`)
/// - `168.63.129.16/32` (Azure WireServer metadata/DNS/DHCP endpoint)
/// - `127.0.0.0/8` (IPv4 loopback)
/// - `224.0.0.0/4` (multicast), `240.0.0.0/4` (reserved & limited broadcast `255.255.255.255`)
/// - `::/128` (IPv6 unspecified), `::1/128` (IPv6 loopback), `ff00::/8` (IPv6 multicast),
///   `fc00::/7` (IPv6 ULA), `fe80::/10` (IPv6 link-local), `fec0::/10` (deprecated site-local),
///   `100::/64` (RFC 6666 discard-only), `::/96` (IPv4-compatible), `::ffff:0:0:0/96`
///   (IPv4-translated), `64:ff9b::/96` (RFC 6052 Well-Known NAT64), `64:ff9b:1::/48` (RFC 8215
///   Local-Use NAT64), and `2002::/16` (6to4) carrying a private/special embedded IPv4 address.
pub fn is_host_lan_or_special(ip: IpAddr) -> bool {
    match canonicalize_ip(ip) {
        IpAddr::V4(v4) => is_ipv4_host_lan_or_special(v4),
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            let is_nat64_wkp = segs[0] == 0x0064
                && segs[1] == 0xff9b
                && segs[2] == 0
                && segs[3] == 0
                && segs[4] == 0
                && segs[5] == 0;
            let is_nat64_local = segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001;
            let is_ipv4_compat =
                segs[0] == 0 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 && segs[4] == 0 && segs[5] == 0;
            let is_ipv4_translated =
                segs[0] == 0 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 && segs[4] == 0xffff && segs[5] == 0;
            let is_discard = segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0;
            let is_6to4_special = segs[0] == 0x2002 && {
                let embedded = core::net::Ipv4Addr::new(
                    (segs[1] >> 8) as u8,
                    (segs[1] & 0xff) as u8,
                    (segs[2] >> 8) as u8,
                    (segs[2] & 0xff) as u8,
                );
                is_ipv4_host_lan_or_special(embedded)
            };
            v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                || (segs[0] & 0xfe00) == 0xfc00
                || (segs[0] & 0xffc0) == 0xfe80
                || (segs[0] & 0xffc0) == 0xfec0
                || is_nat64_wkp
                || is_nat64_local
                || is_ipv4_compat
                || is_ipv4_translated
                || is_discard
                || is_6to4_special
        }
    }
}

#[inline]
fn is_ipv4_host_lan_or_special(v4: core::net::Ipv4Addr) -> bool {
    let octets = v4.octets();
    let [a, b, _, _] = octets;
    a == 0
        || a == 10
        || a == 127
        || (a == 100 && (b & 0xC0) == 64)
        || (a == 169 && b == 254)
        || octets == [168, 63, 129, 16]
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
        || a >= 224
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

impl<F: Filter> ExitNodeLanFilter<F> {
    #[inline]
    fn is_blocked_dst(&self, dst: IpAddr) -> bool {
        let canonical = canonicalize_ip(dst);
        if !is_host_lan_or_special(canonical) {
            return false;
        }
        if self.self_addrs.contains(&dst)
            || (canonical != dst && self.self_addrs.contains(&canonical))
        {
            return false;
        }
        let exempted = self.exempt_prefixes.iter().any(|pfx| {
            pfx.prefix_len() > 0
                && (pfx.contains(&dst) || (canonical != dst && pfx.contains(&canonical)))
        });
        !exempted
    }
}

impl<F: Filter> Filter for ExitNodeLanFilter<F> {
    fn match_for(&self, info: &PacketInfo, caps: CapIter) -> Option<&str> {
        if self.blocks_transit_dst(info.dst) {
            return None;
        }
        self.inner.match_for(info, caps)
    }

    fn shields_up(&self) -> bool {
        self.inner.shields_up()
    }

    fn is_lockdown(&self) -> bool {
        self.inner.is_lockdown()
    }

    fn blocks_transit_dst(&self, dst: IpAddr) -> bool {
        if self.is_blocked_dst(dst) {
            EXIT_LAN_DROPS_TOTAL.fetch_add(1, Ordering::Relaxed);
            tracing::trace!(
                ?dst,
                "exit-node host-LAN filter: dropping inbound transit packet to unadvertised host-local destination"
            );
            return true;
        }
        self.inner.blocks_transit_dst(dst)
    }

    fn has_transit_dst_filter(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{IpProto, L4Header, LockdownFilter, ShieldsUpFilter};

    #[derive(Clone)]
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
            "0.0.0.0",
            "0.1.2.3",
            "10.0.0.5",
            "100.100.100.200",
            "172.16.1.1",
            "192.168.1.1",
            "169.254.169.254",
            "127.0.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "fd00::1",
            "fe80::1",
            "ff02::1",
            "::1",
            "::ffff:0.0.0.0",
            "::ffff:192.168.1.10",
            "::ffff:169.254.169.254",
            "::ffff:224.0.0.1",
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
        // ShieldsUpFilter canonicalizes IPv4-mapped IPv6 self addresses (C7).
        assert!(
            shielded
                .match_for(&pkt("::ffff:100.64.0.1"), &mut core::iter::empty())
                .is_none()
        );
        // ShieldsUpFilter forwards blocks_transit_dst to inner ExitNodeLanFilter.
        assert!(shielded.blocks_transit_dst("192.168.1.5".parse().unwrap()));
        assert!(!shielded.blocks_transit_dst("1.1.1.1".parse().unwrap()));
        // Box<F> and Arc<F> forward blocks_transit_dst.
        let boxed: alloc::boxed::Box<dyn Filter> = alloc::boxed::Box::new(shielded.clone());
        assert!(boxed.blocks_transit_dst("169.254.169.254".parse().unwrap()));
        let arced: alloc::sync::Arc<dyn Filter> = alloc::sync::Arc::new(shielded);
        assert!(arced.blocks_transit_dst("0.0.0.0".parse().unwrap()));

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

    #[test]
    fn exit_lan_blocks_nat64_and_ipv6_translation_prefixes() {
        for addr in [
            "64:ff9b::169.254.169.254",
            "64:ff9b::192.168.1.1",
            "64:ff9b::1.1.1.1",
            "64:ff9b:1::10.0.0.1",
            "::ffff:0:192.168.1.1",
            "::192.168.1.1",
            "fec0::1",
            "100::1",
            "2002:c0a8:0101::1", // 6to4 embedding 192.168.1.1
            "2002:a9fe:a9fe::1", // 6to4 embedding 169.254.169.254
        ] {
            let ip: IpAddr = addr.parse().unwrap();
            assert!(
                is_host_lan_or_special(ip),
                "{addr} must be blocked by ExitNodeLanFilter"
            );
        }
        // Global unicast IPv6 and 6to4 embedding a public IPv4 remain permitted.
        for addr in ["2606:4700:4700::1111", "2002:0101:0101::1"] {
            let ip: IpAddr = addr.parse().unwrap();
            assert!(
                !is_host_lan_or_special(ip),
                "{addr} must be allowed by ExitNodeLanFilter"
            );
        }
    }

    #[test]
    fn exit_lan_blocks_azure_wireserver_across_v4_and_v6_encodings() {
        for addr in [
            "168.63.129.16",
            "::ffff:168.63.129.16",
            "64:ff9b::168.63.129.16",
            "2002:a83f:8110::1",
        ] {
            let ip: IpAddr = addr.parse().unwrap();
            assert!(
                is_host_lan_or_special(ip),
                "{addr} (Azure WireServer) must be blocked by ExitNodeLanFilter"
            );
        }
        // Adjacent non-WireServer public IPv4 remains allowed.
        assert!(!is_host_lan_or_special("168.63.129.17".parse().unwrap()));
    }

    #[test]
    fn has_transit_dst_filter_and_short_circuit_parity() {
        let plain = AllowAll;
        assert!(!plain.has_transit_dst_filter());

        let exit_f = ExitNodeLanFilter {
            inner: AllowAll,
            self_addrs: alloc::vec![
                "100.64.0.1".parse().unwrap(),
                "192.168.1.1".parse().unwrap(),
            ],
            exempt_prefixes: alloc::vec!["192.168.10.0/24".parse().unwrap()],
        };
        assert!(exit_f.has_transit_dst_filter());

        let shielded_plain = ShieldsUpFilter {
            inner: AllowAll,
            self_addrs: alloc::vec!["100.64.0.1".parse().unwrap()],
        };
        assert!(!shielded_plain.has_transit_dst_filter());

        let shielded_exit = ShieldsUpFilter {
            inner: exit_f.clone(),
            self_addrs: alloc::vec!["100.64.0.1".parse().unwrap()],
        };
        assert!(shielded_exit.has_transit_dst_filter());

        #[cfg(feature = "checking-filter")]
        {
            let checking_exit = crate::CheckingFilter(exit_f.clone(), AllowAll);
            assert!(checking_exit.has_transit_dst_filter());
        }

        let boxed: alloc::boxed::Box<dyn Filter> = alloc::boxed::Box::new(shielded_exit);
        assert!(boxed.has_transit_dst_filter());
        let arced: alloc::sync::Arc<dyn Filter> = alloc::sync::Arc::new(exit_f.clone());
        assert!(arced.has_transit_dst_filter());

        // Short-circuit parity across public IPv4/IPv6, NAT64, 6to4, v4-mapped, self_addrs, and exempt_prefixes.
        let cases = [
            ("1.1.1.1", false),
            ("8.8.8.8", false),
            ("2606:4700:4700::1111", false),
            ("2002:0808:0808::1", false),
            ("64:ff9b::a00:1", true),
            ("2002:0a00:0001::1", true),
            ("::ffff:10.0.0.1", true),
            ("100.64.0.1", false),
            ("::ffff:100.64.0.1", false),
            ("192.168.1.1", false),
            ("::ffff:192.168.1.1", false),
            ("192.168.10.42", false),
            ("::ffff:192.168.10.42", false),
            ("192.168.11.42", true),
        ];
        for (raw, expected_blocked) in cases {
            let ip: IpAddr = raw.parse().unwrap();
            assert_eq!(
                exit_f.blocks_transit_dst(ip),
                expected_blocked,
                "blocks_transit_dst mismatch for {raw}"
            );
        }
    }
}
