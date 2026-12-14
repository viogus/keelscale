//! Differential packet-filter fuzz target: generates structured IPv4/IPv6 rules, capability
//! grants, port ranges, and L4 `PacketInfo` headers from `data`, then asserts `BartFilter` and
//! `BTreeFilter` produce identical decisions on every query and ruleset mutation.
#![no_main]

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use libfuzzer_sys::fuzz_target;
use ts_packetfilter::{
    BTreeFilter, DstMatch, Filter as _, FilterExt as _, FilterStorage as _, FilterStorageExt,
    IpProto, L4Header, PacketInfo, Rule, SrcMatch, bart::BartFilter,
};

struct Cursor<'a>(&'a [u8]);

impl Cursor<'_> {
    fn byte(&mut self) -> u8 {
        if let Some((&first, rest)) = self.0.split_first() {
            self.0 = rest;
            first
        } else {
            0
        }
    }

    fn u16_be(&mut self) -> u16 {
        u16::from_be_bytes([self.byte(), self.byte()])
    }

    fn ip(&mut self) -> IpAddr {
        let b0 = self.byte();
        let b1 = self.byte();
        if (b0 & 1) == 0 {
            IpAddr::V4(Ipv4Addr::new(100, 64 + (b0 & 0x3f), b1 & 0x07, b1 & 0x0f))
        } else {
            IpAddr::V6(Ipv6Addr::new(
                0xfd7a,
                0x115c,
                0xa1e0,
                0,
                0,
                0,
                u16::from(b0 & 0x03),
                u16::from(b1 & 0x0f),
            ))
        }
    }

    fn ip_net(&mut self) -> IpNet {
        match self.ip() {
            IpAddr::V4(v4) => {
                let pfx = self.byte() % 33;
                IpNet::V4(Ipv4Net::new(v4, pfx).expect("pfx <= 32").trunc())
            }
            IpAddr::V6(v6) => {
                let pfx = self.byte() % 129;
                IpNet::V6(Ipv6Net::new(v6, pfx).expect("pfx <= 128").trunc())
            }
        }
    }

    fn proto(&mut self) -> IpProto {
        match self.byte() % 6 {
            0 => IpProto::TCP,
            1 => IpProto::UDP,
            2 => IpProto::ICMP,
            3 => IpProto::ICMPV6,
            4 => IpProto::SCTP,
            _ => IpProto::new(i64::from(self.byte())),
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let mut cur = Cursor(data);
    let mut bart = BartFilter::default();
    let mut btree = BTreeFilter::default();

    let n_sets = usize::from(cur.byte() % 3) + 1;
    let names = ["base", "extra", "caps"];
    for name in names.iter().take(n_sets) {
        let n_rules = usize::from(cur.byte() % 5);
        let mut rules = Vec::with_capacity(n_rules);
        for _ in 0..n_rules {
            let n_src = usize::from(cur.byte() % 3);
            let mut pfxs = Vec::with_capacity(n_src);
            for _ in 0..n_src {
                pfxs.push(cur.ip_net());
            }
            let cap_bits = cur.byte();
            let mut caps = Vec::new();
            if (cap_bits & 1) != 0 {
                caps.push("cap:alpha".to_string());
            }
            if (cap_bits & 2) != 0 {
                caps.push("cap:beta".to_string());
            }

            let n_protos = usize::from(cur.byte() % 3) + 1;
            let mut protos = Vec::with_capacity(n_protos);
            for _ in 0..n_protos {
                protos.push(cur.proto());
            }

            let n_dst = usize::from(cur.byte() % 3) + 1;
            let mut dst = Vec::with_capacity(n_dst);
            for _ in 0..n_dst {
                let a = cur.u16_be();
                let b = cur.u16_be();
                let n_ips = usize::from(cur.byte() % 2) + 1;
                let mut ips = Vec::with_capacity(n_ips);
                for _ in 0..n_ips {
                    ips.push(cur.ip_net());
                }
                dst.push(DstMatch { ports: a..=b, ips });
            }

            rules.push(Rule {
                src: SrcMatch { pfxs, caps },
                protos,
                dst,
            });
        }

        bart.insert(name, rules.clone());
        FilterStorageExt::insert(&mut btree, name, rules);
    }

    if (cur.byte() & 1) != 0 {
        bart.remove("extra");
        btree.remove("extra");
    }

    let n_queries = usize::from(cur.byte() % 16) + 1;
    for _ in 0..n_queries {
        let l4 = match cur.byte() % 3 {
            0 => L4Header::Unknown,
            1 => L4Header::Tcp { flags: cur.byte() },
            _ => L4Header::Icmp {
                icmp_type: cur.byte(),
                icmp_code: cur.byte(),
            },
        };
        let info = PacketInfo {
            src: cur.ip(),
            dst: cur.ip(),
            ip_proto: cur.proto(),
            port: cur.u16_be(),
            l4,
        };
        let _ = info.is_tcp_non_syn();
        let _ = info.is_icmp_echo_response();
        let _ = info.is_icmp_error();

        let cap_bits = cur.byte();
        let mut peer_caps = Vec::new();
        if (cap_bits & 1) != 0 {
            peer_caps.push("cap:alpha");
        }
        if (cap_bits & 2) != 0 {
            peer_caps.push("cap:beta");
        }

        assert_eq!(
            bart.can_access(&info, peer_caps.iter().copied()),
            btree.can_access(&info, peer_caps.iter().copied()),
            "can_access mismatch for {info:?} caps={peer_caps:?}"
        );
        assert_eq!(
            bart.match_for(&info, &mut peer_caps.iter().copied()).is_some(),
            btree.match_for(&info, &mut peer_caps.iter().copied()).is_some(),
            "match_for mismatch for {info:?}"
        );
    }
});
