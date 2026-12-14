//! Packet-filter wire (`nom` `IpRange`/`SrcIp` + JSON `Ruleset`/`Map`) parser and differential
//! `BartFilter` vs `BTreeFilter` evaluation fuzz target.
#![no_main]

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::collections::BTreeMap;

use libfuzzer_sys::fuzz_target;
use nom::Parser as _;
use ts_packetfilter::{
    BTreeFilter, FilterExt as _, IpProto, L4Header, PacketInfo,
    bart::BartFilter,
    serde_state,
    wire::{IpRange, Map, Ruleset, SrcIp},
};

fn probe_equivalence(bart: &BartFilter, btree: &BTreeFilter) {
    let addrs = [
        IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2)),
        IpAddr::V6(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 1)),
        IpAddr::V6(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 2)),
    ];
    let protos = [IpProto::TCP, IpProto::UDP, IpProto::ICMP, IpProto::ICMPV6];
    let ports = [0u16, 22, 80, 443, u16::MAX];

    for &src in &addrs {
        for &dst in &addrs {
            for &ip_proto in &protos {
                for &port in &ports {
                    let info = PacketInfo {
                        src,
                        dst,
                        ip_proto,
                        port,
                        l4: L4Header::Unknown,
                    };
                    assert_eq!(
                        bart.can_access(&info, ["cap:alpha"]),
                        btree.can_access(&info, ["cap:alpha"]),
                        "BartFilter vs BTreeFilter mismatch on {info:?}"
                    );
                }
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = core::str::from_utf8(data) {
        let _ = IpRange::parser().parse_complete(s);
        let _ = SrcIp::parser().parse_complete(s);
        let _ = IpRange::try_from(s);
        let _ = SrcIp::try_from(s);
    }

    if let Ok(ruleset) = serde_json::from_slice::<Ruleset<'_>>(data) {
        let _ = serde_state::retain_cap_grants(&ruleset);
        let mut bart = BartFilter::default();
        let mut btree = BTreeFilter::default();
        let empty = BTreeMap::new();
        serde_state::convert_and_apply_update(&mut bart, Some(&ruleset), &empty);
        serde_state::convert_and_apply_update(&mut btree, Some(&ruleset), &empty);
        probe_equivalence(&bart, &btree);
    }

    if let Ok(map) = serde_json::from_slice::<Map<'_>>(data) {
        let mut bart = BartFilter::default();
        let mut btree = BTreeFilter::default();
        serde_state::convert_and_apply_update(&mut bart, None, &map);
        serde_state::convert_and_apply_update(&mut btree, None, &map);
        probe_equivalence(&bart, &btree);
    }
});
