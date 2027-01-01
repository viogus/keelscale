//! Zero-allocation interactive express lane for TUN outbound packet batching.
//!
//! Promotes latency-sensitive control and acknowledgment packets (DNS `:53`, ICMP/ICMPv6,
//! TCP `SYN`/`SYN+ACK`, and pure zero-payload TCP `ACK`s) to the front of an outbound batch
//! under a bounded quota while strictly preserving per-5-tuple TCP ordering.

use core::sync::atomic::{AtomicU64, Ordering};

use ts_packet::PacketMut;

const IP4_MIN_HEADER_LEN: usize = 20;
const IP6_HEADER_LEN: usize = 40;
const ICMP_MIN_HEADER_LEN: usize = 8;
const UDP_HEADER_LEN: usize = 8;
const TCP_MIN_HEADER_LEN: usize = 20;

const IP_PROTO_ICMP: u8 = 1;
const IP_PROTO_TCP: u8 = 6;
const IP_PROTO_UDP: u8 = 17;
const IP_PROTO_ICMPV6: u8 = 58;

const IPV6_EXT_HOP_BY_HOP: u8 = 0;
const IPV6_EXT_ROUTING: u8 = 43;
const IPV6_EXT_FRAGMENT: u8 = 44;
const IPV6_EXT_DEST_OPTS: u8 = 60;
const MAX_IPV6_EXT_HEADERS: usize = 8;

const DNS_PORT: u16 = 53;

const TCP_FLAG_FIN: u8 = 0x01;
const TCP_FLAG_SYN: u8 = 0x02;
const TCP_FLAG_RST: u8 = 0x04;
const TCP_FLAG_ACK: u8 = 0x10;

/// Maximum number of express packets promoted per outbound batch.
const MAX_EXPRESS_QUOTA: usize = 32;

/// Process-global monotonic counter of outbound packets promoted by the interactive express lane.
static EXPRESS_LANE_PROMOTED_PACKETS: AtomicU64 = AtomicU64::new(0);

/// Returns the total number of outbound packets promoted by the interactive express lane.
#[inline]
pub fn express_lane_promoted_packets() -> u64 {
    EXPRESS_LANE_PROMOTED_PACKETS.load(Ordering::Relaxed)
}

#[inline]
pub(crate) fn record_promoted(count: usize) {
    EXPRESS_LANE_PROMOTED_PACKETS.fetch_add(count as u64, Ordering::Relaxed);
}

/// Classification of an outbound IP packet for interactive express-lane scheduling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExpressClass {
    /// Bulk or non-interactive traffic; stays in FIFO order.
    Normal,
    /// Latency-sensitive control traffic (DNS `:53`, ICMP/ICMPv6, TCP `SYN`/`SYN+ACK`).
    ExpressControl,
    /// Zero-payload TCP `ACK` eligible for promotion if no earlier payload-bearing TCP
    /// segment on the same 5-tuple appeared in the current batch.
    ExpressPureAck { flow_hash: u64 },
}

/// Caller-owned reusable scratch buffers for zero-allocation express-lane batch promotion.
#[derive(Default)]
pub(crate) struct ExpressLaneScratch {
    blocked_tcp_flows: Vec<u64>,
    promoted_flags: Vec<bool>,
    express: Vec<PacketMut>,
    normal: Vec<PacketMut>,
}

/// Classifies an L3 IP packet and returns `(class, tcp_payload_flow_hash)`.
///
/// Malformed or truncated packets always classify as `(ExpressClass::Normal, None)` without
/// panicking.
#[inline]
pub(crate) fn classify_express(pkt: &[u8]) -> (ExpressClass, Option<u64>) {
    let Some(&first) = pkt.first() else {
        return (ExpressClass::Normal, None);
    };
    match first >> 4 {
        4 => classify_ipv4(pkt),
        6 => classify_ipv6(pkt),
        _ => (ExpressClass::Normal, None),
    }
}

#[inline]
fn classify_ipv4(pkt: &[u8]) -> (ExpressClass, Option<u64>) {
    if pkt.len() < IP4_MIN_HEADER_LEN {
        return (ExpressClass::Normal, None);
    }
    let ihl = usize::from(pkt[0] & 0x0F) * 4;
    if ihl < IP4_MIN_HEADER_LEN || pkt.len() < ihl {
        return (ExpressClass::Normal, None);
    }
    let total_len = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
    if total_len < ihl || total_len > pkt.len() {
        return (ExpressClass::Normal, None);
    }
    // Non-atomic fragments (MF bit set or non-zero fragment offset) stay Normal.
    let frag = u16::from_be_bytes([pkt[6], pkt[7]]);
    if (frag & 0x3FFF) != 0 {
        return (ExpressClass::Normal, None);
    }

    let payload = &pkt[ihl..total_len];
    match pkt[9] {
        IP_PROTO_ICMP => {
            if payload.len() >= ICMP_MIN_HEADER_LEN {
                (ExpressClass::ExpressControl, None)
            } else {
                (ExpressClass::Normal, None)
            }
        }
        IP_PROTO_UDP => classify_udp(payload),
        IP_PROTO_TCP => classify_tcp(&pkt[12..16], &pkt[16..20], payload),
        _ => (ExpressClass::Normal, None),
    }
}

#[inline]
fn classify_ipv6(pkt: &[u8]) -> (ExpressClass, Option<u64>) {
    if pkt.len() < IP6_HEADER_LEN {
        return (ExpressClass::Normal, None);
    }
    let payload_len = usize::from(u16::from_be_bytes([pkt[4], pkt[5]]));
    let Some(end) = IP6_HEADER_LEN.checked_add(payload_len) else {
        return (ExpressClass::Normal, None);
    };
    if end > pkt.len() {
        return (ExpressClass::Normal, None);
    }

    let mut next_hdr = pkt[6];
    let mut rem = &pkt[IP6_HEADER_LEN..end];
    for _ in 0..MAX_IPV6_EXT_HEADERS {
        match next_hdr {
            IPV6_EXT_HOP_BY_HOP | IPV6_EXT_ROUTING | IPV6_EXT_DEST_OPTS => {
                if rem.len() < 8 {
                    return (ExpressClass::Normal, None);
                }
                let ext_len = (usize::from(rem[1]) + 1) * 8;
                if rem.len() < ext_len {
                    return (ExpressClass::Normal, None);
                }
                next_hdr = rem[0];
                rem = &rem[ext_len..];
            }
            IPV6_EXT_FRAGMENT => {
                if rem.len() < 8 {
                    return (ExpressClass::Normal, None);
                }
                // Bits 0..=12 are fragment offset, bit 15 (0x0001) is M flag.
                let frag_off_m = u16::from_be_bytes([rem[2], rem[3]]);
                if (frag_off_m & 0xFFF9) != 0 {
                    return (ExpressClass::Normal, None);
                }
                next_hdr = rem[0];
                rem = &rem[8..];
            }
            _ => break,
        }
    }

    match next_hdr {
        IP_PROTO_ICMPV6 => {
            if rem.len() >= ICMP_MIN_HEADER_LEN {
                (ExpressClass::ExpressControl, None)
            } else {
                (ExpressClass::Normal, None)
            }
        }
        IP_PROTO_UDP => classify_udp(rem),
        IP_PROTO_TCP => classify_tcp(&pkt[8..24], &pkt[24..40], rem),
        _ => (ExpressClass::Normal, None),
    }
}

#[inline]
fn classify_udp(udp: &[u8]) -> (ExpressClass, Option<u64>) {
    if udp.len() < UDP_HEADER_LEN {
        return (ExpressClass::Normal, None);
    }
    let sport = u16::from_be_bytes([udp[0], udp[1]]);
    let dport = u16::from_be_bytes([udp[2], udp[3]]);
    if sport == DNS_PORT || dport == DNS_PORT {
        (ExpressClass::ExpressControl, None)
    } else {
        (ExpressClass::Normal, None)
    }
}

#[inline]
fn classify_tcp(src_ip: &[u8], dst_ip: &[u8], tcp: &[u8]) -> (ExpressClass, Option<u64>) {
    if tcp.len() < TCP_MIN_HEADER_LEN {
        return (ExpressClass::Normal, None);
    }
    let data_offset = usize::from(tcp[12] >> 4) * 4;
    if data_offset < TCP_MIN_HEADER_LEN || tcp.len() < data_offset {
        return (ExpressClass::Normal, None);
    }

    let sport = u16::from_be_bytes([tcp[0], tcp[1]]);
    let dport = u16::from_be_bytes([tcp[2], tcp[3]]);
    let flags = tcp[13];
    let tcp_payload_len = tcp.len() - data_offset;
    let flow_hash = hash_tcp_5tuple(src_ip, dst_ip, sport, dport);

    if sport == DNS_PORT || dport == DNS_PORT {
        return (ExpressClass::ExpressControl, Some(flow_hash));
    }

    if (flags & TCP_FLAG_SYN) != 0 && (flags & (TCP_FLAG_RST | TCP_FLAG_FIN)) == 0 {
        return (ExpressClass::ExpressControl, Some(flow_hash));
    }

    if tcp_payload_len == 0
        && (flags & TCP_FLAG_ACK) != 0
        && (flags & (TCP_FLAG_SYN | TCP_FLAG_FIN | TCP_FLAG_RST)) == 0
    {
        return (ExpressClass::ExpressPureAck { flow_hash }, None);
    }

    if tcp_payload_len > 0 || (flags & (TCP_FLAG_FIN | TCP_FLAG_RST)) != 0 {
        return (ExpressClass::Normal, Some(flow_hash));
    }

    (ExpressClass::Normal, None)
}

#[inline]
fn hash_tcp_5tuple(src_ip: &[u8], dst_ip: &[u8], sport: u16, dport: u16) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    h = (h ^ u64::from(src_ip.len() as u8)).wrapping_mul(PRIME);
    for &b in src_ip {
        h = (h ^ u64::from(b)).wrapping_mul(PRIME);
    }
    for &b in dst_ip {
        h = (h ^ u64::from(b)).wrapping_mul(PRIME);
    }
    h = (h ^ u64::from(sport)).wrapping_mul(PRIME);
    h = (h ^ u64::from(dport)).wrapping_mul(PRIME);
    // SplitMix64 avalanche finalizer.
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^ (h >> 31)
}

/// Promotes eligible express packets to the front of `packets` using reusable `scratch` buffers.
///
/// Enforces a bounded per-batch quota `(len / 2).clamp(1, 32)` so bulk flows are never starved,
/// and never promotes a pure TCP `ACK` ahead of an earlier payload-bearing TCP segment on the
/// same 5-tuple in the same batch.
///
/// Returns the number of express packets admitted to the express prefix.
pub(crate) fn prioritize_outbound_batch(
    packets: &mut Vec<PacketMut>,
    scratch: &mut ExpressLaneScratch,
) -> usize {
    let len = packets.len();
    if len < 2 {
        return 0;
    }

    let quota = (len / 2).clamp(1, MAX_EXPRESS_QUOTA);
    scratch.blocked_tcp_flows.clear();
    scratch.promoted_flags.clear();

    let mut promoted_count = 0usize;
    let mut seen_normal = false;
    let mut needs_reorder = false;

    for pkt in packets.iter() {
        let (class, tcp_flow_hash) = classify_express(pkt.as_ref());
        let promote = if promoted_count < quota {
            match class {
                ExpressClass::ExpressControl => tcp_flow_hash
                    .is_none_or(|fh| !scratch.blocked_tcp_flows.contains(&fh)),
                ExpressClass::ExpressPureAck { flow_hash } => {
                    !scratch.blocked_tcp_flows.contains(&flow_hash)
                }
                ExpressClass::Normal => false,
            }
        } else {
            false
        };

        if promote {
            promoted_count += 1;
            if seen_normal {
                needs_reorder = true;
            }
        } else {
            seen_normal = true;
            if let Some(fh) = tcp_flow_hash
                && !scratch.blocked_tcp_flows.contains(&fh)
            {
                scratch.blocked_tcp_flows.push(fh);
            }
        }
        scratch.promoted_flags.push(promote);
    }

    if promoted_count == 0 || !needs_reorder {
        return promoted_count;
    }

    scratch.express.clear();
    scratch.normal.clear();
    for (pkt, promote) in packets
        .drain(..)
        .zip(scratch.promoted_flags.iter().copied())
    {
        if promote {
            scratch.express.push(pkt);
        } else {
            scratch.normal.push(pkt);
        }
    }
    packets.append(&mut scratch.express);
    packets.append(&mut scratch.normal);

    promoted_count
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_ipv4_udp(
        src: [u8; 4],
        dst: [u8; 4],
        sport: u16,
        dport: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let total_len = 20 + 8 + payload.len();
        let mut pkt = vec![0u8; total_len];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&src);
        pkt[16..20].copy_from_slice(&dst);
        pkt[20..22].copy_from_slice(&sport.to_be_bytes());
        pkt[22..24].copy_from_slice(&dport.to_be_bytes());
        pkt[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        pkt[28..].copy_from_slice(payload);
        pkt
    }

    fn build_ipv4_icmp(src: [u8; 4], dst: [u8; 4]) -> Vec<u8> {
        let total_len = 20 + 8;
        let mut pkt = vec![0u8; total_len];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 1;
        pkt[12..16].copy_from_slice(&src);
        pkt[16..20].copy_from_slice(&dst);
        pkt[20] = 8; // Echo request
        pkt
    }

    fn build_ipv4_tcp(
        src: [u8; 4],
        dst: [u8; 4],
        sport: u16,
        dport: u16,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let total_len = 20 + 20 + payload.len();
        let mut pkt = vec![0u8; total_len];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&src);
        pkt[16..20].copy_from_slice(&dst);
        pkt[20..22].copy_from_slice(&sport.to_be_bytes());
        pkt[22..24].copy_from_slice(&dport.to_be_bytes());
        pkt[32] = 0x50; // data offset = 5 (20 bytes)
        pkt[33] = flags;
        pkt[40..].copy_from_slice(payload);
        pkt
    }

    fn build_ipv6_udp(
        src: [u8; 16],
        dst: [u8; 16],
        sport: u16,
        dport: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let payload_len = 8 + payload.len();
        let mut pkt = vec![0u8; 40 + payload_len];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&(payload_len as u16).to_be_bytes());
        pkt[6] = 17; // UDP
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&src);
        pkt[24..40].copy_from_slice(&dst);
        pkt[40..42].copy_from_slice(&sport.to_be_bytes());
        pkt[42..44].copy_from_slice(&dport.to_be_bytes());
        pkt[44..46].copy_from_slice(&(payload_len as u16).to_be_bytes());
        pkt[48..].copy_from_slice(payload);
        pkt
    }

    fn build_ipv6_icmpv6(src: [u8; 16], dst: [u8; 16]) -> Vec<u8> {
        let mut pkt = vec![0u8; 48];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&8u16.to_be_bytes());
        pkt[6] = 58; // ICMPv6
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&src);
        pkt[24..40].copy_from_slice(&dst);
        pkt[40] = 128; // Echo request
        pkt
    }

    fn build_ipv6_tcp(
        src: [u8; 16],
        dst: [u8; 16],
        sport: u16,
        dport: u16,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let payload_len = 20 + payload.len();
        let mut pkt = vec![0u8; 40 + payload_len];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&(payload_len as u16).to_be_bytes());
        pkt[6] = 6; // TCP
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&src);
        pkt[24..40].copy_from_slice(&dst);
        pkt[40..42].copy_from_slice(&sport.to_be_bytes());
        pkt[42..44].copy_from_slice(&dport.to_be_bytes());
        pkt[52] = 0x50; // data offset = 5 (20 bytes)
        pkt[53] = flags;
        pkt[60..].copy_from_slice(payload);
        pkt
    }

    #[test]
    fn classifies_dns_icmp_syn_and_pure_ack() {
        let v4_a = [100, 64, 0, 1];
        let v4_b = [100, 64, 0, 2];
        let v6_a = [
            0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        ];
        let v6_b = [
            0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
        ];

        const SYN: u8 = 0x02;
        const ACK: u8 = 0x10;

        // IPv4 DNS (UDP & TCP, dst :53 and src :53)
        assert_eq!(
            classify_express(&build_ipv4_udp(v4_a, v4_b, 53000, 53, b"dns")).0,
            ExpressClass::ExpressControl
        );
        assert_eq!(
            classify_express(&build_ipv4_udp(v4_b, v4_a, 53, 53000, b"dns")).0,
            ExpressClass::ExpressControl
        );
        assert_eq!(
            classify_express(&build_ipv4_tcp(v4_a, v4_b, 53000, 53, ACK, b"dns")).0,
            ExpressClass::ExpressControl
        );
        assert_eq!(
            classify_express(&build_ipv4_tcp(v4_b, v4_a, 53, 53000, ACK, b"dns")).0,
            ExpressClass::ExpressControl
        );

        // IPv6 DNS (UDP & TCP)
        assert_eq!(
            classify_express(&build_ipv6_udp(v6_a, v6_b, 53000, 53, b"dns")).0,
            ExpressClass::ExpressControl
        );
        assert_eq!(
            classify_express(&build_ipv6_tcp(v6_a, v6_b, 53000, 53, ACK, b"dns")).0,
            ExpressClass::ExpressControl
        );

        // ICMP & ICMPv6
        assert_eq!(
            classify_express(&build_ipv4_icmp(v4_a, v4_b)),
            (ExpressClass::ExpressControl, None)
        );
        assert_eq!(
            classify_express(&build_ipv6_icmpv6(v6_a, v6_b)),
            (ExpressClass::ExpressControl, None)
        );

        // TCP SYN and SYN+ACK (IPv4 & IPv6) carry their TCP 5-tuple flow hash so they never
        // leapfrog an earlier FIN/RST on the same 5-tuple.
        assert!(matches!(
            classify_express(&build_ipv4_tcp(v4_a, v4_b, 40000, 443, SYN, b"")),
            (ExpressClass::ExpressControl, Some(_))
        ));
        assert!(matches!(
            classify_express(&build_ipv4_tcp(v4_b, v4_a, 443, 40000, SYN | ACK, b"")),
            (ExpressClass::ExpressControl, Some(_))
        ));
        assert!(matches!(
            classify_express(&build_ipv6_tcp(v6_a, v6_b, 40000, 443, SYN, b"")),
            (ExpressClass::ExpressControl, Some(_))
        ));
        assert!(matches!(
            classify_express(&build_ipv6_tcp(v6_b, v6_a, 443, 40000, SYN | ACK, b"")),
            (ExpressClass::ExpressControl, Some(_))
        ));

        // Zero-payload TCP ACK (IPv4 & IPv6)
        let (ack4_cls, ack4_payload_hash) =
            classify_express(&build_ipv4_tcp(v4_a, v4_b, 40000, 443, ACK, b""));
        assert!(matches!(ack4_cls, ExpressClass::ExpressPureAck { .. }));
        assert_eq!(ack4_payload_hash, None);

        let (ack6_cls, ack6_payload_hash) =
            classify_express(&build_ipv6_tcp(v6_a, v6_b, 40000, 443, ACK, b""));
        assert!(matches!(ack6_cls, ExpressClass::ExpressPureAck { .. }));
        assert_eq!(ack6_payload_hash, None);

        // Payload-bearing TCP (non-53) -> Normal + Some(same flow_hash as pure ACK)
        let (data4_cls, data4_hash) =
            classify_express(&build_ipv4_tcp(v4_a, v4_b, 40000, 443, ACK, b"hello"));
        assert_eq!(data4_cls, ExpressClass::Normal);
        assert_eq!(
            ExpressClass::ExpressPureAck {
                flow_hash: data4_hash.expect("payload TCP must yield flow_hash"),
            },
            ack4_cls
        );

        let (data6_cls, data6_hash) =
            classify_express(&build_ipv6_tcp(v6_a, v6_b, 40000, 443, ACK, b"hello"));
        assert_eq!(data6_cls, ExpressClass::Normal);
        assert_eq!(
            ExpressClass::ExpressPureAck {
                flow_hash: data6_hash.expect("payload TCP must yield flow_hash"),
            },
            ack6_cls
        );

        // Non-53 UDP (IPv4 & IPv6) -> Normal
        assert_eq!(
            classify_express(&build_ipv4_udp(v4_a, v4_b, 40000, 443, b"quic")),
            (ExpressClass::Normal, None)
        );
        assert_eq!(
            classify_express(&build_ipv6_udp(v6_a, v6_b, 40000, 443, b"quic")),
            (ExpressClass::Normal, None)
        );
    }

    #[test]
    fn malformed_and_truncated_packets_classify_as_normal_without_panic() {
        // Every length 0..60 with IPv4/IPv6/garbage first bytes must never panic.
        for first_byte in [0x00u8, 0x40, 0x44, 0x45, 0x4f, 0x60, 0xFF] {
            for len in 0..60 {
                let mut buf = vec![0u8; len];
                if let Some(b0) = buf.first_mut() {
                    *b0 = first_byte;
                }
                let (cls, _) = classify_express(&buf);
                assert_eq!(
                    cls,
                    ExpressClass::Normal,
                    "malformed zeroed packet first_byte={first_byte:#x} len={len} must be Normal"
                );
            }
        }

        // IPv4 ihl < 5
        let mut bad_ihl = build_ipv4_tcp([10, 0, 0, 1], [10, 0, 0, 2], 1234, 53, 0x10, b"");
        bad_ihl[0] = 0x44; // ihl = 4 (< 5)
        assert_eq!(classify_express(&bad_ihl), (ExpressClass::Normal, None));

        // TCP data_offset < 5
        let mut bad_doff = build_ipv4_tcp([10, 0, 0, 1], [10, 0, 0, 2], 1234, 443, 0x10, b"");
        bad_doff[32] = 0x40; // data_offset = 4 (< 5)
        assert_eq!(classify_express(&bad_doff), (ExpressClass::Normal, None));

        // TCP data_offset larger than packet
        let mut huge_doff = build_ipv4_tcp([10, 0, 0, 1], [10, 0, 0, 2], 1234, 443, 0x10, b"");
        huge_doff[32] = 0xF0; // 60 bytes, only 20 available
        assert_eq!(classify_express(&huge_doff), (ExpressClass::Normal, None));

        // Truncated IPv6 (payload_len claims more bytes than buffer holds)
        let mut trunc_v6 = build_ipv6_tcp([0xfd; 16], [0xfe; 16], 1234, 53, 0x10, b"");
        trunc_v6[4..6].copy_from_slice(&500u16.to_be_bytes());
        assert_eq!(classify_express(&trunc_v6), (ExpressClass::Normal, None));

        // Truncated IPv6 extension header chain (Hop-by-Hop claiming 64 bytes in a 48-byte pkt)
        let mut trunc_ext = vec![0u8; 48];
        trunc_ext[0] = 0x60;
        trunc_ext[4..6].copy_from_slice(&8u16.to_be_bytes());
        trunc_ext[6] = 0; // Hop-by-Hop
        trunc_ext[40] = 17; // Next = UDP
        trunc_ext[41] = 7; // ext_len = (7+1)*8 = 64 > 8
        assert_eq!(classify_express(&trunc_ext), (ExpressClass::Normal, None));
    }

    #[test]
    fn promotes_express_with_quota_and_preserves_same_flow_tcp_order() {
        let a_src = [100, 64, 0, 1];
        let a_dst = [100, 64, 0, 2];
        let b_src = [100, 64, 0, 1];
        let b_dst = [100, 64, 0, 3];

        const ACK: u8 = 0x10;

        let bulk_a_1 = build_ipv4_tcp(a_src, a_dst, 50000, 443, ACK, b"BULK_A_1");
        let bulk_a_2 = build_ipv4_tcp(a_src, a_dst, 50000, 443, ACK, b"BULK_A_2");
        let pure_ack_a = build_ipv4_tcp(a_src, a_dst, 50000, 443, ACK, b"");
        let pure_ack_b = build_ipv4_tcp(b_src, b_dst, 50001, 443, ACK, b"");
        let dns_query = build_ipv4_udp(a_src, [100, 100, 100, 100], 55555, 53, b"DNS_Q");

        let mut batch = vec![
            PacketMut::from(bulk_a_1.as_slice()),
            PacketMut::from(bulk_a_2.as_slice()),
            PacketMut::from(pure_ack_a.as_slice()),
            PacketMut::from(pure_ack_b.as_slice()),
            PacketMut::from(dns_query.as_slice()),
        ];
        let mut scratch = ExpressLaneScratch::default();
        let promoted = prioritize_outbound_batch(&mut batch, &mut scratch);

        assert_eq!(promoted, 2, "pure_ack_b and dns_query must be promoted");
        let got: Vec<&[u8]> = batch.iter().map(|p| p.as_ref()).collect();
        assert_eq!(
            got,
            vec![
                pure_ack_b.as_slice(),
                dns_query.as_slice(),
                bulk_a_1.as_slice(),
                bulk_a_2.as_slice(),
                pure_ack_a.as_slice(),
            ],
            "pure_ack_b & dns_query must precede bulk_a_1; pure_ack_a must stay strictly after bulk_a_2"
        );

        // Quota cap: 64 express packets must cap promoted count at 32.
        let mut all_express: Vec<PacketMut> = (0u16..64)
            .map(|i| {
                let raw = build_ipv4_udp(a_src, a_dst, 40000 + i, 53, &i.to_be_bytes());
                PacketMut::from(raw.as_slice())
            })
            .collect();
        let promoted_64 = prioritize_outbound_batch(&mut all_express, &mut scratch);
        assert_eq!(promoted_64, 32, "quota must cap promoted packets at 32");

        // Quota + bulk mix: 40 express packets after 24 bulk TCP segments -> exactly 32 promoted,
        // relative FIFO order of all 24 payload-bearing TCP segments 100% preserved.
        let mut mixed = Vec::with_capacity(64);
        let mut expected_bulk = Vec::with_capacity(24);
        for i in 0u16..24 {
            let payload = format!("SEG_{i:02}");
            let raw = build_ipv4_tcp(a_src, a_dst, 50000, 443, ACK, payload.as_bytes());
            expected_bulk.push(raw.clone());
            mixed.push(PacketMut::from(raw.as_slice()));
        }
        for i in 0u16..40 {
            let raw = build_ipv4_udp(a_src, a_dst, 41000 + i, 53, &i.to_be_bytes());
            mixed.push(PacketMut::from(raw.as_slice()));
        }
        let promoted_mixed = prioritize_outbound_batch(&mut mixed, &mut scratch);
        assert_eq!(promoted_mixed, 32);

        // Extract all payload-bearing TCP segments from `mixed` and verify exact FIFO order.
        let actual_bulk: Vec<Vec<u8>> = mixed
            .iter()
            .filter(|p| classify_express(p.as_ref()).1.is_some())
            .map(|p| p.as_ref().to_vec())
            .collect();
        assert_eq!(
            actual_bulk, expected_bulk,
            "relative FIFO order of payload-bearing TCP segments must be 100% preserved"
        );
    }

    #[test]
    fn fin_or_rst_blocks_same_flow_syn_and_tcp_dns_promotion() {
        let a_src = [100, 64, 0, 1];
        let a_dst = [100, 64, 0, 2];
        const FIN: u8 = 0x01;
        const SYN: u8 = 0x02;
        const RST: u8 = 0x04;
        const ACK: u8 = 0x10;

        let mut scratch = ExpressLaneScratch::default();

        // [FIN flow A, SYN flow A] must NOT reorder SYN ahead of FIN.
        let fin_a = build_ipv4_tcp(a_src, a_dst, 51000, 443, FIN | ACK, b"");
        let syn_a = build_ipv4_tcp(a_src, a_dst, 51000, 443, SYN, b"");
        let mut batch_fin = vec![
            PacketMut::from(fin_a.as_slice()),
            PacketMut::from(syn_a.as_slice()),
        ];
        let promoted = prioritize_outbound_batch(&mut batch_fin, &mut scratch);
        assert_eq!(promoted, 0, "SYN on same 5-tuple must not leapfrog FIN");
        assert_eq!(batch_fin[0].as_ref(), fin_a.as_slice());
        assert_eq!(batch_fin[1].as_ref(), syn_a.as_slice());

        // [RST flow A, SYN flow A, SYN flow B] -> SYN flow B may promote, SYN flow A stays after RST flow A.
        let rst_a = build_ipv4_tcp(a_src, a_dst, 51001, 443, RST, b"");
        let syn_a2 = build_ipv4_tcp(a_src, a_dst, 51001, 443, SYN, b"");
        let syn_b = build_ipv4_tcp(a_src, a_dst, 51002, 443, SYN, b"");
        let mut batch_rst = vec![
            PacketMut::from(rst_a.as_slice()),
            PacketMut::from(syn_a2.as_slice()),
            PacketMut::from(syn_b.as_slice()),
        ];
        let promoted_rst = prioritize_outbound_batch(&mut batch_rst, &mut scratch);
        assert_eq!(promoted_rst, 1, "only SYN on unblocked flow B may promote");
        assert_eq!(batch_rst[0].as_ref(), syn_b.as_slice());
        assert_eq!(batch_rst[1].as_ref(), rst_a.as_slice());
        assert_eq!(batch_rst[2].as_ref(), syn_a2.as_slice());
    }
}
