//! Keyed symmetric flow hashing and lock-free IPv4 fragment-to-shard affinity for multi-core
//! userspace netstack forwarding.

use core::net::Ipv4Addr;
use std::time::{Duration, Instant};

use ts_netstack_smoltcp::netcore::smoltcp::wire::{IpProtocol, Ipv4Packet};

/// Maximum concurrent fragmented IPv4 datagrams tracked for non-first fragment affinity.
/// Matches [`crate::port_gate`]'s `MAX_FRAG_ENTRIES` (`64`).
const FRAG_CACHE_SLOTS: usize = 64;

/// Maximum active fragment-affinity slots a single `/32` CGNAT or `/24` IPv4 source bucket may
/// occupy simultaneously, preventing one peer from churning other peers' in-flight fragments.
const MAX_FRAG_SLOTS_PER_SRC: usize = 16;

/// Time-to-live for an IPv4 fragment-ID -> shard mapping (`5 s`, matching `PortGate`).
const FRAG_CACHE_TTL: Duration = Duration::from_secs(5);

#[derive(Clone, Copy)]
struct FragShardSlot {
    src: u32,
    src_bucket: u32,
    dst: u32,
    ip_id: u16,
    proto: u8,
    shard: u8,
    valid: bool,
    seen_at: Instant,
}

/// Deferred first-fragment affinity record returned by [`FragShardDispatcher::classify_packet`]
/// and committed via [`FragShardDispatcher::commit_frag_affinity`] strictly **after** `PortGate`
/// admits the packet, so rejected/unadvertised spoofed fragments never pollute the ring cache.
#[derive(Clone, Copy, Debug)]
pub struct PendingFragAffinity {
    src: u32,
    src_bucket: u32,
    dst: u32,
    ip_id: u16,
    proto: u8,
    shard: u8,
    seen_at: Instant,
}

/// Single-owner (lock-free, zero-allocation) packet-to-shard dispatcher.
///
/// Properties:
/// - **Collision-DoS resistant**: uses SipHash-1-3 keyed with a per-instance 128-bit secret seed.
/// - **Direction-symmetric**: `(A:pa -> B:pb, proto)` and `(B:pb -> A:pa, proto)` map to the same
///   shard, so ICMPv4 errors quoting outbound segments route back to the owning `smoltcp` shard.
/// - **Fragment-consistent**: first fragments (`frag_offset == 0 && more_frags`) hash by full
///   5-tuple (landing on the same shard as unfragmented packets of the flow) and bind
///   `(src_ip, dst_ip, ip_id, proto) -> shard` in a fixed 64-slot ring so trailing fragments
///   (`frag_offset > 0`, which carry no L4 ports) route to the exact same shard.
/// - **Zero `clock_gettime` on unfragmented traffic**: `Instant::now()` is read only when the IPv4
///   fragmentation flags are set.
pub struct FragShardDispatcher {
    num_shards: usize,
    k0: u64,
    k1: u64,
    cursor: usize,
    slots: [FragShardSlot; FRAG_CACHE_SLOTS],
}

impl FragShardDispatcher {
    /// Construct a dispatcher across `num_shards` (`1..=8`) with an explicit 128-bit SipHash key.
    pub fn with_seed(num_shards: usize, k0: u64, k1: u64) -> Self {
        let clamped = num_shards.clamp(1, 8);
        let now = Instant::now();
        let empty = FragShardSlot {
            src: 0,
            src_bucket: 0,
            dst: 0,
            ip_id: 0,
            proto: 0,
            shard: 0,
            valid: false,
            seen_at: now,
        };
        Self {
            num_shards: clamped,
            k0,
            k1,
            cursor: 0,
            slots: [empty; FRAG_CACHE_SLOTS],
        }
    }

    /// Construct a dispatcher keyed from OS-seeded `RandomState` entropy.
    pub fn with_random_seed(num_shards: usize) -> Self {
        use std::hash::{BuildHasher, Hasher};
        let rs_a = std::collections::hash_map::RandomState::new();
        let rs_b = std::collections::hash_map::RandomState::new();
        let mut ha = rs_a.build_hasher();
        ha.write_u64(0x9e37_79b9_7f4a_7c15);
        let mut hb = rs_b.build_hasher();
        hb.write_u64(0xbf58_476d_1ce4_e5b9);
        Self::with_seed(num_shards, ha.finish(), hb.finish())
    }

    /// Number of shards configured on this dispatcher.
    #[inline]
    pub fn num_shards(&self) -> usize {
        self.num_shards
    }

    /// Classify a raw IP packet to its owning shard (`0..num_shards`) **without** mutating the
    /// fragment-affinity cache.
    ///
    /// Call [`Self::commit_frag_affinity`] with the returned [`PendingFragAffinity`] strictly
    /// after admission filtering (`PortGate`) accepts or holds the first fragment.
    #[inline]
    pub fn classify_packet(&self, packet: &[u8]) -> (usize, Option<PendingFragAffinity>) {
        if self.num_shards <= 1 {
            return (0, None);
        }
        let Ok(ip) = Ipv4Packet::new_checked(packet) else {
            return (0, None);
        };
        let src_ip = ip.src_addr();
        let src = u32::from(src_ip);
        let dst = u32::from(ip.dst_addr());
        let proto = ip.next_header();
        let proto_u8 = u8::from(proto);
        let is_frag = ip.more_frags() || ip.frag_offset() != 0;

        if !is_frag {
            let payload = ip.payload();
            if matches!(proto, IpProtocol::Tcp | IpProtocol::Udp) && payload.len() >= 4 {
                let sport = u16::from_be_bytes([payload[0], payload[1]]);
                let dport = u16::from_be_bytes([payload[2], payload[3]]);
                return (self.hash_5tuple(src, sport, dst, dport, proto_u8), None);
            }
            if proto == IpProtocol::Icmp
                && let Some((isrc, isport, idst, idport, iproto)) = parse_icmp_quoted_5tuple(payload)
            {
                return (self.hash_5tuple(isrc, isport, idst, idport, iproto), None);
            }
            return (self.hash_3tuple(src, dst, proto_u8), None);
        }

        // Slow/cold path: fragmented IPv4 datagram (`Instant::now()` queried only here).
        let now = Instant::now();
        let ip_id = ip.ident();
        if ip.frag_offset() == 0
            && matches!(proto, IpProtocol::Tcp | IpProtocol::Udp)
            && ip.payload().len() >= 4
        {
            let payload = ip.payload();
            let sport = u16::from_be_bytes([payload[0], payload[1]]);
            let dport = u16::from_be_bytes([payload[2], payload[3]]);
            let shard = self.hash_5tuple(src, sport, dst, dport, proto_u8);
            let src_bucket = u32::from(crate::port_gate::src_quota_key(src_ip));
            return (
                shard,
                Some(PendingFragAffinity {
                    src,
                    src_bucket,
                    dst,
                    ip_id,
                    proto: proto_u8,
                    shard: shard as u8,
                    seen_at: now,
                }),
            );
        }

        if let Some(shard) = self.lookup_frag_shard(src, dst, ip_id, proto_u8, now) {
            return (usize::from(shard), None);
        }
        (self.hash_3tuple(src, dst, proto_u8), None)
    }

    /// Commit a first-fragment shard binding after admission filtering accepted the packet.
    #[inline]
    pub fn commit_frag_affinity(&mut self, pending: PendingFragAffinity) {
        self.record_frag_shard(pending);
    }

    /// Convenience helper classifying and immediately committing first-fragment affinity.
    #[inline]
    pub fn shard_for_packet(&mut self, packet: &[u8]) -> usize {
        let (shard, pending) = self.classify_packet(packet);
        if let Some(p) = pending {
            self.commit_frag_affinity(p);
        }
        shard
    }

    #[inline]
    fn hash_5tuple(&self, ip_a: u32, port_a: u16, ip_b: u32, port_b: u16, proto: u8) -> usize {
        let a = (ip_a, port_a);
        let b = (ip_b, port_b);
        let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
        let w0 = (u64::from(lo.0) << 32) | u64::from(hi.0);
        let w1 = (u64::from(lo.1) << 32) | (u64::from(hi.1) << 16) | u64::from(proto);
        let h = siphash13_2words(self.k0, self.k1, w0, w1);
        (((h as u128) * (self.num_shards as u128)) >> 64) as usize
    }

    #[inline]
    fn hash_3tuple(&self, ip_a: u32, ip_b: u32, proto: u8) -> usize {
        let (lo, hi) = if ip_a <= ip_b {
            (ip_a, ip_b)
        } else {
            (ip_b, ip_a)
        };
        let w0 = (u64::from(lo) << 32) | u64::from(hi);
        let w1 = u64::from(proto) | 0x3374_7570_0000_0000_u64;
        let h = siphash13_2words(self.k0, self.k1, w0, w1);
        (((h as u128) * (self.num_shards as u128)) >> 64) as usize
    }

    fn record_frag_shard(&mut self, pending: PendingFragAffinity) {
        let mut src_active = 0usize;
        let mut oldest_for_src: Option<(usize, Instant)> = None;
        let mut expired_or_empty: Option<usize> = None;

        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if slot.valid
                && slot.src == pending.src
                && slot.dst == pending.dst
                && slot.ip_id == pending.ip_id
                && slot.proto == pending.proto
            {
                slot.shard = pending.shard;
                slot.seen_at = pending.seen_at;
                return;
            }
            let live = slot.valid
                && pending.seen_at.saturating_duration_since(slot.seen_at) < FRAG_CACHE_TTL;
            if !live {
                if expired_or_empty.is_none() {
                    expired_or_empty = Some(idx);
                }
            } else if slot.src_bucket == pending.src_bucket {
                src_active += 1;
                if oldest_for_src.is_none_or(|(_, prev)| slot.seen_at < prev) {
                    oldest_for_src = Some((idx, slot.seen_at));
                }
            }
        }

        let target_idx = if src_active >= MAX_FRAG_SLOTS_PER_SRC
            && let Some((idx, _)) = oldest_for_src
        {
            idx
        } else if let Some(idx) = expired_or_empty {
            idx
        } else {
            let idx = self.cursor;
            self.cursor = (idx + 1) & (FRAG_CACHE_SLOTS - 1);
            idx
        };

        self.slots[target_idx] = FragShardSlot {
            src: pending.src,
            src_bucket: pending.src_bucket,
            dst: pending.dst,
            ip_id: pending.ip_id,
            proto: pending.proto,
            shard: pending.shard,
            valid: true,
            seen_at: pending.seen_at,
        };
    }

    fn lookup_frag_shard(
        &self,
        src: u32,
        dst: u32,
        ip_id: u16,
        proto: u8,
        now: Instant,
    ) -> Option<u8> {
        for offset in 1..=FRAG_CACHE_SLOTS {
            let idx = (self.cursor + FRAG_CACHE_SLOTS - offset) & (FRAG_CACHE_SLOTS - 1);
            let slot = &self.slots[idx];
            if slot.valid
                && slot.src == src
                && slot.dst == dst
                && slot.ip_id == ip_id
                && slot.proto == proto
            {
                if now.saturating_duration_since(slot.seen_at) < FRAG_CACHE_TTL {
                    return Some(slot.shard);
                }
                return None;
            }
        }
        None
    }
}

/// Extract `(src_ip, src_port, dst_ip, dst_port, proto)` from an RFC 792 ICMPv4 error message
/// (`DstUnreachable=3`, `TimeExceeded=11`, `ParamProblem=12`) whose quoted inner IPv4 header is
/// truncated to `IHL + 8` bytes while its `total_len` field still carries the original packet size.
#[inline]
fn parse_icmp_quoted_5tuple(icmp: &[u8]) -> Option<(u32, u16, u32, u16, u8)> {
    // 8-byte ICMP header + >= 20-byte inner IPv4 header + >= 4-byte L4 ports.
    if icmp.len() < 8 + 20 + 4 {
        return None;
    }
    let icmp_type = icmp[0];
    if !matches!(icmp_type, 3 | 11 | 12) {
        return None;
    }
    let inner = &icmp[8..];
    if (inner[0] >> 4) != 4 {
        return None;
    }
    let ihl = usize::from(inner[0] & 0x0f) * 4;
    if ihl < 20 || inner.len() < ihl + 4 {
        return None;
    }
    // Fragment offset (low 13 bits of flags+frag_off) must be 0 so bytes 0..4 of payload are ports.
    let frag_field = u16::from_be_bytes([inner[6], inner[7]]);
    if (frag_field & 0x1fff) != 0 {
        return None;
    }
    let inner_proto = inner[9];
    if inner_proto != u8::from(IpProtocol::Tcp) && inner_proto != u8::from(IpProtocol::Udp) {
        return None;
    }
    let src = u32::from(Ipv4Addr::new(inner[12], inner[13], inner[14], inner[15]));
    let dst = u32::from(Ipv4Addr::new(inner[16], inner[17], inner[18], inner[19]));
    let sport = u16::from_be_bytes([inner[ihl], inner[ihl + 1]]);
    let dport = u16::from_be_bytes([inner[ihl + 2], inner[ihl + 3]]);
    Some((src, sport, dst, dport, inner_proto))
}

/// Pure safe-Rust SipHash-1-3 over a fixed 16-byte (`2 × u64`) key tuple.
#[inline]
fn siphash13_2words(k0: u64, k1: u64, m0: u64, m1: u64) -> u64 {
    #[inline(always)]
    fn sipround(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
        *v0 = v0.wrapping_add(*v1);
        *v1 = v1.rotate_left(13);
        *v1 ^= *v0;
        *v0 = v0.rotate_left(32);
        *v2 = v2.wrapping_add(*v3);
        *v3 = v3.rotate_left(16);
        *v3 ^= *v2;
        *v0 = v0.wrapping_add(*v3);
        *v3 = v3.rotate_left(21);
        *v3 ^= *v0;
        *v2 = v2.wrapping_add(*v1);
        *v1 = v1.rotate_left(17);
        *v1 ^= *v2;
        *v2 = v2.rotate_left(32);
    }

    let mut v0 = 0x736f_6d65_7073_6575u64 ^ k0;
    let mut v1 = 0x646f_7261_6e64_6f6du64 ^ k1;
    let mut v2 = 0x6c79_6765_6e65_7261u64 ^ k0;
    let mut v3 = 0x7465_6462_7974_6573u64 ^ k1;

    v3 ^= m0;
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= m0;

    v3 ^= m1;
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= m1;

    // Final length byte block (16 bytes -> 16 << 56).
    let b: u64 = 16u64 << 56;
    v3 ^= b;
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= b;

    v2 ^= 0xff;
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);

    v0 ^ v1 ^ v2 ^ v3
}

#[cfg(test)]
mod tests {
    use ts_netstack_smoltcp::netcore::smoltcp::wire::{TcpPacket, UdpPacket};

    use super::*;

    fn build_ipv4(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        proto: IpProtocol,
        ip_id: u16,
        more_frags: bool,
        frag_offset_bytes: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let total = 20 + payload.len();
        let mut buf = vec![0u8; total];
        let mut ip = Ipv4Packet::new_unchecked(&mut buf);
        ip.set_version(4);
        ip.set_header_len(20);
        ip.set_total_len(total as u16);
        ip.set_ident(ip_id);
        ip.set_more_frags(more_frags);
        ip.set_frag_offset(frag_offset_bytes);
        ip.set_hop_limit(64);
        ip.set_next_header(proto);
        ip.set_src_addr(src);
        ip.set_dst_addr(dst);
        ip.payload_mut().copy_from_slice(payload);
        buf
    }

    fn tcp_hdr(sport: u16, dport: u16) -> [u8; 20] {
        let mut seg = [0u8; 20];
        let mut tcp = TcpPacket::new_unchecked(&mut seg[..]);
        tcp.set_src_port(sport);
        tcp.set_dst_port(dport);
        tcp.set_header_len(20);
        tcp.set_syn(true);
        seg
    }

    fn udp_hdr(sport: u16, dport: u16) -> [u8; 16] {
        let mut dg = [0u8; 16];
        let mut udp = UdpPacket::new_unchecked(&mut dg[..]);
        udp.set_src_port(sport);
        udp.set_dst_port(dport);
        udp.set_len(16);
        dg
    }

    #[test]
    fn parallel_flows_between_same_hosts_distribute_across_all_shards() {
        let mut disp = FragShardDispatcher::with_seed(4, 0x1234_5678_9abc_def0, 0x0fed_cba9_8765_4321);
        let src = Ipv4Addr::new(100, 64, 0, 1);
        let dst = Ipv4Addr::new(198, 51, 100, 10);
        let mut counts = [0usize; 4];
        for sport in 40_000..40_256 {
            let pkt = build_ipv4(src, dst, IpProtocol::Tcp, 1, false, 0, &tcp_hdr(sport, 443));
            let s = disp.shard_for_packet(&pkt);
            assert!(s < 4);
            counts[s] += 1;
        }
        for (idx, &c) in counts.iter().enumerate() {
            assert!(
                c >= 32,
                "shard {idx} under-utilized ({c}/256) — 5-tuple distribution broken: {counts:?}"
            );
        }
    }

    #[test]
    fn symmetric_5tuple_and_rfc792_truncated_icmp_error_route_to_same_shard() {
        let mut disp = FragShardDispatcher::with_seed(4, 0xa5a5_5a5a_f0f0_0f0f, 0x1122_3344_5566_7788);
        let peer = Ipv4Addr::new(100, 64, 1, 9);
        let target = Ipv4Addr::new(203, 0, 113, 80);

        for sport in 50_000..50_032 {
            let fwd = build_ipv4(peer, target, IpProtocol::Tcp, 7, false, 0, &tcp_hdr(sport, 443));
            let rev = build_ipv4(target, peer, IpProtocol::Tcp, 8, false, 0, &tcp_hdr(443, sport));
            let shard = disp.shard_for_packet(&fwd);
            assert_eq!(disp.shard_for_packet(&rev), shard, "reverse 5-tuple must match");

            // Build an RFC 792 ICMPv4 Fragmentation Needed (Type 3, Code 4) quoting ONLY the first
            // 28 bytes (20B IPv4 + 8B TCP) of an outbound 1400-byte segment emitted by `shard`
            // (`target:443 -> peer:sport`), where inner IPv4 `total_len` is still 1400!
            let mut quoted_full =
                build_ipv4(target, peer, IpProtocol::Tcp, 99, false, 0, &tcp_hdr(443, sport));
            // Stamp inner total_len = 1400 while truncating quoted bytes to 28, matching real routers.
            quoted_full[2..4].copy_from_slice(&1400u16.to_be_bytes());
            quoted_full.truncate(28);

            let mut icmp_payload = Vec::with_capacity(8 + 28);
            icmp_payload.extend_from_slice(&[3, 4, 0, 0, 0, 0, 0x05, 0x00]); // Type 3 Code 4 MTU 1280
            icmp_payload.extend_from_slice(&quoted_full);

            let icmp_pkt = build_ipv4(
                Ipv4Addr::new(100, 64, 0, 254),
                target,
                IpProtocol::Icmp,
                100,
                false,
                0,
                &icmp_payload,
            );
            assert_eq!(
                disp.shard_for_packet(&icmp_pkt),
                shard,
                "ICMP FragNeeded quoting truncated 28B inner header must route to owning shard"
            );
        }
    }

    #[test]
    fn fragmented_udp_first_and_trailing_fragments_match_unfragmented_5tuple_shard() {
        let mut disp = FragShardDispatcher::with_seed(4, 0xdead_beef_cafe_babe, 0x0123_4567_89ab_cdef);
        let peer = Ipv4Addr::new(100, 64, 2, 15);
        let target = Ipv4Addr::new(192, 0, 2, 53);

        for (idx, sport) in (52_000..52_040).enumerate() {
            let ip_id = 0x4000 + idx as u16;
            let unfrag = build_ipv4(peer, target, IpProtocol::Udp, 1, false, 0, &udp_hdr(sport, 8443));
            let expected_shard = disp.shard_for_packet(&unfrag);

            // Fragment 1: offset 0, MF=1 (carries UDP ports)
            let frag1 = build_ipv4(
                peer,
                target,
                IpProtocol::Udp,
                ip_id,
                true,
                0,
                &udp_hdr(sport, 8443),
            );
            // Fragment 2: offset 16, MF=0 (NO UDP ports, pure payload bytes)
            let frag2 = build_ipv4(
                peer,
                target,
                IpProtocol::Udp,
                ip_id,
                false,
                16,
                &[0xAB; 64],
            );

            assert_eq!(
                disp.shard_for_packet(&frag1),
                expected_shard,
                "first fragment must land on same shard as unfragmented 5-tuple flow"
            );
            assert_eq!(
                disp.shard_for_packet(&frag2),
                expected_shard,
                "trailing non-first fragment must follow first fragment via FragShardCache"
            );
        }
    }

    #[test]
    fn distinct_secret_seeds_permute_shard_mapping() {
        let mut d1 = FragShardDispatcher::with_seed(4, 1, 2);
        let mut d2 = FragShardDispatcher::with_seed(4, 0x9999_8888_7777_6666, 0x5555_4444_3333_2222);
        let src = Ipv4Addr::new(100, 64, 0, 5);
        let dst = Ipv4Addr::new(198, 51, 100, 7);
        let differs = (30_000..30_032).any(|sport| {
            let pkt = build_ipv4(src, dst, IpProtocol::Tcp, 1, false, 0, &tcp_hdr(sport, 80));
            d1.shard_for_packet(&pkt) != d2.shard_for_packet(&pkt)
        });
        assert!(differs, "distinct secret seeds must change shard assignments");
    }

    #[test]
    fn dropped_or_flooded_fragments_from_one_peer_cannot_evict_other_peers_fragment_affinity() {
        let mut disp =
            FragShardDispatcher::with_seed(4, 0x7777_6666_5555_4444, 0x3333_2222_1111_0000);
        let victim = Ipv4Addr::new(100, 64, 0, 10);
        let attacker = Ipv4Addr::new(100, 64, 0, 99);
        let target = Ipv4Addr::new(192, 0, 2, 42);

        // Pick a victim sport whose 5-tuple shard differs from the 3-tuple fallback so any cache
        // eviction is caught deterministically.
        let victim_sport = (55_000..55_200)
            .find(|&sp| {
                let unfrag =
                    build_ipv4(victim, target, IpProtocol::Udp, 1, false, 0, &udp_hdr(sp, 9000));
                let s5 = disp.classify_packet(&unfrag).0;
                let orphan_frag =
                    build_ipv4(victim, target, IpProtocol::Udp, 0x9999, false, 16, &[0; 32]);
                let s3 = disp.classify_packet(&orphan_frag).0;
                s5 != s3
            })
            .expect("must find sport where 5-tuple shard != 3-tuple fallback");

        let victim_frag1 = build_ipv4(
            victim,
            target,
            IpProtocol::Udp,
            0x1234,
            true,
            0,
            &udp_hdr(victim_sport, 9000),
        );
        let (victim_shard, victim_pending) = disp.classify_packet(&victim_frag1);
        disp.commit_frag_affinity(victim_pending.expect("first fragment yields pending affinity"));

        // 1. Pre-filter drop defence: 200 rejected first fragments (classify_packet WITHOUT commit)
        // must leave 0 entries in the ring.
        for id in 0..200u16 {
            let bogus = build_ipv4(
                attacker,
                Ipv4Addr::new(169, 254, 169, 254),
                IpProtocol::Udp,
                id,
                true,
                0,
                &udp_hdr(40_000, 53),
            );
            let (_s, pending) = disp.classify_packet(&bogus);
            assert!(pending.is_some());
            // PortGate drops -> commit_frag_affinity is NOT called.
        }

        // 2. Post-filter flood defence: even when attacker sends 200 ACCEPTED first fragments on an
        // open route, attacker is capped at MAX_FRAG_SLOTS_PER_SRC (16) and never evicts victim!
        for id in 1000..1200u16 {
            let flood = build_ipv4(
                attacker,
                target,
                IpProtocol::Udp,
                id,
                true,
                0,
                &udp_hdr(40_001, 9000),
            );
            let (_s, pending) = disp.classify_packet(&flood);
            disp.commit_frag_affinity(pending.unwrap());
        }

        let victim_frag2 =
            build_ipv4(victim, target, IpProtocol::Udp, 0x1234, false, 16, &[0xCD; 48]);
        assert_eq!(
            disp.classify_packet(&victim_frag2).0,
            victim_shard,
            "victim trailing fragment must retain exact 5-tuple shard despite 400 attacker fragments"
        );
    }
}
