use alloc::vec;

use super::*;

struct VecGroBuf(Vec<u8>, usize);

impl AsRef<[u8]> for VecGroBuf {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl AsMut<[u8]> for VecGroBuf {
    fn as_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl GroBuffer for VecGroBuf {
    type Pool = ();

    fn buf_capacity(&self) -> usize {
        self.1
    }

    fn buf_extend_from_slice(&mut self, src: &[u8], _pool: &mut ()) {
        self.0.extend_from_slice(src);
    }
}

fn build_ipv4_tcp_seg(seq: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    build_ipv4_tcp_seg_id(0x1234, seq, flags, payload)
}

fn build_ipv4_tcp_seg_id(ip_id: u16, seq: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let total_len = (IPV4_MIN_LEN + TCP_MIN_LEN + payload.len()) as u16;
    let mut pkt = vec![0u8; usize::from(total_len)];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[4..6].copy_from_slice(&ip_id.to_be_bytes());
    pkt[6] = 0x40; // DF
    pkt[8] = 64;
    pkt[9] = PROTO_TCP;
    pkt[12..16].copy_from_slice(&[100, 64, 0, 1]);
    pkt[16..20].copy_from_slice(&[100, 64, 0, 2]);
    let ip_csum = !checksum(&pkt[..20], 0);
    write_be16(&mut pkt[10..12], ip_csum);

    write_be16(&mut pkt[20..22], 12345);
    write_be16(&mut pkt[22..24], 443);
    write_be32(&mut pkt[24..28], seq);
    write_be32(&mut pkt[28..32], 1);
    pkt[32] = 0x50;
    pkt[33] = flags;
    write_be16(&mut pkt[34..36], 65535);
    pkt[40..].copy_from_slice(payload);

    let trans_len = (TCP_MIN_LEN + payload.len()) as u16;
    let psum = pseudo_header_no_fold(PROTO_TCP, &pkt[12..16], &pkt[16..20], trans_len);
    let tcp_csum = !checksum(&pkt[20..], psum);
    write_be16(&mut pkt[36..38], tcp_csum);
    pkt
}

fn build_ipv6_udp_pkt(payload: &[u8]) -> Vec<u8> {
    let udp_len = (UDP_HDR_LEN + payload.len()) as u16;
    let mut pkt = vec![0u8; IPV6_HDR_LEN + usize::from(udp_len)];
    pkt[0] = 0x60;
    write_be16(&mut pkt[4..6], udp_len);
    pkt[6] = PROTO_UDP;
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&[0xfd, 0x7a, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    pkt[24..40].copy_from_slice(&[0xfd, 0x7a, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    write_be16(&mut pkt[40..42], 5000);
    write_be16(&mut pkt[42..44], 5001);
    write_be16(&mut pkt[44..46], udp_len);
    pkt[48..].copy_from_slice(payload);

    let psum = pseudo_header_no_fold(PROTO_UDP, &pkt[8..24], &pkt[24..40], udp_len);
    let mut csum = !checksum(&pkt[40..], psum);
    if csum == 0 {
        csum = u16::MAX;
    }
    write_be16(&mut pkt[46..48], csum);
    pkt
}

#[test]
fn tcp_v4_gro_then_gso_roundtrip_preserves_segments_and_flags() {
    let seg1 = build_ipv4_tcp_seg_id(0x1234, 1000, TCP_ACK, &[0xAA; 100]);
    let seg2 = build_ipv4_tcp_seg_id(0x1235, 1100, TCP_ACK, &[0xBB; 100]);
    let seg3 = build_ipv4_tcp_seg_id(0x1236, 1200, TCP_ACK | TCP_PSH, &[0xCC; 40]);

    let mut bufs: Vec<VecGroBuf> = [&seg1, &seg2, &seg3]
        .into_iter()
        .map(|p| {
            let mut v = vec![0u8; VIRTIO_NET_HDR_LEN];
            v.extend_from_slice(p);
            VecGroBuf(v, 4096)
        })
        .collect();

    let mut gro = GroTable::new();
    handle_gro(&mut bufs, VIRTIO_NET_HDR_LEN, &mut gro, true, &mut ()).unwrap();
    assert_eq!(gro.to_write, vec![0]);

    let coalesced_hdr = VirtioNetHdr::decode(&bufs[0].as_ref()[..VIRTIO_NET_HDR_LEN]).unwrap();
    assert_eq!(coalesced_hdr.gso_type, VIRTIO_NET_HDR_GSO_TCPV4);
    assert_eq!(coalesced_hdr.gso_size, 100);
    assert_eq!(bufs[0].as_ref().len(), VIRTIO_NET_HDR_LEN + 40 + 240);

    let mut split_slots = vec![vec![0u8; 2048]; 8];
    let mut sizes = vec![0usize; 8];
    let n = handle_virtio_read(&mut bufs[0].0, &mut split_slots, &mut sizes, 4).unwrap();
    assert_eq!(n, 3);
    assert_eq!(&sizes[..3], &[140, 140, 80]);
    assert_eq!(&split_slots[0][4..4 + sizes[0]], &seg1[..]);
    assert_eq!(&split_slots[1][4..4 + sizes[1]], &seg2[..]);
    assert_eq!(&split_slots[2][4..4 + sizes[2]], &seg3[..]);
}

#[test]
fn udp_v6_gro_then_gso_roundtrip() {
    let p1 = build_ipv6_udp_pkt(&[0x11; 200]);
    let p2 = build_ipv6_udp_pkt(&[0x22; 120]);
    let mut bufs: Vec<VecGroBuf> = [&p1, &p2]
        .into_iter()
        .map(|p| {
            let mut v = vec![0u8; VIRTIO_NET_HDR_LEN];
            v.extend_from_slice(p);
            VecGroBuf(v, 4096)
        })
        .collect();

    let mut gro = GroTable::new();
    handle_gro(&mut bufs, VIRTIO_NET_HDR_LEN, &mut gro, true, &mut ()).unwrap();
    assert_eq!(gro.to_write, vec![0]);

    let mut split_slots = vec![vec![0u8; 2048]; 4];
    let mut sizes = vec![0usize; 4];
    let n = handle_virtio_read(&mut bufs[0].0, &mut split_slots, &mut sizes, 0).unwrap();
    assert_eq!(n, 2);
    assert_eq!(&split_slots[0][..sizes[0]], &p1[..]);
    assert_eq!(&split_slots[1][..sizes[1]], &p2[..]);
}

#[test]
fn gso_split_clears_cwr_after_first_and_fin_psh_before_last() {
    let mut pkt = build_ipv4_tcp_seg(500, TCP_ACK | TCP_CWR | TCP_PSH | TCP_FIN, &[0x5A; 200]);
    // Rewrite into a GSO_TCPV4 super-frame with gso_size = 100 and F_NEEDS_CSUM.
    let trans_len = (TCP_MIN_LEN + 200) as u16;
    let psum = fold_checksum(pseudo_header_no_fold(
        PROTO_TCP,
        &pkt[12..16],
        &pkt[16..20],
        trans_len,
    ));
    write_be16(&mut pkt[36..38], psum);
    let hdr = VirtioNetHdr {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type: VIRTIO_NET_HDR_GSO_TCPV4 | VIRTIO_NET_HDR_GSO_ECN,
        hdr_len: 40,
        gso_size: 100,
        csum_start: 20,
        csum_offset: 16,
    };
    let mut raw = vec![0u8; VIRTIO_NET_HDR_LEN];
    hdr.encode(&mut raw).unwrap();
    raw.extend_from_slice(&pkt);

    let mut out = vec![vec![0u8; 512]; 4];
    let mut sizes = vec![0usize; 4];
    let n = handle_virtio_read(&mut raw, &mut out, &mut sizes, 0).unwrap();
    assert_eq!(n, 2);
    assert_eq!(out[0][33], TCP_ACK | TCP_CWR);
    assert_eq!(out[1][33], TCP_ACK | TCP_PSH | TCP_FIN);
}

#[test]
fn gso_none_checksum_completes_partial_and_rejects_oob() {
    let mut pkt = build_ipv4_tcp_seg(1, TCP_ACK, b"hello");
    let psum = fold_checksum(pseudo_header_no_fold(
        PROTO_TCP,
        &pkt[12..16],
        &pkt[16..20],
        (TCP_MIN_LEN + 5) as u16,
    ));
    let expected = read_be16(&pkt[36..38]);
    write_be16(&mut pkt[36..38], psum);
    gso_none_checksum(&mut pkt, 20, 16).unwrap();
    assert_eq!(read_be16(&pkt[36..38]), expected);

    let mut tiny = [0u8; 4];
    assert!(gso_none_checksum(&mut tiny, 10, 16).is_err());
}

#[test]
fn tcp_gro_prepend_out_of_order_and_table_reset() {
    let seg1 = build_ipv4_tcp_seg_id(0x1234, 1000, TCP_ACK, &[0xAA; 100]);
    let seg2 = build_ipv4_tcp_seg_id(0x1235, 1100, TCP_ACK | TCP_PSH, &[0xBB; 60]);
    // Deliver out-of-order: ACK|PSH arrives first, then preceding ACK segment prepends.
    let mut bufs: Vec<VecGroBuf> = [&seg2, &seg1]
        .into_iter()
        .map(|p| {
            let mut v = vec![0u8; VIRTIO_NET_HDR_LEN];
            v.extend_from_slice(p);
            VecGroBuf(v, 4096)
        })
        .collect();

    let mut gro = GroTable::new();
    handle_gro(&mut bufs, VIRTIO_NET_HDR_LEN, &mut gro, true, &mut ()).unwrap();
    assert_eq!(gro.to_write, vec![0]);

    let mut split_slots = vec![vec![0u8; 2048]; 4];
    let mut sizes = vec![0usize; 4];
    let n = handle_virtio_read(&mut bufs[0].0, &mut split_slots, &mut sizes, 0).unwrap();
    assert_eq!(n, 2);
    // Combined frame starts at seq 1000 (`seg1` then `seg2` with PSH preserved on tail).
    assert_eq!(&split_slots[0][..sizes[0]], &seg1[..]);
    assert_eq!(&split_slots[1][..sizes[1]], &seg2[..]);

    gro.reset();
    assert!(gro.to_write.is_empty());
    assert!(gro.tcp.occupied.is_empty());
    assert!(gro.udp.occupied.is_empty());
}

#[test]
fn gso_none_checksum_maps_udp_zero_to_ffff_for_v4_and_v6_only() {
    // UDPv4 payload chosen so 16-bit ones'-complement sum folds to 0xFFFF (`!sum == 0`).
    let mut v4_udp = vec![0u8; IPV4_MIN_LEN + UDP_HDR_LEN + 2];
    v4_udp[0] = 0x45;
    let v4_len = (IPV4_MIN_LEN + UDP_HDR_LEN + 2) as u16;
    write_be16(&mut v4_udp[2..4], v4_len);
    v4_udp[8] = 64;
    v4_udp[9] = PROTO_UDP;
    v4_udp[12..16].copy_from_slice(&[100, 64, 0, 1]);
    v4_udp[16..20].copy_from_slice(&[100, 64, 0, 2]);
    write_be16(&mut v4_udp[20..22], 1000);
    write_be16(&mut v4_udp[22..24], 2000);
    write_be16(&mut v4_udp[24..26], (UDP_HDR_LEN + 2) as u16);
    // Set payload so full UDP + pseudo-header sum is 0xFFFF.
    let psum4 = fold_checksum(pseudo_header_no_fold(
        PROTO_UDP,
        &v4_udp[12..16],
        &v4_udp[16..20],
        (UDP_HDR_LEN + 2) as u16,
    ));
    let partial_body = checksum(&v4_udp[20..28], u64::from(psum4));
    write_be16(&mut v4_udp[28..30], !partial_body);
    write_be16(&mut v4_udp[26..28], psum4);
    gso_none_checksum(&mut v4_udp, 20, 6).unwrap();
    assert_eq!(read_be16(&v4_udp[26..28]), u16::MAX);

    // UDPv6 packet whose checksum also folds to 0xFFFF -> converted to 0xFFFF.
    let mut v6_udp = build_ipv6_udp_pkt(&[0, 0]);
    let psum6 = fold_checksum(pseudo_header_no_fold(
        PROTO_UDP,
        &v6_udp[8..24],
        &v6_udp[24..40],
        (UDP_HDR_LEN + 2) as u16,
    ));
    v6_udp[46] = 0;
    v6_udp[47] = 0;
    let partial_v6 = checksum(&v6_udp[40..48], u64::from(psum6));
    write_be16(&mut v6_udp[48..50], !partial_v6);
    write_be16(&mut v6_udp[46..48], psum6);
    gso_none_checksum(&mut v6_udp, 40, 6).unwrap();
    assert_eq!(read_be16(&v6_udp[46..48]), u16::MAX);

    // TCP packet folding to 0xFFFF must remain 0x0000 (0xFFFF normalization is UDP-only).
    let mut tcp = build_ipv4_tcp_seg(1, TCP_ACK, &[0, 0]);
    let psum_tcp = fold_checksum(pseudo_header_no_fold(
        PROTO_TCP,
        &tcp[12..16],
        &tcp[16..20],
        (TCP_MIN_LEN + 2) as u16,
    ));
    tcp[36] = 0;
    tcp[37] = 0;
    let partial_tcp = checksum(&tcp[20..40], u64::from(psum_tcp));
    write_be16(&mut tcp[40..42], !partial_tcp);
    write_be16(&mut tcp[36..38], psum_tcp);
    gso_none_checksum(&mut tcp, 20, 16).unwrap();
    assert_eq!(read_be16(&tcp[36..38]), 0);
}

#[test]
fn checksum_64bit_matches_reference_across_lengths_and_carry_boundaries() {
    fn ref_checksum(data: &[u8], mut acc: u64) -> u16 {
        let mut i = 0;
        while i + 2 <= data.len() {
            acc += u64::from(u16::from_be_bytes([data[i], data[i + 1]]));
            i += 2;
        }
        if i < data.len() {
            acc += u64::from(data[i]) << 8;
        }
        fold_checksum(acc)
    }

    // All lengths 0..=160 plus typical MTU/jumbo sizes with deterministic pseudo-random bytes.
    let mut buf = vec![0u8; 2048];
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    for b in &mut buf {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        *b = (state & 0xFF) as u8;
    }
    for len in (0..=160).chain([255, 256, 511, 512, 1280, 1499, 1500, 2047, 2048]) {
        for init in [0u64, 1, 0xFFFF, 0x1_0000, 0x1234_5678] {
            assert_eq!(
                checksum(&buf[..len], init),
                ref_checksum(&buf[..len], init),
                "mismatch at len={len}, init={init:#x}"
            );
        }
    }

    // All-0xFF and carry-wrap edge cases.
    for len in [1, 2, 3, 4, 7, 8, 9, 16, 31, 32, 33, 63, 64, 65, 128, 129] {
        let ones = vec![0xFFu8; len];
        for init in [0u64, 1, 0xFFFF, 0x1_FFFF] {
            assert_eq!(
                checksum(&ones, init),
                ref_checksum(&ones, init),
                "all-0xFF mismatch at len={len}, init={init:#x}"
            );
        }
        let zeros = vec![0u8; len];
        assert_eq!(checksum(&zeros, 0), ref_checksum(&zeros, 0));
    }
}

#[test]
fn estimate_rx_slots_handles_plain_normal_and_tiny_mss_frames() {
    // Too short or GSO_NONE -> 1 slot.
    assert_eq!(estimate_rx_slots(&[0u8; 4], 1408), 1);
    let mut plain = vec![0u8; VIRTIO_NET_HDR_LEN + 1280];
    VirtioNetHdr::default().encode(&mut plain).unwrap();
    assert_eq!(estimate_rx_slots(&plain, 1408), 1);

    // 64 KiB TCP GSO with 1220B MSS -> ~54 slots (far below 1408 eager allocation).
    let mut gso = vec![0u8; VIRTIO_NET_HDR_LEN + 65535];
    VirtioNetHdr {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
        hdr_len: 40,
        gso_size: 1220,
        csum_start: 20,
        csum_offset: 16,
    }
    .encode(&mut gso)
    .unwrap();
    let est = estimate_rx_slots(&gso, 1408);
    assert_eq!(est, 54);

    // Tiny MSS (48B) caps cleanly at max_slots; max_slots == 0 returns 0 without panicking.
    assert_eq!(estimate_rx_slots(&gso, 0), 0);
    VirtioNetHdr {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
        hdr_len: 40,
        gso_size: 48,
        csum_start: 20,
        csum_offset: 16,
    }
    .encode(&mut gso)
    .unwrap();
    assert_eq!(estimate_rx_slots(&gso, 1408), 1366);
}

#[test]
fn l09_transport_checksum_valid_rejects_zero_udp_checksum() {
    // IPv4 UDP packet with checksum == 0x0000 (invalid for GRO coalescing).
    let mut v4_udp = vec![0u8; 20 + 8];
    v4_udp[0] = 0x45;
    v4_udp[2..4].copy_from_slice(&(28u16).to_be_bytes());
    v4_udp[9] = PROTO_UDP;
    v4_udp[12..16].copy_from_slice(&[100, 64, 0, 1]);
    v4_udp[16..20].copy_from_slice(&[100, 64, 0, 2]);
    v4_udp[20..22].copy_from_slice(&40000u16.to_be_bytes());
    v4_udp[22..24].copy_from_slice(&53u16.to_be_bytes());
    v4_udp[24..26].copy_from_slice(&8u16.to_be_bytes());
    v4_udp[26..28].copy_from_slice(&0u16.to_be_bytes());
    assert!(!transport_checksum_valid(&v4_udp, 20, PROTO_UDP, false));

    // IPv6 UDP packet with checksum == 0x0000 (RFC 8200 mandatory checksum).
    let mut v6_udp = vec![0u8; 40 + 8];
    v6_udp[0] = 0x60;
    v6_udp[4..6].copy_from_slice(&8u16.to_be_bytes());
    v6_udp[6] = PROTO_UDP;
    v6_udp[8..24].copy_from_slice(&[0xfd, 0x7a, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    v6_udp[24..40].copy_from_slice(&[0xfd, 0x7a, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    v6_udp[40..42].copy_from_slice(&40000u16.to_be_bytes());
    v6_udp[42..44].copy_from_slice(&53u16.to_be_bytes());
    v6_udp[44..46].copy_from_slice(&8u16.to_be_bytes());
    v6_udp[46..48].copy_from_slice(&0u16.to_be_bytes());
    assert!(!transport_checksum_valid(&v6_udp, 40, PROTO_UDP, true));

    // Branchless `fold_checksum` boundary cases across `0..=u64::MAX`.
    assert_eq!(fold_checksum(u64::MAX), 0xFFFF);
    assert_eq!(fold_checksum(0x1_0000_FFFF), 0x0001);
    assert_eq!(fold_checksum(0xFFFF_FFFF_0000_0000), 0xFFFF);
    assert_eq!(fold_checksum(0xFFFF_FFFE_FFFF_FFFF), 0xFFFE);
}

#[test]
fn handle_virtio_read_packets_matches_slice_decoder_for_gso_and_plain() {
    // 1) GSO TCPv4 with id wraparound across 0xFFFF -> 0x0000.
    let mut pkt = build_ipv4_tcp_seg_id(
        0xFFFE,
        9000,
        TCP_ACK | TCP_CWR | TCP_PSH | TCP_FIN,
        &[0x3C; 250],
    );
    let psum = fold_checksum(pseudo_header_no_fold(
        PROTO_TCP,
        &pkt[12..16],
        &pkt[16..20],
        (TCP_MIN_LEN + 250) as u16,
    ));
    write_be16(&mut pkt[36..38], psum);
    let hdr = VirtioNetHdr {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type: VIRTIO_NET_HDR_GSO_TCPV4 | VIRTIO_NET_HDR_GSO_ECN,
        hdr_len: 40,
        gso_size: 100,
        csum_start: 20,
        csum_offset: 16,
    };
    let mut raw_a = vec![0u8; VIRTIO_NET_HDR_LEN];
    hdr.encode(&mut raw_a).unwrap();
    raw_a.extend_from_slice(&pkt);
    let mut raw_b = raw_a.clone();

    let mut slice_out = vec![vec![0u8; 512]; 4];
    let mut sizes = vec![0usize; 4];
    let n_slice = handle_virtio_read(&mut raw_a, &mut slice_out, &mut sizes, 32).unwrap();

    let mut raw_slots: Vec<BytesMut> = (0..4).map(|_| BytesMut::with_capacity(1664)).collect();
    let mut pkt_out: Vec<PacketMut> = Vec::new();
    let n_pkt =
        handle_virtio_read_packets(&mut raw_b, &mut raw_slots, 1600, 32, 32, &mut pkt_out).unwrap();

    assert_eq!(n_slice, 3);
    assert_eq!(n_pkt, 3);
    for i in 0..3 {
        assert_eq!(pkt_out[i].headroom(), 32);
        assert_eq!(pkt_out[i].as_ref(), &slice_out[i][32..32 + sizes[i]]);
    }

    // 2) Non-GSO small ACK with F_NEEDS_CSUM routes cleanly with 32B headroom.
    let mut ack = build_ipv4_tcp_seg(42, TCP_ACK, &[]);
    let ack_psum = fold_checksum(pseudo_header_no_fold(
        PROTO_TCP,
        &ack[12..16],
        &ack[16..20],
        TCP_MIN_LEN as u16,
    ));
    let expected_ack = ack.clone();
    write_be16(&mut ack[36..38], ack_psum);
    let mut plain_raw = vec![0u8; VIRTIO_NET_HDR_LEN];
    VirtioNetHdr {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type: VIRTIO_NET_HDR_GSO_NONE,
        hdr_len: 0,
        gso_size: 0,
        csum_start: 20,
        csum_offset: 16,
    }
    .encode(&mut plain_raw)
    .unwrap();
    plain_raw.extend_from_slice(&ack);

    let mut plain_out = Vec::new();
    let n_plain =
        handle_virtio_read_packets(&mut plain_raw, &mut raw_slots, 1600, 32, 32, &mut plain_out)
            .unwrap();
    assert_eq!(n_plain, 1);
    assert_eq!(plain_out[0].headroom(), 32);
    assert_eq!(plain_out[0].as_ref(), &expected_ack[..]);
}

#[test]
fn gso_ipv4_with_options_64k_produces_valid_header_and_tcp_checksums() {
    let ip_hlen = 24usize; // IHL = 6 (4-byte NOP/EOL options)
    let tcp_hlen = 20usize;
    let payload_len = 59_956usize;
    let total_len = ip_hlen + tcp_hlen + payload_len; // 60,000 B
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x46;
    write_be16(&mut pkt[2..4], total_len as u16);
    write_be16(&mut pkt[4..6], 0xBEEF);
    pkt[8] = 64;
    pkt[9] = PROTO_TCP;
    pkt[12..16].copy_from_slice(&[100, 64, 0, 1]);
    pkt[16..20].copy_from_slice(&[100, 64, 0, 2]);
    pkt[20..24].copy_from_slice(&[1, 1, 1, 0]);
    let ip_csum = !checksum(&pkt[..ip_hlen], 0);
    write_be16(&mut pkt[10..12], ip_csum);

    write_be16(&mut pkt[ip_hlen..ip_hlen + 2], 44_321);
    write_be16(&mut pkt[ip_hlen + 2..ip_hlen + 4], 443);
    pkt[ip_hlen + 4..ip_hlen + 8].copy_from_slice(&10_000u32.to_be_bytes());
    pkt[ip_hlen + 12] = 0x50;
    pkt[ip_hlen + 13] = TCP_ACK | TCP_PSH;
    write_be16(&mut pkt[ip_hlen + 14..ip_hlen + 16], 65_535);
    for (idx, b) in pkt[ip_hlen + tcp_hlen..].iter_mut().enumerate() {
        *b = (idx.wrapping_mul(31) ^ 0x5A) as u8;
    }
    let psum = fold_checksum(pseudo_header_no_fold(
        PROTO_TCP,
        &pkt[12..16],
        &pkt[16..20],
        (tcp_hlen + payload_len) as u16,
    ));
    write_be16(&mut pkt[ip_hlen + 16..ip_hlen + 18], psum);

    let hdr = VirtioNetHdr {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
        hdr_len: (ip_hlen + tcp_hlen) as u16,
        gso_size: 1400,
        csum_start: ip_hlen as u16,
        csum_offset: 16,
    };
    let mut raw_a = vec![0u8; VIRTIO_NET_HDR_LEN];
    hdr.encode(&mut raw_a).unwrap();
    raw_a.extend_from_slice(&pkt);
    let mut raw_b = raw_a.clone();

    let expected_segs = payload_len.div_ceil(1400);
    let mut slice_out = vec![vec![0u8; 1600]; expected_segs];
    let mut sizes = vec![0usize; expected_segs];
    let n_slice = handle_virtio_read(&mut raw_a, &mut slice_out, &mut sizes, 0).unwrap();
    assert_eq!(n_slice, expected_segs);

    let mut raw_slots: Vec<BytesMut> = (0..expected_segs)
        .map(|_| BytesMut::with_capacity(1664))
        .collect();
    let mut pkt_out: Vec<PacketMut> = Vec::new();
    let n_pkt =
        handle_virtio_read_packets(&mut raw_b, &mut raw_slots, 1600, 32, 32, &mut pkt_out).unwrap();
    assert_eq!(n_pkt, expected_segs);

    for i in 0..expected_segs {
        let seg = pkt_out[i].as_ref();
        assert_eq!(seg, &slice_out[i][..sizes[i]]);
        assert_eq!(!checksum(&seg[..ip_hlen], 0), 0, "segment {i} IPv4 csum");
        assert!(
            transport_checksum_valid(seg, ip_hlen, PROTO_TCP, false),
            "segment {i} TCP csum"
        );
    }

    // Mismatched `csum_start != ihl` (`ihl = 20`, `csum_start = 24`) must be rejected.
    let mut bad = raw_a;
    bad[VIRTIO_NET_HDR_LEN] = 0x45;
    let mut bad_out = Vec::new();
    let mut bad_slots: Vec<BytesMut> = (0..expected_segs)
        .map(|_| BytesMut::with_capacity(1664))
        .collect();
    let err = handle_virtio_read_packets(&mut bad, &mut bad_slots, 1600, 32, 32, &mut bad_out)
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
}

#[test]
fn single_segment_gso_frame_succeeds_with_empty_raw_slots() {
    let mut pkt = build_ipv4_tcp_seg(1234, TCP_ACK | TCP_PSH, &[0xAB; 500]);
    let psum = fold_checksum(pseudo_header_no_fold(
        PROTO_TCP,
        &pkt[12..16],
        &pkt[16..20],
        (TCP_MIN_LEN + 500) as u16,
    ));
    write_be16(&mut pkt[36..38], psum);
    let mut raw = vec![0u8; VIRTIO_NET_HDR_LEN];
    VirtioNetHdr {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
        hdr_len: 40,
        gso_size: 1460,
        csum_start: 20,
        csum_offset: 16,
    }
    .encode(&mut raw)
    .unwrap();
    raw.extend_from_slice(&pkt);

    let mut empty_slots: Vec<BytesMut> = Vec::new();
    let mut pkt_out: Vec<PacketMut> = Vec::new();
    let n =
        handle_virtio_read_packets(&mut raw, &mut empty_slots, 1600, 32, 32, &mut pkt_out).unwrap();
    assert_eq!(n, 1);
    let seg = pkt_out[0].as_ref();
    assert_eq!(!checksum(&seg[..20], 0), 0);
    assert!(transport_checksum_valid(seg, 20, PROTO_TCP, false));
}
