//! Deterministic allocation + latency CI regression gate for Linux `IFF_VNET_HDR` GSO/GRO offload.

extern crate alloc;

use core::hint::black_box;
use std::{
    alloc::{GlobalAlloc, Layout, System},
    sync::atomic::{AtomicUsize, Ordering},
    time::Instant,
};

use bytes::BytesMut;
use ts_packet::PacketMut;

#[allow(dead_code, unused_imports)]
#[path = "../src/tun/offload.rs"]
mod offload;

struct CountingAllocator;
static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);
static ALLOC_BYTES: AtomicUsize = AtomicUsize::new(0);

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

// SAFETY: forwards every allocation call unchanged to `std::alloc::System` while updating
// relaxed atomic counters.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        // SAFETY: caller upholds `GlobalAlloc::alloc` layout invariants.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: caller upholds `GlobalAlloc::dealloc` pointer and layout invariants.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(new_size, Ordering::Relaxed);
        // SAFETY: caller upholds `GlobalAlloc::realloc` pointer, layout, and size invariants.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

struct ReusableGroSlot {
    buf: Vec<u8>,
    orig_len: usize,
    cap: usize,
}

impl AsRef<[u8]> for ReusableGroSlot {
    fn as_ref(&self) -> &[u8] {
        &self.buf
    }
}

impl AsMut<[u8]> for ReusableGroSlot {
    fn as_mut(&mut self) -> &mut [u8] {
        &mut self.buf
    }
}

impl offload::GroBuffer for ReusableGroSlot {
    type Pool = ();

    fn buf_capacity(&self) -> usize {
        self.cap
    }

    fn buf_extend_from_slice(&mut self, src: &[u8], _pool: &mut ()) {
        self.buf.extend_from_slice(src);
    }
}

fn ipv4_csum(hdr: &[u8]) -> u16 {
    let mut sum = 0u32;
    let (pairs, _) = hdr.as_chunks::<2>();
    for pair in pairs {
        sum += u32::from(u16::from_be_bytes(*pair));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn tcp_csum(src: [u8; 4], dst: [u8; 4], tcp: &[u8]) -> u16 {
    let mut sum = 6u32 + (tcp.len() as u32);
    sum += u32::from(u16::from_be_bytes([src[0], src[1]]));
    sum += u32::from(u16::from_be_bytes([src[2], src[3]]));
    sum += u32::from(u16::from_be_bytes([dst[0], dst[1]]));
    sum += u32::from(u16::from_be_bytes([dst[2], dst[3]]));
    let (pairs, rem) = tcp.as_chunks::<2>();
    for pair in pairs {
        sum += u32::from(u16::from_be_bytes(*pair));
    }
    if let Some(&last) = rem.first() {
        sum += u32::from(last) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn tcp_partial_pseudo_csum(src: [u8; 4], dst: [u8; 4], tcp_len: u16) -> u16 {
    let mut sum = 6u32 + u32::from(tcp_len);
    sum += u32::from(u16::from_be_bytes([src[0], src[1]]));
    sum += u32::from(u16::from_be_bytes([src[2], src[3]]));
    sum += u32::from(u16::from_be_bytes([dst[0], dst[1]]));
    sum += u32::from(u16::from_be_bytes([dst[2], dst[3]]));
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    sum as u16
}

fn build_gso_super_frame(payload_len: usize, mss: u16) -> Vec<u8> {
    let src = [100, 64, 0, 1];
    let dst = [100, 64, 0, 2];
    let total_ip_len = 20 + 20 + payload_len;
    let mut frame = vec![0u8; offload::VIRTIO_NET_HDR_LEN + total_ip_len];
    offload::VirtioNetHdr {
        flags: offload::VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type: offload::VIRTIO_NET_HDR_GSO_TCPV4,
        hdr_len: 40,
        gso_size: mss,
        csum_start: 20,
        csum_offset: 16,
    }
    .encode(&mut frame[..offload::VIRTIO_NET_HDR_LEN])
    .expect("encode virtio hdr");

    let pkt = &mut frame[offload::VIRTIO_NET_HDR_LEN..];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_ip_len as u16).to_be_bytes());
    pkt[4..6].copy_from_slice(&0x1000u16.to_be_bytes());
    pkt[6] = 0x40;
    pkt[8] = 64;
    pkt[9] = 6;
    pkt[12..16].copy_from_slice(&src);
    pkt[16..20].copy_from_slice(&dst);
    let ip_c = ipv4_csum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_c.to_be_bytes());

    pkt[20..22].copy_from_slice(&44321u16.to_be_bytes());
    pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
    pkt[24..28].copy_from_slice(&1_000_000u32.to_be_bytes());
    pkt[28..32].copy_from_slice(&1u32.to_be_bytes());
    pkt[32] = 0x50;
    pkt[33] = 0x18; // ACK | PSH
    pkt[34..36].copy_from_slice(&65535u16.to_be_bytes());
    for (idx, b) in pkt[40..].iter_mut().enumerate() {
        *b = (idx.wrapping_mul(17) ^ 0xA5) as u8;
    }
    let partial = tcp_partial_pseudo_csum(src, dst, (20 + payload_len) as u16);
    pkt[36..38].copy_from_slice(&partial.to_be_bytes());
    frame
}

fn build_tcp_segment_with_headroom(seq: u32, ip_id: u16, seg_len: usize) -> ReusableGroSlot {
    let src = [100, 64, 0, 1];
    let dst = [100, 64, 0, 2];
    let offset = offload::VIRTIO_NET_HDR_LEN;
    let ip_total = 20 + 20 + seg_len;
    let mut buf = Vec::with_capacity(offset + 65535);
    buf.resize(offset + ip_total, 0);
    let pkt = &mut buf[offset..];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(ip_total as u16).to_be_bytes());
    pkt[4..6].copy_from_slice(&ip_id.to_be_bytes());
    pkt[6] = 0x40;
    pkt[8] = 64;
    pkt[9] = 6;
    pkt[12..16].copy_from_slice(&src);
    pkt[16..20].copy_from_slice(&dst);
    let ip_c = ipv4_csum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_c.to_be_bytes());

    pkt[20..22].copy_from_slice(&44321u16.to_be_bytes());
    pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
    pkt[24..28].copy_from_slice(&seq.to_be_bytes());
    pkt[28..32].copy_from_slice(&1u32.to_be_bytes());
    pkt[32] = 0x50;
    pkt[33] = 0x10; // ACK
    pkt[34..36].copy_from_slice(&65535u16.to_be_bytes());
    for (idx, b) in pkt[40..].iter_mut().enumerate() {
        *b = (idx.wrapping_mul(13) ^ (ip_id as usize)) as u8;
    }
    let tc = tcp_csum(src, dst, &pkt[20..]);
    pkt[36..38].copy_from_slice(&tc.to_be_bytes());

    let orig_len = buf.len();
    ReusableGroSlot {
        buf,
        orig_len,
        cap: offset + 65535,
    }
}

fn main() {
    let scale = std::env::var("KEEL_BENCH_SCALE")
        .ok()
        .and_then(|v| v.parse::<f64>().ok())
        .unwrap_or(1.0)
        .max(0.05);
    let check_alloc = std::env::var("KEEL_BENCH_SKIP_ALLOC_ASSERT").as_deref() != Ok("1");

    // 1. GSO split of a ~64 KiB (44 x 1460B) TCPv4 super-packet (`max_allocs = 0` with warm pool).
    {
        let segs_per_frame = 44usize;
        let mss = 1460u16;
        let template = build_gso_super_frame(segs_per_frame * usize::from(mss), mss);
        let mut work_buf = template.clone();
        let mut raw_slots: Vec<BytesMut> = (0..segs_per_frame)
            .map(|_| BytesMut::with_capacity(32 + 1600 + 32))
            .collect();
        let mut pkt_out: Vec<PacketMut> = Vec::with_capacity(64);

        for _ in 0..4 {
            work_buf.copy_from_slice(&template);
            let n = offload::handle_virtio_read_packets(
                &mut work_buf,
                &mut raw_slots,
                1600,
                32,
                32,
                &mut pkt_out,
            )
            .expect("GSO split");
            assert_eq!(n, segs_per_frame);
            for pkt in pkt_out.drain(..) {
                raw_slots.push(pkt.into_bytes_mut());
            }
        }

        let rounds = ((2_500.0 * scale).round() as usize).max(50);
        ALLOCATIONS.store(0, Ordering::Relaxed);
        ALLOC_BYTES.store(0, Ordering::Relaxed);
        let start = Instant::now();
        for _ in 0..rounds {
            work_buf.copy_from_slice(black_box(&template));
            let n = offload::handle_virtio_read_packets(
                black_box(&mut work_buf),
                &mut raw_slots,
                1600,
                32,
                32,
                &mut pkt_out,
            )
            .expect("GSO split");
            debug_assert_eq!(n, segs_per_frame);
            black_box(&pkt_out);
            for pkt in pkt_out.drain(..) {
                raw_slots.push(pkt.into_bytes_mut());
            }
        }
        let ns_per_frame = start.elapsed().as_secs_f64() * 1e9 / (rounds as f64);
        let allocs = ALLOCATIONS.load(Ordering::Relaxed);
        let bytes = ALLOC_BYTES.load(Ordering::Relaxed);
        println!(
            "BENCH_METRIC case=tun_gso_split_64k ns_per_op={ns_per_frame:.2} ops={rounds} allocs={allocs} alloc_bytes={bytes} max_allocs=0"
        );
        if check_alloc {
            assert_eq!(allocs, 0, "tun_gso_split_64k must remain zero-alloc");
        }
    }

    // 2. GRO coalescing of 44 x 1460B TCPv4 segments into a single GSO super-packet (`max_allocs = 0`).
    {
        let seg_count = 44usize;
        let seg_len = 1460usize;
        let templates: Vec<Vec<u8>> = (0..seg_count)
            .map(|i| {
                build_tcp_segment_with_headroom(
                    1_000_000 + (i * seg_len) as u32,
                    0x2000 + i as u16,
                    seg_len,
                )
                .buf
            })
            .collect();
        let mut slots: Vec<ReusableGroSlot> = (0..seg_count)
            .map(|i| {
                build_tcp_segment_with_headroom(
                    1_000_000 + (i * seg_len) as u32,
                    0x2000 + i as u16,
                    seg_len,
                )
            })
            .collect();
        let mut gro_table = offload::GroTable::new();

        for _ in 0..4 {
            gro_table.reset();
            for (slot, tmpl) in slots.iter_mut().zip(templates.iter()) {
                slot.buf.truncate(slot.orig_len);
                slot.buf.copy_from_slice(tmpl);
            }
            offload::handle_gro(&mut slots, offload::VIRTIO_NET_HDR_LEN, &mut gro_table, true, &mut ())
                .expect("GRO coalesce");
            assert_eq!(gro_table.to_write.len(), 1);
        }

        let rounds = ((2_500.0 * scale).round() as usize).max(50);
        ALLOCATIONS.store(0, Ordering::Relaxed);
        ALLOC_BYTES.store(0, Ordering::Relaxed);
        let start = Instant::now();
        for _ in 0..rounds {
            gro_table.reset();
            for (slot, tmpl) in slots.iter_mut().zip(templates.iter()) {
                slot.buf.truncate(slot.orig_len);
                slot.buf.copy_from_slice(tmpl);
            }
            offload::handle_gro(
                black_box(&mut slots),
                offload::VIRTIO_NET_HDR_LEN,
                &mut gro_table,
                true,
                &mut (),
            )
            .expect("GRO coalesce");
            debug_assert_eq!(gro_table.to_write.len(), 1);
            black_box(&gro_table.to_write);
        }
        let ns_per_batch = start.elapsed().as_secs_f64() * 1e9 / (rounds as f64);
        let allocs = ALLOCATIONS.load(Ordering::Relaxed);
        let bytes = ALLOC_BYTES.load(Ordering::Relaxed);
        println!(
            "BENCH_METRIC case=tun_gro_coalesce_44 ns_per_op={ns_per_batch:.2} ops={rounds} allocs={allocs} alloc_bytes={bytes} max_allocs=0"
        );
        if check_alloc {
            assert_eq!(allocs, 0, "tun_gro_coalesce_44 must remain zero-alloc");
        }
    }
}
