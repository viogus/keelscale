//! End-to-end steady-state dataplane batch benchmark (`async_tokio::DataPlane::step`) with
//! deterministic heap-allocation gating across outbound (`FlowCache` + `or_out` + WireGuard seal +
//! `ur_out`) and inbound (WireGuard open + `src_filter_in` + `FlowCache` slab hit + `or_in`).

use core::hint::black_box;
use std::{
    alloc::{GlobalAlloc, Layout, System},
    net::{IpAddr, Ipv4Addr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Instant,
};

use ts_bart::RoutingTable;
use ts_dataplane::async_tokio::DataPlane;
use ts_packet::PacketMut;
use ts_transport::PeerId;
use ts_tunnel::{NodeKeyPair, PeerConfig};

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

fn build_ipv4_udp_packet(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload_len: usize,
) -> Vec<u8> {
    let total_len = 20 + 8 + payload_len;
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 17; // UDP
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());

    let mut sum = 0u32;
    let (pairs, _) = pkt[..20].as_chunks::<2>();
    for pair in pairs {
        sum += u32::from(u16::from_be_bytes(*pair));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    let ip_csum = !(sum as u16);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..26].copy_from_slice(&((8 + payload_len) as u16).to_be_bytes());
    // IPv4 UDP checksum 0x0000 is optional and valid per RFC 768.
    for (idx, b) in pkt[28..].iter_mut().enumerate() {
        *b = (idx as u8) ^ 0x5A;
    }
    pkt
}

fn make_pooled_batch(raw: &[u8], batch_sz: usize) -> Vec<PacketMut> {
    let mut batch = Vec::with_capacity(batch_sz);
    for _ in 0..batch_sz {
        let mut p = PacketMut::with_space(32, raw.len(), 32);
        p.as_mut().copy_from_slice(raw);
        batch.push(p);
    }
    batch
}

fn main() {
    let scale = std::env::var("KEEL_BENCH_SCALE")
        .ok()
        .and_then(|v| v.parse::<f64>().ok())
        .unwrap_or(1.0)
        .max(0.05);
    let check_alloc = std::env::var("KEEL_BENCH_SKIP_ALLOC_ASSERT").as_deref() != Ok("1");
    let rounds = ((1_200.0 * scale).round() as usize).max(40);
    let batch_sz = 64usize;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("current_thread runtime");

    rt.block_on(async {
        let a_key = NodeKeyPair::new();
        let b_key = NodeKeyPair::new();
        let a_pub = a_key.public;
        let b_pub = b_key.public;
        let a_ip = Ipv4Addr::new(100, 64, 0, 1);
        let b_ip = Ipv4Addr::new(100, 64, 0, 2);
        let peer_a = PeerId(1);
        let peer_b = PeerId(2);

        let dp_a = DataPlane::new(a_key);
        let dp_b = DataPlane::new(b_key);

        let (ov_a_id, ov_a_tx, mut ov_a_rx) = dp_a.new_overlay_transport().await;
        let (ur_a_id, mut ur_a_rx, ur_a_tx) = dp_a.new_underlay_transport().await;
        let (ov_b_id, ov_b_tx, mut ov_b_rx) = dp_b.new_overlay_transport().await;
        let (ur_b_id, mut ur_b_rx, ur_b_tx) = dp_b.new_underlay_transport().await;

        {
            let mut ia = dp_a.inner().await;
            ia.set_packet_filter(Arc::new(ts_packetfilter::BTreeFilter::default()));
            ia.wireguard.upsert_peer(
                ts_tunnel::PeerId(peer_b.0),
                PeerConfig {
                    key: b_pub,
                    psk: [0u8; 32].into(),
                    persistent_keepalive_interval: None,
                },
            );
            let mut out_tbl = ts_bart::Table::default();
            out_tbl.insert(
                ipnet::IpNet::from(IpAddr::V4(b_ip)),
                ts_router::overlay::outbound::RouteAction::Wireguard(peer_b),
            );
            drop(ia.or_out.swap(out_tbl));
            let mut in_tbl = ts_bart::Table::default();
            in_tbl.insert(
                ipnet::IpNet::from(IpAddr::V4(a_ip)),
                ts_router::overlay::inbound::RouteAction::ToOverlay(ov_a_id),
            );
            drop(ia.or_in.swap(in_tbl));
            let mut src_in = ts_bart::Table::default();
            src_in.insert(ipnet::IpNet::from(IpAddr::V4(b_ip)), Some(peer_b));
            ia.src_filter_in = Arc::new(src_in);
            ia.ur_out.table.insert(peer_b, ur_a_id);
        }

        {
            let mut ib = dp_b.inner().await;
            ib.set_packet_filter(Arc::new(ts_packetfilter::BTreeFilter::default()));
            ib.wireguard.upsert_peer(
                ts_tunnel::PeerId(peer_a.0),
                PeerConfig {
                    key: a_pub,
                    psk: [0u8; 32].into(),
                    persistent_keepalive_interval: None,
                },
            );
            let mut out_tbl = ts_bart::Table::default();
            out_tbl.insert(
                ipnet::IpNet::from(IpAddr::V4(a_ip)),
                ts_router::overlay::outbound::RouteAction::Wireguard(peer_a),
            );
            drop(ib.or_out.swap(out_tbl));
            let mut in_tbl = ts_bart::Table::default();
            in_tbl.insert(
                ipnet::IpNet::from(IpAddr::V4(b_ip)),
                ts_router::overlay::inbound::RouteAction::ToOverlay(ov_b_id),
            );
            drop(ib.or_in.swap(in_tbl));
            let mut src_in = ts_bart::Table::default();
            src_in.insert(ipnet::IpNet::from(IpAddr::V4(a_ip)), Some(peer_a));
            ib.src_filter_in = Arc::new(src_in);
            ib.ur_out.table.insert(peer_a, ur_b_id);
        }

        // Complete WireGuard handshake and seed B's reverse-flow cache (`b:50000 -> a:9000` plus
        // 31 background flows so FlowCache slab lookups run over a populated cache).
        for port in 50_000u16..50_032u16 {
            let seed = build_ipv4_udp_packet(b_ip, a_ip, port, 9000, 64);
            ov_b_tx.try_send(make_pooled_batch(&seed, 1)).expect("seed b->a");
            dp_b.step().await;
            while let Ok((_p, pkts)) = ur_b_rx.try_recv() {
                ur_a_tx.try_send((peer_b, pkts)).expect("deliver to a");
                dp_a.step().await;
            }
            while let Ok((_p, pkts)) = ur_a_rx.try_recv() {
                ur_b_tx.try_send((peer_a, pkts)).expect("deliver to b");
                dp_b.step().await;
            }
            while ov_a_rx.try_recv().is_ok() {}
            while ov_b_rx.try_recv().is_ok() {}
        }

        let raw_reply = build_ipv4_udp_packet(a_ip, b_ip, 9000, 50_000, 512);

        // Pre-warm `ts_packet::pool`, all 4 `CryptoPool` worker lanes (via one 128-pkt batch),
        // and Tokio's `COOP_YIELD_TURNS` (64-turn) yield queue, then let `CryptoPool` workers
        // finish their 55us warm-hold spin and one-time OS `Condvar` park TLS init.
        {
            let batch128 = make_pooled_batch(&raw_reply, 128);
            ov_a_tx.try_send(batch128).expect("warm128 overlay send");
            dp_a.step().await;
            let (_peer, wire128) = ur_a_rx.try_recv().expect("warm128 underlay out");
            assert_eq!(wire128.len(), 128);
            ur_b_tx.try_send((peer_a, wire128)).expect("warm128 underlay in");
            dp_b.step().await;
            let delivered128 = ov_b_rx.try_recv().expect("warm128 overlay delivered");
            assert_eq!(delivered128.len(), 128);
            ts_packet::pool::recycle_batch(delivered128);
        }
        for _ in 0..70 {
            let batch = make_pooled_batch(&raw_reply, batch_sz);
            ov_a_tx.try_send(batch).expect("warm overlay send");
            dp_a.step().await;
            let (_peer, wire) = ur_a_rx.try_recv().expect("warm underlay out");
            assert_eq!(wire.len(), batch_sz);
            ur_b_tx.try_send((peer_a, wire)).expect("warm underlay in");
            dp_b.step().await;
            let delivered = ov_b_rx.try_recv().expect("warm overlay delivered");
            assert_eq!(delivered.len(), batch_sz);
            ts_packet::pool::recycle_batch(delivered);
        }
        std::thread::sleep(std::time::Duration::from_millis(2));

        let mut out_ns_total = 0.0f64;
        let mut out_allocs_total = 0usize;
        let mut out_bytes_total = 0usize;
        let mut in_ns_total = 0.0f64;
        let mut in_allocs_total = 0usize;
        let mut in_bytes_total = 0usize;

        for _ in 0..rounds {
            let mut batch = Vec::with_capacity(batch_sz);
            for _ in 0..batch_sz {
                batch.push(ts_packet::pool::acquire_from_slice(&raw_reply));
            }
            ov_a_tx.try_send(black_box(batch)).expect("enqueue overlay");

            ALLOCATIONS.store(0, Ordering::Relaxed);
            ALLOC_BYTES.store(0, Ordering::Relaxed);
            let t0 = Instant::now();
            dp_a.step().await;
            out_ns_total += t0.elapsed().as_secs_f64() * 1e9;
            out_allocs_total += ALLOCATIONS.load(Ordering::Relaxed);
            out_bytes_total += ALLOC_BYTES.load(Ordering::Relaxed);

            let (_peer, wire) = ur_a_rx.try_recv().expect("encrypted batch");
            debug_assert_eq!(wire.len(), batch_sz);
            ur_b_tx.try_send((peer_a, black_box(wire))).expect("enqueue underlay");

            ALLOCATIONS.store(0, Ordering::Relaxed);
            ALLOC_BYTES.store(0, Ordering::Relaxed);
            let t1 = Instant::now();
            dp_b.step().await;
            in_ns_total += t1.elapsed().as_secs_f64() * 1e9;
            in_allocs_total += ALLOCATIONS.load(Ordering::Relaxed);
            in_bytes_total += ALLOC_BYTES.load(Ordering::Relaxed);

            let delivered = ov_b_rx.try_recv().expect("decrypted batch");
            debug_assert_eq!(delivered.len(), batch_sz);
            ts_packet::pool::recycle_batch(delivered);
        }

        let total_pkts = rounds * batch_sz;
        let out_ns_pkt = out_ns_total / (total_pkts as f64);
        let in_ns_pkt = in_ns_total / (total_pkts as f64);

        // Allow up to 4 allocations across all batches for periodic 1/sec WireGuard timer
        // `Arc<FutureEvent>` refresh (2 x 56 B) while catching any per-batch or per-packet allocs.
        println!(
            "BENCH_METRIC case=dp_outbound_batch64 ns_per_op={out_ns_pkt:.2} ops={total_pkts} allocs={out_allocs_total} alloc_bytes={out_bytes_total} max_allocs=4"
        );
        println!(
            "BENCH_METRIC case=dp_inbound_batch64 ns_per_op={in_ns_pkt:.2} ops={total_pkts} allocs={in_allocs_total} alloc_bytes={in_bytes_total} max_allocs=4"
        );
        if check_alloc {
            assert!(
                out_allocs_total <= 4,
                "dp_outbound_batch64 steady-state allocs {out_allocs_total} exceeded timer ceiling 4"
            );
            assert!(
                in_allocs_total <= 4,
                "dp_inbound_batch64 steady-state allocs {in_allocs_total} exceeded timer ceiling 4"
            );
        }
    });
}
