//! Actual transport session paths, including nonce reservation, padding, framing
//! and replay checks. No handshake, endpoint grouping, network or key setup is timed.
//! Run once without defaults and once with `--features ring-aead`; samples report
//! ns per packet for a complete session seal+open. Existing header insertion moves
//! the body identically in both backends. Spare headroom prevents buffer growth.
#![allow(uncommon_codepoints)] // zerocopy 0.8.x KnownLayout macro emits 'ẕ'

use std::{
    alloc::{GlobalAlloc, Layout, System},
    hint::black_box,
    sync::atomic::{AtomicUsize, Ordering},
    time::Instant,
};

struct CountingAllocator;
static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);
static ALLOC_BYTES: AtomicUsize = AtomicUsize::new(0);
#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

// SAFETY: forward allocation operations unchanged to System. Counting does not
// dereference or modify any pointer or layout supplied by the allocator caller.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        // SAFETY: caller provided a valid allocation layout.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: caller provided a matching live allocation and layout.
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(size, Ordering::Relaxed);
        // SAFETY: caller provided valid reallocation arguments.
        unsafe { System.realloc(ptr, layout, size) }
    }
}

use ts_packet::PacketMut;

// Exercise the exact private production implementation without exposing session
// keys or adding a public benchmark-only cryptographic API to the library.
#[allow(dead_code, unused_imports)]
#[path = "../src/messages.rs"]
mod messages;
#[allow(dead_code, unused_imports)]
#[path = "../src/parallel_aead.rs"]
mod parallel_aead;
#[allow(dead_code, unused_imports)]
#[path = "../src/replay.rs"]
mod replay;
#[allow(dead_code, unused_imports)]
#[path = "../src/session.rs"]
mod session;
#[allow(dead_code, unused_imports)]
#[path = "../src/transport_aead.rs"]
mod transport_aead;

fn run_batch_sweep(backend: &str) {
    let total_warm_pkts: usize = std::env::var("BENCH_BATCH_PACKETS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(76_800);
    let paced_rounds: usize = std::env::var("BENCH_PACED_ROUNDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(600);

    for &(size, batches) in &[
        (64usize, &[1usize, 8, 12, 16, 32, 64, 128][..]),
        (1280usize, &[1usize, 8, 12, 16, 24, 32, 64, 128, 192][..]),
    ] {
        for &batch_sz in batches {
            // 1) Warm back-to-back batch seal + open (`encrypt_slice` + `decrypt`).
            let rounds = (total_warm_pkts / batch_sz).max(200);
            let now = Instant::now();
            let key = [7u8; 32];
            let id = messages::SessionId::from(1);
            let send = session::TransmitSession::new(key, id, now);
            let mut recv = session::ReceiveSession::new(key, id, now);

            let make_pkt = || {
                let mut p = PacketMut::with_capacity(64 + size + 64);
                p.extend_from_slice(&[0u8; 32]);
                p.truncate_front(32);
                p.extend_from_slice(&vec![0x42u8; size]);
                p
            };
            let mut batch: Vec<PacketMut> = (0..batch_sz).map(|_| make_pkt()).collect();

            // Warmup call outside allocator/timer window.
            assert_eq!(send.encrypt_slice(&mut batch), batch_sz);
            batch = recv.decrypt(batch);
            assert_eq!(batch.len(), batch_sz);

            ALLOCATIONS.store(0, Ordering::Relaxed);
            let start = Instant::now();
            for _ in 0..rounds {
                for p in &mut batch {
                    p.truncate(size);
                }
                let sealed = send.encrypt_slice(black_box(&mut batch));
                debug_assert_eq!(sealed, batch_sz);
                batch = recv.decrypt(black_box(batch));
                debug_assert_eq!(batch.len(), batch_sz);
            }
            let warm_elapsed = start.elapsed();
            let warm_allocs = ALLOCATIONS.load(Ordering::Relaxed);
            let warm_pkts = (rounds * batch_sz) as f64;
            let warm_ns_pkt = warm_elapsed.as_secs_f64() * 1e9 / warm_pkts;

            // 2) Paced batches (35 us simulated dataplane syscall/TUN gap between crypto bursts).
            let p_rounds = (paced_rounds * 32 / batch_sz.max(8)).clamp(120, 800);
            ALLOCATIONS.store(0, Ordering::Relaxed);
            let mut paced_crypto_ns = 0.0f64;
            for _ in 0..p_rounds {
                let gap_start = Instant::now();
                while gap_start.elapsed().as_nanos() < 35_000 {
                    core::hint::spin_loop();
                }
                for p in &mut batch {
                    p.truncate(size);
                }
                let t0 = Instant::now();
                let sealed = send.encrypt_slice(black_box(&mut batch));
                debug_assert_eq!(sealed, batch_sz);
                batch = recv.decrypt(black_box(batch));
                paced_crypto_ns += t0.elapsed().as_secs_f64() * 1e9;
                debug_assert_eq!(batch.len(), batch_sz);
            }
            let paced_allocs = ALLOCATIONS.load(Ordering::Relaxed);
            let paced_ns_pkt = paced_crypto_ns / ((p_rounds * batch_sz) as f64);

            println!(
                "batch_bench backend={backend} size={size:4} batch={batch_sz:3} warm_ns_pkt={warm_ns_pkt:7.1} warm_allocs={warm_allocs:4} paced_ns_pkt={paced_ns_pkt:7.1} paced_allocs={paced_allocs:4}"
            );
        }
    }
}

fn run_ci_gate() {
    let scale = std::env::var("KEEL_BENCH_SCALE")
        .ok()
        .and_then(|v| v.parse::<f64>().ok())
        .unwrap_or(1.0)
        .max(0.05);
    let check_alloc = std::env::var("KEEL_BENCH_SKIP_ALLOC_ASSERT").as_deref() != Ok("1");

    // Pre-initialize all `CryptoPool` helper lanes (up to 4 lanes / 128-pkt dispatch) and wait
    // past the 55us warm-hold so every spawned worker thread finishes one-time OS thread-startup
    // and `Condvar` park TLS allocations before steady-state global allocation counting begins.
    {
        let now = Instant::now();
        let id = messages::SessionId::from(99);
        let send = session::TransmitSession::new([9u8; 32], id, now);
        let mut recv = session::ReceiveSession::new([9u8; 32], id, now);
        let mut warm: Vec<PacketMut> = (0..128)
            .map(|_| {
                let mut p = PacketMut::with_capacity(64 + 1280 + 64);
                p.extend_from_slice(&[0u8; 32]);
                p.truncate_front(32);
                p.extend_from_slice(&[0x11u8; 1280]);
                p
            })
            .collect();
        assert_eq!(send.encrypt_slice(&mut warm), 128);
        warm = recv.decrypt(warm);
        assert_eq!(warm.len(), 128);
        std::thread::sleep(std::time::Duration::from_millis(2));
    }

    // 1. Single-packet 1280B session seal + open (`max_allocs = 0`).
    {
        let ops = ((80_000.0 * scale).round() as usize).max(200);
        let now = Instant::now();
        let id = messages::SessionId::from(1);
        let send = session::TransmitSession::new([7u8; 32], id, now);
        let mut recv = session::ReceiveSession::new([7u8; 32], id, now);
        let mut pkt = PacketMut::with_capacity(ops * 16 + 1280 + 64);
        pkt.extend_from_slice(&[0x42; 1280]);
        let mut batch = vec![pkt];
        send.encrypt(&mut batch);
        batch = recv.decrypt(batch);
        assert_eq!(batch.len(), 1);

        ALLOCATIONS.store(0, Ordering::Relaxed);
        ALLOC_BYTES.store(0, Ordering::Relaxed);
        let start = Instant::now();
        for _ in 0..ops {
            batch[0].truncate(1280);
            send.encrypt(black_box(&mut batch));
            batch = recv.decrypt(black_box(batch));
            debug_assert_eq!(batch.len(), 1);
            black_box(&batch);
        }
        let ns_per_op = start.elapsed().as_secs_f64() * 1e9 / (ops as f64);
        let allocs = ALLOCATIONS.load(Ordering::Relaxed);
        let bytes = ALLOC_BYTES.load(Ordering::Relaxed);
        println!(
            "BENCH_METRIC case=tunnel_single_1280 ns_per_op={ns_per_op:.2} ops={ops} allocs={allocs} alloc_bytes={bytes} max_allocs=0"
        );
        if check_alloc {
            assert_eq!(allocs, 0, "tunnel_single_1280 must remain zero-alloc");
        }
    }

    // 2. Dataplane-paced (35 us simulated TUN/recvmmsg syscall turn) 64x1280B parallel AEAD batch
    //    and 32x64B TCP ACK batch (`max_allocs = 0`).
    for &(case, size, batch_sz, base_rounds) in &[
        ("tunnel_batch64_1280", 1280usize, 64usize, 320usize),
        ("tunnel_batch32_64_ack", 64usize, 32usize, 400usize),
    ] {
        // Let any background `CryptoPool` helper threads finish their 55us warm-hold spin and
        // complete one-time OS `Condvar` park TLS initialization before resetting global counters.
        std::thread::sleep(std::time::Duration::from_millis(2));
        let rounds = ((base_rounds as f64 * scale).round() as usize).max(40);
        let total_pkts = rounds * batch_sz;
        let now = Instant::now();
        let id = messages::SessionId::from(1);
        let send = session::TransmitSession::new([7u8; 32], id, now);
        let mut recv = session::ReceiveSession::new([7u8; 32], id, now);
        let make_pkt = || {
            let mut p = PacketMut::with_capacity(64 + size + 64);
            p.extend_from_slice(&[0u8; 32]);
            p.truncate_front(32);
            p.extend_from_slice(&vec![0x42u8; size]);
            p
        };
        let mut batch: Vec<PacketMut> = (0..batch_sz).map(|_| make_pkt()).collect();
        for _ in 0..2 {
            for p in &mut batch {
                p.truncate(size);
            }
            assert_eq!(send.encrypt_slice(black_box(&mut batch)), batch_sz);
            batch = recv.decrypt(black_box(batch));
            assert_eq!(batch.len(), batch_sz);
        }

        ALLOCATIONS.store(0, Ordering::Relaxed);
        ALLOC_BYTES.store(0, Ordering::Relaxed);
        let mut crypto_ns = 0.0f64;
        for _ in 0..rounds {
            let gap_start = Instant::now();
            while gap_start.elapsed().as_nanos() < 35_000 {
                core::hint::spin_loop();
            }
            for p in &mut batch {
                p.truncate(size);
            }
            let t0 = Instant::now();
            let sealed = send.encrypt_slice(black_box(&mut batch));
            debug_assert_eq!(sealed, batch_sz);
            batch = recv.decrypt(black_box(batch));
            crypto_ns += t0.elapsed().as_secs_f64() * 1e9;
            debug_assert_eq!(batch.len(), batch_sz);
            black_box(&batch);
        }
        let ns_per_op = crypto_ns / (total_pkts as f64);
        let allocs = ALLOCATIONS.load(Ordering::Relaxed);
        let bytes = ALLOC_BYTES.load(Ordering::Relaxed);
        println!(
            "BENCH_METRIC case={case} ns_per_op={ns_per_op:.2} ops={total_pkts} allocs={allocs} alloc_bytes={bytes} max_allocs=0"
        );
        if check_alloc {
            assert_eq!(allocs, 0, "{case} must remain zero-alloc");
        }
    }

    // 3. Dataplane-paced (35 us simulated syscall turn) 16 peers x 4 x 1280B full `Endpoint`
    //    multi-peer outbound seal + multi-session inbound open (`max_allocs = 0`).
    //
    //    Note: `LegacyEndpointBenchExt` provides fallback trait methods via `Endpoint::send` and
    //    `Endpoint::recv_from_origin` so `scripts/ci-bench.sh --base v0.9.4 --overlay-missing`
    //    compiles cleanly against historical baselines lacking inherent `send_batch` /
    //    `recv_from_origin_into`, while Rust's inherent-method priority selects the zero-alloc
    //    inherent methods automatically on `HEAD`.
    {
        use ts_tunnel::{Endpoint, NodeKeyPair, PeerConfig, PeerId, Psk, RecvResult};

        #[allow(dead_code)]
        trait LegacyEndpointBenchExt {
            fn send_batch(&mut self, batches: &mut [(PeerId, Vec<PacketMut>)]);
            fn recv_from_origin_into(
                &mut self,
                from: Option<PeerId>,
                authenticated_origin: bool,
                packets: impl IntoIterator<Item = PacketMut>,
                out: &mut RecvResult,
            );
        }

        impl LegacyEndpointBenchExt for Endpoint {
            fn send_batch(&mut self, batches: &mut [(PeerId, Vec<PacketMut>)]) {
                let input: Vec<(PeerId, Vec<PacketMut>)> = batches
                    .iter_mut()
                    .map(|(pid, pkts)| (*pid, core::mem::take(pkts)))
                    .collect();
                let mut sent = self.send(input);
                for (pid, pkts) in batches.iter_mut() {
                    if let Some(out) = sent.to_peers.remove(pid) {
                        *pkts = out;
                    }
                }
            }

            fn recv_from_origin_into(
                &mut self,
                from: Option<PeerId>,
                authenticated_origin: bool,
                packets: impl IntoIterator<Item = PacketMut>,
                out: &mut RecvResult,
            ) {
                let got = self.recv_from_origin(from, authenticated_origin, packets);
                for (pid, mut pkts) in got.to_local {
                    out.to_local.entry(pid).or_default().append(&mut pkts);
                }
            }
        }

        std::thread::sleep(std::time::Duration::from_millis(2));
        let rounds = ((160.0 * scale).round() as usize).max(32);
        let peers_n = 16usize;
        let per_peer = 4usize;
        let batch_sz = peers_n * per_peer;
        let total_pkts = rounds * batch_sz;

        let gw_key = NodeKeyPair::new();
        let mut gw = Endpoint::new(gw_key.clone());
        let mut spokes: Vec<Endpoint> = Vec::with_capacity(peers_n);

        for i in 0..peers_n {
            let pid = PeerId(i as u32 + 1);
            let s_key = NodeKeyPair::new();
            let psk = Psk::from([(i as u8) + 1; 32]);
            let mut spoke = Endpoint::new(s_key.clone());
            gw.upsert_peer(
                pid,
                PeerConfig {
                    key: s_key.public,
                    psk: psk.clone(),
                    persistent_keepalive_interval: None,
                },
            );
            spoke.upsert_peer(
                pid,
                PeerConfig {
                    key: gw_key.public,
                    psk,
                    persistent_keepalive_interval: None,
                },
            );
            let init = gw
                .send([(pid, vec![PacketMut::from(&b"hs"[..])])])
                .to_peers
                .remove(&pid)
                .unwrap();
            let resp = spoke.recv(init).to_peers.remove(&pid).unwrap();
            let confirm = gw.recv(resp).to_peers.remove(&pid).unwrap();
            let delivered = spoke.recv(confirm).to_local.remove(&pid).unwrap();
            assert_eq!(delivered.len(), 1);
            spokes.push(spoke);
        }

        let make_pkt = |fill: u8| {
            let mut p = PacketMut::with_capacity(64 + 1280 + 64);
            p.extend_from_slice(&[0u8; 32]);
            p.truncate_front(32);
            p.extend_from_slice(&[fill; 1280]);
            p
        };

        // Pre-warm `gw` timers, `CryptoPool` workers inside `ts_tunnel`, `rx_out.to_local`
        // per-peer `Vec<PacketMut>` slots, and `PACKET_VEC_POOL` containers before counting.
        let mut rx_out = RecvResult::default();
        for _ in 0..2 {
            let mut warm_tx: Vec<(PeerId, Vec<PacketMut>)> = (0..peers_n)
                .map(|i| {
                    (
                        PeerId(i as u32 + 1),
                        (0..8).map(|_| make_pkt(0x33)).collect(),
                    )
                })
                .collect();
            gw.send_batch(&mut warm_tx);
            for ((_, frames), (i, spoke)) in warm_tx.into_iter().zip(spokes.iter_mut().enumerate())
            {
                let pid = PeerId(i as u32 + 1);
                let mut rx = spoke.recv(frames);
                assert_eq!(rx.to_local.remove(&pid).map(|v| v.len()), Some(8));
            }
            let mut warm_rx = Vec::with_capacity(peers_n * 8);
            let mut spoke_batches: Vec<Vec<PacketMut>> = spokes
                .iter_mut()
                .enumerate()
                .map(|(i, spoke)| {
                    let pid = PeerId(i as u32 + 1);
                    spoke
                        .send([(pid, (0..8).map(|_| make_pkt(0x44)).collect())])
                        .to_peers
                        .remove(&pid)
                        .unwrap()
                })
                .collect();
            for _ in 0..8 {
                for sb in &mut spoke_batches {
                    warm_rx.push(sb.pop().unwrap());
                }
            }
            gw.recv_from_origin_into(None, false, warm_rx, &mut rx_out);
            assert_eq!(rx_out.to_local.len(), peers_n);
            for pkts in rx_out.to_local.values_mut() {
                pkts.clear();
            }
        }

        let mut presealed_rx: Vec<Vec<PacketMut>> = Vec::with_capacity(rounds);
        for _ in 0..rounds {
            let mut per_spoke: Vec<Vec<PacketMut>> = spokes
                .iter_mut()
                .enumerate()
                .map(|(i, spoke)| {
                    let pid = PeerId(i as u32 + 1);
                    spoke
                        .send([(pid, (0..per_peer).map(|_| make_pkt(0x55)).collect())])
                        .to_peers
                        .remove(&pid)
                        .unwrap()
                })
                .collect();
            let mut interleaved = Vec::with_capacity(batch_sz);
            for _ in 0..per_peer {
                for sb in &mut per_spoke {
                    interleaved.push(sb.pop().unwrap());
                }
            }
            presealed_rx.push(interleaved);
        }
        let mut tx_batches: Vec<(PeerId, Vec<PacketMut>)> = (0..peers_n)
            .map(|i| {
                (
                    PeerId(i as u32 + 1),
                    (0..per_peer).map(|_| make_pkt(0x66)).collect(),
                )
            })
            .collect();
        let mut sink_pkts: Vec<PacketMut> = Vec::with_capacity(total_pkts);

        std::thread::sleep(std::time::Duration::from_millis(2));
        ALLOCATIONS.store(0, Ordering::Relaxed);
        ALLOC_BYTES.store(0, Ordering::Relaxed);
        let mut crypto_ns = 0.0f64;
        for rx_round in &mut presealed_rx {
            let gap_start = Instant::now();
            while gap_start.elapsed().as_nanos() < 35_000 {
                core::hint::spin_loop();
            }
            let t0 = Instant::now();
            gw.send_batch(black_box(&mut tx_batches));
            gw.recv_from_origin_into(None, false, black_box(rx_round.drain(..)), &mut rx_out);
            crypto_ns += t0.elapsed().as_secs_f64() * 1e9;
            for (_, pkts) in &mut tx_batches {
                debug_assert_eq!(pkts.len(), per_peer);
                for p in pkts {
                    p.truncate_front(16);
                    p.truncate(1280);
                }
            }
            debug_assert_eq!(rx_out.to_local.len(), peers_n);
            for pkts in rx_out.to_local.values_mut() {
                sink_pkts.append(pkts);
            }
        }
        let ns_per_op = crypto_ns / (total_pkts as f64);
        let allocs = ALLOCATIONS.load(Ordering::Relaxed);
        let bytes = ALLOC_BYTES.load(Ordering::Relaxed);
        assert_eq!(sink_pkts.len(), total_pkts);
        // Verify end-to-end outbound ciphertext authenticity on all 16 spokes outside the counter.
        gw.send_batch(&mut tx_batches);
        for ((pid, frames), spoke) in tx_batches.into_iter().zip(spokes.iter_mut()) {
            let mut rx = spoke.recv(frames);
            assert_eq!(rx.to_local.remove(&pid).map(|v| v.len()), Some(per_peer));
        }
        println!(
            "BENCH_METRIC case=tunnel_multipeer16x4_1280 ns_per_op={ns_per_op:.2} ops={total_pkts} allocs={allocs} alloc_bytes={bytes} max_allocs=0"
        );
        if check_alloc {
            assert_eq!(allocs, 0, "tunnel_multipeer16x4_1280 must remain zero-alloc");
        }
    }

    // 4. Zero-alloc X25519 basepoint key derivation + variable-base Diffie-Hellman without
    //    `precomputed-tables` (`SIZE-04`, `max_allocs = 0`).
    {
        let ops = ((200.0 * scale).round() as usize).max(64);
        let peer_secret = x25519_dalek::StaticSecret::from([0x5Au8; 32]);
        let peer_pub = x25519_dalek::PublicKey::from(&peer_secret);
        let warm_sk = x25519_dalek::StaticSecret::from([0x33u8; 32]);
        black_box(x25519_dalek::PublicKey::from(&warm_sk));
        black_box(warm_sk.diffie_hellman(&peer_pub));

        ALLOCATIONS.store(0, Ordering::Relaxed);
        ALLOC_BYTES.store(0, Ordering::Relaxed);
        let t0 = Instant::now();
        for i in 0..ops {
            let mut raw = [0xA5u8; 32];
            raw[..8].copy_from_slice(&(i as u64).to_le_bytes());
            let sk = x25519_dalek::StaticSecret::from(black_box(raw));
            let pk = x25519_dalek::PublicKey::from(&sk);
            let shared = sk.diffie_hellman(black_box(&peer_pub));
            black_box((pk, shared));
        }
        let ns_per_op = t0.elapsed().as_secs_f64() * 1e9 / (ops as f64);
        let allocs = ALLOCATIONS.load(Ordering::Relaxed);
        let bytes = ALLOC_BYTES.load(Ordering::Relaxed);
        println!(
            "BENCH_METRIC case=tunnel_x25519_keygen_dh ns_per_op={ns_per_op:.2} ops={ops} allocs={allocs} alloc_bytes={bytes} max_allocs=0"
        );
        if check_alloc {
            assert_eq!(allocs, 0, "tunnel_x25519_keygen_dh must remain zero-alloc");
        }
    }
}

fn main() {
    if std::env::args().any(|a| a == "--ci-gate") {
        run_ci_gate();
        return;
    }
    let backend = if cfg!(feature = "ring-aead") {
        "ring"
    } else {
        "rustcrypto"
    };
    if std::env::args().any(|a| a == "--batch") {
        run_batch_sweep(backend);
        return;
    }
    let n = std::env::var("BENCH_PACKETS")
        .ok()
        .map(|v| v.parse::<usize>().unwrap())
        .unwrap_or(400_000);
    for size in [0, 64, 1280, 1312, 1500] {
        for sample in 0..5 {
            let cipher = transport_aead::TransportCipher::new([7u8; 32]);
            let mut packet = PacketMut::with_capacity(size + 64);
            packet.extend_from_slice(&vec![0x42; size]);
            ALLOCATIONS.store(0, Ordering::Relaxed);
            let start = Instant::now();
            for i in 0..n {
                packet.truncate(size);
                let mut nonce = [0; 12];
                nonce[4..].copy_from_slice(&(i as u64).to_le_bytes());
                cipher
                    .seal(black_box(nonce), black_box(&mut packet))
                    .unwrap();
                cipher
                    .open(black_box(nonce), black_box(&mut packet))
                    .unwrap();
            }
            let ns = start.elapsed().as_secs_f64() * 1e9 / n as f64;
            let allocations = ALLOCATIONS.load(Ordering::Relaxed);
            assert_eq!(allocations, 0, "timed AEAD loop must not allocate");
            println!(
                "backend={backend} size={size} sample={sample} packets={n} aead_seal_open_ns={ns:.1} allocations={allocations}"
            );

            let now = Instant::now();
            let key = [7u8; 32];
            let id = messages::SessionId::from(1);
            let send = session::TransmitSession::new(key, id, now);
            let mut recv = session::ReceiveSession::new(key, id, now);
            // Each open advances the buffer start by the 16-byte header; reserve
            // that cumulative space before timing to avoid allocator interference.
            let mut packet = PacketMut::with_capacity(n * 16 + size + 64);
            packet.extend_from_slice(&vec![0x42; size]);
            let mut packets = vec![packet];
            // Register tracing callsites / initialize lazy thread-local state once,
            // outside timing. That existing one-time allocation is not packet work.
            send.encrypt(&mut packets);
            packets = recv.decrypt(packets);
            assert_eq!(packets.len(), 1);
            ALLOCATIONS.store(0, Ordering::Relaxed);
            let start = Instant::now();
            for _ in 0..n {
                packets[0].truncate(size);
                send.encrypt(black_box(&mut packets));
                packets = recv.decrypt(black_box(packets));
                assert_eq!(packets.len(), 1);
                black_box(&packets);
            }
            let ns = start.elapsed().as_secs_f64() * 1e9 / n as f64;
            let allocations = ALLOCATIONS.load(Ordering::Relaxed);
            assert_eq!(allocations, 0, "timed session loop must not allocate");
            println!(
                "backend={backend} size={size} sample={sample} packets={n} session_seal_open_ns={ns:.1} allocations={allocations}"
            );
        }
    }
}
