//! Deterministic allocation + latency CI regression gate for `ts_control::NetmapFrameDecoder`.

use core::hint::black_box;
use std::{
    alloc::{GlobalAlloc, Layout, System},
    sync::atomic::{AtomicUsize, Ordering},
    time::Instant,
};

use serde_json::{Value, json};
use ts_control::{NetmapFrameDecoder, PeerUpdate};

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

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn key_hex(&mut self) -> String {
        (0..4).map(|_| format!("{:016x}", self.next())).collect()
    }

    fn base64(&mut self, len: usize) -> String {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        (0..len)
            .map(|_| ALPHABET[self.below(64) as usize] as char)
            .collect()
    }

    fn timestamp(&mut self, year: u32) -> String {
        format!(
            "{year}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            1 + self.below(12),
            1 + self.below(28),
            self.below(24),
            self.below(60),
            self.below(60)
        )
    }
}

fn ipv4(rng: &mut Rng) -> String {
    format!(
        "{}.{}.{}.{}",
        1 + rng.below(223),
        rng.below(256),
        rng.below(256),
        1 + rng.below(254)
    )
}

fn tailnet_v4(id: u64) -> String {
    format!("100.{}.{}.{}", 64 + (id >> 16) % 64, (id >> 8) % 256, id % 256)
}

fn tailnet_v6(id: u64) -> String {
    format!("fd7a:115c:a1e0::{:x}:{:x}", id >> 16, id & 0xffff)
}

fn peer(rng: &mut Rng, id: u64) -> Value {
    let host = format!("node-{}", rng.below(1000));
    let region = 1 + rng.below(10);
    let v4 = tailnet_v4(id);
    let v6 = tailnet_v6(id);
    json!({
        "ID": id,
        "StableID": format!("n{}CNTRL", rng.base64(12).replace(['+', '/'], "x")),
        "Name": format!("{host}.tail4c2e1.ts.net."),
        "User": 1_000_001u64,
        "Key": format!("nodekey:{}", rng.key_hex()),
        "KeyExpiry": rng.timestamp(2027),
        "Machine": format!("mkey:{}", rng.key_hex()),
        "DiscoKey": format!("discokey:{}", rng.key_hex()),
        "Addresses": [format!("{v4}/32"), format!("{v6}/128")],
        "AllowedIPs": [format!("{v4}/32"), format!("{v6}/128")],
        "Endpoints": [format!("{}:41641", ipv4(rng)), "192.168.1.10:41641"],
        "HomeDERP": region,
        "DERP": format!("127.3.3.40:{region}"),
        "Hostinfo": {"OS": "linux", "Hostname": host},
        "Created": rng.timestamp(2025),
        "Cap": 115,
        "Online": true,
        "MachineAuthorized": true,
    })
}

fn full_netmap_zstd(peers: u64) -> Vec<u8> {
    let mut rng = Rng(0x5eed_0100);
    let mut self_node = peer(&mut rng, 1);
    self_node["Online"] = Value::Null;
    let peer_list: Vec<Value> = (2..peers + 2).map(|id| peer(&mut rng, id)).collect();
    let raw = serde_json::to_vec(&json!({
        "Seq": 1,
        "Node": self_node,
        "Peers": peer_list,
        "Domain": "tail4c2e1.ts.net",
        "ControlTime": "2026-11-17T12:00:00Z",
    }))
    .expect("serialize full netmap");
    zrip::compress(&raw, 1).expect("zstd compress")
}

fn delta_netmap_zstd() -> Vec<u8> {
    let mut rng = Rng(0x5eed_0001);
    let changed = peer(&mut rng, 57);
    let raw = serde_json::to_vec(&json!({
        "Seq": 42,
        "PeersChanged": [changed],
        "OnlineChange": {"12": true, "31": false, "44": true},
    }))
    .expect("serialize delta netmap");
    zrip::compress(&raw, 1).expect("zstd compress")
}

fn main() {
    let scale = std::env::var("KEEL_BENCH_SCALE")
        .ok()
        .and_then(|v| v.parse::<f64>().ok())
        .unwrap_or(1.0)
        .max(0.05);

    let full_100 = full_netmap_zstd(100);
    let delta = delta_netmap_zstd();

    {
        let mut dec = NetmapFrameDecoder::default();
        let upd = dec.state_update(&full_100).expect("parse full_100");
        assert!(matches!(upd.peer_update, Some(PeerUpdate::Full(ref n)) if n.len() == 100));

        let ops = ((300.0 * scale).round() as usize).max(20);
        for _ in 0..4 {
            drop(dec.state_update(black_box(&full_100)).expect("warm"));
        }
        ALLOCATIONS.store(0, Ordering::Relaxed);
        ALLOC_BYTES.store(0, Ordering::Relaxed);
        let start = Instant::now();
        for _ in 0..ops {
            let parsed = dec.state_update(black_box(&full_100)).expect("decode");
            black_box(&parsed);
        }
        let ns_per_op = start.elapsed().as_secs_f64() * 1e9 / (ops as f64);
        let allocs = ALLOCATIONS.load(Ordering::Relaxed);
        let bytes = ALLOC_BYTES.load(Ordering::Relaxed);
        println!(
            "BENCH_METRIC case=control_netmap_100_peers ns_per_op={ns_per_op:.2} ops={ops} allocs={allocs} alloc_bytes={bytes} max_allocs=-1"
        );
    }

    {
        let mut dec = NetmapFrameDecoder::default();
        let upd = dec.state_update(&delta).expect("parse delta");
        assert!(matches!(upd.peer_update, Some(PeerUpdate::Delta { ref upsert, .. }) if upsert.len() == 1));

        let ops = ((4_000.0 * scale).round() as usize).max(50);
        for _ in 0..8 {
            drop(dec.state_update(black_box(&delta)).expect("warm"));
        }
        ALLOCATIONS.store(0, Ordering::Relaxed);
        ALLOC_BYTES.store(0, Ordering::Relaxed);
        let start = Instant::now();
        for _ in 0..ops {
            let parsed = dec.state_update(black_box(&delta)).expect("decode");
            black_box(&parsed);
        }
        let ns_per_op = start.elapsed().as_secs_f64() * 1e9 / (ops as f64);
        let allocs = ALLOCATIONS.load(Ordering::Relaxed);
        let bytes = ALLOC_BYTES.load(Ordering::Relaxed);
        println!(
            "BENCH_METRIC case=control_netmap_delta ns_per_op={ns_per_op:.2} ops={ops} allocs={allocs} alloc_bytes={bytes} max_allocs=-1"
        );
    }
}
