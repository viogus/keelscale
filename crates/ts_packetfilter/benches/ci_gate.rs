//! Deterministic allocation + latency CI regression gate for `ts_packetfilter::bart::BartFilter`.

use core::{hint::black_box, net::IpAddr, str::FromStr};
use std::{
    alloc::{GlobalAlloc, Layout, System},
    sync::atomic::{AtomicUsize, Ordering},
    time::Instant,
};

use ts_packetfilter::{self as pf, FilterExt, bart::BartFilter, wire::Ruleset};

struct CountingAllocator;
static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);
static ALLOC_BYTES: AtomicUsize = AtomicUsize::new(0);

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

// SAFETY: forwards every allocation call directly to `std::alloc::System` with identical
// `Layout` and pointer arguments while incrementing relaxed atomic counters.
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

const SAMPLE_FILTER: &str = include_str!("sample_filter.json");

fn bench_scale() -> f64 {
    std::env::var("KEEL_BENCH_SCALE")
        .ok()
        .and_then(|v| v.parse::<f64>().ok())
        .unwrap_or(1.0)
        .max(0.05)
}

fn scaled_ops(base: usize) -> usize {
    ((base as f64 * bench_scale()).round() as usize).max(16)
}

fn emit_metric(case: &str, ns_per_op: f64, ops: usize, allocs: usize, bytes: usize, max_allocs: isize) {
    println!(
        "BENCH_METRIC case={case} ns_per_op={ns_per_op:.2} ops={ops} allocs={allocs} alloc_bytes={bytes} max_allocs={max_allocs}"
    );
    if max_allocs >= 0 && std::env::var("KEEL_BENCH_SKIP_ALLOC_ASSERT").as_deref() != Ok("1") {
        assert!(
            allocs <= max_allocs as usize,
            "{case}: steady-state allocations {allocs} exceeded hard ceiling {max_allocs}"
        );
    }
}

fn measure<F: FnMut()>(case: &str, ops: usize, max_allocs: isize, mut f: F) {
    for _ in 0..8 {
        f();
    }
    ALLOCATIONS.store(0, Ordering::Relaxed);
    ALLOC_BYTES.store(0, Ordering::Relaxed);
    let start = Instant::now();
    for _ in 0..ops {
        f();
    }
    let elapsed = start.elapsed();
    let allocs = ALLOCATIONS.load(Ordering::Relaxed);
    let bytes = ALLOC_BYTES.load(Ordering::Relaxed);
    let ns_per_op = elapsed.as_secs_f64() * 1e9 / (ops as f64);
    emit_metric(case, ns_per_op, ops, allocs, bytes, max_allocs);
}

fn main() {
    let ruleset: Ruleset = serde_json::from_str(SAMPLE_FILTER).expect("valid sample_filter.json");
    let mut filter = BartFilter::default();
    pf::serde_state::convert_and_apply_update(&mut filter, Some(&ruleset), &Default::default());

    let exact_hit = pf::PacketInfo {
        src: IpAddr::from_str("100.64.1.77").expect("ip"),
        dst: IpAddr::from_str("100.64.122.188").expect("ip"),
        port: 51394,
        ip_proto: pf::IpProto::TCP,
        l4: pf::L4Header::Unknown,
    };
    assert!(filter.can_access(&exact_hit, []));

    let wildcard_hit = pf::PacketInfo {
        src: IpAddr::from_str("100.64.33.42").expect("ip"),
        dst: IpAddr::from_str("5.6.7.8").expect("ip"),
        port: 40709,
        ip_proto: pf::IpProto::TCP,
        l4: pf::L4Header::Unknown,
    };
    assert!(filter.can_access(&wildcard_hit, []));

    let miss = pf::PacketInfo {
        src: IpAddr::from_str("1.2.3.4").expect("ip"),
        dst: IpAddr::from_str("5.6.7.8").expect("ip"),
        port: 5678,
        ip_proto: pf::IpProto::TCP,
        l4: pf::L4Header::Unknown,
    };
    assert!(!filter.can_access(&miss, []));

    let lookup_ops = scaled_ops(1_000_000);
    measure("pf_exact_hit", lookup_ops, 0, || {
        let ok = filter.can_access(black_box(&exact_hit), []);
        debug_assert!(ok);
        black_box(ok);
    });

    measure("pf_wildcard_hit", lookup_ops, 0, || {
        let ok = filter.can_access(black_box(&wildcard_hit), []);
        debug_assert!(ok);
        black_box(ok);
    });

    measure("pf_miss", lookup_ops, 0, || {
        let ok = filter.can_access(black_box(&miss), []);
        debug_assert!(!ok);
        black_box(ok);
    });

    let compile_ops = scaled_ops(1_200);
    measure("pf_compile_ruleset", compile_ops, -1, || {
        let mut compiled = BartFilter::default();
        pf::serde_state::convert_and_apply_update(
            &mut compiled,
            Some(black_box(&ruleset)),
            &Default::default(),
        );
        black_box(&compiled);
    });
}
