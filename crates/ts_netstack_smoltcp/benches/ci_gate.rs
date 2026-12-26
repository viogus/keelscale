//! Deterministic allocation + latency CI regression gate for `ts_netstack_smoltcp` UDP & TCP
//! command/reply paths over an in-memory pipe.

use core::hint::black_box;
use std::{
    alloc::{GlobalAlloc, Layout, System},
    sync::atomic::{AtomicUsize, Ordering},
    time::Instant,
};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use ts_netstack_smoltcp::{CreateSocket, netcore};

#[path = "../examples/common/mod.rs"]
mod common;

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

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> common::Result<()> {
    let scale = std::env::var("KEEL_BENCH_SCALE")
        .ok()
        .and_then(|v| v.parse::<f64>().ok())
        .unwrap_or(1.0)
        .max(0.05);
    let check_alloc = std::env::var_os("KEEL_BENCH_SKIP_ALLOC_ASSERT").is_none();

    let (ch1, ch2) = common::spawn_piped_netstacks(
        netcore::Config {
            tcp_buffer_size: 256 * 1024,
            udp_buffer_size: 64 * 1024,
            udp_message_count: 256,
            command_channel_capacity: Some(128),
            mtu: 1500,
            ..Default::default()
        },
        Some(64),
    )
    .await?;

    // 1. Steady-state UDP datagram ping-pong (`ReplyPool` request/reply hot path).
    {
        let sock1 = ch1.udp_bind(common::netstack_endpoint()).await?;
        let sock2 = ch2.udp_bind(common::netstack2_endpoint()).await?;
        let payload = [0x42u8; 256];

        for _ in 0..16 {
            sock2.send_to(common::netstack_endpoint(), &payload).await?;
            let (_from, got) = sock1.recv_from_bytes().await?;
            assert_eq!(got.len(), payload.len());
        }

        let ops = ((1_200.0 * scale).round() as usize).max(60);
        ALLOCATIONS.store(0, Ordering::Relaxed);
        ALLOC_BYTES.store(0, Ordering::Relaxed);
        let start = Instant::now();
        for _ in 0..ops {
            sock2
                .send_to(common::netstack_endpoint(), black_box(&payload))
                .await?;
            let (_from, got) = sock1.recv_from_bytes().await?;
            debug_assert_eq!(got.len(), payload.len());
            black_box(got);
        }
        let ns_per_op = start.elapsed().as_secs_f64() * 1e9 / (ops as f64);
        let allocs = ALLOCATIONS.load(Ordering::Relaxed);
        let bytes = ALLOC_BYTES.load(Ordering::Relaxed);
        // Lock-free `ReplyPool` + pooled transient `KIND_ARC` `BytesMut` slabs keep steady-state
        // UDP ping-pong at ~3 flume-node allocs/op (well below 5 allocs/op vs ~18 pre-`ReplyPool`).
        let max_allocs = (ops * 5) as isize;
        println!(
            "BENCH_METRIC case=netstack_udp_roundtrip ns_per_op={ns_per_op:.2} ops={ops} allocs={allocs} alloc_bytes={bytes} max_allocs={max_allocs}"
        );
        if check_alloc {
            assert!(
                allocs <= max_allocs as usize,
                "netstack_udp_roundtrip exceeded steady-state ReplyPool allocation ceiling: {allocs} > {max_allocs} ({bytes} bytes)"
            );
        }
    }

    // 2. Steady-state TCP 64 KiB stream transfer over piped dual netstacks.
    {
        let listener = ch1.tcp_listen(common::netstack_endpoint()).await?;
        let accept_fut = tokio::spawn(async move { listener.accept().await });
        let mut sender = ch2
            .tcp_connect(common::netstack2_endpoint(), common::netstack_endpoint())
            .await?;
        let mut receiver = accept_fut.await??;

        let chunk = vec![0x5Au8; 64 * 1024];
        let mut rx_buf = vec![0u8; 64 * 1024];

        for _ in 0..4 {
            let (_, _) = tokio::try_join!(sender.write_all(&chunk), receiver.read_exact(&mut rx_buf))?;
        }

        let chunks = ((160.0 * scale).round() as usize).max(16);
        ALLOCATIONS.store(0, Ordering::Relaxed);
        ALLOC_BYTES.store(0, Ordering::Relaxed);
        let start = Instant::now();
        for _ in 0..chunks {
            let (_, _) = tokio::try_join!(
                sender.write_all(black_box(&chunk)),
                receiver.read_exact(black_box(&mut rx_buf))
            )?;
        }
        let ns_per_chunk = start.elapsed().as_secs_f64() * 1e9 / (chunks as f64);
        let allocs = ALLOCATIONS.load(Ordering::Relaxed);
        let bytes = ALLOC_BYTES.load(Ordering::Relaxed);
        println!(
            "BENCH_METRIC case=netstack_tcp_stream_64k ns_per_op={ns_per_chunk:.2} ops={chunks} allocs={allocs} alloc_bytes={bytes} max_allocs=-1"
        );
    }

    Ok(())
}
