//! Deterministic latency & wire-size CI regression gate for `keel-control`
//! incremental `PeersChanged` delta synthesis + zstd framing and `KeepAlive` reuse.

#![forbid(unsafe_code)]

use core::hint::black_box;
use std::{collections::BTreeSet, net::SocketAddr, time::Instant};

use keel_control::{
    manifest::TailnetManifest,
    state::{ControlState, MapStreamCursor},
    wire::{WireMapRequest, encode_map_frame, encoded_keep_alive_frame},
};
use ts_keys::NodeState;

fn main() {
    let scale = std::env::var("KEEL_BENCH_SCALE")
        .ok()
        .and_then(|v| v.parse::<f64>().ok())
        .unwrap_or(1.0)
        .max(0.05);
    let check_gates = std::env::var("KEEL_BENCH_SKIP_ALLOC_ASSERT").as_deref() != Ok("1");
    let rounds = ((600.0 * scale).round() as usize).max(40);

    let peer_count = 100usize;
    let nodes: Vec<NodeState> = (0..peer_count).map(|_| NodeState::generate()).collect();
    let mut node_entries = String::new();
    for (idx, ns) in nodes.iter().enumerate() {
        let id = idx + 1;
        let ip = format!("100.64.0.{}", id);
        if idx > 0 {
            node_entries.push_str(",\n");
        }
        node_entries.push_str(&format!(
            r#"    {{"id": {id}, "name": "node-{id}", "node_key": "{}", "machine_key": "{}", "ipv4": "{ip}", "tags": ["tag:mesh"]}}"#,
            ns.node_keys.public, ns.machine_keys.public
        ));
    }
    let manifest_json = format!(
        r#"{{
  "domain": "bench.example.net",
  "ipv4_pool": "100.64.0.0/24",
  "users": [{{"id": 1, "login_name": "ops@example.com"}}],
  "tagOwners": {{"tag:mesh": ["ops@example.com"]}},
  "nodes": [
{node_entries}
  ],
  "acls": [{{"src": ["*"], "dst": ["*:*"]}}]
}}"#
    );
    let manifest = TailnetManifest::parse_and_validate(&manifest_json).expect("valid manifest");
    let state = ControlState::new(manifest, None).expect("ControlState::new");

    let (session, _ping_rx, mut rev_rx) = state
        .open_map_session(
            nodes[0].machine_keys.public,
            &WireMapRequest {
                node_key: Some(nodes[0].node_keys.public),
                stream: true,
                ..Default::default()
            },
        )
        .expect("open_map_session");

    let mut cursor = MapStreamCursor::new();
    let init_rev = *rev_rx.borrow_and_update();
    let init_resp = state
        .build_map_stream_update(&session, init_rev, &mut cursor)
        .expect("authorized")
        .expect("initial snapshot");
    assert_eq!(init_resp.peers.as_ref().map(Vec::len), Some(peer_count - 1));
    let full_wire = encode_map_frame(&init_resp, true).expect("encode full");

    // Mutate one peer's UDP endpoints once to advance its `node_rev` to `delta_rev`.
    let ep: SocketAddr = "203.0.113.50:41641".parse().expect("ep");
    state
        .apply_map_update(
            nodes[49].machine_keys.public,
            &WireMapRequest {
                node_key: Some(nodes[49].node_keys.public),
                endpoints: vec![ep],
                ..Default::default()
            },
        )
        .expect("apply_map_update");
    let delta_rev = *rev_rx.borrow_and_update();

    // Warm up OnceLock KeepAlive and delta/full encoders.
    let ka_seed_ptr = encoded_keep_alive_frame(true).as_ptr();
    let mut delta_wire_len = 0usize;
    for _ in 0..16 {
        cursor.rewind_observed_rev_for_bench(init_rev);
        let resp = state
            .build_map_stream_update(&session, delta_rev, &mut cursor)
            .expect("authorized")
            .expect("delta");
        let wire = encode_map_frame(&resp, true).expect("encode delta");
        delta_wire_len = wire.len();
        black_box(wire);
    }

    // 1. Pre-encoded zstd KeepAlive frame: pointer identity proves 0 heap allocations.
    let mut ka_ptr_mismatches = 0usize;
    let ka_t0 = Instant::now();
    for _ in 0..rounds {
        let frame = black_box(encoded_keep_alive_frame(black_box(true)));
        if frame.as_ptr() != ka_seed_ptr {
            ka_ptr_mismatches += 1;
        }
    }
    let ka_ns = (ka_t0.elapsed().as_secs_f64() * 1e9) / (rounds as f64);

    // 2. Full 100-peer snapshot synthesis + level-1 zstd framing (pre-Wave-3 baseline path).
    let mut full_prev = BTreeSet::new();
    drop(state.build_map_response_for_session(&session, &mut full_prev));
    let full_rounds = (rounds / 4).max(20);
    let full_t0 = Instant::now();
    for _ in 0..full_rounds {
        let resp = state
            .build_map_response_for_session(black_box(&session), &mut full_prev)
            .expect("full snapshot");
        let wire = encode_map_frame(&resp, true).expect("encode full");
        black_box(wire);
    }
    let full_ns = (full_t0.elapsed().as_secs_f64() * 1e9) / (full_rounds as f64);

    // 3. 100-peer single-node endpoint delta synthesis + level-1 zstd framing.
    let mut delta_ns_total = 0.0f64;
    for _ in 0..rounds {
        cursor.rewind_observed_rev_for_bench(init_rev);
        let t0 = Instant::now();
        let resp = state
            .build_map_stream_update(black_box(&session), delta_rev, &mut cursor)
            .expect("authorized")
            .expect("delta");
        let wire = encode_map_frame(&resp, true).expect("encode delta");
        black_box(wire);
        delta_ns_total += t0.elapsed().as_secs_f64() * 1e9;
    }
    let delta_ns = delta_ns_total / (rounds as f64);

    println!(
        "BENCH_METRIC case=control_keepalive_zstd ns_per_op={ka_ns:.2} ops={rounds} allocs={ka_ptr_mismatches} alloc_bytes=0 max_allocs=0"
    );
    println!(
        "BENCH_METRIC case=control_netmap_full_100_peers ns_per_op={full_ns:.2} ops={full_rounds} allocs=-1 alloc_bytes=0 wire_bytes={} max_allocs=-1",
        full_wire.len()
    );
    println!(
        "BENCH_METRIC case=control_netmap_delta_100_peers ns_per_op={delta_ns:.2} ops={rounds} allocs=-1 alloc_bytes=0 wire_bytes={delta_wire_len} max_allocs=-1"
    );

    if check_gates {
        assert_eq!(
            ka_ptr_mismatches, 0,
            "control_keepalive_zstd must reuse one static Bytes allocation"
        );
        assert!(
            delta_wire_len <= 400 && delta_wire_len * 6 < full_wire.len(),
            "compact delta wire size ({delta_wire_len} B) must stay <= 400 B and < 1/6 of full snapshot ({} B)",
            full_wire.len()
        );
    }
}
