# ts_packet

Zero-allocation packet buffer representation, multi-tier LIFO buffer pooling, and deterministic plaintext zeroization for Keelscale (Cargo package `keelscale_packet`, `no_std` core parsers under `#![forbid(unsafe_code)]`).

## Architecture

- **`PacketMut` / `Packet` (`src/lib.rs`)**: Thin wrapper around `bytes::BytesMut` / `Bytes` carrying optional underlay RX provenance (`is_relay`, source/local endpoints) and headroom/tailroom helpers (`acquire_with_headroom_from_slice`, `extend_front_from_slice`) to prepend WireGuard, Geneve, or FEC headers without extra copies.
- **Two-Tier LIFO Buffer Pools (`src/pool.rs`)**: Maintains separate LIFO pools for MTU-sized buffers, `320 B` ACK/control packets, and `Vec<PacketMut>` batch containers (`POOL_IDLE_TRIM = 10s` automatic idle reclamation).
  - **Zero-Heap Stack-Chunked Batching**: `acquire_batch_with_space` and `recycle_batch` use fixed stack arrays (`[Option<BytesMut>; 128]`) with chunked loops for batches `> 128`, eliminating temporary per-batch heap `Vec` allocations and dropping overflow/expired buffers strictly outside pool locks.
  - **Throttled `Reject` Trim**: `PoolTier::Reject` recycles throttle `maybe_trim_idle()` via a coarse monotonic `AtomicU64` timestamp (`5s` interval) to prevent triple-mutex lock storms on GRO sub-slices or oversized drops.
- **DSE-Immune Plaintext Zeroization**: `zeroize_slice` (`zeroize::Zeroize`) wipes plaintext payloads deterministically before buffer reuse or drop.

## Verification

```sh
cargo test --locked -p keelscale_packet --all-features --lib
```
