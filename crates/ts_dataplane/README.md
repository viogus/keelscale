# ts_dataplane

Full-duplex WireGuard dataplane orchestration bridging overlay routers, packet filters, `ts_tunnel` AEAD sessions, and underlay transports (Cargo package `keelscale_dataplane`, `#![forbid(unsafe_code)]`).

## Architecture

- **TX/RX Lock-Split Full-Duplex Pipeline (`src/async_tokio.rs`, `src/async_tokio/io_batches.rs`)**: Separates outbound (`tx_lock`) and inbound (`rx_lock`) critical sections with atomic `timer_cache_gen` timer-tag caching and `128`-packet batch coalescing so bidirectional traffic never contends on a single dataplane mutex.
- **Three-Phase Lock-Free Inbound AEAD**: Integrates with `ts_tunnel::endpoint` to run counter/session pre-checks, unlocked multi-core parallel ChaCha20-Poly1305 decryption, and single-lock replay-window commits directly from multi-queue UDP receive workers.
- **Zero-Allocation TUN Interactive Express Lane (`src/async_tokio/express_lane.rs`)**: Promotes latency-sensitive outbound packets (DNS `:53`, ICMP/ICMPv6, TCP `SYN`/`SYN+ACK`, and zero-payload pure TCP `ACK`) in place within a bounded per-batch quota (`(batch_len / 2).clamp(1, 32)`) while strictly preserving per-5-tuple ordering for payload-bearing TCP segments.
- **Generation-Fenced `FlowCache` & Split-Routing Integration**: Uses an intrusive slab LRU `FlowCache` keyed by `Weak<dyn Filter>` generation to avoid per-packet ACL re-evaluation, enforces `ExitNodeLanFilter` IPv4-mapped IPv6 pre-carve-out, and gates inbound return traffic when `ts_split_route` is active.
- **Cancellation-Safe Plaintext Zeroization**: Wraps plaintext batches in RAII zeroization guards so buffers are wiped before pool return or drop on normal completion, tail-drops, or task cancellation.

## Verification

```sh
cargo test --locked -p keelscale_dataplane --lib
```
