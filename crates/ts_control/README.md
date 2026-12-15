# ts_control

Headscale/Tailscale control-plane client for Keelscale (Cargo package `keelscale_control`).

- Performs `Noise_IK` + HTTP/2 (`ts2021`) negotiation (`ts_control::noise` is `#[forbid(unsafe_code)]`), streams incremental zstd-framed `MapResponse` deltas via `NetmapFrameDecoder`, and coordinates durable two-phase node-key rotation (`PersistAckGuard`).
- Parses control-pushed RFC 8484 `DohEndpoint` configs and protects local netmap caches with symlink-safe persistence; test-only `insecure-keyfetch` / `insecure-derp` features are gated by `build.rs` on `KEELSCALE_ALLOW_INSECURE_BUILD=1`.
