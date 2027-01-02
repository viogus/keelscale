# ts_control

TS2021 control-plane protocol client and `Noise_IK` transport for Keelscale (Cargo package `keelscale_control`).

## Architecture

- **TS2021 `Noise_IK` (`src/noise/`)**: Pure-safe (`#[forbid(unsafe_code)]`) `Noise_IK_25519_ChaChaPoly_BLAKE2s` client and server handshake used by both `keelscaled` and standalone `keel-control`, verified against `noise_ik_transcript_kat`.
- **HTTP/2 Streaming & Delta Application (`src/tokio/`)**: Maintains the long-poll `/machine/map` stream over Noise + HTTP/2, applies incremental zstd-compressed `MapResponse` deltas (`PeersChanged`/`PeersRemoved`) with zip-bomb decompression ratio bounds (`NetmapFrameDecoder`), and supports URL-only `PingRequest` `HEAD` HA probing.
- **Capability Advertisement (`src/hostinfo.rs`, `src/node.rs`)**: Negotiates `keelscale.io/cap/udp-header-mask`, `keelscale.io/cap/udp-header-mask-v2`, `keelscale.io/cap/udp-fec`, and `tailscale.com/cap/relay`.
- **Compile-Time Safety Guard (`build.rs`)**: Refuses test-only `insecure-keyfetch` / `insecure-derp` features unless `KEELSCALE_ALLOW_INSECURE_BUILD=1` is explicitly set.

## Verification

```sh
cargo test --locked -p keelscale_control --lib --test noise_ik_transcript_kat
```
