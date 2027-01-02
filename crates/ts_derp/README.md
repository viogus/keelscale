# ts_derp

Pure-Rust Tailscale DERP v2 client and framing codec (Cargo package `keelscale_derp`, `#![forbid(unsafe_code)]`).

## Architecture

- **Framing & Handshake (`src/client.rs`, `src/frame.rs`)**: Implements the Tailscale DERP v2 HTTP/1.1 `/derp` TLS upgrade, `crypto_box` `ClientInfo` authentication, `SendPacket`/`RecvPacket`, `NotePreferred`, `PeerPresent`/`PeerGone`, `KeepAlive`, and `Health` frames.
- **Coalesced TLS Batching**: Batches up to `32` frames (`<= 16 KiB`) per TLS flush on send/receive with `ts_packet::pool` buffer reuse to minimize syscall and TLS record overhead.
- **Staggered `FrameType::Restarting` Handling**: Propagates `FrameType::Restarting` as `ReceivedMessage::Restarting { reconnect_in, try_for }` clamped strictly to `[100 ms, 60 s]` (`RESTARTING_DELAY_MIN..=RESTARTING_DELAY_MAX`), preventing fleet-wide reconnect storms on DERP graceful restarts and blocking malicious `0` / `u32::MAX` spin-loop or hang DoS.

## Verification

```sh
cargo test --locked -p keelscale_derp --lib
```
