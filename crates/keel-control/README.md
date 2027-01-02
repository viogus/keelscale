# keel-control

Standalone, stateless, zero-database declarative (GitOps) TS2021 coordination server for Keelscale (`#![forbid(unsafe_code)]` across protocol, policy, state, server, TLS, and metrics modules; isolated FFI helpers in `src/sys.rs`).

## Architecture

`keel-control` serves a single HuJSON manifest (`tailnet.hujson`) with no SQLite/Postgres dependency, compatible with `keelscaled`, Go `tailscaled`, and Surge `6.x`:

- **Protocol (`src/server.rs`, `src/wire.rs`)**: Implements `/health`, `/key`, `/machine/ping-response`, and `/ts2021` (`Noise_IK_25519_ChaChaPoly_BLAKE2s` + inner HTTP/2 long-poll map streams) with zstd-compressed incremental `PeersChanged` / `PeersRemoved` deltas and pre-encoded zero-alloc `KeepAlive` frames.
- **Admission & Rate Limiting (`src/admission.rs`, `src/admission_limits.rs`)**: Enforces a `10s` pre-auth deadline, global (`256`) and per-IP `/32` & `/64` (`16`) concurrent handshake caps, `EvictingStagePool` stage isolation, and dynamic prefix body limits.
- **State & Hot Reload (`src/state.rs`, `src/state/{register,map_session}.rs`, `src/persist.rs`)**: Persists dynamic bootstrap registrations to `0600` atomic `control-state.json` (or `--state-file none` for restart-ephemeral mode). `SIGHUP` and 30s `(mtime, len, dev, ino)` polling atomically reload both TLS certificates and `tailnet.hujson` without dropping active HTTP/2 streams, failing closed while retaining the previous active manifest on errors.
- **Graceful Shutdown Drain (`src/lib.rs`, `src/server.rs`)**: Tracks connection handlers and background tasks (`reload`, `auth_sync`, `ha`, `metrics`) in `JoinSet`s; on `SIGTERM`, stops accepting immediately, triggers HTTP/2 `graceful_shutdown()`, and drains in-flight registrations within a bounded `3s` cap before aborting wedged peers.
- **Policy & Offline Tooling (`src/policy.rs`, `src/admin.rs`, `src/export.rs`)**: Compiles ACLs, `grants` (including `tailscale.com/cap/relay`), and declarative `tests` directly against `ts_packetfilter::bart::BartFilter` (`keel-control check`), exports existing Headscale tailnets with zero node re-authentication (`keel-control export-headscale`), and supports atomic manifest administration (`users`, `preauthkeys`, `nodes`, `policy`).
- **Observability (`src/metrics.rs`)**: Optional isolated `--metrics-listen` Prometheus `0.0.4` endpoint (never exposed on the public `--listen` port) with zero PII and constant-time HMAC-SHA256 Bearer auth on non-loopback binds.

## Verification

```sh
cargo test --locked -p keel-control --bins --tests
cargo test --locked -p keel-control --lib
```
