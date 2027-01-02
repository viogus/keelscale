# Keelscale Cryptographic & Security Boundary Audit Guide

This guide isolates Keelscale's cryptographic Trusted Computing Base (TCB) from the rest of the workspace so a human maintainer or external security auditor can review every security-critical diff against upstream `tailscale/tailscale-rs` without wading through ~400k lines of runtime, UI/CLI, and test code.

> **Audit Status**: Keelscale has **not** undergone a formal third-party cryptography audit. All core primitives (`ChaCha20-Poly1305`, `HKDF-SHA256`, `HMAC-SHA256`, `SHA-256`, `X25519`, `BLAKE2s`, `TLS 1.3`) are delegated to `ring` (`0.17`), `x25519-dalek` (`2.0`), `blake2`, and `crypto_box`, with zero custom elliptic-curve or MAC implementations.

---

## 1. Minimal Cryptographic TCB (8 Files)

An external reviewer auditing Keelscale's cryptography and packet-isolation changes needs to inspect **only these 8 files**:

| # | File | Scope | Primitives Used | Key Review Focus |
|---|---|---|---|---|
| 1 | `crates/ts_tunnel/src/transport_aead.rs` | WireGuard transport AEAD + `ring-aead` HChaCha20 (`draft-irtf-cfrg-xchacha-03 §2.2`) + `ring::aead::CHACHA20_POLY1305` | `ring::aead`, `zeroize` | HChaCha20 constants/20 rounds/no final addition, subkey/nonce layout, zeroize-on-error |
| 2 | `crates/ts_tunnel/src/handshake.rs` | Noise_IKpsk2 WireGuard handshake state machine (`ring-aead` & RustCrypto parity) | `ring::aead`, `x25519-dalek`, `blake2`, `zeroize` | Single-use `cipher.take()`, nonce `[0; 12]`, AAD `&self.hash`, stack-buffered decrypt bounds, `ZeroizeOnDrop` |
| 3 | `crates/ts_tunnel/src/macs.rs` | WireGuard MAC1 / MAC2 & `CookieReply` XChaCha20-Poly1305 seal/open | `blake2`, `transport_aead` (HChaCha20 + `ring`) | 24-byte random nonce, 16-byte MAC1 AAD, early return without mutating cookie on auth failure |
| 4 | `crates/ts_tunnel/src/session.rs` | 3-phase lock-free `ReceiveSession::decrypt_shared` & `TransmitSession` | `transport_aead`, `replay`, `zeroize` | Nonce monotonicity, counter ceiling, replay-window commit strictly after AEAD success, `states.swap`-synchronized zeroization of all AEAD-opened plaintexts (skipping only pre-AEAD `REJECT` ciphertexts) |
| 5 | `crates/ts_tunnel/src/replay.rs` | RFC 6479 sliding anti-replay window | Pure Rust | Wraparound/boundary checks, no replay acceptance |
| 6 | `crates/ts_magicsock/src/header_mask.rs` | Negotiated `cap/udp-header-mask-v2` (DH directional) & `v1` (rolling-upgrade fallback) | `x25519_shared_secret`, `ring::hkdf`, `ring::digest`, `zeroize` | Contributory DH check, directional `info = [domain, sender_pub, receiver_pub]`, `!Copy` + `ZeroizeOnDrop`, bounded pre-AEAD unmasking |
| 7 | `crates/ts_magicsock/src/fec.rs` | Negotiated (`--udp-fec auto` by default; dormant unless `RTT >= 60 ms` & `2% <= loss <= 8%`) incremental GF(256) syndrome FEC envelope + DH-keyed directional HMAC-SHA256 + `block_id` anti-replay | `x25519_shared_secret`, `ring::hkdf`, `ring::hmac`, `zeroize` | Constant-time tag compare before state mutation, directional `(tx, rx)` keys, `block_id` replay/jump guards, post-admission `s1_ring` allocation & atomic `m == 2` dual-parity header checks |
| 8 | `crates/ts_packetfilter/src/exit_lan.rs` | Default Exit-Node host-LAN isolation (`--exit-node-allow-host-lan=false`) | Pure `core::net` | RFC1918, loopback, link-local, `169.254.169.254`, `168.63.129.16`, ULA, NAT64 `64:ff9b::/96`, `::ffff:0:0:0/96`, `::/96`, 6to4 private IPv4, `/0` exemption refusal |

Additional non-crypto security boundaries worth spot-checking:
- `crates/ts_keys/src/macros.rs` & `lib.rs`: `ZeroizeOnDrop`, `subtle::ConstantTimeEq` private-key `PartialEq`, `Zeroizing` `Serialize`, contributory X25519 check.
- `crates/ts_control/src/noise/`: TS2021 `Noise_IK_25519_ChaChaPoly_BLAKE2s` client/server handshake (`#[forbid(unsafe_code)]`).
- `src/daemon_socket.rs`, `src/ipc.rs`, `src/state.rs`: `SO_PEERCRED` UID authorization and `0600` `O_NOFOLLOW | O_NONBLOCK` state persistence.

---

## 2. Inspect Exact Diffs Against Upstream `tailscale-rs`

The repository's root commit imported upstream `tailscale/tailscale-rs` (via `GeiserX/tailscale-rs`). To inspect every cryptographic change Keelscale made since import:

```sh
ROOT=$(git rev-list --max-parents=0 HEAD | tail -n 1)

# 1. Summary of all ts_tunnel changes
git diff --stat "$ROOT"..HEAD -- crates/ts_tunnel/

# 2. Focused diff of the 5 core WireGuard crypto/handshake files
git diff "$ROOT"..HEAD -- \
  crates/ts_tunnel/src/transport_aead.rs \
  crates/ts_tunnel/src/handshake.rs \
  crates/ts_tunnel/src/macs.rs \
  crates/ts_tunnel/src/session.rs \
  crates/ts_tunnel/src/replay.rs

# 3. Focused diff of key hygiene and TS2021 Noise
git diff "$ROOT"..HEAD -- crates/ts_keys/ crates/ts_control/src/noise/
```

---

## 3. Reproducible Verification Suite (KAT, Wycheproof, Miri, ASan, Fuzz)

```sh
# 1. WireGuard AEAD, RFC draft-irtf-cfrg-xchacha-03 §2.2.1 HChaCha20 KAT & full Wycheproof ChaCha20/XChaCha20 vectors
cargo test --locked -p keelscale_tunnel --features ring-aead
cargo test --locked -p keelscale_tunnel --no-default-features

# 2. TS2021 Noise_IK transcript Known-Answer Tests
cargo test --locked -p keelscale_control --lib --test noise_ik_transcript_kat

# 3. Header masking v2 DH directional, FEC directional auth/replay & Exit-Node LAN/NAT64 isolation
cargo test --locked -p keelscale_magicsock --lib -- header_mask fec reorder --test-threads=1
cargo test --locked -p keelscale_packetfilter --lib exit_lan

# 4. Private key constant-time PartialEq & zeroization tests
cargo test --locked -p keelscale_keys --all-features --lib

# 5. Memory safety & UB verification (Miri, ASan, libFuzzer)
sh scripts/ci-miri.sh
sh scripts/ci-asan.sh
sh scripts/ci-fuzz.sh
```

---

## 4. Known Cryptographic Trade-Offs (Documented Explicitly)

1. **`ring::aead::LessSafeKey` Zeroization (`ring-aead` feature)**: `ring` `0.17` does not expose a public zeroize-on-drop API for `LessSafeKey`'s internal expanded key state. Raw key derivation buffers, `HandshakeState`, `SessionKeys`, and `hchacha20` intermediates are all zeroized via `Zeroizing`/`ZeroizeOnDrop`; operators requiring strict key-schedule zeroization at the cost of throughput can build `ts_tunnel` with `--no-default-features` (RustCrypto backend).
2. **`header_mask` `v1` Rolling-Upgrade Fallback**: Peers advertising only `keelscale.io/cap/udp-header-mask` (`v0.9.13`) use public-key-derived `v1` masking; once both peers upgrade to `v0.9.14+` (`keelscale.io/cap/udp-header-mask-v2`), TX/RX automatically upgrades to X25519 DH-keyed directional masking. Note that header masking is a DPI obfuscation layer only—all confidentiality and authenticity still rest on WireGuard's Noise/AEAD layer underneath.
3. **Congestion-Safe Auto FEC & Optional Split-Routing**: `--udp-fec` defaults to `auto` (0 packets framed and 0 buffers allocated on healthy or `< 60 ms` links; automatically reclaims buffers after `60s` idle; disable anytime via `--udp-fec off`), and `--route-policy` is inactive unless configured. Neither modifies WireGuard session cryptography.
