# ts_keys

Strong, `no_std`-compatible cryptographic key types for Keelscale (Cargo package `keelscale_keys`, `#![forbid(unsafe_code)]`).

## Architecture

- **Typed X25519 Keypairs (`src/lib.rs`, `src/macros.rs`)**: Distinct wrappers for `MachineKey`, `NodeKey`, `DiscoKey`, and `DerpServerKeyPair` with canonical prefixed hex parsing/display (`mkey:`, `nodekey:`, `discokey:`, `privkey:`).
- **Memory & Timing Hygiene**:
  - Private key types are `!Copy`, redact `Debug`, derive `Zeroize + ZeroizeOnDrop`, implement constant-time `PartialEq` via `subtle::ConstantTimeEq`, and wrap `Serialize` hex strings in pre-allocated `zeroize::Zeroizing<String>`.
  - `x25519_shared_secret` validates `x25519_dalek::SharedSecret::was_contributory()`, rejecting all-zero and low-order Curve25519 torsion points.

## Verification

```sh
cargo test --locked -p keelscale_keys --all-features --lib
```
