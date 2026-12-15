# ts_keys

Cryptographic key types and durable rotation state for Keelscale (Cargo package `keelscale_keys`).

- Provides strongly typed `MachineKey`, `NodeKey`, `DiscoKey`, and `DerpServerKeyPair` wrappers (`ts_keys::keystate::PersistState`) with `Zeroize` / `ZeroizeOnDrop` key-material cleanup.
- Avoids allocating/compiling unused upstream Tailnet-Lock (`TKA`) signing paths while preserving wire key compatibility with Go `tailscaled` and Headscale.
