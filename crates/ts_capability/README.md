# ts_capability

Shared capability-version, node-capability, and peer-capability definitions for Keelscale (Cargo package `keelscale_capability`, `#![forbid(unsafe_code)]`).

- Gates wire serialization and Headscale capability negotiation behind explicit `node`, `peer`, and `serde` feature flags while pruning unused upstream SaaS/OIDC capability surfaces.
