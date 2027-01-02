# ts_forwarder

Flow-hashed userspace TCP/UDP forwarder for subnet routing and exit-node traffic (Cargo package `keelscale_forwarder`, `#![forbid(unsafe_code)]`).

## Architecture

- **Type-Level Exit-Node Isolation (`src/dialer.rs`)**: Separates `DirectDialer` (structurally refuses `0.0.0.0/0` exit-node flows) from opt-in `HostExitDialer` (activated only when `--advertise-exit-node=true`), enforcing SSRF guards across RFC1918, loopback, link-local, CGNAT, cloud metadata (`169.254.169.254`), Azure WireServer (`168.63.129.16`), and host interface IPs, with `SO_MARK = 0x90000` loop prevention on outbound sockets.
- **Sparse Bitset `PortGate` (`src/port_gate.rs`)**: Replaces dense 65,536-slot arrays with an `8 KiB` open-port bitset (`Box<[u64; 1024]>`) plus a sparse `HashMap<u16, Slot>` bounded by `max_active` (`>98%` RAM reduction per shard on OpenWrt routers) while enforcing per-source and cross-shard port/slot budgets.
- **Zero-Wakeup Idle Timers (`src/udp.rs`, `src/all_port.rs`)**: Guards `tokio::time::interval` reap branches in `tokio::select!` with `if !flows.is_empty()` / `if !ports.is_empty()` / `if !listeners.is_empty()` so idle forwarders cause zero background CPU wakeups.
- **Linux Tuned Forwarding**: Uses `CopyPolicy::LINUX_TUNED` (`splice`, batching, selective `targeted_replay`) and pooled UDP reply bursts.

## Verification

```sh
cargo test --locked -p keelscale_forwarder --lib
```
