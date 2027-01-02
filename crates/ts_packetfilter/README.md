# ts_packetfilter

Pure-Rust, `#![forbid(unsafe_code)]`, `no_std`-compatible inbound packet filter and ACL engine for Keelscale (Cargo package `keelscale_packetfilter`).

## Architecture

- **`BartFilter` (`src/bart/`)**: Compiles Tailscale/Headscale/`keel-control` packet filter rules into exact-hash and bounded-wildcard indices backed by `ts_bart` LPM tries for zero-allocation steady-state packet evaluation.
- **`LockdownFilter`**: Fail-closed default filter installed at boot before the first authenticated netmap arrives.
- **`ExitNodeLanFilter` (`src/exit_lan.rs`)**: Active by default whenever `--advertise-exit-node=true` and `--exit-node-allow-host-lan=false`. Blocks inbound transit packets targeting unadvertised host-local private or special destinations:
  - IPv4: `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16` (link-local & cloud metadata), `168.63.129.16` (Azure WireServer), `172.16.0.0/12`, `192.168.0.0/16`, `224.0.0.0/4`, `240.0.0.0/4`.
  - IPv6: `::/128`, `::1/128`, `ff00::/8`, `fc00::/7`, `fe80::/10`, `fec0::/10`, `100::/64`, IPv4-mapped (`::ffff:0:0/96`), IPv4-compatible (`::/96`), IPv4-translated (`::ffff:0:0:0/96`), NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), and `2002::/16` (6to4) carrying private/special IPv4 addresses.
  - Automatically exempts `self_addrs` and explicitly advertised non-default `--advertise-routes` prefixes (`prefix_len > 0`; `/0` default routes are ignored defensively).
- **`ShieldsUpFilter`**: Stateful reverse-connect isolation when `--shields-up=true`, admitting only return packets matching locally initiated outbound flows.

## Verification

```sh
cargo test --locked -p keelscale_packetfilter --all-features --lib
```
