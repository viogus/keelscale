# keelscale-engine

Core pure-Rust Tailscale-compatible protocol engine backing [Keelscale](https://github.com/viogus/keelscale) (`keelscaled` / `keel`).

Originating as a hardened, stripped-down fork of [`tailscale/tailscale-rs`](https://github.com/tailscale/tailscale-rs), `keelscale-engine` provides the high-level `Device`, `Config`, and `netstack` APIs on top of the internal `keelscale_*` (`ts_*`) crates.

## Capabilities

- Userspace TCP and UDP sockets (`smoltcp`) plus Linux kernel TUN (`IFF_VNET_HDR` GSO/GRO offload) transport.
- Direct peer-to-peer NAT traversal (`ts_magicsock` with `UDP_GRO`/`UDP_SEGMENT`, STUN, Disco, `CallMeMaybe`) and multi-DERP fallback (`ts_runtime`, `ts_derp`).
- Pure-Rust WireGuard session & multi-core `ring-aead` data plane (`ts_tunnel`, `ts_dataplane`).
- Pure-Rust Linux RTNETLINK policy routing (`ts_host_net`) and marked outbound forwarder (`ts_forwarder`).

## Legal

**This project is not associated with Tailscale Inc.** It is an independent, unofficial fork.
"Tailscale" is a trademark of Tailscale Inc.; it is used here only to describe interoperability and
the upstream project this work builds upon.

WireGuard is a registered trademark of Jason A. Donenfeld.

## License

BSD-3-Clause. See the repository [README](../../README.md) for workspace build and test instructions.
