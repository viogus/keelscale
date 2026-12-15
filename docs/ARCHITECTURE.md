# Keelscale Architecture

This document summarizes Keelscale's runtime architecture, packet path, Linux routing and firewall interaction, DNS/DoH resolution, DERP relay design, and OpenWrt integration.

## 1. Binary & Workspace Structure

Keelscale ships a single statically linked executable (`keelscaled`) whose `argv[0]` dispatches across three roles:

- `keelscaled`: Asynchronous Tokio node daemon, TUN/netstack pump, control-plane client, and Unix domain socket IPC server (`0600`).
- `keel`: Single-threaded CLI client talking over `--socket` (plus offline `migrate-state` and `cleanup-net` utilities).
- `keel-derper` (or `keelscaled derper`): Built-in DERP v2 (`HTTP/1.1 Upgrade` over TLS) + UDP RFC 5389 STUN relay server.

The Rust workspace under `crates/` separates low-level protocol crates from platform orchestration:

| Layer | Crates | Responsibility |
|---|---|---|
| Engine & Runtime | `keelscale-engine`, `ts_runtime` | Actor coordination (`ControlRunner`, `DirectManager`, `MagicDnsActor`, `TunActor`), peer state, multi-DERP probing, PeerAPI DoH (`:53880`) |
| Data Plane & Crypto | `ts_dataplane`, `ts_tunnel`, `ts_router`, `ts_packet`, `ts_packetfilter`, `ts_bart` | 128-packet coalesced WireGuard loop, `ring::aead` + lock-free multi-core AEAD pool, BART ACL packet filtering, LIFO buffer pool |
| Underlay & Host Net | `ts_magicsock`, `ts_transport`, `ts_host_net`, `ts_netmon`, `ts_forwarder`, `ts_portmapper` | `UDP_GRO`/`UDP_SEGMENT`, `recvmmsg`/`sendmmsg`, `IP_PKTINFO`, `IFF_VNET_HDR` TUN, pure-Rust `AF_NETLINK` routing/tamper heal, netstack forwarder |
| Control, DERP & HTTP | `ts_control`, `ts_control_serde`, `ts_derp`, `ts_disco_protocol`, `ts_http_util`, `ts_netcheck`, `ts_keys` | Noise IK + HTTP/2 control stream, DERP v2 framing, Disco/TSMP probes, `SO_MARK` TLS/HTTP/DoH client |

## 2. Data-Plane & Memory Pipeline

```text
  TUN / Netstack RX ──▶ ts_transport (IFF_VNET_HDR GRO/GSO) ──▶ ts_packet::pool (LIFO)
                                                                       │
  UDP Socket (MagicSock) ◀── recvmmsg/sendmmsg + UDP_GRO/GSO ◀── ts_dataplane (128-pkt batch)
                                                                       ▲
                                                        ts_tunnel (Noise + multi-core ring::aead)
```

Key design choices for low RSS and high throughput:

- **Tiered Optimization**: `Cargo.toml` enables `lto = "fat"` and `codegen-units = 1` in release builds, compiling CLI/control/TLS crates with `opt-level = "z"` while pinning crypto, routing, transport, and magicsock crates at `opt-level = 3`. Musl `.eh_frame` unwind tables are stripped in release musl builds via [scripts/linker/discard-eh-frame.ld](../scripts/linker/discard-eh-frame.ld).
- **Zero-Unneeded-Netstack Initialization**: Both IPv4 and IPv6 userspace `smoltcp` stacks initialize lazily only when an application hits userspace networking or non-native proxy paths; standard kernel-TUN routing and NoSNAT subnet routing bypass userspace TCP/IP stacks completely.
- **Lock-Free Crypto Pool & Buffer Reclamation**: Multi-core AEAD uses cache-line-isolated slots (`ts_tunnel`) with zero idle CPU burn, and `ts_packet::pool` trims pooled packet buffers back after idle periods to keep RSS bounded after traffic bursts.

## 3. Linux Policy Routing (`table 5280`) & Self-Healing

Keelscale manages Linux routes natively via `AF_NETLINK` (`NETLINK_ROUTE`) sockets in `crates/ts_host_net` without shelling out to `ip(8)`:

- **Routing Table & Priorities**: Tailnet routes, subnet routes, LAN throw routes, and IPv6 exit blackholes live in table `5280`, selected by RPDB rules across priorities `5240..=5267` (with rule `5260` dynamically inserted/removed for `--exit-node-allow-lan-access`, and `5267` enforcing fail-closed IPv6 unreachable/blackhole behavior when an exit node is active).
- **Loop Prevention (`SO_MARK = 0x90000`)**: Underlay sockets created for control-plane connections, DERP TLS connections, STUN/DNS probes, forwarder dialers, and `SO_MARK`ed DoH bootstraps set `SO_MARK = 0x90000` (`fwmark 0x90000/0xff0000`), bypassed cleanly by RPDB before reaching table `5280`.
- **`HostTamperSocket`**: Subscribes to netlink `RTMGRP_LINK`, `RTMGRP_IPV4_IFADDR`, `RTMGRP_IPV4_ROUTE`, `RTMGRP_IPV6_IFADDR`, and `RTMGRP_IPV6_ROUTE` notifications to detect external interface/route/address flushes (for example, WAN reconnects or `netifd`/`NetworkManager` reloads) and atomically re-applies table `5280` state sub-second.
- **Standalone Cleanup**: `keel cleanup-net [--tun keel0]` removes leftover Keelscale RPDB rules, table `5280` routes, and crash-orphaned OpenWrt `dnsmasq` split-DNS drop-in files cleanly.

## 4. DNS, Split-DNS & Encrypted DoH Resolution

Keelscale handles DNS across netstack, kernel TUN (`tun_actor`), and host resolvers (`ts_host_net` / `src/resolv.rs`):

- **Host Split-DNS (`systemd-resolved` & OpenWrt `dnsmasq`)**: When Tailscale pushes split-DNS domains without hijacking default DNS, Keelscale programs `resolvectl` domain scoping on `systemd-resolved` hosts or atomic drop-in `keelscale-<if>.conf` files in OpenWrt `dnsmasq`'s `--conf-dir` (preserving `/etc/resolv.conf` and LAN DNS forwarding).
- **RFC 8484 Encrypted DoH Upstreams**: Control-pushed `https://.../dns-query` resolvers use `crates/ts_http_util/src/doh.rs` over TLS (`ring` + `webpki-roots`, plus optional `KEEL_EXTRA_CA_PEM` trust anchors), bootstrapping resolver hostnames via `SO_MARK = 0x90000` sockets to avoid recursive `100.100.100.100` loops.
- **Exit-Node PeerAPI DoH (`:53880`)**: When delegating recursive DNS to an exit node (`--exit-node`), traffic routes over the WireGuard overlay to the exit node's TUN-bound PeerAPI DoH endpoint. Exit-node PeerAPI enforces namespace isolation so exit hosts never disclose their own `PeerDb`, `self_node`, or tailnet PTR names across ACL boundaries.

## 5. Built-In DERP v2 + STUN Relay (`keel-derper`)

`keelscaled derper` (or symlinked `keel-derper`) eliminates the need to deploy a separate Go `derper` binary:

- **Transport & Security**: Pure-Rust `tokio-rustls` server (`#![forbid(unsafe_code)]`) speaking Tailscale's `/derp` HTTP/1.1 upgrade framing plus optional UDP STUN (`--stun-listen`). TLS certificates and private keys must be regular non-symlink files and reload automatically on `SIGHUP` or 30s mtime/inode polling.
- **Admission Control**: Supports fail-closed admission via `--authorized-keys-file` (line-delimited `nodekey:<hex>` file, typically kept in sync with Headscale via `scripts/control/derp-recv-authorized-keys`) and/or `--verify-socket` (live check against a co-located `keelscaled`). Unconfigured relays emit a startup warning and accept unauthenticated clients.
- **Certificate Distribution**: Remote relays receive atomic TLS certificate and key updates via stdin-verified `scripts/control/derp-recv-cert` archives (`fullchain.pem`, `privkey.pem`, `SHA256SUMS`), enforcing regular non-symlink targets, X.509/key match checks, and `SIGHUP` reloads.
- **Tier-1 Relay Selection**: When Keelscale receives a DERP map containing custom private regions (`region_id >= 900`), `multiderp` prioritizes reachable custom regions over public fallback relays while retaining automatic failover.

## 6. OpenWrt 25.12+ Integration

Keelscale supports pure-`keelscale` OpenWrt images (`packaging/openwrt/keelscale/`) without installing Go `tailscale`, `ip-full`, or `kmod-wireguard`:

- Installs static `/usr/local/bin/keelscaled` with `keel` symlink, `procd` init script ([scripts/init/keelscaled.procd](../scripts/init/keelscaled.procd)), `uci-defaults` setup, and `/lib/upgrade/keep.d/keelscale` to preserve `/etc/keelscale/` across `sysupgrade`.
- Includes [packaging/headscale/config.yaml](../packaging/headscale/config.yaml), [packaging/headscale/derp.yaml](../packaging/headscale/derp.yaml), and [packaging/headscale/policies/acl.example.hujson](../packaging/headscale/policies/acl.example.hujson) as reference starting points for self-hosted Headscale coordination servers.

## 7. Control-Plane Boundary & Declarative GitOps Direction

Today `keelscaled` acts strictly as a control-plane client: `ts_control` and `ts_control_serde` perform the `ts2021` Noise IK handshake and HTTP/2 transport to consume upstream Headscale's streaming `MapResponse` deltas (`Peers`, `PacketFilter`, `DNSConfig`, `DERPMap`, and subnet/exit-node route updates).

Any future built-in coordination mode in Keelscale is intentionally bounded as a **stateless, zero-database declarative (GitOps) server** rather than a stateful database-backed Headscale clone:

- **No Database or Account State**: No SQLite/Postgres store, pre-auth key tables, OIDC/OAuth flows, multi-tenant user lifecycle, or gRPC/REST admin APIs.
- **Single Static Manifest (`SIGHUP` Reload)**: Node public keys, fixed tailnet IPs, tags, approved routes, `DERPMap`, `DNSConfig`, and HuJSON ACLs + tests live in a single declarative manifest validated in-memory before streaming zstd-framed `MapResponse` diffs to connected sessions without dropping long-polls.

## 8. Crate Lineage & Clean-Room Provenance

Because the public repository was imported from a clean single root commit (see [NOTICE](../NOTICE)), this table records the provenance boundary between clean-room Keelscale subsystems and derived upstream crates to aid external code and security audits:

| Tier | Scope | Origin & Major Keelscale Additions |
|---|---|---|
| Clean-room Keelscale | `src/` (`main.rs`, `daemon.rs`, `cli.rs`, `ipc.rs`, `state.rs`, `resolv.rs`, `derper/*`) | Unified `keelscaled` / `keel` / `keel-derper` static binary, `0600` Unix IPC, Go `tailscaled.state` migration, safe `/etc/resolv.conf` lifecycle manager, and `#![forbid(unsafe_code)]` DERP v2 + STUN relay server with `NodePublicKey` admission and `SIGHUP` TLS/allowlist reload |
| Clean-room Keelscale | `crates/ts_host_net` | Pure-Rust Linux `AF_NETLINK` policy routing (`table 5280`, RPDB `5240..=5267`), sub-second `HostTamperSocket` self-healing, `systemd-resolved` and OpenWrt `dnsmasq` `--conf-dir` split-DNS reconcilers, and macOS/Darwin host helpers |
| Clean-room Keelscale | `crates/ts_http_util::doh`, `vendor/idna_adapter`, `packaging/`, `scripts/` | RFC 8484 HTTP/2 & HTTP/1.1 TLS DoH client with `SO_MARK` bootstrap cache, clean-room IDNA adapter, deterministic OpenWrt `.apk`/`.ipk` packager, 15-step Docker TUN E2E suite, generic fleet ops scripts, and fail-closed privacy hook |
| Ported data structures | `crates/ts_bart`, `crates/ts_bitset` | Rust ports of `gaissmai/bart` (`MIT`; see [NOTICE](../NOTICE)) balanced routing table LPM trie and `bitset256` primitives, extended with Miri verification and libFuzzer differential testing |
| Derived & re-architected | `keelscale-engine`, `ts_runtime` | Derived from `tailscale/tailscale-rs` via `GeiserX/tailscale-rs` (`BSD-3-Clause`); re-architected for Headscale `v0.29.6` streaming deltas, bounded multi-DERP Tier-1 (`>= 900`) selection, cold-start passive handshake probing, TUN/overlay split-DNS & encrypted DoH, namespace-isolated PeerAPI DoH (`:53880`), and ~20.7k LOC SaaS/TKA/Taildrop/Serve/Funnel/WIF/ACME pruning |
| Derived & extended | `ts_dataplane`, `ts_tunnel`, `ts_packetfilter`, `ts_router`, `ts_packet` | Derived from `tailscale-rs`; extended with 128-packet coalesced dataplane loops, lock-free multi-core `ring::aead` pool, LIFO buffer pool trimming, `dudect` timing harness, and fuzzer-hardened ACL parser/LPM rules |
| Derived & extended | `ts_magicsock`, `ts_transport`, `ts_forwarder`, `ts_netstack_smoltcp`, `ts_netmon`, `ts_portmapper` | Derived from `tailscale-rs`; extended with Linux `IFF_VNET_HDR` TUN GRO/GSO, `UDP_GRO`/`UDP_SEGMENT`, `recvmmsg`/`sendmmsg`, `IP_PKTINFO` sticky replies, and lazy dual `smoltcp` initialization (`ts_portmapper` gated off by default) |
| Derived protocol/control | `ts_control`, `ts_control_serde`, `ts_derp`, `ts_disco_protocol`, `ts_http_util` (base TLS/HTTP), `ts_netcheck`, `ts_keys`, `ts_capability`, `ts_metrics` | Derived from `tailscale-rs`; hardened against Headscale `v0.29.6`, with compile-time guards on test-only insecure features (`build.rs`), bounded DERP probes, and pure-Rust `rustls_pki_types::pem::PemObject` + `ring` TLS plumbing |
