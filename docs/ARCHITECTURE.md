# Keelscale Architecture

This document summarizes Keelscale's binary boundaries, actor concurrency model, data-plane pipeline, host networking, security boundaries, `unsafe` inventory, and upstream crate lineage.

For cryptographic review details, see [docs/CRYPTO_AUDIT.md](CRYPTO_AUDIT.md). For CLI flags and fleet operations, see [docs/CLI.md](CLI.md).

---

## 1. Dual-Binary & Workspace Architecture

Keelscale separates edge nodes from the coordination server into two static executables:

- **`keelscaled`** (root `keelscale` crate): BusyBox-style `argv[0]` dispatch for `keelscaled` (daemon), `keel` (single-threaded CLI), and `keel-derper` (DERP v2 + STUN relay, default-on `derper` Cargo feature; omitted in `--no-default-features` slim router builds).
- **`keel-control`** (`crates/keel-control`): Standalone stateless, zero-database GitOps TS2021 (`Noise_IK` + HTTP/2) coordination server (`serve`, `check`, `export-headscale`, manifest admin).

| Layer | Crates | Responsibility |
|---|---|---|
| Control Server | `keel-control` | Declarative `tailnet.hujson` TS2021 server, `SIGHUP` hot reload, offline `BartFilter` `check`, Headscale export |
| Engine & Runtime | `keelscale-engine`, `ts_runtime` | Actor supervision, `Weak`-only `DirectDatapathBridge`, multi-queue TUN/UDP pipelines, MagicDNS, PeerAPI DoH (`:53880`) |
| Data Plane & Crypto | `ts_dataplane`, `ts_tunnel`, `ts_router`, `ts_packet`, `ts_packetfilter`, `ts_bart`, `ts_bitset` | Lock-split TX/RX WireGuard dataplane, 3-phase lock-free AEAD + multi-core `CryptoPool`, BART ACL filtering, LIFO zeroizing packet pools |
| Underlay & Host Net | `ts_magicsock`, `ts_transport`, `ts_host_net`, `ts_netmon`, `ts_forwarder`, `ts_netstack_smoltcp` | `SO_REUSEPORT` UDP, Geneve `PeerRelay`, Disco/STUN, `IFF_MULTI_QUEUE` TUN, pure-Rust `AF_NETLINK` / FreeBSD routing, lazy sharded `smoltcp` forwarder |
| Protocol & Keys | `ts_control`, `ts_control_serde`, `ts_derp`, `ts_disco_protocol`, `ts_http_util`, `ts_netcheck`, `ts_keys`, `ts_capability`, `ts_metrics` | Noise IK + HTTP/2 control client, DERP v2 client, Disco framing, `SO_MARK` DoH/HTTP client, zeroizing keys |
| Experimental (Off by Default) | `ts_split_route`, `ts_magicsock::{fec,reorder}`, `ts_portmapper` | Multi-exit JSONC split-routing (`--route-policy`), GF(256) micro-window UDP FEC (`--udp-fec`), opt-in `portmapper` feature |

*Naming*: Directories preserve `ts_*` for 1:1 path alignment with upstream `tailscale/tailscale-rs`, while Cargo package names use `keelscale_*`.

---

## 2. Runtime Actor Topology

Inside `keelscaled`, `keelscale-engine::Device` runs Tokio (`512 KiB` worker stacks, `PR_SET_THP_DISABLE` on Linux) and connects `ts_runtime` actors via bounded channels and `tokio::sync::watch` snapshots:

```text
                ┌──────────────────────────────┐
                │   ControlRunner (TS2021/H2)  │
                └──────────────┬───────────────┘
                               │ MapResponse deltas
                               ▼
 ┌───────────────┐   watch   ┌──────────────────────┐   PeerByNodeKey   ┌───────────────────┐
 │  MagicDnsActor│◀──────────┤     PeerTracker      │◀──────────────────┤ keel-derper (IPC) │
 │  & PeerAPI    │           │  (BartFilter / Keys) │                   └───────────────────┘
 └──────┬────────┘           └──────┬───────┬───────┘
        │ DoH :53880                │ watch │ direct/relay paths
        ▼                           ▼       ▼
 ┌───────────────┐           ┌──────────────────────┐   UDP / Disco     ┌───────────────────┐
 │ ForwarderActor│◀─────────▶│    DataplaneActor    │◀─────────────────▶│  DirectManager &  │
 │(lazy smoltcp) │  Netstack │   (ts_dataplane +    │                   │ Multiderp / Magic │
 └───────────────┘           │    ts_tunnel AEAD)   │                   │  Sock / Netcheck  │
                             └──────────┬───────────┘                   └───────────────────┘
                                        │ coalesced TUN frames
                                        ▼
                             ┌──────────────────────┐
                             │       TunActor       │◀── HostTamperSocket (AF_NETLINK)
                             │  (table 5280 / DNS)  │
                             └──────────────────────┘
```

- **`ControlRunner`**: Maintains the `Noise_IK` + HTTP/2 long-poll stream with jittered backoff, incremental `MapResponse` delta application, and key-expiry reauth gating.
- **`PeerTracker`**: Owns active netmap peers via copy-on-write `Arc<Node>` (`PeerDb`), skips ACL/route rebuilds on pure `PeerSeenChange` / `PeerState { liveness_only: true }` updates (while preserving immediate `ExitNodeSelector::Auto` failover), compiles live `BartFilter` + `ExitNodeLanFilter` + `ShieldsUpFilter` snapshots, and serves lock-free peer lookups for co-located `keel-derper` and CLI queries.
- **`DirectManager` & `Multiderp`**: Drives STUN discovery, Disco hole punching, built-in multi-port Geneve `PeerRelay` (with `UDP_SEGMENT`/`UDP_GRO` batching and sub-second dead-hub failover), ephemeral UDP port hopping, PMTU blackhole detection, `1.5–2.5s` all-UDP blackhole fallback to TCP-TLS `:443` with DERP region rotation, and staggered `FrameType::Restarting` reconnects.
- **`DataplaneActor` & `TunActor`**: Runs lock-split TX/RX 128-packet batching across `1..=8` Linux `IFF_MULTI_QUEUE` TUN queues (`KEEL_TUN_QUEUES`) and `SO_REUSEPORT` UDP queues (`KEEL_UDP_QUEUES`), with zero-alloc TCP `SYN`/`SYN+ACK` MSS clamping, an interactive express lane (DNS/ICMP/SYN/pure-ACK), and exact-deadline event-driven idle timers (`0` idle CPU wakeups/sec across dataplane, `RouteUpdater`, and `keel-control`).
- **`ForwarderActor`**: Lazily instantiates `1..=8` flow-hashed `smoltcp + ts_forwarder` shards only when userspace networking or SNAT subnet/exit-node forwarding is used, backed by sparse bitset `PortGate` tables and on-demand pooled `PooledBidirectionalSplice` TCP buffers (`0 B` idle per-connection buffer footprint).

---

## 3. Data-Plane & Memory Pipeline

```text
  TUN[0..N] / Lazy Sharded Netstack[0..S]
       │  (IFF_MULTI_QUEUE + IFF_VNET_HDR GSO/GRO, CSPRNG flow hash)
       ▼
  ts_packet::pool (MTU + 320 B ACK + Vec<PacketMut> LIFO pools, RAII zeroization)
       │
       ├── TX (tx_lock): up_pump[q] ──▶ tx_lane[q] (128-pkt AEAD) ──▶ udp_tx[q] (sendmmsg / GSO)
       │                                      ▲
       │                         ts_tunnel (3-phase lock-free AEAD
       │                           + multi-core CryptoPool)
       │                                      ▼
       └── RX (rx_lock): down_worker[q] ◀── dispatch_plaintext ◀──┬─ direct_rx[0..M] (UDP/GRO)
                                                                  └─ down_dispatcher (DERP / idle trim)
```

- **Three-Phase Lock-Free RX AEAD**: `ts_tunnel` splits receive into brief pre-check (`prepare_recv_mixed`), unlocked parallel ChaCha20-Poly1305 decryption, and single-lock replay-window commit (`commit_recv_mixed`), synchronizing slot states across compaction so pre-AEAD `REJECT` ciphertexts skip redundant zeroization while all AEAD-opened plaintexts are unconditionally zeroized.
- **Bounded Memory**: Single-cache-line `64 B` `PacketMut` stores IPv4 and 28-bit-`flowinfo` IPv6 RX metadata inline (`0` heap allocs); queue channel capacities and hierarchical cgroup-aware `SO_*BUFFORCE` budgets (`min(MemTotal, cgroup) / 32`) divide across active queues; `UDP_GRO` uses a `1.0 MiB` shared `GroSlotBudget` with lazy allocation and 60s idle trim; active FEC decoding uses incremental GF(256) syndromes (`~15.2 KiB/peer`, `-88%` RAM) and `--route-policy` uses a lazy `64 B`-slot `StickyFlowTable` (`0 B` when inactive); `ts_packet::pool` and `smoltcp::netcore::buf_pool` (8-way sharded `320 B` / `2,048 B` / `65,536 B`) automatically trim idle buffers; plaintext packets are zeroized via RAII guards before pool return or drop.
- **Tiered Release Optimization**: `lto = "fat"`, hot crypto/dataplane/packet crates at `opt-level = 3`, cold/mixed crates at `opt-level = "s"`/`"z"`, default-on `slim-logs` (`tracing/release_max_level_info`; omit via `--no-default-features --features ...,debug-logs` to retain `debug!` events in release builds) stripping `debug!`/`trace!` in release builds, and dynamic LLD `--icf=all` + `--no-dynamic-linker` + `.eh_frame` discarding on static musl.

---

## 4. Host Networking, Routing & DNS

- **Linux Policy Routing (`crates/ts_host_net`)**: Native `AF_NETLINK` routing in `table 5280` (RPDB rules `5240..=5267`). Underlay sockets set `SO_MARK = 0x90000` (`fwmark 0x90000/0xff0000`) to prevent tunnel loops. When an exit node is active, rule `5260` is omitted to block TunnelVision (`CVE-2024-3661`) DHCP Option 121 bypasses, `--exit-node-allow-lan-access` uses `RTN_THROW` in table `5280`, IPv6 installs fail-closed blackhole/unreachable rules, and `HostTamperSocket` self-heals external route flushes sub-second.
- **FreeBSD & OpenWrt**: FreeBSD clones `/dev/tun`, manages routes via `ifconfig`/`route`, preserves multi-WAN source IPs via `IP_RECVDSTADDR`/`IP_SENDSRCADDR`, and supports `KEEL_UNDERLAY_FIB` (`SO_SETFIB`). OpenWrt installs pure-`keelscale` `.apk`/`.ipk` packages with `procd`, `dnsmasq` `--conf-dir` split-DNS, and `/lib/upgrade/keep.d/keelscale`.
- **DNS & DoH**: Supports `systemd-resolved`, OpenWrt `dnsmasq`, atomic `/etc/resolv.conf` backup/restore, RFC 8484 encrypted DoH upstreams (`SO_MARK`ed bootstrap), and namespace-isolated Exit-Node PeerAPI DoH (`:53880`).

---

## 5. Threat Model & Trust Boundaries

1. **Untrusted Internet (`:41641/udp`, `:3478/udp`, `:8443/tcp`)**: Stateless WireGuard MAC1/cookie checks, receiver-ID pre-checks before X25519 DH, low-order point rejection, `crypto_box` Disco/DERP authentication, bounded DERP pre-auth frames (`4,152 B`) and per-IP handshake caps (`16`/IP, `256` global), and `18` continuous `libFuzzer` + ASan targets.
2. **Authenticated Tailnet Peers**: Inbound overlay packets face fail-closed `LockdownFilter` at boot, `BartFilter` ACLs, default `ExitNodeLanFilter` (blocking host-local RFC1918, loopback, link-local, cloud metadata `169.254.169.254`, Azure WireServer `168.63.129.16`, ULA, NAT64 `64:ff9b::/96`, and 6to4 private IPv4 while exempting `self_addrs` and non-default `--advertise-routes`), and stateful `ShieldsUpFilter` (`--shields-up`). `DirectDialer` structurally rejects exit flows unless `--advertise-exit-node=true` swaps in `HostExitDialer`.
3. **Control Server & DoH Upstreams**: `Noise_IK` over TLS (`webpki-roots` + optional `KEEL_EXTRA_CA_PEM`), zip-bomb-bounded zstd netmap framing, and compile-time `build.rs` guards blocking test-only `e2e-insecure` features unless `KEELSCALE_ALLOW_INSECURE_BUILD=1`.
4. **Local Multi-User Hosts**: `0600` atomic state/key files (`O_NOFOLLOW | O_NONBLOCK`, parent-dir `fsync`), shared-directory refusal, `0600` Unix IPC socket with bidirectional `SO_PEERCRED` UID checks (`uid == 0 || uid == euid`), `euid`-scoped abstract `AF_UNIX` `PortLockGuard`, and optional `/metrics` with constant-time Bearer token auth and zero PII.

---

## 6. `unsafe` Code Inventory & Verification

- **Lints**: `undocumented_unsafe_blocks = "deny"` workspace-wide; `#![cfg_attr(not(test), deny(clippy::unwrap_used))]` across all 28 crate roots; CI enforces `<= 2,400` physical lines on all non-test `.rs` files.
- **Pure-Safe Core**: 14 of 28 workspace packages contain zero production `unsafe` (`src/derper`, `src/metrics_http.rs`, `keel-control` protocol/policy/server/state/metrics, `ts_bitset`, `ts_capability`, `ts_forwarder`, `ts_packetfilter`, `ts_split_route`, `ts_control::noise`, `ts_tunnel` protocol core, etc.).

| Package | Production `unsafe` Files | Purpose | Verification |
|---|---|---|---|
| `keelscale_magicsock` | `pktinfo.rs`, `receive_batch.rs`, `batch.rs`, `connected.rs`, `local_addrs.rs`, `sock/bind.rs` | `recvmmsg`/`sendmmsg`, `UDP_SEGMENT` `iovec`, `IP_PKTINFO`/`IP_RECVDSTADDR`, `SO_*BUFFORCE`, `getifaddrs` | ASan, Docker TUN E2E |
| `keelscale_transport` | `tun/sys.rs` | Linux `IFF_TUN`/`IFF_VNET_HDR`/`IFF_MULTI_QUEUE`, FreeBSD `/dev/tun`, Darwin `utun` `ioctl` | `const` layout assertions, ASan, E2E |
| `keelscale_host_net` | `lib.rs`, `netlink/sys.rs`, `linux/dns.rs`, `freebsd.rs` | `AF_NETLINK` sockets, Linux open flags, FreeBSD `SO_SETFIB`/`SO_USER_COOKIE` | ASan, `parse_netlink` fuzz, E2E |
| `keelscale_netmon` | `linux.rs`, `bsd.rs` | Netlink / BSD route-monitor socket lifecycle | ASan |
| `keelscale_tunnel` | `parallel_aead.rs` | Lock-free cache-line-padded AEAD worker slots | **Miri**, ASan, fuzz, Wycheproof |
| `keelscale_netstack_smoltcp` | `netcore/command/request.rs` | Lock-free `ReplyPool` command reply slots | **Miri**, benchmarks |
| `keelscale_http_util` | `lib.rs` | `geteuid(2)` and `openat(2)` (`O_NOFOLLOW \| O_NONBLOCK`) | `pinned_handshake` tests |
| `keelscale-engine` | `state_file.rs` | Unix/Windows file mode & `O_NOFOLLOW` helpers | ASan, unit tests |
| `keelscale_packet` | `lib.rs` | `bytes::BufMut` forwarding wrapper for `PacketMut` | **Miri**, `proptest` |
| `keelscale_control` | `config.rs`, `expiry.rs`, `hostinfo.rs`, `tokio/netmap_cache.rs` | Host clock/`uname` queries and cache open flags | ASan, `noise_ik_transcript_kat` |
| `keelscale_portmapper` | `cap.rs`, `gateway/{mod,darwin,freebsd}.rs`, `probe_tool.rs` (off by default) | Darwin/FreeBSD `sysctl(NET_RT_DUMP)`, capability drop | ASan, 5 fuzz targets |
| `keelscale_bart` | `iptrie/util.rs` | Zero-copy byte-slice view of `Ipv4Addr`/`Ipv6Addr` | **Miri**, differential fuzz |
| `keelscale` (root bin) | `src/{main,daemon_socket,ipc,resolv,state}.rs` | `SIGPIPE`, `PR_SET_THP_DISABLE`, `geteuid`, `openat`/`O_NOFOLLOW` | ASan, integration tests |
| `keel-control` | `src/sys.rs` | `SIGPIPE`, `PR_SET_THP_DISABLE`, `geteuid`, `kill(pid, SIGHUP)` | ASan, Step 18 E2E |

---

## 7. Crate Lineage & Clean-Room Provenance

See [NOTICE](../NOTICE) for full BSD-3-Clause / MIT attribution.

| Tier | Scope | Origin |
|---|---|---|
| Clean-room Keelscale | `src/*`, `crates/keel-control`, `crates/ts_host_net`, `crates/ts_split_route`, `crates/ts_http_util::doh`, `vendor/idna_adapter`, `packaging/`, `scripts/` | Written from scratch for Keelscale |
| Ported data structures | `crates/ts_bart`, `crates/ts_bitset` | Rust ports of `gaissmai/bart` (`MIT`) |
| Derived from `tailscale-rs` | `keelscale-engine`, `ts_runtime`, `ts_dataplane`, `ts_tunnel`, `ts_packetfilter`, `ts_router`, `ts_packet`, `ts_magicsock`, `ts_transport`, `ts_forwarder`, `ts_netstack_smoltcp`, `ts_netmon`, `ts_portmapper`, `ts_control*`, `ts_derp`, `ts_disco_protocol`, `ts_netcheck`, `ts_keys`, `ts_capability`, `ts_metrics` | Forked from `tailscale/tailscale-rs` via `GeiserX/tailscale-rs` (`BSD-3-Clause`) and extended for Linux/FreeBSD/OpenWrt production use |
