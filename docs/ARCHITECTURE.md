# Keelscale Architecture

This document describes Keelscale's workspace layout, runtime actor topology, data-plane memory pipeline, Linux routing/DNS integration, key lifecycle, DERP v2 + STUN relay server, threat model, `unsafe` boundary inventory, and OpenWrt integration.

## 1. Binary, Workspace Layout & Naming Convention

Keelscale splits edge/node roles and the tailnet coordination server into two purpose-built executables so router and node deployments never pay the binary-size cost of control-plane server crates:

- **`keelscaled`** (root `keelscale` package; `argv[0]` BusyBox dispatch across 7 Linux `musl` & FreeBSD targets):
  - `keelscaled`: Asynchronous Tokio node daemon, TUN/netstack pump, control-plane client, and `0600` Unix domain socket IPC server.
  - `keel`: Single-threaded CLI client talking over `--socket` (plus offline `migrate-state` and `cleanup-net` utilities).
  - `keel-derper` (or `keelscaled derper`): Built-in DERP v2 (`HTTP/1.1 Upgrade` over TLS) + UDP RFC 5389 STUN relay server.
- **`keel-control`** (`crates/keel-control`; standalone server binary across 4 `x86_64`/`aarch64` Linux `musl` & FreeBSD targets):
  - Stateless, zero-database declarative (GitOps) TS2021 `Noise_IK` + HTTP/2 coordination server (`serve`), offline `BartFilter` manifest/ACL verifier (`check`), and zero-reauth Headscale exporter (`export-headscale`).

The Rust workspace under `crates/` separates low-level protocol crates from platform orchestration:

| Layer | Directory / Cargo Package | Responsibility |
|---|---|---|
| Standalone Control Server | `crates/keel-control` (`keel-control`) | Declarative `tailnet.hujson` TS2021 `Noise_IK` + HTTP/2 coordination server, `SIGHUP` reload, `BartFilter` offline `check`, Headscale zero-reauth exporter |
| Engine & Runtime | `crates/keelscale-engine` (`keelscale-engine`), `crates/ts_runtime` (`keelscale_runtime`) | Actor coordination (`ControlRunner`, `PeerTracker`, `DirectManager`, `Multiderp`, `DataplaneActor`, `TunActor`, `MagicDnsActor`, `ForwarderActor`), PeerAPI DoH (`:53880`) |
| Data Plane & Crypto | `ts_dataplane`, `ts_tunnel`, `ts_router`, `ts_packet`, `ts_packetfilter`, `ts_bart`, `ts_bitset` (`keelscale_*`) | 128-packet coalesced WireGuard loop, `ring::aead` + lock-free multi-core AEAD pool, BART ACL packet filtering, LIFO buffer pool |
| Underlay & Host Net | `ts_magicsock`, `ts_transport`, `ts_host_net`, `ts_netmon`, `ts_forwarder`, `ts_netstack_smoltcp`, `ts_portmapper` (`keelscale_*`) | `UDP_GRO`/`UDP_SEGMENT`, `recvmmsg`/`sendmmsg`, `IP_PKTINFO`, `IFF_VNET_HDR` TUN, pure-Rust `AF_NETLINK` routing/tamper heal, lazy netstack forwarder |
| Control, DERP & Keys | `ts_control`, `ts_control_serde`, `ts_derp`, `ts_disco_protocol`, `ts_http_util`, `ts_netcheck`, `ts_keys`, `ts_capability`, `ts_metrics` (`keelscale_*`) | Noise IK + HTTP/2 control stream, DERP v2 framing, Disco/TSMP probes, `SO_MARK` TLS/HTTP/DoH client, zeroizing keys |

**Naming convention (`crates/ts_*` vs `keelscale_*`)**: directories and `[lib]` names preserve `ts_*` to maintain a 1:1 path correspondence with upstream `tailscale/tailscale-rs` when auditing protocol changes or porting fixes, while Cargo `[package].name` uses `keelscale_*` (`publish = false`) to avoid Cargo namespace ambiguity.

## 2. Runtime Actor Concurrency & Recovery State Machines

Inside `keelscaled`, `keelscale-engine::Device` boots the Tokio multi-thread runtime (`512 KiB` release worker stacks in [src/main.rs](../src/main.rs), `PR_SET_THP_DISABLE` on Linux) and wires `ts_runtime` actors over bounded channels and `tokio::sync::watch` snapshots:

```text
                ┌──────────────────────────────┐
                │   ControlRunner (ts2021/H2)  │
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
 │(lazy smoltcp) │  Netstack │   (ts_dataplane +    │   probe hook      │ Multiderp / Magic │
 └───────────────┘           │    ts_tunnel AEAD)   │                   │  Sock / Netcheck  │
                             └──────────┬───────────┘                   └───────────────────┘
                                        │ coalesced TUN frames
                                        ▼
                             ┌──────────────────────┐
                             │       TunActor       │◀── HostTamperSocket (AF_NETLINK)
                             │  (table 5280 / DNS)  │
                             └──────────────────────┘
```

- **`ControlRunner`**: maintains the `Noise_IK` + HTTP/2 long-poll stream to Headscale with exponential-backoff reconnects, verifies and incrementally applies zstd-framed `MapResponse` deltas (`PeersChanged`, `PeersRemoved`, `PacketFilter`, `DERPMap`, `DNSConfig`, `HomeDERP`), and triggers startup or control-driven key rotation checks.
- **`PeerTracker`**: single source of truth for active netmap peers. Compiles live inbound `BartFilter` rules (`watch`ed by the dataplane and PeerAPI), arms exact timers for the next node-key expiry, and serves lock-free/non-queuing `PeerByNodeKey` queries so co-located `keel-derper` relays can verify peers immediately.
- **`DirectManager`, `UdpRelayServer` & `Multiderp`**: drives STUN reflexive endpoint discovery (`ts_netcheck`, capping public HTTPS DERP probes at `max_public_probes = 2` while never queueing custom regions `>= 900`), `CallMeMaybe` (`0x03`) and `CallMeMaybeVia` (`0x07`) exchange over DERP, built-in Geneve UDP Peer Relay allocation (`0x08`→`0x09` authorized fail-closed against `tailscale.com/cap/relay` `CapGrant`s and 3-way Geneve `0x04`→`0x05`→`0x06` bind in `ts_magicsock::relay_server`), rolling 8-probe EWMA RTT + loss + cost path scoring (`ts_magicsock::quality`, `--path-policy` / `--relay-cost`) with anti-flap hysteresis, quality/cost-aware `--exit-node=auto` election (`ts_runtime::auto_exit`), immediate re-probing upon peer `DiscoKey` rotation, and hitless DERP <-> PeerRelay <-> Direct promotion/demotion.
- **`DataplaneActor` & `TunActor`**: wraps synchronous Sans-I/O `ts_dataplane` 128-packet batching across TUN (`keel0`) and underlay sockets, including `probe_after_handshake_response`: when a cold passive peer responds with a 92-byte WireGuard `HandshakeResponse` without an active underlay route, the pre-route hook immediately triggers a one-shot disco probe to unblock the initiator without DERP involvement.
- **`ForwarderActor` & `PeerAPI`**: manages subnet/exit-node forwarding (`:53880` DoH and flow splicing). Dual `smoltcp` userspace stacks initialize lazily on first use and are structurally split between `DirectDialer` (refuses `0.0.0.0/0` exit destinations at the type level) and opt-in `HostExitDialer` (`--advertise-exit-node=true`). On `PortSpec::All` rules, `ts_forwarder::all_port` buffers up to 4 initial packets per newly discovered destination port and replays them via `ts_netstack_smoltcp`'s bounded `InjectIngress` queue (`MAX_INJECTED_INGRESS = 256`) as soon as the userspace listener binds, eliminating cold-port TCP SYN retransmit delays and first-packet UDP drops.

## 3. Data-Plane & Memory Pipeline

```text
  TUN / Netstack RX ──▶ ts_transport (IFF_VNET_HDR GRO/GSO) ──▶ ts_packet::pool (LIFO)
                                                                       │
  UDP Socket (MagicSock) ◀── recvmmsg/sendmmsg + UDP_GRO/GSO ◀── ts_dataplane (128-pkt batch)
                                                                       ▲
                                                        ts_tunnel (Noise + multi-core ring::aead)
```

Key design choices for low RSS and high throughput:

- **Tiered Optimization**: `Cargo.toml` enables `lto = "fat"` and `codegen-units = 1` in release builds, compiling CLI/control/TLS crates with `opt-level = "z"` while pinning crypto, routing, transport, and magicsock crates at `opt-level = 3`. Musl `.eh_frame` unwind tables are stripped in release musl builds via [scripts/linker/discard-eh-frame.ld](../scripts/linker/discard-eh-frame.ld).
- **Zero-Unneeded-Netstack Initialization**: Both IPv4 and IPv6 userspace `smoltcp` stacks initialize lazily only when traffic hits userspace networking or non-native proxy paths; standard kernel-TUN routing and NoSNAT subnet routing bypass userspace TCP/IP stacks completely.
- **Work-Aware Lock-Free Crypto Pool & Multi-Tier Buffer Reclamation**: Multi-core AEAD (`ts_tunnel::parallel_aead`) gates helper wakeups on effective cryptographic work and worker sleep state (`55 µs` warm spin hold, 2-burst stream promotion, 1-core OS/TUN reservation on 3–4 vCPU hosts, packed 8-byte per-packet decrypt state, zero idle CPU burn), flattening both single-session bursts and multi-peer outbound (`Endpoint::send_batch`) / multi-session inbound (`Endpoint::recv_from_origin_into`) gateway batches into a single parallel pass. `ts_packet::pool` maintains separate LIFO pools for MTU buffers, small `320 B` ACK/control packets, and `Vec<PacketMut>` batch containers, while `ts_netstack_smoltcp::netcore::buf_pool` (`#[forbid(unsafe_code)]`) pools transient UDP/TCP/pipe `Bytes` slices across 16-way sharded `512 B` / `2,048 B` / `65,536 B` `KIND_ARC` `BytesMut` slabs (`try_reclaim`, `> 64 KiB` bypass) to keep RSS bounded (observed E2E node `VmRSS` ~`8.5 MiB`).
- **Zero-Allocation Steady-State Hot Paths & CI Regression Gate**: Inbound/outbound packet processing combines exact-hash and bounded-wildcard `BartFilter` indices ahead of BART trie descent, an intrusive fixed-capacity slab LRU `FlowCache` with per-batch clock reuse, scatter-gather two-`iovec` `sendmmsg` Geneve `PeerRelay` batching, and Miri-verified lock-free `ReplyPool` netstack command slots. [scripts/ci-bench.sh](../scripts/ci-bench.sh) enforces zero steady-state heap allocations (`CountingAllocator`) and 7-round interleaved `BASE`/`HEAD` latency regression gates in CI.

## 4. Linux Policy Routing (`table 5280`) & Self-Healing

Keelscale manages Linux routes natively via `AF_NETLINK` (`NETLINK_ROUTE`) sockets in `crates/ts_host_net` without shelling out to `ip(8)`:

- **Routing Table & Priorities**: Tailnet routes, subnet routes, LAN throw routes, and IPv6 exit blackholes live in table `5280`, selected by RPDB rules across priorities `5240..=5267` (`5260` is used ONLY in non-exit mode; whenever an exit node is active, `5265` always evaluates table `5280` ahead of `main` so rogue DHCP Option 121 routes cannot cause TunnelVision/`CVE-2024-3661` bypasses, `--exit-node-allow-lan-access=true` expresses LAN exceptions strictly as `RTN_THROW` routes falling through to `5266`, and `5267` enforces fail-closed IPv6 unreachable/blackhole behavior).
- **Loop Prevention (`SO_MARK = 0x90000`)**: Underlay sockets created for control-plane connections, DERP TLS connections, STUN/DNS probes, forwarder dialers, and `SO_MARK`ed DoH bootstraps set `SO_MARK = 0x90000` (`fwmark 0x90000/0xff0000`), bypassed cleanly by RPDB before reaching table `5280`.
- **`HostTamperSocket`**: Subscribes to netlink `RTMGRP_LINK`, `RTMGRP_IPV4_IFADDR`, `RTMGRP_IPV4_ROUTE`, `RTMGRP_IPV6_IFADDR`, and `RTMGRP_IPV6_ROUTE` notifications to detect external interface/route/address flushes (for example, WAN reconnects or `netifd`/`NetworkManager` reloads) and atomically reconciles table `5280` state sub-second without daemon restart.
- **Standalone Cleanup**: `keel cleanup-net [--tun keel0]` removes leftover Keelscale RPDB rules, table `5280` routes, and crash-orphaned OpenWrt `dnsmasq` split-DNS drop-in files cleanly.

## 5. DNS, Split-DNS & Encrypted DoH Resolution

Keelscale handles DNS across netstack, kernel TUN (`TunActor`), and host resolvers (`ts_host_net` / [src/resolv.rs](../src/resolv.rs)):

- **Host Split-DNS & Exit-Node Global DNS (`systemd-resolved` & OpenWrt `dnsmasq`)**: In normal mode, Keelscale programs `resolvectl` domain scoping (`default-route false`) on `systemd-resolved` hosts or atomic drop-in `keelscale-<if>.conf` files in OpenWrt `dnsmasq`'s `--conf-dir` (preserving `/etc/resolv.conf` and LAN DNS forwarding). When both `--exit-node` and `--accept-dns` are active (`HostDns.exit_global_dns = true`), host resolution captures all DNS globally to `100.100.100.100` (`resolvectl default-route <if> true` + `~.` routing domain on `systemd-resolved`, and `no-resolv` + `server=100.100.100.100` in OpenWrt `dnsmasq`) so non-tailnet queries delegate via exit-node PeerAPI DoH instead of leaking to ISP/LAN resolvers.
- **`/etc/resolv.conf` Backup, Exit Anti-Leak & Restore**: When `--accept-dns=false`, `/etc/resolv.conf` is untouched; when `--accept-dns=true` on non-split-DNS hosts, existing resolvers are backed up once to `resolv.conf.keel-backup` and restored atomically on teardown (direct in-place truncation fallback is restricted strictly to `EBUSY`/`EXDEV` container bind-mounts). While an exit node is active, local fallback nameservers are omitted from the managed `/etc/resolv.conf` and restored from backup once exit mode ends.
- **RFC 8484 Encrypted DoH Upstreams**: Control-pushed `https://.../dns-query` resolvers use `crates/ts_http_util/src/doh.rs` over TLS (`ring` + `webpki-roots`, plus optional `KEEL_EXTRA_CA_PEM` trust anchors), bootstrapping resolver hostnames via `SO_MARK = 0x90000` sockets to avoid recursive `100.100.100.100` loops.
- **Exit-Node PeerAPI DoH (`:53880`)**: When delegating recursive DNS to an exit node (`--exit-node`), traffic routes over the WireGuard overlay to the exit node's TUN-bound PeerAPI DoH endpoint. Exit-node PeerAPI evaluates `decide_for_peerapi` so `--accept-dns=false` exit hosts still answer routed clients while refusing to disclose the exit host's `PeerDb`, `self_node`, or tailnet PTR names across ACL boundaries.

## 6. Key Lifecycle, Persistence & Local IPC Security

- **Key Isolation & Zeroization**: `MachineKey`, `NodeKey`, `DiscoKey`, and `DerpServerKeyPair` wrappers in `ts_keys` implement `Zeroize` / `ZeroizeOnDrop`. `KEEL_AUTHKEY` (or legacy `TS_AUTHKEY`) is read solely from environment variables or stdin — never passed via CLI `argv` or emitted in logs. In transport data mode (`ring-aead`), session keys live in `ring::aead::LessSafeKey` (whose opaque buffer lacks a public zeroize-on-drop API; see `crates/ts_tunnel/README.md`), while key derivation buffers stay zeroized.
- **Atomic `0600` State, Shared-Dir Guards & Symlink Rejection**: Daemon `state.json` ([src/state.rs](../src/state.rs)) and relay `derper.key` ([src/derper/server.rs](../src/derper/server.rs)) use `O_NOFOLLOW` (`| O_NONBLOCK` on reads with `fstat`/`fchmod` via open descriptors), staged temp writes with mode `0600`, `file.sync_all()`, atomic `rename`, and parent directory `sync_all()`. `ensure_private_dir` refuses shared system directories (`/etc`, `/var/lib`, `/tmp`, etc.) and tightens only newly created directories or existing `*keelscale*`/`*tailscale*` directories to `0700` via `fchmod` (`O_DIRECTORY | O_NOFOLLOW`). Key rotation coordinates `PersistAckGuard` / `PersistSyncedReceiver` so `RegisterRequest.OldNodeKey` transitions confirm durable `fsync` before discarding the previous key. `keel migrate-state` reads Go `tailscaled.state` via `O_NOFOLLOW | O_NONBLOCK` without modifying the source file.
- **Bidirectional Local IPC Authorization**: `/var/run/keelscale/keelscaled.sock` is staged with `0600` permissions after verifying that both the parent directory and any stale socket are owned by `uid 0` or `euid`. Both [src/daemon.rs](../src/daemon.rs) (before reading a `<= 64 KiB` request) and the client in [src/ipc.rs](../src/ipc.rs) (before writing credentials such as `UpParams.auth_key`) verify kernel `peer_cred()` (`SO_PEERCRED`: `is_authorized_ipc_uid` accepts only `uid == 0` or `uid == caller_euid`).

## 7. Built-In DERP v2 + STUN Relay (`keel-derper`)

`keelscaled derper` (or symlinked `keel-derper`) eliminates the need to deploy a separate Go `derper` binary:

- **Transport, Batched Forwarding, Pre-Auth Bounds & Rate Limiting**: Pure-Rust `tokio-rustls` server (`#![forbid(unsafe_code)]`) speaking Tailscale's `/derp` HTTP/1.1 upgrade framing (rejecting upgrade body smuggling) plus optional UDP STUN (`--stun-listen`). Outbound writer tasks coalesce up to `32` ready frames (`<= 16 KiB`) per TLS `flush()` in strict `Control > Disco > Data` priority order, per-sender/IP token buckets are striped across a 64-shard rate table, and each connection maintains a 4-slot target channel route cache validated by an atomic `routing_epoch` against `RwLock<ClientSet>` (`0` `ClientSet` locks on steady-state `SendPacket` hits, invalidated immediately before lock release on `SIGHUP` revocation, `NotePreferred`, or peer disconnect while preserving `sent_to` `PeerGone` tracking). Pre-auth framing (`ServerCodec::pre_auth`) validates the 5-byte frame header immediately, accepting only `ClientInfo` (`<= 4152 B`) before switching to a `64 KiB` post-auth ceiling; `SendPacket` payloads are copied out of pooled `FramedRead` slabs so slow receivers cannot pin large buffers. Pre-auth handshakes are bounded globally (`256`) and per client IP (`MAX_HANDSHAKES_PER_IP = 16`, with rate-limited `WARN` drop telemetry), while the `512`-slot `client_sem` is acquired strictly after `ClientInfo` authentication succeeds. TLS certificates and private keys (`rustls_pki_types::pem::PemObject` + `ring` verification) must be regular non-symlink files and reload automatically on `SIGHUP` or 30s `(mtime, len, dev, ino)` polling, retaining the previous valid cert if a reload fails.
- **Admission Control & Revocation**: Supports fail-closed admission via `--authorized-keys-file` (line-delimited `nodekey:<hex>`, typically pushed from Headscale via [scripts/control/derp-recv-authorized-keys](../scripts/control/derp-recv-authorized-keys)) and/or `--verify-socket` (5s generation-tagged positive cache against co-located `keelscaled` bounded by a 16-permit IPC semaphore). Periodic rechecks bypass the positive cache (`VerifyPeerKey`) and evict active sessions only on explicit `VerifyOutcome::Denied`, preserving established sessions across transient local IPC errors. Unconfigured relays emit a startup warning and accept unauthenticated clients.
- **Certificate Distribution**: Remote relays receive atomic TLS updates via stdin-verified [scripts/control/derp-recv-cert](../scripts/control/derp-recv-cert) archives (`fullchain.pem`, `privkey.pem`, `SHA256SUMS`) enforcing regular non-symlink targets, cert/key match verification, and `SIGHUP` reloads.
- **Tier-1 Relay Selection**: When Keelscale receives a DERP map with custom private regions (`region_id >= 900`), `Multiderp` prioritizes reachable custom regions over public fallback relays while retaining automatic failover.

## 8. Threat Model & Trust Boundaries

Keelscale assumes four distinct trust boundaries and enforces fail-closed behavior at each:

1. **Untrusted Internet / Underlay (`:41641/udp`, `:3478/udp`, `:8443/tcp`)**: Incoming datagrams face WireGuard stateless MAC1/cookie validation, receiver-ID pre-checks before X25519 DH, contributory-DH enforcement, `crypto_box` disco/DERP key authentication, `4152 B` pre-auth / `64 KiB` post-auth DERP frame header bounds, global (`256`) and per-IP (`16`) DERP handshake caps with post-auth client slot admission, and continuous `libFuzzer` + ASan testing (`18` active targets across wire codecs and manifests).
2. **Authenticated Tailnet Peers**: All inbound overlay packets hit `BartFilter` (defaulting to fail-closed `LockdownFilter` at boot before the first netmap arrives). PeerAPI `:53880` verifies both `PeerDb` membership and L7 TCP:53 internet ACL admission (`dns_source_allowed`). `DirectDialer` structurally rejects `FlowClass::ExitNode` flows unless `--advertise-exit-node=true` explicitly swaps in `HostExitDialer` (which enforces SSRF blocks across RFC1918/link-local/CGNAT, Azure WireServer `168.63.129.16`, `192.0.0.0/24`, `198.18.0.0/15`, attached public LANs, and the exit host's own interface/`/32` IPs); Linux exit clients omit rule `5260`, capture DNS globally to `100.100.100.100`, and install fail-closed IPv6 blackhole/rule `5267` guards.
3. **Coordination Server (`https://.../ts2021`) & Remote DoH Upstreams**: Control sessions run over `Noise_IK` inside TLS (`webpki-roots`, plus optional `KEEL_EXTRA_CA_PEM` validated as `<= 1 MiB` non-FIFO regular files via pre/post-open `dev`/`ino` checks), pre-checking AEAD nonce ceilings before buffer writes and rejecting unexpected post-handshake plaintext frames. `NetmapFrameDecoder` bounds zstd decompression ratios against zip-bombs. Test-only `e2e-insecure` / `insecure-keyfetch` / `insecure-derp` features are refused at compile time by `build.rs` unless `KEELSCALE_ALLOW_INSECURE_BUILD=1` is set.
4. **Local Multi-User Hosts**: `0600` state files (`O_NOFOLLOW | O_NONBLOCK` + `fchmod`), shared-system-directory refusal in `ensure_private_dir`, `0600` IPC socket with socket/parent UID checks and bidirectional `SO_PEERCRED` UID authorization, and `100.100.100.100:53` source checks refusing off-tailnet recursive queries.

## 9. `unsafe` Code Inventory & Verification Matrix

- **Cryptographic audit posture**: As stated in [crates/ts_tunnel/README.md](../crates/ts_tunnel/README.md), `ts_tunnel` has **not** yet undergone a formal external audit by cryptography engineers.
- **Lint enforcement**: `[workspace.lints.clippy]` sets `undocumented_unsafe_blocks = "deny"` across all crates, and **27/27** workspace crate roots (`src/main.rs` + all `crates/*/src/{lib,main}.rs`) enforce `#![cfg_attr(not(test), deny(clippy::unwrap_used))]` (placed at crate roots rather than `[workspace.lints.clippy]` so unit/integration tests remain free to `.unwrap()`).
- **Pure-safe vs `unsafe` surface**: **13 of the 26** `crates/*` workspace crates (**13 of 27** workspace packages overall) contain **zero production `unsafe`**, and `src/derper`, `crates/keel-control` (`main.rs` + `cli`/`manifest`/`policy`/`server`/`state`/`tls`/`wire`), `ts_bitset`, `ts_capability`, `ts_forwarder`, `ts_packetfilter`, `ts_control::noise`, `ts_netmon::linux_parse`, and core `ts_packet`/`ts_runtime`/`ts_tunnel` modules enforce `#![forbid(unsafe_code)]` / `#[forbid(unsafe_code)]` (`ts_http_util` and `ts_netstack_smoltcp` enforce crate-level `#![deny(unsafe_code)]` / `#[deny(unsafe_code)]` with explicitly scoped `#[allow(unsafe_code)]` helpers). All remaining production `unsafe` blocks are isolated in 14 packages (`13` `crates/*` packages + root `keelscale` binary):

| Package | Production Files Using `unsafe` | Purpose & Safeguards | Verification Gates |
|---|---|---|---|
| `keelscale_magicsock` | `pktinfo.rs`, `receive_batch.rs`, `batch.rs`, `connected.rs`, `local_addrs.rs`, `sock/bind.rs` | `recvmmsg`/`sendmmsg`, scatter-gather `iovec` sends, `IP_PKTINFO`/`IP_RECVDSTADDR`/`IP_SENDSRCADDR`/`IPV6_PKTINFO` `cmsg` parsing, FreeBSD `SO_USER_COOKIE`, `getifaddrs` | ASan (`scripts/ci-asan.sh`), TUN Docker E2E |
| `keelscale_transport` | `tun/sys.rs` | Linux `IFF_TUN`/`IFF_VNET_HDR`, FreeBSD `/dev/tun` (`TUNSIFHEAD`/`SIOCSIFNAME`/`SIOCGIFGROUP`/`SIOCIFDESTROY`), and Darwin `utun` `ioctl` + `sockaddr` FFI | Compile-time `const` size/align/`offset_of!`/`_IOC` assertions, ASan, E2E |
| `keelscale_host_net` | `lib.rs`, `netlink/sys.rs`, `linux/dns.rs`, `freebsd.rs` | Raw `AF_NETLINK` socket `setsockopt`/`recv`/`cmsg` helpers, Linux `open` flags, and FreeBSD `SO_SETFIB` / `SO_USER_COOKIE` socket helpers | ASan, `parse_netlink` fuzzer, E2E self-heal |
| `keelscale_netmon` | `linux.rs`, `bsd.rs` (parser in `#![forbid(unsafe_code)]` `linux_parse.rs`) | Netlink and BSD route/link monitor socket lifecycle | ASan |
| `keelscale_tunnel` | `parallel_aead.rs` (protocol core `#[forbid(unsafe_code)]`) | Lock-free cache-line-padded multi-core AEAD worker slots | **Miri**, ASan, `wireguard_handshake` fuzzer, Wycheproof + KATs |
| `keelscale_netstack_smoltcp` | `netcore/command/request.rs` (crate root `#[deny(unsafe_code)]`) | Lock-free `ReplyState` / `ReplyPool` zero-allocation command channel reply slots | **Miri** (`scripts/ci-miri.sh`), unit & benchmark gates |
| `keelscale_http_util` | `lib.rs` (crate root `#![deny(unsafe_code)]`) | `geteuid(2)` and `openat(2)` (`O_RDONLY \| O_NOFOLLOW \| O_CLOEXEC \| O_NONBLOCK`) pinned-directory regular-file open | `pinned_handshake` & unit tests |
| `keelscale-engine` | `state_file.rs` | Unix/Windows file permission (`chmod`/ACL) and `O_NOFOLLOW` helpers | ASan, symlink/permission unit tests |
| `keelscale_packet` | `lib.rs` (packet parsers `#[forbid(unsafe_code)]`) | `bytes::BufMut` forwarding wrapper for `PacketMut` | **Miri**, `proptest` |
| `keelscale_control` | `config.rs`, `expiry.rs`, `hostinfo.rs`, `tokio/netmap_cache.rs` (`noise` safe) | Host environment/clock queries (`uname`/`os`) and cache file flags | ASan, `noise_ik_transcript_kat` |
| `keelscale_portmapper` | `cap.rs`, `gateway/mod.rs`, `gateway/darwin.rs`, `gateway/freebsd.rs`, `probe_tool.rs` (off-by-default feature) | Darwin & FreeBSD `sysctl(NET_RT_DUMP)` default-gateway lookup, capability drop, and raw probe helper | ASan, 5 `libFuzzer` targets |
| `keelscale_bart` | `iptrie/util.rs` | Zero-copy byte-slice view of `Ipv4Addr`/`Ipv6Addr` | **Miri**, `diff_filter_match` fuzzer, `ip_octets_matches_std_octets` |
| `keelscale` (root bin) | `src/main.rs`, `src/daemon_socket.rs`, `src/ipc.rs`, `src/resolv.rs`, `src/state.rs` (`src/derper` `#![forbid(unsafe_code)]`) | CLI `SIGPIPE = SIG_DFL`, Linux `PR_SET_THP_DISABLE`, `libc::geteuid()`, `openat`/`O_NOFOLLOW` state & socket guards | ASan, `cli_sigpipe` integration tests |
| `keel-control` | `crates/keel-control/src/sys.rs` (all other modules + `main.rs` `#[forbid(unsafe_code)]`) | CLI `SIGPIPE = SIG_DFL`, Linux `PR_SET_THP_DISABLE`, `libc::geteuid()`, `libc::kill(pid > 1, SIGHUP)` | ASan (`scripts/ci-asan.sh`), Step 18 Docker E2E |

## 10. OpenWrt 25.12+ Integration

Keelscale supports pure-`keelscale` OpenWrt images (`packaging/openwrt/keelscale/`) without installing Go `tailscale`, `ip-full`, or `kmod-wireguard`:

- Installs static `/usr/local/bin/keelscaled` with `keel` symlink, `procd` init script ([scripts/init/keelscaled.procd](../scripts/init/keelscaled.procd)), `uci-defaults` setup, and `/lib/upgrade/keep.d/keelscale` to preserve `/etc/keelscale/` across `sysupgrade`.
- Includes [packaging/headscale/config.yaml](../packaging/headscale/config.yaml), [packaging/headscale/derp.yaml](../packaging/headscale/derp.yaml), and [packaging/headscale/policies/acl.example.hujson](../packaging/headscale/policies/acl.example.hujson) as reference starting points for self-hosted Headscale coordination servers.

## 11. Standalone Zero-Database Declarative TS2021 Control Plane (`keel-control`)

`keelscaled` can operate as a client against upstream Headscale (`v0.29.6+`) **or** connect to Keelscale's standalone stateless, zero-database declarative (GitOps) TS2021 coordination server (`crates/keel-control/`, invoked via `keel-control`):

- **Zero Database / Secret-Free GitOps Manifest (`tailnet.hujson`)**: No SQLite/Postgres store, OAuth/OIDC web flows, or gRPC/REST admin APIs. Static `nodes` (`id`, `name`, `node_key`, optional pinned `machine_key`, `ipv4`/`ipv6`, `tags`, `approved_routes`), SHA-256 `bootstrap_keys` (`sha256:<64hex>` for new-node onboarding and `OldNodeKey` `--force-reauth` rotation without storing plaintext secrets in Git), `derp_map`, `dns` (DoH + split-DNS `routes` + `extra_records`), `autoApprovers`, `acls`, `grants` (synthesizing `tailscale.com/cap/relay-target` for UDP Peer Relay), and declarative `tests` live in a single HuJSON file.
- **Full TS2021 `Noise_IK` + HTTP/2 Server & Atomic `SIGHUP` Reload**: Serves `/health`, `/key` (`?v>=28` JSON + legacy text), `/machine/ping-response`, and `/ts2021` (`Noise_IK_25519_ChaChaPoly_BLAKE2s` responder in `ts_control::noise::Handshake::accept_base64` / `accept_raw`) under a `10s` pre-auth deadline with global (`256`) and per-IP `/32` & `/64` (`16`) concurrent handshake caps. Inner Noise HTTP/2 streams zstd-compressed (`zrip::compress`) `MapResponse` frames (`50s` `KeepAlive`, `PeersRemoved` tombstones, URL-only `PingRequest` HA router probing & sticky `PrimaryRoutes` failover). `SIGHUP` (and 30s `FileStamp` polling) hot-reloads both TLS certs and `tailnet.hujson` without dropping HTTP/2 streams, failing closed while retaining the previous active manifest on invalid reloads, and optionally syncs `--authorized-keys-out` (`0600`) + `SIGHUP`s co-located `keel-derper`.
- **Offline `BartFilter` Verification & Zero-Reauth Headscale Migration**: `keel-control check` compiles ACLs/grants and runs embedded `tests` directly against `ts_packetfilter::bart::BartFilter`; `keel-control export-headscale` converts `headscale nodes list -o json` + `policy.hujson` + `derp.yaml` into a validated `tailnet.hujson` preserving `NodeId`s, `NodePublicKey`s, `MachinePublicKey`s, and tailnet IPs for zero-reauth cutover.
- **Headscale-Compatible Manifest Administration**: `keel-control` also provides `users list/create`, `preauthkeys create/list`, `nodes list/delete/approve-routes`, `policy set`, `status`, and `health` subcommands. They validate and atomically rewrite the same `tailnet.hujson` (preauth keys stored only as SHA-256 digests), so routine fleet onboarding, route approval, and ACL changes no longer require editing the manifest by hand or running a separate Headscale database.
- **Automatic 3-Node Quorum HA (`scripts/keel-control-ha.sh`)**: A dependency-free POSIX-sh supervisor runs on each of the three control-plane nodes. A node starts `keel-control` only after winning a majority (2/3) vote in a persisted term, renews its `30s` lease via peer heartbeats every `2s`, and self-fences after `10s` without quorum or `20s` of failed `/health` checks. The leader updates an unproxied Cloudflare A record to itself and replicates the manifest, Noise key, and control-state file to standbys every `10s` via atomic `0600` SHA-256-verified installs. No database or external coordinator is required; systemd/OpenRC/FreeBSD unit hooks invoke `fence-local` on stop. Offline fake-cluster regression tests live in `scripts/test-keel-control-ha.sh`.

## 12. Crate Lineage & Clean-Room Provenance

Because the public repository was imported from a clean single root commit (see [NOTICE](../NOTICE)), this table records the provenance boundary between clean-room Keelscale subsystems and derived upstream crates to aid external code and security audits:

| Tier | Scope | Origin & Major Keelscale Additions |
|---|---|---|
| Clean-room Keelscale | `src/` (`main.rs`, `daemon.rs`, `cli.rs`, `ipc.rs`, `state.rs`, `resolv.rs`, `derper/*`), `crates/keel-control` | Unified `keelscaled` / `keel` / `keel-derper` static node binary, standalone `keel-control` declarative TS2021 `Noise_IK` + HTTP/2 control plane (`serve`, `check`, `export-headscale`), `0600` Unix IPC (`SO_PEERCRED`), Go `tailscaled.state` migration, safe `/etc/resolv.conf` lifecycle manager, and `#![forbid(unsafe_code)]` DERP v2 + STUN relay server |
| Clean-room Keelscale | `crates/ts_host_net` | Pure-Rust Linux `AF_NETLINK` policy routing (`table 5280`, RPDB `5240..=5267`), sub-second `HostTamperSocket` self-healing, `systemd-resolved` and OpenWrt `dnsmasq` `--conf-dir` split-DNS reconcilers, FreeBSD `FreeBsdHostNet` (`ifconfig`/`route`/`openresolv` + multi-FIB exit kill-switch), and macOS/Darwin dev/test host helpers |
| Clean-room Keelscale | `crates/ts_http_util::doh`, `vendor/idna_adapter`, `packaging/`, `scripts/` | RFC 8484 HTTP/2 & HTTP/1.1 TLS DoH client with `SO_MARK`/`SO_SETFIB` bootstrap cache, clean-room IDNA adapter, deterministic 5-arch OpenWrt `.apk`/`.ipk` packager, FreeBSD `rc.d` service definition, 18-step Docker TUN E2E suite, generic fleet ops scripts, and fail-closed privacy hook |
| Ported data structures | `crates/ts_bart`, `crates/ts_bitset` | Rust ports of `gaissmai/bart` (`MIT`; see [NOTICE](../NOTICE)) balanced routing table LPM trie and `bitset256` primitives, extended with Miri verification and libFuzzer differential testing |
| Derived & re-architected | `keelscale-engine`, `ts_runtime` | Derived from `tailscale/tailscale-rs` via `GeiserX/tailscale-rs` (`BSD-3-Clause`); re-architected for Headscale `v0.29.6` streaming deltas, bounded multi-DERP Tier-1 (`>= 900`) selection, DERP Peer Relay allocator/authorizer (`tailscale.com/cap/relay`), quality/cost `--exit-node=auto` failover, cold-start passive handshake probing, TUN/overlay split-DNS & encrypted DoH, namespace-isolated PeerAPI DoH (`:53880`), and ~20.7k LOC SaaS/TKA/Taildrop/Serve/Funnel/WIF/ACME pruning |
| Derived & extended | `ts_dataplane`, `ts_tunnel`, `ts_packetfilter`, `ts_router`, `ts_packet` | Derived from `tailscale-rs`; extended with 128-packet coalesced dataplane loops, lock-free multi-core `ring::aead` pool, LIFO buffer pool trimming, `dudect` timing harness, and fuzzer-hardened ACL parser/LPM rules |
| Derived & extended | `ts_magicsock`, `ts_transport`, `ts_forwarder`, `ts_netstack_smoltcp`, `ts_netmon`, `ts_portmapper` | Derived from `tailscale-rs`; extended with built-in Geneve UDP Peer Relay server (`UdpRelayServer`), rolling 8-probe EWMA RTT/loss/cost path selection (`quality.rs`), Linux `IFF_VNET_HDR` TUN GRO/GSO, FreeBSD `/dev/tun` & `sysctl(NET_RT_DUMP)`, `UDP_GRO`/`UDP_SEGMENT`, `recvmmsg`/`sendmmsg`, `IP_PKTINFO`/`IP_RECVDSTADDR` sticky replies, and lazy dual `smoltcp` initialization (`ts_portmapper` gated off by default) |
| Derived protocol/control | `ts_control`, `ts_control_serde`, `ts_derp`, `ts_disco_protocol`, `ts_http_util` (base TLS/HTTP), `ts_netcheck`, `ts_keys`, `ts_capability`, `ts_metrics` | Derived from `tailscale-rs`; hardened against Headscale `v0.29.6`, URL-only `PingRequest` `HEAD` HA probing (`ClientExt::head`), compile-time guards on test-only insecure features (`build.rs`), bounded DERP probes, and pure-Rust `rustls_pki_types::pem::PemObject` + `ring` TLS plumbing |
