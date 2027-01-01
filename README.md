# Keelscale

Pure-Rust Tailscale / Headscale-compatible node daemon (`keelscaled`), CLI (`keel`), DERP v2 + STUN relay (`keel-derper`), and zero-database declarative (GitOps) TS2021 control plane (`keel-control`) engineered for Linux hosts, FreeBSD / OPNsense / pfSense routers, embedded OpenWrt routers (ARM64 / ARMv7 / x86_64 / RISC-V / x86 without kernel `kmod-wireguard`), and userspace networking deployments.

## Key Capabilities

- **Dual-Binary Architecture (`keelscaled` Node/CLI/DERP + Standalone `keel-control`) Across Linux & FreeBSD**:
  - **`keelscaled` (`keel` / `keel-derper`)**: One unified edge/node BusyBox binary dispatches on `argv[0]` (`keel` CLI, `keel-derper` / `keelscaled derper` relay, or `keelscaled` daemon), stays free of control-plane server dependencies, and builds across static Linux `musl` (`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`, `armv7-unknown-linux-musleabihf`, `riscv64gc-unknown-linux-musl`, `i686-unknown-linux-musl`) and FreeBSD 14/15 (`x86_64-unknown-freebsd`, `aarch64-unknown-freebsd`).
  - **`keel-control` (`crates/keel-control`)**: Dedicated standalone server binary for the zero-database declarative (GitOps) TS2021 control plane (`serve`, `check`, `export-headscale`), built for Linux `musl` (`x86_64`, `aarch64`) and FreeBSD 14/15 (`x86_64`, `aarch64`).
  - Ships pure-Python deterministic OpenWrt 25.12+ `.apk` (`apk-tools v2`) and OpenWrt 24.10 `.ipk` packaging via [scripts/package-openwrt.sh](scripts/package-openwrt.sh) and [packaging/openwrt/keelscale/Makefile](packaging/openwrt/keelscale/Makefile), plus FreeBSD / OPNsense `rc.d` service integration via [packaging/freebsd/keelscaled](packaging/freebsd/keelscaled).
  - Includes [scripts/keelscale-switch.sh](scripts/keelscale-switch.sh) for clean migration and rollback alongside Go `tailscaled`, plus `keel migrate-state` for read-only Go `tailscaled.state` key/preference import.
- **Userspace WireGuard Data Plane & Low-Memory Architecture**:
  - Tiered release profile (`lto = "fat"`, cold CLI/control/TLS/HTTP crates `opt-level = "z"`, hot packet/crypto crates `opt-level = 3`, musl `.eh_frame` stripping via [scripts/linker/discard-eh-frame.ld](scripts/linker/discard-eh-frame.ld)), single-threaded CLI runtime, `512 KiB` daemon worker stacks, `PR_SET_THP_DISABLE`, and lazy dual `smoltcp` netstack initialization.
  - Pure-Rust/asm `ring::aead` paired with a work-aware warm/cold lock-free multi-core AEAD worker pool and 3-phase lock-free `ReceiveSession::decrypt_shared` (`crates/ts_tunnel`), Linux `IFF_MULTI_QUEUE` multi-queue (`1..=8`) + `IFF_VNET_HDR` TUN GSO/GRO offload with CSPRNG-seeded inner-flow hashing and `WarmHead` deferred zeroization (`crates/ts_transport`), two-tier MTU/ACK + batch-container LIFO packet pooling & DSE-immune plaintext zeroization (`crates/ts_packet`), exact-hash + bounded-wildcard indexed `BartFilter` + default Exit-Node host-LAN isolation (`ExitNodeLanFilter`, opt-out `--exit-node-allow-host-lan`) (`crates/ts_packetfilter`), zero-`HashMap` single-peer and multi-peer outbound routing (`crates/ts_router`), TX/RX lock-split full-duplex `DataPlane` with zero-alloc TUN interactive express lane (DNS/ICMP/SYN/pure-ACK promotion preserving per-5-tuple TCP payload order), `Weak<dyn Filter>` generation-fenced slab LRU `FlowCache` & `128`-packet batching (`crates/ts_dataplane`), multi-core flow-hashed `smoltcp + ts_forwarder` sharding (`1..=8` lazy shards with two-tier per-source port/slot budgets, `CopyPolicy::LINUX_TUNED` zero-alloc splice/batch, and `targeted_replay`), Linux `SO_REUSEPORT` multi-queue UDP (`1..=8` sockets guarded by netns + `euid`-scoped `PortLockGuard`) + lazy `MSG_PEEK` `1.0 MiB`-capped `GroSlotBudget` + adaptive `UDP_SEGMENT` (GSO) burst capping & closed-loop blackhole fallback + negotiated `keelscale.io/cap/udp-header-mask` WG/Geneve/Disco header masking (with hitless `v0.9.12` cleartext fallback) + end-to-end Geneve `UDP_SEGMENT`/`UDP_GRO` batching (`crates/ts_magicsock`), and `Weak`-only `DirectDatapathBridge` 3-stage multi-core pipelines (`crates/ts_runtime`).
- **Direct NAT Traversal, Built-in Geneve UDP Peer Relay & Private DERP (`keel-derper`)**:
  - Dual-slot `inactive_disco` probing, TSMP hot switchover, rolling 8-probe EWMA RTT + packet-loss + cost smart path selection (`--path-policy <auto|direct-first|relay-preferred|relay-only>`, `--relay-cost <permille|auto>`), Make-Before-Break ephemeral UDP source-port hopping (`--port 0` or unpinned `--port`, `5s` data-only retiring drain window preserving `PeerPaths::best` and confirmed `PeerRelay` slots with `0` in-flight packet loss, `>= 60s`-cooldown active-leg degradation hopping, optional `--port-hop-interval <secs|0>`, and `keel debug port-hop`) paired with uniform `±20%` Disco/WireGuard keepalive timer jitter, resolved `PeerRelay` hub short hostnames across `keel status` (`peer-relay <hub> (<ip>:<port>:vni:<vni>)`) and `keel ping` (`disco-relay`, `peer-relay+icmp`, and timeout diagnostics), active-leg `keel ping` (`via peer-relay <hub> in <ms> (disco-relay)` real-time 2-hop Geneve Disco probing with bounded 1-retry jitter resilience when `PeerRelay` wins or direct UDP is disabled/blocked, plus `--direct-only` for raw direct-candidate diagnostics), off-mailbox `keel path --probe <peer>` 1-hop hub vs 2-hop end-to-end `SplitRTT` (`1st-hop`, `2-hop`, `est-2nd-hop`) & `Underlay` diagnostics, full-payload `(tun_mtu + 40).clamp(1200, 1452)` padded Disco outer PMTU blackhole detection (`30s..=300s` 2-probe confirmed background recovery, `MTU_OK` / `MTU_BLACKHOLE` in `keel path`, upstream Go `tailscaled` `peermtu` `<= 1472 B` interop, automatic broken-IPv6→IPv4 or `PeerRelay` failover) paired with zero-alloc in-place IPv4/IPv6 TUN TCP `SYN`/`SYN+ACK` MSS clamping (`tun_mtu - 48` / `tun_mtu - 68`, RFC 1624 incremental checksum update), degraded-direct fast `PeerRelay` wakeup & failover (edge-triggered `relay_standby_notify` on first `>= 180 ms` `Pong` or small-probe loss with `5s` coalescing, RTT-adaptive `(4 * rtt + 200 ms).clamp(600 ms, 5,000 ms)` small-probe timeout falling back to `5,000 ms` when unmeasured/stale/after `2` consecutive losses, unsent local small-probe `in_flight` rollback, immediate `600 ms` idle pinger wakeup cancellation once in-flight maintenance drains, and bounded `3`-probe degraded verification under `PathPolicy::Auto`, achieving `4/5` active cutovers in `647.6 ms` fastest / `1,661.4 ms` median under `tc netem` loss with `0` extra pings on healthy `50 ms` `0%` direct links), sub-second (`200–450 ms`) active `PeerRelay` dead-hub / dead-port fast failover with concurrent dormant standby pre-warming, 1-RTT idle-wakeup warm `PeerRelay` VNI resume (`warm-standby` in `keel path`, RTT-adaptive `400..1200 ms` dead-VNI fallback, and bounded `<= 1h` remembered `PeerRelay` cold-start grace bypass), `1.5–2.5s` all-UDP blackhole TCP-TLS `:443` (DERP) fast fallback with bounded `15s -> 30s -> 60s` auto-UDP recovery & DERP region rotation, optional capability-negotiated `--udp-fec off|auto|on` (`keelscale.io/cap/udp-fec`, default `off` with `0` overhead) pure-Rust GF(256) micro-window systematic FEC + `<= 12 ms` jitter reorder buffer, and Tier-1 private DERP preference (`region_id >= 900` prioritized ahead of public regions when healthy, with automatic failover/failback).
  - Built-in Geneve UDP Peer Relay server (`--relay-server-port` / `--relay-server-ports <port|list|A-B|none>` multi-port pool up to `8` ports, `--relay-server-static-endpoints`, `--allow-private-relay-addrs`, compatible with Headscale `tailscale.com/cap/relay` ACL grants): 3-way Disco `0x04`→`0x05`→`0x06` Geneve challenge-response bind (with per-`addr_port` client ECMP quality probing, authenticated in-place port re-binding, and overlap-safe live port reconfiguration) + zero-re-encryption scatter-gather `UDP_SEGMENT` (GSO) & bounded `UDP_GRO` UDP forwarding (`0x7A11` Disco, `0x7A12` WireGuard, `27.14 Gbps` 2-hop relay microbenchmark / `4.46 Gbps` full-stack peak) with dual-stack sticky `IP_PKTINFO`/`IP_SENDSRCADDR`/`IPV6_PKTINFO` replies and multi-queue TX socket affinity.
  - Embedded pure-Rust Tailscale DERP v2 (`:8443` `rustls` HTTP/1.1 upgrade) + RFC 5389 STUN (`:3478/udp`) relay server with priority-preserving coalesced TLS record flushes (`<= 32` frames / `16 KiB`), 64-shard rate limiting, `routing_epoch`-validated lock-free peer route caching, non-symlink TLS certificate/key reload (`SIGHUP` and 30s poll), and fail-closed client admission via `--authorized-keys-file` (`nodekey:<hex>`) and/or `--verify-socket`—paired with coalesced node-side DERP TLS send/recv batching (`<= 32` frames), `PACKET_POOL` buffer reuse, and epoch-cached `PeerDb` lookups (`crates/ts_derp`, `crates/ts_runtime`).
- **Standalone Zero-Database Declarative (GitOps) TS2021 Control Plane (`keel-control`)**:
  - Pure-Rust TS2021 `Noise_IK` + HTTP/2 coordination server (`#[forbid(unsafe_code)]` across protocol/policy/CLI/TLS/persistence modules) driven by a single declarative HuJSON manifest (`tailnet.hujson` — zero SQLite/Postgres): static pinned `nodes`, secret-free SHA-256 `bootstrap_keys` (`sha256:<64hex>`) for new-node onboarding & `--force-reauth` key rotation (atomically persisted to `0600` `control-state.json` across `keel-control` restarts and reconciled against `tailnet.hujson`, or `--state-file none` for pure in-memory restart-ephemeral mode), `derp_map`, `dns` (DoH + split-DNS `routes` + `extra_records`), `autoApprovers`, `acls`, `grants` (including `tailscale.com/cap/relay` + `relay-target` synthesis), and embedded `BartFilter` `tests`.
  - Atomic `SIGHUP` + 30s `(mtime, len, dev, ino)` live reload streaming zstd-compressed `MapResponse` updates (`PeersChanged` / `PeersRemoved` incremental deltas on endpoint/online/disco/DERP updates, full snapshots on policy/route changes, and pre-encoded zero-alloc `KeepAlive` frames) without dropping HTTP/2 long-polls (failing closed while retaining the previous active manifest on errors), URL-only `PingRequest` HA subnet/exit router health probing & automatic `PrimaryRoutes` failover, offline `keel-control check`, and `keel-control export-headscale` for zero-reauth live Headscale migration.
- **Linux Policy Routing, Multi-Exit Split-Routing, Exit Nodes, Split-DNS & Encrypted DoH**:
  - Loop-prevention `SO_MARK = 0x90000` (`fwmark 0x90000/0xff0000`) across control HTTP, DNS, STUN, outbound forwarder dials, and PeerAPI DoH.
  - Pure-Rust `AF_NETLINK` (`NETLINK_ROUTE`) policy routing (`table 5280`, RPDB priorities `5240..=5267`), sub-second `HostTamperSocket` self-healing, `--exit-node-allow-lan-access` (`table 5280` `RTN_THROW` exemptions without `rule 5260`), fail-closed IPv6 `blackhole ::/1` & `8000::/1` (plus `5267 unreachable` fallback when loopback IPv6 is disabled), and pure-Rust `keel cleanup-net`.
  - Clean-room Multi-Exit Split-Routing Engine (`crates/ts_split_route`): pure-Rust JSONC policy & DoS-bounded expression evaluator (`--route-policy <PATH|"">`), exit-node groups with `>= 12 ms` anti-flap hysteresis and fail-closed `[exit, block]` chains, bounded O(1) 5-tuple sticky flow pinning (`MAX_STICKY_FLOWS = 8,192`), RFC 7871 tunnel-ECS + `ts_bart` CN CIDR auto-direct classification, inline `@assert` atomic hot-reload rollback, and `keel route test` / `keel route status` CLI diagnostics.
  - Host Split-DNS for `systemd-resolved` (`resolvectl`) and OpenWrt `dnsmasq` (`--conf-dir`), TUN-bound Exit-Node PeerAPI DoH (`:53880`) with tailnet namespace isolation, control-pushed RFC 8484 encrypted DoH upstreams (`https://.../dns-query` + `SO_MARK` bootstrap lookup), and custom CA bundle support via `KEEL_EXTRA_CA_PEM`.

## Architecture & Repository Layout

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the data-plane pipeline, routing/fwmark invariants, DNS resolution paths, DERP admission model, and OpenWrt integration details.

```text
keelscale/
├── src/                        # Unified node/CLI/DERP BusyBox binary: main.rs, cli.rs, daemon.rs, derper/, ipc.rs, state.rs, resolv.rs
├── crates/
│   ├── keel-control/           # Standalone zero-DB declarative TS2021 control-plane binary (`keel-control`)
│   ├── keelscale-engine/       # High-level engine lifecycle, config, and status orchestration
│   ├── ts_runtime/             # Pure-Tokio actor runtime, Weak DirectDatapathBridge, multi-queue TUN/UDP pipelines, PeerAPI / DoH
│   ├── ts_magicsock/           # SO_REUSEPORT multi-queue UDP, Geneve GSO/GRO PeerRelay, recvmmsg/sendmmsg, PKTINFO, Disco & STUN
│   ├── ts_dataplane/           # TX/RX lock-split full-duplex WireGuard dataplane & 128-packet coalescing
│   ├── ts_tunnel/              # Noise/WireGuard handshake, 3-phase lock-free AEAD & replay protection, multi-core CryptoPool
│   ├── ts_host_net/            # Pure-Rust Linux RTNETLINK routes, table 5280 rules, IPv6 blackhole & Split-DNS
│   ├── ts_router/              # Overlay & underlay zero-HashMap packet routers & generation-fenced slab FlowCache
│   ├── ts_split_route/         # Clean-room Multi-Exit Split-Routing Engine (JSONC policy, groups, 5-tuple sticky slab, ECS/CN CIDR)
│   ├── ts_forwarder/           # Flow-hashed multi-core sharded subnet-router & marked exit-node TCP/UDP forwarder
│   ├── ts_transport/           # Async TUN (`tun` feature, Linux IFF_MULTI_QUEUE + IFF_VNET_HDR GSO/GRO, FreeBSD/Darwin)
│   └── ts_*                    # Packet pool, control-plane client, HTTP/TLS/DoH utilities, BART packetfilter, DERP
├── packaging/
│   ├── freebsd/                # FreeBSD 14/15 & OPNsense rc.d services (`keelscaled`, `keel_control`)
│   ├── keel-control/           # Reference declarative GitOps manifest (`tailnet.example.hujson`)
│   ├── openwrt/keelscale/      # OpenWrt Makefile & uci-defaults for pure-keelscale .apk/.ipk packages
│   ├── prometheus/             # Zero-PII 3-tier Prometheus/VictoriaMetrics scrape, alert rules & atomic IPC textfile exporter
│   └── headscale/              # Reference Headscale config.yaml, derp.yaml, and acl.example.hujson
├── scripts/
│   ├── e2e/                    # 18-step Docker end-to-end test suite (Headscale + keel-control + real TUN devices)
│   ├── init/                   # systemd/OpenRC (`keelscaled`, `keel-derper`, `keel-control`, `keel-control-ha`) and OpenWrt procd services
│   ├── linker/                 # Linker script for musl .eh_frame stripping
│   ├── control/                # Atomic DERP allowlist & TLS cert receivers (`derp-recv-authorized-keys`, `derp-recv-cert`)
│   ├── check-rs-line-limit.sh  # CI gate enforcing <= 2,500 physical lines across 100% of non-test .rs files (all <= 2,400)
│   ├── ci-asan.sh              # AddressSanitizer test runner for FFI/syscall crates
│   ├── ci-bench.sh             # Interleaved A/B & zero-allocation hot-path benchmark regression gate
│   ├── ci-fuzz.sh              # libFuzzer + ASan runner for 18 fuzz targets
│   ├── ci-miri.sh              # Miri UB/data-race runner for pure-Rust `unsafe` crates
│   ├── fleet.env.example       # Template for external fleet inventory (`scripts/fleet.env` or `private/fleet.env`)
│   ├── keel-control-ha.sh      # 3-node quorum HA supervisor (leader lease, fencing, state sync, DNS)
│   ├── keel-control-ha.env.example # Template for `/etc/keelscale/ha.env`
│   ├── tailnet-smoke.sh        # Multi-host tailnet health, DERP/STUN, RSS & audit gate
│   ├── deploy-fleet.sh         # Staged SHA-256-verified rollout ([control ->] canary -> vps -> routers -> derp)
│   ├── onboard-node.sh         # One-command onboarding across systemd, OpenRC, OpenWrt apk, and FreeBSD rc.d
│   ├── sync-derp-keys.sh       # HA-aware keel-control -> remote keel-derper authorized_keys synchronization
│   ├── keel-control-backup.sh  # Off-host SHA-256-verified keel-control manifest/key/state snapshot backup
│   ├── pre-commit-privacy.sh   # Pre-commit hook & repo scanner blocking secrets/private leaks
│   ├── keelscale-switch.sh     # Coexistence switch / rollback helper with Go tailscaled
│   └── package-openwrt.sh      # Pure-Python deterministic OpenWrt APK v2 & IPK builder
├── docs/ARCHITECTURE.md        # Technical architecture & routing/DNS/DERP internals
├── vendor/idna_adapter/        # Clean-room no_std ASCII/Punycode idna adapter without icu4x tables
├── SECURITY.md                 # Vulnerability reporting policy and security boundaries
└── CONTRIBUTING.md             # Build, lint, test, fuzz, and E2E contribution guidelines
```

## Build & Test

```sh
# Workspace unit and integration tests
cargo test --locked -p keelscale --bins --tests
cargo test --locked -p keelscale --bins --tests --features portmapper
cargo test --locked -p keel-control --bins --tests
cargo test --locked -p keelscale_capability -p keelscale_bitset -p keelscale_packetfilter -p keelscale_bart --all-features
cargo test --locked -p keelscale_router -p keelscale_split_route -p keelscale_control_serde -p keelscale_packet -p keelscale_derp -p keelscale_keys -p keelscale_disco_protocol -p keelscale_metrics
cargo test --locked -p keelscale_netstack_smoltcp
cargo test --locked -p keelscale_netstack_smoltcp --all-features
cargo test --locked -p keelscale_dataplane -p keelscale_host_net -p keelscale_netmon -p keelscale_netcheck -p keelscale-engine --lib
cargo test --locked -p keelscale-engine --features tun,portmapper,ring-aead,network-monitor
cargo test --locked -p keelscale_forwarder
cargo test --locked -p keelscale_http_util --all-features --lib --test pinned_handshake
cargo test --locked -p keelscale_transport --all-features --lib --test tun_integration
cargo test --locked -p keelscale_control --lib --test noise_ik_transcript_kat
cargo test --locked -p keelscale_tunnel --features ring-aead
cargo test --locked -p keelscale_runtime --features tun,portmapper,ring-aead,network-monitor --lib
cargo test --locked -p keelscale_magicsock --lib -- --test-threads=1
cargo test --locked -p keelscale_portmapper

# Cross-compile static Linux musl node binaries (configured in .cargo/config.toml)
cargo build --release --locked -p keelscale --bin keelscaled \
  --target x86_64-unknown-linux-musl \
  --target aarch64-unknown-linux-musl \
  --target armv7-unknown-linux-musleabihf \
  --target riscv64gc-unknown-linux-musl \
  --target i686-unknown-linux-musl

# Cross-compile standalone Linux musl keel-control server binaries
cargo build --release --locked -p keel-control --bin keel-control \
  --target x86_64-unknown-linux-musl \
  --target aarch64-unknown-linux-musl

# Offline 18-step Docker E2E test (test-only `e2e-insecure` feature requires explicit guard)
KEELSCALE_ALLOW_INSECURE_BUILD=1 cargo build --release --locked --target x86_64-unknown-linux-musl -p keelscale --bin keelscaled --features e2e-insecure
cargo build --release --locked --target x86_64-unknown-linux-musl -p keel-control --bin keel-control
KEELSCALED_BIN=target/x86_64-unknown-linux-musl/release/keelscaled \
  KEEL_CONTROL_BIN=target/x86_64-unknown-linux-musl/release/keel-control \
  sh scripts/e2e/run.sh

# OpenWrt package build from a prebuilt static binary
sh scripts/package-openwrt.sh \
  --bin target/aarch64-unknown-linux-musl/release/keelscaled \
  --arch aarch64_cortex-a53 \
  --version 0.9.12 \
  --release 1 \
  --out-dir dist
```

## CLI Quick Reference

### `keelscaled` (Daemon)

```sh
keelscaled \
  --state-dir /var/lib/keelscale \
  --socket /var/run/keelscale/keelscaled.sock \
  --tun keel0 \
  --port 41641
# Optional: omit --port (or pass --port 0) to enable make-before-break ephemeral UDP source-port hopping;
#           --mtu <1280..=1408> (default 1280), --userspace-networking, --preferred-derp <region_id>, --log-level info
```

**Environment Variables & Linux Notes:**

- `KEEL_AUTHKEY` / `TS_AUTHKEY`: Auth key read by `keel up` (or `keelscaled` bootstrap; never pass secrets in CLI arguments).
- `KEEL_EXTRA_CA_PEM`: Optional PEM CA bundle path (`<= 1 MiB`) additively trusted on top of `webpki-roots` for self-hosted control servers and private RFC 8484 DoH endpoints (`TS_RS_EXTRA_CA_PEM` is supported as a legacy fallback).
- Linux routing & fwmark: `keelscaled` manages policy routing in routing table `5280` (RPDB rules `5240..=5267`) and marks exempt underlay control/STUN/DERP/DNS sockets with `SO_MARK = 0x90000` so underlay traffic does not loop through the tunnel.
- FreeBSD & OPNsense / pfSense: Clones `/dev/tun` (`TUNSIFHEAD` + `SIOCSIFNAME` -> `keel0` with automatic `SIOCIFDESTROY` teardown), manages routes via `/sbin/ifconfig` and `/sbin/route`, integrates with `openresolv` (`/sbin/resolvconf`) with `/etc/resolv.conf` backup fallback, preserves multi-WAN source IPs via `IP_RECVDSTADDR`/`IP_SENDSRCADDR` + `IPV6_PKTINFO`, tags underlay UDP sockets with `SO_USER_COOKIE = 0x90000`, and supports multi-FIB underlay pinning via `KEEL_UNDERLAY_FIB=<fib>` (`SO_SETFIB`).
- Exit-node LAN exemptions (`--exit-node-allow-lan-access=true`): While an exit node is active, RPDB rule `5260` is never installed (preventing TunnelVision / DHCP Option 121 `main`-table bypasses). Setting `--exit-node-allow-lan-access=true` instead installs `RTN_THROW` routes in table `5280` for RFC1918/link-local ranges and oper-up non-tailnet attached interface prefixes (`8 <= prefixlen < 32`, including directly attached public `/24` segments).
- State directory permissions (`--state-dir`, `keel migrate-state --to`): Shared system directories (`/etc`, `/var/lib`, `/tmp`, etc.) are refused; newly created directories and existing directories whose name contains `keelscale` or `tailscale` are tightened to `0700` (`fchmod`), whereas pre-existing custom-named directories keep their existing mode (`state.json` itself is always written `0600`).
- Private DERP priority: Custom DERP regions with `region_id >= 900` are prioritized as Tier-1 relays when reachable.
- **Multi-Core Data-Plane Tuning Environment Variables (Optional)**:
  - `KEEL_TUN_QUEUES` (`1..=8`, Linux TUN mode): Target `IFF_MULTI_QUEUE` kernel TUN queue count. Defaults to `clamp(available_parallelism, 1, 4)` on Linux (automatically falling back to `1` on non-Linux or if the kernel/sandbox refuses `IFF_MULTI_QUEUE`).
  - `KEEL_TUN_QUEUE_AFFINITY` (`xps` / `auto` / `1` default, `xps+rps`, or `0` / `off`, Linux multi-queue TUN): Stripes `/sys/class/net/<tun>/queues/tx-<q>/xps_cpus` across effective online CPUs (intersecting `/sys/devices/system/cpu/online` with `/proc/self/status` `Cpus_allowed_list` inside pinned cgroups/cpusets, preserving non-zero operator masks, and degrading silently on read-only container `sysfs`), keeping `rx-<q>/rps_cpus` at `0` by default so inline-decrypted packets stay L1-cache-local on the decrypting queue worker's CPU (`+6.0%` 4-stream median throughput and `-10.1%` UDP `p99` RTT without the `-39.6%` 1-stream cross-core RPS IPI penalty).
  - `KEEL_OPENWRT_WAN_RPS` (`1` default or `0` / `off`, OpenWrt `procd` init): On multi-core OpenWrt routers (`>= 2` online CPUs) whose active physical WAN NIC already uses hardware multi-queue (`rx-1`) or software RPS, [scripts/init/keelscaled.procd](scripts/init/keelscaled.procd) automatically aligns active `pppoe-*` `queues/rx-0/rps_cpus` from `0` to the all-online CPU mask (preserving any non-zero custom mask) so PPPoE-decapsulated inbound WireGuard UDP traffic fans out across all cores.
  - `KEEL_UDP_QUEUES` (`1..=8`, Linux underlay): Target `SO_REUSEPORT` UDP underlay socket count sharing the single bound port under a netns + `euid`-scoped abstract `AF_UNIX` lock (`\0keelscale-udp-port:{euid}:{port}`). Defaults to matching `KEEL_TUN_QUEUES` in TUN builds (`1..=4`) and `1` in pure-userspace netstack builds (`--no-default-features`). Set `KEEL_UDP_QUEUES=1` to force a single non-`SO_REUSEPORT` socket when running untrusted third-party processes under the same non-root UID.
  - `KEEL_NETSTACK_SHARDS` (`1..=8`): Flow-hashed userspace `smoltcp + ts_forwarder` shard count for SNAT subnet-router and exit-node forwarding. Defaults to `clamp(available_parallelism, 1, 4)`; shards instantiate lazily on first routed packet (`0` shards allocated on pure peer-to-peer nodes).
  - `KEEL_DISABLE_TUN_OFFLOAD=1`: Disables Linux `IFF_VNET_HDR` TUN GSO/GRO offload (for debugging or non-standard virtualized TUN drivers).
  - `KEEL_DISABLE_MULTIQUEUE_INLINE_RX=1` (or `true`): Disables parallel multi-queue inbound WireGuard decryption directly from `SO_REUSEPORT` UDP receive workers into inner-flow-hashed `down_queue_worker` TUN lanes whenever the active TUN device opens `> 1` queues (falling back to the staged `UnderlayToDataplane -> DataPlane -> down_dispatcher` channel pipeline).
  - `KEEL_INLINE_SINGLE_QUEUE=1` (or `true`): Opts single-queue TUN (`1` active TUN queue) into inline zero-channel-hop TX/RX execution (off by default on single-queue TUN so 3-stage multi-core coalescing stays active; single-queue TX inline stays disabled whenever `> 1` TUN queues are active).

**Reference Data-Plane, Smart-Routing & Observability Benchmarks (`v0.9.8` baseline throughput/RSS + `v0.9.9` failover, static `aarch64-unknown-linux-musl` `--release` on Linux 6.8)**:

| Workload | Median Throughput / Metric | Resource / Latency Notes |
|---|---|---|
| Direct Kernel TUN (`keel0`, 4 queues + striped XPS) Full-Duplex `4 TX + 4 RX` | **`5,448–5,453 Mbps`** (`5,870–6,120 Mbps` peak) | `9.85 MiB` post-load node `VmRSS`, `146.0 us` TCP 64B `p50` (`159.9 us` `p95`), `0` hot-path allocs |
| Direct Kernel TUN (`keel0`) Unidirectional `1` / `4` Streams | **`3,831 Mbps`** (`1s`) / **`4,427 Mbps`** (`4s`, `+6.0%`) | `145.4 us` UDP 64B `p50` (`161.7 us` `p99`, `-10.1%`), `100%` `24 x 512B` UDP burst delivery |
| SNAT Subnet-Router Gateway (`4` shards + `4` queues + XPS) Full-Duplex `4+4` | **`4,251 Mbps`** (`4,301 Mbps` peak, `+2.1%`) | `22.46 MiB` active 4-shard gateway `VmRSS` (`-1.3%`), `195.7 us` SNAT TCP 64B `p99` RTT |
| Built-in 2-Hop Geneve `PeerRelay` (`UDP_SEGMENT` + `UDP_GRO`) | **`3,664 Mbps`** full-stack (`4,458 Mbps` peak) | **`12.3 ms`** 1-RTT idle warm-VNI resume, automatic `>3.6 Gbps` direct MTU-blackhole failover |
| Degraded-Direct -> `PeerRelay` Failover (`v0.9.9`, `tc netem` `190 ms` / `16.3%` loss) | **`1,661.4 ms`** median (`647.6 ms` fastest, `4/5`) | vs `0/5` on `v0.9.8` within `12s`; `+0.36–0.39s` Geneve bind; `0` extra pings on healthy `50 ms` `0%` link |
| Lock-Free Prometheus `/metrics` (`keelscaled` / `keel-control` / `keel-derper`) | **`66.8 us` `p50`** (`118.3 us` `p99`, `3.9 KiB`) | `keel debug metrics` IPC CLI `4.62 ms/call` (`0` extra ports by default), zero PII |

### `keel` (Control CLI)

```sh
# Defaults to https://controlplane.tailscale.com when --login-server is omitted
KEEL_AUTHKEY="<auth-key>" keel up \
  --login-server https://hs.example.com \
  --hostname <node-name> \
  --accept-routes \
  --snat-subnet-routes=false \
  --advertise-routes 192.168.10.0/24
  # Exit-node flags: --advertise-exit-node, --exit-node <peer|auto|none>, --exit-node-allow-lan-access[=true|false], --exit-node-allow-host-lan[=true|false], --route-policy <path|"">
  # Peer Relay & Smart Path: --relay-server-port <ports|none> (or --relay-server-ports <443,40000-40002|none>),
  #                          --relay-server-static-endpoints <ip:port,...|none>,
  #                          --allow-private-relay-addrs[=true|false], --path-policy <auto|direct-first|relay-preferred|relay-only>,
  #                          --relay-cost <permille|auto>, --port-hop-interval <0|30..31536000>, --udp-fec <off|auto|on>
  # DERP pin:        --preferred-derp <id|auto|none|0>
  # Re-auth:         --force-reauth (rotates NodeKey using KEEL_AUTHKEY / TS_AUTHKEY)

keel set [--hostname <name>] [--advertise-tags <tags|none>] [--advertise-routes <cidrs|none>] \
  [--accept-routes[=true|false]] [--accept-dns[=true|false]] [--snat-subnet-routes[=true|false]] \
  [--advertise-exit-node[=true|false]] [--exit-node <peer|auto|none>] [--exit-node-allow-lan-access[=true|false]] [--exit-node-allow-host-lan[=true|false]] \
  [--relay-server-port <ports|none>] [--relay-server-static-endpoints <ip:port,...|none>] \
  [--allow-private-relay-addrs[=true|false]] [--path-policy <auto|direct-first|relay-preferred|relay-only>] \
  [--relay-cost <permille|auto>] [--port-hop-interval <0|30..31536000>] [--udp-fec <off|auto|on>] [--preferred-derp <id|auto|none|0>] [--shields-up[=true|false]] [--route-policy <path|"">]

keel down
keel status [--json]
keel route status [--json]
keel route test [--host <domain>] [--dst <ip>] [--device <ip>] [--port <port>] [--proto <tcp|udp>] [--hour <0..23>] [--cn[=true|false]] [--policy <path>] [--json]
keel path [--probe] [--json] <peer-or-ip>
keel ip [-4|--ipv4] [-6|--ipv6] [-1|--one] [--json] [peer]
keel whois [--json] <ip[:port]>
keel debug drops [--json] [--clear]
keel debug metrics
keel debug port-hop [--json]
keel netcheck [--json] [--cached]
keel ping [--direct-only] <target> [-c|--count 4] [--timeout 3]
keel migrate-state --from /etc/tailscale/tailscaled.state --to /etc/keelscale [--hostname <name>] [--force]
keel cleanup-net [--tun keel0]
keel version
```

### `keelscaled derper` / `keel derper` / `keel-derper` (Built-In DERP v2 + STUN Server)

Run an embedded pure-Rust Tailscale DERP v2 (`:8443` TLS + HTTP/1.1 `/derp` upgrade) and RFC 5389 STUN (`:3478/udp`) relay from the same static binary (or symlink `/usr/local/bin/keel-derper` for `argv[0]` dispatch):

```sh
sudo keel-derper \
  --listen [::]:8443 \
  --stun-listen [::]:3478 \
  --cert-path /etc/derper/certs/derp.example.com.crt \
  --key-path /etc/derper/certs/derp.example.com.key \
  --server-key-path /etc/derper/derper.key \
  --authorized-keys-file /etc/derper/authorized_keys \
  --metrics-listen 127.0.0.1:9093
# Reload TLS cert/key and authorized NodePublicKey allowlist via SIGHUP (plus 30s mtime/inode poll)
sudo kill -HUP "$(pidof keel-derper)"
```

- `--cert-path` and `--key-path` require regular PEM files (symlinks are rejected).
- When running an authenticated relay, always configure `--authorized-keys-file` (`nodekey:<hex>` allowlist) and/or `--verify-socket` (local `keelscaled` Unix socket). Leaving both unset runs an open relay and logs a startup warning.
- Both `keelscaled` (`keel debug metrics` over Unix IPC with zero listening ports by default, or optional `--metrics-listen 127.0.0.1:9092`, including live zero-PII scrape-time peer path-health gauges `keelscaled_peers_{udp_direct,peer_relay,derp_fallback,mtu_blackhole}_active`) and `keel-derper` (`--metrics-listen 127.0.0.1:9093`) export lock-free zero-PII Prometheus `0.0.4` metrics. Ready-to-deploy 3-tier scrape examples, `25` source-verified PromQL alerting rules, and an atomic Unix-IPC `node_exporter` textfile collector helper live under [packaging/prometheus/](packaging/prometheus/README.md). Non-loopback `--metrics-listen` addresses refuse startup without a `>= 16`-byte Bearer token (`--metrics-token-file <PATH>` mode `0600` or `KEEL_METRICS_TOKEN`; raw `--metrics-token` CLI flags are rejected), automatically terminate TLS on `keel-derper` via `ReloadableCertResolver` (unless `--allow-insecure-metrics-http` is passed), and require explicit `--allow-insecure-metrics-http` on `keelscaled` (intended only for encrypted overlay bindings).
- Helper receivers under `scripts/control/` (`derp-recv-authorized-keys` and `derp-recv-cert`) provide stdin-validated atomic allowlist and TLS certificate/key installation with `SIGHUP` reloads for remote relays.
- Reference Headscale control-plane and ACL examples are available under [packaging/headscale/config.yaml](packaging/headscale/config.yaml), [packaging/headscale/derp.yaml](packaging/headscale/derp.yaml), and [packaging/headscale/policies/acl.example.hujson](packaging/headscale/policies/acl.example.hujson).

### `keel-control` (Standalone Zero-Database Declarative TS2021 Control Plane)

Run a stateless, GitOps-driven TS2021 `Noise_IK` + HTTP/2 coordination server from a single HuJSON manifest (compatible with `keelscaled`, Go `tailscaled`, and Surge `6.x`), validate ACLs offline against `BartFilter`, or migrate an existing Headscale tailnet with zero node re-authentication:

```sh
# 1. Export an existing Headscale deployment into a zero-reauth tailnet.hujson
headscale nodes list -o json | keel-control export-headscale \
  --nodes-json - \
  --policy /etc/headscale/policy.hujson \
  --derp-file /etc/headscale/derp.yaml \
  --domain ts.example.net \
  --out /etc/keelscale/tailnet.hujson

# 2. Validate manifest syntax, ACLs, grants, and declarative tests offline (CI / pre-SIGHUP gate)
keel-control check --manifest /etc/keelscale/tailnet.hujson

# 3. Serve TS2021 Noise_IK + HTTP/2 control plane (with optional co-located keel-derper allowlist sync)
sudo keel-control \
  --manifest /etc/keelscale/tailnet.hujson \
  --listen [::]:8443 \
  --cert-path /etc/keelscale/certs/control.example.net.crt \
  --key-path /etc/keelscale/certs/control.example.net.key \
  --noise-key-path /var/lib/keelscale/control-noise.key \
  --state-file /var/lib/keelscale/control-state.json \
  --authorized-keys-out /etc/derper/authorized_keys \
  --derper-pid-file /run/keel-derper.pid \
  --metrics-listen 127.0.0.1:9091
  # Loopback (127.0.0.1 / [::1]) serves local HTTP/1.1; non-loopback --metrics-listen addresses
  # terminate TLS using --cert-path/--key-path (or log a cleartext warning under --allow-insecure-http)
  # and fail closed without a >= 16-byte Bearer token via --metrics-token-file /etc/keelscale/metrics.token
  # (mode 0600) or KEEL_CONTROL_METRICS_TOKEN (/metrics is never exposed on the public --listen port).

# 4. Hot-reload TLS certs and tailnet.hujson live without dropping active HTTP/2 map streams
sudo kill -HUP "$(pidof keel-control)"

# 5. Manage users, preauth keys, nodes, routes, and policy in the manifest (Headscale-compatible workflows)
keel-control users list --manifest /etc/keelscale/tailnet.hujson
keel-control users create alice --manifest /etc/keelscale/tailnet.hujson
keel-control preauthkeys create --user alice --reusable --expiration 24h --manifest /etc/keelscale/tailnet.hujson
keel-control preauthkeys list --manifest /etc/keelscale/tailnet.hujson
keel-control nodes list --manifest /etc/keelscale/tailnet.hujson
keel-control nodes approve-routes --identifier 1 192.168.50.0/24 0.0.0.0/0 --manifest /etc/keelscale/tailnet.hujson
keel-control nodes delete 1 --manifest /etc/keelscale/tailnet.hujson
keel-control policy set -f /etc/keelscale/policy.hujson --manifest /etc/keelscale/tailnet.hujson
keel-control status --manifest /etc/keelscale/tailnet.hujson
keel-control health --manifest /etc/keelscale/tailnet.hujson
```

- Reference GitOps manifest and hardened service definitions (with pre-start and pre-reload `keel-control check` gates) are provided at [packaging/keel-control/tailnet.example.hujson](packaging/keel-control/tailnet.example.hujson), [scripts/init/keel-control.service](scripts/init/keel-control.service), [scripts/init/keel-control.openrc](scripts/init/keel-control.openrc), and [packaging/freebsd/keel_control](packaging/freebsd/keel_control).

#### Automatic 3-node `keel-control` HA

`scripts/keel-control-ha.sh` adds a small quorum supervisor around three `keel-control` nodes (default tick `2s`). Every node runs the supervisor; a node starts `keel-control` only after winning a majority (2/3) vote in a new term, renews its lease with a majority, self-fences `keel-control` after `10s` without quorum, and points the Cloudflare A record (unproxied) at the active leader. The leader replicates `tailnet.hujson`, the Noise key, and the control state file (`control-state.json`) to the standbys every `10s` (atomic `0600` installs with SHA-256 verification). Failover is automatic: standby nodes elect a new leader after the `30s` lease expires and `35s` election timeout; systemd/OpenRC/FreeBSD stop hooks also fence locally. No database or extra daemon is required. TLS certificate/key files are not replicated: provision the same certificate paths on all three nodes (or use a shared read-only mount).

Inventory (`HS_DOMAIN`, `HS_*_HOST/IP`, SSH settings) is read from [fleet.env](scripts/fleet.env.example); `ha.env` only holds host-local `KEEL_HA_*` overrides. All three nodes must run NTP/chrony so election timers stay accurate.

```sh
# Install on each of the three control-plane nodes (set KEEL_HA_NODE per host or use matching hostnames).
# Disable the standalone unit first: the HA supervisor owns start/stop of keel-control.
systemctl disable --now keel-control 2>/dev/null || true
cp scripts/keel-control-ha.env.example /etc/keelscale/ha.env && chmod 0600 /etc/keelscale/ha.env
install -m 0755 scripts/keel-control-ha.sh /usr/local/bin/keel-control-ha.sh
install -m 0644 scripts/init/keel-control-ha.service /etc/systemd/system/keel-control-ha.service
systemctl daemon-reload && systemctl enable --now keel-control-ha
keel-control-ha status            # role/term/leader/lease on the local node
```

SSH host-key verification is fail-closed: set `FLEET_SSH_KNOWN_HOSTS` in `fleet.env` to a trusted `known_hosts` file (`KEEL_HA_ALLOW_SSH_TOFU=1` for `keel-control-ha.sh`, or `KEEL_ALLOW_SSH_TOFU=1` for `deploy-fleet.sh` / `tailnet-smoke.sh` / `sync-derp-keys.sh`, explicitly opts in to insecure `accept-new` TOFU). On `systemd` hosts where `keel-control.service` runs with `ProtectHome=true`, store `fleet.env` and `known_hosts` under `/etc/keelscale/` (for example `/etc/keelscale/fleet.env` and `/etc/keelscale/known_hosts`, mode `0600`) rather than `/root` or `/home` (`keel-control-ha.sh assert-leader-state` also supports local state verification when `/root` or `/home` is masked by `ProtectHome=true`). Peer RPCs also verify that the SSH peer's source IP matches the claimed node's configured `HS_*_IP` (the sshd `SSH_CONNECTION` is preserved across `sudo -n`); document/use direct control-IP SSH targets, or explicitly set `KEEL_HA_ALLOW_SSH_SOURCE_MISMATCH=1` when using NAT, a bastion, or non-control-IP overrides. The daemon refreshes DNS asynchronously so a slow Cloudflare call cannot block lease renewal; the default local health probe cannot detect an external firewall/ingress outage, so set `KEEL_HA_PUBLIC_HEALTH_CHECK_CMD` (exit 0 means publicly reachable) for end-to-end verification. State sync carries a monotonic state epoch; followers reject stale state archives and candidates with stale state are denied votes. Timing settings are cross-checked against `KEEL_HA_WATCHDOG_SECS` (default `120`, matching the systemd unit) so an oversized election budget fails at startup instead of triggering a watchdog restart loop; stale DNS locks without a live worker are reclaimed after `KEEL_HA_DNS_LOCK_STALE_SECS` (default `30`).

If `keel-control` uses a private CA, set `KEEL_HA_CA_CERT` to that CA bundle (or override the probe with `KEEL_HA_HEALTH_CHECK_CMD`). Keep `/etc/keelscale/ha.env` mode `0600`; the Cloudflare token `/root/.secrets/cf.ini` must be a regular root-only `0600` file (not a symlink), or provide `KEEL_HA_DNS_READ_CMD` / `KEEL_HA_DNS_UPDATE_CMD`. FreeBSD: install `packaging/freebsd/keel_control_ha` as `/usr/local/etc/rc.d/keel_control_ha`, put config at `/usr/local/etc/keelscale/ha.env` (mode `0600`), then `sysrc keel_control_ha_enable=YES`; OpenRC: `scripts/init/keel-control.openrc`, `scripts/init/keel-control-ha.openrc`. Rolling upgrades across all three HA control hosts (`followers -> active leader`, pre-flight manifest/health validation, preserving customized `keel-control.service` / `/etc/conf.d/keel-control`, and cluster-atomic rollback) are automated via `scripts/deploy-fleet.sh --stage control` (or `--stage all --with-control`). Use `keel-control-ha fence-local` to force-stop the local service, then disable/remove the HA unit and `ha.env` to roll back to a standalone control node; the HA supervisor does not manage DERP nodes. Offline simulation tests: `sh scripts/test-keel-control-ha.sh` and `sh scripts/test-deploy-fleet-control.sh`.

## Fleet Operations & Disaster Recovery

Generic deployment, smoke-testing, HA supervision, onboarding, DERP allowlist synchronization, and backup scripts live under `scripts/` and keep private hostnames/IPs out of Git via a gitignored inventory file. Copy [scripts/fleet.env.example](scripts/fleet.env.example) to `scripts/fleet.env` (or `private/fleet.env`, or point `KEEL_FLEET_ENV` at an external file) with mode `0600`:

```sh
cp scripts/fleet.env.example scripts/fleet.env && chmod 0600 scripts/fleet.env
# Install pre-commit + commit-msg leak guards (enforces private/leak-patterns.txt when private/ exists)
sh scripts/pre-commit-privacy.sh --install-hook
```

| Script | Purpose |
|---|---|
| [scripts/tailnet-smoke.sh](scripts/tailnet-smoke.sh) | Multi-host health gate (`--quick`, `--control-only`, `--verbose`, `--exclude n1,n2`): 3-tier observability closure across `keel-control` (`127.0.0.1:9091/metrics` + `:443/metrics == 404`), fleet `keelscaled` (`keel debug metrics`, `acl_drops`/`mtu_bh`, `--verbose` `TUN_Q`/`MTU_BH`, skipping `< 0.9.8`), and `keel-derper` (`127.0.0.1:9093/metrics` + public `:8443/metrics == 404`, `--verbose` `CERT_D`/`METRICS`), plus HA quorum/leader lease, backup freshness, DERP HTTPS/STUN, TLS expiry, ping, RSS/FD/UDP-drop audit, OpenWrt `apk` + split-DNS, and VPS SSH auth checks |
| [scripts/deploy-fleet.sh](scripts/deploy-fleet.sh) | Idempotent SHA-256-verified staged rollout (`--stage control\|canary\|vps\|routers\|derp\|all`, `--with-control`, `--nodes`, `--exclude`, `--dry-run`, `--skip-smoke`) supporting 3-node HA `keel-control` rolling upgrades (`followers -> leader`), OpenWrt native `.apk` upgrades, and two-phase `SIGHUP`/`SIGPIPE`-immune detached node/router watchdogs with autonomous self-healing rollback across in-band SSH disconnects |
| [scripts/onboard-node.sh](scripts/onboard-node.sh) | Single-command node provisioning (`--ssh <target> --name <host>`) across `systemd`, OpenRC, OpenWrt `apk`, and FreeBSD / OPNsense `rc.d` using `SHA256SUMS` verification, Dropbear `MAX_CMD_LEN = 9000`-safe stdin script streaming (`#__KEEL_ONBOARD_EOF_$$__` truncation sentinel), stdin-only `KEEL_AUTHKEY` handoff, and post-up `sync-derp-keys.sh` propagation |
| [scripts/sync-derp-keys.sh](scripts/sync-derp-keys.sh) | HA-aware `keel-control` -> private `keel-derper` allowlist synchronization (`--from <control-host>`, `--exclude`, `--dry-run`) exporting static + non-expired/non-revoked durable dynamic node keys with split-brain guards and safe `ha.env` path resolution (co-located `--authorized-keys-out` additionally tracks transient in-memory `ephemeral: true` nodes) |
| [scripts/keel-control-ha.sh](scripts/keel-control-ha.sh) | Automatic 3-node quorum HA for `keel-control` (`status`, `tick`, `daemon`, `fence-local`): majority-vote leader election, `30s` lease/renewal, `10s` quorum self-fencing, Cloudflare DNS failover, and verified state replication |
| [scripts/keel-control-backup.sh](scripts/keel-control-backup.sh) | Off-host SHA-256-verified `keel-control` manifest, Noise key, and control-state snapshot backup & rotation helper |
| [scripts/pre-commit-privacy.sh](scripts/pre-commit-privacy.sh) | Pre-commit, pre-merge-commit & commit-msg secret/privacy guard (`--all` to audit tracked files & reachable commits, `--require-patterns` / `KEEL_PRIVACY_PATTERNS` for fail-closed external rule sets, `--install-hook` to install Git hooks) |

## Scope, Non-Goals, and Control-Plane Direction

- **Project Scope**: Pure-Rust Linux (`musl` static: `x86_64`, `aarch64`, `armv7hf`, `riscv64gc`, `i686`), OpenWrt (`fw4`/`procd`/`dnsmasq`, `.apk` & `.ipk`), and FreeBSD 14/15 / OPNsense / pfSense (`x86_64`, `aarch64`, `rc.d`) Tailscale/Headscale-compatible data-plane daemon (`keelscaled`), CLI (`keel`), authenticated DERP v2 + STUN relay (`keel-derper`), and zero-database declarative TS2021 control plane (`keel-control`) requiring zero kernel WireGuard modules or `ip-full`.
- **Explicit Non-Goals**:
  - Desktop or mobile client apps / GUIs (Windows, macOS, iOS, Android) and OpenWrt LuCI web UI plugins.
  - Interactive browser OAuth/OIDC/SSO login flows and Tailscale SaaS-specific features (Taildrop, Funnel, Serve, built-in Tailscale SSH server, Tailnet Lock).
  - Cloning a stateful, database-backed, multi-tenant Headscale server (SQLite/Postgres, gRPC/REST management APIs, user/account lifecycle).
- **Control-Plane Model**: Keelscale works seamlessly as a client against upstream Headscale **or** against its standalone zero-database declarative control server (`keel-control`), which serves a single static `tailnet.hujson` manifest with offline `BartFilter` policy verification (`keel-control check`), zero-reauth Headscale export (`keel-control export-headscale`), and atomic `SIGHUP` live reload.
- **Contributions**: Bug reports, security fixes, and focused patches within the scope above are welcome; please open an Issue to align on design before submitting large feature PRs.

## Documentation

- [Architecture Overview](docs/ARCHITECTURE.md)
- [Changelog](CHANGELOG.md)
- [Security Policy](SECURITY.md)
- [Contributing Guide](CONTRIBUTING.md)

## License

BSD-3-Clause. See [LICENSE](LICENSE) for the full license text and [NOTICE](NOTICE) for upstream lineage (`tailscale/tailscale-rs` → `GeiserX/tailscale-rs` → Keelscale), bundled component notices (`dudect-bencher`, `ring`, `gaissmai/bart`, `vendor/idna_adapter`), and trademark disclaimers.

Keelscale is an independent BSD-3-Clause project and is not affiliated with, endorsed by, or sponsored by Tailscale Inc. "Tailscale" and "WireGuard" are trademarks of their respective owners (see [NOTICE](NOTICE)).
