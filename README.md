# Keelscale

Pure-Rust Tailscale / Headscale-compatible node daemon (`keelscaled`), CLI (`keel`), DERP v2 + STUN relay (`keel-derper`), and zero-database GitOps TS2021 control plane (`keel-control`).

Built for Linux servers, FreeBSD / OPNsense / pfSense routers, and OpenWrt routers (`aarch64`, `armv7hf`, `x86_64`, `riscv64gc`, `i686`) without requiring kernel `kmod-wireguard` or `ip-full`.

---

## Core Design & Binaries

Keelscale ships two static executables so edge routers never pay the size or dependency cost of control-plane server code:

| Binary | Roles | Targets |
|---|---|---|
| **`keelscaled`** | Node daemon, `keel` CLI, and `keel-derper` relay (`argv[0]` BusyBox dispatch) | Static Linux `musl` (5 arches), FreeBSD 14/15 (`x86_64`, `aarch64`), OpenWrt `.apk`/`.ipk` |
| **`keel-control`** | Stateless, zero-database declarative TS2021 (`Noise_IK` + HTTP/2) control server (`serve`, `check`, `export-headscale`) | Static Linux `musl` (`x86_64`, `aarch64`), FreeBSD 14/15 (`x86_64`, `aarch64`) |

### Key Capabilities
- **Userspace WireGuard Data Plane**: `ring::aead` (transport, handshake, and cookie AEAD via `ring-aead`), multi-queue Linux TUN (`IFF_MULTI_QUEUE` + `IFF_VNET_HDR` GSO/GRO), `SO_REUSEPORT` multi-queue UDP, LIFO zeroizing packet pools, and zero-allocation steady-state hot paths (`sh scripts/ci-bench.sh`).
- **NAT Traversal, Built-In Peer Relay & Private DERP**: Direct UDP hole punching, built-in multi-port Geneve UDP Peer Relay (`--relay-server-ports`, compatible with `tailscale.com/cap/relay`), embedded DERP v2 + STUN (`keel-derper`), make-before-break ephemeral UDP port hopping on link degradation, congestion-safe `--udp-fec auto` (GF(256) micro-window FEC, dormant with zero memory/overhead unless `RTT >= 60 ms` and `2% <= loss <= 8%`), outer PMTU blackhole detection + TCP MSS clamping, and `1.5–2.5s` all-UDP blackhole fallback to TCP-TLS `:443`.
- **Host Networking & DNS**: Pure-Rust Linux `AF_NETLINK` policy routing (`table 5280`, `SO_MARK = 0x90000` loop prevention, sub-second tamper self-healing), FreeBSD `/dev/tun` + multi-FIB support, split-DNS (`systemd-resolved`, OpenWrt `dnsmasq`), RFC 8484 encrypted DoH, and default Exit-Node host-LAN isolation (`--exit-node-allow-host-lan=false`).
- **Security & Observability**: `0600` atomic state/key files (`O_NOFOLLOW`), bidirectional `SO_PEERCRED` Unix IPC, `BartFilter` ACLs, zero-PII Prometheus `/metrics` (`keelscaled`, `keel-control`, `keel-derper`), and 18 `libFuzzer` + ASan / Miri / Wycheproof gates.
- **Experimental Features (Off by Default)**: `--route-policy <PATH>` (multi-exit JSONC split-routing engine, inactive unless configured) and Cargo feature `portmapper` (UPnP/NAT-PMP/PCP).

---

## Repository Layout

```text
keelscale/
├── src/                  # Unified keelscaled / keel / keel-derper binary
├── crates/
│   ├── keel-control/     # Standalone zero-DB declarative TS2021 control plane
│   ├── keelscale-engine/ # High-level device lifecycle & config orchestration
│   ├── ts_runtime/       # Tokio actors (Control, PeerTracker, Direct, DERP, TUN, DNS, PeerAPI)
│   ├── ts_dataplane/     # Lock-split full-duplex WireGuard dataplane
│   ├── ts_tunnel/        # WireGuard Noise IK handshake, replay window & AEAD
│   ├── ts_magicsock/     # Multi-queue UDP, Disco, STUN, PeerRelay, header-mask, FEC
│   ├── ts_host_net/      # Linux AF_NETLINK & FreeBSD host routing / DNS
│   ├── ts_split_route/   # Experimental multi-exit split-routing engine (off by default)
│   └── ts_*              # Packet pools, BART ACL filter, DERP client, forwarder, smoltcp, keys
├── packaging/            # OpenWrt .apk/.ipk, FreeBSD rc.d, keel-control, Headscale & Prometheus configs
├── scripts/              # CI gates, Docker E2E, OpenWrt packager, fleet ops & HA scripts
└── docs/                 # Architecture, CLI reference & cryptographic audit guide
```

---

## Quick Start

### Build & Test
```sh
# Core unit & integration tests (see CONTRIBUTING.md for the full CI matrix)
cargo test --locked -p keelscale --bins --tests
cargo test --locked -p keel-control --bins --tests
cargo test --locked -p keelscale_tunnel --features ring-aead

# Static Linux musl release binaries (pass --no-default-features --features slim-logs on keelscale for slim router builds without embedded keel-derper)
cargo build --release --locked -p keelscale --bin keelscaled --target x86_64-unknown-linux-musl
cargo build --release --locked -p keel-control --bin keel-control --target x86_64-unknown-linux-musl

# OpenWrt .apk / .ipk packaging from a prebuilt musl binary
sh scripts/package-openwrt.sh \
  --bin target/aarch64-unknown-linux-musl/release/keelscaled \
  --arch aarch64_cortex-a53 --version 0.9.15 --release 1 --out-dir dist
```

### Run a Node
```sh
# Start daemon
sudo keelscaled --state-dir /var/lib/keelscale --socket /var/run/keelscale/keelscaled.sock --tun keel0

# Join a Headscale or keel-control tailnet (never pass auth keys in CLI args)
KEEL_AUTHKEY="<auth-key>" keel up --login-server https://hs.example.com --hostname router-01 --accept-routes

# Inspect status, paths, and metrics
keel status
keel path --probe <peer>
keel ping <peer>
keel debug metrics
```

### Run Standalone `keel-control` or `keel-derper`
```sh
# Validate declarative manifest & ACL tests offline, then serve
keel-control check --manifest /etc/keelscale/tailnet.hujson
sudo keel-control --manifest /etc/keelscale/tailnet.hujson --listen [::]:8443 \
  --cert-path /etc/keelscale/certs/fullchain.pem --key-path /etc/keelscale/certs/privkey.pem \
  --noise-key-path /var/lib/keelscale/control-noise.key --state-file /var/lib/keelscale/control-state.json

# Embedded DERP v2 + STUN relay
sudo keel-derper --listen [::]:8443 --stun-listen [::]:3478 \
  --cert-path /etc/derper/fullchain.pem --key-path /etc/derper/privkey.pem \
  --server-key-path /etc/derper/derper.key --authorized-keys-file /etc/derper/authorized_keys
```

See [docs/CLI.md](docs/CLI.md) for the complete CLI, environment-variable, HA control-plane, and fleet-operations reference.

---

## Scope & Non-Goals

- **In Scope**: Pure-Rust Linux (`musl`), OpenWrt, and FreeBSD / OPNsense node daemon, CLI, DERP relay, and zero-DB declarative TS2021 control plane.
- **Out of Scope**: Desktop/mobile GUIs, LuCI plugins, browser OAuth/OIDC flows, Tailscale SaaS features (Taildrop, Funnel, Serve, Tailscale SSH, Tailnet Lock), and database-backed Headscale clones.

---

## Documentation

- [Architecture Overview](docs/ARCHITECTURE.md) — runtime topology, data-plane pipeline, threat model, `unsafe` inventory, and crate provenance
- [Cryptographic Audit Guide](docs/CRYPTO_AUDIT.md) — minimal cryptographic TCB, upstream `tailscale-rs` diff guide, and KAT/Wycheproof/fuzz commands
- [CLI & Fleet Operations Reference](docs/CLI.md) — full `keel`, `keelscaled`, `keel-derper`, `keel-control`, 3-node HA, and `scripts/` reference
- **Per-Crate Design Docs**: Every crate under `crates/*/README.md` documents its own boundaries, architecture, and verification commands (27/27 crates covered, verified by `cargo doc`)
- [Prometheus Observability](packaging/prometheus/README.md) — 3-tier scrape configs, 26 alert rules, and zero-PII metrics
- [Changelog](CHANGELOG.md) | [Security Policy](SECURITY.md) | [Contributing Guide](CONTRIBUTING.md)

---

## License

BSD-3-Clause. See [LICENSE](LICENSE) and [NOTICE](NOTICE) for upstream lineage (`tailscale/tailscale-rs` -> `GeiserX/tailscale-rs` -> Keelscale) and third-party notices. Keelscale is an independent project and is not affiliated with Tailscale Inc.
