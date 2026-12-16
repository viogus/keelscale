# Changelog

All notable changes to Keelscale are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **Multi-architecture Linux static `musl` & OpenWrt packaging (`x86_64`, `aarch64`, `armv7hf`, `riscv64gc`, `i686`)**: Expanded CI `build-musl` and GitHub Release packaging (`18` verified assets), ELF32/ELF64 static binary & `.apk`/`.ipk` validation in `scripts/package-openwrt.sh` and `scripts/onboard-node.sh`, OpenWrt `Makefile` target mappings (`x86_64`, `aarch64_cortex-a53`, `arm_cortex-a7_neon-vfpv4`, `riscv64_riscv64`, `i386_pentium4`), `.eh_frame` stripping in `build.rs`, and Linux `O_NOFOLLOW` flags across 32-bit and 64-bit targets.

### Fixed
- **Control-plane URL-only `PingRequest` / Headscale HA router probing (`ts_http_util`, `ts_control`)**: Added `ClientExt::head` and implemented URL-only `MapResponse.PingRequest` (`types.is_empty()`) `HEAD` callbacks over both Noise HTTP/2 (`URLIsNoise: true`) and `SO_MARK`ed HTTP/TLS (`URLIsNoise: false`), preserving callback query parameters (`?id=...`), deduplicating repeated URLs, bounding concurrent off-Noise probes (`4`, `10s` timeout), enforcing scheme/origin and off-origin non-public IP SSRF guards, and verifying Headscale `HAHealthProber` dual-router automatic failover under silent primary freeze (`docker pause`) in `scripts/e2e/run.sh` (Step 16).

## [0.8.8] - 2026-12-15

Security hardening and robustness release addressing findings across the public DERP relay, WireGuard state machine, Control Noise codec, Linux exit-node routing/DNS anti-leak, and daemon/state boundaries:

### Security & Hardening
- **Public DERP relay (`ts_derp`, `src/derper`)**: Enforced an immediate `4152`-byte pre-auth `ClientInfo` frame bound on the 5-byte frame header (`64 KiB` max known frame bound across all codecs), moved `client_sem` admission strictly after client authentication succeeds, added per-IP concurrent handshake caps (`16`), detached `SendPacket` relay buffers from pooled read slabs, and verified `recheck_verify_socket` against live IPC (`VerifyPeerKey`) evicting only on explicit denial.
- **Linux exit-node anti-leak (`ts_host_net`, `ts_runtime`, `src/resolv.rs`, `src/daemon.rs`)**: Eliminated policy rule `pref 5260 lookup main suppress_prefixlength 0` in exit mode (preventing TunnelVision DHCP option 121 splits/routes in `main`) and expressed `--exit-node-allow-lan-access=true` strictly via `table 5280` `RTN_THROW` routes for RFC1918/link-local and oper-up non-tailnet attached interface prefixes (`8 <= prefixlen < 32`, note: directly attached public `/24` interface segments are also exempted to `main` when `--exit-node-allow-lan-access=true`); routed all exit-mode DNS through MagicDNS (`systemd-resolved` `default-route=true` + `~.`, OpenWrt `dnsmasq` `no-resolv`, and `/etc/resolv.conf` omitting local fallback nameservers while exit mode is active).
- **WireGuard & Control Noise (`ts_tunnel`, `ts_control`)**: Prevented receive-path rekeys from clobbering active in-flight handshakes (`!handshake.is_active()`), checked `receiver_id` before X25519 DH/mac2 verification in `Handshake::finish` (rate-limiting/downgrading response logs to `debug`), preserved responder slots on initiator timeouts, cleared expired keepalive handles, enforced `.was_contributory()` on DH shared secrets, moved Noise nonce ceiling checks before ciphertext emission, and rejected unexpected post-handshake plaintext control errors.
- **Exit dialer SSRF & daemon hardening (`ts_forwarder`, `src/ipc.rs`, `src/daemon.rs`, `src/state.rs`, `src/resolv.rs`)**: Added Azure WireServer (`168.63.129.16`), `192.0.0.0/24`, and `198.18.0.0/15` to `exit_dst_is_forbidden`, prevented direct `HostExitDialer` connections to this host's own interface/`/32` IPs over loopback, added client `SO_PEERCRED` verification and socket parent/file UID checks in IPC, hardened `ensure_private_dir` against shared system directories and `chmod` TOCTOU races (only newly created directories and existing `*keelscale*`/`*tailscale*` directories are tightened to `0700` via `fchmod`, while pre-existing custom-named directories preserve their mode and `state.json` remains `0600`), restricted `/etc/resolv.conf` direct-write fallback to `EBUSY`/`EXDEV`, and cleaned up tracked netlink PIDs on socket reset/drop.

## [0.8.7] - 2026-12-13

Initial public open-source release of Keelscale (`keelscaled` / `keel` / `keel-derper`).

### Highlights
- **Single static pure-Rust BusyBox binary (`x86_64-unknown-linux-musl` & `aarch64-unknown-linux-musl`)**: Unified `keelscaled` daemon, `keel` CLI, and pure-Rust DERP v2 + STUN relay (`keelscaled derper` / `keel-derper`), plus OpenWrt 25.12+ `.apk` and 24.10 `.ipk` packaging (`packaging/openwrt/keelscale/`).
- **High-throughput userspace WireGuard data plane**: Lock-free multi-core `ring::aead` worker pool (`crates/ts_tunnel`), `IFF_VNET_HDR` TUN GSO/GRO offload (`crates/ts_transport`), bounded LIFO packet pool (`crates/ts_packet`), 128-packet dataplane batching (`crates/ts_dataplane`), and `UDP_GRO`/`UDP_SEGMENT` + `recvmmsg`/`sendmmsg` batching with sticky `IP_PKTINFO`/`IPV6_PKTINFO` source preservation (`crates/ts_magicsock`).
- **Pure-Rust Linux policy routing & tamper self-healing**: Native `AF_NETLINK` `table 5280` management (`crates/ts_host_net`), `SO_MARK = 0x90000` loop prevention, sub-second `HostTamperSocket` healing, fail-closed IPv6 exit blackholes, `--exit-node-allow-lan-access` toggle, and `keel cleanup-net`.
- **MagicDNS, Split-DNS & control-pushed encrypted DoH upstreams**: `systemd-resolved` and OpenWrt `dnsmasq` Split-DNS configuration, Exit-Node PeerAPI DoH (`:53880`) with tailnet namespace isolation, RFC 8484 HTTP/2 + HTTP/1.1 TLS DoH upstreams with non-looping `SO_MARK` bootstraps (`crates/ts_http_util`), and `KEEL_EXTRA_CA_PEM` custom CA trust support.
- **Open-source hardening & CI**: GitHub-hosted multi-arch CI/CD (`ubuntu-24.04` & `ubuntu-24.04-arm`), Miri/ASan/14-target libFuzzer coverage, compile-time `KEELSCALE_ALLOW_INSECURE_BUILD=1` guard on `e2e-insecure`, bounded `1 MiB` extra CA PEM loading, open-relay startup warnings on `keel-derper`, and a 15-step Docker offline E2E suite against Headscale (`scripts/e2e/run.sh`).
