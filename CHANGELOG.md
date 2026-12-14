# Changelog

All notable changes to Keelscale are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.8.7] - 2026-12-13

Initial public open-source release of Keelscale (`keelscaled` / `keel` / `keel-derper`).

### Highlights
- **Single static pure-Rust BusyBox binary (`x86_64-unknown-linux-musl` & `aarch64-unknown-linux-musl`)**: Unified `keelscaled` daemon, `keel` CLI, and pure-Rust DERP v2 + STUN relay (`keelscaled derper` / `keel-derper`), plus OpenWrt 25.12+ `.apk` and 24.10 `.ipk` packaging (`packaging/openwrt/keelscale/`).
- **High-throughput userspace WireGuard data plane**: Lock-free multi-core `ring::aead` worker pool (`crates/ts_tunnel`), `IFF_VNET_HDR` TUN GSO/GRO offload (`crates/ts_transport`), bounded LIFO packet pool (`crates/ts_packet`), 128-packet dataplane batching (`crates/ts_dataplane`), and `UDP_GRO`/`UDP_SEGMENT` + `recvmmsg`/`sendmmsg` batching with sticky `IP_PKTINFO`/`IPV6_PKTINFO` source preservation (`crates/ts_magicsock`).
- **Pure-Rust Linux policy routing & tamper self-healing**: Native `AF_NETLINK` `table 5280` management (`crates/ts_host_net`), `SO_MARK = 0x90000` loop prevention, sub-second `HostTamperSocket` healing, fail-closed IPv6 exit blackholes, `--exit-node-allow-lan-access` toggle, and `keel cleanup-net`.
- **MagicDNS, Split-DNS & control-pushed encrypted DoH upstreams**: `systemd-resolved` and OpenWrt `dnsmasq` Split-DNS configuration, Exit-Node PeerAPI DoH (`:53880`) with tailnet namespace isolation, RFC 8484 HTTP/2 + HTTP/1.1 TLS DoH upstreams with non-looping `SO_MARK` bootstraps (`crates/ts_http_util`), and `KEEL_EXTRA_CA_PEM` custom CA trust support.
- **Open-source hardening & CI**: GitHub-hosted multi-arch CI/CD (`ubuntu-24.04` & `ubuntu-24.04-arm`), Miri/ASan/14-target libFuzzer coverage, compile-time `KEELSCALE_ALLOW_INSECURE_BUILD=1` guard on `e2e-insecure`, bounded `1 MiB` extra CA PEM loading, open-relay startup warnings on `keel-derper`, and a 15-step Docker offline E2E suite against Headscale (`scripts/e2e/run.sh`).
