# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities privately rather than opening a public GitHub issue:

- Open a GitHub Private Vulnerability Report at:
  `https://github.com/viogus/keelscale/security/advisories/new`

Please include:
1. Affected version / commit SHA and build target (`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`, or host OS).
2. Component or feature flags involved (daemon, CLI, `keel-derper`, RTNETLINK routing, DNS/DoH, ACL `PacketFilter`).
3. Minimal reproduction steps or proof of concept.

## Supported Versions

Only the latest tagged `0.9.x` release and `main` branch receive security updates.

## Security Model Notes

- **Control & TLS verification**: Release builds verify control-plane, DERP, and DoH TLS certificates strictly against `webpki-roots` (plus optional user-configured `KEEL_EXTRA_CA_PEM` roots, capped at 1 MiB). The `e2e-insecure` Cargo feature relaxes control `/key` fetching solely for the local Docker E2E harness (`scripts/e2e/run.sh`) and is rejected by `build.rs` unless `KEELSCALE_ALLOW_INSECURE_BUILD=1` is explicitly set.
- **DERP relay admission (`keel-derper`)**: Production relays should always configure `--authorized-keys-file` (`nodekey:<hex>`) and/or `--verify-socket`; running with neither triggers a startup warning because any client can connect. TLS certificate/key paths reject symlinks and reload safely via regular-file checks.
- **Routing kill-switch & ACLs**: When an exit node is active on Linux, `table 5280` and RPDB `5267` enforce fail-closed IPv6 blackhole/unreachable rules while allowing LAN exceptions only when explicitly permitted via `--exit-node-allow-lan-access`. Peer traffic passes through `ts_packetfilter` (`LockdownFilter` / BART rules) before delivery.
- **Multi-queue `SO_REUSEPORT` isolation & plaintext zeroization**: On Linux TUN nodes, `MagicSock` binds multi-queue `SO_REUSEPORT` UDP sockets without `SO_REUSEADDR` and holds a network-namespace + effective-UID-scoped abstract `AF_UNIX` lock (`\0keelscale-udp-port:{euid}:{port}`) for the socket group's lifetime (preventing concurrent same-UID `keelscaled` TOCTOU races and cross-UID port squatting; deployments running untrusted third-party code under the same non-root UID as `keelscaled` can set `KEEL_UDP_QUEUES=1` to bind a single non-`SO_REUSEPORT` socket). Outbound and decrypted inbound plaintext packet buffers are wiped via `zeroize::Zeroize` across normal recycling, queue tail-drops, idle trims, future cancellation, and task aborts.
- **Control-plane Prometheus `/metrics` isolation & authentication (`keel-control`)**: `/metrics` is disabled by default, never exposed on the public `--listen` TS2021 port, refuses port overlap with `--listen` (including canonicalized IPv4-mapped IPv6), requires a `0600` non-symlink `--metrics-token-file` (`>= 16` printable ASCII bytes, verified in constant time via CSPRNG-keyed `ring::hmac` with `Zeroizing` request/file buffers; raw `--metrics-token` CLI flags are rejected to avoid `/proc/<pid>/cmdline` leaks) whenever `--metrics-listen` is non-loopback, automatically terminates TLS via `ReloadableCertResolver` on non-loopback binds when `--cert-path`/`--key-path` is configured, bounds slowloris floods via `EvictingStagePool` + per-IP rate limiting, and exports strictly bounded low-cardinality metrics free of hostnames, user logins, overlay IPs, or public keys.
