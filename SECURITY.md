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
- **Prometheus `/metrics` & IPC observability isolation (`keel-control`, `keelscaled`, `keel-derper`)**: `/metrics` is disabled by default in the binaries (`keel-derper` service templates default to loopback `127.0.0.1:9093`, completing the `9091` control / `keel debug metrics` IPC or optional `9092` node / `9093` DERP matrix; `keel debug metrics` reads node telemetry over `0600` `SO_PEERCRED`-verified local Unix IPC with zero extra listening ports and terminal control-byte sanitization), never exposed on public TS2021 or DERP `:443`/`:8443` listeners, refuses port overlap with primary listeners (including canonicalized IPv4-mapped IPv6), requires a `0600` non-symlink `--metrics-token-file` (`>= 16` printable ASCII bytes, verified in constant time via CSPRNG-keyed `ring::hmac` with `Zeroizing` request/file buffers; raw `--metrics-token` CLI flags are rejected to avoid `/proc/<pid>/cmdline` leaks) whenever `--metrics-listen` is non-loopback, automatically terminates TLS via `ReloadableCertResolver` on non-loopback binds (`keel-control` and `keel-derper`; `keelscaled` requires explicit `--allow-insecure-metrics-http` and supports Tailscale overlay IP cold-boot `IP_FREEBIND`/deferred binding so operators never need `0.0.0.0`), bounds slowloris floods via `EvictingStagePool` / `EvictingMetricsPool` (with `/128` `IpBucketKey::V6TailnetHost` per-peer isolation inside `fd7a:115c:a1e0::/48`), and exports strictly bounded low-cardinality metrics free of hostnames, user logins, overlay IPs, or public keys.
- **Smoke-gate SSRF, proxy & deployment-watchdog guards (`scripts/tailnet-smoke.sh`, `scripts/deploy-fleet.sh`)**: Public DERP `https://<derp_host>:<derp_port>/metrics` probes enforce `curl -q -gsS --noproxy '*' --proto =https --max-redirs 0` and require exit `0` with HTTP `404`. Local DERP `/metrics` scrapes enforce `--noproxy '*'`, `--proto =http|=https`, `--max-redirs 0`, HTTP `200`, strict `inet`/`inet6`-only local-interface IP SSRF checks (skipping `peer`/`brd`/`netmask` tokens), `walk_namei_ancestors` + symlink + `0600`/`0400` token checks, `-K -` stdin-only Bearer tokens, cleartext non-loopback token refusal, and strict finite/range/uint metric validation. In-band node/router upgrades reject leaf symlinks, hardcode `R=""` in production, verify host-namespace root PIDs (`Uid:` fail-closed) and `/proc/$p/exe` SHA-256 against `want_sha`, guard `/var/run/keelscale-deploy` (`owner`+`ts`) and `/var/run/keelscale-rollback` with fail-closed `exit 75`, use atomic `rename(2)` cleanup, and run the detached watchdog with `trap ':' HUP INT TERM PIPE` + `setsid` so restarted daemons retain `SIG_DFL`.
