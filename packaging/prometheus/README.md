# Keelscale 3-Tier Zero-PII Prometheus & VictoriaMetrics Bundle

This directory provides ready-to-deploy, zero-PII Prometheus `0.0.4` / VictoriaMetrics (`vmagent` + `vmalert`) scraping templates, alerting rules, and an atomic Unix-IPC textfile exporter covering all three Keelscale fleet tiers:

| Tier | Component | Default Exposition | Transport & Auth Model |
|---|---|---|---|
| **1. Control Plane** | `keel-control` | `--metrics-listen 127.0.0.1:9091` (opt-in) | Loopback HTTP/1.1; non-loopback binds require `--metrics-token-file` (`0600`, `>= 16` ASCII bytes) and automatically terminate TLS via `--cert-path`/`--key-path` (`/metrics` on public `:443`/`:8443` always returns `404`). |
| **2. Edge / Router Node** | `keelscaled` | `keel debug metrics` over `0600` Unix IPC (`0` extra TCP ports) or `--metrics-listen 127.0.0.1:9092` | Local `SO_PEERCRED`-verified IPC exported via `export-node-metrics.sh` into `node_exporter` textfile collector (`:9100`), loopback HTTP/1.1, or encrypted overlay IP (`100.64.0.x:9092`) with `--metrics-token-file` + `--allow-insecure-metrics-http`. |
| **3. DERP + STUN Relay** | `keel-derper` | `--metrics-listen 127.0.0.1:9093` (default in service units) | Loopback HTTP/1.1; non-loopback binds require `--metrics-token-file` (`0600`, `>= 16` ASCII bytes) and automatically terminate TLS via `--cert-path`/`--key-path` (`/metrics` on public `:8443` always returns `404`). |

Every exported metric across all three binaries is strictly bounded and low-cardinality: **zero** hostnames, user logins, overlay IPs, or cryptographic keys are ever emitted in metric names or labels.

## Files

- `prometheus.example.yml`: Reference scrape configuration covering loopback scrapes (`127.0.0.1:9091..9093`), `node_exporter` textfile collector scrapes over loopback or encrypted overlay IPs (`127.0.0.1:9100`, `100.64.0.20:9100`), encrypted overlay node scrapes (`100.64.0.20:9092`), and non-loopback TLS + Bearer `credentials_file` scrapes for 3-node HA `keel-control` and remote `keel-derper`.
- `keelscale-alerts.rules.yml`: Three alert groups (`keelscale_control`, `keelscale_node`, `keelscale_derper`, `26` rules total) covering scrape target/HA-leader loss, `control-state.json` persistence errors, `authorized_keys` sync failures, TLS leaf certificate expiry (`< 14d` warning / `< 7d` critical), HA subnet/exit router probe failures, `SIGHUP`/mtime hot-reload errors, `keelscaled_up == 0`, missing/unparsable or stale textfile snapshots, live direct-UDP PMTU blackholes (`keelscaled_peers_mtu_blackhole_active > 0`), sustained active-session TCP/TLS DERP fallback (`keelscaled_peers_derp_fallback_active > 0`), repeated all-UDP blackhole TCP-TLS `:443` fast-fallback bursts (`keelscaled_tcp443_fast_fallbacks_total`), open/unauthenticated DERP relays, and DERP packet drop spikes.
- `export-node-metrics.sh`: Dependency-free POSIX `sh` script (`dash` / BusyBox `ash` / FreeBSD `sh`) that runs `keel debug metrics`, verifies strict Prometheus `0.0.4` grammar + `# TYPE keelscaled_up gauge` ordering/uniqueness + trailing newline, enforces root/caller-UID ownership (validating numeric `^[0-9]+$` `stat` UID output before falling back cleanly to `ls -ldn`) and zero group/world-write permissions across `--out` / `--keel-bin` and their `namei`-resolved ancestors (`exit 2`), stages under `umask 077` (`.*.tmp.XXXXXX` so `node_exporter` never reads half-written snapshots), and atomically publishes `0644` `keelscale.prom` via `mv -f --` (preserving the previous snapshot untouched if `keelscaled` is offline).

## Live Zero-PII Node Path-Health Gauges (`keelscaled`)

In addition to cumulative datapath counters, `keelscaled` computes five zero-PII peer path-health gauges on demand at scrape time via `Weak` runtime handles (`0` steady-state packet hot-path overhead and `0` per-peer labels):

- `keelscaled_peers_udp_direct_active`: Active non-expired peers currently routed over a confirmed direct UDP leg.
- `keelscaled_peers_peer_relay_active`: Active non-expired peers currently routed over a confirmed 2-hop Geneve `PeerRelay` leg.
- `keelscaled_peers_derp_fallback_active`: Active-session peers with recent data traffic (within the active-session timeout window) currently falling back to TCP/TLS DERP because neither a direct UDP leg nor a 2-hop `PeerRelay` leg is confirmed. Idle peers without active data sessions always contribute `0` so dormant tailnet peers never cause false pages.
- `keelscaled_peers_mtu_blackhole_active`: Active non-expired peers whose direct UDP leg currently has an active full-payload `(tun_mtu + 40).clamp(1200, 1452)` padded-Disco PMTU blackhole (clearing automatically to `0` on confirmed 2-pong recovery, peer roam, socket `rebind()`, or engine stop).
- `keelscaled_peers_header_mask_active`: Active peers with negotiated `cap/udp-header-mask` UDP header masking enabled (`0` when stopped or under TCP-443-only mode).

`keelscaled` also exports four monotonic zero-PII Phase-1 datapath counters (`keelscaled_express_lane_packets_total`, `keelscaled_gso_adaptive_clamps_total`, `keelscaled_gso_blackhole_fallbacks_total`, and `keelscaled_exit_lan_drops_total`) and three zero-PII Multi-Exit Split-Routing metrics (two gauges and one counter):

- `keelscaled_split_route_flows_active` (gauge): Active pinned 5-tuple flows in the multi-exit split-routing slab (`0` when split-routing is disabled).
- `keelscaled_split_route_fail_closed_drops_total` (counter): Monotonic count of packets dropped by fail-closed `[exit, block]` split-route exit groups.
- `keelscaled_split_route_ecs_cache_entries` (gauge): Active domain entries cached by the tunnel-ECS CN CIDR auto-direct classifier.

`keelscaled` also exports three monotonic zero-PII Phase-3 FEC and TCP-TLS `:443` fast-fallback counters:

- `keelscaled_fec_recovered_packets_total` (counter): Monotonic count of missing UDP data packets recovered via GF(256) micro-window FEC.
- `keelscaled_fec_parity_tx_total` (counter): Monotonic count of GF(256) UDP FEC parity shards transmitted.
- `keelscaled_tcp443_fast_fallbacks_total` (counter): Monotonic count of peer transitions into `1.5–2.5s` TCP-TLS `:443` (DERP) fast fallback.

## Zero-Port Node Setup (`node_exporter` Textfile Collector)

Using `export-node-metrics.sh` avoids opening any TCP metrics port on edge hosts or OpenWrt routers that already run `prometheus-node-exporter-lua` / `node_exporter` (bind `node_exporter` to `127.0.0.1:9100` or the node's encrypted `100.64.0.x:9100` Keelscale overlay IP rather than an unencrypted public WAN interface). Keep the textfile collector directory owned by `root:root` with mode `0755` (never group/world-writable `0775`/`0777` or sticky `1777`; `node_exporter` only needs `0755` directory traversal and `0644` read access on `keelscale.prom`):

```sh
sudo install -m 0755 packaging/prometheus/export-node-metrics.sh /usr/local/bin/export-node-metrics.sh
sudo install -d -o root -g root -m 0755 /var/lib/node_exporter/textfile_collector

# One-shot verification
sudo /usr/local/bin/export-node-metrics.sh \
  --out /var/lib/node_exporter/textfile_collector/keelscale.prom \
  --keel-bin /usr/local/bin/keel
```

### Cron (`OpenWrt` / `Alpine` / `FreeBSD` / `Linux`)

```cron
* * * * * /usr/local/bin/export-node-metrics.sh >/dev/null
```

If `export-node-metrics.sh` runs every `60s`, keep `KeelscaledTextfileMetricsStale`'s `(time() - node_textfile_mtime_seconds{file="keelscale.prom"}) > 300` threshold (`5m`) so a single missed tick never pages while a stopped or wedged `keelscaled` daemon surfaces promptly.

## Non-Loopback Bearer Token Provisioning

Never pass raw tokens on the CLI (`--metrics-token` is intentionally rejected so secrets never appear in `/proc/<pid>/cmdline`). Generate a `>= 32`-byte printable ASCII token with mode `0600`:

```sh
umask 077
head -c 32 /dev/urandom | LC_ALL=C tr -dc 'A-Za-z0-9' | head -c 32 >/etc/keelscale/metrics.token
printf '\n' >>/etc/keelscale/metrics.token
chmod 0600 /etc/keelscale/metrics.token
```

Point `--metrics-token-file /etc/keelscale/metrics.token` on `keel-control` / `keelscaled` / `keel-derper`, and configure Prometheus / `vmagent` with `authorization.credentials_file` (mode `0600`, owned by the `prometheus` user) as shown in `prometheus.example.yml`.

## Threshold Tuning Notes

- **3-Node HA `keel-control` Standbys (`KeelControlTargetDown`)**: Under `scripts/keel-control-ha.sh`, standby nodes fence `keel-control` (`up == 0`) until elected leader. `KeelControlTargetDown` evaluates `max by (job) (up{job=~"keel-control.*"}) == 0` so fenced standbys in `job_name: keel-control-remote` never false-page while total leader loss (`0` reachable targets in the job, or a down standalone `keel-control` target) pages critically.
- **Live PMTU Blackhole Gauge (`KeelscaledPersistentMtuBlackhole`)**: `MagicSock` probes active direct paths with full-payload `(tun_mtu + 40).clamp(1200, 1452)` padded Disco `Ping`s, automatically fails traffic over to an alternate direct address family or `PeerRelay` on 3 differential large-probe losses, and probes recovery every `30s..=300s`. Alerting directly on `keelscaled_peers_mtu_blackhole_active > 0` with `for: 15m` flags sustained unrecovered WAN/PPPoE/carrier-QoS PMTU blackholes and clears immediately once 2-pong recovery, peer roam, `rebind()`, or engine stop clears the blackholed state.
- **Active-Session DERP Fallback (`KeelscaledActiveSessionOnDerpFallback`)**: `keelscaled_peers_derp_fallback_active > 0` with `for: 5m` alerts only when peers actively exchanging data traffic remain stuck on TCP/TLS DERP without direct UDP or 2-hop Geneve `PeerRelay` connectivity for `>= 5m`, ignoring idle tailnet peers that have naturally spun down UDP heartbeats.
- **CI Verification**: Run `sh scripts/test-prometheus-packaging.sh` offline after editing any rule or scrape example to validate YAML structure, zero-PII endpoints, and 100% metric-name membership against the Rust codebase.
