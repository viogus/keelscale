# Keelscale 3-Tier Zero-PII Prometheus & VictoriaMetrics Bundle

This directory provides ready-to-deploy, zero-PII Prometheus `0.0.4` / VictoriaMetrics (`vmagent` + `vmalert`) scraping templates, alerting rules, and an atomic Unix-IPC textfile exporter covering all three Keelscale fleet tiers:

| Tier | Component | Default Exposition | Transport & Auth Model |
|---|---|---|---|
| **1. Control Plane** | `keel-control` | `--metrics-listen 127.0.0.1:9091` (opt-in) | Loopback HTTP/1.1; non-loopback binds require `--metrics-token-file` (`0600`, `>= 16` ASCII bytes) and automatically terminate TLS via `--cert-path`/`--key-path` (`/metrics` on public `:443`/`:8443` always returns `404`). |
| **2. Edge / Router Node** | `keelscaled` | `keel debug metrics` over `0600` Unix IPC (`0` extra TCP ports) or `--metrics-listen 127.0.0.1:9092` | Local `SO_PEERCRED`-verified IPC exported via `export-node-metrics.sh` into `node_exporter` textfile collector (`:9100`), loopback HTTP/1.1, or encrypted overlay IP (`100.64.0.x:9092`) with `--metrics-token-file` + `--allow-insecure-metrics-http`. |
| **3. DERP + STUN Relay** | `keel-derper` | `--metrics-listen 127.0.0.1:9093` (default in service units) | Loopback HTTP/1.1; non-loopback binds require `--metrics-token-file` (`0600`, `>= 16` ASCII bytes) and automatically terminate TLS via `--cert-path`/`--key-path` (`/metrics` on public `:8443` always returns `404`). |

Every exported metric across all three binaries is strictly bounded and low-cardinality: **zero** hostnames, user logins, overlay IPs, or cryptographic keys are ever emitted in metric names or labels.

## Files

- `prometheus.example.yml`: Reference scrape configuration covering loopback scrapes (`127.0.0.1:9091..9093`), `node_exporter` textfile collector scrapes (`:9100`), encrypted overlay node scrapes (`100.64.0.20:9092`), and non-loopback TLS + Bearer `credentials_file` scrapes for 3-node HA `keel-control` and remote `keel-derper`.
- `keelscale-alerts.rules.yml`: Three alert groups (`keelscale_control`, `keelscale_node`, `keelscale_derper`) covering scrape target loss, `control-state.json` persistence errors, `authorized_keys` sync failures, TLS leaf certificate expiry (`< 14d` warning / `< 7d` critical), HA subnet/exit router probe failures, `SIGHUP`/mtime hot-reload errors, `keelscaled_up == 0`, stale textfile snapshots, persistent `1200 B` direct-UDP MTU blackholes, open/unauthenticated DERP relays, and DERP packet drop spikes.
- `export-node-metrics.sh`: Dependency-free POSIX `sh` script (`dash` / BusyBox `ash` / FreeBSD `sh`) that runs `keel debug metrics`, verifies `# TYPE keelscaled_up gauge` + sample completeness + trailing newline, refuses symlinked output targets or parent directories (`exit 2`), stages under `umask 077` (`.*.tmp.XXXXXX` so `node_exporter` never reads half-written snapshots), and atomically publishes `0644` `keelscale.prom` via `mv -f` (preserving the previous snapshot untouched if `keelscaled` is offline).

## Zero-Port Node Setup (`node_exporter` Textfile Collector)

Using `export-node-metrics.sh` avoids opening any TCP metrics port on edge hosts or OpenWrt routers that already run `prometheus-node-exporter-lua` / `node_exporter`:

```sh
sudo install -m 0755 packaging/prometheus/export-node-metrics.sh /usr/local/bin/export-keelscale-metrics.sh
sudo install -d -m 0755 /var/lib/node_exporter/textfile_collector

# One-shot verification
sudo /usr/local/bin/export-keelscale-metrics.sh \
  --out /var/lib/node_exporter/textfile_collector/keelscale.prom \
  --keel-bin /usr/local/bin/keel
```

### Cron (`OpenWrt` / `Alpine` / `FreeBSD` / `Linux`)

```cron
* * * * * /usr/local/bin/export-keelscale-metrics.sh >/dev/null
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

- **3-Node HA `keel-control` Standbys**: Under `scripts/keel-control-ha.sh`, standby nodes fence `keel-control` until elected leader. Either scrape only the active leader endpoint (`control.example.com:9091`) under `job_name: keel-control` or scope `KeelControlTargetDown` to require at least one up leader (`max(up{job="keel-control-remote"}) == 0`).
- **MTU Blackhole Duration (`KeelscaledPersistentMtuBlackhole`)**: `MagicSock` automatically fails over traffic to an alternate direct address family or `PeerRelay` as soon as `magicsock_mtu_blackhole_detected` increments and probes recovery every `30s..=300s`. The default `for: 15m` avoids paging on brief transient WAN PMTU blips while flagging permanent PPPoE / tunnel MTU misconfigurations.
- **CI Verification**: Run `sh scripts/test-prometheus-packaging.sh` offline after editing any rule or scrape example to validate YAML structure, zero-PII endpoints, and 100% metric-name membership against the Rust codebase.
