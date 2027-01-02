# Keelscale CLI & Fleet Operations Reference

## 1. `keelscaled` (Node Daemon)

```sh
keelscaled \
  --state-dir /var/lib/keelscale \
  --socket /var/run/keelscale/keelscaled.sock \
  --tun keel0
```

Key flags:
- `--port <0|port>`: Omitted by default (binds `41641` initially while allowing make-before-break ephemeral UDP source-port hopping on link degradation); pass `--port 0` to start on a random ephemeral port immediately, or `--port <N>` to pin a fixed port.
- `--mtu <1280..=1408>`: TUN MTU (default `1280`).
- `--userspace-networking`: Run without kernel TUN (uses lazy sharded `smoltcp`).
- `--preferred-derp <region_id>`: Pin home DERP region (`>= 900` private regions are prioritized automatically).
- `--metrics-listen <ADDR>`: Optional Prometheus `0.0.4` `/metrics` listener (non-loopback requires `--metrics-token-file` mode `0600` or `KEEL_METRICS_TOKEN` `>= 16` bytes plus `--allow-insecure-metrics-http`).

### Environment Variables

| Variable | Purpose |
|---|---|
| `KEEL_AUTHKEY` / `TS_AUTHKEY` | Auth key for `keel up` (never pass secrets in CLI args) |
| `KEEL_EXTRA_CA_PEM` | Optional PEM CA bundle (`<= 1 MiB`) additively trusted for private control/DoH servers |
| `KEEL_UNDERLAY_FIB` | FreeBSD multi-FIB underlay pinning (`SO_SETFIB`) |
| `KEEL_TUN_QUEUES` | Linux `IFF_MULTI_QUEUE` count (`1..=8`, default `clamp(cpus, 1, 4)`) |
| `KEEL_TUN_QUEUE_AFFINITY` | Linux TUN XPS steering (`xps` default, `xps+rps`, or `0`/`off`) |
| `KEEL_UDP_QUEUES` | Linux `SO_REUSEPORT` UDP socket count (`1..=8`; set `1` on shared-UID multi-tenant hosts) |
| `KEEL_NETSTACK_SHARDS` | Userspace `smoltcp + ts_forwarder` shard count (`1..=8`, lazy) |
| `KEEL_OPENWRT_WAN_RPS` | OpenWrt `procd` PPPoE WAN RPS alignment (`1` default, `0`/`off`) |
| `KEEL_DISABLE_TUN_OFFLOAD` | Set `1` to disable Linux `IFF_VNET_HDR` TUN GSO/GRO offload |
| `KEEL_DISABLE_MULTIQUEUE_INLINE_RX` | Set `1` to fall back from inline multi-queue RX to staged channel pipeline |
| `KEEL_INLINE_SINGLE_QUEUE` | Set `1` to opt single-queue TUN into inline TX/RX execution |

---

## 2. `keel` (Control CLI)

```sh
KEEL_AUTHKEY="<auth-key>" keel up \
  --login-server https://hs.example.com \
  --hostname <node-name> \
  --accept-routes \
  --snat-subnet-routes=false \
  --advertise-routes 192.168.10.0/24

keel set [--hostname <name>] [--advertise-tags <tags|none>] [--advertise-routes <cidrs|none>] \
  [--accept-routes[=true|false]] [--accept-dns[=true|false]] [--snat-subnet-routes[=true|false]] \
  [--advertise-exit-node[=true|false]] [--exit-node <peer|auto|none>] \
  [--exit-node-allow-lan-access[=true|false]] [--exit-node-allow-host-lan[=true|false]] \
  [--relay-server-port <ports|none>] [--relay-server-static-endpoints <ip:port,...|none>] \
  [--allow-private-relay-addrs[=true|false]] [--path-policy <auto|direct-first|relay-preferred|relay-only>] \
  [--relay-cost <permille|auto>] [--port-hop-interval <0|30..31536000>] \
  [--preferred-derp <id|auto|none|0>] [--shields-up[=true|false]] \
  [--udp-fec <off|auto|on>] [--route-policy <path|"">]

keel down
keel status [--json]
keel path [--probe] [--json] <peer-or-ip>
keel ping [--direct-only] <target> [-c|--count 4] [--timeout 3]
keel netcheck [--json] [--cached]
keel ip [-4|--ipv4] [-6|--ipv6] [-1|--one] [--json] [peer]
keel whois [--json] <ip[:port]>
keel route status [--json]
keel route test [--host <domain>] [--dst <ip>] [--device <ip>] [--port <port>] [--proto <tcp|udp>] [--hour <0..23>] [--cn[=true|false]] [--policy <path>] [--json]
keel debug drops [--json] [--clear]
keel debug metrics
keel debug port-hop [--json]
keel migrate-state --from /etc/tailscale/tailscaled.state --to /etc/keelscale [--hostname <name>] [--force]
keel cleanup-net [--tun keel0]
keel version
```

---

## 3. `keel-derper` (Embedded DERP v2 + STUN Relay)

```sh
sudo keel-derper \
  --listen [::]:8443 \
  --stun-listen [::]:3478 \
  --cert-path /etc/derper/certs/derp.example.com.crt \
  --key-path /etc/derper/certs/derp.example.com.key \
  --server-key-path /etc/derper/derper.key \
  --authorized-keys-file /etc/derper/authorized_keys \
  --metrics-listen 127.0.0.1:9093
# Reload TLS cert/key and allowlist via SIGHUP (also polled every 30s)
sudo kill -HUP "$(pidof keel-derper)"
```

Always configure `--authorized-keys-file` (`nodekey:<hex>`) and/or `--verify-socket` for private relays; symlinks are rejected on cert/key paths.

---

## 4. `keel-control` (Zero-DB Declarative TS2021 Control Plane)

```sh
# Export existing Headscale deployment with zero node re-authentication
headscale nodes list -o json | keel-control export-headscale \
  --nodes-json - --policy /etc/headscale/policy.hujson --derp-file /etc/headscale/derp.yaml \
  --domain ts.example.net --out /etc/keelscale/tailnet.hujson

# Validate manifest syntax, ACLs, grants & embedded BartFilter tests offline
keel-control check --manifest /etc/keelscale/tailnet.hujson

# Serve TS2021 Noise_IK + HTTP/2 control plane
sudo keel-control \
  --manifest /etc/keelscale/tailnet.hujson --listen [::]:8443 \
  --cert-path /etc/keelscale/certs/control.example.net.crt \
  --key-path /etc/keelscale/certs/control.example.net.key \
  --noise-key-path /var/lib/keelscale/control-noise.key \
  --state-file /var/lib/keelscale/control-state.json \
  --authorized-keys-out /etc/derper/authorized_keys \
  --derper-pid-file /run/keel-derper.pid \
  --metrics-listen 127.0.0.1:9091

# Manifest administration subcommands (atomic rewrite, SHA-256 preauth keys)
keel-control users list|create <user> --manifest /etc/keelscale/tailnet.hujson
keel-control preauthkeys create|list --manifest /etc/keelscale/tailnet.hujson
keel-control nodes list|delete|approve-routes --manifest /etc/keelscale/tailnet.hujson
keel-control policy set -f /etc/keelscale/policy.hujson --manifest /etc/keelscale/tailnet.hujson
keel-control status|health --manifest /etc/keelscale/tailnet.hujson
```

### 3-Node Quorum HA (`scripts/keel-control-ha.sh`)
Runs a dependency-free POSIX-sh majority-vote supervisor (`2/3` quorum, `30s` lease, `10s` quorum self-fencing, `10s` atomic SHA-256 state replication, Cloudflare A-record failover). See [scripts/keel-control-ha.env.example](../scripts/keel-control-ha.env.example) and service units under `scripts/init/` and `packaging/freebsd/keel_control_ha`. Offline tests: `sh scripts/test-keel-control-ha.sh` and `sh scripts/test-deploy-fleet-control.sh`.

---

## 5. Fleet Operations Scripts (`scripts/`)

Copy [scripts/fleet.env.example](../scripts/fleet.env.example) to an external `0600` file (point `KEEL_FLEET_ENV` at it, keeping secrets out of the repo) and install leak guards with `sh scripts/pre-commit-privacy.sh --install-hook`.

| Script | Purpose |
|---|---|
| `scripts/tailnet-smoke.sh` | Multi-host health gate (`--quick`, `--control-only`, `--verbose`): 3-tier Prometheus `/metrics`, HA quorum, DERP/STUN, TLS expiry, ping, RSS/FD/UDP-drop & split-DNS audit |
| `scripts/deploy-fleet.sh` | Staged SHA-256-verified rollout (`--stage control\|canary\|vps\|routers\|derp\|all`) with HA leader-last upgrades and detached watchdog auto-rollback |
| `scripts/onboard-node.sh` | Single-command provisioning across `systemd`, OpenRC, OpenWrt `.apk`, and FreeBSD `rc.d` |
| `scripts/sync-derp-keys.sh` | HA-aware `keel-control` -> remote `keel-derper` `authorized_keys` sync |
| `scripts/keel-control-backup.sh` | Off-host SHA-256-verified manifest, Noise key, and control-state backup |
| `scripts/keelscale-switch.sh` | Coexistence switch and rollback helper with Go `tailscaled` |
| `scripts/pre-commit-privacy.sh` | Pre-commit / commit-msg secret and private-identifier leak guard |
