#!/bin/sh
# Offline end-to-end test: one real Headscale (control plane + embedded STUN) and two real
# `keelscaled` nodes in KERNEL TUN MODE, each in its own container on a private network.
# Nothing in the test depends on the internet.
#
# What it proves, with the real binary and a real control plane (not mocks):
#   1. registration over the control protocol with a pre-auth key
#   2. netmap distribution: each node learns about the other
#   3. STUN against the control plane's embedded STUN server
#   4. disco establishes a direct path in both directions (`keel ping`)
#   5. host networking: keel0 carries the node's /32, policy rule 5265 -> table 5280, and a
#      table-5280 route to the peer -- the same layout used in Linux/router deployments
#   6. the full data plane: real kernel ICMP from A's kernel through keel0, WireGuard, B's keel0 and
#      B's kernel, in both directions -- first as a COLD START with no DERP and a passive peer: only
#      A has pinged B, B has never pinged A, yet B must answer A's WireGuard handshake directly
#      (regression test for the passive-handshake bug fixed by `probe_after_handshake_response`)
#   7. self-healing: deliberately deleting the address, the table-5280 route, rule 5265, or setting
#      keel0 down is repaired by the running daemon (no restart) within SELF_HEAL_BUDGET_MS, and
#      the data plane still works afterwards
#   8. DERP relay + lifecycle: `keel down` -> blackhole peer-to-peer UDP -> pinned-TLS DERP
#      (`certname: "sha256-raw:..."`) -> `keel up` without an auth key -> bidirectional kernel ICMP
#      over `relay "e2e"` -> delete blackhole -> auto-upgrade back to `direct`
#   9. key rotation: `keel up --force-reauth` without auth key fails closed, then `--force-reauth`
#      with `KEEL_AUTHKEY` rotates the Headscale `node_key` cleanly and restores kernel ICMP
#  10. MagicDNS & `/etc/resolv.conf`: refuses off-tailnet lookup with `--accept-dns=false`,
#      resolves UDP/TCP A/AAAA/PTR over `100.100.100.100:53`, routes FQDN + search-domain ICMP,
#      and restores `/etc/resolv.conf` byte-for-byte on `--accept-dns=false`
#  11. live ACL reload: `headscale policy set` narrows allowed ports to `tcp:18080`, blocking ICMP
#      and `tcp:18081` while incrementing `acl_drops` on `e2e-b` and capturing `keel debug drops`
#      ring-buffer records before draining with `--clear`, then live-restores open policy
#  12. NoSNAT subnet router: `e2e-b` advertises `10.99.0.0/24` (`--snat-subnet-routes=false`),
#      `e2e-a` ignores it until `--accept-routes=true`, and LAN target sees client tailnet IP `$A_IP`
#  13. CLI & OpenWrt split-DNS: verifies `keel ip`, `keel whois` (self, peer, and routed-LAN error),
#      and `keel set --accept-dns=true|false` driving OpenWrt `dnsmasq` `--conf-dir` drop-ins
#      (`server=`, `rebind-domain-ok=`, `rev-server=`) without touching `/etc/resolv.conf`
#  14. Exit node, LAN bypass & PeerAPI DoH (`:53880`): `e2e-b` advertises as an exit node with an
#      isolated DNS upstream (`10.99.0.10 -> 198.51.100.42`); `e2e-a` activates `--exit-node=e2e-b
#      --exit-node-allow-lan-access=false`, verifying `0.0.0.0/1`+`128.0.0.0/1` in table 5280,
#      rule 5260 absence & LAN isolation (`172.28.0.6:18084` blocked), IPv6 fail-closed guard,
#      PeerAPI DoH `:53880` anti-leak DNS delegation (resolving `198.51.100.42`, never local LAN
#      `203.0.113.99`), WAN egress src=`$B_LAN_IP`, live `--exit-node-allow-lan-access=true` toggling,
#      and clean `--exit-node=none` teardown
#  15. Encrypted DoH upstream (`https://doh.upstream.test:8453/dns-query`): Headscale pushes a
#      split-DNS DoH route (`doh-split.test`); `e2e-a` bootstraps `doh.upstream.test -> $DERP_IP`
#      over `SO_MARK`ed host DNS (no recursive `100.100.100.100` loop), verifies TLS against
#      `KEEL_EXTRA_CA_PEM`, resolves UDP/TCP A for `svc.doh-split.test -> 198.51.100.84`, and fails
#      soft to `SERVFAIL` when the `:8453` DoH responder stops
#  16. HA subnet router `PingRequest` probing & silent-hang failover: both `e2e-a` and `e2e-b`
#      advertise and get approved for `10.98.0.0/24`; Headscale's `HAHealthProber` (`2s` interval,
#      `1s` timeout) probes both via URL-only `MapResponse.PingRequest` (`HEAD /machine/ping-response?id=...`)
#      with zero timeouts, and freezing the elected primary via `docker pause` (no TCP FIN) triggers
#      automatic failover of `Serving (Primary)` to the healthy standby `keelscaled` router
#  17. Built-in Geneve UDP Peer Relay (`0x08`->`0x09`->`0x07` + `0x04`..`0x06`), smart path scoring,
#      and `--exit-node=auto` quality-aware selection & failover
#  18. Standalone Zero-Database Declarative TS2021 Control Plane (`keel-control export-headscale`,
#      `keel-control check`, `keel-control`): zero-reauth live cutover with `e2e-hs` stopped,
#      `Noise_IK` + HTTP/2 `zstd` netmap streaming, and `SIGHUP` GitOps live ACL reload & fail-closed
#      invalid-reload retention
#
# Requirements: Docker, and containers allowed NET_ADMIN + /dev/net/tun.
# Usage: KEELSCALED_BIN=/path/to/keelscaled [KEEL_CONTROL_BIN=/path/to/keel-control] scripts/e2e/run.sh
#   KEELSCALED_BIN    a Linux keelscaled built with `KEELSCALE_ALLOW_INSECURE_BUILD=1` and
#                     `--features e2e-insecure` (REQUIRED; only relaxes control-plane HTTP
#                     keyfetch; DERP uses real `sha256-raw:` cert pinning).
#   KEEL_CONTROL_BIN  a Linux `keel-control` binary (defaults to `<dirname(KEELSCALED_BIN)>/keel-control`).
#   E2E_KEEP=1        leave the containers running for debugging.
set -eu

HERE=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
BIN="${KEELSCALED_BIN:-}"
[ -n "$BIN" ] && [ -f "$BIN" ] || { echo "KEELSCALED_BIN must point to a keelscaled built with KEELSCALE_ALLOW_INSECURE_BUILD=1 --features e2e-insecure" >&2; exit 2; }
BIN=$(CDPATH='' cd -- "$(dirname -- "$BIN")" && pwd)/$(basename -- "$BIN")
CTL_BIN="${KEEL_CONTROL_BIN:-$(dirname -- "$BIN")/keel-control}"
[ -n "$CTL_BIN" ] && [ -f "$CTL_BIN" ] || { echo "KEEL_CONTROL_BIN must point to a Linux keel-control binary (checked: $CTL_BIN)" >&2; exit 2; }
CTL_BIN=$(CDPATH='' cd -- "$(dirname -- "$CTL_BIN")" && pwd)/$(basename -- "$CTL_BIN")

HS_IMAGE="${HS_IMAGE:-ghcr.io/juanfont/headscale:v0.29.6}"
NODE_IMAGE="${NODE_IMAGE:-keel-e2e-node:local}"
SELF_HEAL_BUDGET_MS="${SELF_HEAL_BUDGET_MS:-2000}"
NET=e2e-net
SUBNET=172.28.0.0/24
HS_IP=172.28.0.2
DERP_IP=172.28.0.6
CTL="http://$HS_IP:8080"
LAN_NET=e2e-lan-net
LAN_SUBNET=10.99.0.0/24
B_LAN_IP=10.99.0.2
LAN_TARGET_IP=10.99.0.10
TUN=keel0
NAMES="e2e-rogue e2e-derp e2e-lan e2e-hs e2e-a e2e-b"
DATA_VOL=e2e-hs-data
FAIL=0

say() { printf '[e2e] %s\n' "$*"; }
bad() { echo "[e2e] FAIL: $*" >&2; FAIL=1; }

cleanup() {
  rc=$?
  if [ "$rc" -ne 0 ] || [ "$FAIL" -ne 0 ]; then
    echo "================ diagnostics (failure) ================" >&2
    for c in $NAMES; do
      if ! docker inspect "$c" >/dev/null 2>&1; then
        echo "----- $c: never started (an earlier step failed first) -----" >&2
        continue
      fi
      echo "----- $c (last 40 log lines) -----" >&2
      docker logs --tail 40 "$c" 2>&1 | sed -E 's/([Aa][Uu][Tt][Hh][Kk][Ee][Yy]|[Nn][Oo][Dd][Ee][Kk][Ee][Yy]|[Pp][Rr][Ii][Vv][Kk][Ee][Yy]|[Kk][Ee][Yy])["'"'"'=: ]+[A-Za-z0-9_+/=:-]{16,}/\1=<redacted>/g' >&2 || true
      if [ "$c" = "e2e-derp" ]; then
        docker exec e2e-derp sh -c 'tail -n 40 /var/log/keel-control.log 2>/dev/null || true' >&2 || true
      fi
    done
  fi
  if [ "${E2E_KEEP:-0}" != "1" ]; then
    docker unpause e2e-a e2e-b >/dev/null 2>&1 || true
    # shellcheck disable=SC2086
    docker rm -f $NAMES >/dev/null 2>&1 || true
    docker network rm "$NET" "$LAN_NET" >/dev/null 2>&1 || true
    docker volume rm "$DATA_VOL" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' HUP TERM

# Poll `cmd` until it succeeds or the deadline passes. $1=label $2=seconds, rest=command.
wait_for() {
  label=$1; secs=$2; shift 2
  i=0
  while [ "$i" -lt "$secs" ]; do
    if "$@" >/dev/null 2>&1; then say "ok: $label (${i}s)"; return 0; fi
    sleep 1; i=$((i + 1))
  done
  bad "timeout after ${secs}s: $label"
  return 1
}

# ---- start from a clean slate -------------------------------------------------------------
if [ "$NODE_IMAGE" = "keel-e2e-node:local" ]; then
  say "building node image ($NODE_IMAGE)"
  docker build -q -t "$NODE_IMAGE" -f "$HERE/node.Dockerfile" "$HERE" >/dev/null \
    || { sleep 3; docker build -q -t "$NODE_IMAGE" -f "$HERE/node.Dockerfile" "$HERE" >/dev/null; } \
    || { sleep 3; docker build -q --build-arg BASE_IMAGE=public.ecr.aws/ubuntu/ubuntu:24.04 -t "$NODE_IMAGE" -f "$HERE/node.Dockerfile" "$HERE" >/dev/null; }
fi
# shellcheck disable=SC2086
docker rm -f $NAMES >/dev/null 2>&1 || true
docker network rm "$NET" "$LAN_NET" >/dev/null 2>&1 || true
docker volume rm "$DATA_VOL" >/dev/null 2>&1 || true
docker network create --subnet "$SUBNET" "$NET" >/dev/null
docker network create --subnet "$LAN_SUBNET" "$LAN_NET" >/dev/null
docker volume create "$DATA_VOL" >/dev/null
docker run --rm -v "$DATA_VOL":/var/lib/headscale "$NODE_IMAGE" sh -eu -c '
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
    -subj /CN=derp.e2e.test \
    -keyout /var/lib/headscale/derp.key -out /var/lib/headscale/derp.crt >/dev/null 2>&1
  chmod 0600 /var/lib/headscale/derp.key
  pin=$(openssl x509 -in /var/lib/headscale/derp.crt -outform DER | sha256sum | cut -d" " -f1)
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
    -subj /CN=E2E-DoH-CA \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -keyout /var/lib/headscale/doh-ca.key -out /var/lib/headscale/doh-ca.crt >/dev/null 2>&1
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -subj /CN=doh.upstream.test \
    -keyout /var/lib/headscale/doh.key -out /var/lib/headscale/doh.csr >/dev/null 2>&1
  printf "%s\n" \
    "basicConstraints=critical,CA:FALSE" \
    "keyUsage=critical,digitalSignature" \
    "extendedKeyUsage=serverAuth" \
    "subjectAltName=DNS:doh.upstream.test,IP:172.28.0.6" > /var/lib/headscale/doh.ext
  openssl x509 -req -in /var/lib/headscale/doh.csr \
    -CA /var/lib/headscale/doh-ca.crt -CAkey /var/lib/headscale/doh-ca.key -CAcreateserial \
    -days 1 -extfile /var/lib/headscale/doh.ext -out /var/lib/headscale/doh.crt >/dev/null 2>&1
  chmod 0600 /var/lib/headscale/doh-ca.key /var/lib/headscale/doh.key
  chmod 0644 /var/lib/headscale/doh-ca.crt /var/lib/headscale/doh.crt
  cat > /var/lib/headscale/derp.yaml <<EOF
regions:
  999:
    regionid: 999
    regioncode: e2e
    regionname: E2E Keelscale DERP
    nodes:
      - name: 999a
        regionid: 999
        hostname: derp.e2e.test
        ipv4: 172.28.0.6
        ipv6: none
        stunport: 3478
        stunonly: false
        derpport: 8443
        certname: "sha256-raw:$pin"
EOF
'

# ---- control plane --------------------------------------------------------------------------
say "starting Headscale ($HS_IMAGE)"
docker run -d --name e2e-hs --network "$NET" --ip "$HS_IP" \
  -v "$HERE/headscale-config.yaml":/etc/headscale/config.yaml:ro \
  -v "$HERE/policy.hujson":/etc/headscale/policy.hujson:ro \
  -v "$DATA_VOL":/var/lib/headscale \
  "$HS_IMAGE" serve >/dev/null

wait_for "headscale answers /health" 60 \
  docker run --rm --network "$NET" "$NODE_IMAGE" curl -sf "http://$HS_IP:8080/health"

docker exec e2e-hs headscale --force policy set -f /etc/headscale/policy.hujson >/dev/null
docker exec e2e-hs headscale users create e2e >/dev/null
# The key goes into a shell variable only: it is never written to disk or printed.
KEY=$(docker exec e2e-hs headscale preauthkeys create -u 1 --reusable --expiration 1h -o json \
  | python3 -c 'import sys,json; d=json.load(sys.stdin); print(d["key"] if isinstance(d,dict) else d)')
[ "${#KEY}" -ge 20 ] || { echo "could not create a pre-auth key" >&2; exit 1; }

# ---- pure-Rust DERP/STUN node (STUN :3478 active for Steps 1-7; public :8443 enabled in Step 8) ----
say "starting e2e-derp ($DERP_IP, keelscaled + derper verifier)"
docker run -d --name e2e-derp --network "$NET" --ip "$DERP_IP" \
  -v "$BIN":/usr/local/bin/keelscaled:ro \
  -v "$CTL_BIN":/usr/local/bin/keel-control:ro \
  -v "$DATA_VOL":/var/lib/headscale:ro "$NODE_IMAGE" \
  /usr/local/bin/keelscaled --state-dir /var/lib/keelscale \
    --socket /var/run/keelscale/keelscaled.sock --tun disabled --userspace-networking --port 41642 \
    --log-level debug >/dev/null
docker exec e2e-derp ln -sf /usr/local/bin/keelscaled /usr/local/bin/keel
docker cp "$HERE/../control/derp-recv-authorized-keys" e2e-derp:/usr/local/sbin/derp-recv-authorized-keys
docker exec e2e-derp sh -eu -c 'chown 0:0 /usr/local/sbin/derp-recv-authorized-keys && chmod 0755 /usr/local/sbin/derp-recv-authorized-keys'
wait_for "e2e-derp daemon socket" 30 docker exec e2e-derp test -S /var/run/keelscale/keelscaled.sock
docker exec -e KEEL_AUTHKEY="$KEY" e2e-derp keel up --login-server "$CTL" --hostname e2e-derp >/dev/null
derp_running() { docker exec e2e-derp keel status 2>/dev/null | grep -q "BackendState: Running | TUN: userspace"; }
wait_for "e2e-derp verifier node Running" 30 derp_running
sync_derp_authkeys() {
  docker exec e2e-hs headscale nodes list -o json \
    | python3 -c 'import sys,json; [print(n["node_key"].strip().lower()) for n in json.load(sys.stdin) if n.get("node_key")]' \
    | docker exec -i e2e-derp /usr/local/sbin/derp-recv-authorized-keys /var/lib/keelscale/derp-authorized.keys none keel-derper >/dev/null
  if docker exec e2e-derp test -f /var/run/keelscale/derper.pid; then
    docker exec e2e-derp sh -c 'kill -HUP "$(cat /var/run/keelscale/derper.pid)" 2>/dev/null || true'
  fi
}
sync_derp_authkeys
docker exec e2e-derp sh -eu -c '
  cp /var/lib/headscale/derp.crt /var/lib/keelscale/derp.crt
  cp /var/lib/headscale/derp.key /var/lib/keelscale/derp.key
  chmod 0600 /var/lib/keelscale/derp.key
  keelscaled derper \
    --listen 127.0.0.1:8443 \
    --stun-listen 0.0.0.0:3478 \
    --cert-path /var/lib/keelscale/derp.crt \
    --key-path /var/lib/keelscale/derp.key \
    --server-key-path /var/lib/keelscale/derper.key \
    --verify-socket /var/run/keelscale/keelscaled.sock \
    --authorized-keys-file /var/lib/keelscale/derp-authorized.keys \
    --log-level debug > /var/log/keel-derper.log 2>&1 &
  echo $! > /var/run/keelscale/derper.pid
'

# ---- nodes (kernel TUN mode, matching Linux/router deployments) -------------------------------
start_node() {
  name=$1; ip=$2
  say "starting $name ($ip, TUN $TUN)"
  docker run -d --name "$name" --network "$NET" --ip "$ip" \
    --cap-add NET_ADMIN --device /dev/net/tun \
    --sysctl net.ipv4.ip_forward=1 \
    -e KEEL_EXTRA_CA_PEM=/var/lib/headscale/doh-ca.crt \
    -v "$DATA_VOL":/var/lib/headscale:ro \
    -v "$BIN":/usr/local/bin/keelscaled:ro "$NODE_IMAGE" \
    /usr/local/bin/keelscaled --state-dir /var/lib/keelscale \
      --socket /var/run/keelscale/keelscaled.sock --tun "$TUN" --port 41641 \
      --log-level debug >/dev/null
  docker exec "$name" ln -sf /usr/local/bin/keelscaled /usr/local/bin/keel
  wait_for "$name daemon socket" 30 docker exec "$name" test -S /var/run/keelscale/keelscaled.sock
  # `keel up` reads the auth key from the environment (never argv).
  docker exec -e KEEL_AUTHKEY="$KEY" "$name" keel up --login-server "$CTL" --hostname "$name" >/dev/null
}
start_node e2e-a 172.28.0.10
start_node e2e-b 172.28.0.11

# ---- control-plane assertions ---------------------------------------------------------------
node_running() { docker exec "$1" keel status 2>/dev/null | grep -q "BackendState: Running | TUN: $TUN"; }
wait_for "e2e-a registered and Running in TUN mode" 30 node_running e2e-a
wait_for "e2e-b registered and Running in TUN mode" 30 node_running e2e-b

# The status table shows the MagicDNS name (`e2e-b.e2e.test`), so allow a domain suffix.
sees_peer() { docker exec "$1" keel status 2>/dev/null | grep -qE "$2(\\.[A-Za-z0-9.-]+)?[[:space:]]+online"; }
wait_for "e2e-a sees e2e-b online" 30 sees_peer e2e-a e2e-b
wait_for "e2e-b sees e2e-a online" 30 sees_peer e2e-b e2e-a

has_reflexive() { docker exec "$1" keel status 2>/dev/null | grep -q 'ReflexiveAddrs:'; }
wait_for "e2e-a learned a reflexive address (STUN)" 30 has_reflexive e2e-a
wait_for "e2e-b learned a reflexive address (STUN)" 30 has_reflexive e2e-b
# Wait for e2e-b's 5s endpoint advertiser to publish and propagate to e2e-a so `keel ping` hits
# disco on its first attempt rather than falling back to kernel ICMP (which would start a WireGuard
# handshake before the passive-peer precondition check).
b_advertised() { docker logs e2e-b 2>&1 | grep -q 'advertising endpoints to control'; }
wait_for "e2e-b advertised endpoints to control" 15 b_advertised
sleep 2

A_IP=$(docker exec e2e-a keel status | sed -n 's/.*Self: [^[]*\[\([0-9.]*\),.*/\1/p')
B_IP=$(docker exec e2e-b keel status | sed -n 's/.*Self: [^[]*\[\([0-9.]*\),.*/\1/p')
[ -n "$A_IP" ] && [ -n "$B_IP" ] || { bad "could not read tailnet addresses"; exit 1; }
say "tailnet addresses: a=$A_IP b=$B_IP"

# Cold start with a passive peer and no DERP: only A pings B. B learns A's address from that ping
# but has never pinged A, so B holds no trusted direct path to it.
disco_ok() { docker exec "$1" keel ping "$2" -c 1 --timeout 5 2>&1 | grep -q '(disco)'; }
wait_for "disco a -> b over a direct path" 60 disco_ok e2e-a "$B_IP"
B_PATH_TO_A=$(docker exec e2e-b keel status 2>/dev/null | grep -E "^${A_IP}[[:space:]]" || true)
case "$B_PATH_TO_A" in
  *direct*) bad "precondition: e2e-b already has a direct path to e2e-a, so the passive cold start is not being tested ($B_PATH_TO_A)" ;;
  *) say "ok: precondition: e2e-b holds no direct path to e2e-a yet (passive peer)" ;;
esac

# ---- data plane, cold start: B must answer A's handshake directly (no DERP to fall back on) ---
icmp_ok() { docker exec "$1" ping -c 1 -W 1 "$2"; }
wait_for "kernel ICMP a -> b, cold start, passive b, no DERP" 30 icmp_ok e2e-a "$B_IP"

# Disco the other way too, so the remaining checks run on a fully established mesh.
wait_for "disco b -> a over a direct path" 60 disco_ok e2e-b "$A_IP"

# ---- host networking ------------------------------------------------------------------------
has_self_addr() { docker exec "$1" ip -4 addr show dev "$TUN" | grep -q "inet $2/32"; }
has_rule()      { docker exec "$1" ip -4 rule show | grep -qE '^5265:[[:space:]]+from all lookup 5280'; }
has_peer_route(){ docker exec "$1" ip -4 route show table 5280 | grep -qE "^$2 dev $TUN( |\$)"; }
link_up()       { docker exec "$1" ip link show "$TUN" | grep -qE '<[^>]*,UP[,>]'; }
wait_for "e2e-a $TUN carries $A_IP/32"           15 has_self_addr  e2e-a "$A_IP"
wait_for "e2e-a rule 5265 -> table 5280"         15 has_rule       e2e-a
wait_for "e2e-a table 5280 route to $B_IP"       15 has_peer_route e2e-a "$B_IP"
wait_for "e2e-b table 5280 route to $A_IP"       15 has_peer_route e2e-b "$A_IP"

# ---- data plane: real kernel ICMP through the TUN device -----------------------------------
wait_for "kernel ICMP b -> a through $TUN + WireGuard" 30 icmp_ok e2e-b "$A_IP"

# ---- self-healing ---------------------------------------------------------------------------
# keelscaled is the container's PID 1 and the container has no restart policy, so "same pid" says
# nothing; a restart would show up as a changed start time or a non-zero restart count instead.
started() { docker inspect -f '{{.State.StartedAt}} restarts={{.RestartCount}} running={{.State.Running}}' e2e-a; }
STARTED_BEFORE=$(started)

# Break one piece of host state inside e2e-a, then measure *inside the container* (20 ms polling,
# so docker-exec latency is not counted) how long the running daemon takes to repair it.
# $1=label  $2=breaking command  $3=check command that succeeds once repaired (both run in e2e-a)
self_heal() {
  label=$1; breakit=$2; check=$3
  ms=$(docker exec e2e-a bash -c '
    '"$breakit"' || exit 3
    # The check must fail right after breaking, or it is not observing the breakage at all.
    if '"$check"' >/dev/null 2>&1; then echo not-broken; exit 0; fi
    t0=$(date +%s%N)
    for _ in $(seq 1 500); do
      if '"$check"' >/dev/null 2>&1; then echo $(( ($(date +%s%N) - t0) / 1000000 )); exit 0; fi
      sleep 0.02
    done
    echo timeout') || { bad "self-heal $label: could not break state (exit $?)"; return 1; }
  case "$ms" in
    timeout) bad "self-heal $label: not repaired within 10 s" ;;
    not-broken) bad "self-heal $label: the check still passed right after breaking (it does not observe this state)" ;;
    *[!0-9]*|"") bad "self-heal $label: unexpected measurement '$ms'" ;;
    *) if [ "$ms" -le "$SELF_HEAL_BUDGET_MS" ]; then say "ok: self-heal $label (${ms} ms)";
       else bad "self-heal $label took ${ms} ms > ${SELF_HEAL_BUDGET_MS} ms"; fi ;;
  esac
}
self_heal "address deleted" \
  "ip addr del $A_IP/32 dev $TUN" \
  "ip -4 addr show dev $TUN | grep -q 'inet $A_IP/32'"
sleep 1
self_heal "table-5280 route deleted" \
  "ip route del $B_IP dev $TUN table 5280" \
  "ip -4 route show table 5280 | grep -qE '^$B_IP dev $TUN( |\$)'"
sleep 1
self_heal "rule 5265 deleted" \
  "ip -4 rule del pref 5265" \
  "ip -4 rule show | grep -qE '^5265:[[:space:]]+from all lookup 5280'"
sleep 1
self_heal "$TUN set down" \
  "ip link set $TUN down" \
  "ip link show $TUN | grep -qE '<[^>]*,UP[,>]'"

STARTED_AFTER=$(started)
case "$STARTED_AFTER" in
  *running=true*) ;;
  *) bad "e2e-a daemon is no longer running after the self-heal tests ($STARTED_AFTER)" ;;
esac
if [ "$STARTED_BEFORE" = "$STARTED_AFTER" ]; then
  say "ok: daemon repaired everything without restarting ($STARTED_AFTER)"
else
  bad "daemon restarted instead of self-healing ($STARTED_BEFORE -> $STARTED_AFTER)"
fi
wait_for "kernel ICMP a -> b still works after self-heal" 15 icmp_ok e2e-a "$B_IP"

# ---- Step 8: keel down/up + pinned-TLS DERP relay + auto direct upgrade -------------------
node_stopped() { docker exec "$1" keel status 2>/dev/null | grep -q 'BackendState: Stopped'; }
no_tun() { ! docker exec "$1" ip link show "$TUN" >/dev/null 2>&1; }

docker exec e2e-a keel down >/dev/null
docker exec e2e-b keel down >/dev/null
wait_for "e2e-a Stopped after keel down" 15 node_stopped e2e-a
wait_for "e2e-b Stopped after keel down" 15 node_stopped e2e-b
wait_for "e2e-a $TUN removed after keel down" 15 no_tun e2e-a
wait_for "e2e-b $TUN removed after keel down" 15 no_tun e2e-b

# Block direct peer-to-peer UDP before starting e2e-derp-tls or bringing nodes back up.
docker exec e2e-a ip route replace blackhole 172.28.0.11/32
docker exec e2e-b ip route replace blackhole 172.28.0.10/32

say "enabling pure-Rust keelscaled derper TLS/DERP listener (0.0.0.0:8443, --verify-socket + --authorized-keys-file)"
sync_derp_authkeys
docker exec e2e-derp sh -eu -c '
  if [ -f /var/run/keelscale/derper.pid ]; then
    old_pid=$(cat /var/run/keelscale/derper.pid)
    kill "$old_pid" 2>/dev/null || true
    for _ in $(seq 1 50); do
      st=$(ps -o stat= -p "$old_pid" 2>/dev/null || true)
      case "$st" in
        ""|Z*) break ;;
      esac
      sleep 0.05
    done
  fi
  keelscaled derper \
    --listen 0.0.0.0:8443 \
    --stun-listen 0.0.0.0:3478 \
    --cert-path /var/lib/keelscale/derp.crt \
    --key-path /var/lib/keelscale/derp.key \
    --server-key-path /var/lib/keelscale/derper.key \
    --verify-socket /var/run/keelscale/keelscaled.sock \
    --authorized-keys-file /var/lib/keelscale/derp-authorized.keys \
    --log-level debug > /var/log/keel-derper.log 2>&1 &
  echo $! > /var/run/keelscale/derper.pid
'
wait_for "pure-Rust DERP :8443 answers /derp/latency-check" 15 \
  docker run --rm --network "$NET" "$NODE_IMAGE" curl -ksf "https://$DERP_IP:8443/derp/latency-check"
docker run --rm --network "$NET" "$NODE_IMAGE" curl -ksf "https://$DERP_IP:8443/" | grep -q '<h1>DERP</h1>'
docker run --rm --network "$NET" "$NODE_IMAGE" curl -ksf "https://$DERP_IP:8443/robots.txt" | grep -q 'Disallow: /'
docker run --rm --network "$NET" "$NODE_IMAGE" curl -ksf -o /dev/null -w '%{http_code}' "https://$DERP_IP:8443/generate_204" | grep -qx '204'

# Persisted-state `keel up` (no KEEL_AUTHKEY).
docker exec e2e-a keel up >/dev/null
docker exec e2e-b keel up >/dev/null
wait_for "e2e-a re-up Running" 30 node_running e2e-a
wait_for "e2e-b re-up Running" 30 node_running e2e-b

docker exec e2e-derp keel netcheck >/dev/null 2>&1 || true
docker exec e2e-a keel netcheck >/dev/null 2>&1 || true
docker exec e2e-b keel netcheck >/dev/null 2>&1 || true
has_derp_999() { docker exec "$1" keel status 2>/dev/null | grep -q 'PreferredDERP: 999'; }
wait_for "e2e-derp selected pinned-TLS PreferredDERP 999" 30 has_derp_999 e2e-derp
wait_for "e2e-a selected pinned-TLS PreferredDERP 999" 30 has_derp_999 e2e-a
wait_for "e2e-b selected pinned-TLS PreferredDERP 999" 30 has_derp_999 e2e-b

wait_for "kernel ICMP a -> b over DERP relay (direct blackholed)" 30 icmp_ok e2e-a "$B_IP"
wait_for "kernel ICMP b -> a over DERP relay (direct blackholed)" 30 icmp_ok e2e-b "$A_IP"
A_PATH_TO_B=$(docker exec e2e-a keel status 2>/dev/null | grep -E "^${B_IP}[[:space:]]" || true)
case "$A_PATH_TO_B" in
  *relay*)
    case "$A_PATH_TO_B" in
      *direct*) bad "e2e-a -> e2e-b used direct instead of DERP relay while blackholed ($A_PATH_TO_B)" ;;
      *) say "ok: e2e-a -> e2e-b traffic uses DERP relay ($A_PATH_TO_B)" ;;
    esac ;;
  *) bad "e2e-a -> e2e-b status does not show DERP relay ($A_PATH_TO_B)" ;;
esac

# Verify live SIGHUP certificate reload without restarting keelscaled derper.
DERPER_PID_BEFORE=$(docker exec e2e-derp cat /var/run/keelscale/derper.pid)
ORIG_FP=$(docker exec e2e-derp sh -c 'openssl x509 -in /var/lib/keelscale/derp.crt -noout -fingerprint -sha256 | cut -d= -f2')
docker exec e2e-derp sh -eu -c '
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
    -subj /CN=rotated.derp.e2e.test \
    -keyout /var/lib/keelscale/derp.key.new -out /var/lib/keelscale/derp.crt.new >/dev/null 2>&1
  chmod 0600 /var/lib/keelscale/derp.key.new
  mv /var/lib/keelscale/derp.key.new /var/lib/keelscale/derp.key
  mv /var/lib/keelscale/derp.crt.new /var/lib/keelscale/derp.crt
  kill -HUP "$(cat /var/run/keelscale/derper.pid)"
'
rotated_tls_ok() {
  fp=$(docker exec e2e-a sh -c "openssl s_client -connect $DERP_IP:8443 -servername derp.e2e.test </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256 | cut -d= -f2" || true)
  [ -n "$fp" ] && [ "$fp" != "$ORIG_FP" ]
}
wait_for "SIGHUP reloads TLS certificate on live keelscaled derper without restart" 10 rotated_tls_ok
DERPER_PID_AFTER=$(docker exec e2e-derp cat /var/run/keelscale/derper.pid)
if [ "$DERPER_PID_BEFORE" = "$DERPER_PID_AFTER" ]; then
  say "ok: keelscaled derper PID unchanged across SIGHUP reload ($DERPER_PID_BEFORE)"
else
  bad "keelscaled derper restarted on SIGHUP ($DERPER_PID_BEFORE -> $DERPER_PID_AFTER)"
fi
wait_for "relayed ICMP survives live SIGHUP TLS reload" 10 icmp_ok e2e-a "$B_IP"
docker exec e2e-derp sh -eu -c '
  cp /var/lib/headscale/derp.crt /var/lib/keelscale/derp.crt.orig
  cp /var/lib/headscale/derp.key /var/lib/keelscale/derp.key.orig
  chmod 0600 /var/lib/keelscale/derp.key.orig
  mv /var/lib/keelscale/derp.key.orig /var/lib/keelscale/derp.key
  mv /var/lib/keelscale/derp.crt.orig /var/lib/keelscale/derp.crt
  kill -HUP "$(cat /var/run/keelscale/derper.pid)"
'
restored_tls_ok() {
  fp=$(docker exec e2e-a sh -c "openssl s_client -connect $DERP_IP:8443 -servername derp.e2e.test </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256 | cut -d= -f2" || true)
  [ "$fp" = "$ORIG_FP" ]
}
wait_for "pinned DERP TLS certificate restored via SIGHUP" 10 restored_tls_ok

# Verify --verify-socket peer admission, bogus-key rejection, and live node-deletion revocation.
verify_ipc() {
  docker exec -i e2e-derp socat - UNIX-CONNECT:/var/run/keelscale/keelscaled.sock <<EOF
{"VerifyPeerKey":{"node_key":$1}}
EOF
}
BOGUS_JSON="[$(python3 -c 'print(",".join(["255"]*32))')]"
verify_ipc "$BOGUS_JSON" | grep -q '"admitted":false' \
  && say "ok: negative control: bogus node key rejected by VerifyPeerKey" \
  || bad "bogus node key unexpectedly admitted by VerifyPeerKey"

docker run -d --name e2e-rogue --network "$NET" --ip 172.28.0.12 \
  -v "$BIN":/usr/local/bin/keelscaled:ro "$NODE_IMAGE" \
  /usr/local/bin/keelscaled --state-dir /var/lib/keelscale \
    --socket /var/run/keelscale/keelscaled.sock --tun disabled --userspace-networking --port 41643 \
    --log-level info >/dev/null
docker exec e2e-rogue ln -sf /usr/local/bin/keelscaled /usr/local/bin/keel
wait_for "e2e-rogue daemon socket" 30 docker exec e2e-rogue test -S /var/run/keelscale/keelscaled.sock
docker exec -e KEEL_AUTHKEY="$KEY" e2e-rogue keel up --login-server "$CTL" --hostname e2e-rogue >/dev/null
rogue_running() { docker exec e2e-rogue keel status 2>/dev/null | grep -q "BackendState: Running | TUN: userspace"; }
wait_for "e2e-rogue Running" 30 rogue_running
wait_for "e2e-rogue connected to PreferredDERP 999" 30 has_derp_999 e2e-rogue

ROGUE_META=$(docker exec e2e-hs headscale nodes list -o json \
  | python3 -c 'import sys,json; n=next(n for n in json.load(sys.stdin) if n.get("name")=="e2e-rogue"); print(n["id"], n["node_key"].strip().lower(), ",".join(str(b) for b in bytes.fromhex(n["node_key"].removeprefix("nodekey:"))))')
ROGUE_ID=${ROGUE_META%% *}
_rm_rest=${ROGUE_META#* }
ROGUE_KEY=${_rm_rest%% *}
ROGUE_JSON="[${_rm_rest#* }]"
wait_for "VerifyPeerKey admits e2e-rogue while in netmap" 15 \
  sh -c "printf '{\"VerifyPeerKey\":{\"node_key\":%s}}\n' '$ROGUE_JSON' | docker exec -i e2e-derp socat - UNIX-CONNECT:/var/run/keelscale/keelscaled.sock | grep -q '\"admitted\":true'"
wait_for "authorized-keys-file rejects e2e-rogue before allowlist sync" 15 \
  sh -c "docker exec e2e-derp grep -q 'peer $ROGUE_KEY rejected by --authorized-keys-file' /var/log/keel-derper.log"
if docker exec e2e-derp grep -Eq "DERP client connected.*client_key=${ROGUE_KEY}( |\$)" /var/log/keel-derper.log; then
  bad "e2e-rogue connected to DERP before being added to authorized-keys-file"
else
  say "ok: negative control: e2e-rogue blocked from DERP connection before allowlist sync"
fi
sync_derp_authkeys
wait_for "authorized-keys-file admits e2e-rogue after SIGHUP allowlist sync" 15 \
  sh -c "docker exec e2e-derp grep -Eq 'DERP client connected.*client_key=${ROGUE_KEY}( |\$)' /var/log/keel-derper.log"

docker exec e2e-hs headscale nodes delete -i "$ROGUE_ID" --force >/dev/null
sync_derp_authkeys
wait_for "SIGHUP allowlist removal evicts active e2e-rogue DERP session" 10 \
  sh -c "docker exec e2e-derp grep -Eq 'reloaded DERP authorized node keys.*evicted_sessions=[1-9][0-9]*' /var/log/keel-derper.log"
docker rm -f e2e-rogue >/dev/null 2>&1 || true
NAMES="e2e-derp e2e-lan e2e-hs e2e-a e2e-b"
if docker exec e2e-derp grep -Fxq "$ROGUE_KEY" /var/lib/keelscale/derp-authorized.keys; then
  bad "derp-authorized.keys still contains deleted e2e-rogue key"
else
  say "ok: derp-authorized.keys removed deleted e2e-rogue key via SIGHUP sync"
fi
wait_for "VerifyPeerKey rejects deleted e2e-rogue node" 15 \
  sh -c "printf '{\"VerifyPeerKey\":{\"node_key\":%s}}\n' '$ROGUE_JSON' | docker exec -i e2e-derp socat - UNIX-CONNECT:/var/run/keelscale/keelscaled.sock | grep -q '\"admitted\":false'"

docker exec e2e-a ip route del blackhole 172.28.0.11/32
docker exec e2e-b ip route del blackhole 172.28.0.10/32
upgraded_direct() { icmp_ok e2e-a "$B_IP" && docker exec e2e-a keel status 2>/dev/null | grep -E "^${B_IP}[[:space:]]" | grep -q 'direct '; }
wait_for "tunnel auto-upgrades from DERP relay to direct after blackhole removal" 30 upgraded_direct

# ---- Step 9: keel up --force-reauth NodeKey rotation --------------------------------------
node_key_of_a() {
  docker exec e2e-hs headscale nodes list -o json \
    | python3 -c 'import sys,json; print(next(n["node_key"] for n in json.load(sys.stdin) if n.get("name")=="e2e-a"))'
}

OLD_NODE_KEY=$(node_key_of_a)
[ -n "$OLD_NODE_KEY" ] || bad "could not read e2e-a node_key before --force-reauth"
if docker exec e2e-a keel up --force-reauth >/dev/null 2>&1; then
  bad "--force-reauth without auth key unexpectedly succeeded"
else
  say "ok: --force-reauth without auth key fails closed"
fi
wait_for "e2e-a remains Running after rejected --force-reauth" 10 node_running e2e-a
STILL_NODE_KEY=$(node_key_of_a)
if [ "$STILL_NODE_KEY" = "$OLD_NODE_KEY" ]; then
  say "ok: rejected --force-reauth left node_key unchanged"
else
  bad "rejected --force-reauth changed node_key ($OLD_NODE_KEY -> $STILL_NODE_KEY)"
fi

docker exec -e KEEL_AUTHKEY="$KEY" e2e-a keel up --login-server "$CTL" --hostname e2e-a --force-reauth >/dev/null
sync_derp_authkeys
wait_for "e2e-a Running after --force-reauth" 30 node_running e2e-a
NEW_NODE_KEY=$(node_key_of_a)
if [ -n "$NEW_NODE_KEY" ] && [ "$NEW_NODE_KEY" != "$OLD_NODE_KEY" ]; then
  say "ok: node key rotated ($OLD_NODE_KEY -> $NEW_NODE_KEY)"
else
  bad "node key did not rotate on --force-reauth ($OLD_NODE_KEY -> $NEW_NODE_KEY)"
fi
wait_for "kernel ICMP a -> b after NodeKey rotation" 30 icmp_ok e2e-a "$B_IP"
wait_for "kernel ICMP b -> a after NodeKey rotation" 30 icmp_ok e2e-b "$A_IP"

# ---- Step 10: MagicDNS (100.100.100.100:53) & /etc/resolv.conf lifecycle -------------------
start_upstream_dns_stub() {
  _dns_ctr=$1; _dns_hex=$2
  docker exec -i "$_dns_ctr" sh -eu -s "$_dns_hex" <<'EOF'
    mkdir -p /var/tmp /usr/local/bin
    printf '%s\n' "$1" > /var/tmp/e2e-dns.hex
    cat > /usr/local/bin/e2e-dns-udp.sh <<'INNER'
#!/bin/bash
ans_hex=$(cat /var/tmp/e2e-dns.hex)
hex=$(dd bs=512 count=1 2>/dev/null | od -An -tx1 | tr -d " \n")
tx="${hex:0:4}"
[ "${#tx}" = 4 ] || exit 0
pos=24
while :; do
  len_hex="${hex:$pos:2}"
  [ "${#len_hex}" = 2 ] || exit 0
  llen=$((16#$len_hex))
  pos=$((pos + 2))
  [ "$llen" -eq 0 ] && break
  [ "$llen" -lt 64 ] && [ $((pos + llen * 2)) -le "${#hex}" ] || exit 0
  pos=$((pos + llen * 2))
done
[ $((pos + 8)) -le "${#hex}" ] || exit 0
qtype="${hex:$pos:4}"
question="${hex:24:$((pos + 8 - 24))}"
if [ "$qtype" = "0001" ]; then
  rep="${tx}81800001000100000000${question}c00c000100010000003c0004${ans_hex}"
else
  rep="${tx}81800001000000000000${question}"
fi
printf "%b" "$(printf "%s" "$rep" | sed "s/../\\\\x&/g")"
INNER
    cat > /usr/local/bin/e2e-dns-tcp.sh <<'INNER'
#!/bin/bash
ans_hex=$(cat /var/tmp/e2e-dns.hex)
len_hex=$(dd bs=2 count=1 2>/dev/null | od -An -tx1 | tr -d " \n")
[ "${#len_hex}" = 4 ] || exit 0
qlen=$((16#$len_hex))
[ "$qlen" -ge 12 ] && [ "$qlen" -le 512 ] || exit 0
hex=$(head -c "$qlen" 2>/dev/null | od -An -tx1 | tr -d " \n")
tx="${hex:0:4}"
[ "${#tx}" = 4 ] || exit 0
pos=24
while :; do
  bhex="${hex:$pos:2}"
  [ "${#bhex}" = 2 ] || exit 0
  llen=$((16#$bhex))
  pos=$((pos + 2))
  [ "$llen" -eq 0 ] && break
  [ "$llen" -lt 64 ] && [ $((pos + llen * 2)) -le "${#hex}" ] || exit 0
  pos=$((pos + llen * 2))
done
[ $((pos + 8)) -le "${#hex}" ] || exit 0
qtype="${hex:$pos:4}"
question="${hex:24:$((pos + 8 - 24))}"
if [ "$qtype" = "0001" ]; then
  rep="${tx}81800001000100000000${question}c00c000100010000003c0004${ans_hex}"
else
  rep="${tx}81800001000000000000${question}"
fi
rlen_hex=$(printf '%04x' $((${#rep} / 2)))
printf "%b" "$(printf "%s%s" "$rlen_hex" "$rep" | sed "s/../\\\\x&/g")"
INNER
    chmod 0755 /usr/local/bin/e2e-dns-udp.sh /usr/local/bin/e2e-dns-tcp.sh
    socat UDP4-RECVFROM:53,fork,reuseaddr EXEC:/usr/local/bin/e2e-dns-udp.sh >/dev/null 2>&1 &
    echo $! > /var/tmp/e2e-dns-udp.pid
    socat TCP4-LISTEN:53,fork,reuseaddr EXEC:/usr/local/bin/e2e-dns-tcp.sh >/dev/null 2>&1 &
    echo $! > /var/tmp/e2e-dns-tcp.pid
EOF
}

stop_upstream_dns_stub() {
  docker exec "$1" sh -c '
    kill "$(cat /var/tmp/e2e-dns-udp.pid 2>/dev/null)" "$(cat /var/tmp/e2e-dns-tcp.pid 2>/dev/null)" 2>/dev/null || true
    rm -f /var/tmp/e2e-dns-udp.pid /var/tmp/e2e-dns-tcp.pid /var/tmp/e2e-dns.hex /usr/local/bin/e2e-dns-udp.sh /usr/local/bin/e2e-dns-tcp.sh
  '
}

RESOLV_ORIG_BACKUP="/var/tmp/keel-e2e-orig-resolv.conf"
docker exec e2e-a sh -eu -c "cat /etc/resolv.conf > $RESOLV_ORIG_BACKUP"
# Inject an off-tailnet underlay DNS upstream ($DERP_IP:53) into /etc/resolv.conf before
# enabling --accept-dns so e2e-a tests host_fallback_resolvers + SO_MARK underlay forwarding.
start_upstream_dns_stub e2e-derp c633642a
docker exec e2e-a sh -eu -c "printf 'nameserver %s\n' '$DERP_IP' > /etc/resolv.conf"
RESOLV_BEFORE=$(docker exec e2e-a cat /etc/resolv.conf)
RESOLV_SHA_BEFORE=$(docker exec e2e-a sha256sum /etc/resolv.conf)
if printf '%s\n' "$RESOLV_BEFORE" | grep -q '100.100.100.100'; then
  bad "/etc/resolv.conf unexpectedly contains 100.100.100.100 while --accept-dns=false"
else
  say "ok: /etc/resolv.conf untouched while --accept-dns=false"
fi
if docker exec e2e-a test -f /var/lib/keelscale/resolv.conf.keel-backup; then
  bad "resolv.conf.keel-backup unexpectedly present while --accept-dns=false"
else
  say "ok: no resolv.conf.keel-backup while --accept-dns=false"
fi
if docker exec e2e-a timeout 3 ping -c 1 -W 1 e2e-b.e2e.test >/dev/null 2>&1; then
  bad "OS resolver resolved e2e-b.e2e.test while --accept-dns=false"
else
  say "ok: negative control: OS resolver cannot resolve e2e-b.e2e.test while --accept-dns=false"
fi
if docker exec e2e-a dig @100.100.100.100 +time=2 +tries=1 example.com A | grep -q 'status: REFUSED'; then
  say "ok: off-tailnet DNS query refused with --accept-dns=false"
else
  bad "off-tailnet DNS query was not REFUSED with --accept-dns=false"
fi

docker exec e2e-a keel up --accept-dns=true >/dev/null
RESOLV_MANAGED=$(docker exec e2e-a cat /etc/resolv.conf)
case "$RESOLV_MANAGED" in
  *"nameserver 100.100.100.100"*) say "ok: /etc/resolv.conf lists nameserver 100.100.100.100" ;;
  *) bad "/etc/resolv.conf missing nameserver 100.100.100.100 ($RESOLV_MANAGED)" ;;
esac
case "$RESOLV_MANAGED" in
  *"search e2e.test"*) say "ok: /etc/resolv.conf lists search e2e.test" ;;
  *) bad "/etc/resolv.conf missing search e2e.test ($RESOLV_MANAGED)" ;;
esac
if docker exec e2e-a test -f /var/lib/keelscale/resolv.conf.keel-backup; then
  say "ok: resolv.conf.keel-backup created when --accept-dns=true"
else
  bad "missing /var/lib/keelscale/resolv.conf.keel-backup after --accept-dns=true"
fi
wait_for "e2e-a table 5280 routes 100.100.100.100 dev $TUN" 10 has_peer_route e2e-a 100.100.100.100

B_IP6=$(docker exec e2e-b keel status --json 2>/dev/null \
  | python3 -c 'import sys,json; print(next(a for a in json.load(sys.stdin)["self_node"]["tailscale_ips"] if ":" in a))' || true)
[ -n "$B_IP6" ] || { bad "could not read e2e-b IPv6 overlay address"; exit 1; }

A_UDP=$(docker exec e2e-a dig @100.100.100.100 +time=2 +tries=1 +short e2e-b.e2e.test A | tr -d '\r\n')
if [ "$A_UDP" = "$B_IP" ]; then
  say "ok: MagicDNS UDP A e2e-b.e2e.test -> $A_UDP"
else
  bad "MagicDNS UDP A expected $B_IP, got '$A_UDP'"
fi

A_TCP=$(docker exec e2e-a dig +tcp @100.100.100.100 +time=2 +tries=1 +short e2e-b.e2e.test A | tr -d '\r\n')
if [ "$A_TCP" = "$B_IP" ]; then
  say "ok: MagicDNS TCP A e2e-b.e2e.test -> $A_TCP"
else
  bad "MagicDNS TCP A expected $B_IP, got '$A_TCP'"
fi

AAAA_UDP=$(docker exec e2e-a dig @100.100.100.100 +time=2 +tries=1 +short e2e-b.e2e.test AAAA | tr -d '\r\n')
if [ "$AAAA_UDP" = "$B_IP6" ]; then
  say "ok: MagicDNS AAAA e2e-b.e2e.test -> $AAAA_UDP"
else
  bad "MagicDNS AAAA expected $B_IP6, got '$AAAA_UDP'"
fi

PTR_UDP=$(docker exec e2e-a dig @100.100.100.100 +time=2 +tries=1 +short -x "$B_IP" | tr -d '\r\n')
if [ "$PTR_UDP" = "e2e-b.e2e.test." ]; then
  say "ok: MagicDNS PTR $B_IP -> $PTR_UDP"
else
  bad "MagicDNS PTR expected e2e-b.e2e.test., got '$PTR_UDP'"
fi

wait_for "ICMP via MagicDNS FQDN e2e-b.e2e.test" 10 icmp_ok e2e-a e2e-b.e2e.test
wait_for "ICMP via MagicDNS search domain e2e-b" 10 icmp_ok e2e-a e2e-b

OFF_UDP=$(docker exec e2e-a dig @100.100.100.100 +time=2 +tries=1 +short upstream.example A | tr -d '\r\n')
if [ "$OFF_UDP" = "198.51.100.42" ]; then
  say "ok: MagicDNS TUN underlay UDP fallback upstream.example -> $OFF_UDP"
else
  bad "MagicDNS TUN underlay UDP expected 198.51.100.42, got '$OFF_UDP'"
fi
OFF_TCP=$(docker exec e2e-a dig +tcp @100.100.100.100 +time=2 +tries=1 +short upstream.example A | tr -d '\r\n')
if [ "$OFF_TCP" = "198.51.100.42" ]; then
  say "ok: MagicDNS TUN underlay TCP fallback upstream.example -> $OFF_TCP"
else
  bad "MagicDNS TUN underlay TCP expected 198.51.100.42, got '$OFF_TCP'"
fi
OFF_OS=$(docker exec e2e-a dig +time=2 +tries=1 +short upstream.example A | tr -d '\r\n')
if [ "$OFF_OS" = "198.51.100.42" ]; then
  say "ok: OS resolver via 100.100.100.100 resolved upstream.example -> $OFF_OS"
else
  bad "OS resolver failed on upstream.example: got '$OFF_OS'"
fi

docker exec e2e-a keel up --accept-dns=false >/dev/null
RESOLV_SHA_AFTER=$(docker exec e2e-a sha256sum /etc/resolv.conf)
if [ "$RESOLV_SHA_AFTER" = "$RESOLV_SHA_BEFORE" ]; then
  say "ok: /etc/resolv.conf restored byte-for-byte after --accept-dns=false"
else
  bad "/etc/resolv.conf not restored cleanly after --accept-dns=false ($RESOLV_SHA_BEFORE -> $RESOLV_SHA_AFTER)"
fi
if docker exec e2e-a test -f /var/lib/keelscale/resolv.conf.keel-backup; then
  bad "resolv.conf.keel-backup still present after --accept-dns=false"
else
  say "ok: resolv.conf.keel-backup removed on restore"
fi
if docker exec e2e-a timeout 3 ping -c 1 -W 1 e2e-b.e2e.test >/dev/null 2>&1; then
  bad "OS resolver still resolves e2e-b.e2e.test after --accept-dns=false"
else
  say "ok: OS resolver stops resolving e2e-b.e2e.test after --accept-dns=false"
fi
stop_upstream_dns_stub e2e-derp
docker exec e2e-a sh -eu -c "cat $RESOLV_ORIG_BACKUP > /etc/resolv.conf && rm -f $RESOLV_ORIG_BACKUP"

# ---- Step 11: Live Headscale DB ACL PacketFilter reload -----------------------------------
docker exec -d e2e-b socat TCP-LISTEN:18080,fork,reuseaddr 'SYSTEM:echo allow-18080'
docker exec -d e2e-b socat TCP-LISTEN:18081,fork,reuseaddr 'SYSTEM:echo deny-18081'
tcp_probe() { docker exec "$1" timeout 3 socat -t 2 -T 2 - "TCP:$2:$3,connect-timeout=1" 2>/dev/null | tr -d '\r\n'; }
port_answers() { [ "$(tcp_probe "$1" "$2" "$3" || true)" = "$4" ]; }

wait_for "pre-ACL TCP 18080 open (a -> b)" 15 port_answers e2e-a "$B_IP" 18080 "allow-18080"
wait_for "pre-ACL TCP 18081 open (a -> b)" 15 port_answers e2e-a "$B_IP" 18081 "deny-18081"

DROPS_BEFORE=$(docker exec e2e-b keel status --json | python3 -c 'import sys,json; print(json.load(sys.stdin)["acl_drops"])')
docker run --rm -i -v "$DATA_VOL":/var/lib/headscale "$NODE_IMAGE" \
  sh -eu -c 'cat > /var/lib/headscale/policy-restricted.hujson' <<'EOF'
{"acls":[{"action":"accept","proto":"tcp","src":["*"],"dst":["*:18080"]}]}
EOF
docker exec e2e-hs headscale --force policy set -f /var/lib/headscale/policy-restricted.hujson >/dev/null

not_icmp_ok() { ! icmp_ok "$@"; }
wait_for "live ACL blocks ICMP a -> b" 20 not_icmp_ok e2e-a "$B_IP"
wait_for "live ACL allows TCP 18080 a -> b" 10 port_answers e2e-a "$B_IP" 18080 "allow-18080"
if [ -z "$(tcp_probe e2e-a "$B_IP" 18081 || true)" ]; then
  say "ok: live ACL blocks TCP 18081 a -> b"
else
  bad "live ACL unexpectedly allowed TCP 18081 a -> b"
fi
DROPS_AFTER=$(docker exec e2e-b keel status --json | python3 -c 'import sys,json; print(json.load(sys.stdin)["acl_drops"])')
if [ "$DROPS_AFTER" -gt "$DROPS_BEFORE" ]; then
  say "ok: e2e-b acl_drops incremented ($DROPS_BEFORE -> $DROPS_AFTER)"
else
  bad "e2e-b acl_drops did not increment ($DROPS_BEFORE -> $DROPS_AFTER)"
fi
DROPS_JSON=$(docker exec e2e-b keel debug drops --json --clear)
if printf '%s' "$DROPS_JSON" | A_IP="$A_IP" DROPS_AFTER="$DROPS_AFTER" python3 -c '
import json, os, sys
d = json.load(sys.stdin)
a_prefix = os.environ["A_IP"] + ":"
drops_after = int(os.environ["DROPS_AFTER"])
assert d.get("cleared") is True, d
assert d.get("retained", 0) >= 1, d
assert d.get("total_drops", 0) >= drops_after, d
entries = d.get("entries") or []
assert any(e.get("src", "").startswith(a_prefix) and e.get("ip_proto") in (1, 6) for e in entries), entries
'; then
  say "ok: e2e-b keel debug drops --json --clear recorded inbound ACL drops from $A_IP"
else
  bad "e2e-b keel debug drops --json --clear unexpected output: $DROPS_JSON"
fi
DROPS_EMPTY=$(docker exec e2e-b keel debug drops --json)
if printf '%s' "$DROPS_EMPTY" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d.get("retained") == 0 and d.get("entries") == [], d
'; then
  say "ok: e2e-b keel debug drops ring buffer cleared after --clear"
else
  bad "e2e-b keel debug drops --clear did not clear ring buffer: $DROPS_EMPTY"
fi

docker exec e2e-hs headscale --force policy set -f /etc/headscale/policy.hujson >/dev/null
wait_for "restored open ACL allows ICMP a -> b" 20 icmp_ok e2e-a "$B_IP"
wait_for "restored open ACL allows TCP 18081 a -> b" 15 port_answers e2e-a "$B_IP" 18081 "deny-18081"

# ---- Step 12: Multi-hop NoSNAT Subnet Router ----------------------------------------------
docker network connect --ip "$B_LAN_IP" "$LAN_NET" e2e-b
docker run -d --name e2e-lan --network "$LAN_NET" --ip "$LAN_TARGET_IP" \
  --cap-add NET_ADMIN "$NODE_IMAGE" \
  socat TCP-LISTEN:18082,fork,reuseaddr 'SYSTEM:echo src=$SOCAT_PEERADDR' >/dev/null
docker exec e2e-lan ip route del default 2>/dev/null || true
docker exec e2e-lan ip route replace 100.64.0.0/10 via "$B_LAN_IP"
wait_for "e2e-b reaches LAN target $LAN_TARGET_IP" 10 icmp_ok e2e-b "$LAN_TARGET_IP"

docker exec e2e-b keel up --advertise-routes="$LAN_SUBNET" --snat-subnet-routes=false >/dev/null
wait_for "e2e-b Running as NoSNAT subnet router" 30 node_running e2e-b
wait_for "mesh re-established b -> a after subnet-router rebuild" 20 icmp_ok e2e-b "$A_IP"

b_advertised_subnet() {
  docker exec e2e-hs headscale nodes list -o json \
    | python3 -c 'import sys,json; n=next(n for n in json.load(sys.stdin) if n.get("name")=="e2e-b"); sys.exit(0 if "10.99.0.0/24" in (n.get("available_routes") or []) else 1)'
}
wait_for "Headscale sees $LAN_SUBNET advertised by e2e-b" 20 b_advertised_subnet
B_ID=$(docker exec e2e-hs headscale nodes list -o json \
  | python3 -c 'import sys,json; print(next(n["id"] for n in json.load(sys.stdin) if n.get("name")=="e2e-b"))')
docker exec e2e-hs headscale --force nodes approve-routes -i "$B_ID" -r "$LAN_SUBNET" >/dev/null

a_netmap_sees_subnet() {
  docker exec e2e-a keel status --json 2>/dev/null \
    | python3 -c 'import sys,json; st=json.load(sys.stdin); sys.exit(0 if any("10.99.0.0/24" in (p.get("allowed_routes") or []) for p in st.get("peers") or []) else 1)'
}
wait_for "e2e-a netmap receives approved route $LAN_SUBNET" 20 a_netmap_sees_subnet
if has_peer_route e2e-a "$LAN_SUBNET"; then
  bad "table 5280 unexpectedly installed $LAN_SUBNET while --accept-routes=false"
else
  say "ok: negative control: --accept-routes=false skips $LAN_SUBNET in table 5280"
fi
if icmp_ok e2e-a "$LAN_TARGET_IP" >/dev/null 2>&1; then
  bad "LAN target $LAN_TARGET_IP unexpectedly reachable while --accept-routes=false"
else
  say "ok: negative control: $LAN_TARGET_IP unreachable while --accept-routes=false"
fi

docker exec e2e-a keel up --accept-routes=true >/dev/null
wait_for "e2e-a table 5280 installs $LAN_SUBNET dev $TUN" 15 has_peer_route e2e-a "$LAN_SUBNET"
wait_for "multi-hop ICMP a -> b -> e2e-lan ($LAN_TARGET_IP)" 30 icmp_ok e2e-a "$LAN_TARGET_IP"

if ! wait_for "NoSNAT subnet router preserves client tailnet IP (src=$A_IP)" 15 \
  port_answers e2e-a "$LAN_TARGET_IP" 18082 "src=$A_IP"; then
  PEER_SEEN=$(tcp_probe e2e-a "$LAN_TARGET_IP" 18082 || true)
  bad "NoSNAT subnet router expected 'src=$A_IP', got '$PEER_SEEN'"
fi

# ---- Step 13: keel ip, whois, set & Simulated OpenWrt dnsmasq Split-DNS --------------------
IP_SELF=$(docker exec e2e-a keel ip -4 -1)
if [ "$IP_SELF" = "$A_IP" ]; then
  say "ok: keel ip -4 -1 returned $IP_SELF"
else
  bad "keel ip -4 -1 expected $A_IP, got '$IP_SELF'"
fi
IP_PEER=$(docker exec e2e-a keel ip -4 -1 e2e-b)
if [ "$IP_PEER" = "$B_IP" ]; then
  say "ok: keel ip -4 -1 e2e-b returned $IP_PEER"
else
  bad "keel ip -4 -1 e2e-b expected $B_IP, got '$IP_PEER'"
fi
IP_JSON=$(docker exec e2e-a keel ip --json)
if printf '%s' "$IP_JSON" | A_IP="$A_IP" python3 -c '
import json, os, sys
d = json.load(sys.stdin)
assert os.environ["A_IP"] in (d.get("ips") or []), d
'; then
  say "ok: keel ip --json includes $A_IP"
else
  bad "keel ip --json missing $A_IP: $IP_JSON"
fi

WHOIS_SELF=$(docker exec e2e-a keel whois --json "$A_IP")
if printf '%s' "$WHOIS_SELF" | A_IP="$A_IP" python3 -c '
import json, os, sys
d = json.load(sys.stdin)
assert d.get("is_self") is True, d
assert (d.get("name") or "").startswith("e2e-a"), d
assert os.environ["A_IP"] in (d.get("tailscale_ips") or []), d
'; then
  say "ok: keel whois --json $A_IP identifies self e2e-a"
else
  bad "keel whois --json $A_IP unexpected: $WHOIS_SELF"
fi
WHOIS_PEER=$(docker exec e2e-a keel whois --json "${B_IP}:18080")
if printf '%s' "$WHOIS_PEER" | B_IP="$B_IP" python3 -c '
import json, os, sys
d = json.load(sys.stdin)
assert d.get("is_self") is False, d
assert (d.get("name") or "").startswith("e2e-b"), d
assert os.environ["B_IP"] in (d.get("tailscale_ips") or []), d
'; then
  say "ok: keel whois --json ${B_IP}:18080 identifies peer e2e-b"
else
  bad "keel whois --json ${B_IP}:18080 unexpected: $WHOIS_PEER"
fi
if WHOIS_LAN=$(docker exec e2e-a keel whois "$LAN_TARGET_IP" 2>&1); then
  bad "keel whois $LAN_TARGET_IP unexpectedly succeeded: $WHOIS_LAN"
else
  case "$WHOIS_LAN" in
    *"subnet routed via peer"*) say "ok: keel whois $LAN_TARGET_IP failed with subnet router hint" ;;
    *) bad "keel whois $LAN_TARGET_IP failed without subnet router hint: $WHOIS_LAN" ;;
  esac
fi

docker exec e2e-a sh -eu -c '
  printf "DISTRIB_ID='\''OpenWrt'\''\n" > /etc/openwrt_release
  mkdir -p /var/etc /tmp/dnsmasq.cfg01411c.d /etc/init.d
  printf "conf-dir=/tmp/dnsmasq.cfg01411c.d\n" > /var/etc/dnsmasq.conf.cfg01411c
  cat > /etc/init.d/dnsmasq <<'\''EOF'\''
#!/bin/sh
printf "%s\n" "$*" >> /tmp/dnsmasq-init.log
EOF
  chmod 0755 /etc/init.d/dnsmasq
'
RESOLV_OWRT_BEFORE=$(docker exec e2e-a sha256sum /etc/resolv.conf)
docker exec e2e-a keel set --accept-dns=true >/dev/null
DNSMASQ_CONF="/tmp/dnsmasq.cfg01411c.d/keelscale-$TUN.conf"
has_openwrt_dnsmasq_conf() { docker exec e2e-a test -f "$DNSMASQ_CONF"; }
wait_for "keel set --accept-dns=true writes OpenWrt dnsmasq split-DNS conf" 15 has_openwrt_dnsmasq_conf
DNSMASQ_BODY=$(docker exec e2e-a cat "$DNSMASQ_CONF")
for expected in \
  "server=/e2e.test/100.100.100.100" \
  "rebind-domain-ok=/e2e.test/" \
  "server=/doh-split.test/100.100.100.100" \
  "rebind-domain-ok=/doh-split.test/" \
  "rev-server=100.64.0.0/10,100.100.100.100"; do
  case "$DNSMASQ_BODY" in
    *"$expected"*) say "ok: OpenWrt dnsmasq conf contains $expected" ;;
    *) bad "OpenWrt dnsmasq conf missing '$expected': $DNSMASQ_BODY" ;;
  esac
done
if printf '%s\n' "$DNSMASQ_BODY" | grep -Eq '^rebind-domain-ok=/(.*\.)?(in-addr|ip6)\.arpa/$'; then
  bad "OpenWrt dnsmasq conf unexpectedly emits rebind-domain-ok for .arpa reverse zone: $DNSMASQ_BODY"
else
  say "ok: OpenWrt dnsmasq conf omits rebind-domain-ok for .arpa reverse zones"
fi
if printf '%s\n' "$DNSMASQ_BODY" | grep -Eq '^server=/([0-9]+\.)*(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.100\.in-addr\.arpa/'; then
  bad "OpenWrt dnsmasq conf duplicates CGNAT reverse zone covered by rev-server=100.64.0.0/10: $DNSMASQ_BODY"
else
  say "ok: OpenWrt dnsmasq conf deduplicates CGNAT 100.64.0.0/10 reverse zones"
fi
has_openwrt_dnsmasq_restart() { docker exec e2e-a grep -qx "restart" /tmp/dnsmasq-init.log 2>/dev/null; }
wait_for "OpenWrt /etc/init.d/dnsmasq restart invoked" 10 has_openwrt_dnsmasq_restart
RESOLV_OWRT_AFTER=$(docker exec e2e-a sha256sum /etc/resolv.conf)
if [ "$RESOLV_OWRT_AFTER" = "$RESOLV_OWRT_BEFORE" ]; then
  say "ok: OpenWrt /etc/resolv.conf remained untouched during split-DNS"
else
  bad "/etc/resolv.conf mutated during OpenWrt split-DNS ($RESOLV_OWRT_BEFORE -> $RESOLV_OWRT_AFTER)"
fi

docker exec e2e-a keel set --accept-dns=false >/dev/null
no_openwrt_dnsmasq_conf() { ! docker exec e2e-a test -f "$DNSMASQ_CONF"; }
wait_for "keel set --accept-dns=false removes OpenWrt dnsmasq split-DNS conf" 15 no_openwrt_dnsmasq_conf
docker exec e2e-a rm -rf /etc/openwrt_release /var/etc/dnsmasq.conf.cfg01411c /tmp/dnsmasq.cfg01411c.d /etc/init.d/dnsmasq /tmp/dnsmasq-init.log

# ---- Step 14: Exit Node, --exit-node-allow-lan-access & PeerAPI DoH (:53880) Anti-Leak ----
RESOLV_EXIT_A="/var/tmp/keel-e2e-exit-resolv-a.conf"
RESOLV_EXIT_B="/var/tmp/keel-e2e-exit-resolv-b.conf"
docker exec e2e-a sh -eu -c "cat /etc/resolv.conf > $RESOLV_EXIT_A"
docker exec e2e-b sh -eu -c "cat /etc/resolv.conf > $RESOLV_EXIT_B"

# Distinct local vs exit DNS answers for `upstream.example`:
# - e2e-derp (e2e-a's LAN 172.28.0.6): 203.0.113.99 (cb007163)
# - e2e-lan  (behind exit node e2e-b 10.99.0.10): 198.51.100.42 (c633642a)
start_upstream_dns_stub e2e-derp cb007163
start_upstream_dns_stub e2e-lan c633642a

docker exec -d e2e-derp socat TCP4-LISTEN:18084,fork,reuseaddr 'SYSTEM:echo allow-lan-ok'
docker exec e2e-lan ip addr replace 198.51.100.42/32 dev lo
docker exec -d e2e-lan socat TCP4-LISTEN:18083,bind=198.51.100.42,fork,reuseaddr 'SYSTEM:echo exit_src=$SOCAT_PEERADDR'
docker exec e2e-b ip route replace 198.51.100.0/24 via "$LAN_TARGET_IP"
wait_for "e2e-b reaches synthetic public target 198.51.100.42:18083" 10 \
  port_answers e2e-b 198.51.100.42 18083 "exit_src=$B_LAN_IP"

# Configure e2e-b's OS resolver BEFORE enabling --advertise-exit-node=true so `detect_exit_node_dns`
# captures 10.99.0.10:53 as the exit DoH upstream, then approve 0.0.0.0/0,::/0 on Headscale.
docker exec e2e-b sh -eu -c "printf 'nameserver %s\n' '$LAN_TARGET_IP' > /etc/resolv.conf"
docker exec e2e-b keel set --advertise-routes=none --advertise-exit-node=true >/dev/null
wait_for "e2e-b Running as advertised exit node" 30 node_running e2e-b
wait_for "mesh re-established b -> a after exit-node rebuild" 20 icmp_ok e2e-b "$A_IP"

b_advertised_exit() {
  docker exec e2e-hs headscale nodes list -o json \
    | python3 -c 'import sys,json; n=next(n for n in json.load(sys.stdin) if n.get("name")=="e2e-b"); sys.exit(0 if "0.0.0.0/0" in (n.get("available_routes") or []) else 1)'
}
wait_for "Headscale sees 0.0.0.0/0 advertised by e2e-b" 20 b_advertised_exit
docker exec e2e-hs headscale --force nodes approve-routes -i "$B_ID" -r "0.0.0.0/0,::/0" >/dev/null

a_netmap_sees_exit() {
  docker exec e2e-a keel status --json 2>/dev/null \
    | python3 -c 'import sys,json; st=json.load(sys.stdin); sys.exit(0 if any("0.0.0.0/0" in (p.get("allowed_routes") or []) for p in st.get("peers") or []) else 1)'
}
wait_for "e2e-a netmap receives approved exit route 0.0.0.0/0" 20 a_netmap_sees_exit

# Baseline on e2e-a before selecting an exit node: underlay DNS hits local 172.28.0.6 (-> 203.0.113.99),
# local LAN 172.28.0.6:18084 is reachable, and synthetic WAN 198.51.100.42:18083 is unreachable.
docker exec e2e-a sh -eu -c "printf 'nameserver %s\n' '$DERP_IP' > /etc/resolv.conf"
docker exec e2e-a keel set --accept-routes=true --accept-dns=true >/dev/null
BASE_DNS=$(docker exec e2e-a dig @100.100.100.100 +time=2 +tries=1 +short upstream.example A | tr -d '\r\n')
if [ "$BASE_DNS" = "203.0.113.99" ]; then
  say "ok: pre-exit underlay DNS upstream.example -> $BASE_DNS (local LAN stub)"
else
  bad "pre-exit underlay DNS expected 203.0.113.99, got '$BASE_DNS'"
fi
wait_for "pre-exit LAN probe e2e-derp:18084 reachable" 10 \
  port_answers e2e-a "$DERP_IP" 18084 "allow-lan-ok"
if [ -z "$(tcp_probe e2e-a 198.51.100.42 18083 || true)" ]; then
  say "ok: negative control: WAN target 198.51.100.42:18083 unreachable without exit node"
else
  bad "negative control failed: 198.51.100.42:18083 unexpectedly reachable before exit node"
fi

# Select e2e-b as exit node with LAN access disabled (`--exit-node-allow-lan-access=false`).
docker exec e2e-a keel set --exit-node=e2e-b --exit-node-allow-lan-access=false >/dev/null
has_exit_split_routes() {
  docker exec "$1" ip -4 route show table 5280 | grep -qE "^0\.0\.0\.0/1 dev $TUN( |\$)" \
    && docker exec "$1" ip -4 route show table 5280 | grep -qE "^128\.0\.0\.0/1 dev $TUN( |\$)"
}
has_rule_5260() { docker exec "$1" ip -4 rule show | grep -qE '^5260:.*suppress_prefixlength 0'; }
no_rule_5260() { ! has_rule_5260 "$1"; }
has_exit_v6_guard() {
  docker exec "$1" sh -eu -c '
    ip -6 route show table 5280 2>/dev/null | grep -q "blackhole" \
      || ip -6 rule show 2>/dev/null | grep -qE "^5267:.*unreachable"
  '
}
wait_for "e2e-a table 5280 installs split default 0.0.0.0/1 + 128.0.0.0/1" 15 has_exit_split_routes e2e-a
wait_for "e2e-a IPv4 rule 5265 present" 10 has_rule e2e-a
wait_for "e2e-a IPv4 rule 5260 absent when allow-lan=false" 10 no_rule_5260 e2e-a
wait_for "e2e-a IPv6 blackhole/5267 fail-closed guard active" 10 has_exit_v6_guard e2e-a

if ! docker exec e2e-a cat /etc/resolv.conf | grep -qE "^nameserver[[:space:]]+$DERP_IP([[:space:]]|\$)"; then
  say "ok: /etc/resolv.conf omits local fallback $DERP_IP while exit node active"
else
  bad "/etc/resolv.conf still lists local fallback $DERP_IP while exit node active"
fi

if [ -z "$(tcp_probe e2e-a "$DERP_IP" 18084 || true)" ]; then
  say "ok: LAN neighbor $DERP_IP:18084 blocked when --exit-node-allow-lan-access=false"
else
  bad "LAN neighbor $DERP_IP:18084 unexpectedly reachable when --exit-node-allow-lan-access=false"
fi

# PeerAPI DoH (:53880) delegation anti-leak over UDP and TCP: must resolve 198.51.100.42 via e2e-b,
# never 203.0.113.99 from e2e-a's local underlay resolver.
doh_udp_ok() { [ "$(docker exec e2e-a dig @100.100.100.100 +time=2 +tries=1 +short upstream.example A | tr -d '\r\n')" = "198.51.100.42" ]; }
wait_for "PeerAPI DoH (:53880) UDP delegates upstream.example -> 198.51.100.42" 15 doh_udp_ok
EXIT_DNS_TCP=$(docker exec e2e-a dig +tcp @100.100.100.100 +time=2 +tries=1 +short upstream.example A | tr -d '\r\n')
if [ "$EXIT_DNS_TCP" = "198.51.100.42" ]; then
  say "ok: PeerAPI DoH (:53880) TCP delegates upstream.example -> $EXIT_DNS_TCP"
else
  bad "PeerAPI DoH TCP expected 198.51.100.42, got '$EXIT_DNS_TCP'"
fi

wait_for "exit-node IP egress a -> b -> 198.51.100.42:18083 (src=$B_LAN_IP)" 15 \
  port_answers e2e-a 198.51.100.42 18083 "exit_src=$B_LAN_IP"
wait_for "exit-node hostname egress a -> upstream.example:18083 (DoH + exit tunnel)" 25 \
  port_answers e2e-a upstream.example 18083 "exit_src=$B_LAN_IP"

# Live toggle `--exit-node-allow-lan-access=true`: rule 5260 stays ABSENT (TunnelVision defense)
# while table 5280 LAN `throw` routes unlock LAN via pref 5266 and WAN & DoH stay via exit.
docker exec e2e-a keel set --exit-node-allow-lan-access=true >/dev/null
has_lan_throw_route() { docker exec "$1" ip -4 route show table 5280 | grep -qE '^throw 172\.16\.0\.0/12( |$)'; }
wait_for "e2e-a table 5280 installs LAN throw route when allow-lan=true" 10 has_lan_throw_route e2e-a
if no_rule_5260 e2e-a; then
  say "ok: e2e-a IPv4 rule 5260 remains absent when allow-lan=true (TunnelVision blocked)"
else
  bad "e2e-a unexpectedly installed pre-table rule 5260 when allow-lan=true"
fi
wait_for "LAN neighbor $DERP_IP:18084 unlocked when --exit-node-allow-lan-access=true" 10 \
  port_answers e2e-a "$DERP_IP" 18084 "allow-lan-ok"
# TunnelVision check: injecting rogue 0.0.0.0/1 + 128.0.0.0/1 into `main` must NOT bypass exit tunnel.
docker exec e2e-a ip -4 route replace 0.0.0.0/1 via "$DERP_IP"
docker exec e2e-a ip -4 route replace 128.0.0.0/1 via "$DERP_IP"
wait_for "exit-node WAN egress immune to rogue main 0/1+128/1 (TunnelVision)" 10 \
  port_answers e2e-a 198.51.100.42 18083 "exit_src=$B_LAN_IP"
docker exec e2e-a ip -4 route del 0.0.0.0/1 via "$DERP_IP"
docker exec e2e-a ip -4 route del 128.0.0.0/1 via "$DERP_IP"
if [ "$(docker exec e2e-a dig @100.100.100.100 +time=2 +tries=1 +short upstream.example A | tr -d '\r\n')" = "198.51.100.42" ]; then
  say "ok: PeerAPI DoH delegation persists when allow-lan=true"
else
  bad "PeerAPI DoH stopped delegating to exit node when allow-lan=true"
fi

# Disable exit node cleanly and verify split routes tear down + underlay DNS reverts to 203.0.113.99.
docker exec e2e-a keel set --exit-node=none --exit-node-allow-lan-access=false >/dev/null
no_exit_split_routes() {
  ! docker exec "$1" ip -4 route show table 5280 | grep -qE "^(0|128)\.0\.0\.0/1 dev $TUN( |\$)"
}
local_dns_reverted() {
  [ "$(docker exec e2e-a dig @100.100.100.100 +time=2 +tries=1 +short upstream.example A | tr -d '\r\n')" = "203.0.113.99" ]
}
wait_for "e2e-a table 5280 removes split default routes after --exit-node=none" 15 no_exit_split_routes e2e-a
wait_for "post-exit DNS reverts to local underlay 203.0.113.99" 15 local_dns_reverted

docker exec e2e-a keel set --accept-dns=false >/dev/null
docker exec e2e-b keel set --advertise-exit-node=false >/dev/null
stop_upstream_dns_stub e2e-derp
stop_upstream_dns_stub e2e-lan
docker exec e2e-a sh -eu -c "cat $RESOLV_EXIT_A > /etc/resolv.conf && rm -f $RESOLV_EXIT_A"
docker exec e2e-b sh -eu -c "cat $RESOLV_EXIT_B > /etc/resolv.conf && rm -f $RESOLV_EXIT_B"

# ---- Step 15: Control-pushed Encrypted DoH Upstream (`https://doh.upstream.test:8453/dns-query`) ----
RESOLV_DOH_A="/var/tmp/keel-e2e-doh-resolv-a.conf"
docker exec e2e-a sh -eu -c "cat /etc/resolv.conf > $RESOLV_DOH_A"
# Start underlay DNS (`doh.upstream.test -> 172.28.0.6`) and TLS RFC 8484 DoH responder (`:8453`) on e2e-derp.
start_upstream_dns_stub e2e-derp ac1c0006
docker exec -i e2e-derp sh -eu <<'EOF'
  cat > /usr/local/bin/e2e-doh-https.sh <<'INNER'
#!/bin/bash
IFS= read -r req_line || exit 0
req_line="${req_line%$'\r'}"
clen=0
ct_ok=0
while IFS= read -r hdr; do
  hdr="${hdr%$'\r'}"
  [ -z "$hdr" ] && break
  low=$(printf '%s' "$hdr" | tr '[:upper:]' '[:lower:]')
  case "$low" in
    content-length:*)
      val="${low#content-length:}"
      clen=$(printf '%s' "$val" | tr -d '[:space:]')
      ;;
    content-type:*)
      val="${low#content-type:}"
      val="${val%%;*}"
      val=$(printf '%s' "$val" | tr -d '[:space:]')
      [ "$val" = "application/dns-message" ] && ct_ok=1
      ;;
  esac
done
case "$req_line" in
  "POST /dns-query "*) ;;
  *)
    printf 'HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'
    exit 0
    ;;
esac
if [ "$ct_ok" -ne 1 ] || [ "$clen" -lt 12 ] || [ "$clen" -gt 4096 ]; then
  printf 'HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'
  exit 0
fi
hex=$(head -c "$clen" 2>/dev/null | od -An -tx1 | tr -d " \n")
tx="${hex:0:4}"
[ "${#tx}" = 4 ] || exit 0
pos=24
while :; do
  bhex="${hex:$pos:2}"
  [ "${#bhex}" = 2 ] || exit 0
  llen=$((16#$bhex))
  pos=$((pos + 2))
  [ "$llen" -eq 0 ] && break
  [ "$llen" -lt 64 ] && [ $((pos + llen * 2)) -le "${#hex}" ] || exit 0
  pos=$((pos + llen * 2))
done
[ $((pos + 8)) -le "${#hex}" ] || exit 0
qtype="${hex:$pos:4}"
question="${hex:24:$((pos + 8 - 24))}"
if [ "$qtype" = "0001" ]; then
  rep="${tx}81800001000100000000${question}c00c000100010000003c0004c6336454"
else
  rep="${tx}81800001000000000000${question}"
fi
body_len=$((${#rep} / 2))
printf 'HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: %d\r\nConnection: close\r\n\r\n' "$body_len"
printf "%b" "$(printf "%s" "$rep" | sed "s/../\\\\x&/g")"
INNER
  chmod 0755 /usr/local/bin/e2e-doh-https.sh
  socat OPENSSL-LISTEN:8453,cert=/var/lib/headscale/doh.crt,key=/var/lib/headscale/doh.key,verify=0,fork,reuseaddr EXEC:/usr/local/bin/e2e-doh-https.sh >/dev/null 2>&1 &
  echo $! > /var/tmp/e2e-doh-https.pid
EOF
wait_for "e2e-derp DoH TLS :8453 listening" 10 docker exec e2e-derp sh -c 'ss -ltn | grep -q ":8453 "'

docker exec e2e-a sh -eu -c "printf 'nameserver %s\n' '$DERP_IP' > /etc/resolv.conf"
docker exec e2e-a keel set --accept-dns=true >/dev/null
doh_split_udp_ok() { [ "$(docker exec e2e-a dig @100.100.100.100 +time=3 +tries=1 +short svc.doh-split.test A | tr -d '\r\n')" = "198.51.100.84" ]; }
wait_for "Encrypted DoH upstream UDP delegates svc.doh-split.test -> 198.51.100.84" 15 doh_split_udp_ok
DOH_SPLIT_TCP=$(docker exec e2e-a dig +tcp @100.100.100.100 +time=3 +tries=1 +short svc.doh-split.test A | tr -d '\r\n')
if [ "$DOH_SPLIT_TCP" = "198.51.100.84" ]; then
  say "ok: Encrypted DoH upstream TCP delegates svc.doh-split.test -> $DOH_SPLIT_TCP"
else
  bad "Encrypted DoH upstream TCP expected 198.51.100.84, got '$DOH_SPLIT_TCP'"
fi

# Stop the :8453 DoH responder and verify MagicDNS fails soft to SERVFAIL (not NXDOMAIN).
docker exec e2e-derp sh -c 'kill "$(cat /var/tmp/e2e-doh-https.pid 2>/dev/null)" 2>/dev/null || true; rm -f /var/tmp/e2e-doh-https.pid /usr/local/bin/e2e-doh-https.sh'
doh_down_servfail_ok() { docker exec e2e-a dig @100.100.100.100 +time=3 +tries=1 svc.doh-split.test A | grep -q 'status: SERVFAIL'; }
wait_for "Unreachable DoH upstream fails closed to SERVFAIL" 10 doh_down_servfail_ok

docker exec e2e-a keel set --accept-dns=false >/dev/null
stop_upstream_dns_stub e2e-derp
docker exec e2e-a sh -eu -c "cat $RESOLV_DOH_A > /etc/resolv.conf && rm -f $RESOLV_DOH_A"

# ---- Step 16: HA Subnet Router PingRequest Probing & Silent-Hang (`docker pause`) Failover --
HA_SUBNET="10.98.0.0/24"
A_ID=$(docker exec e2e-hs headscale nodes list -o json \
  | python3 -c 'import sys,json; print(next(n["id"] for n in json.load(sys.stdin) if n.get("name")=="e2e-a"))')
B_ID=$(docker exec e2e-hs headscale nodes list -o json \
  | python3 -c 'import sys,json; print(next(n["id"] for n in json.load(sys.stdin) if n.get("name")=="e2e-b"))')

docker exec e2e-a keel set --advertise-routes="$HA_SUBNET" >/dev/null
docker exec e2e-b keel set --advertise-routes="$HA_SUBNET" >/dev/null

node_advertised_ha() {
  docker exec e2e-hs headscale nodes list -o json \
    | NODE_NAME="$1" HA_SUBNET="$HA_SUBNET" python3 -c '
import json, os, sys
n = next(n for n in json.load(sys.stdin) if n.get("name") == os.environ["NODE_NAME"])
sys.exit(0 if os.environ["HA_SUBNET"] in (n.get("available_routes") or []) else 1)
'
}
wait_for "Headscale sees $HA_SUBNET advertised by e2e-a" 20 node_advertised_ha e2e-a
wait_for "Headscale sees $HA_SUBNET advertised by e2e-b" 20 node_advertised_ha e2e-b

HS_HA_LOG_START=$(docker logs e2e-hs 2>&1 | wc -l | tr -d ' \r\n')
docker exec e2e-hs headscale --force nodes approve-routes -i "$B_ID" -r "$HA_SUBNET" >/dev/null
docker exec e2e-hs headscale --force nodes approve-routes -i "$A_ID" -r "$HA_SUBNET" >/dev/null

ha_primary_name() {
  docker exec e2e-hs headscale nodes list -o json \
    | HA_SUBNET="$HA_SUBNET" python3 -c '
import json, os, sys
sub = os.environ["HA_SUBNET"]
nodes = [n for n in json.load(sys.stdin) if n.get("name") in ("e2e-a", "e2e-b")]
if not all(sub in (n.get("approved_routes") or []) for n in nodes):
    sys.exit(1)
prim = [n["name"] for n in nodes if sub in (n.get("subnet_routes") or [])]
if len(prim) != 1:
    sys.exit(1)
print(prim[0])
'
}
wait_for "Headscale elects initial HA primary for $HA_SUBNET" 15 ha_primary_name
PRIMARY_CTR=$(ha_primary_name)
if [ "$PRIMARY_CTR" = "e2e-a" ]; then
  PRIMARY_ID="$A_ID"; STANDBY_CTR="e2e-b"; STANDBY_ID="$B_ID"
else
  PRIMARY_ID="$B_ID"; STANDBY_CTR="e2e-a"; STANDBY_ID="$A_ID"
fi
say "ok: initial HA primary for $HA_SUBNET is $PRIMARY_CTR (id=$PRIMARY_ID), standby is $STANDBY_CTR (id=$STANDBY_ID)"

# Allow >= 3 HA probe cycles (`probe_interval: 2s`, `probe_timeout: 1s`): cycle 1 stabilizes both
# sessions and answers `HEAD /machine/ping-response?id=...`, cycles 2-3 probe both stable routers.
sleep 6
HA_PRE_TIMEOUTS=$(docker logs e2e-hs 2>&1 | tail -n +"$((HS_HA_LOG_START + 1))" | grep -c 'HA probe: node did not respond' || true)
case "${HA_PRE_TIMEOUTS:-}" in
  ''|*[!0-9]*)
    bad "failed to count Headscale HA probe timeouts from e2e-hs logs (got '${HA_PRE_TIMEOUTS:-}')"
    ;;
  0)
    say "ok: both keelscaled HA routers answered Headscale PingRequest HEAD probes (0 probe timeouts)"
    ;;
  *)
    bad "unexpected Headscale HA probe timeouts while both routers healthy (count=$HA_PRE_TIMEOUTS)"
    ;;
esac

# Freeze the primary container without sending TCP FIN/RST so ONLY Headscale's URL-only PingRequest
# HA probe can detect the hung primary and promote the responding standby router.
docker pause "$PRIMARY_CTR" >/dev/null
ha_switched_to_standby() { [ "$(ha_primary_name 2>/dev/null || true)" = "$STANDBY_CTR" ]; }
wait_for "Headscale HA probe promotes standby $STANDBY_CTR while $PRIMARY_CTR is frozen" 20 ha_switched_to_standby

HA_POST_LOGS=$(docker logs e2e-hs 2>&1 | tail -n +"$((HS_HA_LOG_START + 1))")
if printf '%s\n' "$HA_POST_LOGS" | PRIMARY_ID="$PRIMARY_ID" STANDBY_ID="$STANDBY_ID" python3 -c '
import os, re, sys
raw = re.sub(r"\x1b\[[0-9;]*m", "", sys.stdin.read())
timeouts = [ln for ln in raw.splitlines() if "HA probe: node did not respond" in ln]
pid = os.environ["PRIMARY_ID"]
sid = os.environ["STANDBY_ID"]
has_p = any(re.search(rf"node\.id[\"=: ]+{re.escape(pid)}(?:[^0-9]|$)", ln) for ln in timeouts)
has_s = any(re.search(rf"node\.id[\"=: ]+{re.escape(sid)}(?:[^0-9]|$)", ln) for ln in timeouts)
if not has_p or has_s:
    sys.stderr.write(f"ha_timeouts={timeouts!r} primary={pid} standby={sid}\n")
    sys.exit(1)
'; then
  say "ok: HA probe timed out frozen primary (node.id=$PRIMARY_ID) and standby (node.id=$STANDBY_ID) answered every probe"
else
  bad "unexpected HA probe timeout attribution during failover (primary=$PRIMARY_ID standby=$STANDBY_ID)"
fi
docker unpause "$PRIMARY_CTR" >/dev/null

docker exec e2e-hs headscale --force nodes approve-routes -i "$A_ID" -r "" >/dev/null
docker exec e2e-hs headscale --force nodes approve-routes -i "$B_ID" -r "" >/dev/null
docker exec e2e-a keel set --advertise-routes=none >/dev/null
docker exec e2e-b keel set --advertise-routes=none >/dev/null
wait_for "post-HA cleanup ICMP a -> b healthy" 20 icmp_ok e2e-a "$B_IP"

# ---- Step 17: Built-in Geneve UDP Peer Relay, Smart Path Policy & --exit-node=auto Failover ----
say "Step 17: Built-in Geneve UDP Peer Relay, Smart Path Policy & --exit-node=auto failover"
DERP_ID=$(docker exec e2e-hs headscale nodes list -o json \
  | python3 -c 'import sys,json; print(next(n["id"] for n in json.load(sys.stdin) if n.get("name")=="e2e-derp"))')

# 17A: Host built-in Geneve UDP Peer Relay server on e2e-derp (:40000) and force e2e-a <-> e2e-b
# into `--path-policy=relay-only` while blackholing direct underlay routes between 172.28.0.10 and
# 172.28.0.11 so direct UDP cannot carry a single packet.
docker exec e2e-derp keel set --relay-server-port=40000 --relay-server-static-endpoints="$DERP_IP:40000" >/dev/null
docker exec e2e-a keel set --allow-private-relay-addrs=true --path-policy=relay-only >/dev/null
docker exec e2e-b keel set --allow-private-relay-addrs=true --path-policy=relay-only >/dev/null
docker exec e2e-a ip route replace blackhole 172.28.0.11/32
docker exec e2e-b ip route replace blackhole 172.28.0.10/32

# Negative control: without a `"tailscale.com/cap/relay"` CapGrant in Headscale policy, the relay
# server MUST fail closed on `0x08` allocation requests and keep e2e-a <-> e2e-b on TCP DERP.
a_to_b_on_derp() {
  docker exec e2e-a keel status --json 2>/dev/null \
    | B_IP="$B_IP" python3 -c 'import json,os,sys
st=json.load(sys.stdin)
p=next((p for p in st.get("peers") or [] if os.environ["B_IP"] in (p.get("tailscale_ips") or [])), {})
sys.exit(0 if p.get("relay")=="e2e" and not p.get("cur_addr") and not p.get("peer_relay") else 1)'
}
wait_for "e2e-a -> e2e-b drops direct UDP under relay-only without cap/relay grant" 15 a_to_b_on_derp
sleep 4
if a_to_b_on_derp && icmp_ok e2e-a "$B_IP" >/dev/null 2>&1; then
  say "ok: negative control: unauthorized 0x08 relay allocation rejected without tailscale.com/cap/relay (DERP fallback intact)"
else
  bad "negative control failed: peer-relay allocated without tailscale.com/cap/relay grant or DERP broke"
fi

# Authorize `"tailscale.com/cap/relay"` in Headscale policy and verify 0x08->0x09->0x07 + 3-way
# Geneve 0x04->0x05->0x06 bind establishes a zero-re-encryption `peer-relay 172.28.0.6:40000:vni:*` leg.
docker run --rm -i -v "$DATA_VOL":/var/lib/headscale "$NODE_IMAGE" \
  sh -eu -c 'cat > /var/lib/headscale/policy-peer-relay.hujson' <<'EOF'
{
  "acls": [
    { "action": "accept", "src": ["*"], "dst": ["*:*"] }
  ],
  "grants": [
    {
      "src": ["*"],
      "dst": ["*"],
      "app": {
        "tailscale.com/cap/relay": [{}]
      }
    }
  ]
}
EOF
docker exec e2e-hs headscale --force policy set -f /var/lib/headscale/policy-peer-relay.hujson >/dev/null

a_to_b_on_peer_relay() {
  docker exec e2e-a keel status --json 2>/dev/null \
    | B_IP="$B_IP" DERP_IP="$DERP_IP" python3 -c 'import json,os,sys
st=json.load(sys.stdin)
p=next((p for p in st.get("peers") or [] if os.environ["B_IP"] in (p.get("tailscale_ips") or [])), {})
pr=p.get("peer_relay") or ""
prefix=os.environ["DERP_IP"] + ":40000:vni:"
sys.exit(0 if pr.startswith(prefix) and not p.get("cur_addr") and p.get("path_rtt_ms") is not None else 1)'
}
wait_for "e2e-a -> e2e-b establishes Geneve UDP Peer Relay via $DERP_IP:40000" 30 a_to_b_on_peer_relay
wait_for "kernel ICMP a -> b over Geneve UDP Peer Relay (direct blackholed)" 15 icmp_ok e2e-a "$B_IP"
wait_for "kernel ICMP b -> a over Geneve UDP Peer Relay (direct blackholed)" 15 icmp_ok e2e-b "$A_IP"

PING_PR_OUT=$(docker exec e2e-a keel ping "$B_IP" -c 1 --timeout 5 2>&1 || true)
case "$PING_PR_OUT" in
  *"via peer-relay e2e-derp in "*"(disco-relay)"* | \
  *"via peer-relay $DERP_IP:40000#vni="*"(disco-relay)"* | \
  *"via peer-relay $DERP_IP:40000:vni:"*)
    say "ok: keel ping reports Geneve peer-relay leg ($PING_PR_OUT)"
    ;;
  *)
    bad "keel ping did not report via peer-relay e2e-derp / $DERP_IP:40000 (got: $PING_PR_OUT)"
    ;;
esac

if docker exec e2e-a keel path --json "$B_IP" \
  | DERP_IP="$DERP_IP" python3 -c 'import json,os,sys
d=json.load(sys.stdin)
assert d.get("selected_transport")=="peer-relay", d
assert (d.get("selected_endpoint") or "").startswith(os.environ["DERP_IP"]+":40000"), d
assert any(s.get("is_winner") and s.get("trusted") for s in (d.get("relay_slots") or [])), d'; then
  say "ok: keel path --json reports winning 2-hop peer-relay slot & candidate ranking"
else
  bad "keel path --json did not report winning peer-relay diagnostic for $B_IP"
fi

# Remove underlay blackholes and switch `--path-policy=auto`: smart path scoring must upgrade back
# to low-cost direct UDP (`172.28.0.11:41641`) once direct Disco probes confirm RTT/loss parity.
docker exec e2e-a ip route del blackhole 172.28.0.11/32
docker exec e2e-b ip route del blackhole 172.28.0.10/32
docker exec e2e-a keel set --path-policy=auto >/dev/null
docker exec e2e-b keel set --path-policy=auto >/dev/null

a_to_b_direct_restored() {
  icmp_ok e2e-a "$B_IP" >/dev/null 2>&1 || true
  docker exec e2e-a keel status --json 2>/dev/null \
    | B_IP="$B_IP" python3 -c 'import json,os,sys
st=json.load(sys.stdin)
p=next((p for p in st.get("peers") or [] if os.environ["B_IP"] in (p.get("tailscale_ips") or [])), {})
sys.exit(0 if (p.get("cur_addr") or "").startswith("172.28.0.11:") and not p.get("peer_relay") else 1)'
}
wait_for "smart path policy=auto upgrades e2e-a -> e2e-b back to direct UDP" 35 a_to_b_direct_restored
if docker exec e2e-a keel path --json "$B_IP" \
  | python3 -c 'import json,sys
d=json.load(sys.stdin)
assert d.get("selected_transport")=="direct", d
assert any(c.get("is_best_trusted") for c in (d.get("direct_candidates") or [])), d'; then
  say "ok: keel path --json reports restored trusted direct UDP leg"
else
  bad "keel path --json did not report restored direct UDP leg for $B_IP"
fi
docker exec e2e-derp keel set --relay-server-port=none --relay-server-static-endpoints=none >/dev/null
docker exec e2e-a keel set --allow-private-relay-addrs=false >/dev/null
docker exec e2e-b keel set --allow-private-relay-addrs=false >/dev/null
docker exec e2e-hs headscale --force policy set -f /etc/headscale/policy.hujson >/dev/null

# 17B: `--exit-node=auto` quality-aware selection & automatic failover across two exit peers.
# Register order gave e2e-derp a lower node ID ($DERP_ID) than e2e-b ($B_ID). Blackhole direct UDP
# from e2e-a to e2e-derp (`172.28.0.6` UDP :41642 via blackhole? No — e2e-derp also serves DERP TCP
# :8443 and STUN UDP :3478, so keep 172.28.0.6 reachable for TCP :8443 / STUN :3478 while warming
# e2e-b's direct UDP path and putting e2e-derp in `--path-policy=relay-only` so e2e-derp refuses
# direct UDP!). Then e2e-b has a live low-RTT direct UDP leg while e2e-derp is DERP-only, proving
# `--exit-node=auto` picks higher-quality e2e-b over lower-ID e2e-derp, fails over to e2e-derp when
# e2e-b goes down, and re-elects e2e-b once e2e-b returns!
docker exec e2e-derp keel set --path-policy=relay-only --advertise-exit-node=true >/dev/null
docker exec e2e-b keel set --advertise-exit-node=true >/dev/null
derp_advertised_exit() {
  docker exec e2e-hs headscale nodes list -o json \
    | python3 -c 'import sys,json; n=next(n for n in json.load(sys.stdin) if n.get("name")=="e2e-derp"); sys.exit(0 if "0.0.0.0/0" in (n.get("available_routes") or []) else 1)'
}
wait_for "Headscale sees 0.0.0.0/0 advertised by e2e-derp" 20 derp_advertised_exit
wait_for "Headscale sees 0.0.0.0/0 advertised by e2e-b" 20 b_advertised_exit
docker exec e2e-hs headscale --force nodes approve-routes -i "$DERP_ID" -r "0.0.0.0/0,::/0" >/dev/null
docker exec e2e-hs headscale --force nodes approve-routes -i "$B_ID" -r "0.0.0.0/0,::/0" >/dev/null

# Ensure e2e-a holds a confirmed direct UDP path to e2e-b and both exit peers carry 0.0.0.0/0 in netmap.
a_sees_two_exits() {
  docker exec e2e-a keel status --json 2>/dev/null \
    | python3 -c 'import sys,json; st=json.load(sys.stdin); n=sum(1 for p in st.get("peers") or [] if "0.0.0.0/0" in (p.get("allowed_routes") or [])); sys.exit(0 if n>=2 else 1)'
}
wait_for "e2e-a netmap sees both exit candidates (e2e-b and e2e-derp)" 20 a_sees_two_exits
wait_for "disco a -> b direct warm before --exit-node=auto" 15 disco_ok e2e-a "$B_IP"

docker exec e2e-a keel set --exit-node=auto --exit-node-allow-lan-access=true >/dev/null
active_exit_is() {
  docker exec e2e-a keel status --json 2>/dev/null \
    | TARGET_EXIT="$1" python3 -c 'import json,os,sys; st=json.load(sys.stdin); sys.exit(0 if st.get("active_exit_node_id")==os.environ["TARGET_EXIT"] else 1)'
}
wait_for "--exit-node=auto selects direct-UDP e2e-b (id=$B_ID) over DERP-only e2e-derp (id=$DERP_ID)" 15 active_exit_is "$B_ID"
wait_for "--exit-node=auto forwards WAN egress via e2e-b (198.51.100.42:18083)" 15 \
  port_answers e2e-a 198.51.100.42 18083 "exit_src=$B_LAN_IP"

# Take primary exit e2e-b offline (`keel down`) and verify automatic failover to backup exit e2e-derp.
docker exec e2e-b keel down >/dev/null
wait_for "--exit-node=auto fails over to online backup e2e-derp (id=$DERP_ID) when e2e-b goes down" 25 active_exit_is "$DERP_ID"

# Bring e2e-b back up, restore direct path, and verify `--exit-node=auto` upgrades back to e2e-b.
docker exec -e KEEL_AUTHKEY="$KEY" e2e-b keel up --login-server "$CTL" --hostname e2e-b >/dev/null
wait_for "e2e-b back Running after failover test" 30 node_running e2e-b
wait_for "disco a -> b direct restored after e2e-b recovery" 20 disco_ok e2e-a "$B_IP"
wait_for "--exit-node=auto upgrades back to recovered direct-UDP e2e-b (id=$B_ID)" 20 active_exit_is "$B_ID"

# Clean teardown of Step 17 exit flags before Resource Footprint & FD Leak Gate.
docker exec e2e-a keel set --exit-node=none --exit-node-allow-lan-access=false >/dev/null
docker exec e2e-hs headscale --force nodes approve-routes -i "$DERP_ID" -r "" >/dev/null
docker exec e2e-hs headscale --force nodes approve-routes -i "$B_ID" -r "" >/dev/null
docker exec e2e-derp keel set --path-policy=auto --advertise-exit-node=false >/dev/null
docker exec e2e-b keel set --advertise-exit-node=false >/dev/null
wait_for "post-Step-17 table 5280 removes split default routes" 15 no_exit_split_routes e2e-a
wait_for "post-Step-17 ICMP a -> b healthy" 20 icmp_ok e2e-a "$B_IP"

# ---- Step 18: Standalone Zero-DB Declarative TS2021 Control Plane (`keel-control`) ----------
say "Step 18: zero-reauth Headscale -> keel-control migration & SIGHUP GitOps reload"

docker exec e2e-hs headscale nodes list -o json \
  | docker exec -i e2e-derp /usr/local/bin/keel-control export-headscale \
      --nodes-json - \
      --derp-file /var/lib/headscale/derp.yaml \
      --domain e2e.test \
      --out /var/lib/keelscale/tailnet.hujson

CHECK_JSON=$(docker exec e2e-derp /usr/local/bin/keel-control check --manifest /var/lib/keelscale/tailnet.hujson --json)
if printf '%s' "$CHECK_JSON" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d.get("status") == "ok" and d.get("domain") == "e2e.test" and d.get("static_nodes", 0) >= 3, d
'; then
  say "ok: keel-control export-headscale + keel-control check validated tailnet.hujson"
else
  bad "keel-control check unexpected summary: $CHECK_JSON"
fi

docker exec e2e-derp cp /var/lib/keelscale/tailnet.hujson /var/lib/keelscale/tailnet.hujson.open
KEEL_CTL="http://$DERP_IP:8081"
docker exec e2e-derp sh -eu -c '
  /usr/local/bin/keel-control \
    --manifest /var/lib/keelscale/tailnet.hujson \
    --listen 0.0.0.0:8081 \
    --allow-insecure-http \
    --noise-key-path /var/lib/keelscale/control-noise.key \
    --authorized-keys-out /var/lib/keelscale/derp-authorized.keys \
    --derper-pid-file /var/run/keelscale/derper.pid \
    --log-level debug > /var/log/keel-control.log 2>&1 &
  echo $! > /var/run/keelscale/control.pid
'
wait_for "keel-control answers /health on $KEEL_CTL/health" 15 \
  docker exec e2e-a curl -sf "$KEEL_CTL/health"

# Stop Headscale completely to prove 100% standalone operation with ZERO auth key re-enrollment.
docker stop e2e-hs >/dev/null
say "ok: stopped e2e-hs; cutting over e2e-derp, e2e-a, and e2e-b to keel-control with zero auth keys"

docker exec e2e-derp keel up --login-server "$KEEL_CTL" --hostname e2e-derp >/dev/null
docker exec e2e-a keel up --login-server "$KEEL_CTL" --hostname e2e-a >/dev/null
docker exec e2e-b keel up --login-server "$KEEL_CTL" --hostname e2e-b >/dev/null

wait_for "e2e-derp Running on keel-control (zero-reauth)" 25 derp_running
wait_for "e2e-a Running on keel-control (zero-reauth)" 25 node_running e2e-a
wait_for "e2e-b Running on keel-control (zero-reauth)" 25 node_running e2e-b

A_IP_AFTER=$(docker exec e2e-a keel ip -4 | tr -d ' \r\n')
B_IP_AFTER=$(docker exec e2e-b keel ip -4 | tr -d ' \r\n')
if [ "$A_IP_AFTER" = "$A_IP" ] && [ "$B_IP_AFTER" = "$B_IP" ]; then
  say "ok: zero-reauth cutover preserved tailnet IPs ($A_IP, $B_IP)"
else
  bad "tailnet IPs drifted after keel-control cutover: $A_IP -> $A_IP_AFTER, $B_IP -> $B_IP_AFTER"
fi

wait_for "disco direct path a -> b on keel-control" 20 disco_ok e2e-a "$B_IP"
wait_for "kernel ICMP a -> b on keel-control" 20 icmp_ok e2e-a "$B_IP"
wait_for "kernel ICMP b -> a on keel-control" 20 icmp_ok e2e-b "$A_IP"
wait_for "pre-SIGHUP TCP 18080 open (a -> b)" 10 port_answers e2e-a "$B_IP" 18080 "allow-18080"
wait_for "pre-SIGHUP TCP 18081 open (a -> b)" 10 port_answers e2e-a "$B_IP" 18081 "deny-18081"

# Live SIGHUP ACL reload: restrict policy to tcp:18080 only without restarting keel-control or nodes.
docker exec e2e-derp cat /var/lib/keelscale/tailnet.hujson.open \
  | python3 -c '
import json, sys
m = json.load(sys.stdin)
m["acls"] = [{"action": "accept", "proto": "tcp", "src": ["*"], "dst": ["*:18080"]}]
json.dump(m, sys.stdout, indent=2)
' | docker exec -i e2e-derp sh -eu -c 'cat > /var/lib/keelscale/tailnet.hujson'
docker exec e2e-derp /usr/local/bin/keel-control check --manifest /var/lib/keelscale/tailnet.hujson >/dev/null
docker exec e2e-derp sh -eu -c 'kill -HUP "$(cat /var/run/keelscale/control.pid)"'

wait_for "SIGHUP live ACL blocks ICMP a -> b" 20 not_icmp_ok e2e-a "$B_IP"
wait_for "SIGHUP live ACL keeps TCP 18080 open a -> b" 10 port_answers e2e-a "$B_IP" 18080 "allow-18080"
if [ -z "$(tcp_probe e2e-a "$B_IP" 18081 || true)" ]; then
  say "ok: SIGHUP live ACL blocks TCP 18081 a -> b"
else
  bad "SIGHUP live ACL unexpectedly allowed TCP 18081 a -> b"
fi

# Negative control: corrupt manifest + SIGHUP must fail closed while retaining active restricted ACL.
docker exec e2e-derp sh -eu -c 'printf "{ broken_hujson\n" > /var/lib/keelscale/tailnet.hujson && kill -HUP "$(cat /var/run/keelscale/control.pid)"'
wait_for "keel-control logs rejected invalid manifest reload" 10 \
  docker exec e2e-derp grep -q "retaining previous active manifest" /var/log/keel-control.log
if port_answers e2e-a "$B_IP" 18080 "allow-18080" && not_icmp_ok e2e-a "$B_IP"; then
  say "ok: invalid SIGHUP reload retained previous active ACL without dropping streams"
else
  bad "invalid SIGHUP reload disrupted active manifest enforcement"
fi

# Restore open manifest + SIGHUP and verify live recovery of ICMP and TCP 18081.
docker exec e2e-derp sh -eu -c 'cp /var/lib/keelscale/tailnet.hujson.open /var/lib/keelscale/tailnet.hujson && kill -HUP "$(cat /var/run/keelscale/control.pid)"'
wait_for "SIGHUP restored open ACL allows ICMP a -> b" 20 icmp_ok e2e-a "$B_IP"
wait_for "SIGHUP restored open ACL allows TCP 18081 a -> b" 15 port_answers e2e-a "$B_IP" 18081 "deny-18081"

# Dynamic `bootstrap_keys` onboarding + `keel-control` full process restart persistence verification:
# Remove `e2e-b` from static `nodes`, enroll `e2e-b` dynamically via `bootstrap_keys` (`ephemeral: false`),
# restart `keel-control` completely, and verify `e2e-b` reconnects WITH ZERO AUTH KEY (`control-state.json`).
E2E_BOOTSTRAP_SECRET="keel-e2e-bootstrap-fixture-secret"
E2E_BOOTSTRAP_SHA=$(printf '%s' "$E2E_BOOTSTRAP_SECRET" | python3 -c 'import hashlib, sys; print("sha256:" + hashlib.sha256(sys.stdin.buffer.read()).hexdigest())')
docker exec e2e-derp cat /var/lib/keelscale/tailnet.hujson.open \
  | python3 -c '
import json, sys
bk_sha = sys.argv[1]
m = json.load(sys.stdin)
m["nodes"] = [n for n in m.get("nodes", []) if n.get("name") != "e2e-b"]
m.setdefault("tagOwners", {})["tag:e2e-dyn"] = ["admin@e2e.test"]
if not m.get("users"):
    m["users"] = [{"id": 1, "login_name": "admin@e2e.test"}]
else:
    m["tagOwners"]["tag:e2e-dyn"] = [m["users"][0]["login_name"]]
m["bootstrap_keys"] = [{"name": "e2e-b-dyn", "key_sha256": bk_sha, "tags": ["tag:e2e-dyn"], "ephemeral": false if False else False}]
json.dump(m, sys.stdout, indent=2)
' "$E2E_BOOTSTRAP_SHA" | docker exec -i e2e-derp sh -eu -c 'cat > /var/lib/keelscale/tailnet.hujson'
docker exec e2e-derp /usr/local/bin/keel-control check --manifest /var/lib/keelscale/tailnet.hujson >/dev/null
docker exec e2e-derp sh -eu -c 'kill -HUP "$(cat /var/run/keelscale/control.pid)"'

docker exec -e KEEL_AUTHKEY="$E2E_BOOTSTRAP_SECRET" e2e-b \
  keel up --login-server "$KEEL_CTL" --hostname e2e-b --force-reauth >/dev/null
wait_for "e2e-b dynamically enrolled via bootstrap_keys on keel-control" 20 node_running e2e-b
B_DYN_IP=$(docker exec e2e-b keel ip -4 | tr -d ' \r\n')
wait_for "control-state.json persisted dynamic e2e-b (0600)" 10 \
  docker exec e2e-derp sh -eu -c 'test "$(stat -c %a /var/lib/keelscale/control-state.json 2>/dev/null)" = "600"'
wait_for "ICMP a -> dynamic b before keel-control restart" 20 icmp_ok e2e-a "$B_DYN_IP"

# Kill and restart `keel-control` process completely, then bounce `e2e-b` session WITH NO KEEL_AUTHKEY.
# Note: container PID 1 is `keelscaled` (not an init reaper), so an exited `docker exec` child stays
# in `State: Z (zombie)` where `kill -0` still returns 0; check `/proc/$OLD_PID/status` for `Z`.
docker exec e2e-derp sh -eu -c '
  OLD_PID=$(cat /var/run/keelscale/control.pid)
  kill -TERM "$OLD_PID" 2>/dev/null || true
  i=0
  while [ -r "/proc/$OLD_PID/status" ] && ! grep -q "^State:[[:space:]]*Z" "/proc/$OLD_PID/status" 2>/dev/null; do
    i=$((i + 1))
    if [ "$i" -ge 50 ]; then
      kill -KILL "$OLD_PID" 2>/dev/null || true
      break
    fi
    sleep 0.1
  done
  /usr/local/bin/keel-control \
    --manifest /var/lib/keelscale/tailnet.hujson \
    --listen 0.0.0.0:8081 \
    --allow-insecure-http \
    --noise-key-path /var/lib/keelscale/control-noise.key \
    --authorized-keys-out /var/lib/keelscale/derp-authorized.keys \
    --derper-pid-file /var/run/keelscale/derper.pid \
    --log-level debug </dev/null >> /var/log/keel-control.log 2>&1 &
  echo $! > /var/run/keelscale/control.pid
'
wait_for "restarted keel-control answers /health" 15 \
  docker exec e2e-a curl -sf "$KEEL_CTL/health"
docker exec e2e-b keel down >/dev/null
docker exec e2e-b keel up --login-server "$KEEL_CTL" --hostname e2e-b >/dev/null
wait_for "dynamic e2e-b reconnects after keel-control restart with zero auth key" 20 node_running e2e-b
B_DYN_IP_AFTER=$(docker exec e2e-b keel ip -4 | tr -d ' \r\n')
if [ "$B_DYN_IP_AFTER" = "$B_DYN_IP" ]; then
  say "ok: dynamic bootstrap node preserved tailnet IP ($B_DYN_IP) across keel-control process restart"
else
  bad "dynamic bootstrap node IP changed across keel-control restart: $B_DYN_IP -> $B_DYN_IP_AFTER"
fi
wait_for "ICMP a -> dynamic b after keel-control restart" 20 icmp_ok e2e-a "$B_DYN_IP"
wait_for "TCP 18080 a -> dynamic b after keel-control restart" 15 port_answers e2e-a "$B_DYN_IP" 18080 "allow-18080"

# ---- Resource Footprint & FD Leak Gate (`VmRSS` & `/proc/<pid>/fd`) ----
E2E_MAX_RSS_KB="${E2E_MAX_RSS_KB:-32768}"
E2E_MAX_DERP_RSS_KB="${E2E_MAX_DERP_RSS_KB:-24576}"
E2E_MAX_FDS="${E2E_MAX_FDS:-64}"
check_proc_budget() {
  _ctr=$1; _pid=$2; _max_rss=$3; _label=$4
  _rss=$(docker exec "$_ctr" awk '/^VmRSS:/ {print $2}' "/proc/$_pid/status" 2>/dev/null | tr -d '\r\n')
  _fds=$(docker exec "$_ctr" sh -c "ls -1 /proc/$_pid/fd 2>/dev/null | wc -l" | tr -d ' \r\n')
  case "${_rss:-}:${_fds:-}" in
    *[!0-9:]*|""|*:) bad "$_label missing /proc/$_pid stats (rss='${_rss:-}' fds='${_fds:-}')" ; return ;;
  esac
  if [ "$_rss" -le "$_max_rss" ] && [ "$_fds" -le "$E2E_MAX_FDS" ]; then
    say "ok: $_label footprint rss=${_rss}kB (<=${_max_rss}kB) fds=${_fds} (<=${E2E_MAX_FDS})"
  else
    bad "$_label footprint exceeded budget: rss=${_rss}kB (max ${_max_rss}kB) fds=${_fds} (max ${E2E_MAX_FDS})"
  fi
}
check_proc_budget e2e-a 1 "$E2E_MAX_RSS_KB" "e2e-a keelscaled"
check_proc_budget e2e-b 1 "$E2E_MAX_RSS_KB" "e2e-b keelscaled"
DERPER_PID=$(docker exec e2e-derp cat /var/run/keelscale/derper.pid 2>/dev/null | tr -d ' \r\n' || true)
if [ -n "$DERPER_PID" ]; then
  check_proc_budget e2e-derp "$DERPER_PID" "$E2E_MAX_DERP_RSS_KB" "e2e-derp keel-derper"
else
  bad "e2e-derp missing /var/run/keelscale/derper.pid"
fi
CONTROL_PID=$(docker exec e2e-derp cat /var/run/keelscale/control.pid 2>/dev/null | tr -d ' \r\n' || true)
if [ -n "$CONTROL_PID" ]; then
  check_proc_budget e2e-derp "$CONTROL_PID" "$E2E_MAX_DERP_RSS_KB" "e2e-derp keel-control"
else
  bad "e2e-derp missing /var/run/keelscale/control.pid"
fi

if [ "$FAIL" -eq 0 ]; then
  say "PASS: register, netmap, STUN, disco, TUN host networking, kernel data plane, self-heal, pinned-TLS DERP relay, direct upgrade, force-reauth, MagicDNS, live ACL filter, keel debug drops, NoSNAT subnet router, keel ip/whois/set, OpenWrt dnsmasq split-DNS, exit-node & PeerAPI DoH :53880, encrypted DoH upstream, HA subnet router PingRequest failover, Geneve UDP Peer Relay, --exit-node=auto failover & standalone declarative keel-control zero-reauth migration + SIGHUP reload"
else
  echo "[e2e] FAIL" >&2
fi
exit "$FAIL"
