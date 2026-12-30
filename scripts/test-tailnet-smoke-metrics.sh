#!/bin/sh
# Offline zero-network regression tests for Task 2:
#   - Full-fleet node `keel debug metrics` smoke gate (including <0.9.8 skip)
#   - `keel-derper` public :<derp_port>/metrics == 404 isolation
#   - `keel-derper` local /metrics discovery (systemd, OpenRC /etc/conf.d/derper-*, /proc/$DPID/cmdline)
#   - TLS + Bearer token (-K - stdin) + walk_namei / symlink / permission guards
#   - Default --metrics-listen 127.0.0.1:9093 in scripts/init/keel-derper.{service,openrc}
set -eu
umask 077

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
SMOKE_SRC="$ROOT/scripts/tailnet-smoke.sh"

# Choose dash when available (matching Ubuntu CI /bin/sh) unless SH_BIN is explicitly provided.
if [ -z "${SH_BIN:-}" ]; then
  if command -v dash >/dev/null 2>&1; then
    SH_BIN="dash"
  else
    SH_BIN="sh"
  fi
fi
export SH_BIN

# Use /tmp so paths strictly satisfy clean absolute path validation (`[A-Za-z0-9._/-]`).
TMP=$(mktemp -d "/tmp/keel-smoke-metrics-test.XXXXXX")
cleanup() { rm -rf "$TMP"; }
trap cleanup EXIT HUP INT TERM

fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
ok()   { printf 'ok: %s\n' "$*"; }

chmod 0700 "$TMP"
mkdir -p "$TMP/localbin" "$TMP/nodebin" "$TMP/nodes" "$TMP/state"
chmod 0700 "$TMP/localbin" "$TMP/nodebin" "$TMP/nodes" "$TMP/state"

# 1. Mock local tools (`ssh`, `curl`, `openssl`, `python3` passes through except DNS/STUN)
cat > "$TMP/localbin/ssh" <<'SH_SSH'
#!/bin/sh
set -eu
stdin_null=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    -n) stdin_null=1; shift ;;
    -4|-6) shift ;;
    -o|-p|-l) shift 2 ;;
    -*) echo "mock ssh: unsupported flag $1" >&2; exit 255 ;;
    *) break ;;
  esac
done
[ "$#" -ge 2 ] || { echo "mock ssh: missing target or command" >&2; exit 255; }
target="$1"
shift
remote_cmd="$*"
cmd_bytes=$(printf '%s' "$remote_cmd" | wc -c | tr -d ' ')
if [ "$cmd_bytes" -gt 9000 ]; then
  echo "mock ssh (dropbear): Exit: String too long (${cmd_bytes} > 9000)" >&2
  exit 255
fi
node="${target#*@}"
node_root="$TEST_TMP/nodes/$node/root"
[ -d "$node_root" ] || { echo "mock ssh: unknown host $node" >&2; exit 255; }
printf '%s|%s\n' "$node" "$(printf '%s' "$remote_cmd" | tr '\n' ' ')" >> "$TEST_TMP/state/ssh_calls.log"
export MOCK_NODE="$node"
export KEEL_DEPLOY_CONTROL_NODE_ROOT="$node_root"
export PATH="$TEST_TMP/nodebin:$PATH"
if [ "$stdin_null" = "1" ]; then
  exec "$SH_BIN" -c "$remote_cmd" </dev/null
fi
case "$remote_cmd" in
  *"_ks_s=\$(cat)"*)
    if [ -f "$TEST_TMP/state/truncate_stdin.$node" ]; then
      in_file="$TEST_TMP/state/ssh_trunc.$$"
      cat > "$in_file"
      # Strip final 5 lines (removing #__KEEL_SMOKE_EOF_...__ trailer mid-script).
      python3 - "$in_file" <<'PY_TR'
import sys
lines = open(sys.argv[1], encoding="utf-8").read().splitlines(True)
keep = lines[:max(1, len(lines) - 5)]
open(sys.argv[1], "w", encoding="utf-8").writelines(keep)
PY_TR
      rc=0
      "$SH_BIN" -c "$remote_cmd" < "$in_file" || rc=$?
      rm -f "$in_file"
      printf '%s\n' "$rc" > "$TEST_TMP/state/trunc_rc.$node"
      exit "$rc"
    fi
    ;;
esac
exec "$SH_BIN" -c "$remote_cmd"
SH_SSH

cat > "$TMP/localbin/curl" <<'SH_CURL'
#!/bin/sh
set -eu
max_redirs=""
noproxy=""
proto=""
prev=""
last=""
for a in "$@"; do
  if [ "$prev" = "--max-redirs" ]; then max_redirs="$a"; fi
  if [ "$prev" = "--noproxy" ]; then noproxy="$a"; fi
  if [ "$prev" = "--proto" ]; then proto="$a"; fi
  prev="$a"
  last="$a"
done
case "$last" in
  https://derp*.example.test:8443/metrics)
    if [ "${1:-}" != "-q" ]; then
      echo "local derp /metrics curl invoked without -q first arg: $*" >&2
      exit 99
    fi
    printf '%s|%s|%s|%s\n' "$last" "$max_redirs" "$noproxy" "$proto" >> "$TEST_TMP/state/pub_derp_metrics_calls.log"
    if [ "$max_redirs" != "0" ] || [ "$noproxy" != "*" ] || [ "$proto" != "=https" ]; then
      echo "local derp /metrics curl missing --max-redirs 0 / --noproxy '*' / --proto =https: $*" >&2
      exit 98
    fi
    if [ -f "$TEST_TMP/state/pub_derp_metrics_fail" ]; then
      printf '000'
      exit 7
    fi
    if [ -f "$TEST_TMP/state/pub_derp_metrics_code" ]; then
      cat "$TEST_TMP/state/pub_derp_metrics_code"
    else
      printf '404'
    fi
    ;;
  */metrics)
    if [ "${1:-}" != "-q" ]; then
      echo "local /metrics curl invoked without -q first arg: $*" >&2
      exit 99
    fi
    printf '404'
    ;;
  *)
    printf '200'
    ;;
esac
SH_CURL

cat > "$TMP/localbin/openssl" <<'SH_OSSL'
#!/bin/sh
set -eu
case "$*" in
  *"s_client"*)
    printf 'subject=CN=mock\n'
    ;;
  *"x509"*"-enddate"*)
    # Far-future cert expiry so cert-remaining check passes deterministically.
    printf 'notAfter=Dec 31 23:59:59 2035 GMT\n'
    ;;
  *)
    exec /usr/bin/openssl "$@"
    ;;
esac
SH_OSSL

cat > "$TMP/localbin/python3" <<'SH_PY'
#!/bin/sh
set -eu
# Intercept only the STUN UDP probe snippet (which imports struct/socket and sends 0x2112A442).
if [ "${1:-}" = "-c" ]; then
  case "${2:-}" in
    *"0x2112A442"*)
      printf '12ms\n'
      exit 0
      ;;
  esac
fi
if [ -x /usr/bin/python3 ]; then
  exec /usr/bin/python3 "$@"
fi
if [ -x /opt/homebrew/bin/python3 ]; then
  exec /opt/homebrew/bin/python3 "$@"
fi
exec python3 "$@"
SH_PY

chmod 0755 "$TMP/localbin/ssh" "$TMP/localbin/curl" "$TMP/localbin/openssl" "$TMP/localbin/python3"

# 2. Mock remote nodebin tools
cat > "$TMP/nodebin/sudo" <<'SH_SUDO'
#!/bin/sh
set -eu
[ "${1:-}" = "-n" ] || exit 1
shift
exec "$@"
SH_SUDO

cat > "$TMP/nodebin/pidof" <<'SH_PIDOF'
#!/bin/sh
set -eu
proc="${1:-}"
R="${KEEL_DEPLOY_CONTROL_NODE_ROOT:?}"
if [ -f "$R/run/${proc}.pid" ]; then
  cat "$R/run/${proc}.pid"
  exit 0
fi
exit 1
SH_PIDOF

cat > "$TMP/nodebin/systemctl" <<'SH_SYSTEMCTL'
#!/bin/sh
set -eu
R="${KEEL_DEPLOY_CONTROL_NODE_ROOT:?}"
op="${1:-}"; shift || true
if [ "$op" = "is-active" ]; then
  [ "${1:-}" = "--quiet" ] && shift
  u="${1%.service}"
  [ -f "$R/state/${u}.active" ]
  exit $?
fi
exit 1
SH_SYSTEMCTL

cat > "$TMP/nodebin/rc-service" <<'SH_RCSVC'
#!/bin/sh
set -eu
R="${KEEL_DEPLOY_CONTROL_NODE_ROOT:?}"
svc="${1%.service}"
op="${2:-}"
if [ "$op" = "status" ]; then
  [ -f "$R/state/${svc}.active" ]
  exit $?
fi
exit 1
SH_RCSVC

cat > "$TMP/nodebin/ip" <<'SH_IP'
#!/bin/sh
set -eu
R="${KEEL_DEPLOY_CONTROL_NODE_ROOT:?}"
case "$*" in
  "-4 addr show dev "*)
    printf '2: keel0: <POINTOPOINT,UP,LOWER_UP>\n    inet 100.64.0.10/32 scope global keel0\n'
    ;;
  "-4 route show table 5280"*)
    printf '100.64.0.0/10 dev keel0 scope link\n'
    ;;
  "-4 rule show"*)
    printf '5265:\tfrom all lookup 5280\n'
    ;;
  "-o addr show"*)
    if [ -f "$R/state/if_addrs.txt" ]; then
      cat "$R/state/if_addrs.txt"
    fi
    ;;
  *)
    exit 0
    ;;
esac
SH_IP

cat > "$TMP/nodebin/df" <<'SH_DF'
#!/bin/sh
printf 'Filesystem 1048576-blocks Used Available Capacity Mounted on\n'
printf '/dev/sda1 2048 1024 1024 50%% /\n'
SH_DF

cat > "$TMP/nodebin/sha256sum" <<'SH_SHA'
#!/bin/sh
if [ -x /usr/bin/sha256sum ]; then
  exec /usr/bin/sha256sum "$@"
fi
exec /usr/bin/shasum -a 256 "$@"
SH_SHA

cat > "$TMP/nodebin/timeout" <<'SH_TO'
#!/bin/sh
shift
exec "$@"
SH_TO

cat > "$TMP/nodebin/nc" <<'SH_NC'
#!/bin/sh
exit 0
SH_NC

cat > "$TMP/nodebin/openssl" <<'SH_NOSSL'
#!/bin/sh
set -eu
case "$*" in
  *"s_client"*) printf 'subject=CN=mock\n' ;;
  *"x509"*"-enddate"*) printf 'notAfter=Dec 31 23:59:59 2035 GMT\n' ;;
  *) exec /usr/bin/openssl "$@" ;;
esac
SH_NOSSL

cat > "$TMP/nodebin/python3" <<'SH_NPY'
#!/bin/sh
set -eu
if [ "${1:-}" = "-c" ]; then
  case "${2:-}" in
    *"0x2112A442"*)
      printf '15ms\n'
      exit 0
      ;;
  esac
fi
if [ -x /usr/bin/python3 ]; then
  exec /usr/bin/python3 "$@"
fi
if [ -x /opt/homebrew/bin/python3 ]; then
  exec /opt/homebrew/bin/python3 "$@"
fi
exec python3 "$@"
SH_NPY

cat > "$TMP/nodebin/keel" <<'SH_KEEL_PATH'
#!/bin/sh
R="${KEEL_DEPLOY_CONTROL_NODE_ROOT:?}"
exec "$R/usr/local/bin/keel" "$@"
SH_KEEL_PATH

cat > "$TMP/nodebin/tailscale" <<'SH_TS_PATH'
#!/bin/sh
printf 'pong from node-b (100.64.0.11) via 198.51.100.20:41641 in 12ms\n'
SH_TS_PATH

cat > "$TMP/nodebin/curl" <<'SH_NCURL'
#!/bin/sh
set -eu
use_stdin_cfg=0
max_redirs=""
noproxy=""
proto=""
write_out=""
cacert_seen=""
resolve_seen=""
prev=""
last=""
for a in "$@"; do
  if [ "$prev" = "-K" ] && [ "$a" = "-" ]; then use_stdin_cfg=1; fi
  if [ "$prev" = "--max-redirs" ]; then max_redirs="$a"; fi
  if [ "$prev" = "--noproxy" ]; then noproxy="$a"; fi
  if [ "$prev" = "--proto" ]; then proto="$a"; fi
  if [ "$prev" = "-w" ]; then write_out="$a"; fi
  if [ "$prev" = "--cacert" ]; then cacert_seen="$a"; fi
  if [ "$prev" = "--resolve" ]; then resolve_seen="$a"; fi
  prev="$a"
  last="$a"
done
case "$last" in
  https://derp*.example.test:8443/metrics)
    if [ "${1:-}" != "-q" ]; then
      echo "remote probe derp /metrics curl invoked without -q first arg: $*" >&2
      exit 99
    fi
    printf '%s|%s|%s|%s|%s\n' "$MOCK_NODE" "$last" "$max_redirs" "$noproxy" "$proto" >> "$TEST_TMP/state/pub_derp_metrics_calls.log"
    if [ "$max_redirs" != "0" ] || [ "$noproxy" != "*" ] || [ "$proto" != "=https" ]; then
      echo "remote probe derp /metrics curl missing --max-redirs 0 / --noproxy '*' / --proto =https: $*" >&2
      exit 98
    fi
    if [ -f "$TEST_TMP/state/pub_derp_probe_code" ]; then
      cat "$TEST_TMP/state/pub_derp_probe_code"
    else
      printf '404'
    fi
    ;;
  */metrics)
    if [ "${1:-}" != "-q" ]; then
      echo "remote local /metrics curl invoked without -q first arg: $*" >&2
      exit 99
    fi
    want_proto="=https"
    case "$last" in http://*) want_proto="=http" ;; esac
    if [ "$max_redirs" != "0" ] || [ "$noproxy" != "*" ] || [ "$proto" != "$want_proto" ]; then
      echo "remote local /metrics curl missing --max-redirs 0 / --noproxy '*' / --proto $want_proto: $*" >&2
      exit 98
    fi
    case "$MOCK_NODE" in
      hs-*)
        R="${KEEL_DEPLOY_CONTROL_NODE_ROOT:?}"
        if [ -f "$R/state/ctrl_metrics_body" ]; then
          cat "$R/state/ctrl_metrics_body"
          exit 0
        fi
        # Simulate unconfigured control /metrics unless explicitly populated by test.
        exit 7
        ;;
    esac
    printf '%s\n' "$*" > "$TEST_TMP/state/${MOCK_NODE}.curl_argv"
    printf '%s|%s|%s\n' "$last" "$resolve_seen" "$cacert_seen" > "$TEST_TMP/state/${MOCK_NODE}.curl_meta"
    if [ "$use_stdin_cfg" = "1" ]; then
      cat > "$TEST_TMP/state/${MOCK_NODE}.curl_stdin"
    else
      rm -f "$TEST_TMP/state/${MOCK_NODE}.curl_stdin"
    fi
    R="${KEEL_DEPLOY_CONTROL_NODE_ROOT:?}"
    if [ -f "$R/state/metrics_curl_rc" ]; then
      exit "$(cat "$R/state/metrics_curl_rc")"
    fi
    if [ -f "$R/state/metrics_body" ]; then
      cat "$R/state/metrics_body"
      if [ "$write_out" = '\n%{http_code}' ]; then
        if [ -f "$R/state/metrics_http_code" ]; then
          printf '\n%s' "$(cat "$R/state/metrics_http_code")"
        else
          printf '\n200'
        fi
      fi
      exit 0
    fi
    exit 7
    ;;
  *)
    printf '200'
    ;;
esac
SH_NCURL

chmod 0755 "$TMP/nodebin/sudo" "$TMP/nodebin/pidof" "$TMP/nodebin/systemctl" \
  "$TMP/nodebin/rc-service" "$TMP/nodebin/ip" "$TMP/nodebin/df" \
  "$TMP/nodebin/sha256sum" "$TMP/nodebin/timeout" "$TMP/nodebin/nc" \
  "$TMP/nodebin/openssl" "$TMP/nodebin/python3" "$TMP/nodebin/keel" \
  "$TMP/nodebin/tailscale" "$TMP/nodebin/curl"

# 3. Trusted known_hosts & fleet inventory (3 control hosts, 2 fleet nodes, 2 DERP relays)
printf 'hs-primary ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB\n' > "$TMP/known_hosts"
chmod 0600 "$TMP/known_hosts"

cat > "$TMP/fleet.env" <<EOF
FLEET_CONFIGURED=1
FLEET_SSH_KNOWN_HOSTS=$TMP/known_hosts
HS_DOMAIN=hs.example.test
HS_PRIMARY_HOST=hs-primary
HS_PRIMARY_IP=198.51.100.10
HS_STANDBY_CN_HOST=hs-standby-cn
HS_STANDBY_CN_IP=198.51.100.11
HS_STANDBY_INTL_HOST=hs-standby-intl
HS_STANDBY_INTL_IP=203.0.113.10
HS_SUDO_HOSTS=""
HS_SYSTEMD_HOSTS="hs-primary hs-standby-cn hs-standby-intl"
DERP_PORT=8443
DERP_STUN_PORT=3478
DERP_HK_NAME=derp-1
DERP_HK_LABEL=derp-1
DERP_HK_ID=900
DERP_HK_HOST=derp1.example.test
DERP_HK_PROBE_HOST=node-a
DERP_JP_NAME=derp-2
DERP_JP_LABEL=derp-2
DERP_JP_ID=901
DERP_JP_HOST=derp2.example.test
DERP_SG_NAME=derp-3
DERP_SG_LABEL=derp-3
DERP_SG_ID=902
DERP_SG_HOST=derp3.example.test
FLEET_DERP_RELAYS="derp-1:x86_64:systemd:0:derper-1:derp1.example.test:3478:/etc/derper/authorized_keys derp-2:x86_64:openrc:0:derper-2:derp2.example.test:3478:/etc/derper/authorized_keys"
FLEET_DERP_REQUIRE_AUTHKEYS=1
SMOKE_CN_PROBE_HOST=node-a
SMOKE_PING_FROM=node-a
SMOKE_PING_TARGET=node-b
SMOKE_PING_LABEL="node-a->node-b ping"
SMOKE_TCP_TARGETS="100.64.0.11:22"
FLEET_MIN_NODES_ONLINE=2
SMOKE_MIN_ROOT_FREE_MB=150
SMOKE_MIN_CERT_DAYS=14
SMOKE_MAX_BACKUP_AGE_SEC=129600
SMOKE_OFFSITE_BACKUP_HOST=hs-standby-intl
HS_BACKUP_OFFSITE_DIR=$TMP/nodes/hs-standby-intl/root/var/backups/keel-control
FLEET_CANARY_NODES="node-a"
FLEET_VPS_NODES="node-b"
FLEET_ROUTER_NODES=""
FLEET_SMOKE_NODES="node-a node-b"
FLEET_SMOKE_SUDO_NODES=""
EOF
chmod 0600 "$TMP/fleet.env"

setup_ctrl_node() {
  _n="$1"
  _role="$2"
  _svc="$3"
  R="$TMP/nodes/$_n/root"
  rm -rf "$R"
  mkdir -p "$R/usr/local/bin" "$R/etc/keelscale" "$R/var/backups/keel-control"
  chmod 0700 "$TMP/nodes/$_n" "$R" "$R/etc/keelscale"
  printf '0600\n' > "$R/etc/keelscale/ha.env"
  chmod 0600 "$R/etc/keelscale/ha.env"
  printf '{"domain":"tail.example.test"}\n' > "$R/etc/keelscale/tailnet.hujson"
  printf 'dummy-key\n' > "$R/var/lib-placeholder"
  mkdir -p "$R/var/lib/keelscale"
  printf 'noise\n' > "$R/var/lib/keelscale/control-noise.key"
  chmod 0600 "$R/var/lib/keelscale/control-noise.key"
  printf '{"version":1}\n' > "$R/var/lib/keelscale/control-state.json"
  chmod 0600 "$R/var/lib/keelscale/control-state.json"
  cat > "$R/usr/local/bin/keel-control-ha.sh" <<EOF_HA
#!/bin/sh
printf 'node=%s role=%s leader=hs-primary term=7 quorum_lost_since=0 unhealthy_since=0 service=%s daemon=active lease_until=2000 now=1000 lease_secs=30 last_heartbeat=995\n' "$_n" "$_role" "$_svc"
EOF_HA
  cat > "$R/usr/local/bin/keel-control" <<'EOF_KC'
#!/bin/sh
R="${KEEL_DEPLOY_CONTROL_NODE_ROOT:?}"
mkdir -p "$R/state"
printf '%s\n' "${1:-}" >> "$R/state/kc_calls.log"
case "${1:-}" in
  health) printf '{"status":"ok","version":"0.9.9","manifestValid":true,"stateReadable":true,"dynamicNodes":2}\n' ;;
  nodes)  printf '[{"name":"node-a"},{"name":"node-b"}]\n' ;;
  *) exit 1 ;;
esac
EOF_KC
  cat > "$R/usr/sbin_sshd_placeholder" <<'EOF_S'
ok
EOF_S
  mkdir -p "$R/usr/sbin"
  cat > "$R/usr/sbin/sshd" <<'EOF_SSHD'
#!/bin/sh
printf 'pubkeyauthentication yes\npasswordauthentication no\nkbdinteractiveauthentication no\npermitrootlogin prohibit-password\n'
EOF_SSHD
  chmod 0755 "$R/usr/local/bin/keel-control-ha.sh" "$R/usr/local/bin/keel-control" "$R/usr/sbin/sshd"
  if [ "$_n" = "hs-standby-intl" ]; then
    printf 'backup-payload\n' > "$R/var/backups/keel-control/state.json"
    _sha=$(sh -c 'if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi' _ "$R/var/backups/keel-control/state.json" | awk '{print $1}')
    printf '%s  state.json\n' "$_sha" > "$R/var/backups/keel-control/sha256-20261229-000000.txt"
  fi
}

setup_fleet_node() {
  _n="$1"
  _ver="$2"
  _tun_q="$3"
  _acl="$4"
  _bh_det="$5"
  _bh_clr="$6"
  _warm="$7"
  R="$TMP/nodes/$_n/root"
  rm -rf "$R"
  mkdir -p "$R/usr/local/bin" "$R/usr/sbin" "$R/proc/1/ns" "$R/proc/200/ns" "$R/proc/200/fd" \
    "$R/proc/net" "$R/sys/class/net/keel0" "$R/run" "$R/state"
  chmod 0700 "$TMP/nodes/$_n" "$R"
  printf '200\n' > "$R/run/keelscaled.pid"
  ln -s "mnt:[4026531840]" "$R/proc/1/ns/mnt"
  ln -s "mnt:[4026531840]" "$R/proc/200/ns/mnt"
  printf 'Name:\tkeelscaled\nUid:\t0\t0\t0\t0\nVmRSS:\t8192 kB\n' > "$R/proc/200/status"
  printf '/usr/local/bin/keelscaled\000--tun\000keel0\000' > "$R/proc/200/cmdline"
  ln -s "socket:[555]" "$R/proc/200/fd/3"
  printf '  sl  local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode ref pointer drops\n' > "$R/proc/net/udp"
  printf '   0: 00000000:0000 00000000:0000 07 00000000:00000000 00:00000000 00000000 0 0 555 2 0 0\n' >> "$R/proc/net/udp"
  : > "$R/proc/net/udp6"
  printf '0x1091\n' > "$R/sys/class/net/keel0/flags"
  printf '%s\n' "$_ver" > "$R/state/ver"
  cat > "$R/state/metrics" <<EOF_NM
# HELP keelscaled_build_info Static build metadata for keelscaled.
# TYPE keelscaled_build_info gauge
keelscaled_build_info{version="$_ver"} 1
# HELP keelscaled_uptime_seconds Monotonic seconds elapsed since keelscaled started.
# TYPE keelscaled_uptime_seconds gauge
keelscaled_uptime_seconds 120
# HELP keelscaled_up 1 if the tailnet engine is in Running state, 0 otherwise.
# TYPE keelscaled_up gauge
keelscaled_up 1
# HELP keelscaled_acl_drops_total Monotonic count of inbound packets dropped.
# TYPE keelscaled_acl_drops_total counter
keelscaled_acl_drops_total $_acl
# HELP keelscaled_tun_queues Active kernel TUN queues attached to the interface.
# TYPE keelscaled_tun_queues gauge
keelscaled_tun_queues $_tun_q
# HELP magicsock_mtu_blackhole_detected Direct candidates flagged for MTU blackhole.
# TYPE magicsock_mtu_blackhole_detected counter
magicsock_mtu_blackhole_detected $_bh_det
# HELP magicsock_mtu_blackhole_cleared Direct candidates that cleared MTU blackhole.
# TYPE magicsock_mtu_blackhole_cleared counter
magicsock_mtu_blackhole_cleared $_bh_clr
# HELP magicsock_peer_relay_warm_wake_sent Warm-wake Disco pings emitted.
# TYPE magicsock_peer_relay_warm_wake_sent counter
magicsock_peer_relay_warm_wake_sent $_warm
EOF_NM
  cat > "$R/usr/local/bin/keel" <<'EOF_KEEL'
#!/bin/sh
R="${KEEL_DEPLOY_CONTROL_NODE_ROOT:?}"
cmd="${1:-}"; shift || true
case "$cmd" in
  status)
    cat <<'EOF_ST'
{
  "backend_state": "Running",
  "tun_name": "keel0",
  "self_node": {
    "tailscale_ips": [
      "100.64.0.10"
    ]
  },
  "peers": [
    {
      "online": true
    }
  ]
}
EOF_ST
    ;;
  ping)
    printf 'pong from node-b (100.64.0.11) via 198.51.100.20:41641 in 12ms\n'
    ;;
  version)
    v=$(cat "$R/state/ver")
    printf 'keelscaled %s (uptime=120s)\n' "$v"
    ;;
  debug)
    if [ "${1:-}" = "metrics" ]; then
      if [ -f "$R/state/metrics_fail" ]; then
        echo "ipc error" >&2
        exit 1
      fi
      cat "$R/state/metrics"
      exit 0
    fi
    exit 1
    ;;
  *)
    exit 1
    ;;
esac
EOF_KEEL
  cat > "$R/usr/sbin/sshd" <<'EOF_NSSH'
#!/bin/sh
printf 'pubkeyauthentication yes\npasswordauthentication no\nkbdinteractiveauthentication no\npermitrootlogin prohibit-password\n'
EOF_NSSH
  chmod 0755 "$R/usr/local/bin/keel" "$R/usr/sbin/sshd"
}

write_derp_metrics() {
  _dst="$1"
  _ver="$2"
  _ak="$3"
  _cert_rem="$4"
  _tls_err="$5"
  _ak_err="$6"
  cat > "$_dst" <<EOF_DM
# HELP keel_derper_build_info Static build metadata for keel-derper.
# TYPE keel_derper_build_info gauge
keel_derper_build_info{version="$_ver"} 1 1766880000000
# HELP keel_derper_uptime_seconds Monotonic seconds elapsed since keel-derper started.
# TYPE keel_derper_uptime_seconds gauge
keel_derper_uptime_seconds 420
# HELP keel_derper_client_verification_enabled 1 if verification is active.
# TYPE keel_derper_client_verification_enabled gauge
keel_derper_client_verification_enabled 1
# HELP keel_derper_clients_active Currently connected DERP client sessions.
# TYPE keel_derper_clients_active gauge
keel_derper_clients_active 3
# HELP keel_derper_authorized_keys Static node keys loaded.
# TYPE keel_derper_authorized_keys gauge
keel_derper_authorized_keys $_ak
# HELP keel_derper_tls_cert_remaining_seconds Seconds remaining before cert expiry.
# TYPE keel_derper_tls_cert_remaining_seconds gauge
keel_derper_tls_cert_remaining_seconds $_cert_rem
# HELP keel_derper_reloads_total Reload outcomes.
# TYPE keel_derper_reloads_total counter
keel_derper_reloads_total{target="tls",result="ok"} 2
keel_derper_reloads_total{target="tls",result="err"} $_tls_err
keel_derper_reloads_total{target="authorized_keys",result="ok"} 2
keel_derper_reloads_total{target="authorized_keys",result="err"} $_ak_err
EOF_DM
}

setup_derp_node() {
  _n="$1"
  _init="$2"
  _svc="$3"
  _ver="$4"
  _cmd_metrics="$5"
  R="$TMP/nodes/$_n/root"
  rm -rf "$R"
  mkdir -p "$R/usr/local/bin" "$R/etc/derper" "$R/etc/systemd/system" "$R/etc/conf.d" \
    "$R/proc/1/ns" "$R/proc/300/ns" "$R/proc/300/fd" "$R/run" "$R/state"
  chmod 0700 "$TMP/nodes/$_n" "$R" "$R/etc/derper"
  chmod 0755 "$R/etc" "$R/etc/systemd" "$R/etc/systemd/system" "$R/etc/conf.d"
  : > "$R/state/${_svc}.active"
  printf '300\n' > "$R/run/keel-derper.pid"
  ln -s "mnt:[4026531840]" "$R/proc/1/ns/mnt"
  ln -s "mnt:[4026531840]" "$R/proc/300/ns/mnt"
  printf 'Name:\tkeel-derper\nUid:\t0\t0\t0\t0\nVmRSS:\t6144 kB\n' > "$R/proc/300/status"
  ln -s "socket:[777]" "$R/proc/300/fd/3"
  # Two valid 64-hex-char nodekeys (all synthetic).
  cat > "$R/etc/derper/authorized_keys" <<'EOF_AK'
nodekey:1111111111111111111111111111111111111111111111111111111111111111
nodekey:2222222222222222222222222222222222222222222222222222222222222222
EOF_AK
  chmod 0600 "$R/etc/derper/authorized_keys"
  if [ -n "$_cmd_metrics" ]; then
    printf '/usr/local/bin/keel-derper\000--authorized-keys-file\000/etc/derper/authorized_keys\000%s' "$_cmd_metrics" \
      | python3 -c 'import sys; data = sys.stdin.buffer.read().replace(b" ", b"\x00"); sys.stdout.buffer.write(data)' \
      > "$R/proc/300/cmdline"
  else
    printf '/usr/local/bin/keel-derper\000--authorized-keys-file\000/etc/derper/authorized_keys\000' > "$R/proc/300/cmdline"
  fi
  printf '%s\n' "$_ver" > "$R/state/ver"
  cat > "$R/usr/local/bin/keel-derper" <<'EOF_KD'
#!/bin/sh
R="${KEEL_DEPLOY_CONTROL_NODE_ROOT:?}"
printf 'keelscaled derper %s\n' "$(cat "$R/state/ver")"
EOF_KD
  chmod 0755 "$R/usr/local/bin/keel-derper"
  # Note: OpenRC/systemd units start empty unless test populates them.
  : > "$R/state/init_kind"
  printf '%s\n' "$_init" > "$R/state/init_kind"
}

# Note: In offline tests we also want check_real_dir_and_ancestors on token/unit files under $TMP
# to pass cleanly (uid 0 or current uid, mode 0700 on $TMP and $R).

reset_all() {
  rm -rf "$TMP/state"/*
  setup_ctrl_node hs-primary leader active
  setup_ctrl_node hs-standby-cn follower inactive
  setup_ctrl_node hs-standby-intl follower inactive
  setup_fleet_node node-a 0.9.9 4 5 2 1 3
  setup_fleet_node node-b 0.9.9 2 3 1 1 1
  setup_derp_node derp-1 systemd derper-1 0.9.9 "--metrics-listen 127.0.0.1:9093"
  setup_derp_node derp-2 openrc derper-2 0.9.9 "--metrics-listen 127.0.0.1:9093"
  write_derp_metrics "$TMP/nodes/derp-1/root/state/metrics_body" 0.9.9 2 "3.3e+06" 0 0
  write_derp_metrics "$TMP/nodes/derp-2/root/state/metrics_body" 0.9.9 2 "3.3e+06" 0 0
}

run_smoke() {
  TEST_TMP="$TMP" \
  KEEL_FLEET_ENV="$TMP/fleet.env" \
  KEEL_DEPLOY_CONTROL_TEST_ROOTS=1 \
  KEEL_SMOKE_FAKE_DNS_A="198.51.100.10" \
  PATH="$TMP/localbin:$PATH" \
  "$SH_BIN" "$SMOKE_SRC" "$@"
}

# ── Test 0: Init templates default to loopback 127.0.0.1:9093 & allow clean disable ──
grep -Eq '^ExecStart=.*--metrics-listen 127\.0\.0\.1:9093([[:space:]]|$)' "$ROOT/scripts/init/keel-derper.service" \
  || fail "scripts/init/keel-derper.service ExecStart must default to --metrics-listen 127.0.0.1:9093"
OPENRC_DEFAULT=$(env -u keel_derper_metrics_args "$SH_BIN" -c '. "$1" 2>/dev/null; printf "%s" "$command_args"' _ "$ROOT/scripts/init/keel-derper.openrc")
case "$OPENRC_DEFAULT" in
  *"--metrics-listen 127.0.0.1:9093"*) ;;
  *) fail "keel-derper.openrc unset keel_derper_metrics_args must default to --metrics-listen 127.0.0.1:9093, got: $OPENRC_DEFAULT" ;;
esac
OPENRC_EMPTY=$(keel_derper_metrics_args="" "$SH_BIN" -c '. "$1" 2>/dev/null; printf "%s" "$command_args"' _ "$ROOT/scripts/init/keel-derper.openrc")
case "$OPENRC_EMPTY" in
  *"--metrics-listen"*) fail "keel-derper.openrc keel_derper_metrics_args='' must cleanly disable metrics, got: $OPENRC_EMPTY" ;;
  *) ;;
esac
OPENRC_OFF=$(keel_derper_metrics_args="--metrics-listen=off" "$SH_BIN" -c '. "$1" 2>/dev/null; printf "%s" "$command_args"' _ "$ROOT/scripts/init/keel-derper.openrc")
case "$OPENRC_OFF" in
  *"--metrics-listen=off"*) ;;
  *) fail "keel-derper.openrc keel_derper_metrics_args='--metrics-listen=off' must pass through, got: $OPENRC_OFF" ;;
esac
ok "keel-derper.service and keel-derper.openrc default to 127.0.0.1:9093 and allow clean disable"

# ── Test 1: Node `keel debug metrics` healthy summary, --verbose columns, <0.9.8 skip, & fail-closed checks ──
reset_all
OUT_OK=$(run_smoke --verbose) || fail "healthy full-fleet smoke failed: $OUT_OK"
case "$OUT_OK" in
  *"fleet keelscaled (2)"*"PASS"*"mtu_bh=1/3"*) ;;
  *) fail "expected fleet keelscaled PASS with mtu_bh=1/3, got: $OUT_OK" ;;
esac
case "$OUT_OK" in
  *"TUN_Q"*"MTU_BH"*) ;;
  *) fail "expected --verbose table header to include TUN_Q and MTU_BH columns, got: $OUT_OK" ;;
esac
case "$OUT_OK" in
  *"derp keel-derper (2)"*"PASS"*"metrics=ok"*) ;;
  *) fail "expected derp keel-derper PASS with metrics=ok, got: $OUT_OK" ;;
esac

# keelscaled_up 0 -> FAIL
reset_all
sed 's/keelscaled_up 1/keelscaled_up 0/' "$TMP/nodes/node-b/root/state/metrics" > "$TMP/m.tmp"
mv -f "$TMP/m.tmp" "$TMP/nodes/node-b/root/state/metrics"
OUT=$(run_smoke || true)
case "$OUT" in
  *"fleet keelscaled (2)"*"FAIL"*"metrics_up_zero"*) ;;
  *) fail "expected metrics_up_zero failure when keelscaled_up=0, got: $OUT" ;;
esac

# version mismatch -> FAIL
reset_all
sed 's/version="0.9.9"/version="0.9.8"/' "$TMP/nodes/node-a/root/state/metrics" > "$TMP/m.tmp"
mv -f "$TMP/m.tmp" "$TMP/nodes/node-a/root/state/metrics"
OUT=$(run_smoke || true)
case "$OUT" in
  *"fleet keelscaled (2)"*"FAIL"*"metrics_ver_mismatch"*) ;;
  *) fail "expected metrics_ver_mismatch when build_info != keel version, got: $OUT" ;;
esac

# IPC failure -> FAIL
reset_all
: > "$TMP/nodes/node-a/root/state/metrics_fail"
OUT=$(run_smoke || true)
case "$OUT" in
  *"fleet keelscaled (2)"*"FAIL"*"metrics_ipc_fail"*) ;;
  *) fail "expected metrics_ipc_fail when keel debug metrics exits 1, got: $OUT" ;;
esac

# Negative / missing / corrupt metric -> FAIL closed
reset_all
sed 's/magicsock_mtu_blackhole_detected 2/magicsock_mtu_blackhole_detected -1/' "$TMP/nodes/node-a/root/state/metrics" > "$TMP/m.tmp"
mv -f "$TMP/m.tmp" "$TMP/nodes/node-a/root/state/metrics"
if run_smoke >/dev/null 2>&1; then fail "negative mtu_blackhole_detected must fail closed"; fi

reset_all
grep -v '^keelscaled_tun_queues ' "$TMP/nodes/node-a/root/state/metrics" > "$TMP/m.tmp"
mv -f "$TMP/m.tmp" "$TMP/nodes/node-a/root/state/metrics"
if run_smoke >/dev/null 2>&1; then fail "missing keelscaled_tun_queues must fail closed"; fi

reset_all
printf '<html>corrupt</html>\n' >> "$TMP/nodes/node-a/root/state/metrics"
if run_smoke >/dev/null 2>&1; then fail "corrupt HTML line in debug metrics must fail closed"; fi

# Mixed-version canary: nodes < 0.9.8 (0.9.7) with failing debug metrics -> PASS with mtu_bh=skip!
reset_all
setup_fleet_node node-a 0.9.7 0 0 0 0 0
setup_fleet_node node-b 0.9.7 0 0 0 0 0
setup_derp_node derp-1 systemd derper-1 0.9.7 "--metrics-listen 127.0.0.1:9093"
setup_derp_node derp-2 openrc derper-2 0.9.7 "--metrics-listen 127.0.0.1:9093"
write_derp_metrics "$TMP/nodes/derp-1/root/state/metrics_body" 0.9.7 2 "3.3e+06" 0 0
write_derp_metrics "$TMP/nodes/derp-2/root/state/metrics_body" 0.9.7 2 "3.3e+06" 0 0
: > "$TMP/nodes/node-a/root/state/metrics_fail"
: > "$TMP/nodes/node-b/root/state/metrics_fail"
OUT_SKIP=$(run_smoke --verbose) || fail "<0.9.8 nodes should skip debug metrics cleanly: $OUT_SKIP"
case "$OUT_SKIP" in
  *"fleet keelscaled (2)"*"PASS"*"mtu_bh=skip"*) ;;
  *) fail "expected mtu_bh=skip for <0.9.8 nodes, got: $OUT_SKIP" ;;
esac
ok "node keel debug metrics checks pass (healthy, --verbose, up=0, ver mismatch, IPC fail, corrupt, <0.9.8 skip)"

# ── Test 2: Public DERP :8443/metrics == 404 isolation ──
for bad_pub in 200 401 302; do
  reset_all
  printf '%s' "$bad_pub" > "$TMP/state/pub_derp_metrics_code"
  OUT=$(run_smoke || true)
  case "$OUT" in
    *"/metrics"*"FAIL"*"public_status=${bad_pub}"*) ;;
    *) fail "public :8443/metrics=$bad_pub must fail closed, got: $OUT" ;;
  esac
done

reset_all
: > "$TMP/state/pub_derp_metrics_fail"
OUT=$(run_smoke || true)
case "$OUT" in
  *"/metrics"*"FAIL"*"public_status=000"*) ;;
  *) fail "public :8443/metrics connection failure must fail closed with 000, got: $OUT" ;;
esac

reset_all
printf '200' > "$TMP/state/pub_derp_probe_code"
OUT=$(run_smoke || true)
case "$OUT" in
  *"derp-1 8443/metrics"*"FAIL"*"public_status=200"*) ;;
  *) fail "probe-host public :8443/metrics=200 must fail closed, got: $OUT" ;;
esac
ok "public DERP :8443/metrics isolation enforces strict HTTP 404 with --max-redirs 0"

# ── Test 3: DERP --metrics-listen in systemd unit, /etc/conf.d/derper-*, and /proc/$DPID/cmdline ──
# (a) systemd unit declares --metrics-listen while live cmdline does not -> connection refused MUST FAIL
reset_all
setup_derp_node derp-1 systemd derper-1 0.9.9 ""
cat > "$TMP/nodes/derp-1/root/etc/systemd/system/derper-1.service" <<'EOF_DSVC'
[Unit]
Description=Trap --metrics-listen 198.51.100.99:9999
[Service]
ExecStart=/usr/local/bin/keel-derper \
  --authorized-keys-file /etc/derper/authorized_keys \
# inline comment trap --metrics-listen 198.51.100.98:9999
  --metrics-listen 127.0.0.1:9093
EOF_DSVC
chmod 0644 "$TMP/nodes/derp-1/root/etc/systemd/system/derper-1.service"
rm -f "$TMP/nodes/derp-1/root/state/metrics_body"
if run_smoke >/dev/null 2>&1; then
  fail "derper-1.service --metrics-listen with refused connection must FAIL closed"
fi
# Restore healthy body -> PASS via systemd unit discovery
write_derp_metrics "$TMP/nodes/derp-1/root/state/metrics_body" 0.9.9 2 "3.3e+06" 0 0
run_smoke >/dev/null || fail "healthy derper-1.service /metrics scrape failed"

# (b) /etc/conf.d/derper-2 declares --metrics-listen while live cmdline does not
reset_all
setup_derp_node derp-2 openrc derper-2 0.9.9 ""
printf 'keel_derper_metrics_args="--metrics-listen 127.0.0.1:9094"\n' > "$TMP/nodes/derp-2/root/etc/conf.d/derper-2"
chmod 0644 "$TMP/nodes/derp-2/root/etc/conf.d/derper-2"
write_derp_metrics "$TMP/nodes/derp-2/root/state/metrics_body" 0.9.9 2 "3.3e+06" 0 0
run_smoke >/dev/null || fail "healthy /etc/conf.d/derper-2 /metrics scrape failed"
case "$(cat "$TMP/state/derp-2.curl_meta")" in
  "http://127.0.0.1:9094/metrics||") ;;
  *) fail "expected /etc/conf.d/derper-2 port 9094, got: $(cat "$TMP/state/derp-2.curl_meta")" ;;
esac

# (c) Degraded DERP metrics MUST fail closed
reset_all
write_derp_metrics "$TMP/nodes/derp-1/root/state/metrics_body" 0.9.9 1 "3.3e+06" 0 0
if run_smoke >/dev/null 2>&1; then fail "authorized_keys < FLEET_MIN_NODES_ONLINE must fail closed"; fi

reset_all
write_derp_metrics "$TMP/nodes/derp-1/root/state/metrics_body" 0.9.9 2 3600 0 0
if run_smoke >/dev/null 2>&1; then fail "tls_cert_remaining_seconds < SMOKE_MIN_CERT_DAYS*86400 must fail closed"; fi

reset_all
write_derp_metrics "$TMP/nodes/derp-1/root/state/metrics_body" 0.9.9 2 "NaN" 0 0
if run_smoke >/dev/null 2>&1; then fail "NaN tls_cert_remaining_seconds must fail closed"; fi

reset_all
write_derp_metrics "$TMP/nodes/derp-1/root/state/metrics_body" 0.9.9 2 "3.3e+06" 1 0
if run_smoke >/dev/null 2>&1; then fail "reloads_total{target=tls,result=err}=1 must fail closed"; fi

reset_all
write_derp_metrics "$TMP/nodes/derp-1/root/state/metrics_body" 0.9.9 2 "3.3e+06" 0 1
if run_smoke >/dev/null 2>&1; then fail "reloads_total{target=authorized_keys,result=err}=1 must fail closed"; fi

reset_all
write_derp_metrics "$TMP/nodes/derp-1/root/state/metrics_body" 0.9.8 2 "3.3e+06" 0 0
if run_smoke >/dev/null 2>&1; then fail "keel_derper_build_info version mismatch must fail closed"; fi

reset_all
rm -f "$TMP/nodes/derp-1/root/state/metrics_body"
if run_smoke >/dev/null 2>&1; then fail "connection refused on cmdline --metrics-listen must fail closed"; fi
ok "DERP unit, /etc/conf.d/derper-*, cmdline discovery and degraded gauge guards pass"

# ── Test 4: Unconfigured DERP skips when SMOKE_REQUIRE_DERP_METRICS=0, fails when =1 ──
reset_all
setup_derp_node derp-1 systemd derper-1 0.9.9 ""
setup_derp_node derp-2 openrc derper-2 0.9.9 ""
OUT_DSKIP=$(SMOKE_REQUIRE_DERP_METRICS=0 run_smoke) || fail "unconfigured DERP with SMOKE_REQUIRE_DERP_METRICS=0 should SKIP: $OUT_DSKIP"
case "$OUT_DSKIP" in
  *"derp keel-derper (2)"*"PASS"*"metrics=skip"*) ;;
  *) fail "expected metrics=skip for unconfigured DERP, got: $OUT_DSKIP" ;;
esac
if (SMOKE_REQUIRE_DERP_METRICS=1 run_smoke) >/dev/null 2>&1; then
  fail "SMOKE_REQUIRE_DERP_METRICS=1 must fail closed when DERP /metrics is unreachable"
fi
if (SMOKE_DERP_METRICS_PORT=9099 run_smoke) >/dev/null 2>&1; then
  fail "SMOKE_DERP_METRICS_PORT=9099 must fail closed when port refuses connection"
fi
printf '22' > "$TMP/nodes/derp-1/root/state/metrics_curl_rc"
if (SMOKE_REQUIRE_DERP_METRICS=0 run_smoke) >/dev/null 2>&1; then
  fail "HTTP error (curl=22) on unconfigured :9093/metrics must fail closed"
fi
ok "unconfigured DERP metrics=skip under REQUIRE=0 and fail-closed under REQUIRE=1 / curl=22 / PORT override"

# ── Test 5: Non-loopback TLS DERP --metrics-listen with 0600 token file via -K - stdin & walk_namei guards ──
assert_smoke_fails_with() {
  _asf_label="$1"
  _asf_want="$2"
  shift 2
  _asf_out=""
  _asf_rc=0
  _asf_out=$("$@" 2>&1) || _asf_rc=$?
  [ "$_asf_rc" -ne 0 ] || fail "$_asf_label unexpectedly succeeded: $_asf_out"
  case "$_asf_out" in
    *"$_asf_want"*) ;;
    *) fail "$_asf_label expected '$_asf_want', got: $_asf_out" ;;
  esac
}

reset_all
D1R="$TMP/nodes/derp-1/root"
D2R="$TMP/nodes/derp-2/root"
setup_derp_node derp-1 systemd derper-1 0.9.9 "--metrics-listen 100.64.0.50:9093 --metrics-token-file /etc/derper/metrics.token"
write_derp_metrics "$D1R/state/metrics_body" 0.9.9 2 "3.3e+06" 0 0
printf '2: eth0: <UP>\n    inet 100.64.0.50/32 scope global eth0\n' > "$D1R/state/if_addrs.txt"
printf 'derp-secret-bearer-token-0123456789\n' > "$D1R/etc/derper/metrics.token"
chmod 0600 "$D1R/etc/derper/metrics.token"
for _dr_root in "$D1R" "$D2R"; do
  mkdir -p "$_dr_root/etc/derper/certs"
  chmod 0755 "$_dr_root/etc/derper/certs"
  printf 'FAKE_CA\n' > "$_dr_root/etc/derper/certs/ca.pem"
  chmod 0644 "$_dr_root/etc/derper/certs/ca.pem"
done

T5_OUT=$(http_proxy=http://198.51.100.250:8080 https_proxy=http://198.51.100.250:8080 ALL_PROXY=http://198.51.100.250:8080 KEEL_SMOKE_CHECK_LOCAL_IP=1 SMOKE_DERP_METRICS_CA_CERT=/etc/derper/certs/ca.pem run_smoke 2>&1) \
  || fail "non-loopback TLS DERP /metrics with 0600 token file failed: $T5_OUT"
case "$(cat "$TMP/state/derp-1.curl_meta")" in
  "https://derp1.example.test:9093/metrics|derp1.example.test:9093:100.64.0.50|"*"/etc/derper/certs/ca.pem") ;;
  *) fail "unexpected non-loopback DERP curl metadata: $(cat "$TMP/state/derp-1.curl_meta")" ;;
esac
case "$(cat "$TMP/state/derp-1.curl_stdin")" in
  'header = "Authorization: Bearer derp-secret-bearer-token-0123456789"') ;;
  *) fail "unexpected DERP curl -K stdin header: $(cat "$TMP/state/derp-1.curl_stdin")" ;;
esac
if grep -Fq "derp-secret-bearer-token-0123456789" "$TMP/state/derp-1.curl_argv"; then
  fail "DERP Bearer token leaked into curl argv!"
fi

# 0644 token file -> FAIL
chmod 0644 "$D1R/etc/derper/metrics.token"
assert_smoke_fails_with "0644 token file" "derp-1(metrics_untrusted_token_file)" run_smoke
chmod 0600 "$D1R/etc/derper/metrics.token"

# Symlinked token file -> FAIL
mv "$D1R/etc/derper/metrics.token" "$D1R/etc/derper/metrics.token.real"
ln -s "$D1R/etc/derper/metrics.token.real" "$D1R/etc/derper/metrics.token"
assert_smoke_fails_with "symlinked token file" "derp-1(metrics_untrusted_token_file)" run_smoke
rm -f "$D1R/etc/derper/metrics.token"
mv "$D1R/etc/derper/metrics.token.real" "$D1R/etc/derper/metrics.token"

# Un-sticky 0777 ancestor dir on token file -> FAIL
mkdir -p "$D1R/etc/derper/bad0777/sub"
chmod 0777 "$D1R/etc/derper/bad0777"
chmod 0700 "$D1R/etc/derper/bad0777/sub"
printf 'derp-secret-bearer-token-0123456789\n' > "$D1R/etc/derper/bad0777/sub/tok"
chmod 0600 "$D1R/etc/derper/bad0777/sub/tok"
assert_smoke_fails_with "0777 walk_namei ancestor token" "derp-1(metrics_untrusted_token_file)" \
  env SMOKE_DERP_METRICS_TOKEN_FILE=/etc/derper/bad0777/sub/tok \
  TEST_TMP="$TMP" KEEL_FLEET_ENV="$TMP/fleet.env" KEEL_DEPLOY_CONTROL_TEST_ROOTS=1 \
  KEEL_SMOKE_FAKE_DNS_A="198.51.100.10" PATH="$TMP/localbin:$PATH" "$SH_BIN" "$SMOKE_SRC"
chmod 0700 "$D1R/etc/derper/bad0777"

# Cleartext http:// non-loopback with Bearer token (--allow-insecure-metrics-http) -> FAIL
setup_derp_node derp-1 systemd derper-1 0.9.9 "--metrics-listen 100.64.0.50:9093 --allow-insecure-metrics-http --metrics-token-file /etc/derper/metrics.token"
printf '2: eth0: <UP>\n    inet 100.64.0.50/32 scope global eth0\n' > "$D1R/state/if_addrs.txt"
printf 'derp-secret-bearer-token-0123456789\n' > "$D1R/etc/derper/metrics.token"
chmod 0600 "$D1R/etc/derper/metrics.token"
write_derp_metrics "$D1R/state/metrics_body" 0.9.9 2 "3.3e+06" 0 0
assert_smoke_fails_with "cleartext non-loopback Bearer token" "derp-1(metrics_refusing_cleartext_token)" \
  env KEEL_SMOKE_CHECK_LOCAL_IP=1 \
  TEST_TMP="$TMP" KEEL_FLEET_ENV="$TMP/fleet.env" KEEL_DEPLOY_CONTROL_TEST_ROOTS=1 \
  KEEL_SMOKE_FAKE_DNS_A="198.51.100.10" PATH="$TMP/localbin:$PATH" "$SH_BIN" "$SMOKE_SRC"

# Non-local unicast IP -> FAIL
setup_derp_node derp-1 systemd derper-1 0.9.9 "--metrics-listen 198.51.100.99:9093 --metrics-token-file /etc/derper/metrics.token"
printf '2: eth0: <UP>\n    inet 100.64.0.50/32 scope global eth0\n' > "$D1R/state/if_addrs.txt"
printf 'derp-secret-bearer-token-0123456789\n' > "$D1R/etc/derper/metrics.token"
chmod 0600 "$D1R/etc/derper/metrics.token"
write_derp_metrics "$D1R/state/metrics_body" 0.9.9 2 "3.3e+06" 0 0
assert_smoke_fails_with "non-local unicast IP" "derp-1(metrics_nonlocal_ip)" \
  env KEEL_SMOKE_CHECK_LOCAL_IP=1 \
  TEST_TMP="$TMP" KEEL_FLEET_ENV="$TMP/fleet.env" KEEL_DEPLOY_CONTROL_TEST_ROOTS=1 \
  KEEL_SMOKE_FAKE_DNS_A="198.51.100.10" PATH="$TMP/localbin:$PATH" "$SH_BIN" "$SMOKE_SRC"

# World-writable CA cert -> FAIL
setup_derp_node derp-1 systemd derper-1 0.9.9 "--metrics-listen 100.64.0.50:9093 --metrics-token-file /etc/derper/metrics.token"
printf '2: eth0: <UP>\n    inet 100.64.0.50/32 scope global eth0\n' > "$D1R/state/if_addrs.txt"
printf 'derp-secret-bearer-token-0123456789\n' > "$D1R/etc/derper/metrics.token"
chmod 0600 "$D1R/etc/derper/metrics.token"
mkdir -p "$D1R/etc/derper/certs"
chmod 0755 "$D1R/etc/derper/certs"
printf 'FAKE_CA\n' > "$D1R/etc/derper/certs/ca.pem"
chmod 0666 "$D1R/etc/derper/certs/ca.pem"
write_derp_metrics "$D1R/state/metrics_body" 0.9.9 2 "3.3e+06" 0 0
assert_smoke_fails_with "world-writable 0666 CA cert" "derp-1(metrics_untrusted_ca_cert)" \
  env KEEL_SMOKE_CHECK_LOCAL_IP=1 SMOKE_DERP_METRICS_CA_CERT=/etc/derper/certs/ca.pem \
  TEST_TMP="$TMP" KEEL_FLEET_ENV="$TMP/fleet.env" KEEL_DEPLOY_CONTROL_TEST_ROOTS=1 \
  KEEL_SMOKE_FAKE_DNS_A="198.51.100.10" PATH="$TMP/localbin:$PATH" "$SH_BIN" "$SMOKE_SRC"
chmod 0644 "$D1R/etc/derper/certs/ca.pem"

ok "non-loopback TLS DERP --metrics-listen Bearer -K - stdin & walk_namei guards pass"

# ── Test 6: Round-1 hardening regressions ──
# (a) P2P peer / brd addresses in `ip -o addr show` must NOT be accepted as local IPs!
reset_all
D1R="$TMP/nodes/derp-1/root"
setup_derp_node derp-1 systemd derper-1 0.9.9 "--metrics-listen 198.51.100.99:9093 --metrics-token-file /etc/derper/metrics.token"
printf '3: ppp0    inet 10.0.0.1 peer 198.51.100.99/32 brd 198.51.100.255 scope global ppp0\n' > "$D1R/state/if_addrs.txt"
printf 'derp-secret-bearer-token-0123456789\n' > "$D1R/etc/derper/metrics.token"
chmod 0600 "$D1R/etc/derper/metrics.token"
write_derp_metrics "$D1R/state/metrics_body" 0.9.9 2 "3.3e+06" 0 0
assert_smoke_fails_with "P2P peer IP rejected" "derp-1(metrics_nonlocal_ip)" \
  env KEEL_SMOKE_CHECK_LOCAL_IP=1 \
  TEST_TMP="$TMP" KEEL_FLEET_ENV="$TMP/fleet.env" KEEL_DEPLOY_CONTROL_TEST_ROOTS=1 \
  KEEL_SMOKE_FAKE_DNS_A="198.51.100.10" PATH="$TMP/localbin:$PATH" "$SH_BIN" "$SMOKE_SRC"

setup_derp_node derp-1 systemd derper-1 0.9.9 "--metrics-listen 198.51.100.255:9093 --metrics-token-file /etc/derper/metrics.token"
printf '3: ppp0    inet 10.0.0.1 peer 198.51.100.99/32 brd 198.51.100.255 scope global ppp0\n' > "$D1R/state/if_addrs.txt"
printf 'derp-secret-bearer-token-0123456789\n' > "$D1R/etc/derper/metrics.token"
chmod 0600 "$D1R/etc/derper/metrics.token"
write_derp_metrics "$D1R/state/metrics_body" 0.9.9 2 "3.3e+06" 0 0
assert_smoke_fails_with "broadcast IP rejected" "derp-1(metrics_nonlocal_ip)" \
  env KEEL_SMOKE_CHECK_LOCAL_IP=1 \
  TEST_TMP="$TMP" KEEL_FLEET_ENV="$TMP/fleet.env" KEEL_DEPLOY_CONTROL_TEST_ROOTS=1 \
  KEEL_SMOKE_FAKE_DNS_A="198.51.100.10" PATH="$TMP/localbin:$PATH" "$SH_BIN" "$SMOKE_SRC"

# (b) IEEE-754 overflow (`1e309`) on cert remaining, leading-zero uint (`08`), and HTTP 302 on local /metrics must FAIL closed!
reset_all
write_derp_metrics "$TMP/nodes/derp-1/root/state/metrics_body" 0.9.9 2 "1e309" 0 0
assert_smoke_fails_with "1e309 cert_remaining overflow" "derp-1(metrics_corrupt)" run_smoke

reset_all
sed 's/keelscaled_tun_queues 4/keelscaled_tun_queues 08/' "$TMP/nodes/node-a/root/state/metrics" > "$TMP/m.tmp"
mv -f "$TMP/m.tmp" "$TMP/nodes/node-a/root/state/metrics"
assert_smoke_fails_with "leading-zero uint 08" "node-a(metrics_corrupt)" run_smoke

reset_all
printf '302' > "$TMP/nodes/derp-1/root/state/metrics_http_code"
assert_smoke_fails_with "local DERP HTTP 302 rejected" "derp-1(metrics_unexpected_http_302)" run_smoke

# (c) `--metrics-token-file=none` / `=off` and `keel_derper_metrics_args` reassignment clear earlier token path cleanly!
reset_all
setup_derp_node derp-1 systemd derper-1 0.9.9 "--metrics-listen 127.0.0.1:9093 --metrics-token-file /etc/derper/missing.token --metrics-token-file=none"
write_derp_metrics "$TMP/nodes/derp-1/root/state/metrics_body" 0.9.9 2 "3.3e+06" 0 0
setup_derp_node derp-2 openrc derper-2 0.9.9 ""
cat > "$TMP/nodes/derp-2/root/etc/conf.d/derper-2" <<'EOF_REASS'
keel_derper_metrics_args="--metrics-listen 127.0.0.1:9093 --metrics-token-file /etc/derper/missing.token"
keel_derper_metrics_args="--metrics-listen 127.0.0.1:9094"
EOF_REASS
chmod 0644 "$TMP/nodes/derp-2/root/etc/conf.d/derper-2"
write_derp_metrics "$TMP/nodes/derp-2/root/state/metrics_body" 0.9.9 2 "3.3e+06" 0 0
run_smoke >/dev/null || fail "--metrics-token-file=none and keel_derper_metrics_args reassignment should clear prior token file"

reset_all
setup_derp_node derp-1 systemd derper-1 0.9.9 "--metrics-listen 127.0.0.1:9093 --metrics-token-file /etc/derper/missing.token --metrics-token-file=off"
write_derp_metrics "$TMP/nodes/derp-1/root/state/metrics_body" 0.9.9 2 "3.3e+06" 0 0
run_smoke >/dev/null || fail "--metrics-token-file=off should clear prior token file"

# (d) Zero awk {m,n} interval quantifiers or [[:space:]] in node-check.sh / derp-check.sh awk blocks (mawk/nawk portability)!
python3 - "$SMOKE_SRC" <<'PY_PORT'
import re, sys
text = open(sys.argv[1], encoding="utf-8").read()
m_node = re.search(r'smoke_ctrl_root_snippet > "\$TMPD/node-check\.sh"(.*?)^EOF$', text, re.S | re.M)
m_derp = re.search(r'smoke_ctrl_root_snippet > "\$TMPD/derp-check\.sh"(.*?)^EOF$', text, re.S | re.M)
assert m_node and m_derp, "failed to locate node-check.sh / derp-check.sh blocks"
for label, block in [("node-check", m_node.group(1)), ("derp-check", m_derp.group(1))]:
    bad_iv = re.findall(r'\{[0-9]+,[0-9]*\}', block)
    assert not bad_iv, f"{label} contains non-portable interval quantifier(s): {bad_iv}"
    assert "[[:space:]]" not in block, f"{label} contains [[:space:]] (use [ \\t] for mawk/nawk portability)"
PY_PORT
ok "Round-1 hardening regressions pass (peer/brd SSRF, 1e309, 08, HTTP 302, token-file=none/off, reassignment, mawk/nawk)"

# ── Test 7: v0.9.10 hardenings ([::ffff:a.b.c.d] local_ips equivalence, single-SSH public DERP probe, ssh_stdin_script truncation & prefix guard) ──
# (a) Public DERP `/` + `/metrics` probe via DERP_HK_PROBE_HOST (`node-a`) runs in a single SSH round-trip per endpoint!
reset_all
run_smoke >/dev/null || fail "Test 7a: healthy smoke failed"
PROBE_SSH_CALLS=$(grep -c '^node-a|.*https://derp1\.example\.test:8443/' "$TMP/state/ssh_calls.log" || true)
[ "$PROBE_SSH_CALLS" -eq 1 ] || fail "Test 7a: expected 1 combined SSH probe to node-a for derp1.example.test:8443 (/ + /metrics), got $PROBE_SSH_CALLS"

# (b) IPv4-mapped IPv6 `[::ffff:192.0.2.10]:9093` (and hex `[::ffff:c000:020a]:9093`) matches `inet 192.0.2.10/24` in `local_ips`,
#     while unassigned `[::ffff:198.51.100.99]:9093` still fails closed with `metrics_nonlocal_ip`!
for mapped_ip in "::ffff:192.0.2.10" "::FFFF:c000:020a"; do
  reset_all
  D1R="$TMP/nodes/derp-1/root"
  D2R="$TMP/nodes/derp-2/root"
  setup_derp_node derp-1 systemd derper-1 0.9.9 "--metrics-listen [${mapped_ip}]:9093 --metrics-token-file /etc/derper/metrics.token"
  write_derp_metrics "$D1R/state/metrics_body" 0.9.9 2 "3.3e+06" 0 0
  printf '2: eth0: <UP>\n    inet 192.0.2.10/24 scope global eth0\n' > "$D1R/state/if_addrs.txt"
  printf 'derp-secret-bearer-token-0123456789\n' > "$D1R/etc/derper/metrics.token"
  chmod 0600 "$D1R/etc/derper/metrics.token"
  for _dr_root in "$D1R" "$D2R"; do
    mkdir -p "$_dr_root/etc/derper/certs"
    chmod 0755 "$_dr_root/etc/derper/certs"
    printf 'FAKE_CA\n' > "$_dr_root/etc/derper/certs/ca.pem"
    chmod 0644 "$_dr_root/etc/derper/certs/ca.pem"
  done
  T7B_OUT=$(KEEL_SMOKE_CHECK_LOCAL_IP=1 SMOKE_DERP_METRICS_CA_CERT=/etc/derper/certs/ca.pem run_smoke 2>&1) \
    || fail "Test 7b: IPv4-mapped IPv6 [${mapped_ip}]:9093 must match inet 192.0.2.10/24 in local_ips: $T7B_OUT"
done

reset_all
D1R="$TMP/nodes/derp-1/root"
setup_derp_node derp-1 systemd derper-1 0.9.9 "--metrics-listen [::ffff:198.51.100.99]:9093 --metrics-token-file /etc/derper/metrics.token"
write_derp_metrics "$D1R/state/metrics_body" 0.9.9 2 "3.3e+06" 0 0
printf '2: eth0: <UP>\n    inet 192.0.2.10/24 peer 198.51.100.99/32 scope global eth0\n' > "$D1R/state/if_addrs.txt"
printf 'derp-secret-bearer-token-0123456789\n' > "$D1R/etc/derper/metrics.token"
chmod 0600 "$D1R/etc/derper/metrics.token"
assert_smoke_fails_with "non-local IPv4-mapped IPv6 rejected" "derp-1(metrics_nonlocal_ip)" \
  env KEEL_SMOKE_CHECK_LOCAL_IP=1 \
  TEST_TMP="$TMP" KEEL_FLEET_ENV="$TMP/fleet.env" KEEL_DEPLOY_CONTROL_TEST_ROOTS=1 \
  KEEL_SMOKE_FAKE_DNS_A="198.51.100.10" PATH="$TMP/localbin:$PATH" "$SH_BIN" "$SMOKE_SRC"

# `[::ffff:0.0.0.0]` on unconfigured DHCP `inet 0.0.0.0/8` MUST also fail closed on DERP!
reset_all
D1R="$TMP/nodes/derp-1/root"
setup_derp_node derp-1 systemd derper-1 0.9.9 "--metrics-listen [::ffff:0.0.0.0]:9093 --metrics-token-file /etc/derper/metrics.token"
write_derp_metrics "$D1R/state/metrics_body" 0.9.9 2 "3.3e+06" 0 0
printf '2: eth0: <UP>\n    inet 0.0.0.0/8 scope global eth0\n' > "$D1R/state/if_addrs.txt"
printf 'derp-secret-bearer-token-0123456789\n' > "$D1R/etc/derper/metrics.token"
chmod 0600 "$D1R/etc/derper/metrics.token"
assert_smoke_fails_with "DERP [::ffff:0.0.0.0] on inet 0.0.0.0 rejected" "derp-1(metrics_nonlocal_ip)" \
  env KEEL_SMOKE_CHECK_LOCAL_IP=1 \
  TEST_TMP="$TMP" KEEL_FLEET_ENV="$TMP/fleet.env" KEEL_DEPLOY_CONTROL_TEST_ROOTS=1 \
  KEEL_SMOKE_FAKE_DNS_A="198.51.100.10" PATH="$TMP/localbin:$PATH" "$SH_BIN" "$SMOKE_SRC"

# Control host `hs-primary` `local_ips` parity:
# - `[::ffff:192.0.2.10]:9091` matches `inet 192.0.2.10/24` (and enforces `-q --noproxy '*' --proto =https --max-redirs 0`);
# - `[::ffff:198.51.100.99]:9091` is rejected when `198.51.100.99` appears as a P2P `peer` token;
# - `[::ffff:0.0.0.0]:9091` is rejected when `inet 0.0.0.0/8` appears on an unconfigured DHCP interface!
write_ctrl_metrics() {
  cat > "$1" <<'EOF_CM'
keel_control_build_info{version="0.9.9"} 1
keel_control_uptime_seconds 120
keel_control_state_persistence_healthy 1
keel_control_authorized_keys_sync_healthy 1
keel_control_tls_enabled 1
keel_control_tls_cert_remaining_seconds 3.3e+06
keel_control_nodes_online 2
keel_control_map_streams_active 2
keel_control_ha_unhealthy_routers 0
EOF_CM
}

reset_all
HSR="$TMP/nodes/hs-primary/root"
mkdir -p "$HSR/etc/systemd/system" "$HSR/etc/keelscale/certs" "$HSR/state"
chmod 0755 "$HSR/etc" "$HSR/etc/systemd" "$HSR/etc/systemd/system" "$HSR/etc/keelscale/certs"
printf 'FAKE_CA\n' > "$HSR/etc/keelscale/certs/ca.pem"
chmod 0644 "$HSR/etc/keelscale/certs/ca.pem"
printf 'ctrl-secret-bearer-token-0123456789\n' > "$HSR/etc/keelscale/metrics.token"
chmod 0600 "$HSR/etc/keelscale/metrics.token"
write_ctrl_metrics "$HSR/state/ctrl_metrics_body"
printf '2: eth0: <UP>\n    inet 192.0.2.10/24 peer 198.51.100.99/32 scope global eth0\n' > "$HSR/state/if_addrs.txt"
cat > "$HSR/etc/systemd/system/keel-control.service" <<'EOF_CS1'
[Service]
ExecStart=/usr/local/bin/keel-control serve --metrics-listen [::ffff:192.0.2.10]:9091 --metrics-token-file /etc/keelscale/metrics.token
EOF_CS1
chmod 0644 "$HSR/etc/systemd/system/keel-control.service"
T7B_CTRL_OK=$(KEEL_SMOKE_CHECK_LOCAL_IP=1 SMOKE_REQUIRE_CONTROL_METRICS=1 SMOKE_CONTROL_METRICS_CA_CERT=/etc/keelscale/certs/ca.pem run_smoke --control-only 2>&1) \
  || fail "Test 7b: hs-primary [::ffff:192.0.2.10]:9091 should match inet 192.0.2.10/24: $T7B_CTRL_OK"

cat > "$HSR/etc/systemd/system/keel-control.service" <<'EOF_CS2'
[Service]
ExecStart=/usr/local/bin/keel-control serve --metrics-listen [::ffff:198.51.100.99]:9091 --metrics-token-file /etc/keelscale/metrics.token
EOF_CS2
assert_smoke_fails_with "hs-primary P2P peer [::ffff:198.51.100.99] rejected" "nonlocal_metrics_listen_ip" \
  env KEEL_SMOKE_CHECK_LOCAL_IP=1 SMOKE_REQUIRE_CONTROL_METRICS=1 SMOKE_CONTROL_METRICS_CA_CERT=/etc/keelscale/certs/ca.pem \
  TEST_TMP="$TMP" KEEL_FLEET_ENV="$TMP/fleet.env" KEEL_DEPLOY_CONTROL_TEST_ROOTS=1 \
  KEEL_SMOKE_FAKE_DNS_A="198.51.100.10" PATH="$TMP/localbin:$PATH" "$SH_BIN" "$SMOKE_SRC" --control-only

printf '2: eth0: <UP>\n    inet 0.0.0.0/8 scope global eth0\n' > "$HSR/state/if_addrs.txt"
cat > "$HSR/etc/systemd/system/keel-control.service" <<'EOF_CS3'
[Service]
ExecStart=/usr/local/bin/keel-control serve --metrics-listen [::ffff:0.0.0.0]:9091 --metrics-token-file /etc/keelscale/metrics.token
EOF_CS3
assert_smoke_fails_with "hs-primary [::ffff:0.0.0.0] on inet 0.0.0.0 rejected" "nonlocal_metrics_listen_ip" \
  env KEEL_SMOKE_CHECK_LOCAL_IP=1 SMOKE_REQUIRE_CONTROL_METRICS=1 SMOKE_CONTROL_METRICS_CA_CERT=/etc/keelscale/certs/ca.pem \
  TEST_TMP="$TMP" KEEL_FLEET_ENV="$TMP/fleet.env" KEEL_DEPLOY_CONTROL_TEST_ROOTS=1 \
  KEEL_SMOKE_FAKE_DNS_A="198.51.100.10" PATH="$TMP/localbin:$PATH" "$SH_BIN" "$SMOKE_SRC" --control-only

# (c) Mid-stream truncated stdin to `ssh_stdin_script` exits 255 without executing remote commands & fails closed,
#     and `ssh_stdin_script` rejects any `$_sss_pfx` outside `""|"sudo -n "`.
reset_all
: > "$TMP/state/truncate_stdin.hs-primary"
T7C_OUT=""
T7C_RC=0
T7C_OUT=$(run_smoke 2>&1) || T7C_RC=$?
[ "$T7C_RC" -ne 0 ] || fail "Test 7c: truncated stdin on hs-primary ssh_stdin_script must fail closed: $T7C_OUT"
[ -f "$TMP/state/trunc_rc.hs-primary" ] && [ "$(cat "$TMP/state/trunc_rc.hs-primary")" = "255" ] \
  || fail "Test 7c: expected truncated ssh_stdin_script remote runner to exit 255, got $(cat "$TMP/state/trunc_rc.hs-primary" 2>/dev/null || echo missing)"
if [ -f "$TMP/nodes/hs-primary/root/state/kc_calls.log" ] && grep -q '^health$' "$TMP/nodes/hs-primary/root/state/kc_calls.log"; then
  fail "Test 7c: truncated stdin on hs-primary partially executed keel-control health!"
fi

sed -n '/^ssh_spec_for()/,/^}/p' "$SMOKE_SRC" > "$TMP/smoke_sss.sh"
sed -n '/^validate_ssh_target()/,/^}/p' "$SMOKE_SRC" >> "$TMP/smoke_sss.sh"
sed -n '/^ssh_stdin_script()/,/^}/p' "$SMOKE_SRC" >> "$TMP/smoke_sss.sh"
if "$SH_BIN" -c '
  set -eu
  SSH_BASE=""
  FLEET_SSH_OVERRIDES=""
  ssh() { echo "UNEXPECTED_SSH" > "'"$TMP"'/state/bad_pfx_ssh"; exit 0; }
  . "'"$TMP"'/smoke_sss.sh"
  ssh_stdin_script "node-a" "sudo " "echo hi"
' >/dev/null 2>&1; then
  fail "Test 7c: tailnet-smoke ssh_stdin_script accepted invalid root prefix 'sudo '"
fi
[ ! -e "$TMP/state/bad_pfx_ssh" ] || fail "Test 7c: ssh was invoked despite invalid _sss_pfx in tailnet-smoke.sh"
ok "v0.9.10 tailnet-smoke hardenings pass (single-SSH DERP probe, [::ffff:...] local_ips, ssh_stdin_script truncation & prefix guard)"

printf 'ALL tailnet-smoke metrics tests passed\n'
