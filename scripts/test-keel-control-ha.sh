#!/bin/sh
# Offline regression tests for scripts/keel-control-ha.sh.
# Simulates a three-node cluster with a fake SSH transport, fake service
# manager, fake health check, and shared fake clock.  No network access.
set -eu
umask 077

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
HA_SCRIPT="$ROOT/scripts/keel-control-ha.sh"
_TMPBASE="${TMPDIR:-/tmp}"; _TMPBASE="${_TMPBASE%/}"
TMP=$(mktemp -d "$_TMPBASE/keel-ha-test.XXXXXX")
cleanup() { rm -rf "$TMP"; }
trap cleanup EXIT HUP INT TERM

fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
ok()   { printf 'ok: %s\n' "$*"; }

mkdir -p "$TMP/nodes/primary/etc" "$TMP/nodes/primary/var" \
  "$TMP/nodes/standby-cn/etc" "$TMP/nodes/standby-cn/var" \
  "$TMP/nodes/standby-intl/etc" "$TMP/nodes/standby-intl/var"
chmod 0700 "$TMP" "$TMP/nodes" "$TMP/nodes/primary" "$TMP/nodes/standby-cn" "$TMP/nodes/standby-intl"

cat > "$TMP/fleet.env" <<'ENV'
FLEET_CONFIGURED=1
HS_DOMAIN=control.example.test
HS_ZONE_NAME=example.test
HS_PRIMARY_HOST=primary
HS_PRIMARY_IP=192.0.2.10
HS_STANDBY_CN_HOST=standby-cn
HS_STANDBY_CN_IP=192.0.2.11
HS_STANDBY_INTL_HOST=standby-intl
HS_STANDBY_INTL_IP=192.0.2.12
FLEET_SSH_OVERRIDES=""
KEEL_HA_SUDO_HOSTS=""
ENV
chmod 0600 "$TMP/fleet.env"
: > "$TMP/ha.env"
chmod 0600 "$TMP/ha.env"
printf '1000\n' > "$TMP/now"
printf '192.0.2.10\n' > "$TMP/dns.ip"
: > "$TMP/fail_pairs"
: > "$TMP/service.log"
: > "$TMP/dns.log"

cat > "$TMP/health.sh" <<'SH'
#!/bin/sh
[ -f "$KEEL_HA_STATE_DIR/service.running" ]
SH
cat > "$TMP/dns-read.sh" <<'SH'
#!/bin/sh
cat "$HA_TEST_ROOT/dns.ip"
SH
cat > "$TMP/dns-write.sh" <<'SH'
#!/bin/sh
printf '%s\n' "$1" > "$HA_TEST_ROOT/dns.ip"
printf '%s\n' "$1" >> "$HA_TEST_ROOT/dns.log"
SH
cat > "$TMP/ssh-hook" <<'SH'
#!/bin/sh
set -eu
node="$1"
cmd="$2"
src="${KEEL_HA_HOOK_SOURCE:-unknown}"
[ -f "$HA_TEST_ROOT/nodes/$node/env" ] || exit 255
if grep -qx "$src>$node" "$HA_TEST_ROOT/fail_pairs" 2>/dev/null; then
  exit 255
fi
set -a
# shellcheck disable=SC1090
. "$HA_TEST_ROOT/nodes/$node/env"
set +a
KEEL_HA_NODE="$node"
export KEEL_HA_NODE
exec sh -c "$cmd"
SH
chmod 0755 "$TMP/health.sh" "$TMP/dns-read.sh" "$TMP/dns-write.sh" "$TMP/ssh-hook"

for node in primary standby-cn standby-intl; do
  printf 'manifest %s\n' "$node" > "$TMP/nodes/$node/etc/tailnet.hujson"
  printf 'noise-key %s\n' "$node" > "$TMP/nodes/$node/var/control-noise.key"
  printf '{"version":1,"node":"%s"}\n' "$node" > "$TMP/nodes/$node/var/control-state.json"
  cat > "$TMP/nodes/$node/env" <<ENV
KEEL_HA_ENV_FILE=$TMP/ha.env
KEEL_FLEET_ENV=$TMP/fleet.env
KEEL_HA_STATE_DIR=$TMP/nodes/$node/state
KEEL_HA_MANIFEST=$TMP/nodes/$node/etc/tailnet.hujson
KEEL_HA_NOISE_KEY=$TMP/nodes/$node/var/control-noise.key
KEEL_HA_CONTROL_STATE_FILE=$TMP/nodes/$node/var/control-state.json
KEEL_HA_SERVICE_MANAGER=fake
KEEL_HA_FAKE_SERVICE_LOG=$TMP/service.log
KEEL_HA_HEALTH_CHECK_CMD=$TMP/health.sh
KEEL_HA_DNS_READ_CMD=$TMP/dns-read.sh
KEEL_HA_DNS_UPDATE_CMD=$TMP/dns-write.sh
KEEL_HA_FAKE_NOW_FILE=$TMP/now
KEEL_HA_SSH_HOOK=$TMP/ssh-hook
KEEL_HA_REMOTE_SCRIPT=$HA_SCRIPT
KEEL_HA_LEASE_SECS=3
KEEL_HA_QUORUM_GRACE_SECS=2
KEEL_HA_ELECTION_TIMEOUT_SECS=4
KEEL_HA_PROMOTION_DELAY_SECS=0
KEEL_HA_SYNC_SECS=1
KEEL_HA_TICK_SECS=1
KEEL_HA_HEALTH_GRACE_SECS=3
HA_TEST_ROOT=$TMP
ENV
  chmod 0600 "$TMP/nodes/$node/env"
done

run_node() {
  _rn_node="$1"
  shift
  (
    set -a
    # shellcheck disable=SC1090
    . "$TMP/nodes/$_rn_node/env"
    set +a
    KEEL_HA_HOOK_SOURCE="$_rn_node"
    export KEEL_HA_HOOK_SOURCE
    sh "$HA_SCRIPT" --node "$_rn_node" "$@"
  )
}

set_now() { printf '%s\n' "$1" > "$TMP/now"; }
advance() { set_now $(( $(cat "$TMP/now") + $1 )); }
active() { [ -f "$TMP/nodes/$1/state/service.running" ]; }
expect_active() {
  if active "$1"; then return 0; fi
  fail "expected $1 keel-control active"
}
expect_inactive() {
  if active "$1"; then fail "expected $1 keel-control inactive"; fi
}

# Initial ticks establish follower state without starting any service.
for n in primary standby-cn standby-intl; do
  run_node "$n" tick
  expect_inactive "$n"
done
ok "all nodes start as inactive followers"

# Advance beyond election timeout: primary campaigns and wins a majority.
advance 10
run_node primary tick
expect_active primary
expect_inactive standby-cn
expect_inactive standby-intl
[ "$(cat "$TMP/dns.ip")" = "192.0.2.10" ] || fail "DNS not pointed at primary"
case "$(run_node primary status)" in *"role=leader"*) ;; *) fail "primary is not leader" ;; esac
case "$(run_node standby-cn status)" in *"role=follower"*) ;; *) fail "standby-cn is not follower" ;; esac
if ! grep -q 'manifest primary' "$TMP/nodes/standby-cn/etc/tailnet.hujson"; then
  fail "primary did not sync manifest to standby-cn"
fi
if ! grep -q 'manifest primary' "$TMP/nodes/standby-intl/etc/tailnet.hujson"; then
  fail "primary did not sync manifest to standby-intl"
fi
ok "primary elected, started, DNS updated, and state synced"

# A current leader's lease must make peers reject a same-time election vote.
out=$(run_node standby-intl peer vote 2 standby-cn 2>/dev/null || true)
case "$out" in DENY*) ;; *) fail "intl did not deny vote while leader lease active: $out" ;; esac
ok "follower rejects vote while leader lease is active"

# Renew the lease and keep followers passive.
advance 1
run_node primary tick
run_node standby-cn tick
run_node standby-intl tick
expect_active primary
expect_inactive standby-cn
expect_inactive standby-intl
ok "leader lease renewal keeps followers inactive"

# Partition primary from both peers. It keeps serving during grace, then self-fences.
cat > "$TMP/fail_pairs" <<'PAIR'
primary>standby-cn
primary>standby-intl
standby-cn>primary
standby-intl>primary
PAIR
advance 1
run_node primary tick
expect_active primary
advance 2
run_node primary tick
expect_inactive primary
case "$(run_node primary status)" in *"role=follower"*) ;; *) fail "partitioned primary did not fence" ;; esac
ok "partitioned leader self-fences after quorum grace"

# A connected standby wins the next term, updates DNS, and starts serving.
advance 1
run_node standby-cn tick
expect_active standby-cn
expect_inactive primary
expect_inactive standby-intl
[ "$(cat "$TMP/dns.ip")" = "192.0.2.11" ] || fail "DNS not pointed at standby-cn"
case "$(run_node standby-cn status)" in *"role=leader"*) ;; *) fail "standby-cn did not become leader" ;; esac
if ! grep -q 'manifest primary' "$TMP/nodes/standby-intl/etc/tailnet.hujson"; then
  fail "new leader did not sync state to standby-intl"
fi
ok "standby-cn fails over, fences old leader, updates DNS, syncs state"

# A synced write is replicated on the next leader tick.
printf 'manifest updated-by-cn\n' > "$TMP/nodes/standby-cn/etc/tailnet.hujson"
printf '{"version":1,"leader":"standby-cn"}\n' > "$TMP/nodes/standby-cn/var/control-state.json"
advance 2
run_node standby-cn tick
if ! grep -q 'updated-by-cn' "$TMP/nodes/standby-intl/etc/tailnet.hujson"; then
  fail "standby-intl did not receive updated manifest"
fi
if ! grep -q '"leader":"standby-cn"' "$TMP/nodes/standby-intl/var/control-state.json"; then
  fail "standby-intl did not receive updated control state"
fi
ok "leader periodically replicates manifest and control state"

# Last: service stop is idempotent and status remains readable.
run_node standby-cn status >/dev/null
run_node primary tick
expect_inactive primary
ok "idempotent standby tick/status"
printf 'PASS: keel-control HA tests\n'
