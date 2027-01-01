#!/bin/sh
# Offline regression tests for scripts/keel-control-ha.sh.
# Simulates a three-node cluster with a fake SSH transport, fake service
# manager, fake health check, and shared fake clock.  No network access.
set -eu
umask 077

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
HA_SCRIPT="$ROOT/scripts/keel-control-ha.sh"
if command -v shellcheck >/dev/null 2>&1; then
  shellcheck -S warning "$HA_SCRIPT" "$0" || { echo "shellcheck failed" >&2; exit 1; }
fi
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
printf '192.0.2.250\n' > "$TMP/dns.ip"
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
  printf 'privkey:%064d\n' 0 > "$TMP/nodes/$node/var/control-noise.key"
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
KEEL_HA_DNS_SETTLE_SECS=1
KEEL_HA_FAKE_NOW_FILE=$TMP/now
KEEL_HA_SSH_HOOK=$TMP/ssh-hook
KEEL_HA_REMOTE_SCRIPT=$HA_SCRIPT
KEEL_HA_LEASE_SECS=3
KEEL_HA_QUORUM_GRACE_SECS=2
KEEL_HA_ELECTION_TIMEOUT_SECS=4
KEEL_HA_ELECTION_JITTER_SECS=0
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
    if [ -n "${KEEL_HA_TEST_CALLER:-}" ]; then
      KEEL_HA_CALLER="$KEEL_HA_TEST_CALLER"
      export KEEL_HA_CALLER
    fi
    sh "$HA_SCRIPT" --node "$_rn_node" "$@"
  )
}

set_now() { printf '%s\n' "$1" > "$TMP/now"; }
advance() { set_now $(( $(cat "$TMP/now") + $1 )); }
wait_dns_ip() {
  _wanted=$1
  _waited=0
  _dns_busy=1
  while { [ "$(cat "$TMP/dns.ip" 2>/dev/null || true)" != "$_wanted" ] || [ "$_dns_busy" = "1" ]; } && [ "$_waited" -lt 100 ]; do
    _dns_busy=0
    for _dl in "$TMP"/nodes/*/state/dns.lock; do
      [ -e "$_dl" ] && _dns_busy=1
    done
    [ "$(cat "$TMP/dns.ip" 2>/dev/null || true)" = "$_wanted" ] && [ "$_dns_busy" = "0" ] && break
    sleep 0.1 2>/dev/null || sleep 1
    _waited=$((_waited + 1))
  done
  [ "$(cat "$TMP/dns.ip" 2>/dev/null || true)" = "$_wanted" ] || fail "DNS not pointed at $_wanted"
}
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

# A forged multi-term jump must not force peers to rewrite/serve a huge term.
out=$(KEEL_HA_TEST_CALLER=standby-cn run_node standby-intl peer vote 99 standby-cn 0 2>/dev/null || true)
case "$out" in DENY*term_jump*) ;; *) fail "vote accepted a term jump: $out" ;; esac
ok "vote rejects term jumps beyond next election term"

# Unit files must keep the hung-daemon fence bounded: HA daemon watchdog
# notifications are enabled and control service stop is bounded.
grep -qx 'Restart=always' "$ROOT/scripts/init/keel-control-ha.service" || fail "HA unit missing Restart=always"
! grep -q '^WatchdogSec=' "$ROOT/scripts/init/keel-control-ha.service" || fail "systemd WatchdogSec conflicts with internal watchdog"
! grep -q '^NotifyAccess=' "$ROOT/scripts/init/keel-control-ha.service" || fail "systemd NotifyAccess unused without WatchdogSec"
grep -qx 'TimeoutStopSec=10' "$ROOT/scripts/init/keel-control.service" || fail "control unit missing TimeoutStopSec"
ok "systemd units bound hung daemon fencing and stop time"

# Advance beyond election timeout: primary campaigns and wins a majority.
advance 10
run_node primary tick
expect_active primary
expect_inactive standby-cn
expect_inactive standby-intl
wait_dns_ip 192.0.2.10
case "$(run_node primary status)" in *"role=leader"*) ;; *) fail "primary is not leader" ;; esac
case "$(run_node standby-cn status)" in *"role=follower"*) ;; *) fail "standby-cn is not follower" ;; esac
case "$(run_node primary assert-leader)" in *"node=primary role=leader"*) ;; *) fail "assert-leader failed for active leader" ;; esac
if run_node standby-cn assert-leader >/dev/null 2>&1; then
  fail "assert-leader accepted a follower"
fi
_saved_now=$(cat "$TMP/now")
printf '%s\n' $((_saved_now + 10)) > "$TMP/now"
if run_node primary assert-leader >/dev/null 2>&1; then
  fail "assert-leader accepted an expired lease"
fi
printf '%s\n' "$_saved_now" > "$TMP/now"
if KEEL_HA_CONTROL_CLI=/bin/echo run_node standby-cn preauth-create denied >/dev/null 2>&1; then
  fail "preauth-create ran on a follower"
fi
case "$(KEEL_HA_CONTROL_CLI=/bin/echo run_node primary preauth-create allowed)" in
  *allowed*) ;;
  *) fail "preauth-create did not delegate on the active leader" ;;
esac
ok "leader-only preauth and assert-leader reject followers and stale leases"
if ! grep -q 'manifest primary' "$TMP/nodes/standby-cn/etc/tailnet.hujson"; then
  fail "primary did not sync manifest to standby-cn"
fi
if ! grep -q 'manifest primary' "$TMP/nodes/standby-intl/etc/tailnet.hujson"; then
  fail "primary did not sync manifest to standby-intl"
fi
ok "primary elected, started, DNS updated, and state synced"

# A current leader's lease must make peers reject a same-time election vote.
out=$(KEEL_HA_TEST_CALLER=standby-cn run_node standby-intl peer vote 2 standby-cn 0 2>/dev/null || true)
case "$out" in DENY*) ;; *) fail "intl did not deny vote while leader lease active: $out" ;; esac
ok "follower rejects vote while leader lease is active"

# Renew the lease and keep followers passive. DNS must not be refreshed on
# every tick; the default check interval is much longer than the tick.
advance 1
_dns_lines_before=$(wc -l < "$TMP/dns.log" | tr -d ' ')
printf '192.0.2.99\n' > "$TMP/dns.ip"
run_node primary tick
if [ "$(cat "$TMP/dns.ip")" != "192.0.2.99" ]; then
  fail "leader refreshed DNS before DNS_CHECK_SECS elapsed"
fi
_dns_lines_after=$(wc -l < "$TMP/dns.log" | tr -d ' ')
[ "$_dns_lines_before" = "$_dns_lines_after" ] || fail "leader issued DNS update on every tick"
printf '192.0.2.10\n' > "$TMP/dns.ip"
run_node standby-cn tick
run_node standby-intl tick
expect_active primary
expect_inactive standby-cn
expect_inactive standby-intl
ok "leader lease renewal keeps followers inactive and DNS checks are throttled"

# A forged higher-term heartbeat without quorum proof must be rejected.
_now=$(cat "$TMP/now")
_lease=$((_now + 2))
out=$(KEEL_HA_TEST_CALLER=standby-cn run_node primary peer heartbeat 2 standby-cn "$_lease" 2>/dev/null || true)
case "$out" in *no_quorum*) ;; *) fail "active leader accepted forged higher-term heartbeat: $out" ;; esac
expect_active primary
case "$(run_node primary status)" in *"role=leader"*"term=1"*) ;; *) fail "forged heartbeat changed leader state: $(run_node primary status)" ;; esac
ok "active leader rejects higher-term heartbeat without quorum proof"

# Regression: a rebooted standby whose local lease/heartbeat expired must not
# bump HA_TERM or disrupt a healthy leader (pre-vote defers to active leader).
run_node standby-intl fence-local
sed 's/^HA_LAST_HEARTBEAT=.*/HA_LAST_HEARTBEAT=1/' "$TMP/nodes/standby-intl/state/agent.state" > "$TMP/intl.st"
mv -f "$TMP/intl.st" "$TMP/nodes/standby-intl/state/agent.state"
chmod 0600 "$TMP/nodes/standby-intl/state/agent.state"
run_node standby-intl tick
case "$(run_node standby-intl status)" in *"role=follower"*"term=1"*) ;; *) fail "rebooted standby bumped term during active leader lease: $(run_node standby-intl status)" ;; esac
run_node primary tick
expect_active primary
expect_inactive standby-intl
case "$(run_node primary status)" in *"role=leader"*"term=1"*) ;; *) fail "rebooted standby disrupted healthy leader: $(run_node primary status)" ;; esac
ok "rebooted standby defers election via pre-vote without bumping term"

# Regression: an isolated minority follower cannot bump HA_TERM while partitioned.
cat > "$TMP/fail_pairs" <<'PAIR'
standby-intl>primary
standby-intl>standby-cn
primary>standby-intl
standby-cn>standby-intl
PAIR
run_node standby-intl fence-local
sed 's/^HA_LAST_HEARTBEAT=.*/HA_LAST_HEARTBEAT=1/' "$TMP/nodes/standby-intl/state/agent.state" > "$TMP/intl.st"
mv -f "$TMP/intl.st" "$TMP/nodes/standby-intl/state/agent.state"
chmod 0600 "$TMP/nodes/standby-intl/state/agent.state"
run_node standby-intl tick
case "$(run_node standby-intl status)" in *"role=follower"*"term=1"*) ;; *) fail "partitioned minority bumped term without quorum reachability: $(run_node standby-intl status)" ;; esac
: > "$TMP/fail_pairs"
ok "partitioned minority follower does not bump term without quorum reachability"

# Regression: a healthy leader holding majority quorum must ignore a single
# minority peer's unconfirmed higher-term REJECT instead of stepping down.
sed 's/^HA_TERM=.*/HA_TERM=2/' "$TMP/nodes/standby-intl/state/agent.state" > "$TMP/intl.st"
mv -f "$TMP/intl.st" "$TMP/nodes/standby-intl/state/agent.state"
chmod 0600 "$TMP/nodes/standby-intl/state/agent.state"
run_node primary tick
expect_active primary
expect_inactive standby-cn
expect_inactive standby-intl
case "$(run_node primary status)" in *"role=leader"*"term=1"*) ;; *) fail "leader stepped down on minority peer unconfirmed higher term: $(run_node primary status)" ;; esac
sed 's/^HA_TERM=.*/HA_TERM=1/' "$TMP/nodes/standby-intl/state/agent.state" > "$TMP/intl.st"
mv -f "$TMP/intl.st" "$TMP/nodes/standby-intl/state/agent.state"
chmod 0600 "$TMP/nodes/standby-intl/state/agent.state"
run_node primary tick
ok "healthy leader holding quorum ignores minority peer unconfirmed higher term"

# Partition primary from both peers. It keeps serving during grace, then self-fences.
# Force the normal stop path to fail so the force-stop fallback is exercised.
cat > "$TMP/fail_pairs" <<'PAIR'
primary>standby-cn
primary>standby-intl
standby-cn>primary
standby-intl>primary
PAIR
: > "$TMP/nodes/primary/state/service.stop_fail"
advance 1
run_node primary tick
expect_active primary
advance 2
run_node primary tick
expect_inactive primary
case "$(run_node primary status)" in *"role=follower"*) ;; *) fail "partitioned primary did not fence" ;; esac
if ! grep -q 'force-stop primary' "$TMP/service.log"; then
  fail "failed stop did not fall back to force-stop"
fi
rm -f "$TMP/nodes/primary/state/service.stop_fail"
ok "partitioned leader force-fences after quorum grace"

# A stale DNS lock whose worker PID is dead but whose daemon owner is still
# alive must be reclaimed, otherwise promotion can never verify DNS.
mkdir -p "$TMP/nodes/standby-cn/state/dns.lock"
printf '999999\n' > "$TMP/nodes/standby-cn/state/dns.lock/pid"
printf '%s\n' "$$" > "$TMP/nodes/standby-cn/state/dns.lock/owner"
printf '1.999999.%s\n' "$(cat "$TMP/now")" > "$TMP/nodes/standby-cn/state/dns.lock/token"
# A leaked reclaim mutex from a dead worker must not permanently block
# promotion; it is reaped when its owner is gone.
mkdir -p "$TMP/nodes/standby-cn/state/dns.lock.reclaim"
printf '999999\n' > "$TMP/nodes/standby-cn/state/dns.lock.reclaim/owner"

# A connected standby wins the next term, updates DNS, and starts serving.
advance 1
run_node standby-cn tick
expect_active standby-cn
expect_inactive primary
expect_inactive standby-intl
wait_dns_ip 192.0.2.11
case "$(run_node standby-cn status)" in *"role=leader"*) ;; *) fail "standby-cn did not become leader" ;; esac
if ! grep -q 'manifest primary' "$TMP/nodes/standby-intl/etc/tailnet.hujson"; then
  fail "new leader did not sync state to standby-intl"
fi
ok "standby-cn fails over, fences old leader, updates DNS, syncs state"

# A synced write is replicated on the next leader tick, and subsequent writes
# increment HA_STATE_EPOCH on BOTH leader and followers without getting stuck (C1).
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
printf 'manifest updated-by-cn-v2\n' > "$TMP/nodes/standby-cn/etc/tailnet.hujson"
printf '{"version":2,"leader":"standby-cn"}\n' > "$TMP/nodes/standby-cn/var/control-state.json"
advance 2
run_node standby-cn tick
if ! grep -q 'updated-by-cn-v2' "$TMP/nodes/standby-intl/etc/tailnet.hujson"; then
  fail "standby-intl did not receive second updated manifest (leader HA_STATE_EPOCH stuck behind follower)"
fi
if ! grep -q '"version":2' "$TMP/nodes/standby-intl/var/control-state.json"; then
  fail "standby-intl did not receive second updated control state"
fi
_ldr_ep=$(awk -F= '/^HA_STATE_EPOCH=/{print $2}' "$TMP/nodes/standby-cn/state/agent.state")
_flw_ep=$(awk -F= '/^HA_STATE_EPOCH=/{print $2}' "$TMP/nodes/standby-intl/state/agent.state")
[ -n "$_ldr_ep" ] && [ "$_ldr_ep" = "$_flw_ep" ] && [ "$_ldr_ep" -ge 2 ] \
  || fail "leader HA_STATE_EPOCH ($_ldr_ep) diverged from follower ($_flw_ep)"
ok "leader periodically replicates multiple manifest and control state epochs in lockstep"

# Host-local ha.env KEEL_HA_* settings must override shared fleet.env defaults (I5).
cp -fp "$TMP/fleet.env" "$TMP/fleet-override.env"
printf 'KEEL_HA_CONTROL_PORT=9999\n' >> "$TMP/fleet-override.env"
chmod 0600 "$TMP/fleet-override.env"
cat > "$TMP/ha-override.env" <<EOF
KEEL_FLEET_ENV=$TMP/fleet-override.env
KEEL_HA_CONTROL_PORT=8443
EOF
chmod 0600 "$TMP/ha-override.env"
# Inject an invalid KEEL_HA_CONTROL_PORT in fleet.env while ha.env overrides it to valid 8443:
sed 's/^KEEL_HA_CONTROL_PORT=9999$/KEEL_HA_CONTROL_PORT=bad_from_fleet/' "$TMP/fleet-override.env" > "$TMP/fleet-override.tmp"
mv -f "$TMP/fleet-override.tmp" "$TMP/fleet-override.env"
chmod 0600 "$TMP/fleet-override.env"
(
  set -a
  # shellcheck disable=SC1090
  . "$TMP/nodes/standby-cn/env"
  set +a
  unset KEEL_FLEET_ENV
  sh "$HA_SCRIPT" --node standby-cn --env "$TMP/ha-override.env" status >/dev/null
) || fail "host-local ha.env KEEL_HA_* setting was overwritten by shared fleet.env"
rm -f "$TMP/fleet-override.env" "$TMP/ha-override.env"
ok "host-local ha.env overrides shared fleet.env KEEL_HA_* settings"

# Sync transport rejects unexpected archive members before installing anything.
_evil_stage="$TMP/evil-stage"
mkdir -p "$_evil_stage"
printf 'evil\n' > "$_evil_stage/evil"
tar -cf "$TMP/evil.tar" -C "$_evil_stage" evil
if (cd "$TMP" && KEEL_HA_TEST_CALLER=standby-cn run_node standby-intl peer sync-receive "$(printf '%064d' 0)" 3 2) < "$TMP/evil.tar" >/dev/null 2>&1; then
  fail "sync-receive accepted unexpected archive member"
fi
[ ! -e "$TMP/nodes/standby-intl/etc/evil" ] || fail "sync-receive extracted unexpected member"
ok "sync transport rejects unexpected archive members"

# An archive missing the required control-state member must be rejected before install.
_inc_stage="$TMP/inc-stage"
mkdir -p "$_inc_stage"
printf 'manifest incomplete\n' > "$_inc_stage/manifest"
printf 'privkey:%064d\n' 0 > "$_inc_stage/noise-key"
printf '4\n' > "$_inc_stage/version"
tar -cf "$TMP/inc.tar" -C "$_inc_stage" manifest noise-key version
if (cd "$TMP" && KEEL_HA_TEST_CALLER=standby-cn run_node standby-intl peer sync-receive "$(printf '%064d' 0)" 4 2) < "$TMP/inc.tar" >/dev/null 2>&1; then
  fail "sync-receive accepted archive missing required state"
fi
if grep -q 'manifest incomplete' "$TMP/nodes/standby-intl/etc/tailnet.hujson"; then
  fail "sync-receive partially installed incomplete archive"
fi
ok "sync transport rejects archive missing required state"

# A candidate advertising a stale state epoch must not receive votes from a
# follower that has already installed newer state.
out=$(KEEL_HA_TEST_CALLER=standby-cn run_node standby-intl peer vote 99 standby-cn 0 2>/dev/null || true)
case "$out" in DENY*"stale_state"*) ;; *) fail "follower granted vote to stale-state candidate: $out" ;; esac
ok "follower rejects candidate with stale state epoch"

# SSH host-key checks are fail-closed unless known_hosts or an explicit TOFU
# opt-in is configured (the fake SSH hook is not a production transport).
if (
  set -a
  # shellcheck disable=SC1090,SC1091
  . "$TMP/nodes/primary/env"
  set +a
  export KEEL_HA_SSH_HOOK=""
  unset FLEET_SSH_KNOWN_HOSTS KEEL_HA_ALLOW_SSH_TOFU
  sh "$HA_SCRIPT" --node primary status
) >/dev/null 2>&1; then
  fail "HA script allowed SSH without known_hosts or explicit TOFU opt-in"
fi
ok "SSH host-key verification fails closed"

mkdir -p "$TMP/badkh"
chmod 0777 "$TMP/badkh"
: > "$TMP/badkh/known_hosts"
chmod 0600 "$TMP/badkh/known_hosts"
if (
  set -a
  # shellcheck disable=SC1090,SC1091
  . "$TMP/nodes/primary/env"
  set +a
  export KEEL_HA_SSH_HOOK=""
  export FLEET_SSH_KNOWN_HOSTS="$TMP/badkh/known_hosts"
  sh "$HA_SCRIPT" --node primary status
) >/dev/null 2>&1; then
  fail "HA script accepted known_hosts in a group/world-writable directory"
fi
ok "SSH known_hosts parent directory must be private"

out=$(KEEL_HA_TEST_CALLER=primary run_node primary peer heartbeat 1 primary 999999999999999999 2>/dev/null || true)
case "$out" in REJECT*self*) ;; *) fail "node accepted self heartbeat: $out" ;; esac
ok "heartbeat rejects self-leader claim"

# Fencing must treat a systemd unit in `activating` as possibly running and
# explicitly issue a stop; `is-active` alone would report inactive and leave a
# delayed start job able to activate after leadership is lost.
mkdir -p "$TMP/fake-systemd"
cat > "$TMP/fake-systemd/systemctl" <<'SH'
#!/bin/sh
case "$1" in
  show) cat "$KEEL_HA_TEST_SYSTEMD_STATE" ;;
  is-active) [ "$(cat "$KEEL_HA_TEST_SYSTEMD_STATE")" = "active" ] ;;
  stop)
    printf 'stop\n' >> "$KEEL_HA_TEST_SYSTEMD_LOG"
    printf 'inactive\n' > "$KEEL_HA_TEST_SYSTEMD_STATE"
    ;;
  kill) printf 'kill\n' >> "$KEEL_HA_TEST_SYSTEMD_LOG" ;;
  start)
    printf 'start\n' >> "$KEEL_HA_TEST_SYSTEMD_LOG"
    printf 'active\n' > "$KEEL_HA_TEST_SYSTEMD_STATE"
    ;;
esac
SH
chmod 0755 "$TMP/fake-systemd/systemctl"
printf 'activating\n' > "$TMP/systemd.state"
: > "$TMP/systemd.log"
if ! (
  set -a
  # shellcheck disable=SC1090,SC1091
  . "$TMP/nodes/primary/env"
  set +a
  export PATH="$TMP/fake-systemd:$PATH"
  export KEEL_HA_SERVICE_MANAGER=systemd
  export KEEL_HA_TEST_SYSTEMD_STATE="$TMP/systemd.state"
  export KEEL_HA_TEST_SYSTEMD_LOG="$TMP/systemd.log"
  sh "$HA_SCRIPT" --node primary fence-local
) >/dev/null 2>&1; then
  fail "fence-local failed with a systemd activating unit"
fi
[ "$(cat "$TMP/systemd.state")" = "inactive" ] || fail "fence-local did not stop activating systemd unit"
grep -qx 'stop' "$TMP/systemd.log" || fail "fence-local did not issue systemctl stop for activating unit"
ok "fencing treats systemd activating units as active and stops them"

# A malformed HA configuration must not disable fencing: fence-local falls
# back to a minimal stop path that needs no fleet/timing validation.
rm -f "$TMP/nodes/primary/state/service.stop_fail" "$TMP/nodes/primary/state/service.force_fail"
: > "$TMP/nodes/primary/state/service.running"
(
  set -a
  # shellcheck disable=SC1090
  . "$TMP/nodes/primary/env"
  set +a
  export KEEL_HA_SSH_TIMEOUT_SECS=31
  sh "$HA_SCRIPT" --node primary fence-local >/dev/null 2>&1 || true
)
[ ! -f "$TMP/nodes/primary/state/service.running" ] || fail "fence-local did not stop service when HA configuration validation failed"
ok "fence-local falls back to minimal service stop on invalid configuration"

# Last: service stop is idempotent and status remains readable.
run_node standby-cn status >/dev/null
run_node primary tick
expect_inactive primary
ok "idempotent standby tick/status"

# A leader whose lease expires while its service cannot be stopped must fail
# hard and demote persisted state, never keep serving with a leader claim.
: > "$TMP/nodes/primary/state/service.running"
: > "$TMP/nodes/primary/state/service.stop_fail"
: > "$TMP/nodes/primary/state/service.force_fail"
cat > "$TMP/nodes/primary/state/agent.state" <<'STATE'
HA_TERM=9
HA_VOTED_TERM=9
HA_VOTED_FOR=primary
HA_LEADER=primary
HA_LEASE_UNTIL=1
HA_LAST_HEARTBEAT=1
HA_ROLE=leader
HA_QUORUM_LOST_SINCE=0
HA_UNHEALTHY_SINCE=0
HA_LAST_SYNC=0
HA_LAST_DNS_CHECK=0
HA_STATE_EPOCH=0
HA_STATE_DIGEST=
STATE
chmod 0600 "$TMP/nodes/primary/state/agent.state"
if run_node primary tick >/dev/null 2>&1; then
  fail "expired leader with failed fence returned success"
fi
case "$(run_node primary status)" in
  *"role=follower"*) ;;
  *) fail "expired leader with failed fence did not demote state" ;;
esac
ok "lease-expiry fence failure exits hard and demotes persisted state"

# Production SSH calls must not trust the client-asserted caller name alone:
# the recorded SSH source address must match the claimed node's control IP.
(
  set -a
  # shellcheck disable=SC1090
  . "$TMP/nodes/standby-intl/env"
  set +a
  KEEL_HA_NODE=standby-intl
  KEEL_HA_CALLER=primary
  KEEL_HA_SSH_HOOK=
  KEEL_HA_ALLOW_SSH_TOFU=1
  KEEL_HA_SSH_CONNECTION="203.0.113.99 5555 192.0.2.12 22"
  export KEEL_HA_NODE KEEL_HA_CALLER KEEL_HA_SSH_HOOK KEEL_HA_ALLOW_SSH_TOFU KEEL_HA_SSH_CONNECTION
  out=$(sh "$HA_SCRIPT" --node standby-intl peer release 1 primary 2>/dev/null || true)
  case "$out" in
    *"REJECT source"*) ;;
    *) fail "spoofed SSH source was not rejected: $out" ;;
  esac
  KEEL_HA_SSH_CONNECTION="192.0.2.10 5555 192.0.2.12 22"
  export KEEL_HA_SSH_CONNECTION
  out=$(sh "$HA_SCRIPT" --node standby-intl peer release 1 primary 2>/dev/null || true)
  case "$out" in
    *"REJECT source"*) fail "valid SSH source was rejected: $out" ;;
  esac
  KEEL_HA_SSH_CONNECTION="::FFFF:192.0.2.10 5555 192.0.2.12 22"
  export KEEL_HA_SSH_CONNECTION
  out=$(sh "$HA_SCRIPT" --node standby-intl peer release 1 primary 2>/dev/null || true)
  case "$out" in
    *"REJECT source"*) fail "normalized uppercase IPv4-mapped SSH source was rejected: $out" ;;
  esac
  KEEL_HA_SSH_CONNECTION="203.0.113.99 5555 192.0.2.12 22"
  KEEL_HA_ALLOW_SSH_SOURCE_MISMATCH=1
  export KEEL_HA_SSH_CONNECTION KEEL_HA_ALLOW_SSH_SOURCE_MISMATCH
  out=$(sh "$HA_SCRIPT" --node standby-intl peer release 1 primary 2>/dev/null || true)
  case "$out" in
    *"REJECT source"*) fail "explicit source-mismatch opt-out was rejected: $out" ;;
  esac
)
ok "peer commands reject mismatched SSH source identity"
if (
  set -a
  # shellcheck disable=SC1090
  . "$TMP/nodes/standby-intl/env"
  set +a
  unset SSH_CONNECTION KEEL_HA_SSH_CONNECTION KEEL_HA_SSH_HOOK KEEL_HA_ALLOW_SSH_SOURCE_MISMATCH
  KEEL_HA_NODE=standby-intl KEEL_HA_CALLER=primary KEEL_HA_ALLOW_SSH_TOFU=1
  export KEEL_HA_NODE KEEL_HA_CALLER KEEL_HA_ALLOW_SSH_TOFU
  out=$(sh "$HA_SCRIPT" --node standby-intl peer release 1 primary 2>/dev/null || true)
  case "$out" in
    *"REJECT source"*) ;;
    *) exit 1 ;;
  esac
); then
  ok "peer commands fail closed when SSH connection identity is missing"
else
  fail "missing SSH connection identity was not rejected"
fi
if (
  set -a
  # shellcheck disable=SC1090
  . "$TMP/nodes/primary/env"
  set +a
  KEEL_HA_ELECTION_BUDGET_SECS=200
  export KEEL_HA_ELECTION_BUDGET_SECS
  sh "$HA_SCRIPT" --node primary status >/dev/null 2>&1
); then
  fail "oversized election budget was not rejected by watchdog validation"
fi
ok "watchdog cross-validation rejects oversized election budget"
if (
  set -a
  # shellcheck disable=SC1090
  . "$TMP/nodes/primary/env"
  set +a
  KEEL_HA_DNS_LOCK_STALE_SECS=301
  export KEEL_HA_DNS_LOCK_STALE_SECS
  sh "$HA_SCRIPT" --node primary status >/dev/null 2>&1
); then
  fail "oversized DNS lock stale threshold was not rejected"
fi
ok "DNS lock stale threshold is bounded"
if (
  set -a
  # shellcheck disable=SC1090
  . "$TMP/nodes/primary/env"
  set +a
  KEEL_HA_WATCHDOG_SECS=80
  KEEL_HA_SYNC_STATE=1
  export KEEL_HA_WATCHDOG_SECS KEEL_HA_SYNC_STATE
  sh "$HA_SCRIPT" --node primary status >/dev/null 2>&1
); then
  fail "synchronous state-sync budget was not included in watchdog validation"
fi
ok "watchdog validation accounts for synchronous state sync"
if (
  set -a
  # shellcheck disable=SC1090
  . "$TMP/nodes/primary/env"
  set +a
  KEEL_HA_SSH_TIMEOUT_SECS=31
  export KEEL_HA_SSH_TIMEOUT_SECS
  sh "$HA_SCRIPT" --node primary status >/dev/null 2>&1
); then
  fail "oversized SSH timeout was not rejected"
fi
if (
  set -a
  # shellcheck disable=SC1090
  . "$TMP/nodes/primary/env"
  set +a
  KEEL_HA_CF_API_TIMEOUT_SECS=61
  export KEEL_HA_CF_API_TIMEOUT_SECS
  sh "$HA_SCRIPT" --node primary status >/dev/null 2>&1
); then
  fail "oversized Cloudflare API timeout was not rejected"
fi
ok "SSH and Cloudflare timeout bounds are validated"

# A hung leader must not leave the cluster with an unreachable active member:
# supervise the daemon and maintain an internal watchdog heartbeat.
grep -q 'start_daemon_watchdog' "$HA_SCRIPT" || fail "internal daemon watchdog missing"
grep -Fq 'watchdog.heartbeat.$_dw_tag' "$HA_SCRIPT" || fail "watchdog heartbeat is not per-instance"
grep -q 'kill -0 "$_dw_parent"' "$HA_SCRIPT" || fail "watchdog orphan liveness guard missing"
grep -q 'SEGV BUS QUIT' "$HA_SCRIPT" || fail "daemon crash-signal cleanup traps missing"
grep -q 'process_start_signature' "$HA_SCRIPT" || fail "watchdog PID reuse signature guard missing"
grep -q 'supervisor="supervise-daemon"' "$ROOT/scripts/init/keel-control-ha.openrc" || fail "OpenRC supervisor missing"
grep -q '^respawn_max=5$' "$ROOT/scripts/init/keel-control-ha.openrc" || fail "OpenRC respawn cap missing"
grep -q 'command_args=.*-R 10' "$ROOT/packaging/freebsd/keel_control_ha" || fail "FreeBSD daemon restart must be rate-limited to recover after supervisor SIGKILL"
grep -q 'command_args=.*-P' "$ROOT/packaging/freebsd/keel_control_ha" || fail "FreeBSD rc stop must signal daemon(8) supervisor"
grep -q '_sd_reclaim/owner' "$HA_SCRIPT" || fail "stale DNS reclaim mutex guard missing"
grep -q '_sd_stale=$((DNS_LOCK_STALE_SECS + DNS_SETTLE_SECS + (CF_API_TIMEOUT_SECS + 2 \* SSH_TIMEOUT_SECS) \* 5))' "$HA_SCRIPT" || fail "DNS worker liveness allows full fallback/timeout budget"
# Verify the portable certificate date converter against known epochs.
_cert_date_fn=$(sed -n '/^cert_date_to_epoch()/,/^}/p' "$ROOT/scripts/control/derp-recv-cert")
[ -n "$_cert_date_fn" ] || fail "certificate date parser missing"
eval "$_cert_date_fn"
[ "$(cert_date_to_epoch 'Jan  1 00:00:00 1970 GMT')" = "0" ] || fail "certificate date parser epoch failure"
[ "$(cert_date_to_epoch 'Dec 31 23:59:59 2026 GMT')" = "1798761599" ] || fail "certificate date parser 2026 failure"
[ "$(cert_date_to_epoch 'Feb 29 00:00:00 2024 GMT')" = "1709164800" ] || fail "certificate date parser leap-year failure"
if cert_date_to_epoch 'Feb 29 00:00:00 2023 GMT' >/dev/null 2>&1; then fail "certificate date parser accepted non-leap Feb 29"; fi
if cert_date_to_epoch 'Invalid 1 00:00:00 2026 GMT' >/dev/null 2>&1; then fail "certificate date parser accepted invalid month"; fi
[ -f "$ROOT/scripts/sync-derp-keys.sh" ] || fail "standalone scripts/sync-derp-keys.sh missing"
[ ! -e "$ROOT/scripts/hs-failover.sh" ] || fail "retired scripts/hs-failover.sh must not remain in tree"
[ ! -e "$ROOT/scripts/verify-hs-backup.sh" ] || fail "retired scripts/verify-hs-backup.sh must not remain in tree"
grep -q 'SPLIT_BRAIN' "$ROOT/scripts/sync-derp-keys.sh" || fail "sync-derp-keys.sh missing HA split-brain guard"
grep -q 'expired_skipped' "$ROOT/scripts/sync-derp-keys.sh" || fail "sync-derp-keys.sh missing expired dynamic node filtering"
grep -q 'notBefore' "$ROOT/scripts/control/derp-recv-cert" || fail "certificate notBefore validation missing"
grep -q 'date +%s) + 300' "$ROOT/scripts/control/derp-recv-cert" || fail "certificate notBefore clock-skew grace missing"
grep -q 'HA_DNS_FAIL_SINCE' "$HA_SCRIPT" || fail "stale DNS leader escalation missing"
grep -q 'assert-leader-state' "$ROOT/packaging/freebsd/keel_control" || fail "FreeBSD keel_control prestart missing HA assert-leader-state gate"
grep -q '^# BEFORE: keel_control$' "$ROOT/packaging/freebsd/keel_control_ha" || fail "FreeBSD keel_control_ha must run BEFORE keel_control"

# Physical (`pwd -P`) AND chained multi-hop symlink ancestor check:
# 1. Single symlink into un-sticky 0777 physical ancestor MUST be rejected!
mkdir -p "$TMP/shared_0777/sub" "$TMP/safe_parent"
chmod 0777 "$TMP/shared_0777"
chmod 0700 "$TMP/shared_0777/sub" "$TMP/safe_parent"
ln -s "$TMP/shared_0777/sub" "$TMP/safe_parent/link_sub"
cp -fp "$TMP/ha.env" "$TMP/shared_0777/sub/ha.env"
chmod 0600 "$TMP/shared_0777/sub/ha.env"
if (
  set -a
  # shellcheck disable=SC1090
  . "$TMP/nodes/primary/env"
  set +a
  sh "$HA_SCRIPT" --node primary --env "$TMP/safe_parent/link_sub/ha.env" status >/dev/null 2>&1
); then
  fail "symlinked directory traversing un-sticky 0777 physical ancestor must be rejected (pwd -P)"
fi
# 2. Chained double-symlink (`safe/sym1 -> evil_0777/a`, `evil_0777/a/sym2 -> good/b`) where final
#    `pwd -P` lands in `good/b/realdir` MUST ALSO inspect `evil_0777` and reject fail-closed (I-R8-1)!
mkdir -p "$TMP/evil_0777/a" "$TMP/good_tree/b/realdir" "$TMP/safe_chain"
chmod 0777 "$TMP/evil_0777"
chmod 0700 "$TMP/evil_0777/a" "$TMP/good_tree" "$TMP/good_tree/b" "$TMP/good_tree/b/realdir" "$TMP/safe_chain"
ln -s "$TMP/evil_0777/a" "$TMP/safe_chain/sym1"
ln -s "$TMP/good_tree/b" "$TMP/evil_0777/a/sym2"
cp -fp "$TMP/ha.env" "$TMP/good_tree/b/realdir/ha.env"
chmod 0600 "$TMP/good_tree/b/realdir/ha.env"
if (
  set -a
  # shellcheck disable=SC1090
  . "$TMP/nodes/primary/env"
  set +a
  sh "$HA_SCRIPT" --node primary --env "$TMP/safe_chain/sym1/sym2/realdir/ha.env" status >/dev/null 2>&1
); then
  fail "chained double-symlink hopping through un-sticky 0777 directory must be rejected (I-R8-1)"
fi
# 3. Interior symlink inside readlink target (`safe/sym1 -> evil_0777/mid/sub`, `evil_0777/mid -> good/x`)
#    MUST ALSO inspect `evil_0777` left-to-right before resolving `mid` (I-R9-1)!
mkdir -p "$TMP/evil_int_0777" "$TMP/good_int/x/sub/realdir" "$TMP/safe_int"
chmod 0777 "$TMP/evil_int_0777"
chmod 0700 "$TMP/good_int" "$TMP/good_int/x" "$TMP/good_int/x/sub" "$TMP/good_int/x/sub/realdir" "$TMP/safe_int"
ln -s "$TMP/good_int/x" "$TMP/evil_int_0777/mid"
ln -s "$TMP/evil_int_0777/mid/sub" "$TMP/safe_int/sym1"
cp -fp "$TMP/ha.env" "$TMP/good_int/x/sub/realdir/ha.env"
chmod 0600 "$TMP/good_int/x/sub/realdir/ha.env"
if (
  set -a
  # shellcheck disable=SC1090
  . "$TMP/nodes/primary/env"
  set +a
  sh "$HA_SCRIPT" --node primary --env "$TMP/safe_int/sym1/realdir/ha.env" status >/dev/null 2>&1
); then
  fail "interior symlink in readlink target traversing un-sticky 0777 directory must be rejected (I-R9-1)"
fi
rm -rf "$TMP/shared_0777" "$TMP/safe_parent" "$TMP/evil_0777" "$TMP/good_tree" "$TMP/safe_chain" \
  "$TMP/evil_int_0777" "$TMP/good_int" "$TMP/safe_int"

# Hardened systemd `ProtectHome=true` hides `/root` and `/home` during `ExecStartPre=... assert-leader-state`
# EVEN WHEN `FLEET_CONFIGURED=1` and `KEEL_HA_SYNC_STATE=1` are set in `/etc/keelscale/ha.env` (matching `keel-control-ha.env.example`!).
cat > "$TMP/ha-protecthome.env" <<EOF_PH
FLEET_CONFIGURED=1
KEEL_HA_SYNC_STATE=1
KEEL_HA_NODE=standby-cn
KEEL_FLEET_ENV=/root/.protecthome_hidden/fleet.env
FLEET_SSH_KNOWN_HOSTS=/root/.protecthome_hidden/known_hosts
KEEL_HA_STATE_DIR=$TMP/nodes/standby-cn/state
KEEL_HA_MANIFEST=$TMP/nodes/standby-cn/etc/tailnet.hujson
KEEL_HA_NOISE_KEY=$TMP/nodes/standby-cn/var/control-noise.key
KEEL_HA_CONTROL_STATE_FILE=$TMP/nodes/standby-cn/var/control-state.json
KEEL_HA_SERVICE_MANAGER=fake
KEEL_HA_FAKE_NOW_FILE=$TMP/now
EOF_PH
chmod 0600 "$TMP/ha-protecthome.env"
_ph_now=$(cat "$TMP/now")
_ph_lease=$((_ph_now + 20))
cat > "$TMP/nodes/standby-cn/state/agent.state" <<EOF_PHS
HA_ROLE=leader
HA_TERM=2
HA_VOTED_TERM=2
HA_VOTED_FOR=standby-cn
HA_LEADER=standby-cn
HA_LEASE_UNTIL=$_ph_lease
HA_LAST_HEARTBEAT=$_ph_now
HA_QUORUM_LOST_SINCE=0
HA_UNHEALTHY_SINCE=0
HA_LAST_SYNC=$_ph_now
HA_LAST_DNS_CHECK=$_ph_now
HA_STATE_EPOCH=2
HA_STATE_DIGEST=
EOF_PHS
chmod 0600 "$TMP/nodes/standby-cn/state/agent.state"
sh "$HA_SCRIPT" --env "$TMP/ha-protecthome.env" assert-leader-state >/dev/null \
  || fail "assert-leader-state broke when /root paths are hidden under ProtectHome=true with FLEET_CONFIGURED=1"
# SSH-using commands (`tick`) MUST still fail closed when /root paths are missing!
if sh "$HA_SCRIPT" --env "$TMP/ha-protecthome.env" tick >/dev/null 2>&1; then
  fail "SSH-using command tick must fail closed when FLEET_ENV / FLEET_SSH_KNOWN_HOSTS under /root are missing"
fi
# Follower with HA_LEADER=primary and HA_VOTED_FOR=primary MUST fail closed with `not active HA leader state`:
cat > "$TMP/nodes/standby-cn/state/agent.state" <<EOF_PHF
HA_ROLE=follower
HA_TERM=2
HA_VOTED_TERM=2
HA_VOTED_FOR=primary
HA_LEADER=primary
HA_LEASE_UNTIL=$_ph_lease
HA_LAST_HEARTBEAT=$_ph_now
HA_QUORUM_LOST_SINCE=0
HA_UNHEALTHY_SINCE=0
HA_LAST_SYNC=$_ph_now
HA_LAST_DNS_CHECK=$_ph_now
HA_STATE_EPOCH=2
HA_STATE_DIGEST=
EOF_PHF
chmod 0600 "$TMP/nodes/standby-cn/state/agent.state"
_ph_flw_err=$(sh "$HA_SCRIPT" --env "$TMP/ha-protecthome.env" assert-leader-state 2>&1 || true)
case "$_ph_flw_err" in
  *"not active HA leader state"*) ;;
  *) fail "expected 'not active HA leader state' on follower under ProtectHome=true, got: $_ph_flw_err" ;;
esac
# Exercise the `flock` lock_state/unlock_state branch on platforms without `/usr/bin/flock`
# (e.g. macOS/FreeBSD): `unlock_state` closing fd 9 (`exec 9>&-`) must NEVER redirect fd 2
# (`stderr`) to `/dev/null` in POSIX shells (`dash`/`sh`), or subsequent `warn`/`die` diagnostics vanish.
mkdir -p "$TMP/fake-flock-bin"
cat > "$TMP/fake-flock-bin/flock" <<'EOF_FFLOCK'
#!/bin/sh
# Minimal `flock -n <fd>` / `flock -u <fd>` shim backed by python3 fcntl.flock on inherited fd 9.
op="$1"
fd="$2"
exec python3 - "$op" "$fd" <<'PY'
import fcntl, sys
op, fd = sys.argv[1], int(sys.argv[2])
if op == "-n":
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
elif op == "-u":
    fcntl.flock(fd, fcntl.LOCK_UN)
PY
EOF_FFLOCK
chmod 0755 "$TMP/fake-flock-bin/flock"
_ph_flock_err=$(PATH="$TMP/fake-flock-bin:$PATH" sh "$HA_SCRIPT" --env "$TMP/ha-protecthome.env" assert-leader-state 2>&1 || true)
rm -rf "$TMP/fake-flock-bin"
case "$_ph_flock_err" in
  *"not active HA leader state"*) ;;
  *) fail "flock unlock_state silenced stderr diagnostics (got: $_ph_flock_err)" ;;
esac
# Corrupt non-numeric HA_TERM in agent.state MUST fail closed (I1):
sed 's/^HA_TERM=2$/HA_TERM=corrupt_term/' "$TMP/nodes/standby-cn/state/agent.state" > "$TMP/ph.bad"
mv -f "$TMP/ph.bad" "$TMP/nodes/standby-cn/state/agent.state"
chmod 0600 "$TMP/nodes/standby-cn/state/agent.state"
if (
  set -a
  # shellcheck disable=SC1090
  . "$TMP/nodes/standby-cn/env"
  set +a
  sh "$HA_SCRIPT" --node standby-cn status >/dev/null 2>&1
); then
  fail "load_state must fail closed on non-numeric HA_TERM in agent.state"
fi
rm -f "$TMP/ha-protecthome.env"
ok "daemon supervision, watchdog, ProtectHome assert-leader-state, FreeBSD rc.d, and physical ancestor guards are installed"
printf 'PASS: keel-control HA tests\n'
