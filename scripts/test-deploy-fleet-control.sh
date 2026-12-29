#!/bin/sh
# Offline zero-network regression tests for `scripts/deploy-fleet.sh --stage control`
# and `--with-control`.
#
# Simulates a realistic 3-node HA control-plane cluster (`2 OpenRC + sudo` followers
# `hs-primary` and `hs-standby-cn`, and `1 systemd` root active leader `hs-standby-intl`
# with a host-customized `/etc/systemd/system/keel-control.service`) running the real
# `scripts/keel-control-ha.sh status` against isolated per-node roots.
set -eu
umask 077

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
DEPLOY_SRC="$ROOT/scripts/deploy-fleet.sh"

if command -v shellcheck >/dev/null 2>&1; then
  shellcheck -S warning "$0" "$ROOT/scripts/keel-control-ha.sh" || {
    echo "shellcheck failed on strict POSIX scripts" >&2
    exit 1
  }
  shellcheck -S warning -e SC3043 "$DEPLOY_SRC" "$ROOT/scripts/tailnet-smoke.sh" || {
    echo "shellcheck failed on fleet scripts" >&2
    exit 1
  }
fi

# Choose dash when available (matching Ubuntu CI /bin/sh) so non-POSIX constructs fail fast.
SH_BIN="sh"
if command -v dash >/dev/null 2>&1; then
  SH_BIN="dash"
fi
export SH_BIN

# Use /tmp so paths strictly satisfy keel-control-ha.sh validate_clean_abs_path
# (`[A-Za-z0-9._/-]` without macOS /var/folders '+' characters).
TMP=$(mktemp -d "/tmp/keel-deploy-ctrl-test.XXXXXX")
cleanup() { rm -rf "$TMP"; }
trap cleanup EXIT HUP INT TERM

fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
ok()   { printf 'ok: %s\n' "$*"; }

# 0. Strict POSIX portability guard: $RANDOM is undefined in dash / minimal BusyBox ash under `set -u`.
if grep -n '\$RANDOM' "$DEPLOY_SRC" >/dev/null 2>&1; then
  fail "deploy-fleet.sh uses non-POSIX \$RANDOM (breaks dash under set -eu)"
fi
ok "deploy-fleet.sh contains zero non-POSIX \$RANDOM usages"

local_sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

chmod 0700 "$TMP"
mkdir -p "$TMP/repo/scripts/init" \
  "$TMP/repo/target/x86_64-unknown-linux-musl/release" \
  "$TMP/localbin" "$TMP/nodebin" "$TMP/ssh_down"
chmod 0700 "$TMP/repo" "$TMP/localbin" "$TMP/nodebin" "$TMP/ssh_down"

cp -f "$ROOT/Cargo.toml" "$TMP/repo/Cargo.toml"
ln -s "$DEPLOY_SRC" "$TMP/repo/scripts/deploy-fleet.sh"
for f in keel-control-ha.sh keel-control-backup.sh keelscale-switch.sh package-openwrt.sh; do
  cp -f "$ROOT/scripts/$f" "$TMP/repo/scripts/$f"
  chmod 0755 "$TMP/repo/scripts/$f"
done
for f in keelscaled.service keelscaled.openrc keelscaled.procd \
  keel-control.service keel-control-ha.service keel-control.openrc keel-control-ha.openrc; do
  cp -f "$ROOT/scripts/init/$f" "$TMP/repo/scripts/init/$f"
done

make_fake_kc_bin() {
  _dst="$1"
  _ver="$2"
  _fail_check_node="${3:-}"
  _fail_boot_node="${4:-}"
  cat > "$_dst" <<EOF
#!/bin/sh
# TEST_STATIC_ELF_X86_64
set -eu
VER="$_ver"
FAIL_CHECK_NODE="$_fail_check_node"
FAIL_BOOT_NODE="$_fail_boot_node"
cmd="\${1:-}"
shift || true
case "\$cmd" in
  --version|-V)
    printf 'keel-control %s\n' "\$VER"
    exit 0
    ;;
  check)
    manifest=""
    while [ "\$#" -gt 0 ]; do
      case "\$1" in
        --manifest|-m) manifest="\$2"; shift 2 ;;
        --json) shift ;;
        *) shift ;;
      esac
    done
    [ -n "\$manifest" ] && [ -f "\$manifest" ] && [ ! -L "\$manifest" ] || exit 1
    if [ -n "\$FAIL_CHECK_NODE" ] && [ "\${MOCK_NODE:-}" = "\$FAIL_CHECK_NODE" ]; then
      echo "simulated manifest policy error on \${MOCK_NODE:-}" >&2
      exit 1
    fi
    grep -q '"domain"' "\$manifest" || exit 1
    printf 'manifest ok (%s)\n' "\$VER"
    exit 0
    ;;
  health)
    manifest=""
    noise_key=""
    state_file=""
    while [ "\$#" -gt 0 ]; do
      case "\$1" in
        --manifest|-m) manifest="\$2"; shift 2 ;;
        --noise-key-path) noise_key="\$2"; shift 2 ;;
        --state-file) state_file="\$2"; shift 2 ;;
        *) shift ;;
      esac
    done
    [ -n "\$manifest" ] && [ -f "\$manifest" ] && [ ! -L "\$manifest" ] || exit 1
    if [ -z "\$state_file" ] && [ -n "\$noise_key" ]; then
      _nkb=\$(basename "\$noise_key")
      _nkd=\$(dirname "\$noise_key")
      case "\$_nkb" in
        *-noise.key) state_file="\$_nkd/\${_nkb%-noise.key}-state.json" ;;
        *.key) state_file="\$_nkd/\${_nkb%.key}.state.json" ;;
        *) state_file="\$_nkd/\${_nkb}.state.json" ;;
      esac
    fi
    state_readable="false"
    if [ -n "\$state_file" ]; then
      [ ! -L "\$state_file" ] || { echo "refusing symlinked state file" >&2; exit 1; }
      if [ -e "\$state_file" ]; then
        [ -f "\$state_file" ] || exit 1
        grep -q '"version"' "\$state_file" || { echo "corrupt state JSON" >&2; exit 1; }
        state_readable="true"
      fi
    fi
    case "\$0" in
      */.keel-control-deploy*/keel-control.new)
        if [ -f "\$TEST_TMP/failover_after_stage_node" ] && [ "\${MOCK_NODE:-}" = "\$(cat "\$TEST_TMP/failover_after_stage_node")" ]; then
          new_ldr=\$(cat "\$TEST_TMP/failover_after_stage_target")
          rm -f "\$TEST_TMP/failover_after_stage_node" "\$TEST_TMP/failover_after_stage_target"
          "\$TEST_TMP/nodebin/cluster-sim-failover-to" "\$new_ldr"
        fi
        ;;
    esac
    printf '{"status":"ok","version":"%s","manifestValid":true,"stateReadable":%s,"dynamicNodes":0}\n' "\$VER" "\$state_readable"
    exit 0
    ;;
  serve-test-boot)
    R_BOOT="\${1:-}"
    if [ -n "\$FAIL_BOOT_NODE" ] && [ "\${MOCK_NODE:-}" = "\$FAIL_BOOT_NODE" ]; then
      echo "simulated serve boot crash on \${MOCK_NODE:-}" >&2
      exit 1
    fi
    if [ -n "\$R_BOOT" ]; then
      printf '%s\n' "\$VER" > "\$R_BOOT/run/keel-control.running_ver"
    fi
    exit 0
    ;;
  *)
    echo "unexpected command: \$cmd" >&2
    exit 2
    ;;
esac
EOF
  chmod 0755 "$_dst"
}

make_fake_keelscaled_bin() {
  _dst="$1"
  cat > "$_dst" <<'EOF'
#!/bin/sh
# TEST_STATIC_ELF_X86_64
echo "keelscaled-mock"
EOF
  chmod 0755 "$_dst"
}
make_fake_keelscaled_bin "$TMP/repo/target/x86_64-unknown-linux-musl/release/keelscaled"

# Local PATH wrappers (`file`, `ssh`)
cat > "$TMP/localbin/file" <<'SH'
#!/bin/sh
set -eu
if [ "${1:-}" = "-b" ] && [ -f "${2:-}" ]; then
  if grep -q '^# TEST_STATIC_ELF_X86_64$' "$2" 2>/dev/null; then
    echo "ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), static-pie linked"
    exit 0
  fi
  if grep -q '^# TEST_STATIC_ELF_AARCH64$' "$2" 2>/dev/null; then
    echo "ELF 64-bit LSB pie executable, ARM aarch64, version 1 (SYSV), static-pie linked"
    exit 0
  fi
fi
exec /usr/bin/file "$@"
SH

cat > "$TMP/localbin/ssh" <<'SH'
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
if [ -f "$TEST_TMP/ssh_down/$node" ]; then
  echo "mock ssh: connection refused to $node" >&2
  exit 255
fi
node_root="$TEST_TMP/nodes/$node/root"
[ -d "$node_root" ] || { echo "mock ssh: unknown host $node" >&2; exit 255; }
export MOCK_NODE="$node"
export KEEL_DEPLOY_CONTROL_NODE_ROOT="$node_root"
export PATH="$TEST_TMP/nodebin:$PATH"
  if [ "$stdin_null" = "1" ]; then
    exec "$SH_BIN" -c "$remote_cmd" </dev/null
  else
    exec "$SH_BIN" -c "$remote_cmd"
  fi
SH
chmod 0755 "$TMP/localbin/file" "$TMP/localbin/ssh"

# Remote nodebin tools (`sudo`, `uname`, `sha256sum`, `chown`, `pidof`, `pgrep`, `systemctl`, `rc-service`, `rc-update`)
cat > "$TMP/nodebin/sudo" <<'SH'
#!/bin/sh
set -eu
[ "${1:-}" = "-n" ] || { echo "mock sudo requires -n" >&2; exit 1; }
shift
printf '%s sudo\n' "${MOCK_NODE:-unknown}" >> "$TEST_TMP/sudo.log"
exec "$@"
SH

cat > "$TMP/nodebin/uname" <<'SH'
#!/bin/sh
set -eu
if [ "${1:-}" = "-m" ] && [ -n "${KEEL_DEPLOY_CONTROL_NODE_ROOT:-}" ] && [ -f "$KEEL_DEPLOY_CONTROL_NODE_ROOT/.arch" ]; then
  cat "$KEEL_DEPLOY_CONTROL_NODE_ROOT/.arch"
  exit 0
fi
exec /usr/bin/uname "$@"
SH

cat > "$TMP/nodebin/sha256sum" <<'SH'
#!/bin/sh
set -eu
if [ -x /usr/bin/sha256sum ]; then
  exec /usr/bin/sha256sum "$@"
elif [ -x /bin/sha256sum ]; then
  exec /bin/sha256sum "$@"
else
  exec /usr/bin/shasum -a 256 "$@"
fi
SH

cat > "$TMP/nodebin/chown" <<'SH'
#!/bin/sh
exit 0
SH

cat > "$TMP/nodebin/pidof" <<'SH'
#!/bin/sh
set -eu
if [ -f "$TEST_TMP/disable_pidof" ]; then
  exit 127
fi
proc="${1:-}"
R="${KEEL_DEPLOY_CONTROL_NODE_ROOT:?}"
out=""
if [ -f "$R/state/${proc}.active" ] && [ -f "$R/run/${proc}.pid" ]; then
  out=$(cat "$R/run/${proc}.pid")
fi
if [ -f "$R/run/${proc}.extra_pids" ]; then
  ep=$(cat "$R/run/${proc}.extra_pids")
  out="${out:+$out }$ep"
fi
if [ -n "$out" ]; then
  printf '%s\n' "$out"
  exit 0
fi
exit 1
SH

cat > "$TMP/nodebin/pgrep" <<'SH'
#!/bin/sh
set -eu
[ "${1:-}" = "-x" ] && shift
proc="${1:-}"
R="${KEEL_DEPLOY_CONTROL_NODE_ROOT:?}"
out=""
if [ -f "$R/state/${proc}.active" ] && [ -f "$R/run/${proc}.pid" ]; then
  out=$(cat "$R/run/${proc}.pid")
fi
if [ -f "$R/run/${proc}.extra_pids" ]; then
  ep=$(cat "$R/run/${proc}.extra_pids")
  out="${out:+$out }$ep"
fi
if [ -n "$out" ]; then
  printf '%s\n' "$out"
  exit 0
fi
exit 1
SH

cat > "$TMP/nodebin/readlink" <<'SH'
#!/bin/sh
set -eu
if [ "$#" -eq 1 ] && [ -f "$1.readlink_override" ]; then
  cat "$1.readlink_override"
  exit 0
fi
if [ -x /usr/bin/readlink ]; then
  exec /usr/bin/readlink "$@"
fi
exec /bin/readlink "$@"
SH

cat > "$TMP/nodebin/cluster-sim-failover-to" <<'SH'
#!/bin/sh
set -eu
new_leader="$1"
term=$(cat "$TEST_TMP/cluster_term")
term=$((term + 1))
printf '%s\n' "$term" > "$TEST_TMP/cluster_term"
printf '%s\n' "$new_leader" > "$TEST_TMP/cluster_leader"
now=$(cat "$TEST_TMP/now")
lease=$((now + 30))
for peer in hs-primary hs-standby-cn hs-standby-intl; do
  PR="$TEST_TMP/nodes/$peer/root"
  prole="follower"
  if [ "$peer" = "$new_leader" ]; then
    prole="leader"
    : > "$PR/state/keel-control.active"
    old_pid=$(cat "$PR/run/keel-control.pid" 2>/dev/null || echo 2000)
    new_pid=$((old_pid + 1))
    printf '%s\n' "$new_pid" > "$PR/run/keel-control.pid"
    if [ -d "$PR/proc/1" ]; then
      rm -rf "$PR/proc/$old_pid" "$PR/proc/$new_pid"
      mkdir -p "$PR/proc/$new_pid/ns" "$PR/proc/$new_pid/fd"
      ln -s "mnt:[4026532500]" "$PR/proc/$new_pid/ns/mnt"
      ln -s "pid:[4026531836]" "$PR/proc/$new_pid/ns/pid"
      ln -s "$PR/usr/local/bin/keel-control" "$PR/proc/$new_pid/exe"
      ln -s "socket:[99123]" "$PR/proc/$new_pid/fd/3"
      printf 'Name:\tkeel-control\nUid:\t0\t0\t0\t0\n' > "$PR/proc/$new_pid/status"
      printf '/usr/local/bin/keel-control\000serve\000--manifest\000%s/etc/keelscale/tailnet.hujson\000--listen\000[::]:443\000' "$PR" > "$PR/proc/$new_pid/cmdline"
    fi
    "$PR/usr/local/bin/keel-control" serve-test-boot "$PR" >/dev/null 2>&1 || true
  else
    rm -f "$PR/state/keel-control.active"
  fi
  cat > "$PR/var/lib/keelscale/ha/agent.state" <<EOF
HA_ROLE=$prole
HA_TERM=$term
HA_VOTED_TERM=$term
HA_VOTED_FOR=$new_leader
HA_LEADER=$new_leader
HA_LEASE_UNTIL=$lease
HA_LAST_HEARTBEAT=$now
HA_QUORUM_LOST_SINCE=0
HA_UNHEALTHY_SINCE=0
HA_LAST_SYNC=$now
HA_LAST_DNS_CHECK=$now
HA_STATE_EPOCH=1
HA_STATE_DIGEST=
EOF
  chmod 0600 "$PR/var/lib/keelscale/ha/agent.state"
done
SH

cat > "$TMP/nodebin/cluster-sim-ha-restart" <<'SH'
#!/bin/sh
set -eu
node="$1"
R="$TEST_TMP/nodes/$node/root"
sh -n "$R/usr/local/bin/keel-control-ha.sh"
: > "$R/state/keel-control-ha.active"
term=$(cat "$TEST_TMP/cluster_term")
leader=$(cat "$TEST_TMP/cluster_leader")
now=$(cat "$TEST_TMP/now")
lease=$((now + 30))
if [ "$node" = "$leader" ]; then
  term=$((term + 1))
  printf '%s\n' "$term" > "$TEST_TMP/cluster_term"
  if "$R/usr/local/bin/keel-control" serve-test-boot "$R" >/dev/null 2>&1; then
    : > "$R/state/keel-control.active"
    old_pid=$(cat "$R/run/keel-control.pid" 2>/dev/null || echo 1000)
    new_pid=$((old_pid + 1))
    printf '%s\n' "$new_pid" > "$R/run/keel-control.pid"
    if [ -d "$R/proc/1" ]; then
      rm -rf "$R/proc/$old_pid" "$R/proc/$new_pid"
      mkdir -p "$R/proc/$new_pid/ns" "$R/proc/$new_pid/fd"
      ln -s "mnt:[4026532500]" "$R/proc/$new_pid/ns/mnt"
      ln -s "pid:[4026531836]" "$R/proc/$new_pid/ns/pid"
      ln -s "$R/usr/local/bin/keel-control" "$R/proc/$new_pid/exe"
      ln -s "socket:[99123]" "$R/proc/$new_pid/fd/3"
      printf 'Name:\tkeel-control\nUid:\t0\t0\t0\t0\n' > "$R/proc/$new_pid/status"
      printf '/usr/local/bin/keel-control\000serve\000--manifest\000%s/etc/keelscale/tailnet.hujson\000--listen\000[::]:443\000' "$R" > "$R/proc/$new_pid/cmdline"
    fi
    unhealthy=0
  else
    rm -f "$R/state/keel-control.active"
    unhealthy="$now"
  fi
  for peer in hs-primary hs-standby-cn hs-standby-intl; do
    [ -f "$TEST_TMP/ssh_down/$peer" ] && continue
    PR="$TEST_TMP/nodes/$peer/root"
    prole="follower"
    punhealthy=0
    if [ "$peer" = "$leader" ]; then
      prole="leader"
      punhealthy="$unhealthy"
    else
      rm -f "$PR/state/keel-control.active"
    fi
    cat > "$PR/var/lib/keelscale/ha/agent.state" <<EOF
HA_ROLE=$prole
HA_TERM=$term
HA_VOTED_TERM=$term
HA_VOTED_FOR=$leader
HA_LEADER=$leader
HA_LEASE_UNTIL=$lease
HA_LAST_HEARTBEAT=$now
HA_QUORUM_LOST_SINCE=0
HA_UNHEALTHY_SINCE=$punhealthy
HA_LAST_SYNC=$now
HA_LAST_DNS_CHECK=$now
HA_STATE_EPOCH=1
HA_STATE_DIGEST=
EOF
    chmod 0600 "$PR/var/lib/keelscale/ha/agent.state"
  done
else
  rm -f "$R/state/keel-control.active"
  cat > "$R/var/lib/keelscale/ha/agent.state" <<EOF
HA_ROLE=follower
HA_TERM=$term
HA_VOTED_TERM=$term
HA_VOTED_FOR=$leader
HA_LEADER=$leader
HA_LEASE_UNTIL=$lease
HA_LAST_HEARTBEAT=$now
HA_QUORUM_LOST_SINCE=0
HA_UNHEALTHY_SINCE=0
HA_LAST_SYNC=$now
HA_LAST_DNS_CHECK=$now
HA_STATE_EPOCH=1
HA_STATE_DIGEST=
EOF
  chmod 0600 "$R/var/lib/keelscale/ha/agent.state"
fi
SH

cat > "$TMP/nodebin/systemctl" <<'SH'
#!/bin/sh
set -eu
R="${KEEL_DEPLOY_CONTROL_NODE_ROOT:?}"
[ "$(cat "$R/.init")" = "systemd" ] || { echo "systemctl called on non-systemd node" >&2; exit 1; }
op="${1:-}"
shift || true
normalize_unit() {
  u="$1"
  printf '%s\n' "${u%.service}"
}
case "$op" in
  daemon-reload)
    printf '%s systemctl daemon-reload\n' "$MOCK_NODE" >> "$TEST_TMP/events.log"
    exit 0
    ;;
  is-active)
    [ "${1:-}" = "--quiet" ] && shift
    u=$(normalize_unit "$1")
    [ -f "$R/state/${u}.active" ]
    ;;
  is-enabled)
    [ "${1:-}" = "--quiet" ] && shift
    u=$(normalize_unit "$1")
    [ -f "$R/state/${u}.enabled" ]
    ;;
  show)
    if [ "${1:-}" = "-p" ] && [ "${2:-}" = "ActiveState" ] && [ -f "$TEST_TMP/fail_systemctl_activestate" ]; then
      exit 1
    fi
    if [ "${1:-}" = "-p" ] && [ "${2:-}" = "MainPID" ]; then
      u=""
      for arg in "$@"; do u="$arg"; done
      u=$(normalize_unit "$u")
      if [ -f "$R/state/${u}.active" ] && [ -f "$R/run/${u}.pid" ]; then
        cat "$R/run/${u}.pid"
      else
        echo "0"
      fi
      exit 0
    fi
    u=""
    for arg in "$@"; do u="$arg"; done
    u=$(normalize_unit "$u")
    if [ -f "$R/state/${u}.active" ]; then
      echo "active"
    else
      echo "inactive"
    fi
    exit 0
    ;;
  enable)
    u=$(normalize_unit "$1")
    : > "$R/state/${u}.enabled"
    ;;
  disable)
    u=$(normalize_unit "$1")
    rm -f "$R/state/${u}.enabled"
    ;;
  stop)
    u=$(normalize_unit "$1")
    printf '%s systemctl stop %s\n' "$MOCK_NODE" "$u" >> "$TEST_TMP/events.log"
    rm -f "$R/state/${u}.active"
    ;;
  start|restart)
    u=$(normalize_unit "$1")
    printf '%s systemctl %s %s\n' "$MOCK_NODE" "$op" "$u" >> "$TEST_TMP/events.log"
    case "$u" in
      keel-control-ha)
        "$TEST_TMP/nodebin/cluster-sim-ha-restart" "$MOCK_NODE"
        ;;
      keel-control)
        # Mirror real keel-control.service ExecStartPre=`keel-control-ha.sh assert-leader-state`!
        if ! "$R/usr/local/bin/keel-control-ha.sh" --env "$R/etc/keelscale/ha.env" assert-leader-state >/dev/null 2>&1; then
          rm -f "$R/state/keel-control.active"
          echo "ExecStartPre assert-leader-state failed on $MOCK_NODE" >&2
          exit 1
        fi
        if "$R/usr/local/bin/keel-control" serve-test-boot "$R" >/dev/null 2>&1; then
          : > "$R/state/keel-control.active"
          old_pid=$(cat "$R/run/keel-control.pid" 2>/dev/null || echo 1000)
          new_pid=$((old_pid + 1))
          printf '%s\n' "$new_pid" > "$R/run/keel-control.pid"
          if [ -d "$R/proc/1" ]; then
            rm -rf "$R/proc/$old_pid" "$R/proc/$new_pid"
            mkdir -p "$R/proc/$new_pid/ns" "$R/proc/$new_pid/fd"
            # Simulate systemd ProtectSystem=strict / PrivateTmp=true: distinct ns/mnt, identical ns/pid!
            ln -s "mnt:[4026532500]" "$R/proc/$new_pid/ns/mnt"
            ln -s "pid:[4026531836]" "$R/proc/$new_pid/ns/pid"
            ln -s "$R/usr/local/bin/keel-control" "$R/proc/$new_pid/exe"
            ln -s "socket:[99123]" "$R/proc/$new_pid/fd/3"
            printf 'Name:\tkeel-control\nUid:\t0\t0\t0\t0\n' > "$R/proc/$new_pid/status"
            printf '/usr/local/bin/keel-control\000serve\000--manifest\000%s/etc/keelscale/tailnet.hujson\000--listen\000[::]:443\000' "$R" > "$R/proc/$new_pid/cmdline"
          fi
        else
          rm -f "$R/state/keel-control.active"
          if [ -f "$TEST_TMP/failover_on_boot_crash" ]; then
            new_ldr=$(cat "$TEST_TMP/failover_on_boot_crash")
            "$TEST_TMP/nodebin/cluster-sim-failover-to" "$new_ldr"
          fi
        fi
        ;;
      *)
        : > "$R/state/${u}.active"
        ;;
    esac
    ;;
  *)
    echo "mock systemctl: unsupported op $op" >&2
    exit 1
    ;;
esac
SH

cat > "$TMP/nodebin/rc-service" <<'SH'
#!/bin/sh
set -eu
R="${KEEL_DEPLOY_CONTROL_NODE_ROOT:?}"
[ "$(cat "$R/.init")" = "openrc" ] || { echo "rc-service called on non-openrc node" >&2; exit 1; }
svc=$(printf '%s' "$1" | sed 's/\.service$//')
op="$2"
case "$op" in
  status)
    if [ "$svc" = "keel-control" ] && [ -f "$TEST_TMP/repromote_on_next_service_check" ] && [ "$MOCK_NODE" = "$(cat "$TEST_TMP/repromote_on_next_service_check")" ]; then
      # Current cmd_status already ran load_state (reading HA_ROLE=follower), so updating agent.state
      # here causes the current ha_status_now to emit role=follower and the NEXT ha_status_now (ST_NOW2)
      # to emit role=leader service=inactive!
      rm -f "$TEST_TMP/repromote_on_next_service_check"
      term=$(cat "$TEST_TMP/cluster_term"); term=$((term + 1))
      printf '%s\n' "$term" > "$TEST_TMP/cluster_term"
      printf '%s\n' "$MOCK_NODE" > "$TEST_TMP/cluster_leader"
      now=$(cat "$TEST_TMP/now"); lease=$((now + 30))
      for peer in hs-primary hs-standby-cn hs-standby-intl; do
        PR="$TEST_TMP/nodes/$peer/root"
        prole="follower"
        [ "$peer" = "$MOCK_NODE" ] && prole="leader"
        rm -f "$PR/state/keel-control.active"
        cat > "$PR/var/lib/keelscale/ha/agent.state" <<EOF_REPROM
HA_ROLE=$prole
HA_TERM=$term
HA_VOTED_TERM=$term
HA_VOTED_FOR=$MOCK_NODE
HA_LEADER=$MOCK_NODE
HA_LEASE_UNTIL=$lease
HA_LAST_HEARTBEAT=$now
HA_QUORUM_LOST_SINCE=0
HA_UNHEALTHY_SINCE=0
HA_LAST_SYNC=$now
HA_LAST_DNS_CHECK=$now
HA_STATE_EPOCH=1
HA_STATE_DIGEST=
EOF_REPROM
        chmod 0600 "$PR/var/lib/keelscale/ha/agent.state"
      done
    fi
    [ -f "$R/state/${svc}.active" ]
    ;;
  stop|zap)
    printf '%s rc-service %s %s\n' "$MOCK_NODE" "$svc" "$op" >> "$TEST_TMP/events.log"
    rm -f "$R/state/${svc}.active"
    ;;
  start|restart)
    printf '%s rc-service %s %s\n' "$MOCK_NODE" "$svc" "$op" >> "$TEST_TMP/events.log"
    case "$svc" in
      keel-control-ha)
        "$TEST_TMP/nodebin/cluster-sim-ha-restart" "$MOCK_NODE"
        ;;
      keel-control)
        # Mirror real keel-control.openrc start_pre=`keel-control-ha.sh assert-leader-state`!
        if [ -f "$TEST_TMP/double_flap_once_on_node" ] && [ "$MOCK_NODE" = "$(cat "$TEST_TMP/double_flap_once_on_node")" ]; then
          rm -f "$TEST_TMP/double_flap_once_on_node"
          # Demote to follower WITHOUT restarting on $MOCK_NODE yet (leaving running_ver=0.9.7-doubleflap
          # and service=inactive), and arm asynchronous re-promotion after rollback observes R_ROLE=follower!
          "$TEST_TMP/nodebin/cluster-sim-failover-to" "hs-primary"
          printf '%s\n' "$MOCK_NODE" > "$TEST_TMP/repromote_on_next_service_check"
          echo "simulated transient start_pre demotion during double-flap on $MOCK_NODE" >&2
          exit 1
        fi
        if ! "$R/usr/local/bin/keel-control-ha.sh" --env "$R/etc/keelscale/ha.env" assert-leader-state >/dev/null 2>&1; then
          rm -f "$R/state/keel-control.active"
          echo "start_pre assert-leader-state failed on $MOCK_NODE" >&2
          exit 1
        fi
        if "$R/usr/local/bin/keel-control" serve-test-boot "$R" >/dev/null 2>&1; then
          : > "$R/state/keel-control.active"
          old_pid=$(cat "$R/run/keel-control.pid" 2>/dev/null || echo 1000)
          new_pid=$((old_pid + 1))
          printf '%s\n' "$new_pid" > "$R/run/keel-control.pid"
          if [ -d "$R/proc/1" ]; then
            rm -rf "$R/proc/$old_pid" "$R/proc/$new_pid"
            mkdir -p "$R/proc/$new_pid/ns" "$R/proc/$new_pid/fd"
            # Simulate systemd ProtectSystem=strict / PrivateTmp=true: distinct ns/mnt, identical ns/pid!
            ln -s "mnt:[4026532500]" "$R/proc/$new_pid/ns/mnt"
            ln -s "pid:[4026531836]" "$R/proc/$new_pid/ns/pid"
            ln -s "$R/usr/local/bin/keel-control" "$R/proc/$new_pid/exe"
            ln -s "socket:[99123]" "$R/proc/$new_pid/fd/3"
            printf 'Name:\tkeel-control\nUid:\t0\t0\t0\t0\n' > "$R/proc/$new_pid/status"
            printf '/usr/local/bin/keel-control\000serve\000--manifest\000%s/etc/keelscale/tailnet.hujson\000--listen\000[::]:443\000' "$R" > "$R/proc/$new_pid/cmdline"
          fi
        else
          rm -f "$R/state/keel-control.active"
        fi
        ;;
      *)
        : > "$R/state/${svc}.active"
        ;;
    esac
    ;;
  *)
    echo "mock rc-service: unsupported op $op" >&2
    exit 1
    ;;
esac
SH

cat > "$TMP/nodebin/rc-update" <<'SH'
#!/bin/sh
set -eu
R="${KEEL_DEPLOY_CONTROL_NODE_ROOT:?}"
[ "$(cat "$R/.init")" = "openrc" ] || exit 1
op="$1"
case "$op" in
  show)
    for f in "$R"/state/*.enabled; do
      [ -e "$f" ] || continue
      b=$(basename "$f" .enabled)
      printf ' %s | default\n' "$b"
    done
    ;;
  add)
    : > "$R/state/$2.enabled"
    ;;
  del)
    rm -f "$R/state/$2.enabled"
    ;;
esac
SH

chmod 0755 "$TMP/nodebin/sudo" "$TMP/nodebin/uname" "$TMP/nodebin/sha256sum" \
  "$TMP/nodebin/chown" "$TMP/nodebin/pidof" "$TMP/nodebin/pgrep" "$TMP/nodebin/readlink" \
  "$TMP/nodebin/cluster-sim-failover-to" "$TMP/nodebin/cluster-sim-ha-restart" \
  "$TMP/nodebin/systemctl" "$TMP/nodebin/rc-service" "$TMP/nodebin/rc-update"

# Populate trusted known_hosts & fleet.env
printf 'hs-primary ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB\n' > "$TMP/known_hosts"
chmod 0600 "$TMP/known_hosts"

cat > "$TMP/fleet.env" <<EOF
FLEET_CONFIGURED=1
FLEET_SSH_KNOWN_HOSTS=$TMP/known_hosts
HS_DOMAIN=hs.example.test
HS_ZONE_NAME=example.test
HS_PRIMARY_HOST=hs-primary
HS_PRIMARY_IP=198.51.100.10
HS_STANDBY_CN_HOST=hs-standby-cn
HS_STANDBY_CN_IP=198.51.100.11
HS_STANDBY_INTL_HOST=hs-standby-intl
HS_STANDBY_INTL_IP=203.0.113.10
HS_SUDO_HOSTS="hs-primary hs-standby-cn"
HS_SYSTEMD_HOSTS="hs-standby-intl"
FLEET_CANARY_NODES="hs-standby-cn"
FLEET_VPS_NODES="hs-standby-intl"
FLEET_ROUTER_NODES=""
FLEET_X86_OPENRC_SUDO_NODES="hs-standby-cn"
FLEET_X86_SYSTEMD_NODES="hs-standby-intl"
FLEET_ARM_SYSTEMD_NODES=""
FLEET_ARM_PROCD_NODES=""
EOF
chmod 0600 "$TMP/fleet.env"

printf '1000\n' > "$TMP/now"
printf '34\n' > "$TMP/cluster_term"
printf 'hs-standby-intl\n' > "$TMP/cluster_leader"
: > "$TMP/events.log"
: > "$TMP/sudo.log"

make_fake_kc_bin "$TMP/kc-v0.9.5" "0.9.5"
OLD_KC_SHA=$(local_sha256 "$TMP/kc-v0.9.5")

CUSTOM_SYSTEMD_CTRL_UNIT='[Unit]
Description=Custom production TLS listener for keel-control
[Service]
ExecStart=/usr/local/bin/keel-control serve --manifest /etc/keelscale/tailnet.hujson --listen [::]:443 --cert-path /etc/keelscale/certs/live.crt --key-path /etc/keelscale/certs/live.key
'

reset_cluster_state() {
  rm -rf "$TMP/ssh_down"/* "$TMP/failover_on_boot_crash" "$TMP/disable_pidof" \
    "$TMP/double_flap_once_on_node" "$TMP/repromote_on_next_service_check" "$TMP/repromote_seen_once" \
    "$TMP/fail_systemctl_activestate" "$TMP/force_fixed_leader_pid"
  printf '34\n' > "$TMP/cluster_term"
  printf 'hs-standby-intl\n' > "$TMP/cluster_leader"
  for node in hs-primary hs-standby-cn hs-standby-intl; do
    R="$TMP/nodes/$node/root"
    rm -rf "$R"
    mkdir -p "$R/usr/local/bin" "$R/etc/keelscale" "$R/etc/init.d" "$R/etc/conf.d" \
      "$R/etc/systemd/system" "$R/var/lib/keelscale/ha" "$R/var/lib/keelscale/custom" "$R/var/run" "$R/run" "$R/state"
    chmod 0700 "$TMP/nodes" "$TMP/nodes/$node" "$R" "$R/etc/keelscale" "$R/var/lib/keelscale/ha" "$R/var/lib/keelscale/custom"
    printf 'x86_64\n' > "$R/.arch"
    mkdir -p "$R/proc/1/ns" "$R/proc/net"
    ln -s "mnt:[4026531840]" "$R/proc/1/ns/mnt"
    ln -s "pid:[4026531836]" "$R/proc/1/ns/pid"
    cat > "$R/proc/net/tcp6" <<'EOF_TCP6'
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 99123 1 0000000000000000 100 0 0 10 0
EOF_TCP6
    if [ "$node" = "hs-standby-intl" ]; then
      printf 'systemd\n' > "$R/.init"
      mgr="systemd"
      role="leader"
      : > "$R/state/keel-control.active"
      : > "$R/state/keel-control.enabled"
      printf '4242\n' > "$R/run/keel-control.pid"
      printf '0.9.5\n' > "$R/run/keel-control.running_ver"
      mkdir -p "$R/proc/4242/ns" "$R/proc/4242/fd"
      # Hardened systemd unit runs in private CLONE_NEWNS (ns/mnt != pid 1), same ns/pid:
      ln -s "mnt:[4026532500]" "$R/proc/4242/ns/mnt"
      ln -s "pid:[4026531836]" "$R/proc/4242/ns/pid"
      ln -s "$R/usr/local/bin/keel-control" "$R/proc/4242/exe"
      ln -s "socket:[99123]" "$R/proc/4242/fd/3"
      printf 'Name:\tkeel-control\nUid:\t0\t0\t0\t0\n' > "$R/proc/4242/status"
      printf '/usr/local/bin/keel-control\000serve\000--manifest\000%s/etc/keelscale/tailnet.hujson\000--listen\000[::]:443\000' "$R" > "$R/proc/4242/cmdline"
      printf '%s' "$CUSTOM_SYSTEMD_CTRL_UNIT" > "$R/etc/systemd/system/keel-control.service"
      cp -f "$ROOT/scripts/init/keel-control-ha.service" "$R/etc/systemd/system/keel-control-ha.service"
    else
      printf 'openrc\n' > "$R/.init"
      mgr="openrc"
      role="follower"
      rm -f "$R/state/keel-control.active"
      printf '2000\n' > "$R/run/keel-control.pid"
      printf 'keel_control_listen="[::]:443"\n' > "$R/etc/conf.d/keel-control"
      printf '# old openrc ctrl\n' > "$R/etc/init.d/keel-control"
      cp -f "$ROOT/scripts/init/keel-control-ha.openrc" "$R/etc/init.d/keel-control-ha"
      chmod 0755 "$R/etc/init.d/keel-control" "$R/etc/init.d/keel-control-ha"
    fi
    : > "$R/state/keel-control-ha.active"
    : > "$R/state/keel-control-ha.enabled"
    cp -f "$TMP/kc-v0.9.5" "$R/usr/local/bin/keel-control"
    cp -f "$TMP/repo/scripts/keel-control-ha.sh" "$R/usr/local/bin/keel-control-ha.sh"
    printf '#!/bin/sh\necho old-backup\n' > "$R/usr/local/bin/keel-control-backup"
    chmod 0755 "$R/usr/local/bin/keel-control" "$R/usr/local/bin/keel-control-ha.sh" "$R/usr/local/bin/keel-control-backup"
    printf '{"domain":"ts.example.test"}\n' > "$R/etc/keelscale/tailnet.hujson"
    printf 'privkey:%064d\n' 0 > "$R/var/lib/keelscale/control-noise.key"
    chmod 0600 "$R/etc/keelscale/tailnet.hujson" "$R/var/lib/keelscale/control-noise.key"
    if [ "$node" = "hs-primary" ]; then
      # Static-only / fresh follower: NO custom state file on disk yet, AND place a corrupt file at the
      # unrelated default <noise-key-stem>-state.json path to prove `--state-file` is always passed!
      st_cfg="$R/var/lib/keelscale/custom/absent-state.json"
      printf 'CORRUPT_UNRELATED_DEFAULT_STATE\n' > "$R/var/lib/keelscale/control-state.json"
      chmod 0600 "$R/var/lib/keelscale/control-state.json"
    else
      # Custom KEEL_HA_CONTROL_STATE_FILE path outside default <noise-key-stem>-state.json!
      st_cfg="$R/var/lib/keelscale/custom/dynamic.state.json"
      printf '{"version":1}\n' > "$st_cfg"
      chmod 0600 "$st_cfg"
    fi
    _tab_ch=$(printf '\t')
    cat > "$R/etc/keelscale/ha.env" <<EOF
KEEL_FLEET_ENV=$TMP/fleet.env
KEEL_HA_NODE=$node
KEEL_HA_STATE_DIR=$R/var/lib/keelscale/ha
export KEEL_HA_MANIFEST="$R/etc/keelscale/tailnet.hujson" # inline comment test
KEEL_HA_NOISE_KEY='$R/var/lib/keelscale/control-noise.key'
KEEL_HA_CONTROL_STATE_FILE=${st_cfg}${_tab_ch}# tab comment #2
KEEL_HA_SERVICE_MANAGER=$mgr
KEEL_HA_FAKE_NOW_FILE=$TMP/now
KEEL_HA_REMOTE_SCRIPT=$R/usr/local/bin/keel-control-ha.sh
EOF
    chmod 0600 "$R/etc/keelscale/ha.env"
    cat > "$R/var/lib/keelscale/ha/agent.state" <<EOF
HA_ROLE=$role
HA_TERM=34
HA_VOTED_TERM=34
HA_VOTED_FOR=hs-standby-intl
HA_LEADER=hs-standby-intl
HA_LEASE_UNTIL=1030
HA_LAST_HEARTBEAT=1000
HA_QUORUM_LOST_SINCE=0
HA_UNHEALTHY_SINCE=0
HA_LAST_SYNC=1000
HA_LAST_DNS_CHECK=1000
HA_STATE_EPOCH=1
HA_STATE_DIGEST=
EOF
    chmod 0600 "$R/var/lib/keelscale/ha/agent.state"
  done
}

reset_cluster_state
CUSTOM_UNIT_SHA=$(local_sha256 "$TMP/nodes/hs-standby-intl/root/etc/systemd/system/keel-control.service")
make_fake_kc_bin "$TMP/repo/target/x86_64-unknown-linux-musl/release/keel-control" "0.9.6"
NEW_KC_SHA=$(local_sha256 "$TMP/repo/target/x86_64-unknown-linux-musl/release/keel-control")

run_deploy() {
  TEST_TMP="$TMP" \
  KEEL_FLEET_ENV="$TMP/fleet.env" \
  KEEL_DEPLOY_CONTROL_TEST_ROOTS=1 \
  KEEL_DEPLOY_CONTROL_NODE_TIMEOUT_SECS=4 \
  KEEL_DEPLOY_CONTROL_QUORUM_TIMEOUT_SECS=5 \
  KEEL_DEPLOY_CONTROL_ROLLBACK_TIMEOUT_SECS=6 \
  PATH="$TMP/localbin:$PATH" \
  "$SH_BIN" "$TMP/repo/scripts/deploy-fleet.sh" --no-build --skip-smoke "$@"
}

run_deploy_fast_fail() {
  TEST_TMP="$TMP" \
  KEEL_FLEET_ENV="$TMP/fleet.env" \
  KEEL_DEPLOY_CONTROL_TEST_ROOTS=1 \
  KEEL_DEPLOY_CONTROL_NODE_TIMEOUT_SECS=2 \
  KEEL_DEPLOY_CONTROL_QUORUM_TIMEOUT_SECS=2 \
  KEEL_DEPLOY_CONTROL_ROLLBACK_TIMEOUT_SECS=2 \
  PATH="$TMP/localbin:$PATH" \
  "$SH_BIN" "$TMP/repo/scripts/deploy-fleet.sh" --no-build --skip-smoke "$@"
}
ERR_FLAG=$(run_deploy --stage routers --with-control --dry-run 2>&1 || true)
case "$ERR_FLAG" in
  *"--with-control is only valid with --stage all"*) ;;
  *) fail "expected --with-control stage guard error, got: $ERR_FLAG" ;;
esac
if run_deploy --stage control --nodes hs-primary --dry-run >/dev/null 2>&1; then
  fail "partial --nodes subset on control stage without --force must be rejected"
fi
ok "flag and partial-subset guards fail closed"

# 2. --stage control --dry-run AND --stage all --with-control --dry-run order followers -> leader without mutation.
: > "$TMP/events.log"
: > "$TMP/sudo.log"
DRY_OUT=$(run_deploy --stage control --dry-run) || fail "--stage control --dry-run failed"
printf '%s\n' "$DRY_OUT" | grep -q "WOULD-UPDATE" || fail "dry-run did not report WOULD-UPDATE: $DRY_OUT"
LEADER_LINE=$(printf '%s\n' "$DRY_OUT" | awk '/\[control\]/{n++; if ($0 ~ /hs-standby-intl/) print n}')
[ "$LEADER_LINE" = "3" ] || fail "expected active leader hs-standby-intl to be ordered 3rd (last), got '$LEADER_LINE': $DRY_OUT"
[ ! -s "$TMP/events.log" ] || fail "dry-run should not trigger any service events"
grep -q '^hs-primary sudo$' "$TMP/sudo.log" || fail "hs-primary should use sudo -n"
grep -q '^hs-standby-cn sudo$' "$TMP/sudo.log" || fail "hs-standby-cn should use sudo -n"
if grep -q '^hs-standby-intl sudo$' "$TMP/sudo.log"; then
  fail "hs-standby-intl (root systemd) should not use sudo"
fi
WITH_CTRL_DRY=$(run_deploy --stage all --with-control --dry-run) || fail "--stage all --with-control --dry-run failed"
STAGE_SEQ=$(printf '%s\n' "$WITH_CTRL_DRY" | awk '/=== Stage:/{printf "%s ", $4}')
case "$STAGE_SEQ" in
  "control canary vps "*) ;;
  *) fail "expected control stage before canary/vps under --with-control, got '$STAGE_SEQ'" ;;
esac
ok "--stage control and --with-control dry-run order stages and followers -> leader accurately"

# 3. Pre-flight check failure on the 3rd node (leader) aborts before touching ANY node or service.
make_fake_kc_bin "$TMP/repo/target/x86_64-unknown-linux-musl/release/keel-control" "0.9.6-badcheck" "hs-standby-intl" ""
: > "$TMP/events.log"
if run_deploy --stage control >/dev/null 2>&1; then
  fail "expected pre-flight manifest check failure on hs-standby-intl to abort deployment"
fi
[ ! -s "$TMP/events.log" ] || fail "pre-flight failure must not restart any service: $(cat "$TMP/events.log")"
  for node in hs-primary hs-standby-cn hs-standby-intl; do
    [ "$(local_sha256 "$TMP/nodes/$node/root/usr/local/bin/keel-control")" = "$OLD_KC_SHA" ] \
      || fail "pre-flight failure mutated live keel-control on $node"
    set -- "$TMP/nodes/$node/root/usr/local/bin"/.keel-control-deploy*
    [ ! -e "$1" ] || fail "pre-flight failure left staging dir on $node: $1"
  done
ok "pre-flight manifest check failure aborts cleanly before any swap or restart"

# 4. Split-brain pre-flight guard refused even under --force AND even with --exclude <rogue-leader> --force!
make_fake_kc_bin "$TMP/repo/target/x86_64-unknown-linux-musl/release/keel-control" "0.9.6"
sed 's/^HA_ROLE=follower$/HA_ROLE=leader/' "$TMP/nodes/hs-primary/root/var/lib/keelscale/ha/agent.state" > "$TMP/agent.sb"
mv -f "$TMP/agent.sb" "$TMP/nodes/hs-primary/root/var/lib/keelscale/ha/agent.state"
chmod 0600 "$TMP/nodes/hs-primary/root/var/lib/keelscale/ha/agent.state"
if run_deploy --stage control --force >/dev/null 2>&1; then
  fail "split-brain cluster must be refused even with --force"
fi
if run_deploy --stage control --exclude hs-primary --force >/dev/null 2>&1; then
  fail "split-brain cluster must be refused even when rogue leader is in --exclude --force"
fi
reset_cluster_state
ok "split-brain pre-flight guard refuses deployment even under --force and --exclude --force"

# 5. Full rolling upgrade (`ha_changed=0`, static/absent state file on hs-primary, custom state file on leader,
#    and `pidof` absent -> `pgrep` fallback): followers -> leader, fast leader restart, preserves custom systemd unit.
make_fake_kc_bin "$TMP/repo/target/x86_64-unknown-linux-musl/release/keel-control" "0.9.6"
: > "$TMP/disable_pidof"
: > "$TMP/events.log"
UP_OUT=$(run_deploy --stage control) || fail "rolling --stage control upgrade failed"
rm -f "$TMP/disable_pidof"
UP_LEADER_LINE=$(printf '%s\n' "$UP_OUT" | awk '/UPDATING/{n++; if ($0 ~ /hs-standby-intl/) print n}')
[ "$UP_LEADER_LINE" = "3" ] || fail "expected active leader hs-standby-intl to update 3rd, got '$UP_LEADER_LINE': $UP_OUT"
for node in hs-primary hs-standby-cn hs-standby-intl; do
  R="$TMP/nodes/$node/root"
  [ "$(local_sha256 "$R/usr/local/bin/keel-control")" = "$NEW_KC_SHA" ] || fail "$node keel-control SHA mismatch"
  [ "$(local_sha256 "$R/usr/local/bin/keel-control-backup")" = "$(local_sha256 "$TMP/repo/scripts/keel-control-backup.sh")" ] \
    || fail "$node keel-control-backup SHA mismatch"
  set -- "$R/usr/local/bin"/.keel-control-deploy*
  [ ! -e "$1" ] || fail "$node left staging dir: $1"
  [ ! -e "$R/var/run/keel-control-rollback" ] || fail "$node left rollback dir"
  [ ! -e "$R/usr/local/bin/keel-control.prev" ] || fail "$node left keel-control.prev"
done
[ "$(cat "$TMP/nodes/hs-standby-intl/root/run/keel-control.running_ver")" = "0.9.6" ] \
  || fail "leader hs-standby-intl running version was not updated to 0.9.6"
[ "$(local_sha256 "$TMP/nodes/hs-standby-intl/root/etc/systemd/system/keel-control.service")" = "$CUSTOM_UNIT_SHA" ] \
  || fail "systemd host-customized keel-control.service was overwritten!"
[ "$(local_sha256 "$TMP/nodes/hs-primary/root/etc/init.d/keel-control")" = "$(local_sha256 "$TMP/repo/scripts/init/keel-control.openrc")" ] \
  || fail "OpenRC /etc/init.d/keel-control was not updated"
grep -q 'keel_control_listen="\[::\]:443"' "$TMP/nodes/hs-primary/root/etc/conf.d/keel-control" \
  || fail "OpenRC /etc/conf.d/keel-control was altered"
grep -q '^hs-standby-intl systemctl restart keel-control$' "$TMP/events.log" \
  || fail "expected fast in-place keel-control restart on leader when ha script unchanged: $(cat "$TMP/events.log")"
if grep -q 'keel-control-ha' "$TMP/events.log"; then
  fail "keel-control-ha should not restart on any node when HA script & unit are unchanged: $(cat "$TMP/events.log")"
fi
ok "rolling upgrade handles absent/custom state files, pgrep fallback, and fast leader restart"

# 6. Idempotency: immediate re-run is WOULD-SKIP / UP-TO-DATE with zero service restarts.
: > "$TMP/events.log"
SKIP_DRY=$(run_deploy --stage control --dry-run) || fail "idempotent dry-run failed"
[ "$(printf '%s\n' "$SKIP_DRY" | grep -c 'WOULD-SKIP')" -eq 3 ] || fail "expected 3 WOULD-SKIP lines: $SKIP_DRY"
SKIP_REAL=$(run_deploy --stage control) || fail "idempotent deploy failed"
[ "$(printf '%s\n' "$SKIP_REAL" | grep -c 'UP-TO-DATE')" -eq 3 ] || fail "expected 3 UP-TO-DATE lines: $SKIP_REAL"
[ ! -s "$TMP/events.log" ] || fail "idempotent run restarted services: $(cat "$TMP/events.log")"
ok "idempotent re-run skips all 3 up-to-date control nodes with zero restarts"

# 7. HA supervisor script change (`ha_changed=1`): restarts keel-control-ha strictly in followers -> leader order.
printf '\n# benign comment update for ha_changed=1 test\n' >> "$TMP/repo/scripts/keel-control-ha.sh"
NEW_HA_SHA=$(local_sha256 "$TMP/repo/scripts/keel-control-ha.sh")
: > "$TMP/events.log"
run_deploy --stage control >/dev/null || fail "supervisor ha_changed=1 upgrade failed"
for node in hs-primary hs-standby-cn hs-standby-intl; do
  [ "$(local_sha256 "$TMP/nodes/$node/root/usr/local/bin/keel-control-ha.sh")" = "$NEW_HA_SHA" ] \
    || fail "$node keel-control-ha.sh not updated"
done
LAST_HA_EVENT=$(grep 'keel-control-ha' "$TMP/events.log" | tail -n 1)
[ "$LAST_HA_EVENT" = "hs-standby-intl systemctl restart keel-control-ha" ] \
  || fail "expected leader hs-standby-intl HA restart to be strictly last, got: $(cat "$TMP/events.log")"
[ "$(cat "$TMP/cluster_term")" = "35" ] || fail "expected HA term bump to 35 after leader HA restart"
ok "HA supervisor script update restarts keel-control-ha in followers -> leader order and converges quorum"

# 8. Degraded 2/3 cluster recovery under --force (`hs-primary` SSH down):
#    - Refused without --force (dry-run reports BLOCKED)
#    - Succeeds with `--exclude hs-primary --force` AND `--nodes hs-standby-cn,hs-standby-intl --force`!
: > "$TMP/ssh_down/hs-primary"
BLOCKED_DRY=$(run_deploy --stage control --dry-run) || fail "degraded dry-run exited non-zero"
printf '%s\n' "$BLOCKED_DRY" | grep -q "BLOCKED" || fail "degraded dry-run should report BLOCKED: $BLOCKED_DRY"
if run_deploy --stage control >/dev/null 2>&1; then
  fail "degraded 2/3 cluster without --force must fail closed"
fi
make_fake_kc_bin "$TMP/repo/target/x86_64-unknown-linux-musl/release/keel-control" "0.9.6-p1"
P1_SHA=$(local_sha256 "$TMP/repo/target/x86_64-unknown-linux-musl/release/keel-control")
run_deploy --stage control --exclude hs-primary --force >/dev/null || fail "--exclude hs-primary --force failed on 2/3 quorum"
[ "$(local_sha256 "$TMP/nodes/hs-standby-cn/root/usr/local/bin/keel-control")" = "$P1_SHA" ] || fail "hs-standby-cn not updated under --exclude --force"
[ "$(local_sha256 "$TMP/nodes/hs-standby-intl/root/usr/local/bin/keel-control")" = "$P1_SHA" ] || fail "hs-standby-intl not updated under --exclude --force"
make_fake_kc_bin "$TMP/repo/target/x86_64-unknown-linux-musl/release/keel-control" "0.9.6-p2"
P2_SHA=$(local_sha256 "$TMP/repo/target/x86_64-unknown-linux-musl/release/keel-control")
run_deploy --stage control --nodes hs-standby-cn,hs-standby-intl --force >/dev/null || fail "--nodes subset --force with unreachable 3rd peer failed"
[ "$(local_sha256 "$TMP/nodes/hs-standby-intl/root/usr/local/bin/keel-control")" = "$P2_SHA" ] || fail "hs-standby-intl not updated under --nodes --force"
rm -f "$TMP/ssh_down/hs-primary"
# Simulate hs-primary rejoining the network and receiving the leader's current-term heartbeat, then re-converge all 3 nodes to 0.9.6.
TEST_TMP="$TMP" "$TMP/nodebin/cluster-sim-ha-restart" hs-primary
make_fake_kc_bin "$TMP/repo/target/x86_64-unknown-linux-musl/release/keel-control" "0.9.6"
run_deploy --stage control >/dev/null || fail "re-convergence to 0.9.6 failed"

# 8b. Excluding the healthy reachable active leader (`--exclude hs-standby-intl --force`) updates followers cleanly while verifying 3/3 quorum.
make_fake_kc_bin "$TMP/repo/target/x86_64-unknown-linux-musl/release/keel-control" "0.9.6-fonly"
FONLY_SHA=$(local_sha256 "$TMP/repo/target/x86_64-unknown-linux-musl/release/keel-control")
run_deploy --stage control --exclude hs-standby-intl --force >/dev/null || fail "--exclude <healthy-leader> --force failed"
[ "$(local_sha256 "$TMP/nodes/hs-primary/root/usr/local/bin/keel-control")" = "$FONLY_SHA" ] || fail "hs-primary not updated under --exclude leader --force"
[ "$(local_sha256 "$TMP/nodes/hs-standby-cn/root/usr/local/bin/keel-control")" = "$FONLY_SHA" ] || fail "hs-standby-cn not updated under --exclude leader --force"
[ "$(local_sha256 "$TMP/nodes/hs-standby-intl/root/usr/local/bin/keel-control")" = "$NEW_KC_SHA" ] || fail "excluded leader hs-standby-intl was mutated!"
make_fake_kc_bin "$TMP/repo/target/x86_64-unknown-linux-musl/release/keel-control" "0.9.6"
run_deploy --stage control >/dev/null || fail "re-convergence after 8b failed"
ok "degraded 2/3 cluster and --exclude <healthy-leader> --force work cleanly"

# 9. Role-transition cluster-atomic rollback:
#    Leader `hs-standby-intl` crashes on boot of `0.9.7-brokenboot`, triggering HA failover to `hs-standby-cn`
#    (which was already swapped to `0.9.7-brokenboot` in Phase 2 while `hs-standby-intl` demotes to follower where
#    `assert-leader-state` rejects `keel-control` startup!).
#    Rollback must:
#      - restore `0.9.6` on all 3 nodes without failing `assert-leader-state` on demoted `hs-standby-intl`,
#      - restart `keel-control` on promoted leader `hs-standby-cn` so it runs `0.9.6` in memory (not `0.9.7-brokenboot`!),
#      - verify 3-node quorum and leave zero `.prev` or rollback residue!
printf 'hs-standby-cn\n' > "$TMP/failover_on_boot_crash"
make_fake_kc_bin "$TMP/repo/target/x86_64-unknown-linux-musl/release/keel-control" "0.9.7-brokenboot" "" "hs-standby-intl"
if run_deploy --stage control >/dev/null 2>&1; then
  fail "expected leader post-swap boot failure to fail deployment"
fi
rm -f "$TMP/failover_on_boot_crash"
for node in hs-primary hs-standby-cn hs-standby-intl; do
  R="$TMP/nodes/$node/root"
  [ "$(local_sha256 "$R/usr/local/bin/keel-control")" = "$NEW_KC_SHA" ] \
    || fail "role-transition rollback did not restore 0.9.6 keel-control on $node"
  [ ! -e "$R/var/run/keel-control-rollback" ] \
    || fail "role-transition rollback left /var/run/keel-control-rollback on $node"
  [ ! -e "$R/usr/local/bin/keel-control.prev" ] \
    || fail "role-transition rollback left keel-control.prev on $node"
done
[ -f "$TMP/nodes/hs-standby-cn/root/state/keel-control.active" ] \
  || fail "promoted leader hs-standby-cn should remain active after rollback"
[ "$(cat "$TMP/nodes/hs-standby-cn/root/run/keel-control.running_ver")" = "0.9.6" ] \
  || fail "promoted leader hs-standby-cn was left running broken in-memory version: $(cat "$TMP/nodes/hs-standby-cn/root/run/keel-control.running_ver")"
[ ! -f "$TMP/nodes/hs-standby-intl/root/state/keel-control.active" ] \
  || fail "demoted ex-leader hs-standby-intl must remain inactive follower after rollback"
ok "role-transition cluster-atomic rollback handles demoted ex-leader and restarts promoted leader cleanly"

# 10. Stale rollback dir (`exit 75`) on 3rd node (promoted leader `hs-standby-cn`) rolls back both earlier followers while preserving foreign rollback dir.
mkdir -m 0700 "$TMP/nodes/hs-standby-cn/root/var/run/keel-control-rollback"
printf 'foreign-owner\n' > "$TMP/nodes/hs-standby-cn/root/var/run/keel-control-rollback/owner"
make_fake_kc_bin "$TMP/repo/target/x86_64-unknown-linux-musl/release/keel-control" "0.9.7-exit75"
if run_deploy --stage control >/dev/null 2>&1; then
  fail "expected stale rollback dir on hs-standby-cn to abort with exit 75"
fi
[ "$(local_sha256 "$TMP/nodes/hs-primary/root/usr/local/bin/keel-control")" = "$NEW_KC_SHA" ] \
  || fail "exit-75 on node 3 did not roll back already-swapped follower 1 (hs-primary)"
[ "$(local_sha256 "$TMP/nodes/hs-standby-intl/root/usr/local/bin/keel-control")" = "$NEW_KC_SHA" ] \
  || fail "exit-75 on node 3 did not roll back already-swapped follower 2 (hs-standby-intl)"
[ "$(cat "$TMP/nodes/hs-standby-cn/root/var/run/keel-control-rollback/owner")" = "foreign-owner" ] \
  || fail "exit-75 altered foreign rollback dir on hs-standby-cn"
rm -rf "$TMP/nodes/hs-standby-cn/root/var/run/keel-control-rollback"
ok "exit-75 stale rollback guard rolls back all earlier nodes and preserves foreign rollback dir"

# 11. Hardened FLEET_SSH_KNOWN_HOSTS file mode & ha.env parser edge cases (`KEY= # comment` reset + `"/path"#suffix` rejection).
chmod 0664 "$TMP/known_hosts"
if run_deploy --stage control --dry-run >/dev/null 2>&1; then
  fail "group-writable FLEET_SSH_KNOWN_HOSTS (0664) must be rejected fail-closed"
fi
chmod 0600 "$TMP/known_hosts"

reset_cluster_state
make_fake_kc_bin "$TMP/repo/target/x86_64-unknown-linux-musl/release/keel-control" "0.9.6"
# Valid `KEY= # comment` empty reset on hs-primary (with valid default fallback state file):
printf '{"version":1}\n' > "$TMP/nodes/hs-primary/root/var/lib/keelscale/control-state.json"
chmod 0600 "$TMP/nodes/hs-primary/root/var/lib/keelscale/control-state.json"
sed 's|^KEEL_HA_CONTROL_STATE_FILE=.*$|KEEL_HA_CONTROL_STATE_FILE= # empty reset comment|' \
  "$TMP/nodes/hs-primary/root/etc/keelscale/ha.env" > "$TMP/ha.env.empty"
mv -f "$TMP/ha.env.empty" "$TMP/nodes/hs-primary/root/etc/keelscale/ha.env"
chmod 0600 "$TMP/nodes/hs-primary/root/etc/keelscale/ha.env"
run_deploy --stage control --dry-run >/dev/null || fail "KEY= # comment empty reset in ha.env should succeed"

# Invalid `"/path"#suffix` (no whitespace before `#` after closing quote) must fail closed:
sed 's|^export KEEL_HA_MANIFEST=.*$|export KEEL_HA_MANIFEST="'"$TMP"'/nodes/hs-primary/root/etc/keelscale/tailnet.hujson"#tight|' \
  "$TMP/nodes/hs-primary/root/etc/keelscale/ha.env" > "$TMP/ha.env.tight"
mv -f "$TMP/ha.env.tight" "$TMP/nodes/hs-primary/root/etc/keelscale/ha.env"
chmod 0600 "$TMP/nodes/hs-primary/root/etc/keelscale/ha.env"
if run_deploy --stage control >/dev/null 2>&1; then
  fail "quoted ha.env value with adjacent #suffix without whitespace must be rejected"
fi
reset_cluster_state
ok "FLEET_SSH_KNOWN_HOSTS file permissions and ha.env comment/quote edge cases enforced"

# 12. Remote integrity failure (non-255 probe exit, e.g. permissive 0644 ha.env) on an `--exclude <host> --force` peer
#     MUST fail closed instead of being silently downgraded to `__ssh_fail__`.
chmod 0644 "$TMP/nodes/hs-primary/root/etc/keelscale/ha.env"
if run_deploy --stage control --exclude hs-primary --force >/dev/null 2>&1; then
  fail "permissive 0644 ha.env on reachable excluded HA peer must fail closed even under --exclude --force"
fi
DRY_PERM=$(run_deploy --stage control --dry-run || true)
case "$DRY_PERM" in
  *"probe_error:hs-primary"*) ;;
  *) fail "expected dry-run to distinguish probe_error:hs-primary from ssh_fail, got: $DRY_PERM" ;;
esac
chmod 0600 "$TMP/nodes/hs-primary/root/etc/keelscale/ha.env"
ok "non-255 remote integrity failure on excluded HA peer fails closed (not masked as ssh_fail)"

# 13. Leadership shift between Phase 1 staging and Phase 2 apply defers the newly promoted leader (`hs-primary`) to last.
reset_cluster_state
make_fake_kc_bin "$TMP/repo/target/x86_64-unknown-linux-musl/release/keel-control" "0.9.6-shift"
printf 'hs-standby-intl\n' > "$TMP/failover_after_stage_node"
printf 'hs-primary\n' > "$TMP/failover_after_stage_target"
SHIFT_OUT=$(run_deploy --stage control) || fail "Phase-2 leadership-shift deploy failed"
SHIFT_ORDER=$(printf '%s\n' "$SHIFT_OUT" | awk '/UPDATING/{printf "%s ", $2}' | tr -d ':')
[ "$SHIFT_ORDER" = "hs-standby-cn hs-standby-intl hs-primary " ] \
  || fail "expected newly promoted leader hs-primary to be deferred to 3rd (last), got '$SHIFT_ORDER': $SHIFT_OUT"
ok "Phase-2 live role re-check defers newly promoted leader to last"

# 14. Group-writable parent directory on fleet.env must be rejected fail-closed before sourcing.
mkdir -p "$TMP/bad_fe_dir"
cp -fp "$TMP/fleet.env" "$TMP/bad_fe_dir/fleet.env"
chmod 0600 "$TMP/bad_fe_dir/fleet.env"
chmod 0770 "$TMP/bad_fe_dir"
if TEST_TMP="$TMP" KEEL_FLEET_ENV="$TMP/bad_fe_dir/fleet.env" PATH="$TMP/localbin:$PATH" \
  "$SH_BIN" "$TMP/repo/scripts/deploy-fleet.sh" --no-build --skip-smoke --stage control --dry-run >/dev/null 2>&1; then
  fail "fleet.env inside group-writable parent directory (0770) must be rejected before sourcing"
fi
rm -rf "$TMP/bad_fe_dir"
# Symlinked ancestor traversing an un-sticky 0777 physical directory (`pwd -P`) must ALSO be rejected!
mkdir -p "$TMP/phys_0777/sub" "$TMP/logical_safe"
chmod 0777 "$TMP/phys_0777"
chmod 0700 "$TMP/phys_0777/sub" "$TMP/logical_safe"
ln -s "$TMP/phys_0777/sub" "$TMP/logical_safe/link_sub"
cp -fp "$TMP/fleet.env" "$TMP/phys_0777/sub/fleet.env"
chmod 0600 "$TMP/phys_0777/sub/fleet.env"
if TEST_TMP="$TMP" KEEL_FLEET_ENV="$TMP/logical_safe/link_sub/fleet.env" PATH="$TMP/localbin:$PATH" \
  "$SH_BIN" "$TMP/repo/scripts/deploy-fleet.sh" --no-build --skip-smoke --stage control --dry-run >/dev/null 2>&1; then
  fail "fleet.env traversing un-sticky 0777 physical ancestor behind symlink must be rejected by deploy-fleet.sh"
fi
if TEST_TMP="$TMP" KEEL_FLEET_ENV="$TMP/logical_safe/link_sub/fleet.env" PATH="$TMP/localbin:$PATH" \
  "$SH_BIN" "$ROOT/scripts/tailnet-smoke.sh" --control-only >/dev/null 2>&1; then
  fail "fleet.env traversing un-sticky 0777 physical ancestor behind symlink must be rejected by tailnet-smoke.sh"
fi
rm -rf "$TMP/phys_0777" "$TMP/logical_safe"
# Chained double-symlink (`safe/sym1 -> evil_0777/a`, `evil_0777/a/sym2 -> good/b`) MUST ALSO be rejected (I-R8-1)!
mkdir -p "$TMP/evil_0777/a" "$TMP/good_tree/b/realdir" "$TMP/safe_chain"
chmod 0777 "$TMP/evil_0777"
chmod 0700 "$TMP/evil_0777/a" "$TMP/good_tree" "$TMP/good_tree/b" "$TMP/good_tree/b/realdir" "$TMP/safe_chain"
ln -s "$TMP/evil_0777/a" "$TMP/safe_chain/sym1"
ln -s "$TMP/good_tree/b" "$TMP/evil_0777/a/sym2"
cp -fp "$TMP/fleet.env" "$TMP/good_tree/b/realdir/fleet.env"
chmod 0600 "$TMP/good_tree/b/realdir/fleet.env"
if TEST_TMP="$TMP" KEEL_FLEET_ENV="$TMP/safe_chain/sym1/sym2/realdir/fleet.env" PATH="$TMP/localbin:$PATH" \
  "$SH_BIN" "$TMP/repo/scripts/deploy-fleet.sh" --no-build --skip-smoke --stage control --dry-run >/dev/null 2>&1; then
  fail "chained double-symlink hopping through un-sticky 0777 directory must be rejected by deploy-fleet.sh"
fi
if TEST_TMP="$TMP" KEEL_FLEET_ENV="$TMP/safe_chain/sym1/sym2/realdir/fleet.env" PATH="$TMP/localbin:$PATH" \
  "$SH_BIN" "$ROOT/scripts/tailnet-smoke.sh" --control-only >/dev/null 2>&1; then
  fail "chained double-symlink hopping through un-sticky 0777 directory must be rejected by tailnet-smoke.sh"
fi
rm -rf "$TMP/evil_0777" "$TMP/good_tree" "$TMP/safe_chain"
# Interior symlink inside readlink target (`safe/sym1 -> evil_0777/mid/sub`, `evil_0777/mid -> good/x`) MUST ALSO be rejected (I-R9-1)!
mkdir -p "$TMP/evil_int_0777" "$TMP/good_int/x/sub/realdir" "$TMP/safe_int"
chmod 0777 "$TMP/evil_int_0777"
chmod 0700 "$TMP/good_int" "$TMP/good_int/x" "$TMP/good_int/x/sub" "$TMP/good_int/x/sub/realdir" "$TMP/safe_int"
ln -s "$TMP/good_int/x" "$TMP/evil_int_0777/mid"
ln -s "$TMP/evil_int_0777/mid/sub" "$TMP/safe_int/sym1"
cp -fp "$TMP/fleet.env" "$TMP/good_int/x/sub/realdir/fleet.env"
chmod 0600 "$TMP/good_int/x/sub/realdir/fleet.env"
if TEST_TMP="$TMP" KEEL_FLEET_ENV="$TMP/safe_int/sym1/realdir/fleet.env" PATH="$TMP/localbin:$PATH" \
  "$SH_BIN" "$TMP/repo/scripts/deploy-fleet.sh" --no-build --skip-smoke --stage control --dry-run >/dev/null 2>&1; then
  fail "interior symlink in readlink target traversing un-sticky 0777 directory must be rejected by deploy-fleet.sh"
fi
if TEST_TMP="$TMP" KEEL_FLEET_ENV="$TMP/safe_int/sym1/realdir/fleet.env" PATH="$TMP/localbin:$PATH" \
  "$SH_BIN" "$ROOT/scripts/tailnet-smoke.sh" --control-only >/dev/null 2>&1; then
  fail "interior symlink in readlink target traversing un-sticky 0777 directory must be rejected by tailnet-smoke.sh"
fi
rm -rf "$TMP/evil_int_0777" "$TMP/good_int" "$TMP/safe_int"
ok "fleet.env parent, physical (pwd -P), and chained-symlink ancestor guards fail closed before sourcing"

# 15. Double-flap (`follower -> leader -> transient demote -> leader`) during rollback_control_one
#     still converges cleanly onto restored 0.9.6 binary and leaves zero rollback residue.
reset_cluster_state
make_fake_kc_bin "$TMP/repo/target/x86_64-unknown-linux-musl/release/keel-control" "0.9.6"
run_deploy --stage control >/dev/null || fail "baseline 0.9.6 upgrade before double-flap test failed"
printf 'hs-standby-cn\n' > "$TMP/failover_on_boot_crash"
printf 'hs-standby-cn\n' > "$TMP/double_flap_once_on_node"
make_fake_kc_bin "$TMP/repo/target/x86_64-unknown-linux-musl/release/keel-control" "0.9.7-doubleflap" "" "hs-standby-intl"
: > "$TMP/events.log"
if run_deploy --stage control >/dev/null 2>&1; then
  fail "expected 0.9.7-doubleflap leader boot crash to fail deployment"
fi
rm -f "$TMP/failover_on_boot_crash" "$TMP/double_flap_once_on_node"
for node in hs-primary hs-standby-cn hs-standby-intl; do
  R="$TMP/nodes/$node/root"
  [ "$(local_sha256 "$R/usr/local/bin/keel-control")" = "$NEW_KC_SHA" ] \
    || fail "double-flap rollback did not restore 0.9.6 on $node"
  [ ! -e "$R/var/run/keel-control-rollback" ] \
    || fail "double-flap rollback left /var/run/keel-control-rollback on $node"
done
[ -f "$TMP/nodes/hs-standby-cn/root/state/keel-control.active" ] \
  || fail "re-promoted leader hs-standby-cn must be active after double-flap rollback"
[ "$(cat "$TMP/nodes/hs-standby-cn/root/run/keel-control.running_ver")" = "0.9.6" ] \
  || fail "re-promoted leader hs-standby-cn running wrong version after double-flap rollback"
CN_RB_RESTARTS=$(grep -c '^hs-standby-cn rc-service keel-control restart$' "$TMP/events.log" || true)
[ "$CN_RB_RESTARTS" -ge 2 ] \
  || fail "expected rollback_control_one to retry keel-control restart after observing follower->leader double-flap, got $CN_RB_RESTARTS: $(cat "$TMP/events.log")"
ok "double-flap during rollback_control_one converges cleanly onto restored binary"

# 16. Rollback leader verification MUST fail closed (preserving /var/run/keel-control-rollback) if the
#     rolled-back leader process fails to bind its expected --listen TCP socket (:01BB / 443).
reset_cluster_state
make_fake_kc_bin "$TMP/repo/target/x86_64-unknown-linux-musl/release/keel-control" "0.9.6"
run_deploy --stage control >/dev/null || fail "baseline 0.9.6 upgrade before tcp-bind rollback test failed"
# Corrupt TCP listener port on hs-standby-cn (:01BC = 444 instead of :01BB = 443), then trigger failover to hs-standby-cn during 0.9.7-badbind rollback:
sed 's/:01BB/:01BC/' "$TMP/nodes/hs-standby-cn/root/proc/net/tcp6" > "$TMP/tcp6.bad"
mv -f "$TMP/tcp6.bad" "$TMP/nodes/hs-standby-cn/root/proc/net/tcp6"
printf 'hs-standby-cn\n' > "$TMP/failover_on_boot_crash"
make_fake_kc_bin "$TMP/repo/target/x86_64-unknown-linux-musl/release/keel-control" "0.9.7-badbind" "" "hs-standby-intl"
RB_BAD_OUT=$(run_deploy_fast_fail --stage control 2>&1 || true)
rm -f "$TMP/failover_on_boot_crash"
case "$RB_BAD_OUT" in
  *"automatic cluster rollback had errors"*) ;;
  *) fail "expected rollback_control_one to fail closed when rolled-back leader lacks :443 TCP listener, got: $RB_BAD_OUT" ;;
esac
[ -d "$TMP/nodes/hs-standby-cn/root/var/run/keel-control-rollback" ] \
  || fail "failed rollback must preserve /var/run/keel-control-rollback on hs-standby-cn for inspection"
ok "rollback_control_one enforces PID + TCP listener verification on rolled-back leader"

# 17. Red-Team C2/I1/I2 guards:
reset_cluster_state
make_fake_kc_bin "$TMP/repo/target/x86_64-unknown-linux-musl/release/keel-control" "0.9.6"
run_deploy --stage control >/dev/null || fail "baseline 0.9.6 upgrade before C2/I1/I2 tests failed"

# 17a: Foreign inode on leader hs-standby-intl (simulating --pid=host container spoofing where systemctl restart
# leaves MainPID pointing to a container overlayfs inode whose readlink string equals $R/usr/local/bin/keel-control):
R_INTL="$TMP/nodes/hs-standby-intl/root"
cp -fp "$R_INTL/usr/local/bin/keel-control" "$R_INTL/run/foreign-kc-inode"
mkdir -p "$R_INTL/proc/9999/ns" "$R_INTL/proc/9999/fd"
ln -s "mnt:[4026532500]" "$R_INTL/proc/9999/ns/mnt"
ln -s "pid:[4026531836]" "$R_INTL/proc/9999/ns/pid"
ln -s "$R_INTL/run/foreign-kc-inode" "$R_INTL/proc/9999/exe"
printf '%s/usr/local/bin/keel-control\n' "$R_INTL" > "$R_INTL/proc/9999/exe.readlink_override"
ln -s "socket:[99123]" "$R_INTL/proc/9999/fd/3"
printf 'Name:\tkeel-control\nUid:\t0\t0\t0\t0\n' > "$R_INTL/proc/9999/status"
printf '/usr/local/bin/keel-control\000serve\000--manifest\000%s/etc/keelscale/tailnet.hujson\000--listen\000[::]:443\000' "$R_INTL" > "$R_INTL/proc/9999/cmdline"
printf '9999\n' > "$TMP/force_fixed_leader_pid"
sed -i.bak 's/new_pid=\$((old_pid + 1))/if [ -f "$TEST_TMP\/force_fixed_leader_pid" ]; then new_pid=$(cat "$TEST_TMP\/force_fixed_leader_pid"); else new_pid=$((old_pid + 1)); fi/' "$TMP/nodebin/systemctl"
sed -i.bak2 '/if \[ -d "\$R\/proc\/1" \]; then/s/if \[ -d "\$R\/proc\/1" \]; then/if [ -d "$R\/proc\/1" ] \&\& [ ! -f "$TEST_TMP\/force_fixed_leader_pid" ]; then/' "$TMP/nodebin/systemctl"
rm -f "$TMP/nodebin/systemctl.bak" "$TMP/nodebin/systemctl.bak2"
make_fake_kc_bin "$TMP/repo/target/x86_64-unknown-linux-musl/release/keel-control" "0.9.7-spoof"
SPOOF_OUT=$(run_deploy_fast_fail --stage control 2>&1 || true)
case "$SPOOF_OUT" in
  *"node swap/restart failed"*) ;;
  *) fail "foreign-inode --pid=host container spoof must fail leader swap/restart (C2), got: $SPOOF_OUT" ;;
esac
rm -f "$TMP/force_fixed_leader_pid"

# 17b: Omitted `--listen` on cmdline must require default port :8443 (:20FB) and reject unrelated :9999 (:270F),
#      and malformed `--listen [::]:badport` must fail closed (I1)!
reset_cluster_state
R_INTL="$TMP/nodes/hs-standby-intl/root"
mkdir -p "$R_INTL/proc/7777/ns" "$R_INTL/proc/7777/fd"
ln -s "mnt:[4026532500]" "$R_INTL/proc/7777/ns/mnt"
ln -s "pid:[4026531836]" "$R_INTL/proc/7777/ns/pid"
ln -s "$R_INTL/usr/local/bin/keel-control" "$R_INTL/proc/7777/exe"
ln -s "socket:[99123]" "$R_INTL/proc/7777/fd/3"
printf 'Name:\tkeel-control\nUid:\t0\t0\t0\t0\n' > "$R_INTL/proc/7777/status"
# Omitted --listen while tcp6 listens on unrelated :270F (9999):
printf '/usr/local/bin/keel-control\000serve\000--manifest\000%s/etc/keelscale/tailnet.hujson\000' "$R_INTL" > "$R_INTL/proc/7777/cmdline"
sed 's/:01BB/:270F/' "$R_INTL/proc/net/tcp6" > "$TMP/tcp6.9999"
mv -f "$TMP/tcp6.9999" "$R_INTL/proc/net/tcp6"
printf '7777\n' > "$TMP/force_fixed_leader_pid"
make_fake_kc_bin "$TMP/repo/target/x86_64-unknown-linux-musl/release/keel-control" "0.9.6-nolisten"
if run_deploy_fast_fail --stage control >/dev/null 2>&1; then
  fail "omitted --listen with only unrelated :9999 listener must fail closed (require default :8443)"
fi
# Now listen on default :20FB (8443) with omitted --listen -> must succeed!
reset_cluster_state
R_INTL="$TMP/nodes/hs-standby-intl/root"
mkdir -p "$R_INTL/proc/7777/ns" "$R_INTL/proc/7777/fd"
ln -s "mnt:[4026532500]" "$R_INTL/proc/7777/ns/mnt"
ln -s "pid:[4026531836]" "$R_INTL/proc/7777/ns/pid"
ln -s "$R_INTL/usr/local/bin/keel-control" "$R_INTL/proc/7777/exe"
ln -s "socket:[99123]" "$R_INTL/proc/7777/fd/3"
printf 'Name:\tkeel-control\nUid:\t0\t0\t0\t0\n' > "$R_INTL/proc/7777/status"
printf '/usr/local/bin/keel-control\000serve\000--manifest\000%s/etc/keelscale/tailnet.hujson\000' "$R_INTL" > "$R_INTL/proc/7777/cmdline"
sed 's/:01BB/:20FB/' "$R_INTL/proc/net/tcp6" > "$TMP/tcp6.8443"
mv -f "$TMP/tcp6.8443" "$R_INTL/proc/net/tcp6"
printf '7777\n' > "$TMP/force_fixed_leader_pid"
make_fake_kc_bin "$TMP/repo/target/x86_64-unknown-linux-musl/release/keel-control" "0.9.6-def8443"
run_deploy --stage control >/dev/null || fail "omitted --listen with valid default :8443 (:20FB) listener should succeed"
# Malformed --listen [::]:badport must fail closed even when :8443 is listening!
printf '/usr/local/bin/keel-control\000serve\000--manifest\000%s/etc/keelscale/tailnet.hujson\000--listen\000[::]:badport\000' "$R_INTL" > "$R_INTL/proc/7777/cmdline"
make_fake_kc_bin "$TMP/repo/target/x86_64-unknown-linux-musl/release/keel-control" "0.9.6-badlisten"
if run_deploy_fast_fail --stage control >/dev/null 2>&1; then
  fail "malformed --listen [::]:badport must fail closed"
fi
rm -f "$TMP/force_fixed_leader_pid"

# 17c: Lingering `(deleted)` keel-control process on a follower during rollback must NOT be ignored (I2)!
reset_cluster_state
make_fake_kc_bin "$TMP/repo/target/x86_64-unknown-linux-musl/release/keel-control" "0.9.6"
run_deploy --stage control >/dev/null || fail "baseline 0.9.6 upgrade before I2 test failed"
R_PRIM="$TMP/nodes/hs-primary/root"
mkdir -p "$R_PRIM/proc/8888/ns" "$R_PRIM/proc/8888/fd"
ln -s "pid:[4026531836]" "$R_PRIM/proc/8888/ns/pid"
cp -fp "$R_PRIM/usr/local/bin/keel-control" "$R_PRIM/usr/local/bin/keel-control (deleted)"
ln -s "$R_PRIM/usr/local/bin/keel-control (deleted)" "$R_PRIM/proc/8888/exe"
printf 'Name:\tkeel-control\nUid:\t0\t0\t0\t0\n' > "$R_PRIM/proc/8888/status"
printf '/usr/local/bin/keel-control\000serve\000--manifest\000%s/etc/keelscale/tailnet.hujson\000' "$R_PRIM" > "$R_PRIM/proc/8888/cmdline"
printf '8888\n' > "$R_PRIM/run/keel-control.extra_pids"
make_fake_kc_bin "$TMP/repo/target/x86_64-unknown-linux-musl/release/keel-control" "0.9.7-linger" "" "hs-standby-intl"
LINGER_OUT=$(run_deploy_fast_fail --stage control 2>&1 || true)
case "$LINGER_OUT" in
  *"automatic cluster rollback had errors"*) ;;
  *) fail "expected follower rollback to fail closed when lingering (deleted) keel-control PID remains alive, got: $LINGER_OUT" ;;
esac
[ -d "$R_PRIM/var/run/keel-control-rollback" ] \
  || fail "lingering follower process rollback failure must preserve /var/run/keel-control-rollback on hs-primary"
ok "C2 binary (st_dev,st_ino), I1 default/malformed --listen, and I2 follower lingering-PID guards enforced"

# 18. Offline `tailnet-smoke.sh --control-only` parity: HA quorum, non-leader active SPLIT_BRAIN,
#     0644 ha.env probe_error, and ha.env custom stateReadable check!
reset_cluster_state
make_fake_kc_bin "$TMP/repo/target/x86_64-unknown-linux-musl/release/keel-control" "0.9.6"
run_deploy --stage control >/dev/null || fail "baseline 0.9.6 upgrade before tailnet-smoke test failed"
cat > "$TMP/smoke-fleet.env" <<EOF_SF
$(cat "$TMP/fleet.env")
DERP_PORT=8443
DERP_HK_NAME=region-alpha
DERP_HK_ID=900
DERP_HK_HOST=alpha.example.test
DERP_HK_PROBE_HOST=hs-primary
DERP_JP_NAME=region-beta
DERP_JP_ID=901
DERP_JP_HOST=beta.example.test
DERP_SG_NAME=region-gamma
DERP_SG_ID=902
DERP_SG_HOST=gamma.example.test
SMOKE_CN_PROBE_HOST=hs-primary
SMOKE_PING_FROM=hs-primary
SMOKE_PING_TARGET=198.51.100.11
SMOKE_PING_LABEL="hs-primary->hs-standby-cn"
FLEET_MIN_NODES_ONLINE=1
EOF_SF
chmod 0600 "$TMP/smoke-fleet.env"
cat > "$TMP/localbin/curl" <<'SH_CURL'
#!/bin/sh
last=""
for a in "$@"; do last="$a"; done
case "$last" in
  */metrics) printf '%s' "${FAKE_PUB_METRICS_CODE:-404}" ;;
  *)         printf '200' ;;
esac
SH_CURL
cat > "$TMP/nodebin/curl" <<'SH_NCURL'
#!/bin/sh
last=""
want_code=0
for a in "$@"; do
  case "$a" in *http_code*) want_code=1 ;; esac
  last="$a"
done
case "$last" in
  *127.0.0.1:9091/metrics*)
    if [ -n "${FAKE_METRICS_FILE:-}" ] && [ -f "$FAKE_METRICS_FILE" ]; then
      if [ "$want_code" = "1" ]; then
        cat "$FAKE_METRICS_FILE"
        printf '\n200'
      else
        cat "$FAKE_METRICS_FILE"
      fi
      exit 0
    fi
    [ "$want_code" = "1" ] && printf '000'
    exit 7
    ;;
  *)
    printf '200'
    ;;
esac
SH_NCURL
chmod 0755 "$TMP/localbin/curl" "$TMP/nodebin/curl"

run_smoke_ctrl() {
  TEST_TMP="$TMP" \
  KEEL_FLEET_ENV="$TMP/smoke-fleet.env" \
  KEEL_DEPLOY_CONTROL_TEST_ROOTS=1 \
  KEEL_SMOKE_FAKE_DNS_A="203.0.113.10" \
  PATH="$TMP/localbin:$PATH" \
  "$SH_BIN" "$ROOT/scripts/tailnet-smoke.sh" --control-only
}
SMOKE_OK=$(run_smoke_ctrl) || fail "tailnet-smoke.sh --control-only failed on healthy 3-node HA cluster: $SMOKE_OK"
case "$SMOKE_OK" in
  *"control HA quorum"*"PASS"*leader=hs-standby-intl*"keel-control manifest"*"PASS"*"stateReadable=true"*) ;;
  *) fail "unexpected tailnet-smoke.sh --control-only output: $SMOKE_OK" ;;
esac
# Corrupt custom dynamic.state.json on leader hs-standby-intl -> keel-control manifest check must FAIL!
printf 'CORRUPT_JSON\n' > "$TMP/nodes/hs-standby-intl/root/var/lib/keelscale/custom/dynamic.state.json"
if run_smoke_ctrl >/dev/null 2>&1; then
  fail "tailnet-smoke.sh --control-only must fail when custom ha.env state file is unreadable/corrupt"
fi
reset_cluster_state
make_fake_kc_bin "$TMP/repo/target/x86_64-unknown-linux-musl/release/keel-control" "0.9.6"
run_deploy --stage control >/dev/null || fail "re-converge before smoke split-brain check failed"
# Non-leader active service while real leader is SSH-unreachable must report SPLIT_BRAIN!
: > "$TMP/ssh_down/hs-standby-intl"
: > "$TMP/nodes/hs-primary/root/state/keel-control.active"
SMOKE_SB=$(run_smoke_ctrl || true)
case "$SMOKE_SB" in
  *"SPLIT_BRAIN"*) ;;
  *) fail "expected SPLIT_BRAIN when follower has active keel-control even with leader unreachable, got: $SMOKE_SB" ;;
esac
rm -f "$TMP/ssh_down/hs-standby-intl" "$TMP/nodes/hs-primary/root/state/keel-control.active"
# Permissive 0644 ha.env must report probe_error in tailnet-smoke.sh --control-only!
chmod 0644 "$TMP/nodes/hs-primary/root/etc/keelscale/ha.env"
SMOKE_PE=$(run_smoke_ctrl || true)
case "$SMOKE_PE" in
  *"probe_error:hs-primary"*) ;;
  *) fail "expected probe_error:hs-primary in tailnet-smoke.sh --control-only on 0644 ha.env, got: $SMOKE_PE" ;;
esac
chmod 0600 "$TMP/nodes/hs-primary/root/etc/keelscale/ha.env"
rm -f "$TMP/localbin/curl" "$TMP/nodebin/curl"
ok "tailnet-smoke.sh --control-only enforces HA quorum, SPLIT_BRAIN, probe_error, and ha.env stateReadable parity"

# 19. Round-7 fail-closed guards:
#     (a) non-zero `keel-control-ha.sh status` on an `--exclude <host> --force` peer must report `probe_error` (NOT `ha_unavailable`) and fail closed!
#     (b) `ctrl_unit_settled_inactive` must fail closed when `systemctl show -p ActiveState` errors OR when `readlink /proc/1/ns/pid` errors (`rc=2`)!
reset_cluster_state
make_fake_kc_bin "$TMP/repo/target/x86_64-unknown-linux-musl/release/keel-control" "0.9.6"
run_deploy --stage control >/dev/null || fail "baseline 0.9.6 upgrade before Test 19 failed"
# Corrupt HA_TERM in hs-primary agent.state so `keel-control-ha.sh status` exits non-zero (while ha.env itself is valid 0600):
sed 's/^HA_TERM=.*$/HA_TERM=corrupt_term/' "$TMP/nodes/hs-primary/root/var/lib/keelscale/ha/agent.state" > "$TMP/agent.bad"
mv -f "$TMP/agent.bad" "$TMP/nodes/hs-primary/root/var/lib/keelscale/ha/agent.state"
chmod 0600 "$TMP/nodes/hs-primary/root/var/lib/keelscale/ha/agent.state"
make_fake_kc_bin "$TMP/repo/target/x86_64-unknown-linux-musl/release/keel-control" "0.9.6-r7a"
if run_deploy_fast_fail --stage control --exclude hs-primary --force >/dev/null 2>&1; then
  fail "non-zero keel-control-ha.sh status on excluded HA peer must fail closed (not masked as ha_unavailable)"
fi
DRY_HAERR=$(run_deploy --stage control --dry-run || true)
case "$DRY_HAERR" in
  *"probe_error:hs-primary"*) ;;
  *) fail "expected probe_error:hs-primary when keel-control-ha.sh status fails, got: $DRY_HAERR" ;;
esac

# (b1) Broken /proc/1/ns/pid (non-symlink regular file so readlink fails -> host_kc_pid allow_deleted rc=2) on follower hs-primary must fail closed!
reset_cluster_state
rm -f "$TMP/nodes/hs-primary/root/proc/1/ns/pid"
: > "$TMP/nodes/hs-primary/root/proc/1/ns/pid"
make_fake_kc_bin "$TMP/repo/target/x86_64-unknown-linux-musl/release/keel-control" "0.9.6-r7b"
R7B_OUT=$(run_deploy_fast_fail --stage control 2>&1 || true)
case "$R7B_OUT" in
  *"node swap/restart failed"*"automatic cluster rollback had errors"*) ;;
  *) fail "ctrl_unit_settled_inactive must fail closed on both apply and rollback when readlink /proc/1/ns/pid fails (rc=2), got: $R7B_OUT" ;;
esac

# (b2) Failing `systemctl show -p ActiveState` on a systemd follower (`hs-standby-intl` demoted to follower) must fail closed!
reset_cluster_state
TEST_TMP="$TMP" "$TMP/nodebin/cluster-sim-failover-to" "hs-standby-cn"
: > "$TMP/fail_systemctl_activestate"
make_fake_kc_bin "$TMP/repo/target/x86_64-unknown-linux-musl/release/keel-control" "0.9.6-r7c"
R7C_OUT=$(run_deploy_fast_fail --stage control 2>&1 || true)
case "$R7C_OUT" in
  *"hs-standby-intl: node swap/restart failed"*) ;;
  *) fail "ctrl_unit_settled_inactive must fail closed when systemctl show -p ActiveState fails on hs-standby-intl, got: $R7C_OUT" ;;
esac
rm -f "$TMP/fail_systemctl_activestate"
ok "probe_control_one status failure, systemctl ActiveState error, and /proc/1/ns/pid probe error all fail closed"

# 20. `tailnet-smoke.sh` HA leader `/metrics` gate & de-Headscaled check names:
if grep -Fq '"hs offsite backup"' "$ROOT/scripts/tailnet-smoke.sh" || grep -Fq '"hs cert remaining"' "$ROOT/scripts/tailnet-smoke.sh"; then
  fail "tailnet-smoke.sh still contains legacy 'hs offsite backup' or 'hs cert remaining' check names"
fi
reset_cluster_state
make_fake_kc_bin "$TMP/repo/target/x86_64-unknown-linux-musl/release/keel-control" "0.9.8"
run_deploy --stage control >/dev/null || fail "baseline 0.9.8 upgrade before Test 20 failed"
cat > "$TMP/localbin/curl" <<'SH_CURL20'
#!/bin/sh
if [ "${1:-}" != "-q" ]; then
  echo "local curl invoked without -q first arg: $*" >&2
  exit 99
fi
last=""
for a in "$@"; do last="$a"; done
case "$last" in
  */metrics)
    if [ -f "${TEST_TMP}/pub_metrics_fail_conn" ]; then
      printf '000'
      exit 7
    elif [ -f "${TEST_TMP}/pub_metrics_code" ]; then
      cat "${TEST_TMP}/pub_metrics_code"
    else
      printf '404'
    fi
    ;;
  *) printf '200' ;;
esac
SH_CURL20
cat > "$TMP/nodebin/curl" <<'SH_NCURL20'
#!/bin/sh
if [ "${1:-}" != "-q" ]; then
  echo "remote curl invoked without -q first arg: $*" >&2
  exit 99
fi
use_stdin_cfg=0
last=""
prev=""
cacert_seen=""
resolve_seen=""
for a in "$@"; do
  if [ "$prev" = "-K" ] && [ "$a" = "-" ]; then use_stdin_cfg=1; fi
  if [ "$prev" = "--cacert" ]; then cacert_seen="$a"; fi
  if [ "$prev" = "--resolve" ]; then resolve_seen="$a"; fi
  prev="$a"
  last="$a"
done
case "$last" in
  */metrics)
    printf '%s\n' "$last|$resolve_seen|$cacert_seen" > "${TEST_TMP}/last_metrics_curl"
    if [ "$use_stdin_cfg" = "1" ]; then
      cat > "${TEST_TMP}/last_metrics_curl_stdin"
    else
      rm -f "${TEST_TMP}/last_metrics_curl_stdin"
    fi
    if [ -f "${TEST_TMP}/leader_metrics_curl_rc" ]; then
      rc=$(cat "${TEST_TMP}/leader_metrics_curl_rc")
      exit "$rc"
    fi
    if [ -f "${TEST_TMP}/leader_metrics_body" ]; then
      cat "${TEST_TMP}/leader_metrics_body"
      exit 0
    fi
    exit 7
    ;;
  *)
    printf '200'
    ;;
esac
SH_NCURL20
chmod 0755 "$TMP/localbin/curl" "$TMP/nodebin/curl"

# (a) Unbound-variable regression guard on SMOKE_CONTROL_METRICS_CA_CERT under `set -u`:
CA_ERR_OUT=""
CA_ERR_RC=0
CA_ERR_OUT=$(SMOKE_CONTROL_METRICS_CA_CERT="/etc/keelscale/../bad.pem" run_smoke_ctrl 2>&1) || CA_ERR_RC=$?
[ "$CA_ERR_RC" -eq 2 ] || fail "unsafe SMOKE_CONTROL_METRICS_CA_CERT must exit 2 (got $CA_ERR_RC): $CA_ERR_OUT"
case "$CA_ERR_OUT" in
  *"Unsafe SMOKE_CONTROL_METRICS_CA_CERT '/etc/keelscale/../bad.pem'"*) ;;
  *) fail "expected clean Unsafe SMOKE_CONTROL_METRICS_CA_CERT diagnostic, got: $CA_ERR_OUT" ;;
esac

# (b) Unconfigured metrics listener + public :443/metrics==404 -> SKIPs cleanly ONLY on ECONNREFUSED (curl=7):
rm -f "$TMP/leader_metrics_body" "$TMP/leader_metrics_curl_rc" "$TMP/pub_metrics_code" "$TMP/pub_metrics_fail_conn"
SM20_SKIP=$(run_smoke_ctrl) || fail "unconfigured metrics listener should SKIP cleanly when public :443/metrics is 404: $SM20_SKIP"
case "$SM20_SKIP" in
  *"keel-control /metrics (hs-standby-intl)"*"SKIP"*) ;;
  *) fail "expected SKIP for unconfigured keel-control /metrics, got: $SM20_SKIP" ;;
esac
if (SMOKE_REQUIRE_CONTROL_METRICS=1 run_smoke_ctrl) >/dev/null 2>&1; then
  fail "SMOKE_REQUIRE_CONTROL_METRICS=1 must fail when /metrics is unreachable"
fi
# Active listener returning HTTP 401/500 (curl=22) or timing out (curl=28) MUST FAIL even when DECLARED=0!
for bad_rc in 22 28; do
  printf '%s' "$bad_rc" > "$TMP/leader_metrics_curl_rc"
  if run_smoke_ctrl >/dev/null 2>&1; then
    fail "curl exit $bad_rc on :9091/metrics must FAIL even when DECLARED=0"
  fi
done
rm -f "$TMP/leader_metrics_curl_rc"

# Public :443/metrics returning 200, 401, or connection failure (000 without doubled 000\n000) MUST fail!
for pub_bad in 200 401; do
  printf '%s' "$pub_bad" > "$TMP/pub_metrics_code"
  if run_smoke_ctrl >/dev/null 2>&1; then
    fail "public :443/metrics returning $pub_bad must fail tailnet-smoke.sh"
  fi
done
rm -f "$TMP/pub_metrics_code"
: > "$TMP/pub_metrics_fail_conn"
PUB_CONN_OUT=$(run_smoke_ctrl 2>&1 || true)
case "$PUB_CONN_OUT" in
  *"public_443_status=000 (expected 404)"*) ;;
  *) fail "expected single-line public_443_status=000 failure, got: $PUB_CONN_OUT" ;;
esac
rm -f "$TMP/pub_metrics_fail_conn"

# (c) Valid systemd multiline `ExecStart=` with `\` continuation AND interspersed `#` comments
#     (mirroring `scripts/init/keel-control.service:16-23`), plus non-ExecStart Description trap:
LDR_R="$TMP/nodes/hs-standby-intl/root"
cat > "$LDR_R/etc/systemd/system/keel-control.service" <<'EOF_UNIT20'
[Unit]
Description=Trap --metrics-listen 198.51.100.99:9999 --metrics-token-file /etc/keelscale/nonexistent
[Service]
ExecStart=/usr/local/bin/keel-control serve \
  --manifest /etc/keelscale/tailnet.hujson \
  --listen [::]:443 \
  --cert-path /etc/keelscale/certs/live.crt \
  --key-path /etc/keelscale/certs/live.key \
# Comment inside continuation mentioning --metrics-token-file /etc/keelscale/metrics.token):
  --metrics-listen 127.0.0.1:9091
EOF_UNIT20
if run_smoke_ctrl >/dev/null 2>&1; then
  fail "configured --metrics-listen that refuses connection must FAIL (not SKIP)"
fi

# Systemd drop-in resetting ExecStart= and passing `--metrics-listen=none` must clear DECLARED -> SKIP!
mkdir -p "$LDR_R/etc/systemd/system/keel-control.service.d"
chmod 0755 "$LDR_R/etc/systemd/system/keel-control.service.d"
cat > "$LDR_R/etc/systemd/system/keel-control.service.d/10-override.conf" <<'EOF_DROP20'
[Service]
ExecStart=
ExecStart=/usr/local/bin/keel-control serve --manifest /etc/keelscale/tailnet.hujson --listen [::]:443 --metrics-listen=none
EOF_DROP20
chmod 0644 "$LDR_R/etc/systemd/system/keel-control.service.d/10-override.conf"
SM20_DROP_SKIP=$(run_smoke_ctrl) || fail "--metrics-listen=none in systemd drop-in should SKIP when port closed: $SM20_DROP_SKIP"
case "$SM20_DROP_SKIP" in
  *"keel-control /metrics (hs-standby-intl)"*"SKIP"*) ;;
  *) fail "expected SKIP for --metrics-listen=none override, got: $SM20_DROP_SKIP" ;;
esac
rm -rf "$LDR_R/etc/systemd/system/keel-control.service.d"

# (d) Healthy Prometheus 0.0.4 body (including scientific notation & sample timestamp) -> PASS!
write_healthy_metrics() {
  cat > "$TMP/leader_metrics_body" <<'EOF_MB'
# HELP keel_control_build_info Static build metadata.
# TYPE keel_control_build_info gauge
keel_control_build_info{version="0.9.8"} 1 1766880000000
keel_control_state_persistence_healthy 1
keel_control_authorized_keys_sync_healthy 1
keel_control_tls_enabled 1
keel_control_tls_cert_remaining_seconds 3.3e+06
keel_control_nodes_online 18
keel_control_map_streams_active 18
keel_control_ha_unhealthy_routers 0
EOF_MB
}
write_healthy_metrics
SM20_PASS=$(run_smoke_ctrl) || fail "healthy keel-control /metrics failed tailnet-smoke.sh: $SM20_PASS"
case "$SM20_PASS" in
  *"keel-control /metrics (hs-standby-intl)"*"PASS"*"ver=0.9.8"*"pub443=404"*) ;;
  *) fail "expected PASS with ver=0.9.8 and pub443=404, got: $SM20_PASS" ;;
esac

# (e) Each degraded metric gauge & malformed exposition case MUST fail closed!
for bad_override in \
  "s/keel_control_state_persistence_healthy 1/keel_control_state_persistence_healthy 0/" \
  "s/keel_control_authorized_keys_sync_healthy 1/keel_control_authorized_keys_sync_healthy 0/" \
  "s/keel_control_ha_unhealthy_routers 0/keel_control_ha_unhealthy_routers 1/" \
  "s/keel_control_tls_enabled 1/keel_control_tls_enabled 0/" \
  "s/keel_control_tls_enabled 1/keel_control_tls_enabled 1.5/" \
  "s/keel_control_tls_cert_remaining_seconds 3.3e+06/keel_control_tls_cert_remaining_seconds 3600/" \
  "s/keel_control_tls_cert_remaining_seconds 3.3e+06/keel_control_tls_cert_remaining_seconds NaN/" \
  "s/keel_control_tls_cert_remaining_seconds 3.3e+06/keel_control_tls_cert_remaining_seconds +Inf/"; do
  write_healthy_metrics
  sed "$bad_override" "$TMP/leader_metrics_body" > "$TMP/leader_metrics_body.bad"
  mv -f "$TMP/leader_metrics_body.bad" "$TMP/leader_metrics_body"
  if run_smoke_ctrl >/dev/null 2>&1; then
    fail "degraded metric ($bad_override) must fail tailnet-smoke.sh"
  fi
done
# Duplicate gauge line, corrupt HTML/text line, and ANSI escape in version MUST fail closed!
write_healthy_metrics
printf 'keel_control_nodes_online 18\n' >> "$TMP/leader_metrics_body"
if run_smoke_ctrl >/dev/null 2>&1; then fail "duplicate unlabeled gauge must fail closed"; fi
write_healthy_metrics
printf '<html>bad proxy</html>\n' >> "$TMP/leader_metrics_body"
if run_smoke_ctrl >/dev/null 2>&1; then fail "corrupt non-Prometheus line must fail closed"; fi
write_healthy_metrics
python3 -c 'import pathlib, sys; p = pathlib.Path(sys.argv[1]); p.write_text(p.read_text().replace("0.9.8", "0.9.8\x1b[31m"))' "$TMP/leader_metrics_body"
if run_smoke_ctrl >/dev/null 2>&1; then fail "ANSI escape sequence in build_info version must fail closed"; fi

# (f) FreeBSD `/usr/local/etc/rc.conf.d/keel_control`, IPv6 `[0:0:0:0:0:0:0:1]:9091` & `[::]:9091`,
#     `ha.env` `KEEL_HA_CA_CERT` with inline comments, Bearer token file + `walk_namei` checks:
rm -f "$LDR_R/etc/systemd/system/keel-control.service"
mkdir -p "$LDR_R/usr/local/etc/rc.conf.d" "$LDR_R/etc/keelscale/certs"
chmod 0755 "$LDR_R/usr/local" "$LDR_R/usr/local/etc" "$LDR_R/usr/local/etc/rc.conf.d" "$LDR_R/etc/keelscale/certs"
printf 'FAKE_CA\n' > "$LDR_R/etc/keelscale/certs/ca.pem"
chmod 0644 "$LDR_R/etc/keelscale/certs/ca.pem"
printf 'KEEL_HA_CA_CERT="/etc/keelscale/certs/old.pem" # overridden\nKEEL_HA_CA_CERT="/etc/keelscale/certs/ca.pem" # active internal CA\n' >> "$LDR_R/etc/keelscale/ha.env"
printf '  secret-metrics-bearer-token-0123456789  \n' > "$LDR_R/etc/keelscale/metrics.token"
chmod 0600 "$LDR_R/etc/keelscale/metrics.token"

# Non-canonical IPv6 loopback `[0:0:0:0:0:0:0:1]:9091` must scrape plain `http://[::1]:9091/metrics`!
cat > "$LDR_R/usr/local/etc/rc.conf.d/keel_control" <<'EOF_FBSD1'
keel_control_metrics_listen="[0:0:0:0:0:0:0:1]:9091" # non-canonical IPv6 loopback
EOF_FBSD1
chmod 0644 "$LDR_R/usr/local/etc/rc.conf.d/keel_control"
write_healthy_metrics
run_smoke_ctrl >/dev/null || fail "FreeBSD /usr/local/etc/rc.conf.d/keel_control IPv6 loopback scrape failed"
case "$(cat "$TMP/last_metrics_curl")" in
  "http://[::1]:9091/metrics||"*"/etc/keelscale/certs/ca.pem") ;;
  *) fail "expected http://[::1]:9091/metrics with resolved ha.env CA, got: $(cat "$TMP/last_metrics_curl")" ;;
esac

# Unspecified IPv6 `[::]:9091` with Bearer token file must scrape `https://hs.example.test:9091/metrics` via `--resolve ...:[::1]` and stdin `-K -`!
cat > "$LDR_R/usr/local/etc/rc.conf.d/keel_control" <<'EOF_FBSD2'
keel_control_metrics_listen="[::]:9091"
keel_control_metrics_token_file="/etc/keelscale/metrics.token" # mode 0600
EOF_FBSD2
run_smoke_ctrl >/dev/null || fail "IPv6 [::]:9091 TLS + Bearer token scrape failed"
case "$(cat "$TMP/last_metrics_curl")" in
  "https://hs.example.test:9091/metrics|hs.example.test:9091:[::1]|"*"/etc/keelscale/certs/ca.pem") ;;
  *) fail "expected https://hs.example.test:9091/metrics with --resolve [::1], got: $(cat "$TMP/last_metrics_curl")" ;;
esac
case "$(cat "$TMP/last_metrics_curl_stdin")" in
  'header = "Authorization: Bearer secret-metrics-bearer-token-0123456789"') ;;
  *) fail "unexpected curl -K stdin header: $(cat "$TMP/last_metrics_curl_stdin")" ;;
esac

# World-writable CA cert (0666), permissive token file (0644), >4096B token file, interior-space token,
# NUL-byte token, and un-sticky 0777 ancestor directory on token path MUST all fail closed!
chmod 0666 "$LDR_R/etc/keelscale/certs/ca.pem"
if run_smoke_ctrl >/dev/null 2>&1; then fail "world-writable 0666 CA cert must fail closed"; fi
chmod 0644 "$LDR_R/etc/keelscale/certs/ca.pem"

# Empty commented `KEEL_HA_CA_CERT= # reset` in ha.env must clear CA_F cleanly!
printf 'KEEL_HA_CA_CERT= # reset to system roots\n' >> "$LDR_R/etc/keelscale/ha.env"
run_smoke_ctrl >/dev/null || fail "KEEL_HA_CA_CERT= # reset in ha.env should succeed cleanly"

chmod 0644 "$LDR_R/etc/keelscale/metrics.token"
if run_smoke_ctrl >/dev/null 2>&1; then fail "mode 0644 token file must fail closed"; fi
chmod 0600 "$LDR_R/etc/keelscale/metrics.token"

printf 'two words inside token file 0123456789\n' > "$LDR_R/etc/keelscale/metrics.token"
if run_smoke_ctrl >/dev/null 2>&1; then fail "token file with interior whitespace must fail closed"; fi

python3 -c 'import pathlib, sys; pathlib.Path(sys.argv[1]).write_bytes(b"validprefix0123456789\x00suffix")' "$LDR_R/etc/keelscale/metrics.token"
if run_smoke_ctrl >/dev/null 2>&1; then fail "token file with NUL byte must fail closed"; fi

python3 -c 'import pathlib, sys; pathlib.Path(sys.argv[1]).write_bytes(b"a" * 4097)' "$LDR_R/etc/keelscale/metrics.token"
if run_smoke_ctrl >/dev/null 2>&1; then fail "oversized (>4096B) token file must fail closed"; fi

printf 'secret-metrics-bearer-token-0123456789\n' > "$LDR_R/etc/keelscale/metrics.token"
mkdir -p "$LDR_R/etc/keelscale/bad_0777/sub"
chmod 0777 "$LDR_R/etc/keelscale/bad_0777"
chmod 0700 "$LDR_R/etc/keelscale/bad_0777/sub"
printf 'secret-metrics-bearer-token-0123456789\n' > "$LDR_R/etc/keelscale/bad_0777/sub/metrics.token"
chmod 0600 "$LDR_R/etc/keelscale/bad_0777/sub/metrics.token"
if (SMOKE_CONTROL_METRICS_TOKEN_FILE="/etc/keelscale/bad_0777/sub/metrics.token" run_smoke_ctrl) >/dev/null 2>&1; then
  fail "token file underneath un-sticky 0777 walk_namei ancestor must fail closed"
fi
chmod 0700 "$LDR_R/etc/keelscale/bad_0777"

# Hostname in `--metrics-listen` (non-IP literal) MUST fail closed!
printf 'keel_control_metrics_listen="evil.example.test:80"\n' > "$LDR_R/usr/local/etc/rc.conf.d/keel_control"
if run_smoke_ctrl >/dev/null 2>&1; then
  fail "hostname in --metrics-listen must fail closed"
fi

# (g) Round-2 edge cases:
#  1) `SMOKE_CONTROL_METRICS_URL=http://127.evil.example:9091/metrics` + Bearer token MUST refuse cleartext transmission!
printf 'keel_control_metrics_listen="127.0.0.1:9091"\n' > "$LDR_R/usr/local/etc/rc.conf.d/keel_control"
if (SMOKE_CONTROL_METRICS_URL="http://127.evil.example:9091/metrics" SMOKE_CONTROL_METRICS_TOKEN_FILE="/etc/keelscale/metrics.token" run_smoke_ctrl) >/dev/null 2>&1; then
  fail "http://127.evil.example:9091/metrics with Bearer token must fail closed (refusing_cleartext_bearer_token)"
fi
if (SMOKE_CONTROL_METRICS_URL="http://127.0.0.1.evil.example/metrics" SMOKE_CONTROL_METRICS_TOKEN_FILE="/etc/keelscale/metrics.token" run_smoke_ctrl) >/dev/null 2>&1; then
  fail "http://127.0.0.1.evil.example/metrics with Bearer token must fail closed"
fi
# Valid loopback `http://127.0.0.1:9091/metrics` with Bearer token MUST succeed!
(SMOKE_CONTROL_METRICS_URL="http://127.0.0.1:9091/metrics" SMOKE_CONTROL_METRICS_TOKEN_FILE="/etc/keelscale/metrics.token" run_smoke_ctrl) >/dev/null \
  || fail "http://127.0.0.1:9091/metrics with Bearer token should succeed"

#  2) System-wide `/etc/rc.conf` with multiline quoted variables (`static_routes`), trailing `\\"`,
#     and `#` right after `=` (`FOO=#bar`) MUST NOT trigger `bad_config_syntax`!
cat > "$LDR_R/etc/rc.conf" <<'EOF_RCCONF'
static_routes="
  net1
  net2
"
win_path="C:\\keel\\"
hash_literal=#not_a_comment
keel_control_flags="
  --metrics-listen 127.0.0.1:9091
"
EOF_RCCONF
chmod 0644 "$LDR_R/etc/rc.conf"
rm -f "$LDR_R/usr/local/etc/rc.conf.d/keel_control"
run_smoke_ctrl >/dev/null || fail "multiline /etc/rc.conf with escaped trailing backslash failed"
rm -f "$LDR_R/etc/rc.conf"

#  3) Non-RFC-5952 expanded IPv6 unicast `[2001:0db8:0:0:0:0:0:1]:9091` vs `ifconfig` `2001:db8::1/64` & `addr:100.64.0.1`:
cat > "$TMP/nodebin/ifconfig" <<'SH_IFCFG'
#!/bin/sh
printf 'eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>\n'
printf '  inet addr:100.64.0.1 Mask:255.255.255.0\n'
printf '  inet6 2001:db8::1/64 scope global\n'
printf '  inet6 fe80::1%%eth0/64 scope link\n'
SH_IFCFG
cat > "$TMP/nodebin/ip" <<'SH_NOIP'
#!/bin/sh
exit 0
SH_NOIP
chmod 0755 "$TMP/nodebin/ifconfig" "$TMP/nodebin/ip"
mkdir -p "$LDR_R/usr/local/etc/rc.conf.d"
cat > "$LDR_R/usr/local/etc/rc.conf.d/keel_control" <<'EOF_V6UNI'
keel_control_metrics_listen="[2001:0db8:0:0:0:0:0:1]:9091"
keel_control_metrics_token_file="/etc/keelscale/metrics.token"
EOF_V6UNI
chmod 0644 "$LDR_R/usr/local/etc/rc.conf.d/keel_control"
(KEEL_SMOKE_CHECK_LOCAL_IP=1 run_smoke_ctrl) >/dev/null || fail "non-RFC-5952 expanded IPv6 unicast matching ifconfig 2001:db8::1/64 failed"
cat > "$LDR_R/usr/local/etc/rc.conf.d/keel_control" <<'EOF_V4UNI'
keel_control_metrics_listen="100.64.0.1:9091"
keel_control_metrics_token_file="/etc/keelscale/metrics.token"
EOF_V4UNI
(KEEL_SMOKE_CHECK_LOCAL_IP=1 run_smoke_ctrl) >/dev/null || fail "IPv4 unicast matching BusyBox ifconfig addr:100.64.0.1 failed"
cat > "$LDR_R/usr/local/etc/rc.conf.d/keel_control" <<'EOF_V6BAD'
keel_control_metrics_listen="[2001:db8::dead]:9091"
keel_control_metrics_token_file="/etc/keelscale/metrics.token"
EOF_V6BAD
if (KEEL_SMOKE_CHECK_LOCAL_IP=1 run_smoke_ctrl) >/dev/null 2>&1; then
  fail "non-local unicast IPv6 [2001:db8::dead]:9091 must fail closed with nonlocal_metrics_listen_ip"
fi
rm -f "$TMP/nodebin/ifconfig" "$TMP/nodebin/ip" "$LDR_R/usr/local/etc/rc.conf.d/keel_control"

#  4) `/proc` live-argv fallback: containerized foreign `ns/pid` process MUST be ignored, while host-`ns/pid`
#     `keel-control --manifest ... --metrics-listen 127.0.0.1:9095` (omitted `serve` word!) MUST be detected!
cur_ldr_pid=$(tr -d ' \t\r\n' < "$LDR_R/run/keel-control.pid")
mkdir -p "$LDR_R/proc/100/ns" "$LDR_R/proc/$cur_ldr_pid"
ln -s "pid:[9999999999]" "$LDR_R/proc/100/ns/pid"
printf '/usr/local/bin/keel-control\000serve\000--allow-insecure-http\000--metrics-listen\000198.51.100.99:9999\000' > "$LDR_R/proc/100/cmdline"
printf '/usr/local/bin/keel-control\000--manifest\000%s/etc/keelscale/tailnet.hujson\000--metrics-listen\000127.0.0.1:9095\000' "$LDR_R" > "$LDR_R/proc/$cur_ldr_pid/cmdline"
(KEEL_SMOKE_TEST_PROC=1 run_smoke_ctrl) >/dev/null || fail "host-ns /proc/$cur_ldr_pid/cmdline without 'serve' keyword failed"
case "$(cat "$TMP/last_metrics_curl")" in
  "http://127.0.0.1:9095/metrics||") ;;
  *) fail "expected http://127.0.0.1:9095/metrics from host-ns /proc/$cur_ldr_pid/cmdline (ignoring container pid 100), got: $(cat "$TMP/last_metrics_curl")" ;;
esac
rm -rf "$LDR_R/proc/100"

rm -f "$TMP/leader_metrics_body" "$TMP/last_metrics_curl" "$TMP/last_metrics_curl_stdin" "$TMP/localbin/curl" "$TMP/nodebin/curl"
ok "tailnet-smoke.sh enforces leader /metrics health gauges, public :443/metrics=404 isolation, walk_namei CA/token guards, and fail-closed configured-listener check"

printf 'ALL control deploy tests passed\n'
