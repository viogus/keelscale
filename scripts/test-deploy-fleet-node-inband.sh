#!/bin/sh
# Offline zero-network regression tests for Task 1:
# In-band node/router two-phase upgrades & SIGHUP-immune self-healing watchdog
# in scripts/deploy-fleet.sh.
#
# Covers:
#   1. In-band .apk router upgrade (procd + apk) with 3 transient SSH rc=255 drops.
#   2. In-band static-binary node upgrades (systemd & openrc+sudo) where Phase 1 itself
#      exits rc=255 after arming plus 2 transient Phase 2 drops.
#   3. Broken new .apk and static binary self-brick recovery while controller SSH is
#      completely severed until the remote detached watchdog restores the old 0.9.8
#      binary + init + switch + service state locally.
#   4. Foreign / stale / active-PID / symlinked /var/run/keelscale-rollback guard (exit 75).
#   5. Transient 1-tick false-positive Running crash guard (no premature commit; rollback).
#   6. Additional safety checks: commit-marker TTL self-expiry, ROLLED_BACK_FAILED preserving
#      /var/run/keelscale-rollback (next deploy exits 75), and Phase 1 drop before arming.
set -eu
umask 077

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
DEPLOY_SRC="$ROOT/scripts/deploy-fleet.sh"

if command -v shellcheck >/dev/null 2>&1; then
  shellcheck -S warning "$0" || {
    echo "shellcheck failed on $0" >&2
    exit 1
  }
  shellcheck -S warning -e SC3043 "$DEPLOY_SRC" || {
    echo "shellcheck failed on $DEPLOY_SRC" >&2
    exit 1
  }
fi

# Prefer dash (Ubuntu CI /bin/sh) unless KEEL_INBAND_SH_BIN overrides it (e.g. testing /bin/sh).
if [ -n "${KEEL_INBAND_SH_BIN:-}" ]; then
  SH_BIN="$KEEL_INBAND_SH_BIN"
elif command -v dash >/dev/null 2>&1; then
  SH_BIN="dash"
  dash -n "$0" || {
    echo "dash -n failed on $0" >&2
    exit 1
  }
else
  SH_BIN="sh"
fi
export SH_BIN

# Ensure zero bashisms in this suite (shellcheck -S warning enforces SC3043 / no `local`).
if grep -v '^[[:space:]]*#' "$0" | grep -v 'bashism-check-skip' | grep -En '\[\[|\$RANDOM|pipefail' >/dev/null 2>&1; then # bashism-check-skip
  echo "FAIL: non-POSIX bashism detected in $0" >&2
  exit 1
fi

# /tmp ensures clean absolute paths matching [A-Za-z0-9._/-] on macOS and Linux.
TMP=$(mktemp -d "/tmp/keel-inband-test.XXXXXX")
chmod 0700 "$TMP"
BG_KILL_PIDS=""
cleanup() {
  if [ -n "$BG_KILL_PIDS" ]; then
    for _kp in $BG_KILL_PIDS; do
      kill -9 "$_kp" 2>/dev/null || true
    done
  fi
  if [ -f "$TMP/bg_kill_pids" ]; then
    while read -r _kp || [ -n "$_kp" ]; do
      [ -n "$_kp" ] && kill -9 "$_kp" 2>/dev/null || true
    done < "$TMP/bg_kill_pids"
  fi
  rm -rf "$TMP"
}
trap cleanup EXIT HUP INT TERM

fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
ok()   { printf 'ok: %s\n' "$*"; }

file_sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

mkdir -p \
  "$TMP/repo/scripts/init" \
  "$TMP/repo/target/x86_64-unknown-linux-musl/release" \
  "$TMP/repo/target/aarch64-unknown-linux-musl/release" \
  "$TMP/localbin" \
  "$TMP/nodebin" \
  "$TMP/drop_remaining" \
  "$TMP/phase1_drop_after_arm" \
  "$TMP/phase1_drop_before_arm" \
  "$TMP/phase1_drop_129_after_arm" \
  "$TMP/phase1_live_pid_drop" \
  "$TMP/action_lock_78_after_arm" \
  "$TMP/slow_phase1" \
  "$TMP/sever_until_old" \
  "$TMP/force_restore_fail" \
  "$TMP/term_ignore_mode" \
  "$TMP/check_child_signals" \
  "$TMP/send_hup_to_wd" \
  "$TMP/apk_out"
chmod 0700 "$TMP/repo" "$TMP/localbin" "$TMP/nodebin"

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

PKG_VER=$(awk -F'"' '/^version =/{print $2; exit}' "$ROOT/Cargo.toml")
OW_PKG_VER=$(printf '%s' "$PKG_VER" | sed -E 's/-([A-Za-z]+)\.([0-9]+)/_\1\2/g; s/-/_/g')
ROUTER_APK_PKG="keelscale-${OW_PKG_VER}-r1"
[ -n "$PKG_VER" ] || fail "could not parse Cargo.toml version"

# Build minimal valid static ELF64 little-endian AArch64 blobs (with distinct bytes for SHA-256).
make_fake_elf_arm64() {
  _out="$1"
  _tag="$2"
  python3 - "$_out" "$_tag" <<'PY'
import struct, sys
out, tag = sys.argv[1], sys.argv[2].encode("utf-8")
# 64-byte ELF64 LE AArch64 header (e_phnum=0, no PT_INTERP).
hdr = bytearray(64)
hdr[0:6] = b"\x7fELF\x02\x01"
hdr[6] = 1
struct.pack_into("<H", hdr, 16, 2)     # ET_EXEC
struct.pack_into("<H", hdr, 18, 183)   # EM_AARCH64
struct.pack_into("<I", hdr, 20, 1)     # EV_CURRENT
struct.pack_into("<Q", hdr, 32, 64)    # e_phoff
struct.pack_into("<H", hdr, 52, 64)    # e_ehsize
struct.pack_into("<H", hdr, 54, 56)    # e_phentsize
with open(out, "wb") as fh:
    fh.write(hdr)
    fh.write(b"KEEL_TEST_ARM64:" + tag + b"\n")
PY
  chmod 0755 "$_out"
}

make_fake_keelscaled_script() {
  _dst="$1"
  _arch_tag="$2"
  _ver="$3"
  _behavior="$4"
  cat > "$_dst" <<EOF
#!/bin/sh
# TEST_STATIC_ELF_${_arch_tag}
set -eu
R="\${KEEL_DEPLOY_NODE_TEST_ROOT:?}"
VER="$_ver"
BEHAVIOR="$_behavior"
cmd="\${1:-}"
case "\$cmd" in
  status)
    if [ ! -f "\$R/state/keelscaled.active" ] || [ ! -f "\$R/run/keelscaled.pid" ]; then
      echo '{"backend_state": "Stopped"}'
      exit 0
    fi
    pid=\$(cat "\$R/run/keelscaled.pid" 2>/dev/null || true)
    if [ -z "\$pid" ] || [ ! -d "\$R/proc/\$pid" ]; then
      echo '{"backend_state": "Stopped"}'
      exit 0
    fi
    case "\$BEHAVIOR" in
      good)
        printf '{"backend_state": "Running", "version": "%s"}\n' "\$VER"
        ;;
      broken)
        printf '{"backend_state": "Starting", "version": "%s"}\n' "\$VER"
        ;;
      one_tick)
        if [ ! -f "\$R/state/one_tick_seen.\$pid" ]; then
          : > "\$R/state/one_tick_seen.\$pid"
          printf '{"backend_state": "Running", "version": "%s"}\n' "\$VER"
        else
          # Simulate crash after tick 1 false-positive Running!
          rm -f "\$R/state/keelscaled.active" "\$R/run/keelscaled.pid"
          rm -rf "\$R/proc/\$pid"
          echo '{"backend_state": "Stopped"}'
          exit 1
        fi
        ;;
      *)
        exit 1
        ;;
    esac
    exit 0
    ;;
  *)
    printf 'keelscaled-mock %s\n' "\$VER"
    exit 0
    ;;
esac
EOF
  chmod 0755 "$_dst"
}

# Build test artifacts
make_fake_elf_arm64 "$TMP/elf-arm64-old" "v0.9.8-old"
make_fake_elf_arm64 "$TMP/elf-arm64-good" "v0.9.9-good"
make_fake_elf_arm64 "$TMP/elf-arm64-broken" "v0.9.9-broken"
make_fake_elf_arm64 "$TMP/elf-arm64-onetick" "v0.9.9-onetick"

OLD_ARM_SHA=$(file_sha256 "$TMP/elf-arm64-old")
GOOD_ARM_SHA=$(file_sha256 "$TMP/elf-arm64-good")
BROKEN_ARM_SHA=$(file_sha256 "$TMP/elf-arm64-broken")
ONETICK_ARM_SHA=$(file_sha256 "$TMP/elf-arm64-onetick")

sh "$ROOT/scripts/package-openwrt.sh" \
  --bin "$TMP/elf-arm64-good" \
  --arch aarch64_cortex-a53 \
  --version "$OW_PKG_VER" \
  --release 1 \
  --out-dir "$TMP/apk_out" >/dev/null
APK_GOOD="$TMP/apk_out/keelscale-${OW_PKG_VER}-r1-aarch64_cortex-a53.apk"

mkdir -p "$TMP/apk_broken" "$TMP/apk_onetick"
sh "$ROOT/scripts/package-openwrt.sh" \
  --bin "$TMP/elf-arm64-broken" \
  --arch aarch64_cortex-a53 \
  --version "$OW_PKG_VER" \
  --release 1 \
  --out-dir "$TMP/apk_broken" >/dev/null
APK_BROKEN="$TMP/apk_broken/keelscale-${OW_PKG_VER}-r1-aarch64_cortex-a53.apk"

sh "$ROOT/scripts/package-openwrt.sh" \
  --bin "$TMP/elf-arm64-onetick" \
  --arch aarch64_cortex-a53 \
  --version "$OW_PKG_VER" \
  --release 1 \
  --out-dir "$TMP/apk_onetick" >/dev/null
APK_ONETICK="$TMP/apk_onetick/keelscale-${OW_PKG_VER}-r1-aarch64_cortex-a53.apk"

make_fake_keelscaled_script "$TMP/x86-old" "X86_64" "0.9.8" "good"
make_fake_keelscaled_script "$TMP/x86-good" "X86_64" "$PKG_VER" "good"
make_fake_keelscaled_script "$TMP/x86-broken" "X86_64" "$PKG_VER" "broken"
make_fake_keelscaled_script "$TMP/x86-onetick" "X86_64" "$PKG_VER" "one_tick"

OLD_X86_SHA=$(file_sha256 "$TMP/x86-old")
GOOD_X86_SHA=$(file_sha256 "$TMP/x86-good")

REAL_PROCD_SHA=$(file_sha256 "$ROOT/scripts/init/keelscaled.procd")
REAL_SWITCH_SHA=$(file_sha256 "$ROOT/scripts/keelscale-switch.sh")
REAL_SVC_SHA=$(file_sha256 "$ROOT/scripts/init/keelscaled.service")
REAL_OPENRC_SHA=$(file_sha256 "$ROOT/scripts/init/keelscaled.openrc")

# Local mock tools: file, ssh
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
printf '%s\n' "$cmd_bytes" >> "$TEST_TMP/ssh_cmd_bytes.log"
# Enforce OpenWrt Dropbear MAX_CMD_LEN (9000 bytes) on every SSH exec request.
if [ "$cmd_bytes" -gt 9000 ]; then
  echo "mock ssh (dropbear): Exit: String too long (${cmd_bytes} > 9000)" >&2
  exit 255
fi
node="${target#*@}"
node_root="$TEST_TMP/nodes/$node/root"
[ -d "$node_root" ] || { echo "mock ssh: unknown host $node" >&2; exit 255; }

in_file=""
inspect_cmd="$remote_cmd"
if [ "$stdin_null" = "0" ]; then
  case "$remote_cmd" in
    *"_ks_s=\$(cat)"*)
      in_file="$TEST_TMP/ssh_in.$$"
      cat > "$in_file"
      if [ -f "$TEST_TMP/truncate_stdin_once/$node" ]; then
        rm -f "$TEST_TMP/truncate_stdin_once/$node"
        # Strip final 2 lines (removing EOF sentinel trailer) to simulate mid-stream TCP reset.
        sed '$d' "$in_file" | sed '$d' > "${in_file}.trunc"
        mv -f "${in_file}.trunc" "$in_file"
      elif [ -f "$TEST_TMP/truncate_phase1_stdin_once/$node" ] && grep -q 'phase1\.pid' "$in_file" 2>/dev/null; then
        rm -f "$TEST_TMP/truncate_phase1_stdin_once/$node"
        # Truncate Phase 1 mid-script AFTER `apk add` (`sed '/OLD_PIDS=/,$d'`, stripping EOF sentinel)
        # so any partial execution before EOF check would mutate the router binary and apk state!
        grep -q 'OLD_PIDS=' "$in_file" || { echo "mock ssh: missing OLD_PIDS= marker in Phase 1 stdin" >&2; exit 96; }
        sed '/OLD_PIDS=/,$d' "$in_file" > "${in_file}.trunc"
        mv -f "${in_file}.trunc" "$in_file"
      fi
      inspect_cmd="$remote_cmd
$(cat "$in_file")"
      ;;
  esac
fi

# Safety guard: refuse any remote command that does not honor KEEL_DEPLOY_NODE_TEST_ROOT.
case "$inspect_cmd" in
  *KEEL_DEPLOY_NODE_TEST_ROOT*) ;;
  *)
    [ -z "$in_file" ] || rm -f "$in_file"
    echo "mock ssh: refusing remote command without KEEL_DEPLOY_NODE_TEST_ROOT guard" >&2
    exit 97
    ;;
esac

# Simulate Phase 1 SSH drop before arming (watchdog.pid absent, RB absent).
if [ -f "$TEST_TMP/phase1_drop_before_arm/$node" ]; then
  case "$inspect_cmd" in
    *watchdog.sh*)
      rm -f "$TEST_TMP/phase1_drop_before_arm/$node"
      [ -z "$in_file" ] || rm -f "$in_file"
      echo "mock ssh: simulated drop before arming on $node" >&2
      exit 255
      ;;
  esac
fi

# Simulate in-band tunnel outage during Phase 2 reconnect polling.
is_phase2_poll=0
case "$inspect_cmd" in
  *keelscale-commit-*) is_phase2_poll=1 ;;
esac

if [ "$is_phase2_poll" = "1" ]; then
  printf 'poll\n' >> "$TEST_TMP/poll_count.$node"
  # Sever SSH completely until old 0.9.8 binary is restored and Running!
  if [ -f "$TEST_TMP/sever_until_old/$node" ]; then
    want_old=$(cat "$TEST_TMP/sever_until_old/$node")
    cur_sha=""
    if [ -f "$node_root/usr/local/bin/keelscaled" ]; then
      cur_sha=$("$TEST_TMP/nodebin/sha256sum" "$node_root/usr/local/bin/keelscaled" | awk '{print $1}')
    fi
    cur_ok=0
    if [ "$cur_sha" = "$want_old" ] && [ -f "$node_root/state/keelscaled.active" ]; then
      cur_pid=$(cat "$node_root/run/keelscaled.pid" 2>/dev/null || true)
      if [ -n "$cur_pid" ] && [ -d "$node_root/proc/$cur_pid" ]; then
        cur_ok=1
      fi
    fi
    if [ "$cur_ok" != "1" ]; then
      [ -z "$in_file" ] || rm -f "$in_file"
      printf 'sever_drop\n' >> "$TEST_TMP/drop_log.$node"
      echo "mock ssh: tunnel severed on $node (awaiting local watchdog recovery)" >&2
      exit 255
    fi
  fi
  if [ -f "$TEST_TMP/drop_remaining/$node" ]; then
    rem=$(cat "$TEST_TMP/drop_remaining/$node")
    if [ "$rem" -gt 0 ]; then
      rem=$((rem - 1))
      printf '%s\n' "$rem" > "$TEST_TMP/drop_remaining/$node"
      [ -z "$in_file" ] || rm -f "$in_file"
      printf 'transient_drop\n' >> "$TEST_TMP/drop_log.$node"
      echo "mock ssh: transient tunnel drop (rc=255) on $node" >&2
      exit 255
    fi
  fi
fi

export MOCK_NODE="$node"
export KEEL_DEPLOY_NODE_TEST_ROOT="$node_root"
export PATH="$TEST_TMP/nodebin:$PATH"

# Simulate mid-Phase-1 SSH drop while the real Phase 1 process is still alive (phase1.pid).
if [ -f "$TEST_TMP/phase1_live_pid_drop/$node" ]; then
  case "$inspect_cmd" in
    *phase1.pid*)
      rm -f "$TEST_TMP/phase1_live_pid_drop/$node"
      export MOCK_NODE="$node"
      export KEEL_DEPLOY_NODE_TEST_ROOT="$node_root"
      export PATH="$TEST_TMP/nodebin:$PATH"
      if [ -n "$in_file" ]; then
        (
          exec <"$in_file" >/dev/null 2>&1
          rm -f "$in_file"
          "$SH_BIN" -c "$remote_cmd"
        ) &
        in_file=""
      else
        (
          exec </dev/null >/dev/null 2>&1
          "$SH_BIN" -c "$remote_cmd"
        ) &
      fi
      _p1_wait=0
      while [ ! -s "$node_root/var/run/keelscale-rollback/phase1.pid" ] && [ "$_p1_wait" -lt 20 ]; do
        sleep 1
        _p1_wait=$((_p1_wait + 1))
      done
      printf 'phase1_live_pid_drop\n' >> "$TEST_TMP/drop_log.$node"
      echo "mock ssh: simulated mid-Phase-1 disconnect with live phase1.pid on $node" >&2
      exit 255
      ;;
  esac
fi

rc=0
out_file="$TEST_TMP/ssh_out.$$"
if [ "$stdin_null" = "1" ]; then
  "$SH_BIN" -c "$remote_cmd" </dev/null >"$out_file" || rc=$?
elif [ -n "$in_file" ]; then
  "$SH_BIN" -c "$remote_cmd" <"$in_file" >"$out_file" || rc=$?
  rm -f "$in_file"
else
  "$SH_BIN" -c "$remote_cmd" >"$out_file" || rc=$?
fi

# If Phase 1 just armed the watchdog and test requested mid-handoff rc=255 or rc=129, simulate it!
if [ "$rc" -eq 0 ] && [ -f "$TEST_TMP/phase1_drop_129_after_arm/$node" ] && grep -q 'WATCHDOG_ARMED' "$out_file" 2>/dev/null; then
  rm -f "$TEST_TMP/phase1_drop_129_after_arm/$node"
  rm -f "$out_file"
  printf 'phase1_handoff_129\n' >> "$TEST_TMP/drop_log.$node"
  echo "mock ssh: simulated Phase 1 SIGHUP exit (rc=129) on $node" >&2
  exit 129
fi
if [ "$rc" -eq 0 ] && [ -f "$TEST_TMP/phase1_drop_after_arm/$node" ] && grep -q 'WATCHDOG_ARMED' "$out_file" 2>/dev/null; then
  rm -f "$TEST_TMP/phase1_drop_after_arm/$node"
  rm -f "$out_file"
  printf 'phase1_handoff_drop\n' >> "$TEST_TMP/drop_log.$node"
  echo "mock ssh: simulated Phase 1 mid-restart disconnect (rc=255) on $node" >&2
  exit 255
fi

if [ "$rc" -eq 0 ] && [ -f "$TEST_TMP/action_lock_78_after_arm/$node" ] && grep -q 'WATCHDOG_ARMED' "$out_file" 2>/dev/null; then
  rm -f "$TEST_TMP/action_lock_78_after_arm/$node"
  rm -f "$out_file"
  cp -f "$node_root/var/run/keelscale-rollback/watchdog.sh" "$TEST_TMP/saved_wd.$node"
  _al_i=0
  _cf_path=""
  while [ "$_al_i" -lt 20 ]; do
    _cf_path=$(find "$node_root/var/run" -maxdepth 1 -name 'keelscale-commit-*' 2>/dev/null | head -n 1 || true)
    if [ -n "$_cf_path" ] && [ ! -e "$node_root/var/run/keelscale-rollback" ]; then
      break
    fi
    sleep 1
    _al_i=$((_al_i + 1))
  done
  [ -n "$_cf_path" ] || { echo "mock ssh: timed out waiting for COMMITTED_OK before 78 race" >&2; exit 95; }
  _al_tok="${_cf_path##*keelscale-commit-}"
  mkdir -m 0700 "$node_root/var/run/keelscale-rollback" "$node_root/var/run/keelscale-rollback/action.lock"
  printf '%s\n' "$_al_tok" > "$node_root/var/run/keelscale-rollback/owner"
  : > "$node_root/var/run/keelscale-rollback/applied"
  mv -f "$TEST_TMP/saved_wd.$node" "$node_root/var/run/keelscale-rollback/watchdog.sh"
  chmod 0700 "$node_root/var/run/keelscale-rollback/watchdog.sh"
  : > "$TEST_TMP/cleanup_rb_after_78.$node"
  echo "mock ssh: simulated non-zero Phase 1 exit during concurrent watchdog commit" >&2
  exit 1
fi
if [ "$rc" -eq 78 ] && [ -f "$TEST_TMP/cleanup_rb_after_78.$node" ]; then
  rm -f "$TEST_TMP/cleanup_rb_after_78.$node"
  rm -rf "$node_root/var/run/keelscale-rollback"
fi

cat "$out_file"
rm -f "$out_file"
exit "$rc"
SH
chmod 0755 "$TMP/localbin/file" "$TMP/localbin/ssh"

# Remote nodebin mocks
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
if [ "${1:-}" = "-m" ] && [ -n "${KEEL_DEPLOY_NODE_TEST_ROOT:-}" ] && [ -f "$KEEL_DEPLOY_NODE_TEST_ROOT/.arch" ]; then
  cat "$KEEL_DEPLOY_NODE_TEST_ROOT/.arch"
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
elif [ -x /sbin/sha256sum ]; then
  exec /sbin/sha256sum "$@"
else
  exec /usr/bin/shasum -a 256 "$@"
fi
SH

cat > "$TMP/nodebin/chown" <<'SH'
#!/bin/sh
set -eu
if [ -n "${MOCK_NODE:-}" ] && [ -f "$TEST_TMP/slow_phase1/$MOCK_NODE" ] && [ -s "${KEEL_DEPLOY_NODE_TEST_ROOT:-/nonexistent}/var/run/keelscale-rollback/phase1.pid" ]; then
  rm -f "$TEST_TMP/slow_phase1/$MOCK_NODE"
  sleep 3
fi
exit 0
SH

cat > "$TMP/nodebin/pidof" <<'SH'
#!/bin/sh
set -eu
R="${KEEL_DEPLOY_NODE_TEST_ROOT:?}"
proc="${1:-}"
if [ -f "$R/state/${proc}.active" ] && [ -f "$R/run/${proc}.pid" ]; then
  _p=$(cat "$R/run/${proc}.pid" 2>/dev/null || true)
  if [ -n "$_p" ] && [ -f "$R/state/real_daemon_pid" ] && [ "$(cat "$R/state/real_daemon_pid" 2>/dev/null || true)" = "$_p" ]; then
    if ! kill -0 "$_p" 2>/dev/null; then
      exit 1
    fi
  fi
  [ -n "$_p" ] && printf '%s\n' "$_p" && exit 0
fi
exit 1
SH

cat > "$TMP/nodebin/pgrep" <<'SH'
#!/bin/sh
set -eu
[ "${1:-}" = "-x" ] && shift
exec pidof "$@"
SH

cat > "$TMP/nodebin/sim-restart-keelscaled" <<'SH'
#!/bin/sh
set -eu
R="${KEEL_DEPLOY_NODE_TEST_ROOT:?}"
if [ -f "$TEST_TMP/check_child_signals/${MOCK_NODE:-none}" ]; then
  python3 -c 'import signal; print(int(signal.getsignal(signal.SIGHUP)==signal.SIG_IGN), int(signal.getsignal(signal.SIGINT)==signal.SIG_IGN), int(signal.getsignal(signal.SIGTERM)==signal.SIG_IGN))' > "$R/state/child_sig_ign"
fi
if [ -f "$TEST_TMP/send_hup_to_wd/${MOCK_NODE:-none}" ] && [ -f "$R/var/run/keelscale-rollback/watchdog.pid" ]; then
  _wdp=$(cat "$R/var/run/keelscale-rollback/watchdog.pid" 2>/dev/null || true)
  if [ -n "$_wdp" ]; then
    rm -f "$TEST_TMP/send_hup_to_wd/${MOCK_NODE:-none}"
    kill -HUP "$_wdp" 2>/dev/null || true
    printf 'hup_sent %s\n' "$_wdp" >> "$R/state/events.log"
  fi
fi
old_pid=$(cat "$R/run/keelscaled.pid" 2>/dev/null || echo 1000)
if [ -d "$R/proc/$old_pid" ]; then
  rm -rf "$R/proc/$old_pid"
fi
rm -f "$R/state/real_daemon_pid"
if [ -f "$TEST_TMP/term_ignore_mode/${MOCK_NODE:-none}" ] && grep -q '^BEHAVIOR="broken"$' "$R/usr/local/bin/keelscaled" 2>/dev/null; then
  sh -c 'trap "" TERM; exec sleep 90' </dev/null >/dev/null 2>&1 &
  new_pid=$!
  printf '%s\n' "$new_pid" >> "$TEST_TMP/bg_kill_pids"
  printf '%s\n' "$new_pid" > "$R/state/real_daemon_pid"
else
  new_pid=$((old_pid + 1))
fi
mkdir -p "$R/proc/$new_pid/ns"
ln -s "mnt:[4026531840]" "$R/proc/$new_pid/ns/mnt"
printf 'Name:\tkeelscaled\nState:\tS (sleeping)\nUid:\t0\t0\t0\t0\n' > "$R/proc/$new_pid/status"
printf '/usr/local/bin/keelscaled\000--state-dir\000/etc/keelscale\000' > "$R/proc/$new_pid/cmdline"
printf '%s\n' "$new_pid" > "$R/run/keelscaled.pid"
: > "$R/state/keelscaled.active"
printf 'restart %s->%s\n' "$old_pid" "$new_pid" >> "$R/state/events.log"
SH

cat > "$TMP/nodebin/systemctl" <<'SH'
#!/bin/sh
set -eu
R="${KEEL_DEPLOY_NODE_TEST_ROOT:?}"
[ "$(cat "$R/.init")" = "systemd" ] || { echo "systemctl called on non-systemd node" >&2; exit 1; }
op="${1:-}"
shift || true
u="${1:-}"
u="${u%.service}"
case "$op" in
  daemon-reload) exit 0 ;;
  is-active) [ "${1:-}" = "--quiet" ] && u="${2%.service}"; [ -f "$R/state/${u}.active" ] ;;
  is-enabled) [ "${1:-}" = "--quiet" ] && u="${2%.service}"; [ -f "$R/state/${u}.enabled" ] ;;
  enable) : > "$R/state/${u}.enabled" ;;
  disable) rm -f "$R/state/${u}.enabled" ;;
  stop)
    if [ "$u" = "keelscaled" ] && [ -f "$R/state/real_daemon_pid" ]; then
      _rp=$(cat "$R/state/real_daemon_pid" 2>/dev/null || true)
      if [ -n "$_rp" ]; then
        kill -TERM "$_rp" 2>/dev/null || true
        sleep 1
        if kill -0 "$_rp" 2>/dev/null; then
          printf 'stop_term_ignored %s\n' "$_rp" >> "$R/state/events.log"
          exit 0
        fi
      fi
    fi
    printf 'stop %s\n' "$u" >> "$R/state/events.log"
    rm -f "$R/state/${u}.active"
    if [ "$u" = "keelscaled" ] && [ -f "$R/run/keelscaled.pid" ]; then
      _op=$(cat "$R/run/keelscaled.pid" 2>/dev/null || true)
      [ -z "$_op" ] || rm -rf "$R/proc/$_op"
      rm -f "$R/run/keelscaled.pid" "$R/state/real_daemon_pid"
    fi
    ;;
  start|restart)
    if [ "$u" = "keelscaled" ] && [ -f "$TEST_TMP/force_restore_fail/${MOCK_NODE:-none}" ] && grep -q '^BEHAVIOR="good"$' "$R/usr/local/bin/keelscaled" 2>/dev/null; then
      printf 'restart_refused %s\n' "$u" >> "$R/state/events.log"
      exit 1
    fi
    if [ "$u" = "keelscaled" ]; then
      sim-restart-keelscaled
    else
      : > "$R/state/${u}.active"
    fi
    ;;
  *) echo "mock systemctl: unsupported op $op" >&2; exit 1 ;;
esac
SH

cat > "$TMP/nodebin/rc-service" <<'SH'
#!/bin/sh
set -eu
R="${KEEL_DEPLOY_NODE_TEST_ROOT:?}"
[ "$(cat "$R/.init")" = "openrc" ] || { echo "rc-service called on non-openrc node" >&2; exit 1; }
svc="${1%.service}"
op="$2"
case "$op" in
  status) [ -f "$R/state/${svc}.active" ] ;;
  stop)
    printf 'stop %s\n' "$svc" >> "$R/state/events.log"
    rm -f "$R/state/${svc}.active"
    if [ "$svc" = "keelscaled" ] && [ -f "$R/run/keelscaled.pid" ]; then
      _op=$(cat "$R/run/keelscaled.pid" 2>/dev/null || true)
      [ -z "$_op" ] || rm -rf "$R/proc/$_op"
      rm -f "$R/run/keelscaled.pid"
    fi
    ;;
  start|restart)
    if [ "$svc" = "keelscaled" ]; then
      sim-restart-keelscaled
    else
      : > "$R/state/${svc}.active"
    fi
    ;;
  *) echo "mock rc-service: unsupported op $op" >&2; exit 1 ;;
esac
SH

cat > "$TMP/nodebin/rc-update" <<'SH'
#!/bin/sh
set -eu
R="${KEEL_DEPLOY_NODE_TEST_ROOT:?}"
op="$1"
case "$op" in
  show)
    for f in "$R"/state/*.enabled; do
      [ -e "$f" ] || continue
      printf ' %s | default\n' "$(basename "$f" .enabled)"
    done
    ;;
  add) : > "$R/state/$2.enabled" ;;
  del) rm -f "$R/state/$2.enabled" ;;
esac
SH

cat > "$TMP/nodebin/apk" <<'SH'
#!/bin/sh
set -eu
R="${KEEL_DEPLOY_NODE_TEST_ROOT:?}"
op="${1:-}"
shift || true
case "$op" in
  info)
    if [ "${1:-}" = "-e" ] && [ "${2:-}" = "keelscale" ]; then
      [ -f "$R/state/apk.pkg" ]
      exit $?
    fi
    exit 1
    ;;
  list)
    if [ "${1:-}" = "-I" ] && [ "${2:-}" = "keelscale" ] && [ -f "$R/state/apk.pkg" ]; then
      cat "$R/state/apk.pkg"
      exit 0
    fi
    exit 0
    ;;
  del)
    rm -f "$R/state/apk.pkg"
    exit 0
    ;;
  add)
    apk_path=""
    for arg in "$@"; do apk_path="$arg"; done
    [ -f "$apk_path" ] || { echo "mock apk: missing $apk_path" >&2; exit 1; }
    # Verify no-restart sentinel is honored during Phase 1!
    [ -f "$R/var/run/keelscale-deploy/no-restart" ] || {
      echo "mock apk: missing no-restart sentinel during apk add" >&2
      exit 1
    }
    python3 - "$apk_path" "$R" <<'PY'
import gzip, io, os, sys, tarfile, zlib
apk_path, root = sys.argv[1], sys.argv[2]
raw = open(apk_path, "rb").read()
d = zlib.decompressobj(16 + zlib.MAX_WBITS)
d.decompress(raw)
data_gz = d.unused_data
data_tar = gzip.decompress(data_gz)
pkgver = ""
ctrl_tar = gzip.decompress(raw[:len(raw) - len(data_gz)])
with tarfile.open(fileobj=io.BytesIO(ctrl_tar + b"\x00" * 1024), mode="r:") as ctf:
    for ln in ctf.extractfile(".PKGINFO").read().decode("utf-8").splitlines():
        if ln.startswith("pkgver = "):
            pkgver = ln.split(" = ", 1)[1].strip()
with tarfile.open(fileobj=io.BytesIO(data_tar), mode="r:") as dtf:
    for m in dtf.getmembers():
        dst = os.path.join(root, m.name.lstrip("/"))
        if m.isdir():
            os.makedirs(dst, exist_ok=True)
        elif m.isfile():
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            data = dtf.extractfile(m).read()
            if os.path.islink(dst):
                os.unlink(dst)
            with open(dst, "wb") as fh:
                fh.write(data)
            os.chmod(dst, m.mode & 0o7777)
        elif m.issym():
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            if os.path.lexists(dst):
                os.unlink(dst)
            os.symlink(m.linkname, dst)
with open(os.path.join(root, "state", "apk.pkg"), "w", encoding="utf-8") as fh:
    fh.write(f"keelscale-{pkgver}\n")
PY
    exit 0
    ;;
  *)
    echo "mock apk: unsupported op $op" >&2
    exit 1
    ;;
esac
SH

chmod 0755 "$TMP/localbin/file" "$TMP/localbin/ssh" \
  "$TMP/nodebin/sudo" "$TMP/nodebin/uname" "$TMP/nodebin/sha256sum" \
  "$TMP/nodebin/chown" "$TMP/nodebin/pidof" "$TMP/nodebin/pgrep" \
  "$TMP/nodebin/sim-restart-keelscaled" "$TMP/nodebin/systemctl" \
  "$TMP/nodebin/rc-service" "$TMP/nodebin/rc-update" "$TMP/nodebin/apk"

# Mock known_hosts and fleet.env
printf 'r1 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB\n' > "$TMP/known_hosts"
chmod 0600 "$TMP/known_hosts"

cat > "$TMP/fleet.env" <<EOF
FLEET_CONFIGURED=1
FLEET_SSH_KNOWN_HOSTS=$TMP/known_hosts
FLEET_CANARY_NODES=""
FLEET_VPS_NODES="n-sys n-orc"
FLEET_ROUTER_NODES="r1"
FLEET_X86_OPENRC_SUDO_NODES="n-orc"
FLEET_X86_SYSTEMD_NODES="n-sys"
FLEET_ARM_SYSTEMD_NODES=""
FLEET_ARM_PROCD_NODES="r1"
EOF
chmod 0600 "$TMP/fleet.env"

reset_nodes() {
  if [ -f "$TMP/bg_kill_pids" ]; then
    while read -r _kp || [ -n "$_kp" ]; do
      [ -n "$_kp" ] && kill -9 "$_kp" 2>/dev/null || true
    done < "$TMP/bg_kill_pids"
    rm -f "$TMP/bg_kill_pids"
  fi
  rm -rf "$TMP/nodes" "$TMP/drop_remaining"/* "$TMP/phase1_drop_after_arm"/* \
    "$TMP/phase1_drop_before_arm"/* "$TMP/phase1_drop_129_after_arm"/* \
    "$TMP/phase1_live_pid_drop"/* "$TMP/action_lock_78_after_arm"/* "$TMP/slow_phase1"/* \
    "$TMP/sever_until_old"/* "$TMP/force_restore_fail"/* \
    "$TMP/term_ignore_mode"/* "$TMP/check_child_signals"/* "$TMP/send_hup_to_wd"/* \
    "$TMP"/poll_count.* "$TMP"/drop_log.* "$TMP"/cleanup_rb_after_78.* "$TMP/sudo.log"

  # 1) r1: OpenWrt procd + apk router (aarch64)
  R="$TMP/nodes/r1/root"
  mkdir -p "$R/usr/local/bin" "$R/usr/local/sbin" "$R/usr/bin" \
    "$R/etc/init.d" "$R/etc/rc.d" "$R/etc/keelscale" "$R/var/run" \
    "$R/run" "$R/state" "$R/proc/1/ns" "$R/proc/3001/ns"
  printf 'aarch64\n' > "$R/.arch"
  printf 'procd\n' > "$R/.init"
  : > "$R/etc/openwrt_release"
  cp -f "$TMP/elf-arm64-old" "$R/usr/local/bin/keelscaled"
  chmod 0755 "$R/usr/local/bin/keelscaled"
  ln -sf keelscaled "$R/usr/local/bin/keel"
  ln -sf ../local/bin/keelscaled "$R/usr/bin/keel"
  printf '#!/bin/sh /etc/rc.common\n# old-procd-0.9.8\n' > "$R/etc/init.d/keelscaled"
  chmod 0755 "$R/etc/init.d/keelscaled"
  printf '#!/bin/sh\n# old-switch-0.9.8\n' > "$R/usr/local/sbin/keelscale-switch.sh"
  chmod 0755 "$R/usr/local/sbin/keelscale-switch.sh"
  printf 'keelscale-0.9.8-r1\n' > "$R/state/apk.pkg"
  : > "$R/state/keelscaled.active"
  : > "$R/state/keelscaled.enabled"
  : > "$R/etc/rc.d/S80keelscaled"
  printf '3001\n' > "$R/run/keelscaled.pid"
  ln -s "mnt:[4026531840]" "$R/proc/3001/ns/mnt"
  printf 'Name:\tkeelscaled\nState:\tS (sleeping)\nUid:\t0\t0\t0\t0\n' > "$R/proc/3001/status"
  printf '/usr/local/bin/keelscaled\000--state-dir\000/etc/keelscale\000' > "$R/proc/3001/cmdline"
  cat > "$R/state/sha_behavior" <<EOF
$OLD_ARM_SHA good
$GOOD_ARM_SHA good
$BROKEN_ARM_SHA broken
$ONETICK_ARM_SHA one_tick
EOF
  # Mock /etc/rc.common for procd init dispatch in isolated test root
  cat > "$R/etc/rc.common" <<'SH_RC'
#!/bin/sh
set -eu
R="${KEEL_DEPLOY_NODE_TEST_ROOT:?}"
init_file="$1"
op="$2"
[ -f "$init_file" ] || exit 1
svc=$(basename "$init_file")
case "$op" in
  running) [ -f "$R/state/${svc}.active" ] ;;
  enable)
    : > "$R/state/${svc}.enabled"
    [ "$svc" = "keelscaled" ] && : > "$R/etc/rc.d/S80keelscaled"
    ;;
  disable)
    rm -f "$R/state/${svc}.enabled"
    [ "$svc" = "keelscaled" ] && rm -f "$R/etc/rc.d/S80keelscaled"
    ;;
  stop)
    printf 'stop %s\n' "$svc" >> "$R/state/events.log"
    rm -f "$R/state/${svc}.active"
    if [ "$svc" = "keelscaled" ] && [ -f "$R/run/keelscaled.pid" ]; then
      _op=$(cat "$R/run/keelscaled.pid" 2>/dev/null || true)
      [ -z "$_op" ] || rm -rf "$R/proc/$_op"
      rm -f "$R/run/keelscaled.pid"
    fi
    ;;
  start|restart)
    if [ "$svc" = "keelscaled" ]; then
      sim-restart-keelscaled
    else
      : > "$R/state/${svc}.active"
    fi
    ;;
  *) exit 1 ;;
esac
SH_RC
  chmod 0755 "$R/etc/rc.common"
  # Mock keel.mock for ELF64 .apk router in unprivileged non-ARM test host
  cat > "$R/usr/local/bin/keel.mock" <<'SH_KM'
#!/bin/sh
set -eu
R="${KEEL_DEPLOY_NODE_TEST_ROOT:?}"
[ "${1:-}" = "status" ] || exit 1
if [ ! -f "$R/state/keelscaled.active" ] || [ ! -f "$R/run/keelscaled.pid" ]; then
  echo '{"backend_state": "Stopped"}'
  exit 0
fi
pid=$(cat "$R/run/keelscaled.pid" 2>/dev/null || true)
if [ -z "$pid" ] || [ ! -d "$R/proc/$pid" ]; then
  echo '{"backend_state": "Stopped"}'
  exit 0
fi
sha=$(sha256sum "$R/usr/local/bin/keelscaled" | awk '{print $1}')
beh=$(awk -v s="$sha" '$1==s{print $2; exit}' "$R/state/sha_behavior" 2>/dev/null || true)
case "$beh" in
  good)
    echo '{"backend_state": "Running"}'
    ;;
  broken)
    echo '{"backend_state": "Starting"}'
    ;;
  one_tick)
    if [ ! -f "$R/state/one_tick_seen.$pid" ]; then
      : > "$R/state/one_tick_seen.$pid"
      echo '{"backend_state": "Running"}'
    else
      rm -f "$R/state/keelscaled.active" "$R/run/keelscaled.pid"
      rm -rf "$R/proc/$pid"
      echo '{"backend_state": "Stopped"}'
      exit 1
    fi
    ;;
  *)
    exit 1
    ;;
esac
SH_KM
  chmod 0755 "$R/usr/local/bin/keel.mock"

  # 2) n-sys (systemd, root) and n-orc (openrc, sudo)
  for nd in n-sys n-orc; do
    R="$TMP/nodes/$nd/root"
    mkdir -p "$R/usr/local/bin" "$R/usr/local/sbin" "$R/etc/systemd/system" \
      "$R/etc/init.d" "$R/var/run" "$R/run" "$R/state" "$R/proc/1/ns" "$R/proc/4001/ns"
    printf 'x86_64\n' > "$R/.arch"
    cp -f "$TMP/x86-old" "$R/usr/local/bin/keelscaled"
    chmod 0755 "$R/usr/local/bin/keelscaled"
    ln -sf keelscaled "$R/usr/local/bin/keel"
    printf '#!/bin/sh\n# old-switch-0.9.8\n' > "$R/usr/local/sbin/keelscale-switch.sh"
    chmod 0755 "$R/usr/local/sbin/keelscale-switch.sh"
    if [ "$nd" = "n-sys" ]; then
      printf 'systemd\n' > "$R/.init"
      printf '# old-systemd-unit-0.9.8\n' > "$R/etc/systemd/system/keelscaled.service"
    else
      printf 'openrc\n' > "$R/.init"
      printf '#!/sbin/openrc-run\n# old-openrc-0.9.8\n' > "$R/etc/init.d/keelscaled"
      chmod 0755 "$R/etc/init.d/keelscaled"
    fi
    : > "$R/state/keelscaled.active"
    : > "$R/state/keelscaled.enabled"
    printf '4001\n' > "$R/run/keelscaled.pid"
    ln -s "mnt:[4026531840]" "$R/proc/4001/ns/mnt"
    printf 'Name:\tkeelscaled\nState:\tS (sleeping)\nUid:\t0\t0\t0\t0\n' > "$R/proc/4001/status"
    printf '/usr/local/bin/keelscaled\000--state-dir\000/var/lib/keelscale\000' > "$R/proc/4001/cmdline"
  done
}

run_deploy() {
  TEST_TMP="$TMP" \
  KEEL_FLEET_ENV="$TMP/fleet.env" \
  KEEL_DEPLOY_NODE_TEST_ROOT="$TMP/nodes" \
  KEEL_DEPLOY_COMMIT_MARKER_TTL_SECS="${KEEL_DEPLOY_COMMIT_MARKER_TTL_SECS:-5}" \
  PATH="$TMP/localbin:$PATH" \
  "$SH_BIN" "$TMP/repo/scripts/deploy-fleet.sh" --no-build --skip-smoke "$@"
}

# ---------------------------------------------------------------------------
# Scenario 1: In-band .apk router upgrade with 3 transient SSH rc=255 drops
# ---------------------------------------------------------------------------
reset_nodes
printf '3\n' > "$TMP/drop_remaining/r1"
OUT="$TMP/out.1"
if ! run_deploy --stage routers --nodes r1 --apk "$APK_GOOD" >"$OUT" 2>&1; then
  cat "$OUT" >&2
  fail "Scenario 1: expected .apk router upgrade to succeed despite 3 transient SSH 255 drops"
fi
grep -q 'UPDATED OK via apk' "$OUT" || { cat "$OUT" >&2; fail "Scenario 1: missing 'UPDATED OK via apk'"; }
[ "$(wc -l < "$TMP/drop_log.r1" | tr -d ' ')" -eq 3 ] || fail "Scenario 1: expected exactly 3 transient drops"
R1="$TMP/nodes/r1/root"
[ "$(file_sha256 "$R1/usr/local/bin/keelscaled")" = "$GOOD_ARM_SHA" ] || fail "Scenario 1: router binary SHA mismatch"
[ "$(file_sha256 "$R1/etc/init.d/keelscaled")" = "$REAL_PROCD_SHA" ] || fail "Scenario 1: router init SHA mismatch"
[ "$(file_sha256 "$R1/usr/local/sbin/keelscale-switch.sh")" = "$REAL_SWITCH_SHA" ] || fail "Scenario 1: router switch SHA mismatch"
[ "$(cat "$R1/state/apk.pkg")" = "$ROUTER_APK_PKG" ] || fail "Scenario 1: router apk.pkg mismatch"
[ ! -e "$R1/var/run/keelscale-rollback" ] && [ ! -L "$R1/var/run/keelscale-rollback" ] || fail "Scenario 1: rollback dir not cleaned"
[ -z "$(find "$R1/var/run" -maxdepth 1 -name 'keelscale-commit-*' 2>/dev/null)" ] || fail "Scenario 1: commit marker not cleaned"
[ "$(cat "$R1/run/keelscaled.pid")" != "3001" ] || fail "Scenario 1: daemon PID did not change"
! grep -q '^stop ' "$R1/state/events.log" || fail "Scenario 1: unexpected rollback stop occurred"
ok "Scenario 1: in-band .apk router upgrade succeeded after 3 SSH rc=255 drops with zero rollback"

# ---------------------------------------------------------------------------
# Scenario 2: In-band static-binary upgrades (systemd & openrc+sudo) where
# Phase 1 exits rc=255 after arming + 2 transient Phase 2 drops
# ---------------------------------------------------------------------------
reset_nodes
cp -f "$TMP/x86-good" "$TMP/repo/target/x86_64-unknown-linux-musl/release/keelscaled"
: > "$TMP/phase1_drop_after_arm/n-sys"
: > "$TMP/phase1_drop_after_arm/n-orc"
printf '2\n' > "$TMP/drop_remaining/n-sys"
printf '2\n' > "$TMP/drop_remaining/n-orc"
OUT="$TMP/out.2"
if ! run_deploy --stage vps --nodes n-sys,n-orc >"$OUT" 2>&1; then
  cat "$OUT" >&2
  fail "Scenario 2: expected systemd & openrc upgrades to succeed despite Phase 1 rc=255 + 2 drops"
fi
for nd in n-sys n-orc; do
  NR="$TMP/nodes/$nd/root"
  grep -q "$nd.*UPDATED OK" "$OUT" || { cat "$OUT" >&2; fail "Scenario 2: missing UPDATED OK for $nd"; }
  [ "$(file_sha256 "$NR/usr/local/bin/keelscaled")" = "$GOOD_X86_SHA" ] || fail "Scenario 2: $nd binary SHA mismatch"
  [ "$(file_sha256 "$NR/usr/local/sbin/keelscale-switch.sh")" = "$REAL_SWITCH_SHA" ] || fail "Scenario 2: $nd switch SHA mismatch"
  [ ! -e "$NR/var/run/keelscale-rollback" ] && [ ! -L "$NR/var/run/keelscale-rollback" ] || fail "Scenario 2: $nd rollback dir not cleaned"
  [ ! -e "$NR/usr/local/bin/keelscaled.prev" ] || fail "Scenario 2: $nd keelscaled.prev not cleaned"
  [ -z "$(find "$NR/var/run" -maxdepth 1 -name 'keelscale-commit-*' 2>/dev/null)" ] || fail "Scenario 2: $nd commit marker not cleaned"
  [ "$(cat "$NR/run/keelscaled.pid")" != "4001" ] || fail "Scenario 2: $nd PID did not change"
  [ "$(wc -l < "$TMP/drop_log.$nd" | tr -d ' ')" -eq 3 ] || fail "Scenario 2: $nd expected 1 phase1 drop + 2 phase2 drops"
done
[ "$(file_sha256 "$TMP/nodes/n-sys/root/etc/systemd/system/keelscaled.service")" = "$REAL_SVC_SHA" ] || fail "Scenario 2: n-sys unit SHA mismatch"
[ "$(file_sha256 "$TMP/nodes/n-orc/root/etc/init.d/keelscaled")" = "$REAL_OPENRC_SHA" ] || fail "Scenario 2: n-orc openrc SHA mismatch"
grep -q '^n-orc sudo$' "$TMP/sudo.log" || fail "Scenario 2: expected sudo -n for openrc node n-orc"
ok "Scenario 2: in-band systemd & openrc+sudo binary upgrades succeeded after Phase 1 rc=255 + 2 drops"

# ---------------------------------------------------------------------------
# Scenario 3: Broken new .apk and binary self-brick recovery with SSH severed
# ---------------------------------------------------------------------------
reset_nodes
printf '%s\n' "$OLD_ARM_SHA" > "$TMP/sever_until_old/r1"
OUT="$TMP/out.3a"
rc=0
(
  KEEL_DEPLOY_NODE_WATCHDOG_SECS=3 KEEL_DEPLOY_RECONNECT_TIMEOUT_SECS=25 \
    run_deploy --stage routers --nodes r1 --apk "$APK_BROKEN" >"$OUT" 2>&1
) || rc=$?
[ "$rc" -ne 0 ] || { cat "$OUT" >&2; fail "Scenario 3a: broken .apk must exit non-zero"; }
grep -q 'ROLLED_BACK_LOCAL' "$OUT" || { cat "$OUT" >&2; fail "Scenario 3a: expected ROLLED_BACK_LOCAL"; }
R1="$TMP/nodes/r1/root"
[ "$(file_sha256 "$R1/usr/local/bin/keelscaled")" = "$OLD_ARM_SHA" ] || fail "Scenario 3a: old 0.9.8 binary not restored"
grep -q 'old-procd-0.9.8' "$R1/etc/init.d/keelscaled" || fail "Scenario 3a: old init script not restored"
grep -q 'old-switch-0.9.8' "$R1/usr/local/sbin/keelscale-switch.sh" || fail "Scenario 3a: old switch script not restored"
[ -f "$R1/state/keelscaled.active" ] && [ -f "$R1/state/keelscaled.enabled" ] || fail "Scenario 3a: old service state not restored"
[ ! -e "$R1/var/run/keelscale-rollback" ] && [ ! -L "$R1/var/run/keelscale-rollback" ] || fail "Scenario 3a: rollback dir must be removed after local restore so retries are not blocked"
[ -z "$(find "$R1/var/run" -maxdepth 1 -name 'keelscale-commit-*' 2>/dev/null)" ] || fail "Scenario 3a: commit marker not cleaned"
[ -f "$TMP/drop_log.r1" ] || fail "Scenario 3a: expected SSH sever drops while broken binary was active"
# Verify subsequent retry is NOT blocked by exit 75 (tunnel behaves normally for good apk now)!
grep -q 'reinstall a known-good .apk' "$OUT" || { cat "$OUT" >&2; fail "Scenario 3a: expected apk db reconcile warning"; }
rm -f "$TMP/sever_until_old/r1"
rc_retry=0
run_deploy --stage routers --nodes r1 --apk "$APK_GOOD" >"$TMP/out.3a-retry" 2>&1 || rc_retry=$?
[ "$rc_retry" -eq 0 ] || { cat "$TMP/out.3a-retry" >&2; fail "Scenario 3a: retry after autonomous rollback must succeed (rc=$rc_retry)"; }

reset_nodes
cp -f "$TMP/x86-broken" "$TMP/repo/target/x86_64-unknown-linux-musl/release/keelscaled"
printf '%s\n' "$OLD_X86_SHA" > "$TMP/sever_until_old/n-sys"
OUT="$TMP/out.3b"
rc=0
(
  KEEL_DEPLOY_NODE_WATCHDOG_SECS=3 KEEL_DEPLOY_RECONNECT_TIMEOUT_SECS=25 \
    run_deploy --stage vps --nodes n-sys >"$OUT" 2>&1
) || rc=$?
[ "$rc" -ne 0 ] || { cat "$OUT" >&2; fail "Scenario 3b: broken binary must exit non-zero"; }
grep -q 'ROLLED_BACK_LOCAL' "$OUT" || { cat "$OUT" >&2; fail "Scenario 3b: expected ROLLED_BACK_LOCAL"; }
NS="$TMP/nodes/n-sys/root"
[ "$(file_sha256 "$NS/usr/local/bin/keelscaled")" = "$OLD_X86_SHA" ] || fail "Scenario 3b: old 0.9.8 binary not restored"
grep -q 'old-systemd-unit-0.9.8' "$NS/etc/systemd/system/keelscaled.service" || fail "Scenario 3b: old systemd unit not restored"
grep -q 'old-switch-0.9.8' "$NS/usr/local/sbin/keelscale-switch.sh" || fail "Scenario 3b: old switch script not restored"
[ -f "$NS/state/keelscaled.active" ] && [ -f "$NS/state/keelscaled.enabled" ] || fail "Scenario 3b: old service state not restored"
[ ! -e "$NS/var/run/keelscale-rollback" ] && [ ! -L "$NS/var/run/keelscale-rollback" ] || fail "Scenario 3b: rollback dir not cleaned after local restore"
[ -z "$(find "$NS/var/run" -maxdepth 1 -name 'keelscale-commit-*' 2>/dev/null)" ] || fail "Scenario 3b: commit marker not cleaned"
ok "Scenario 3: broken .apk & static binary autonomously rolled back while SSH was severed, and retry succeeded"

# ---------------------------------------------------------------------------
# Scenario 4: Foreign / stale / active-PID / symlinked rollback guard (exit 75)
# ---------------------------------------------------------------------------
reset_nodes
R1="$TMP/nodes/r1/root"
mkdir -m 0700 "$R1/var/run/keelscale-rollback"
printf 'foreign-token-123\n' > "$R1/var/run/keelscale-rollback/owner"
: > "$R1/var/run/keelscale-rollback/applied"
rc=0
run_deploy --stage routers --nodes r1 --apk "$APK_GOOD" >"$TMP/out.4a" 2>&1 || rc=$?
[ "$rc" -eq 75 ] || { cat "$TMP/out.4a" >&2; fail "Scenario 4a: expected exit 75 for foreign rollback dir, got $rc"; }
[ "$(file_sha256 "$R1/usr/local/bin/keelscaled")" = "$OLD_ARM_SHA" ] || fail "Scenario 4a: foreign rollback guard failed to protect binary"
grep -q 'old-procd-0.9.8' "$R1/etc/init.d/keelscaled" || fail "Scenario 4a: foreign rollback guard failed to protect init"
[ -f "$R1/var/run/keelscale-rollback/owner" ] || fail "Scenario 4a: foreign rollback dir was deleted"

# 4b: active foreign watchdog PID
sleep 60 &
_fake_wd_pid=$!
BG_KILL_PIDS="$BG_KILL_PIDS $_fake_wd_pid"
rm -f "$R1/var/run/keelscale-rollback/applied"
printf '%s\n' "$_fake_wd_pid" > "$R1/var/run/keelscale-rollback/watchdog.pid"
rc=0
run_deploy --stage routers --nodes r1 --apk "$APK_GOOD" >"$TMP/out.4b" 2>&1 || rc=$?
[ "$rc" -eq 75 ] || { cat "$TMP/out.4b" >&2; fail "Scenario 4b: expected exit 75 for active foreign watchdog PID, got $rc"; }
grep -qi 'ACTIVE_ROLLBACK_WATCHDOG\|active' "$TMP/out.4b" || { cat "$TMP/out.4b" >&2; fail "Scenario 4b: expected active watchdog diagnostic"; }
kill "$_fake_wd_pid" 2>/dev/null || true

# 4c: symlinked rollback path
rm -rf "$R1/var/run/keelscale-rollback"
ln -s "$TMP/nonexistent-target" "$R1/var/run/keelscale-rollback"
rc=0
run_deploy --stage routers --nodes r1 --apk "$APK_GOOD" >"$TMP/out.4c" 2>&1 || rc=$?
[ "$rc" -eq 75 ] || { cat "$TMP/out.4c" >&2; fail "Scenario 4c: expected exit 75 for symlinked rollback path, got $rc"; }
[ -L "$R1/var/run/keelscale-rollback" ] || fail "Scenario 4c: symlinked rollback path was removed"
ok "Scenario 4: foreign, active-PID, and symlinked /var/run/keelscale-rollback all exited 75 untouched"

# ---------------------------------------------------------------------------
# Scenario 5: Transient 1-tick false-positive Running crash guard
# ---------------------------------------------------------------------------
reset_nodes
printf '%s\n' "$OLD_ARM_SHA" > "$TMP/sever_until_old/r1"
OUT="$TMP/out.5a"
rc=0
(
  KEEL_DEPLOY_NODE_WATCHDOG_SECS=3 KEEL_DEPLOY_RECONNECT_TIMEOUT_SECS=25 \
    run_deploy --stage routers --nodes r1 --apk "$APK_ONETICK" >"$OUT" 2>&1
) || rc=$?
[ "$rc" -ne 0 ] || { cat "$OUT" >&2; fail "Scenario 5a: 1-tick crash must NOT commit"; }
grep -q 'ROLLED_BACK_LOCAL' "$OUT" || { cat "$OUT" >&2; fail "Scenario 5a: expected ROLLED_BACK_LOCAL after 1-tick crash"; }
[ "$(file_sha256 "$TMP/nodes/r1/root/usr/local/bin/keelscaled")" = "$OLD_ARM_SHA" ] || fail "Scenario 5a: old 0.9.8 binary not restored"
[ ! -e "$TMP/nodes/r1/root/var/run/keelscale-rollback" ] || fail "Scenario 5a: rollback dir not cleaned"

reset_nodes
cp -f "$TMP/x86-onetick" "$TMP/repo/target/x86_64-unknown-linux-musl/release/keelscaled"
printf '%s\n' "$OLD_X86_SHA" > "$TMP/sever_until_old/n-sys"
OUT="$TMP/out.5b"
rc=0
(
  KEEL_DEPLOY_NODE_WATCHDOG_SECS=3 KEEL_DEPLOY_RECONNECT_TIMEOUT_SECS=25 \
    run_deploy --stage vps --nodes n-sys >"$OUT" 2>&1
) || rc=$?
[ "$rc" -ne 0 ] || { cat "$OUT" >&2; fail "Scenario 5b: 1-tick crash must NOT commit"; }
grep -q 'ROLLED_BACK_LOCAL' "$OUT" || { cat "$OUT" >&2; fail "Scenario 5b: expected ROLLED_BACK_LOCAL after 1-tick crash"; }
[ "$(file_sha256 "$TMP/nodes/n-sys/root/usr/local/bin/keelscaled")" = "$OLD_X86_SHA" ] || fail "Scenario 5b: old 0.9.8 binary not restored"
ok "Scenario 5: transient 1-tick false-positive Running did not commit and rolled back cleanly"

# ---------------------------------------------------------------------------
# Scenario 6a: ROLLED_BACK_FAILED leaves /var/run/keelscale-rollback intact
# ---------------------------------------------------------------------------
reset_nodes
cp -f "$TMP/x86-broken" "$TMP/repo/target/x86_64-unknown-linux-musl/release/keelscaled"
: > "$TMP/force_restore_fail/n-sys"
OUT="$TMP/out.6a"
rc=0
(
  KEEL_DEPLOY_NODE_WATCHDOG_SECS=3 KEEL_DEPLOY_RECONNECT_TIMEOUT_SECS=25 \
    run_deploy --stage vps --nodes n-sys >"$OUT" 2>&1
) || rc=$?
[ "$rc" -ne 0 ] || { cat "$OUT" >&2; fail "Scenario 6a: expected non-zero exit when local rollback fails"; }
grep -q 'ROLLED_BACK_FAILED' "$OUT" || { cat "$OUT" >&2; fail "Scenario 6a: expected ROLLED_BACK_FAILED"; }
[ -d "$TMP/nodes/n-sys/root/var/run/keelscale-rollback" ] || fail "Scenario 6a: rollback dir must remain intact after ROLLED_BACK_FAILED"
rc2=0
run_deploy --stage vps --nodes n-sys >"$TMP/out.6a-retry" 2>&1 || rc2=$?
[ "$rc2" -eq 75 ] || { cat "$TMP/out.6a-retry" >&2; fail "Scenario 6a: subsequent retry after ROLLED_BACK_FAILED must exit 75, got $rc2"; }

# ---------------------------------------------------------------------------
# Scenario 6b: Unclaimed commit marker self-expires after TTL
# ---------------------------------------------------------------------------
reset_nodes
cp -f "$TMP/x86-good" "$TMP/repo/target/x86_64-unknown-linux-musl/release/keelscaled"
printf '99\n' > "$TMP/drop_remaining/n-sys"
OUT="$TMP/out.6b"
rc=0
(
  KEEL_DEPLOY_NODE_WATCHDOG_SECS=5 \
  KEEL_DEPLOY_RECONNECT_TIMEOUT_SECS=2 \
  KEEL_DEPLOY_COMMIT_MARKER_TTL_SECS=2 \
    run_deploy --stage vps --nodes n-sys >"$OUT" 2>&1
) || rc=$?
[ "$rc" -ne 0 ] || { cat "$OUT" >&2; fail "Scenario 6b: expected reconnect timeout non-zero"; }
_i=0
_seen_marker=0
_expired=0
while [ "$_i" -lt 10 ]; do
  _m=$(find "$TMP/nodes/n-sys/root/var/run" -maxdepth 1 -name 'keelscale-commit-*' 2>/dev/null || true)
  if [ -n "$_m" ]; then
    _seen_marker=1
  elif [ "$_seen_marker" = "1" ]; then
    _expired=1
    break
  fi
  sleep 1
  _i=$((_i + 1))
done
[ "$_expired" = "1" ] || fail "Scenario 6b: unclaimed commit marker did not self-expire (seen=$_seen_marker)"

# ---------------------------------------------------------------------------
# Scenario 6c: Phase 1 drop before arming fails closed
# ---------------------------------------------------------------------------
reset_nodes
cp -f "$TMP/x86-good" "$TMP/repo/target/x86_64-unknown-linux-musl/release/keelscaled"
: > "$TMP/phase1_drop_before_arm/n-sys"
OUT="$TMP/out.6c"
rc=0
(
  KEEL_DEPLOY_RECONNECT_TIMEOUT_SECS=4 \
    run_deploy --stage vps --nodes n-sys >"$OUT" 2>&1
) || rc=$?
[ "$rc" -ne 0 ] || { cat "$OUT" >&2; fail "Scenario 6c: Phase 1 drop before arming must fail closed"; }
! grep -q 'UPDATED OK' "$OUT" || { cat "$OUT" >&2; fail "Scenario 6c: must never report UPDATED OK when Phase 1 dropped before arming"; }
[ "$(file_sha256 "$TMP/nodes/n-sys/root/usr/local/bin/keelscaled")" = "$OLD_X86_SHA" ] || fail "Scenario 6c: old binary should remain intact"
ok "Scenario 6: ROLLED_BACK_FAILED preserves backup (retry exits 75), TTL expires unclaimed marker, and pre-arm drop fails closed"

# ---------------------------------------------------------------------------
# Scenario 7a: Broken daemon ignoring SIGTERM is killed via SIGKILL fallback
# after >=15s stop wait and rolls back cleanly to ROLLED_BACK_LOCAL.
# ---------------------------------------------------------------------------
reset_nodes
cp -f "$TMP/x86-broken" "$TMP/repo/target/x86_64-unknown-linux-musl/release/keelscaled"
: > "$TMP/term_ignore_mode/n-sys"
printf '%s\n' "$OLD_X86_SHA" > "$TMP/sever_until_old/n-sys"
OUT="$TMP/out.7a"
rc=0
(
  KEEL_DEPLOY_NODE_WATCHDOG_SECS=2 \
  KEEL_DEPLOY_RECONNECT_TIMEOUT_SECS=45 \
    run_deploy --stage vps --nodes n-sys >"$OUT" 2>&1
) || rc=$?
[ "$rc" -ne 0 ] || { cat "$OUT" >&2; fail "Scenario 7a: SIGTERM-ignoring broken daemon must fail deploy"; }
grep -q 'ROLLED_BACK_LOCAL' "$OUT" || {
  cat "$OUT" >&2
  cat "$TMP/nodes/n-sys/root/state/events.log" >&2 || true
  cat "$TMP/nodes/n-sys/root/var/run/keelscale-rollback/watchdog.log" >&2 || true
  ls -la "$TMP/nodes/n-sys/root/var/run" >&2 || true
  fail "Scenario 7a: expected ROLLED_BACK_LOCAL after SIGKILL fallback (not stop_failed)"
}
grep -q 'stop_term_ignored ' "$TMP/nodes/n-sys/root/state/events.log" || fail "Scenario 7a: expected broken daemon to ignore SIGTERM first"
_tpid=$(awk '/^stop_term_ignored /{print $2; exit}' "$TMP/nodes/n-sys/root/state/events.log")
[ -n "$_tpid" ] && ! kill -0 "$_tpid" 2>/dev/null || fail "Scenario 7a: SIGTERM-ignoring daemon pid=$_tpid is still alive after SIGKILL fallback"
[ "$(file_sha256 "$TMP/nodes/n-sys/root/usr/local/bin/keelscaled")" = "$OLD_X86_SHA" ] || fail "Scenario 7a: old binary not restored"
[ ! -e "$TMP/nodes/n-sys/root/var/run/keelscale-rollback" ] || fail "Scenario 7a: rollback dir not cleaned"
ok "Scenario 7a: SIGTERM-ignoring broken daemon killed via SIGKILL after >=15s and rolled back locally"

# ---------------------------------------------------------------------------
# Scenario 7b: Restarted OpenRC daemon does NOT inherit SIG_IGN on SIGHUP/SIGTERM
# while watchdog.sh itself survives an explicit SIGHUP starting from SIG_DFL.
# (POSIX mandates SIG_IGN on SIGINT for non-interactive async `cmd &` lists.)
# ---------------------------------------------------------------------------
reset_nodes
cp -f "$TMP/x86-good" "$TMP/repo/target/x86_64-unknown-linux-musl/release/keelscaled"
: > "$TMP/check_child_signals/n-orc"
: > "$TMP/send_hup_to_wd/n-orc"
OUT="$TMP/out.7b"
if ! python3 -c '
import os, signal, subprocess, sys
signal.signal(signal.SIGHUP, signal.SIG_DFL)
signal.signal(signal.SIGINT, signal.SIG_DFL)
signal.signal(signal.SIGTERM, signal.SIG_DFL)
env = dict(os.environ)
env["TEST_TMP"] = sys.argv[1]
env["KEEL_FLEET_ENV"] = sys.argv[1] + "/fleet.env"
env["KEEL_DEPLOY_NODE_TEST_ROOT"] = sys.argv[1] + "/nodes"
env["KEEL_DEPLOY_COMMIT_MARKER_TTL_SECS"] = "5"
env["PATH"] = sys.argv[1] + "/localbin:" + env.get("PATH", "")
with open(sys.argv[3], "wb") as out:
    rc = subprocess.call([sys.argv[2], sys.argv[1] + "/repo/scripts/deploy-fleet.sh", "--no-build", "--skip-smoke", "--stage", "vps", "--nodes", "n-orc"], env=env, stdout=out, stderr=subprocess.STDOUT)
sys.exit(rc)
' "$TMP" "$SH_BIN" "$OUT"; then
  cat "$OUT" >&2
  fail "Scenario 7b: expected OpenRC upgrade to survive SIGHUP on watchdog and commit"
fi
grep -q 'n-orc.*UPDATED OK' "$OUT" || { cat "$OUT" >&2; fail "Scenario 7b: missing UPDATED OK for n-orc"; }
grep -q 'hup_sent ' "$TMP/nodes/n-orc/root/state/events.log" || fail "Scenario 7b: SIGHUP was not sent to watchdog.sh"
_sig_ign=$(cat "$TMP/nodes/n-orc/root/state/child_sig_ign")
case "$_sig_ign" in
  "0 "*" 0") ;;
  *) fail "Scenario 7b: restarted daemon inherited SIG_IGN on HUP or TERM ($_sig_ign)" ;;
esac
ok "Scenario 7b: watchdog survived SIGHUP (from SIG_DFL) while restarted OpenRC daemon kept SIG_DFL for HUP/TERM"

# ---------------------------------------------------------------------------
# Scenario 7c: up_rc=129 post-arm, mid-Phase-1 rc=255 with live phase1.pid,
# and foreign staging dir untouched on exit 75.
# ---------------------------------------------------------------------------
reset_nodes
cp -f "$TMP/x86-good" "$TMP/repo/target/x86_64-unknown-linux-musl/release/keelscaled"
: > "$TMP/phase1_drop_129_after_arm/n-sys"
OUT="$TMP/out.7ci"
if ! run_deploy --stage vps --nodes n-sys >"$OUT" 2>&1; then
  cat "$OUT" >&2
  fail "Scenario 7c-i: expected post-arm up_rc=129 to converge cleanly"
fi
grep -q 'n-sys.*UPDATED OK' "$OUT" || { cat "$OUT" >&2; fail "Scenario 7c-i: missing UPDATED OK"; }

reset_nodes
cp -f "$TMP/x86-good" "$TMP/repo/target/x86_64-unknown-linux-musl/release/keelscaled"
: > "$TMP/phase1_live_pid_drop/n-sys"
: > "$TMP/slow_phase1/n-sys"
OUT="$TMP/out.7cii"
if ! (KEEL_DEPLOY_RECONNECT_TIMEOUT_SECS=30 run_deploy --stage vps --nodes n-sys >"$OUT" 2>&1); then
  cat "$OUT" >&2
  fail "Scenario 7c-ii: expected mid-Phase-1 rc=255 with live phase1.pid to wait and converge cleanly"
fi
grep -q 'n-sys.*UPDATED OK' "$OUT" || { cat "$OUT" >&2; fail "Scenario 7c-ii: missing UPDATED OK"; }
[ ! -e "$TMP/nodes/n-sys/root/var/run/keelscale-rollback" ] || fail "Scenario 7c-ii: rollback dir not cleaned"

reset_nodes
NS="$TMP/nodes/n-sys/root"
mkdir -m 0700 "$NS/var/run/keelscale-rollback" "$NS/var/run/keelscale-deploy"
printf 'foreign-owner-7c\n' > "$NS/var/run/keelscale-rollback/owner"
printf 'foreign-owner-7c\n' > "$NS/var/run/keelscale-deploy/owner"
rc=0
run_deploy --stage vps --nodes n-sys >"$TMP/out.7ciii" 2>&1 || rc=$?
[ "$rc" -eq 75 ] || { cat "$TMP/out.7ciii" >&2; fail "Scenario 7c-iii: expected exit 75, got $rc"; }
[ "$(cat "$NS/var/run/keelscale-deploy/owner")" = "foreign-owner-7c" ] || fail "Scenario 7c-iii: foreign staging dir was clobbered"
[ "$(cat "$NS/var/run/keelscale-rollback/owner")" = "foreign-owner-7c" ] || fail "Scenario 7c-iii: foreign rollback dir was clobbered"
# Foreign active staging dir WITHOUT any rollback dir must also exit 75 untouched!
rm -rf "$NS/var/run/keelscale-rollback"
date +%s > "$NS/var/run/keelscale-deploy/ts"
rc=0
run_deploy --stage vps --nodes n-sys >"$TMP/out.7civ" 2>&1 || rc=$?
[ "$rc" -eq 75 ] || { cat "$TMP/out.7civ" >&2; fail "Scenario 7c-iv: expected exit 75 for active foreign staging dir (no RB), got $rc"; }
[ "$(cat "$NS/var/run/keelscale-deploy/owner")" = "foreign-owner-7c" ] || fail "Scenario 7c-iv: active foreign staging dir was clobbered"
ok "Scenario 7c: up_rc=129, live phase1.pid mid-Phase-1 drop, and foreign staging guards (with & without RB) all passed"

# ---------------------------------------------------------------------------
# Scenario 8: OpenWrt Dropbear MAX_CMD_LEN (< 9000B; <= 1500B budget) &
# fail-closed mid-stream stdin truncation guard (exits 255 without eval).
# ---------------------------------------------------------------------------
max_cmd_bytes=$(sort -n "$TMP/ssh_cmd_bytes.log" | tail -n 1)
[ -n "$max_cmd_bytes" ] && [ "$max_cmd_bytes" -le 1500 ] || fail "Scenario 8: max SSH exec command length ${max_cmd_bytes:-empty} exceeded 1500B Dropbear-safe budget"

reset_nodes
mkdir -p "$TMP/truncate_stdin_once" "$TMP/truncate_phase1_stdin_once"
: > "$TMP/truncate_stdin_once/r1"
rc=0
run_deploy --stage routers --nodes r1 --apk "$APK_GOOD" >"$TMP/out.8a" 2>&1 || rc=$?
[ "$rc" -ne 0 ] || { cat "$TMP/out.8a" >&2; fail "Scenario 8a: expected truncated stdin probe to fail closed"; }
[ "$("$TMP/nodebin/sha256sum" "$TMP/nodes/r1/root/usr/local/bin/keelscaled" | awk '{print $1}')" = "$OLD_ARM_SHA" ] || fail "Scenario 8a: truncated stdin probe mutated r1 binary"
[ ! -e "$TMP/nodes/r1/root/var/run/keelscale-rollback" ] || fail "Scenario 8a: truncated stdin probe left rollback dir behind"

reset_nodes
: > "$TMP/truncate_phase1_stdin_once/r1"
rc=0
(KEEL_DEPLOY_RECONNECT_TIMEOUT_SECS=10 run_deploy --stage routers --nodes r1 --apk "$APK_GOOD" >"$TMP/out.8b" 2>&1) || rc=$?
[ "$rc" -ne 0 ] || { cat "$TMP/out.8b" >&2; fail "Scenario 8b: expected truncated Phase 1 stdin to fail closed"; }
[ "$("$TMP/nodebin/sha256sum" "$TMP/nodes/r1/root/usr/local/bin/keelscaled" | awk '{print $1}')" = "$OLD_ARM_SHA" ] || fail "Scenario 8b: truncated Phase 1 stdin partially evaluated and mutated r1 binary"
[ ! -e "$TMP/nodes/r1/root/var/run/keelscale-rollback" ] || fail "Scenario 8b: truncated Phase 1 stdin created rollback dir via partial eval"
[ ! -e "$TMP/nodes/r1/root/var/run/keelscale-deploy" ] || fail "Scenario 8b: staging dir was not cleaned after NOT_ARMED fallback"
! grep -q 'reinstall a known-good .apk' "$TMP/out.8b" || fail "Scenario 8b: pre-arm truncation must not emit false-positive apk db incomplete warning"
ok "Scenario 8: max SSH exec command=${max_cmd_bytes}B (<=1500B Dropbear budget) and post-apk-add truncated probe/Phase 1 stdin failed closed without partial eval"

# ---------------------------------------------------------------------------
# Scenario 9: v0.9.10 deploy-fleet hardenings:
#   9a. NOT_ARMED (77) fallback emits _db_incomplete warning when watchdog rolled
#       back .apk files locally and commit marker expired before reconnect.
#   9b. schedule_commit_ttl uses single-delta sleep (`sleep "$_sct_rem"`) instead
#       of 1-second polling wakeups.
#   9c. _do_tmp_wd is cleaned up before `die` if `local_sha256` fails.
#   9d. Dead `ssh_node_n` helper is absent from scripts/deploy-fleet.sh.
# ---------------------------------------------------------------------------
reset_nodes
printf '%s\n' "$OLD_ARM_SHA" > "$TMP/sever_until_old/r1"
printf '4\n' > "$TMP/drop_remaining/r1"
OUT9A="$TMP/out.9a"
rc=0
(
  KEEL_DEPLOY_NODE_WATCHDOG_SECS=2 \
  KEEL_DEPLOY_COMMIT_MARKER_TTL_SECS=1 \
  KEEL_DEPLOY_RECONNECT_TIMEOUT_SECS=25 \
    run_deploy --stage routers --nodes r1 --apk "$APK_BROKEN" >"$OUT9A" 2>&1
) || rc=$?
[ "$rc" -ne 0 ] || { cat "$OUT9A" >&2; fail "Scenario 9a: broken .apk with expired commit marker must exit non-zero"; }
grep -q 'Phase 1 did not arm watchdog (or commit marker expired)' "$OUT9A" || { cat "$OUT9A" >&2; fail "Scenario 9a: expected NOT_ARMED (77) commit-marker-expired path"; }
grep -q 'reinstall a known-good .apk to reconcile apk db' "$OUT9A" || { cat "$OUT9A" >&2; fail "Scenario 9a: expected apk db reconcile warning parity on NOT_ARMED (77) fallback"; }
[ "$(file_sha256 "$TMP/nodes/r1/root/usr/local/bin/keelscaled")" = "$OLD_ARM_SHA" ] || fail "Scenario 9a: old 0.9.8 router binary not restored"

# 9b: schedule_commit_ttl single-delta sleep check
SCT_BODY=$(sed -n '/^schedule_commit_ttl()/,/^}/p' "$DEPLOY_SRC")
printf '%s\n' "$SCT_BODY" | grep -Fq 'sleep "$_sct_rem"' || fail "Scenario 9b: schedule_commit_ttl must sleep remaining delta (\$_sct_rem), got: $SCT_BODY"
! printf '%s\n' "$SCT_BODY" | grep -Fq 'sleep 1' || fail "Scenario 9b: schedule_commit_ttl still contains 1s polling 'sleep 1'"

# 9c: _do_tmp_wd cleanup when local_sha256 fails on rendered watchdog
reset_nodes
mkdir -p "$TMP/fail_sha_tmp" "$TMP/fail_sha_bin"
chmod 0700 "$TMP/fail_sha_tmp" "$TMP/fail_sha_bin"
cat > "$TMP/fail_sha_bin/sha256sum" <<'SH_FSHA'
#!/bin/sh
set -eu
case "${1:-}" in
  */keel-wd.*) exit 1 ;;
esac
if [ -x /usr/bin/sha256sum ]; then
  exec /usr/bin/sha256sum "$@"
elif [ -x /bin/sha256sum ]; then
  exec /bin/sha256sum "$@"
else
  exec /usr/bin/shasum -a 256 "$@"
fi
SH_FSHA
cp -f "$TMP/fail_sha_bin/sha256sum" "$TMP/fail_sha_bin/shasum"
chmod 0755 "$TMP/fail_sha_bin/sha256sum" "$TMP/fail_sha_bin/shasum"
cp -f "$TMP/x86-good" "$TMP/repo/target/x86_64-unknown-linux-musl/release/keelscaled"
rc=0
(
  TMPDIR="$TMP/fail_sha_tmp" \
  TEST_TMP="$TMP" \
  KEEL_FLEET_ENV="$TMP/fleet.env" \
  KEEL_DEPLOY_NODE_TEST_ROOT="$TMP/nodes" \
  PATH="$TMP/fail_sha_bin:$TMP/localbin:$PATH" \
  "$SH_BIN" "$TMP/repo/scripts/deploy-fleet.sh" --no-build --skip-smoke --stage vps --nodes n-sys >"$TMP/out.9c" 2>&1
) || rc=$?
[ "$rc" -ne 0 ] || { cat "$TMP/out.9c" >&2; fail "Scenario 9c: failing local_sha256 on _do_tmp_wd must exit non-zero"; }
[ -z "$(find "$TMP/fail_sha_tmp" -maxdepth 1 -name 'keel-wd.*' 2>/dev/null)" ] \
  || fail "Scenario 9c: leaked _do_tmp_wd file(s) in TMPDIR after local_sha256 failure: $(ls -la "$TMP/fail_sha_tmp")"

# 9d: dead ssh_node_n helper removed
! grep -Eq '^[ 	]*ssh_node_n\(\)' "$DEPLOY_SRC" || fail "Scenario 9d: dead ssh_node_n() helper still present in deploy-fleet.sh"

# 9e: exit 78 (ACTION_LOCK_HELD) handoff from `watchdog.sh --rollback-now` inside
#     `rollback_node_if_needed` MUST preserve `COMMITTED_OK` so `wait_for_node_watchdog_commit` succeeds!
reset_nodes
cp -f "$TMP/x86-good" "$TMP/repo/target/x86_64-unknown-linux-musl/release/keelscaled"
: > "$TMP/action_lock_78_after_arm/n-sys"
OUT9E="$TMP/out.9e"
if ! (KEEL_DEPLOY_RECONNECT_TIMEOUT_SECS=15 run_deploy --stage vps --nodes n-sys >"$OUT9E" 2>&1); then
  cat "$OUT9E" >&2
  fail "Scenario 9e: exit 78 ACTION_LOCK_HELD handoff deleted or lost COMMITTED_OK"
fi
grep -q 'n-sys.*UPDATED OK' "$OUT9E" || { cat "$OUT9E" >&2; fail "Scenario 9e: missing UPDATED OK after exit 78 handoff"; }
[ "$(file_sha256 "$TMP/nodes/n-sys/root/usr/local/bin/keelscaled")" = "$GOOD_X86_SHA" ] || fail "Scenario 9e: n-sys binary SHA mismatch"
ok "Scenario 9: NOT_ARMED _db_incomplete warning parity, single-delta TTL sleep, _do_tmp_wd cleanup, dead ssh_node_n removal, and exit-78 COMMITTED_OK preservation verified"

echo "PASS: all in-band node/router watchdog regression tests succeeded ($SH_BIN)"
