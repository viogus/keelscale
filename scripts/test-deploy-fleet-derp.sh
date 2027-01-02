#!/bin/sh
# Offline zero-network regression tests for FreeBSD and dinit DERP relay
# deployments in scripts/deploy-fleet.sh (FLEET_DERP_RELAYS with init=freebsd|dinit).
#
# Covers:
#   1. validate_binary rejects a Linux ELF when deploying to a FreeBSD DERP target.
#   2. FreeBSD probe normalizes amd64 -> x86_64, uses sha256 -q, service onestatus,
#      ps -axww, and fetch fallback (without curl) for --dry-run WOULD-SKIP / WOULD-UPDATE.
#   3. Live FreeBSD upgrade swaps /usr/local/bin/keel-derper atomically, restarts via
#      `service keel_derper restart`, verifies NEW_PID != OLD_PID via ps + sockstat,
#      and cleans up .prev and /var/run/keel-derper-rollback.
#   4. Idempotent re-run reports UP-TO-DATE without restarting the service.
#   5. Failed FreeBSD upgrade rolls back to .prev, restarts, verifies restored PID via
#      sockstat + health check, and removes rollback residue.
#   6. dinit DERP target accepts init=dinit, rejects FreeBSD ELF on Linux target,
#      and probes service liveness via `dinitctl is-started`.
set -eu
umask 077

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
DEPLOY_SRC="$ROOT/scripts/deploy-fleet.sh"

if command -v shellcheck >/dev/null 2>&1; then
  shellcheck -S warning "$0" || { echo "shellcheck failed on $0" >&2; exit 1; }
  shellcheck -S warning -e SC3043 "$DEPLOY_SRC" || { echo "shellcheck failed on $DEPLOY_SRC" >&2; exit 1; }
fi

TMP=$(mktemp -d "/tmp/keel-derp-fbsd-test.XXXXXX")
chmod 0700 "$TMP"
cleanup() { rm -rf "$TMP"; }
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

make_fake_elf() {
  _mfe_out="$1"
  _mfe_osabi="$2"   # 9 = FreeBSD, 3 = GNU/Linux (0 = SYSV)
  _mfe_tag="$3"
  python3 - "$_mfe_out" "$_mfe_osabi" "$_mfe_tag" <<'PY'
import struct, sys
out, osabi, tag = sys.argv[1], int(sys.argv[2]), sys.argv[3].encode()
# Minimal valid 64-bit little-endian x86_64 ELF executable header (64 bytes) + tag payload
e_ident = bytes([0x7f, ord('E'), ord('L'), ord('F'), 2, 1, 1, osabi]) + b'\x00' * 8
hdr = struct.pack(
    '<16sHHIQQQIHHHHHH',
    e_ident,
    2,        # ET_EXEC (statically linked appearance when no PT_INTERP)
    62,       # EM_X86_64
    1,        # EV_CURRENT
    0x400000, # e_entry
    64,       # e_phoff
    0,        # e_shoff
    0,        # e_flags
    64,       # e_ehsize
    56,       # e_phentsize
    1,        # e_phnum
    64,       # e_shentsize
    0,        # e_shnum
    0,        # e_shstrndx
)
# One PT_LOAD program header so `file` classifies it as a real ELF executable
phdr = struct.pack('<IIQQQQQQ', 1, 5, 0, 0x400000, 0x400000, 128, 128, 0x1000)
with open(out, 'wb') as f:
    f.write(hdr + phdr + b'\x00' * 16 + tag + b'\n')
PY
  chmod 0755 "$_mfe_out"
}

mkdir -p \
  "$TMP/repo/scripts/init" \
  "$TMP/repo/target/x86_64-unknown-freebsd/release" \
  "$TMP/repo/target/x86_64-unknown-linux-musl/release" \
  "$TMP/localbin" \
  "$TMP/nodebin" \
  "$TMP/node/root/usr/local/bin" \
  "$TMP/node/root/var/run" \
  "$TMP/node/state"
chmod 0700 "$TMP/repo" "$TMP/localbin" "$TMP/nodebin" "$TMP/node"

cp -f "$ROOT/Cargo.toml" "$TMP/repo/Cargo.toml"
ln -s "$DEPLOY_SRC" "$TMP/repo/scripts/deploy-fleet.sh"
for f in keel-control-ha.sh keel-control-backup.sh keelscale-switch.sh package-openwrt.sh; do
  cp -f "$ROOT/scripts/$f" "$TMP/repo/scripts/$f"
done
for f in keelscaled.service keelscaled.openrc keelscaled.procd \
  keel-control.service keel-control-ha.service keel-control.openrc keel-control-ha.openrc; do
  cp -f "$ROOT/scripts/init/$f" "$TMP/repo/scripts/init/$f"
done

cat > "$TMP/known_hosts" <<'KH'
198.51.100.10 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockFreeBSDHostKeyForOfflineTestOnly000000
KH
chmod 0600 "$TMP/known_hosts"

cat > "$TMP/fleet.env" <<'ENV'
FLEET_CONFIGURED=1
DERP_PORT="8443"
FLEET_DERP_RELAYS="fbsd-derp:x86_64:freebsd:1:keel_derper:derp.example.test:3478:/etc/derper/authorized_keys"
FLEET_SSH_OVERRIDES="fbsd-derp:ops@198.51.100.10"
ENV
chmod 0600 "$TMP/fleet.env"

# Mock FreeBSD remote environment tools (explicitly NO curl and NO sha256sum,
# exercising sha256 -q, fetch --no-verify-peer --no-verify-hostname, ps, sockstat, service).
cat > "$TMP/nodebin/uname" <<'SH'
#!/bin/sh
if [ "${1:-}" = "-m" ]; then echo "amd64"; else echo "FreeBSD"; fi
SH
cat > "$TMP/nodebin/sudo" <<'SH'
#!/bin/sh
[ "${1:-}" = "-n" ] && shift
exec "$@"
SH
HOST_SHA_TOOL=$(command -v sha256sum 2>/dev/null || command -v shasum)
cat > "$TMP/nodebin/sha256" <<SH
#!/bin/sh
[ "\${1:-}" = "-q" ] && shift
case "$HOST_SHA_TOOL" in
  *shasum) "$HOST_SHA_TOOL" -a 256 "\$1" | awk '{print \$1}' ;;
  *) "$HOST_SHA_TOOL" "\$1" | awk '{print \$1}' ;;
esac
SH
cat > "$TMP/nodebin/ps" <<'SH'
#!/bin/sh
printf '  PID  UID COMMAND\n'
if [ -f "$MOCK_STATE/pid" ]; then
  pid=$(cat "$MOCK_STATE/pid")
  printf '40000    0 daemon: /usr/local/bin/keel-derper[%s] (daemon)\n' "$pid"
  printf '%5s    0 /usr/local/bin/keel-derper --cert-path /etc/derper/certs/test.crt\n' "$pid"
fi
SH
cat > "$TMP/nodebin/sockstat" <<'SH'
#!/bin/sh
printf 'USER COMMAND      PID FD PROTO LOCAL ADDRESS         FOREIGN ADDRESS\n'
if [ -f "$MOCK_STATE/pid" ] && [ -f "$MOCK_STATE/healthy" ]; then
  pid=$(cat "$MOCK_STATE/pid")
  printf 'root keelscaled %5s  9 tcp46 *:8443                *:*\n' "$pid"
fi
SH
cat > "$TMP/nodebin/fetch" <<'SH'
#!/bin/sh
# Require both --no-verify-peer and --no-verify-hostname on self-signed/IP localhost probe.
_vp=0; _vh=0
for a in "$@"; do
  [ "$a" = "--no-verify-peer" ] && _vp=1
  [ "$a" = "--no-verify-hostname" ] && _vh=1
done
[ "$_vp" = "1" ] && [ "$_vh" = "1" ] || exit 1
[ -f "$MOCK_STATE/healthy" ] || exit 1
exit 0
SH
cat > "$TMP/nodebin/service" <<'SH'
#!/bin/sh
svc="$1"
act="$2"
printf '%s %s\n' "$svc" "$act" >> "$MOCK_STATE/service.log"
case "$act" in
  onestatus|status)
    [ -f "$MOCK_STATE/pid" ] && [ -f "$MOCK_STATE/healthy" ]
    exit $?
    ;;
  stop)
    rm -f "$MOCK_STATE/pid" "$MOCK_STATE/healthy"
    exit 0
    ;;
  restart)
    old=40100
    [ -f "$MOCK_STATE/pid" ] && old=$(cat "$MOCK_STATE/pid")
    new=$((old + 1))
    printf '%s\n' "$new" > "$MOCK_STATE/pid"
    if grep -q 'BROKEN_FBSD_BIN' "$MOCK_ROOT/usr/local/bin/keel-derper" 2>/dev/null; then
      rm -f "$MOCK_STATE/healthy"
    else
      : > "$MOCK_STATE/healthy"
    fi
    exit 0
    ;;
  *) exit 1 ;;
esac
SH
chmod 0755 "$TMP/nodebin/"*

# Minimal PATH for remote shell: nodebin first, plus core POSIX tools (explicitly excluding curl & sha256sum)
mkdir -p "$TMP/corebin"
for tool in sh awk cat chmod chown cp cut dirname grep ln mkdir mktemp mv printf rm sed sleep tr wc; do
  tp=$(command -v "$tool" 2>/dev/null || true)
  [ -n "$tp" ] && ln -sf "$tp" "$TMP/corebin/$tool"
done

cat > "$TMP/localbin/ssh" <<'SH'
#!/bin/sh
set -eu
# Skip ssh flags until host, then take remote command
while [ "$#" -gt 0 ]; do
  case "$1" in
    -o|-i|-p|-F|-l) shift 2 ;;
    -*) shift ;;
    *) shift; break ;;
  esac
done
cmd="$*"
export MOCK_ROOT="$MOCK_TEST_NODE_ROOT"
export MOCK_STATE="$MOCK_TEST_NODE_STATE"
export KEEL_DEPLOY_NODE_TEST_ROOT="$MOCK_TEST_NODE_ROOT"
exec env PATH="$MOCK_TEST_NODEBIN:$MOCK_TEST_COREBIN" sh -c "$cmd"
SH
chmod 0755 "$TMP/localbin/ssh"

run_deploy() {
  PATH="$TMP/localbin:$PATH" \
  KEEL_FLEET_ENV="$TMP/fleet.env" \
  FLEET_SSH_KNOWN_HOSTS="$TMP/known_hosts" \
  KEEL_DEPLOY_NODE_TEST_ROOT="$TMP/node/root" \
  MOCK_TEST_NODE_ROOT="$TMP/node/root" \
  MOCK_TEST_NODE_STATE="$TMP/node/state" \
  MOCK_TEST_NODEBIN="$TMP/nodebin" \
  MOCK_TEST_COREBIN="$TMP/corebin" \
    sh "$TMP/repo/scripts/deploy-fleet.sh" --no-build --skip-smoke --stage derp "$@"
}

# 1. validate_binary MUST reject a Linux ELF when targeting a FreeBSD DERP relay.
make_fake_elf "$TMP/repo/target/x86_64-unknown-freebsd/release/keelscaled" 3 "LINUX_NOT_FREEBSD"
if run_deploy --dry-run >/dev/null 2>&1; then
  fail "expected validate_binary to reject Linux ELF for FreeBSD DERP target"
fi
ok "validate_binary rejects non-FreeBSD ELF for FreeBSD DERP target"

# Seed initial healthy v1 FreeBSD binary on remote node.
make_fake_elf "$TMP/v1.bin" 9 "FBSD_DERP_V1"
V1_SHA=$(file_sha256 "$TMP/v1.bin")
cp -f "$TMP/v1.bin" "$TMP/node/root/usr/local/bin/keel-derper"
printf '40224\n' > "$TMP/node/state/pid"
: > "$TMP/node/state/healthy"
: > "$TMP/node/state/service.log"

# 2. Dry-run WOULD-SKIP when up-to-date, and WOULD-UPDATE when outdated.
V1_SHORT=$(printf '%s' "$V1_SHA" | cut -c1-8)
cp -f "$TMP/v1.bin" "$TMP/repo/target/x86_64-unknown-freebsd/release/keelscaled"
out=$(run_deploy --dry-run 2>&1) || fail "dry-run WOULD-SKIP failed: $out"
case "$out" in
  *"WOULD-SKIP"*"$V1_SHORT"*"keel_derper"*"Active"*) ;;
  *) fail "expected WOULD-SKIP Active on up-to-date FreeBSD DERP, got: $out" ;;
esac
make_fake_elf "$TMP/v2.bin" 9 "FBSD_DERP_V2"
V2_SHA=$(file_sha256 "$TMP/v2.bin")
cp -f "$TMP/v2.bin" "$TMP/repo/target/x86_64-unknown-freebsd/release/keelscaled"
out=$(run_deploy --dry-run 2>&1) || fail "dry-run WOULD-UPDATE failed: $out"
case "$out" in
  *"WOULD-UPDATE"*"keel_derper"*"Active"*) ;;
  *) fail "expected WOULD-UPDATE on outdated FreeBSD DERP, got: $out" ;;
esac
ok "FreeBSD DERP dry-run reports WOULD-SKIP and WOULD-UPDATE (via sha256 -q, ps, fetch)"

# 3. Live upgrade succeeds, restarts via `service keel_derper restart`, cleans up rollback dir.
: > "$TMP/node/state/service.log"
out=$(run_deploy 2>&1) || fail "FreeBSD DERP live upgrade failed: $out"
case "$out" in
  *"UPDATED OK"*"keel_derper"*"Active"*) ;;
  *) fail "expected UPDATED OK, got: $out" ;;
esac
[ "$(file_sha256 "$TMP/node/root/usr/local/bin/keel-derper")" = "$V2_SHA" ] \
  || fail "FreeBSD DERP binary was not updated to V2"
[ ! -e "$TMP/node/root/usr/local/bin/keel-derper.prev" ] || fail "leftover .prev after upgrade"
[ ! -e "$TMP/node/root/var/run/keel-derper-rollback" ] || fail "leftover rollback dir after upgrade"
[ "$(cat "$TMP/node/state/pid")" = "40225" ] || fail "expected restarted PID 40225"
grep -qx "keel_derper restart" "$TMP/node/state/service.log" || fail "service keel_derper restart not called"
ok "FreeBSD DERP live upgrade swaps binary, restarts via service(8), verifies sockstat+fetch, and cleans up"

# 4. Idempotent re-run reports UP-TO-DATE with zero restarts.
: > "$TMP/node/state/service.log"
out=$(run_deploy 2>&1) || fail "FreeBSD DERP idempotent re-run failed: $out"
case "$out" in
  *"UP-TO-DATE"*"keel_derper"*"Active"*) ;;
  *) fail "expected UP-TO-DATE on idempotent re-run, got: $out" ;;
esac
if grep -q "restart" "$TMP/node/state/service.log"; then
  fail "idempotent re-run unexpectedly restarted keel_derper"
fi
ok "FreeBSD DERP idempotent re-run skips restart"

# 5. Broken upgrade triggers automatic rollback to V2, restarts, verifies health, cleans up.
make_fake_elf "$TMP/broken.bin" 9 "BROKEN_FBSD_BIN"
cp -f "$TMP/broken.bin" "$TMP/repo/target/x86_64-unknown-freebsd/release/keelscaled"
: > "$TMP/node/state/service.log"
out=$(run_deploy 2>&1) && fail "expected broken FreeBSD DERP upgrade to fail and roll back"
case "$out" in
  *"previous binary restored and healthy"*) ;;
  *) fail "expected rollback confirmation message, got: $out" ;;
esac
[ "$(file_sha256 "$TMP/node/root/usr/local/bin/keel-derper")" = "$V2_SHA" ] \
  || fail "rollback did not restore V2 binary"
[ ! -e "$TMP/node/root/usr/local/bin/keel-derper.prev" ] || fail "leftover .prev after rollback"
[ ! -e "$TMP/node/root/var/run/keel-derper-rollback" ] || fail "leftover rollback dir after rollback"
[ -f "$TMP/node/state/healthy" ] || fail "node not healthy after rollback"
[ "$(grep -c '^keel_derper restart$' "$TMP/node/state/service.log")" -eq 2 ] \
  || fail "expected 2 service restarts (upgrade + rollback)"
ok "FreeBSD DERP failed upgrade rolls back cleanly to previous binary and verifies health"

# 6. dinit (Linux) DERP target validation and `dinitctl is-started` probe.
mkdir -p "$TMP/dinitbin" "$TMP/dinit/root/usr/local/bin" "$TMP/dinit/root/var/run" "$TMP/dinit/state"
cat > "$TMP/dinitbin/uname" <<'SH'
#!/bin/sh
if [ "${1:-}" = "-m" ]; then echo "x86_64"; else echo "Linux"; fi
SH
cp -f "$TMP/nodebin/sudo" "$TMP/dinitbin/sudo"
cat > "$TMP/dinitbin/sha256sum" <<SH
#!/bin/sh
case "$HOST_SHA_TOOL" in
  *shasum) "$HOST_SHA_TOOL" -a 256 "\$1" ;;
  *) "$HOST_SHA_TOOL" "\$1" ;;
esac
SH
cat > "$TMP/dinitbin/dinitctl" <<'SH'
#!/bin/sh
act="$1"
svc="$2"
printf '%s %s\n' "$act" "$svc" >> "$MOCK_STATE/dinit.log"
case "$act" in
  is-started)
    [ -f "$MOCK_STATE/started" ]
    exit $?
    ;;
  *) exit 0 ;;
esac
SH
cat > "$TMP/dinitbin/curl" <<'SH'
#!/bin/sh
[ -f "$MOCK_STATE/started" ]
exit $?
SH
cat > "$TMP/dinitbin/pidof" <<'SH'
#!/bin/sh
exit 1
SH
chmod 0755 "$TMP/dinitbin/"*

cat > "$TMP/known_hosts_dinit" <<'KH'
198.51.100.11 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockDinitHostKeyForOfflineTestOnly00000000
KH
chmod 0600 "$TMP/known_hosts_dinit"

cat > "$TMP/fleet_dinit.env" <<'ENV'
FLEET_CONFIGURED=1
DERP_PORT="8443"
FLEET_DERP_RELAYS="dinit-derp:x86_64:dinit:1:keel-derper:derp-dinit.example.test:3478:/etc/derper/authorized_keys"
FLEET_SSH_OVERRIDES="dinit-derp:ops@198.51.100.11"
ENV
chmod 0600 "$TMP/fleet_dinit.env"

run_dinit_deploy() {
  PATH="$TMP/localbin:$PATH" \
  KEEL_FLEET_ENV="$TMP/fleet_dinit.env" \
  FLEET_SSH_KNOWN_HOSTS="$TMP/known_hosts_dinit" \
  KEEL_DEPLOY_NODE_TEST_ROOT="$TMP/dinit/root" \
  MOCK_TEST_NODE_ROOT="$TMP/dinit/root" \
  MOCK_TEST_NODE_STATE="$TMP/dinit/state" \
  MOCK_TEST_NODEBIN="$TMP/dinitbin" \
  MOCK_TEST_COREBIN="$TMP/corebin" \
    sh "$TMP/repo/scripts/deploy-fleet.sh" --no-build --skip-smoke --stage derp "$@"
}

# 6a. FreeBSD ELF must be rejected when targeting Linux dinit DERP.
make_fake_elf "$TMP/repo/target/x86_64-unknown-linux-musl/release/keelscaled" 9 "FBSD_NOT_LINUX"
if run_dinit_deploy --dry-run >/dev/null 2>&1; then
  fail "expected validate_binary to reject FreeBSD ELF for Linux dinit DERP target"
fi

# 6b. Linux ELF with dinitctl is-started active/inactive probes cleanly.
make_fake_elf "$TMP/linux_v1.bin" 0 "LINUX_DERP_V1"
cp -f "$TMP/linux_v1.bin" "$TMP/repo/target/x86_64-unknown-linux-musl/release/keelscaled"
cp -f "$TMP/linux_v1.bin" "$TMP/dinit/root/usr/local/bin/keel-derper"
: > "$TMP/dinit/state/started"
: > "$TMP/dinit/state/dinit.log"
out=$(run_dinit_deploy --dry-run 2>&1) || fail "dinit DERP dry-run failed: $out"
grep -qx "is-started keel-derper" "$TMP/dinit/state/dinit.log" || fail "dinitctl is-started was not called"
case "$out" in
  *"dinit-derp (x86_64/dinit)"*"act=1"*"http=1"*) ;;
  *"dinit-derp (x86_64/dinit)"*"Active"*) ;;
  *) fail "unexpected dinit DERP dry-run output: $out" ;;
esac
rm -f "$TMP/dinit/state/started"
out=$(run_dinit_deploy --dry-run 2>&1) || fail "dinit DERP stopped dry-run failed: $out"
case "$out" in
  *"act=0"*"http=0"*) ;;
  *) fail "expected act=0,http=0 when dinit service is stopped, got: $out" ;;
esac
ok "dinit DERP target validates Linux ELF and probes service via dinitctl is-started"

printf 'PASS: FreeBSD and dinit DERP deploy-fleet tests\n'
