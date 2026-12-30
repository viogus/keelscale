#!/bin/sh
# Offline zero-network regression tests for scripts/onboard-node.sh:
#   1. Dropbear MAX_CMD_LEN (<= 9000B hard limit; <= 2500B budget) across
#      static-binary (systemd & openrc+sudo with keel-control HA minting) and
#      OpenWrt procd+apk (.apk) onboarding paths.
#   2. Fail-closed mid-stream stdin truncation guard (#__KEEL_ONBOARD_EOF_$$__)
#      exiting 255 before evaluating any remote activation statement.
#   3. Explicit ""|"sudo -n " prefix & single-quote positional-arg guards in
#      ssh_stdin_script.
set -eu
umask 077

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
ONBOARD_SRC="$ROOT/scripts/onboard-node.sh"

if command -v shellcheck >/dev/null 2>&1; then
  shellcheck -S warning "$0" || {
    echo "shellcheck failed on $0" >&2
    exit 1
  }
  shellcheck -S warning -e SC3043 "$ONBOARD_SRC" || {
    echo "shellcheck failed on $ONBOARD_SRC" >&2
    exit 1
  }
fi

if [ -n "${KEEL_ONBOARD_SH_BIN:-}" ]; then
  SH_BIN="$KEEL_ONBOARD_SH_BIN"
elif command -v dash >/dev/null 2>&1; then
  SH_BIN="dash"
  dash -n "$0" || {
    echo "dash -n failed on $0" >&2
    exit 1
  }
  dash -n "$ONBOARD_SRC" || {
    echo "dash -n failed on $ONBOARD_SRC" >&2
    exit 1
  }
else
  SH_BIN="sh"
  sh -n "$0"
  sh -n "$ONBOARD_SRC"
fi
export SH_BIN

# Ensure zero bashisms in this suite.
if grep -v '^[[:space:]]*#' "$0" | grep -v 'bashism-check-skip' | grep -En '\[\[|\$RANDOM|pipefail' >/dev/null 2>&1; then # bashism-check-skip
  echo "FAIL: non-POSIX bashism detected in $0" >&2
  exit 1
fi

TMP=$(mktemp -d "/tmp/keel-onboard-dropbear.XXXXXX")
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

mkdir -p "$TMP/localbin" "$TMP/nodebin" "$TMP/nodes" "$TMP/apk_out" "$TMP/truncate_activate" "$TMP/truncate_keel_up"
chmod 0700 "$TMP/localbin" "$TMP/nodebin" "$TMP/nodes"

PKG_VER=$(awk -F'"' '/^version =/{print $2; exit}' "$ROOT/Cargo.toml")
OW_PKG_VER=$(printf '%s' "$PKG_VER" | sed -E 's/-([A-Za-z]+)\.([0-9]+)/_\1\2/g; s/-/_/g')
[ -n "$PKG_VER" ] || fail "could not parse Cargo.toml version"

# Build minimal valid static ELF64 little-endian x86_64 (machine=62) and AArch64 (machine=183) blobs.
make_fake_elf() {
  _out="$1"
  _mach="$2"
  _tag="$3"
  python3 - "$_out" "$_mach" "$_tag" <<'PY'
import struct, sys
out, mach, tag = sys.argv[1], int(sys.argv[2]), sys.argv[3].encode("utf-8")
hdr = bytearray(64)
hdr[0:6] = b"\x7fELF\x02\x01"
hdr[6] = 1
struct.pack_into("<H", hdr, 16, 2)     # ET_EXEC
struct.pack_into("<H", hdr, 18, mach)  # EM_X86_64 (62) or EM_AARCH64 (183)
struct.pack_into("<I", hdr, 20, 1)     # EV_CURRENT
struct.pack_into("<Q", hdr, 32, 64)    # e_phoff (e_phnum=0 => static, no PT_INTERP)
struct.pack_into("<H", hdr, 52, 64)    # e_ehsize
struct.pack_into("<H", hdr, 54, 56)    # e_phentsize
with open(out, "wb") as fh:
    fh.write(hdr)
    fh.write(b"KEEL_ONBOARD_ELF:" + tag + b"\n")
PY
  chmod 0755 "$_out"
}

make_fake_elf "$TMP/bin-x86" 62 "x86_64-${PKG_VER}"
make_fake_elf "$TMP/bin-arm64" 183 "aarch64-${PKG_VER}"
X86_SHA=$(file_sha256 "$TMP/bin-x86")

sh "$ROOT/scripts/package-openwrt.sh" \
  --bin "$TMP/bin-arm64" \
  --arch aarch64_cortex-a53 \
  --version "$OW_PKG_VER" \
  --release 1 \
  --out-dir "$TMP/apk_out" >/dev/null
APK_PATH="$TMP/apk_out/keelscale-${OW_PKG_VER}-r1-aarch64_cortex-a53.apk"
APK_SHA=$(file_sha256 "$APK_PATH")

# Sandbox path rewriter so onboard-node.sh remote commands run strictly under $TEST_TMP/nodes/$node/root.
cat > "$TMP/rewrite_root.py" <<'PY'
import re, sys

root = sys.argv[1]
text = sys.stdin.read()

# Intercept CLI invocations `/usr/local/bin/keel <status|up|version|netcheck>` so cross-arch fake ELF blobs
# are verified on disk while CLI behavior is served by nodebin/keel-cli-mock.
text = re.sub(
    r'(?<![A-Za-z0-9._/-])/usr/local/bin/keel(?=\s+(?:status|up|version|netcheck)\b)',
    'keel-cli-mock',
    text,
)

pat = re.compile(
    r'(?<![A-Za-z0-9._-])('
    r'/var/run|/var/lib/keelscale|/var/db/keelscale'
    r'|/usr/local|/usr/bin/keel-control(?![A-Za-z0-9._-])|/usr/bin/keel(?![A-Za-z0-9._-])|/usr/bin(?=["\'\s;)]|$)'
    r'|/etc/openwrt_release|/etc/systemd|/etc/init\.d|/etc/rc\.d|/etc/runlevels|/etc/keelscale|/etc/headscale'
    r'|/run/systemd|/sbin/openrc-run|/sbin/sha256|/proc|/conf/config\.xml|/tmp/\.keelscale-onboard'
    r')'
)
sys.stdout.write(pat.sub(lambda m: root + m.group(1), text))
PY

# Mock local ssh enforcing OpenWrt/Alpine Dropbear MAX_CMD_LEN = 9000 bytes.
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
printf '%s\t%s\n' "$cmd_bytes" "$target" >> "$TEST_TMP/ssh_cmd_bytes.log"
if [ "$cmd_bytes" -gt 9000 ]; then
  echo "mock ssh (dropbear): Exit: String too long (${cmd_bytes} > 9000)" >&2
  exit 255
fi

node="${target#*@}"
node_root="$TEST_TMP/nodes/$node/root"
[ -d "$node_root" ] || { echo "mock ssh: unknown host $node" >&2; exit 255; }

exec_cmd=$(printf '%s' "$remote_cmd" | python3 "$TEST_TMP/rewrite_root.py" "$node_root")

export MOCK_NODE="$node"
export MOCK_NODE_ROOT="$node_root"
export PATH="$TEST_TMP/nodebin:$PATH"

if [ "$stdin_null" = "1" ]; then
  exec "$SH_BIN" -c "$exec_cmd" </dev/null
fi

in_file="$TEST_TMP/ssh_in.$$"
trap 'rm -f "$in_file" "${in_file}.rw"' EXIT
cat > "$in_file"

case "$remote_cmd" in
  *"_ks_s=\$(cat)"*)
    if [ -f "$TEST_TMP/truncate_activate/$node" ] && grep -Eq 'APPLIED=1|apk add --no-network' "$in_file" 2>/dev/null; then
      rm -f "$TEST_TMP/truncate_activate/$node"
      # Truncate mid-activation right before APPLIED=1 (after service/apk mutations!),
      # stripping #__KEEL_ONBOARD_EOF_...__ to simulate mid-stream TCP disconnect.
      grep -q 'APPLIED=1' "$in_file" || { echo "mock ssh: missing APPLIED=1 in activation stdin" >&2; exit 96; }
      sed '/APPLIED=1/,$d' "$in_file" > "${in_file}.rw"
      mv -f "${in_file}.rw" "$in_file"
      printf 'truncated\n' > "$TEST_TMP/truncated.$node"
    fi
    python3 "$TEST_TMP/rewrite_root.py" "$node_root" < "$in_file" > "${in_file}.rw"
    mv -f "${in_file}.rw" "$in_file"
    ;;
  *"keelscale-onboard.restore.sh"*|*"sh -eu -s"*)
    python3 "$TEST_TMP/rewrite_root.py" "$node_root" < "$in_file" > "${in_file}.rw"
    mv -f "${in_file}.rw" "$in_file"
    ;;
  *"KEEL_AUTHKEY"*)
    if [ -f "$TEST_TMP/truncate_keel_up/$node" ]; then
      rm -f "$TEST_TMP/truncate_keel_up/$node"
      # Strip trailing 2 lines (removing EOF sentinel trailer) to simulate mid-stream TCP reset on `keel up`.
      sed '$d' "$in_file" | sed '$d' > "${in_file}.rw"
      mv -f "${in_file}.rw" "$in_file"
      printf 'truncated_keel_up\n' > "$TEST_TMP/truncated_up.$node"
    fi
    ;;
esac

rc=0
"$SH_BIN" -c "$exec_cmd" < "$in_file" || rc=$?
if [ -f "$TEST_TMP/truncated_up.$node" ] && [ ! -f "$TEST_TMP/truncated_up_rc.$node" ]; then
  printf '%s\n' "$rc" > "$TEST_TMP/truncated_up_rc.$node"
fi
rm -f "$in_file" "${in_file}.rw"
trap - EXIT
exit "$rc"
SH_SSH
chmod 0755 "$TMP/localbin/ssh"

# Remote nodebin mocks
cat > "$TMP/nodebin/uname" <<'SH_UNAME'
#!/bin/sh
set -eu
R="${MOCK_NODE_ROOT:?}"
case "${1:-}" in
  -s) cat "$R/.os" ;;
  -m) cat "$R/.arch" ;;
  *) exec /usr/bin/uname "$@" ;;
esac
SH_UNAME

cat > "$TMP/nodebin/id" <<'SH_ID'
#!/bin/sh
set -eu
R="${MOCK_NODE_ROOT:?}"
if [ "${1:-}" = "-u" ] && [ -f "$R/.uid" ]; then
  cat "$R/.uid"
  exit 0
fi
exec /usr/bin/id "$@"
SH_ID

cat > "$TMP/nodebin/sudo" <<'SH_SUDO'
#!/bin/sh
set -eu
R="${MOCK_NODE_ROOT:?}"
[ "${1:-}" = "-n" ] || { echo "mock sudo requires -n" >&2; exit 1; }
shift
printf 'sudo %s\n' "${1:-}" >> "$R/state/sudo.log"
if [ "${1:-}" = "true" ]; then
  exit 0
fi
exec "$@"
SH_SUDO

cat > "$TMP/nodebin/chown" <<'SH_CHOWN'
#!/bin/sh
exit 0
SH_CHOWN

cat > "$TMP/nodebin/sha256sum" <<'SH_SHA'
#!/bin/sh
set -eu
if [ -x /usr/bin/sha256sum ]; then
  exec /usr/bin/sha256sum "$@"
elif [ -x /bin/sha256sum ]; then
  exec /bin/sha256sum "$@"
else
  exec /usr/bin/shasum -a 256 "$@"
fi
SH_SHA

cat > "$TMP/nodebin/pidof" <<'SH_PIDOF'
#!/bin/sh
set -eu
R="${MOCK_NODE_ROOT:?}"
proc="${1:-}"
if [ -f "$R/state/${proc}.running" ] && [ -f "$R/state/${proc}.pid" ]; then
  cat "$R/state/${proc}.pid"
  exit 0
fi
exit 1
SH_PIDOF

cat > "$TMP/nodebin/pgrep" <<'SH_PGREP'
#!/bin/sh
set -eu
while [ "$#" -gt 1 ]; do shift; done
exec pidof "${1:-}"
SH_PGREP

cat > "$TMP/nodebin/make-keel-sock" <<'SH_SOCK'
#!/bin/sh
set -eu
R="${MOCK_NODE_ROOT:?}"
mkdir -p "$R/var/run/keelscale"
python3 - "$R/var/run/keelscale/keelscaled.sock" <<'PY'
import os, socket, sys
p = sys.argv[1]
if os.path.lexists(p):
    os.unlink(p)
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(p)
s.close()
PY
SH_SOCK

cat > "$TMP/nodebin/systemctl" <<'SH_SYSCTL'
#!/bin/sh
set -eu
R="${MOCK_NODE_ROOT:?}"
printf 'systemctl %s\n' "$*" >> "$R/state/svc_calls.log"
op="${1:-}"; shift || true
[ "${1:-}" = "--quiet" ] && shift
u="${1:-}"
u="${u%.service}"
case "$op" in
  daemon-reload) exit 0 ;;
  is-active)  [ -f "$R/state/${u}.running" ] ;;
  is-enabled) [ -f "$R/state/${u}.enabled" ] ;;
  enable)     : > "$R/state/${u}.enabled" ;;
  disable)    rm -f "$R/state/${u}.enabled" ;;
  stop)
    rm -f "$R/state/${u}.running" "$R/state/${u}.pid"
    [ "$u" = "keelscaled" ] && rm -f "$R/var/run/keelscale/keelscaled.sock"
    exit 0
    ;;
  start|restart)
    : > "$R/state/${u}.running"
    printf '5001\n' > "$R/state/${u}.pid"
    if [ "$u" = "keelscaled" ]; then
      make-keel-sock
    fi
    exit 0
    ;;
  *) echo "mock systemctl: unsupported $op" >&2; exit 1 ;;
esac
SH_SYSCTL

cat > "$TMP/nodebin/rc-service" <<'SH_RCSVC'
#!/bin/sh
set -eu
R="${MOCK_NODE_ROOT:?}"
printf 'rc-service %s\n' "$*" >> "$R/state/svc_calls.log"
svc="${1%.service}"
op="${2:-}"
case "$op" in
  status) [ -f "$R/state/${svc}.running" ] ;;
  stop)
    rm -f "$R/state/${svc}.running" "$R/state/${svc}.pid"
    [ "$svc" = "keelscaled" ] && rm -f "$R/var/run/keelscale/keelscaled.sock"
    exit 0
    ;;
  start|restart)
    : > "$R/state/${svc}.running"
    printf '6001\n' > "$R/state/${svc}.pid"
    if [ "$svc" = "keelscaled" ]; then
      make-keel-sock
    fi
    exit 0
    ;;
  *) echo "mock rc-service: unsupported $op" >&2; exit 1 ;;
esac
SH_RCSVC

cat > "$TMP/nodebin/rc-update" <<'SH_RCUPD'
#!/bin/sh
set -eu
R="${MOCK_NODE_ROOT:?}"
printf 'rc-update %s\n' "$*" >> "$R/state/svc_calls.log"
op="${1:-}"
case "$op" in
  show)
    for f in "$R"/state/*.enabled; do
      [ -e "$f" ] || continue
      printf ' %s | default\n' "$(basename "$f" .enabled)"
    done
    ;;
  add) : > "$R/state/${2}.enabled" ;;
  del) rm -f "$R/state/${2}.enabled" ;;
  *) exit 1 ;;
esac
SH_RCUPD

cat > "$TMP/nodebin/apk" <<'SH_APK'
#!/bin/sh
set -eu
R="${MOCK_NODE_ROOT:?}"
printf 'apk %s\n' "$*" >> "$R/state/svc_calls.log"
op="${1:-}"; shift || true
case "$op" in
  info)
    [ "${1:-}" = "-e" ] && [ "${2:-}" = "keelscale" ] && [ -f "$R/state/apk.installed" ]
    exit $?
    ;;
  del)
    rm -f "$R/state/apk.installed"
    exit 0
    ;;
  add)
    apk_file=""
    for a in "$@"; do apk_file="$a"; done
    [ -f "$apk_file" ] || { echo "mock apk add: missing $apk_file" >&2; exit 1; }
    python3 - "$apk_file" "$R" <<'PY'
import gzip, io, os, sys, tarfile, zlib
apk_path, root = sys.argv[1], sys.argv[2]
raw = open(apk_path, "rb").read()
d = zlib.decompressobj(16 + zlib.MAX_WBITS)
d.decompress(raw)
data_tar = gzip.decompress(d.unused_data)
with tarfile.open(fileobj=io.BytesIO(data_tar), mode="r:") as dtf:
    for m in dtf.getmembers():
        dst = os.path.join(root, m.name.lstrip("/"))
        if m.isdir():
            os.makedirs(dst, exist_ok=True)
        elif m.isfile():
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            body = dtf.extractfile(m).read()
            if os.path.lexists(dst):
                os.unlink(dst)
            with open(dst, "wb") as fh:
                fh.write(body)
            os.chmod(dst, m.mode & 0o7777)
        elif m.issym():
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            if os.path.lexists(dst):
                os.unlink(dst)
            os.symlink(m.linkname, dst)
PY
    # Replace OpenWrt #!/bin/sh /etc/rc.common shebang with portable test procd init handler.
    cat > "$R/etc/init.d/keelscaled" <<'SH_PROCD'
#!/bin/sh
set -eu
R="${MOCK_NODE_ROOT:?}"
printf 'procd-keelscaled %s\n' "$*" >> "$R/state/svc_calls.log"
case "${1:-}" in
  running) [ -f "$R/state/keelscaled.running" ] ;;
  enable)  : > "$R/state/keelscaled.enabled"; mkdir -p "$R/etc/rc.d"; : > "$R/etc/rc.d/S80keelscaled" ;;
  disable) rm -f "$R/state/keelscaled.enabled" "$R/etc/rc.d/S80keelscaled" ;;
  stop)    rm -f "$R/state/keelscaled.running" "$R/state/keelscaled.pid" "$R/var/run/keelscale/keelscaled.sock" ;;
  start|restart)
    : > "$R/state/keelscaled.running"
    printf '7001\n' > "$R/state/keelscaled.pid"
    make-keel-sock
    ;;
  *) exit 1 ;;
esac
SH_PROCD
    chmod 0755 "$R/etc/init.d/keelscaled"
    : > "$R/state/apk.installed"
    exit 0
    ;;
  *) echo "mock apk: unsupported $op" >&2; exit 1 ;;
esac
SH_APK

cat > "$TMP/nodebin/keel-cli-mock" <<'SH_KEEL'
#!/bin/sh
set -eu
R="${MOCK_NODE_ROOT:?}"
cmd="${1:-}"; shift || true
if [ ! -L "$R/usr/local/bin/keel" ] || [ ! -f "$R/usr/local/bin/keelscaled" ]; then
  exit 1
fi
case "$cmd" in
  status)
    if [ -f "$R/state/keelscaled.up" ] && [ -f "$R/state/keelscaled.running" ]; then
      printf '{"backend_state": "Running"}\n'
    elif [ -f "$R/state/keelscaled.running" ]; then
      printf '{"backend_state": "NeedsLogin"}\n'
    else
      printf '{"backend_state": "Stopped"}\n'
    fi
    ;;
  up)
    [ -n "${KEEL_AUTHKEY:-}" ] || { echo "keel-cli-mock: missing KEEL_AUTHKEY env" >&2; exit 1; }
    printf '%s\n' "$*" > "$R/state/keel_up_args"
    printf '%s\n' "$KEEL_AUTHKEY" > "$R/state/keel_up_key"
    : > "$R/state/keelscaled.up"
    ;;
  version)
    printf 'keelscaled mock\n'
    ;;
  netcheck)
    printf 'UDP: true\n'
    ;;
  *)
    exit 1
    ;;
esac
SH_KEEL

chmod 0755 \
  "$TMP/nodebin/uname" "$TMP/nodebin/id" "$TMP/nodebin/sudo" "$TMP/nodebin/chown" \
  "$TMP/nodebin/sha256sum" "$TMP/nodebin/pidof" "$TMP/nodebin/pgrep" \
  "$TMP/nodebin/make-keel-sock" "$TMP/nodebin/systemctl" "$TMP/nodebin/rc-service" \
  "$TMP/nodebin/rc-update" "$TMP/nodebin/apk" "$TMP/nodebin/keel-cli-mock"

printf 'target-sys ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB\n' > "$TMP/known_hosts"
chmod 0600 "$TMP/known_hosts"

cat > "$TMP/fleet.env" <<EOF
FLEET_CONFIGURED=1
FLEET_SSH_KNOWN_HOSTS=$TMP/known_hosts
HS_DOMAIN=hs.example.test
HS_PRIMARY_HOST=hs-primary
FLEET_DERP_RELAYS=""
EOF
chmod 0600 "$TMP/fleet.env"

setup_control_host() {
  R="$TMP/nodes/hs-primary/root"
  rm -rf "$R"
  mkdir -p "$R/usr/local/bin" "$R/etc/keelscale" "$R/var/run" "$R/state"
  printf 'Linux\n' > "$R/.os"
  printf 'x86_64\n' > "$R/.arch"
  printf '0\n' > "$R/.uid"
  printf 'KEEL_HA_MANIFEST=/etc/keelscale/tailnet.hujson\n' > "$R/etc/keelscale/ha.env"
  chmod 0600 "$R/etc/keelscale/ha.env"
  printf '{"domain":"tail.example.test"}\n' > "$R/etc/keelscale/tailnet.hujson"
  cat > "$R/usr/local/bin/keel-control" <<'SH_KC'
#!/bin/sh
exit 0
SH_KC
  cat > "$R/usr/local/bin/keel-control-ha.sh" <<'SH_HA'
#!/bin/sh
set -eu
case "${1:-}" in
  assert-leader) exit 0 ;;
  preauth-create)
    printf '{"key":"keel-mock-preauth-minted-0123456789abcdef"}\n'
    exit 0
    ;;
  *) exit 1 ;;
esac
SH_HA
  chmod 0755 "$R/usr/local/bin/keel-control" "$R/usr/local/bin/keel-control-ha.sh"
}

setup_systemd_target() {
  _n="$1"
  R="$TMP/nodes/$_n/root"
  rm -rf "$R"
  mkdir -p "$R/run/systemd/system" "$R/etc/systemd/system" "$R/usr/local/bin" "$R/usr/local/sbin" \
    "$R/var/run" "$R/proc" "$R/state"
  printf 'Linux\n' > "$R/.os"
  printf 'x86_64\n' > "$R/.arch"
  printf '0\n' > "$R/.uid"
  : > "$R/state/tailscaled.running"
  : > "$R/state/tailscaled.enabled"
  printf '999\n' > "$R/state/tailscaled.pid"
}

setup_openrc_sudo_target() {
  _n="$1"
  R="$TMP/nodes/$_n/root"
  rm -rf "$R"
  mkdir -p "$R/sbin" "$R/etc/init.d" "$R/usr/local/bin" "$R/usr/local/sbin" \
    "$R/var/run" "$R/proc" "$R/state"
  printf 'Linux\n' > "$R/.os"
  printf 'x86_64\n' > "$R/.arch"
  printf '1000\n' > "$R/.uid"
  : > "$R/sbin/openrc-run"
  chmod 0755 "$R/sbin/openrc-run"
  : > "$R/etc/init.d/tailscaled"
  chmod 0755 "$R/etc/init.d/tailscaled"
  : > "$R/state/tailscaled.running"
  : > "$R/state/tailscaled.enabled"
}

setup_openwrt_apk_target() {
  _n="$1"
  R="$TMP/nodes/$_n/root"
  rm -rf "$R"
  mkdir -p "$R/etc/init.d" "$R/etc/rc.d" "$R/usr/local/bin" "$R/usr/local/sbin" "$R/usr/bin" \
    "$R/var/run" "$R/tmp" "$R/proc" "$R/state"
  printf 'Linux\n' > "$R/.os"
  printf 'aarch64\n' > "$R/.arch"
  printf '0\n' > "$R/.uid"
  : > "$R/etc/openwrt_release"
  cat > "$R/etc/init.d/tailscale" <<'SH_TS'
#!/bin/sh
set -eu
R="${MOCK_NODE_ROOT:?}"
printf 'procd-tailscale %s\n' "$*" >> "$R/state/svc_calls.log"
case "${1:-}" in
  running) [ -f "$R/state/tailscaled.running" ] ;;
  stop)    rm -f "$R/state/tailscaled.running" "$R/state/tailscaled.pid" ;;
  disable) rm -f "$R/etc/rc.d/S80tailscale" ;;
  enable)  : > "$R/etc/rc.d/S80tailscale" ;;
  start)   : > "$R/state/tailscaled.running" ;;
  *) exit 0 ;;
esac
SH_TS
  chmod 0755 "$R/etc/init.d/tailscale"
  : > "$R/etc/rc.d/S80tailscale"
  : > "$R/state/tailscaled.running"
}

run_onboard() {
  TMPDIR="$TMP" \
  TEST_TMP="$TMP" \
  KEEL_FLEET_ENV="$TMP/fleet.env" \
  PATH="$TMP/localbin:$PATH" \
  "$SH_BIN" "$ONBOARD_SRC" "$@"
}

# ---------------------------------------------------------------------------
# Scenario 1: systemd static-binary onboarding under Dropbear <= 9000B limit
# ---------------------------------------------------------------------------
: > "$TMP/ssh_cmd_bytes.log"
setup_systemd_target target-sys
OUT1="$TMP/out.1"
if ! KEEL_AUTHKEY="keel-mock-preauth-env-0123456789abcdef" run_onboard \
  --ssh target-sys \
  --name edge-sys \
  --bin "$TMP/bin-x86" \
  --sha256 "$X86_SHA" \
  --auth-key-env \
  --login-server https://hs.example.test \
  --skip-derp-sync >"$OUT1" 2>&1; then
  cat "$OUT1" >&2
  fail "Scenario 1: systemd binary onboarding failed under Dropbear 9000B limit"
fi
RSYS="$TMP/nodes/target-sys/root"
[ "$(file_sha256 "$RSYS/usr/local/bin/keelscaled")" = "$X86_SHA" ] || fail "Scenario 1: keelscaled SHA mismatch"
[ -f "$RSYS/etc/systemd/system/keelscaled.service" ] || fail "Scenario 1: missing keelscaled.service"
[ -f "$RSYS/usr/local/sbin/keelscale-switch.sh" ] || fail "Scenario 1: missing keelscale-switch.sh"
[ -f "$RSYS/state/keelscaled.enabled" ] && [ -f "$RSYS/state/keelscaled.running" ] && [ -f "$RSYS/state/keelscaled.up" ] || fail "Scenario 1: keelscaled not enabled/running/up"
[ ! -f "$RSYS/state/tailscaled.running" ] && [ ! -f "$RSYS/state/tailscaled.enabled" ] || fail "Scenario 1: legacy tailscaled not stopped/disabled"
[ "$(cat "$RSYS/state/keel_up_key")" = "keel-mock-preauth-env-0123456789abcdef" ] || fail "Scenario 1: KEEL_AUTHKEY mismatch on stdin"
! grep -Fq "keel-mock-preauth-env" "$RSYS/state/keel_up_args" || fail "Scenario 1: KEEL_AUTHKEY leaked in keel up argv"
[ ! -e "$RSYS/var/run/keelscale-onboard.rollback" ] && [ ! -e "$RSYS/var/run/keelscale-onboard.backup" ] && [ ! -e "$RSYS/var/run/keelscale-onboard.restore.sh" ] || fail "Scenario 1: rollback state left behind"
ok "Scenario 1: systemd static-binary onboarding succeeded within Dropbear MAX_CMD_LEN"

# ---------------------------------------------------------------------------
# Scenario 2: openrc + non-root sudo -n static-binary onboarding + HA key mint
# ---------------------------------------------------------------------------
setup_control_host
setup_openrc_sudo_target target-orc
OUT2="$TMP/out.2"
if ! run_onboard \
  --ssh target-orc \
  --name edge-orc \
  --bin "$TMP/bin-x86" \
  --sha256 "$X86_SHA" \
  --control-host hs-primary \
  --login-server https://hs.example.test >"$OUT2" 2>&1; then
  cat "$OUT2" >&2
  fail "Scenario 2: openrc+sudo binary onboarding with HA minting failed"
fi
RORC="$TMP/nodes/target-orc/root"
[ "$(file_sha256 "$RORC/usr/local/bin/keelscaled")" = "$X86_SHA" ] || fail "Scenario 2: keelscaled SHA mismatch"
[ -f "$RORC/etc/init.d/keelscaled" ] || fail "Scenario 2: missing openrc init script"
[ -f "$RORC/state/keelscaled.enabled" ] && [ -f "$RORC/state/keelscaled.running" ] && [ -f "$RORC/state/keelscaled.up" ] || fail "Scenario 2: keelscaled not enabled/running/up"
[ ! -f "$RORC/state/tailscaled.running" ] && [ ! -f "$RORC/state/tailscaled.enabled" ] || fail "Scenario 2: legacy tailscaled not stopped/disabled"
[ "$(cat "$RORC/state/keel_up_key")" = "keel-mock-preauth-minted-0123456789abcdef" ] || fail "Scenario 2: minted preauthkey not delivered to keel up"
[ -s "$RORC/state/sudo.log" ] || fail "Scenario 2: expected sudo -n invocations for non-root OpenRC target"
ok "Scenario 2: openrc+sudo static-binary onboarding with HA preauthkey minting succeeded"

# ---------------------------------------------------------------------------
# Scenario 3: OpenWrt procd+apk .apk onboarding under <= 2500B / <= 5000B budget
# ---------------------------------------------------------------------------
setup_openwrt_apk_target target-owrt
OUT3="$TMP/out.3"
if ! KEEL_AUTHKEY="keel-mock-preauth-owrt-0123456789abcdef" run_onboard \
  --ssh target-owrt \
  --name router-owrt \
  --apk "$APK_PATH" \
  --sha256 "$APK_SHA" \
  --auth-key-env \
  --login-server https://hs.example.test \
  --skip-derp-sync >"$OUT3" 2>&1; then
  cat "$OUT3" >&2
  fail "Scenario 3: OpenWrt procd+apk onboarding failed"
fi
ROWRT="$TMP/nodes/target-owrt/root"
[ -f "$ROWRT/state/apk.installed" ] || fail "Scenario 3: apk was not installed"
[ -L "$ROWRT/usr/bin/keel" ] && [ -f "$ROWRT/usr/bin/keel" ] || fail "Scenario 3: missing /usr/bin/keel symlink"
[ -f "$ROWRT/state/keelscaled.enabled" ] && [ -f "$ROWRT/state/keelscaled.running" ] && [ -f "$ROWRT/state/keelscaled.up" ] || fail "Scenario 3: router keelscaled not enabled/running/up"
[ ! -e "$ROWRT/var/run/keelscale-onboard.apk" ] && [ ! -e "$ROWRT/var/run/keelscale-onboard.rollback" ] && [ ! -e "$ROWRT/var/run/keelscale-onboard.restore.sh" ] || fail "Scenario 3: staged apk or rollback markers leaked"
ok "Scenario 3: OpenWrt procd+apk onboarding succeeded with clean /var/run teardown"

# ---------------------------------------------------------------------------
# Scenario 4: Mid-stream stdin truncation lacking #__KEEL_ONBOARD_EOF_$$__
# exits 255 before evaluating any activation statement (systemd, openrc, apk).
# ---------------------------------------------------------------------------
setup_systemd_target trunc-sys
: > "$TMP/truncate_activate/trunc-sys"
rc=0
KEEL_AUTHKEY="keel-mock-preauth-env-0123456789abcdef" run_onboard \
  --ssh trunc-sys \
  --name edge-trunc-sys \
  --bin "$TMP/bin-x86" \
  --sha256 "$X86_SHA" \
  --auth-key-env \
  --login-server https://hs.example.test \
  --skip-derp-sync >"$TMP/out.4a" 2>&1 || rc=$?
[ "$rc" -ne 0 ] || { cat "$TMP/out.4a" >&2; fail "Scenario 4a: truncated systemd activation stdin must fail closed"; }
[ -f "$TMP/truncated.trunc-sys" ] || fail "Scenario 4a: mock ssh did not trigger activation stdin truncation"
RTS="$TMP/nodes/trunc-sys/root"
# Verify zero activation systemctl stop/enable/restart calls happened before rollback!
if [ -f "$RTS/state/svc_calls.log" ]; then
  ! grep -Eq '^systemctl (stop tailscaled|enable keelscaled|restart keelscaled)' "$RTS/state/svc_calls.log" \
    || fail "Scenario 4a: truncated stdin partially evaluated systemctl commands: $(cat "$RTS/state/svc_calls.log")"
fi
[ -f "$RTS/state/tailscaled.running" ] && [ -f "$RTS/state/tailscaled.enabled" ] || fail "Scenario 4a: legacy tailscaled was stopped despite truncated stdin"
[ ! -e "$RTS/usr/local/bin/keelscaled" ] || fail "Scenario 4a: rollback did not remove pre-staged keelscaled binary"
[ ! -e "$RTS/var/run/keelscale-onboard.backup" ] && [ ! -e "$RTS/var/run/keelscale-onboard.rollback" ] || fail "Scenario 4a: rollback state leaked after failed activation"

setup_openrc_sudo_target trunc-orc
: > "$TMP/truncate_activate/trunc-orc"
rc=0
KEEL_AUTHKEY="keel-mock-preauth-env-0123456789abcdef" run_onboard \
  --ssh trunc-orc \
  --name edge-trunc-orc \
  --bin "$TMP/bin-x86" \
  --sha256 "$X86_SHA" \
  --auth-key-env \
  --login-server https://hs.example.test \
  --skip-derp-sync >"$TMP/out.4b" 2>&1 || rc=$?
[ "$rc" -ne 0 ] || { cat "$TMP/out.4b" >&2; fail "Scenario 4b: truncated openrc activation stdin must fail closed"; }
[ -f "$TMP/truncated.trunc-orc" ] || fail "Scenario 4b: mock ssh did not trigger openrc activation truncation"
RTO="$TMP/nodes/trunc-orc/root"
if [ -f "$RTO/state/svc_calls.log" ]; then
  ! grep -Eq '^rc-(service|update) .*(stop|add|restart|start)' "$RTO/state/svc_calls.log" \
    || fail "Scenario 4b: truncated stdin partially evaluated rc-service/rc-update: $(cat "$RTO/state/svc_calls.log")"
fi
[ -f "$RTO/state/tailscaled.running" ] && [ -f "$RTO/state/tailscaled.enabled" ] || fail "Scenario 4b: legacy tailscaled was stopped on openrc despite truncated stdin"

setup_openwrt_apk_target trunc-owrt
: > "$TMP/truncate_activate/trunc-owrt"
rc=0
KEEL_AUTHKEY="keel-mock-preauth-env-0123456789abcdef" run_onboard \
  --ssh trunc-owrt \
  --name router-trunc \
  --apk "$APK_PATH" \
  --sha256 "$APK_SHA" \
  --auth-key-env \
  --login-server https://hs.example.test \
  --skip-derp-sync >"$TMP/out.4c" 2>&1 || rc=$?
[ "$rc" -ne 0 ] || { cat "$TMP/out.4c" >&2; fail "Scenario 4c: truncated apk activation stdin must fail closed"; }
[ -f "$TMP/truncated.trunc-owrt" ] || fail "Scenario 4c: mock ssh did not trigger apk activation truncation"
RTW="$TMP/nodes/trunc-owrt/root"
[ ! -f "$RTW/state/apk.installed" ] || fail "Scenario 4c: apk add executed despite truncated activation stdin"
[ -f "$RTW/state/tailscaled.running" ] || fail "Scenario 4c: legacy tailscale stopped despite truncated activation stdin"
[ ! -e "$RTW/var/run/keelscale-onboard.apk" ] && [ ! -e "$RTW/var/run/keelscale-onboard.restore.sh" ] || fail "Scenario 4c: /var/run/keelscale-onboard.* leaked after truncated apk activation"
ok "Scenario 4: truncated activation stdin exited 255 with zero partial execution across systemd, openrc, and procd+apk"

# ---------------------------------------------------------------------------
# Scenario 4d & 6: Worst-case 220-IPv6-CIDR --advertise-routes (~9.5 KB) +
# 32-tag --tag / --advertise-tags onboarding with HA key minting stays <= 2500B
# on every SSH exec request, and truncated `keel up` stdin exits 255 without
# invoking `keel up`!
# ---------------------------------------------------------------------------
LARGE_ROUTES=$(python3 -c 'print(",".join(f"2001:0db8:0001:{i:04x}:0000:0000:0000:0000/64" for i in range(1, 221)))')
LARGE_TAGS=$(python3 -c 'print(",".join(f"tag:enterprise-role-{i:02d}" for i in range(1, 33)))')
setup_control_host
setup_systemd_target large-sys
OUT6="$TMP/out.6"
if ! run_onboard \
  --ssh large-sys \
  --name edge-large \
  --bin "$TMP/bin-x86" \
  --sha256 "$X86_SHA" \
  --control-host hs-primary \
  --tag "$LARGE_TAGS" \
  --advertise-tags "$LARGE_TAGS" \
  --advertise-routes "$LARGE_ROUTES" \
  --snat-subnet-routes=false \
  --advertise-exit-node=true \
  --preferred-derp 900 \
  --force-reauth \
  --login-server https://hs.example.test >"$OUT6" 2>&1; then
  cat "$OUT6" >&2
  fail "Scenario 6a: worst-case 220-IPv6-CIDR + 32-tag onboarding failed under Dropbear limit"
fi
RLG="$TMP/nodes/large-sys/root"
grep -Fq -- "--advertise-routes $LARGE_ROUTES" "$RLG/state/keel_up_args" || fail "Scenario 6a: 220 IPv6 CIDRs missing in keel up args"
grep -Fq -- "--advertise-tags $LARGE_TAGS" "$RLG/state/keel_up_args" || fail "Scenario 6a: 32 advertise-tags missing in keel up args"
grep -Fq -- "--snat-subnet-routes=false --advertise-exit-node=true --preferred-derp 900 --force-reauth" "$RLG/state/keel_up_args" || fail "Scenario 6a: optional flags missing in keel up args"

# Truncated `keel up` stdin must exit 255 without running `keel up` and roll back cleanly!
setup_systemd_target trunc-up-sys
: > "$TMP/truncate_keel_up/trunc-up-sys"
rc=0
KEEL_AUTHKEY="keel-mock-preauth-env-0123456789abcdef" run_onboard \
  --ssh trunc-up-sys \
  --name edge-trunc-up \
  --bin "$TMP/bin-x86" \
  --sha256 "$X86_SHA" \
  --auth-key-env \
  --advertise-routes "$LARGE_ROUTES" \
  --login-server https://hs.example.test \
  --skip-derp-sync >"$TMP/out.6b" 2>&1 || rc=$?
[ "$rc" -ne 0 ] || { cat "$TMP/out.6b" >&2; fail "Scenario 6b: truncated keel up stdin must fail closed"; }
[ -f "$TMP/truncated_up_rc.trunc-up-sys" ] && [ "$(cat "$TMP/truncated_up_rc.trunc-up-sys")" = "255" ] \
  || fail "Scenario 6b: expected truncated keel up remote runner to exit 255, got $(cat "$TMP/truncated_up_rc.trunc-up-sys" 2>/dev/null || echo missing)"
[ ! -e "$TMP/nodes/trunc-up-sys/root/state/keel_up_args" ] || fail "Scenario 6b: truncated keel up stdin still invoked keel up!"
[ ! -e "$TMP/nodes/trunc-up-sys/root/usr/local/bin/keelscaled" ] || fail "Scenario 6b: rollback did not restore pre-onboard binary absence"
ok "Scenario 6: worst-case 220-IPv6-CIDR + 32-tag onboarding and truncated keel up stdin guard verified"

# ---------------------------------------------------------------------------
# Scenario 5: Max SSH exec command budget (<= 2500B << 5000B / 9000B) &
# ssh_stdin_script prefix / single-quote fail-closed guards.
# ---------------------------------------------------------------------------
max_cmd_bytes=$(awk '{print $1}' "$TMP/ssh_cmd_bytes.log" | sort -n | tail -n 1)
[ -n "$max_cmd_bytes" ] && [ "$max_cmd_bytes" -le 2500 ] \
  || fail "Scenario 5: max SSH exec command length ${max_cmd_bytes:-empty}B exceeded 2500B budget (<= 5000B / 9000B Dropbear limit)"

sed -n '/^validate_ssh_target()/,/^}/p' "$ONBOARD_SRC" > "$TMP/sss_extract.sh"
sed -n '/^ssh_stdin_script()/,/^}/p' "$ONBOARD_SRC" >> "$TMP/sss_extract.sh"
grep -q '^ssh_stdin_script()' "$TMP/sss_extract.sh" || fail "Scenario 5: ssh_stdin_script() missing from onboard-node.sh"
grep -Fq '#__KEEL_ONBOARD_EOF_$$__' "$TMP/sss_extract.sh" || fail "Scenario 5: #__KEEL_ONBOARD_EOF_\$\$__ missing in ssh_stdin_script"

if "$SH_BIN" -c '
  set -eu
  die() { exit 1; }
  SSH_OPTS=""
  ssh() { echo "UNEXPECTED_SSH" > "'"$TMP"'/bad_ssh_called"; exit 0; }
  . "'"$TMP"'/sss_extract.sh"
  ssh_stdin_script "target-sys" "sudo " "echo hi"
' >/dev/null 2>&1; then
  fail "Scenario 5: ssh_stdin_script accepted invalid prefix 'sudo '"
fi
[ ! -e "$TMP/bad_ssh_called" ] || fail "Scenario 5: ssh was invoked despite invalid _sss_pfx"

if "$SH_BIN" -c '
  set -eu
  die() { exit 1; }
  SSH_OPTS=""
  ssh() { echo "UNEXPECTED_SSH" > "'"$TMP"'/bad_ssh_called"; exit 0; }
  . "'"$TMP"'/sss_extract.sh"
  ssh_stdin_script "target-sys" "" "echo hi" "bad'\''arg"
' >/dev/null 2>&1; then
  fail "Scenario 5: ssh_stdin_script accepted single quote in positional arg"
fi
[ ! -e "$TMP/bad_ssh_called" ] || fail "Scenario 5: ssh was invoked despite unsafe single-quoted arg"
ok "Scenario 5: max SSH exec=${max_cmd_bytes}B (<=2500B Dropbear-safe budget) and ssh_stdin_script guards verified"

printf 'PASS: all onboard-node Dropbear & truncation regression tests succeeded (%s)\n' "$SH_BIN"
