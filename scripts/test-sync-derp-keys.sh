#!/bin/sh
# Offline zero-network regression suite for `scripts/sync-derp-keys.sh` and
# `scripts/onboard-node.sh` DERP allowlist sync integration.
set -eu
umask 077

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
SYNC_SCRIPT="$ROOT/scripts/sync-derp-keys.sh"

fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
ok()   { printf 'ok: %s\n' "$*"; }

[ -f "$SYNC_SCRIPT" ] || fail "missing $SYNC_SCRIPT"

if command -v shellcheck >/dev/null 2>&1; then
  shellcheck -S warning "$0" "$SYNC_SCRIPT" "$ROOT/scripts/control/derp-recv-authorized-keys" \
    || fail "shellcheck failed on sync-derp-keys.sh or derp-recv-authorized-keys"
  shellcheck -S warning -e SC3043 "$ROOT/scripts/onboard-node.sh" || fail "shellcheck failed on onboard-node.sh"
fi

if grep -n '\$RANDOM' "$SYNC_SCRIPT" >/dev/null 2>&1; then
  fail "sync-derp-keys.sh uses non-POSIX \$RANDOM"
fi
ok "sync-derp-keys.sh passes shellcheck and POSIX \$RANDOM check"

# Use /tmp so paths satisfy strict `[A-Za-z0-9._/-]` ancestor validation on macOS and Linux.
TMP=$(mktemp -d "/tmp/keel-sync-derp-test.XXXXXX")
cleanup() { rm -rf "$TMP"; }
trap cleanup EXIT HUP INT TERM

chmod 0700 "$TMP"
mkdir -p "$TMP/localbin" "$TMP/nodebin" "$TMP/derp_out"
chmod 0700 "$TMP/localbin" "$TMP/nodebin" "$TMP/derp_out"

# Mock local `ssh` routing to per-host isolated roots (`$TMP/nodes/<host>/root`)
cat > "$TMP/localbin/ssh" <<'SH_SSH'
#!/bin/sh
set -eu
stdin_null=0
port_seen=""
user_seen=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    -n) stdin_null=1; shift ;;
    -4|-6) shift ;;
    -p) port_seen="$2"; shift 2 ;;
    -l) user_seen="$2"; shift 2 ;;
    -o) shift 2 ;;
    -*) echo "mock ssh: unsupported flag $1" >&2; exit 255 ;;
    *) break ;;
  esac
done
target="$1"
shift
case "$target" in
  *@*) user_seen="${target%%@*}"; host="${target#*@}" ;;
  *)   host="$target" ;;
esac
printf '%s|%s|%s\n' "$host" "$port_seen" "$user_seen" >> "${TEST_TMP}/ssh_calls.log"
if [ -f "${TEST_TMP}/ssh_down/${host}" ]; then
  echo "mock ssh: connection refused to ${host}" >&2
  exit 255
fi
NR="${TEST_TMP}/nodes/${host}/root"
[ -d "$NR" ] || { echo "mock ssh: unknown host ${host}" >&2; exit 255; }
export MOCK_NODE="$host"
export KEEL_DEPLOY_CONTROL_NODE_ROOT="$NR"
export PATH="${TEST_TMP}/nodebin:/usr/bin:/bin"
if [ "$stdin_null" = "1" ]; then
  exec sh -c "$*" </dev/null
else
  exec sh -c "$*"
fi
SH_SSH

cat > "$TMP/nodebin/sudo" <<'SH_SUDO'
#!/bin/sh
set -eu
if [ "${1:-}" = "-n" ]; then shift; fi
printf '%s sudo %s\n' "${MOCK_NODE:-unknown}" "$*" >> "${TEST_TMP}/sudo.log"
exec "$@"
SH_SUDO

cat > "$TMP/nodebin/pidof" <<'SH_PIDOF'
#!/bin/sh
set -eu
R="${KEEL_DEPLOY_CONTROL_NODE_ROOT:?}"
want="${1:-}"
out=""
for pdir in "$R"/proc/[0-9]*; do
  [ -r "$pdir/comm" ] || continue
  if [ "$(tr -d '\r\n' < "$pdir/comm")" = "$want" ]; then
    p=$(basename "$pdir")
    out="${out:+$out }$p"
  fi
done
[ -n "$out" ] || exit 1
printf '%s\n' "$out"
SH_PIDOF

chmod 0755 "$TMP/localbin/ssh" "$TMP/nodebin/sudo" "$TMP/nodebin/pidof"

K1="nodekey:1111111111111111111111111111111111111111111111111111111111111111"
K2_UPPER="nodekey:222222222222222222222222222222222222222222222222222222222222ABCD"
K2_LOWER="nodekey:222222222222222222222222222222222222222222222222222222222222abcd"
K3="nodekey:3333333333333333333333333333333333333333333333333333333333333333"
K_EXPIRED="nodekey:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"

printf 'hs-primary ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB\n' > "$TMP/known_hosts"
chmod 0600 "$TMP/known_hosts"

write_base_fleet_env() {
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
FLEET_MIN_NODES_ONLINE=3
FLEET_DERP_RELAYS="derp-a:x86_64:systemd:0:keel-derper:derpa.example.test:3478:/etc/derper/authorized_keys derp-b:aarch64:openrc:1:keel-derper:derpb.example.test:3478"
FLEET_SSH_OVERRIDES="
derp-b: -p 2222 ops@derp-b
"
EOF
  chmod 0600 "$TMP/fleet.env"
}

setup_cluster() {
  rm -rf "$TMP/nodes" "$TMP/ssh_down" "$TMP/derp_out"/* "$TMP/sudo.log" "$TMP/ssh_calls.log" "$TMP/custom_nodes_json"
  mkdir -p "$TMP/ssh_down" "$TMP/derp_out"
  : > "$TMP/sudo.log"
  : > "$TMP/ssh_calls.log"
  write_base_fleet_env

  for host in hs-primary hs-standby-cn hs-standby-intl; do
    R="$TMP/nodes/$host/root"
    mkdir -p "$R/usr/local/bin" "$R/etc/keelscale/custom" "$R/var/lib/keelscale/custom"
    chmod 0700 "$TMP/nodes" "$TMP/nodes/$host" "$R" "$R/etc/keelscale" "$R/etc/keelscale/custom" "$R/var/lib/keelscale" "$R/var/lib/keelscale/custom"

    role="follower"
    svc="inactive"
    if [ "$host" = "hs-standby-intl" ]; then
      role="leader"
      svc="active"
    fi
    printf '%s' "$role" > "$R/.ha_role"
    printf '36' > "$R/.ha_term"
    printf 'hs-standby-intl' > "$R/.ha_leader"
    printf '1028' > "$R/.ha_lease_until"
    printf '1000' > "$R/.ha_now"
    printf '%s' "$svc" > "$R/.ha_svc"

    cat > "$R/usr/local/bin/keel-control-ha.sh" <<'SH_HA'
#!/bin/sh
set -eu
R="${KEEL_DEPLOY_CONTROL_NODE_ROOT:?}"
while [ "$#" -gt 0 ]; do
  case "$1" in
    --env|--node) shift 2 ;;
    status)
      printf 'node=%s role=%s term=%s leader=%s lease_until=%s now=%s lease_secs=30 quorum_lost_since=0 unhealthy_since=0 service=%s last_heartbeat=%s daemon=active\n' \
        "${MOCK_NODE:-node}" "$(cat "$R/.ha_role")" "$(cat "$R/.ha_term")" "$(cat "$R/.ha_leader")" \
        "$(cat "$R/.ha_lease_until")" "$(cat "$R/.ha_now")" "$(cat "$R/.ha_svc")" "$(cat "$R/.ha_now")"
      exit 0
      ;;
    *) shift ;;
  esac
done
exit 1
SH_HA
    chmod 0755 "$R/usr/local/bin/keel-control-ha.sh"

    # Place decoy files at default paths to prove ha.env paths are resolved and passed explicitly!
    printf '{"corrupt":true}\n' > "$R/etc/keelscale/tailnet.hujson"
    printf 'CORRUPT_DEFAULT_STATE\n' > "$R/var/lib/keelscale/control-state.json"
    printf '{"domain":"ts.example.test"}\n' > "$R/etc/keelscale/custom/real.hujson"
    printf 'privkey:%064d\n' 0 > "$R/var/lib/keelscale/custom/real-noise.key"
    printf '{"version":1}\n' > "$R/var/lib/keelscale/custom/real.state.json"
    chmod 0600 "$R/etc/keelscale/tailnet.hujson" "$R/var/lib/keelscale/control-state.json" \
      "$R/etc/keelscale/custom/real.hujson" "$R/var/lib/keelscale/custom/real-noise.key" "$R/var/lib/keelscale/custom/real.state.json"

    _tab=$(printf '\t')
    cat > "$R/etc/keelscale/ha.env" <<EOF
# Comment with shell command-substitution trap \$(touch $TMP/PWNED_SOURCED)
export KEEL_HA_MANIFEST="$R/etc/keelscale/custom/real.hujson" # inline comment
KEEL_HA_NOISE_KEY='$R/var/lib/keelscale/custom/real-noise.key'
KEEL_HA_CONTROL_STATE_FILE=$R/var/lib/keelscale/custom/real.state.json${_tab}# tab comment
EOF
    chmod 0600 "$R/etc/keelscale/ha.env"

    cat > "$R/usr/local/bin/keel-control" <<SH_KC
#!/bin/sh
set -eu
R="\${KEEL_DEPLOY_CONTROL_NODE_ROOT:?}"
if [ "\${1:-}" != "nodes" ] || [ "\${2:-}" != "list" ]; then
  echo "unexpected keel-control subcommand: \$*" >&2
  exit 2
fi
shift 2
man=""; nk=""; st=""; as_json=0
while [ "\$#" -gt 0 ]; do
  case "\$1" in
    --json) as_json=1; shift ;;
    --manifest) man="\$2"; shift 2 ;;
    --noise-key-path) nk="\$2"; shift 2 ;;
    --state-file) st="\$2"; shift 2 ;;
    *) echo "unexpected flag \$1" >&2; exit 2 ;;
  esac
done
[ "\$as_json" = "1" ] || { echo "missing --json" >&2; exit 2; }
[ "\$man" = "\$R/etc/keelscale/custom/real.hujson" ] || { echo "wrong --manifest: \$man" >&2; exit 2; }
[ "\$nk" = "\$R/var/lib/keelscale/custom/real-noise.key" ] || { echo "wrong --noise-key-path: \$nk" >&2; exit 2; }
[ "\$st" = "\$R/var/lib/keelscale/custom/real.state.json" ] || { echo "wrong --state-file: \$st" >&2; exit 2; }
if [ -f "${TMP}/custom_nodes_json" ]; then
  cat "${TMP}/custom_nodes_json"
  exit 0
fi
if [ "\${MOCK_NODE:-}" != "hs-standby-intl" ] && [ ! -f "${TMP}/allow_non_intl_export" ]; then
  # Lagging follower has only 2 nodes to prove active leader was chosen!
  cat <<'EOF_J_LAG'
[
  {"id": 1, "name": "n1", "nodeKey": "${K1}", "static": true, "expired": false},
  {"id": 2, "name": "n2", "nodeKey": "${K2_UPPER}", "static": false, "expired": false}
]
EOF_J_LAG
  exit 0
fi
cat <<'EOF_J'
[
  {"id": 1, "name": "n1", "nodeKey": "${K1}", "static": true, "expired": false},
  {"id": 2, "name": "n2", "nodeKey": "${K2_UPPER}", "static": false, "expired": false},
  {"id": 3, "name": "n2-dup", "nodeKey": "${K2_LOWER}", "static": false, "expired": false},
  {"id": 4, "name": "n3", "nodeKey": "${K3}", "static": false, "expired": false},
  {"id": 5, "name": "n4-expired", "nodeKey": "${K_EXPIRED}", "static": false, "expired": true}
]
EOF_J
SH_KC
    chmod 0755 "$R/usr/local/bin/keel-control"
  done

  for rhost in derp-a derp-b; do
    RR="$TMP/nodes/$rhost/root"
    mkdir -p "$RR/usr/local/sbin" "$RR/usr/local/bin" "$RR/etc/derper" "$RR/proc/1/ns"
    chmod 0700 "$TMP/nodes/$rhost" "$RR" "$RR/etc/derper"
    ln -s "pid:[4026531836]" "$RR/proc/1/ns/pid"
    ln -s "net:[4026531992]" "$RR/proc/1/ns/net"
    if [ "$rhost" = "derp-b" ]; then
      printf '#!/bin/sh\n' > "$RR/usr/local/bin/keel-derper"
      chmod 0755 "$RR/usr/local/bin/keel-derper"
      # Simulate a `--net=host --pid=host` container sharing host ns/pid & ns/net, with its own rootfs + binary inode!
      mkdir -p "$RR/container_rootfs/usr/local/bin" "$RR/proc/50/ns" "$RR/proc/200/ns"
      printf '#!/bin/sh\n# rogue container binary\n' > "$RR/container_rootfs/usr/local/bin/keel-derper"
      chmod 0755 "$RR/container_rootfs/usr/local/bin/keel-derper"
      ln -s "pid:[4026531836]" "$RR/proc/50/ns/pid"
      ln -s "net:[4026531992]" "$RR/proc/50/ns/net"
      ln -s "$RR/container_rootfs" "$RR/proc/50/root"
      ln -s "$RR/container_rootfs/usr/local/bin/keel-derper" "$RR/proc/50/exe"
      printf 'keel-derper\n' > "$RR/proc/50/comm"
      printf '/usr/local/bin/keel-derper\000--authorized-keys-file\000/etc/derper/container_wrong_keys\000' > "$RR/proc/50/cmdline"

      ln -s "pid:[4026531836]" "$RR/proc/200/ns/pid"
      ln -s "net:[4026531992]" "$RR/proc/200/ns/net"
      ln -s "$RR" "$RR/proc/200/root"
      ln -s "$RR/usr/local/bin/keel-derper" "$RR/proc/200/exe"
      printf 'keel-derper\n' > "$RR/proc/200/comm"
      printf '/usr/local/bin/keel-derper\000--listen\000[::]:8443\000--authorized-keys-file=/etc/derper/authorized_keys_b\000' > "$RR/proc/200/cmdline"
    fi
    cat > "$RR/usr/local/sbin/derp-recv-authorized-keys" <<SH_RECV
#!/bin/sh
set -eu
dst="\$1"
init_sys="\$2"
svc="\$3"
out_f="${TMP}/derp_out/\${MOCK_NODE}.keys"
meta_f="${TMP}/derp_out/\${MOCK_NODE}.meta"
cat > "\$out_f"
printf '%s|%s|%s\n' "\$dst" "\$init_sys" "\$svc" > "\$meta_f"
cnt=\$(wc -l < "\$out_f" | tr -d ' ')
printf 'UPDATED count=%s\n' "\$cnt"
SH_RECV
    chmod 0755 "$RR/usr/local/sbin/derp-recv-authorized-keys"
  done
}

run_sync() {
  TEST_TMP="$TMP" \
  KEEL_DEPLOY_CONTROL_TEST_ROOTS=1 \
  KEEL_DERP_SYNC_LOCK_DIR="$TMP/sync.lock" \
  KEEL_FLEET_ENV="$TMP/fleet.env" \
  PATH="$TMP/localbin:$PATH" \
  sh "$SYNC_SCRIPT" "$@"
}

# 1. CLI argument & local `fleet.env` / `walk_local_namei_ancestors` security checks:
setup_cluster
run_sync --help >/dev/null || fail "--help should exit 0"
if run_sync --bogus-flag >/dev/null 2>&1; then fail "unknown flag must fail"; fi
if run_sync --from >/dev/null 2>&1; then fail "--from without value must fail"; fi

ln -s "$TMP/fleet.env" "$TMP/fleet.link"
if KEEL_FLEET_ENV="$TMP/fleet.link" TEST_TMP="$TMP" PATH="$TMP/localbin:$PATH" sh "$SYNC_SCRIPT" --dry-run >/dev/null 2>&1; then
  fail "symlinked fleet.env must be rejected"
fi
rm -f "$TMP/fleet.link"

chmod 0644 "$TMP/fleet.env"
if run_sync --dry-run >/dev/null 2>&1; then
  fail "permissive 0644 fleet.env must be rejected"
fi
chmod 0600 "$TMP/fleet.env"

mkdir -p "$TMP/evil_0777/sub"
chmod 0777 "$TMP/evil_0777"
chmod 0700 "$TMP/evil_0777/sub"
cp -f "$TMP/fleet.env" "$TMP/evil_0777/sub/fleet.env"
chmod 0600 "$TMP/evil_0777/sub/fleet.env"
if KEEL_FLEET_ENV="$TMP/evil_0777/sub/fleet.env" TEST_TMP="$TMP" PATH="$TMP/localbin:$PATH" sh "$SYNC_SCRIPT" --dry-run >/dev/null 2>&1; then
  fail "fleet.env under un-sticky 0777 walk_namei ancestor must be rejected"
fi
chmod 0700 "$TMP/evil_0777"

chmod 0666 "$TMP/known_hosts"
if run_sync --dry-run >/dev/null 2>&1; then
  fail "world-writable FLEET_SSH_KNOWN_HOSTS must be rejected"
fi
chmod 0600 "$TMP/known_hosts"
ok "CLI flags, symlink/0644/0777-ancestor fleet.env, and FLEET_SSH_KNOWN_HOSTS checks fail closed"

# 2. `--dry-run` HA leader auto-discovery, ha.env custom path resolution, and `expired: true` filtering:
DRY_OUT=$(run_sync --dry-run) || fail "--dry-run failed on healthy 3-node HA cluster: $DRY_OUT"
[ ! -e "$TMP/PWNED_SOURCED" ] || fail "ha.env was unsafe-sourced instead of parsed!"
[ ! -e "$TMP/derp_out/derp-a.keys" ] || fail "--dry-run must not write to derp-a"
[ ! -e "$TMP/derp_out/derp-b.keys" ] || fail "--dry-run must not write to derp-b"
case "$DRY_OUT" in
  *"hs-standby-intl"*"WOULD-SYNC (3 keys,"*) ;;
  *) fail "expected hs-standby-intl leader discovery and 3 non-expired keys in --dry-run, got: $DRY_OUT" ;;
esac
ok "--dry-run auto-discovers HA leader, resolves ha.env paths safely, and excludes expired:true dynamic nodes"

# 3. Full live sync across explicit-path and auto-probed DERP relays (including Optional `sync-derp-keys` alias):
LIVE_OUT=$(run_sync sync-derp-keys) || fail "live sync failed: $LIVE_OUT"
WANT_KEYS=$(printf '%s\n%s\n%s\n' "$K1" "$K2_LOWER" "$K3")
[ "$(cat "$TMP/derp_out/derp-a.keys")" = "$WANT_KEYS" ] || fail "derp-a keys mismatch: $(cat "$TMP/derp_out/derp-a.keys")"
[ "$(cat "$TMP/derp_out/derp-b.keys")" = "$WANT_KEYS" ] || fail "derp-b keys mismatch: $(cat "$TMP/derp_out/derp-b.keys")"
[ "$(cat "$TMP/derp_out/derp-a.meta")" = "/etc/derper/authorized_keys|systemd|keel-derper" ] || fail "derp-a meta mismatch"
[ "$(cat "$TMP/derp_out/derp-b.meta")" = "/etc/derper/authorized_keys_b|openrc|keel-derper" ] || fail "derp-b auto-probed meta mismatch: $(cat "$TMP/derp_out/derp-b.meta")"
grep -q '^derp-b sudo .*derp-recv-authorized-keys' "$TMP/sudo.log" || fail "derp-b with r_sudo=1 must invoke sudo -n"
if grep -q '^derp-a sudo ' "$TMP/sudo.log"; then fail "derp-a with r_sudo=0 must not invoke sudo"; fi
grep -Fq 'derp-b|2222|ops' "$TMP/ssh_calls.log" || fail "FLEET_SSH_OVERRIDES (-p 2222 ops@derp-b) was not applied: $(cat "$TMP/ssh_calls.log")"
# Default LOCK_DIR resolution WITHOUT KEEL_DERP_SYNC_LOCK_DIR (exercises real runtime/home lock path):
mkdir -p "$TMP/fake_home"
chmod 0700 "$TMP/fake_home"
HOME="$TMP/fake_home" XDG_RUNTIME_DIR="" TEST_TMP="$TMP" KEEL_DEPLOY_CONTROL_TEST_ROOTS=1 KEEL_FLEET_ENV="$TMP/fleet.env" PATH="$TMP/localbin:$PATH" \
  sh "$SYNC_SCRIPT" >/dev/null || fail "default LOCK_DIR resolution without KEEL_DERP_SYNC_LOCK_DIR failed"
[ ! -d "$TMP/fake_home/.cache/keelscale/sync-derp-keys.lock" ] || fail "default non-root LOCK_DIR was not cleaned up on exit"
if [ "$(id -u)" = "0" ]; then
  [ ! -d "/run/keelscale-sync-derp-keys.lock" ] && [ ! -d "/var/run/keelscale-sync-derp-keys.lock" ] \
    || fail "default root LOCK_DIR was not cleaned up on exit"
fi
ok "live sync streams sorted non-expired node keys, applies FLEET_SSH_OVERRIDES, blocks --net=host/--pid=host container spoofing, and cleans default LOCK_DIR"

# 4. Split-brain, passive follower `--from`, and failover promotion behavior:
printf 'leader' > "$TMP/nodes/hs-primary/root/.ha_role"
printf 'hs-primary' > "$TMP/nodes/hs-primary/root/.ha_leader"
if run_sync --dry-run >/dev/null 2>&1; then
  fail "split-brain (two HA nodes claiming role=leader) must fail closed"
fi
if run_sync --from hs-standby-intl --dry-run >/dev/null 2>&1; then
  fail "split-brain must fail closed even when --from is passed"
fi
printf 'follower' > "$TMP/nodes/hs-primary/root/.ha_role"
printf 'hs-standby-intl' > "$TMP/nodes/hs-primary/root/.ha_leader"
# Unfenced follower with `service=active` MUST also trigger SPLIT_BRAIN!
printf 'active' > "$TMP/nodes/hs-primary/root/.ha_svc"
if run_sync --dry-run >/dev/null 2>&1; then
  fail "unfenced follower with active keel-control service must fail closed as SPLIT_BRAIN"
fi
printf 'inactive' > "$TMP/nodes/hs-primary/root/.ha_svc"
if run_sync --from hs-primary --dry-run >/dev/null 2>&1; then
  fail "--from passive follower while active leader is reachable must fail closed"
fi
# Simulate clean HA failover to `hs-standby-cn` at term 37:
: > "$TMP/allow_non_intl_export"
for h in hs-primary hs-standby-cn hs-standby-intl; do
  printf '37' > "$TMP/nodes/$h/root/.ha_term"
  printf 'hs-standby-cn' > "$TMP/nodes/$h/root/.ha_leader"
  printf 'follower' > "$TMP/nodes/$h/root/.ha_role"
  printf 'inactive' > "$TMP/nodes/$h/root/.ha_svc"
done
printf 'leader' > "$TMP/nodes/hs-standby-cn/root/.ha_role"
printf 'active' > "$TMP/nodes/hs-standby-cn/root/.ha_svc"
FO_OUT=$(run_sync --dry-run) || fail "auto-discovery after clean failover to hs-standby-cn failed: $FO_OUT"
case "$FO_OUT" in
  *"hs-standby-cn"*"WOULD-SYNC (3 keys,"*) ;;
  *) fail "expected hs-standby-cn after HA failover, got: $FO_OUT" ;;
esac
# Expired leader lease, inactive daemon, <2/3 quorum agreement, and partial-HA __ha_unavailable__ MUST fail closed!
printf '990' > "$TMP/nodes/hs-standby-cn/root/.ha_lease_until"
if run_sync --dry-run >/dev/null 2>&1; then fail "expired HA leader lease must fail closed"; fi
printf '1028' > "$TMP/nodes/hs-standby-cn/root/.ha_lease_until"

: > "$TMP/ssh_down/hs-primary"
: > "$TMP/ssh_down/hs-standby-intl"
if run_sync --dry-run >/dev/null 2>&1; then fail "1/3 isolated HA leader without quorum agreement must fail closed"; fi
rm -f "$TMP/ssh_down/hs-primary" "$TMP/ssh_down/hs-standby-intl"

rm -f "$TMP/nodes/hs-primary/root/usr/local/bin/keel-control-ha.sh" "$TMP/nodes/hs-primary/root/etc/keelscale/ha.env"
if run_sync --from hs-primary --dry-run >/dev/null 2>&1; then
  fail "partial-HA cluster with __ha_unavailable__ peer must fail closed even under --from"
fi

# Standalone 1-node `keel-control` cluster without HA (`__ha_unavailable__`) MUST fall back to single primary cleanly!
setup_cluster
rm -f "$TMP/nodes/hs-primary/root/usr/local/bin/keel-control-ha.sh" "$TMP/nodes/hs-primary/root/etc/keelscale/ha.env"
printf '{"domain":"ts.example.test"}\n' > "$TMP/nodes/hs-primary/root/etc/keelscale/tailnet.hujson"
printf 'privkey:%064d\n' 0 > "$TMP/nodes/hs-primary/root/var/lib/keelscale/control-noise.key"
printf '{"version":1}\n' > "$TMP/nodes/hs-primary/root/var/lib/keelscale/control-state.json"
chmod 0600 "$TMP/nodes/hs-primary/root/etc/keelscale/tailnet.hujson" "$TMP/nodes/hs-primary/root/var/lib/keelscale/control-noise.key" "$TMP/nodes/hs-primary/root/var/lib/keelscale/control-state.json"
cat > "$TMP/nodes/hs-primary/root/usr/local/bin/keel-control" <<SH_KC1
#!/bin/sh
cat <<'EOF_1'
[
  {"id": 1, "name": "n1", "nodeKey": "${K1}", "static": true, "expired": false},
  {"id": 2, "name": "n2", "nodeKey": "${K2_LOWER}", "static": false, "expired": false},
  {"id": 3, "name": "n3", "nodeKey": "${K3}", "static": false, "expired": false}
]
EOF_1
SH_KC1
chmod 0755 "$TMP/nodes/hs-primary/root/usr/local/bin/keel-control"
grep -v '^HS_STANDBY_' "$TMP/fleet.env" > "$TMP/fleet.env.single"
mv -f "$TMP/fleet.env.single" "$TMP/fleet.env"
chmod 0600 "$TMP/fleet.env"
SINGLE_OUT=$(run_sync --dry-run) || fail "standalone 1-node keel-control without HA should succeed: $SINGLE_OUT"
case "$SINGLE_OUT" in
  *"hs-primary"*"WOULD-SYNC (3 keys,"*) ;;
  *) fail "expected hs-primary on standalone 1-node setup, got: $SINGLE_OUT" ;;
esac
ok "split-brain, expired lease, lost quorum, and partial-HA fail closed; clean HA failover and 1-node standalone work"

# 5. `FLEET_MIN_NODES_ONLINE` floor, malformed/zero key, and missing/non-bool `expired` field guards:
setup_cluster
cat > "$TMP/custom_nodes_json" <<EOF
[
  {"id": 1, "name": "n1", "nodeKey": "${K1}", "static": true, "expired": false},
  {"id": 2, "name": "n2", "nodeKey": "${K2_LOWER}", "static": false, "expired": false},
  {"id": 3, "name": "n3-exp", "nodeKey": "${K3}", "static": false, "expired": true}
]
EOF
if run_sync >/dev/null 2>&1; then
  fail "2 non-expired keys < FLEET_MIN_NODES_ONLINE=3 must fail closed"
fi
[ ! -e "$TMP/derp_out/derp-a.keys" ] || fail "failed key-floor check must not touch DERP relays"

cat > "$TMP/custom_nodes_json" <<EOF
[
  {"id": 1, "name": "n1", "nodeKey": "${K1}", "static": true, "expired": false},
  {"id": 2, "name": "n2", "nodeKey": "${K2_LOWER}", "static": false, "expired": false},
  {"id": 3, "name": "n3-zero", "nodeKey": "nodekey:0000000000000000000000000000000000000000000000000000000000000000", "static": false, "expired": false}
]
EOF
if run_sync >/dev/null 2>&1; then
  fail "all-zero nodeKey must fail closed"
fi

cat > "$TMP/custom_nodes_json" <<EOF
[
  {"id": 1, "name": "n1", "nodeKey": "${K1}", "static": true, "expired": "false"},
  {"id": 2, "name": "n2", "nodeKey": "${K2_LOWER}", "static": false, "expired": false},
  {"id": 3, "name": "n3", "nodeKey": "${K3}", "static": false, "expired": false}
]
EOF
if run_sync >/dev/null 2>&1; then
  fail "non-boolean 'expired' string field must fail closed"
fi
python3 - "$TMP/custom_nodes_json" <<'PY_BIG'
import json, pathlib, sys
rows = [{"id": i + 1, "name": f"n{i+1}", "nodeKey": f"nodekey:{i+1:064x}", "static": False, "expired": False} for i in range(950)]
pathlib.Path(sys.argv[1]).write_text(json.dumps(rows))
PY_BIG
if run_sync >/dev/null 2>&1; then
  fail ">65536B authorized_keys payload (950 keys) must fail closed"
fi
rm -f "$TMP/custom_nodes_json"
ok "key floor, all-zero nodeKey, >64KiB payload, and malformed JSON schema fail closed without touching relays"

# 6. Remote `ha.env` permissions, unsafe DERP path/service, unreachable relay + `--exclude`, and lock contention:
setup_cluster
chmod 0644 "$TMP/nodes/hs-standby-intl/root/etc/keelscale/ha.env"
if run_sync --dry-run >/dev/null 2>&1; then
  fail "permissive 0644 remote ha.env must fail closed"
fi
chmod 0600 "$TMP/nodes/hs-standby-intl/root/etc/keelscale/ha.env"

sed 's|/etc/derper/authorized_keys|/tmp/authorized_keys|' "$TMP/fleet.env" > "$TMP/fleet.env.badpath"
mv -f "$TMP/fleet.env.badpath" "$TMP/fleet.env"
chmod 0600 "$TMP/fleet.env"
if run_sync --dry-run >/dev/null 2>&1; then
  fail "DERP authorized_keys path outside /etc/{derper,keelscale} or /var/lib/{derper,keelscale} must fail closed"
fi
sed 's|/tmp/authorized_keys|/root/.ssh/authorized_keys|' "$TMP/fleet.env" > "$TMP/fleet.env.sshpath"
mv -f "$TMP/fleet.env.sshpath" "$TMP/fleet.env"
chmod 0600 "$TMP/fleet.env"
if run_sync --dry-run >/dev/null 2>&1; then
  fail "/root/.ssh/authorized_keys must never be accepted as DERP allowlist path"
fi
# Multi-instance `/etc/derper-<region>/authorized_keys` directory naming MUST be accepted, while bare `/etc/derper-` and hidden `.authorized_keys` MUST be rejected!
sed 's|/root/.ssh/authorized_keys|/etc/derper-/authorized_keys|' "$TMP/fleet.env" > "$TMP/fleet.env.bare"
mv -f "$TMP/fleet.env.bare" "$TMP/fleet.env"
chmod 0600 "$TMP/fleet.env"
if run_sync --dry-run >/dev/null 2>&1; then fail "bare /etc/derper-/authorized_keys without suffix must fail closed"; fi
sed 's|/etc/derper-/authorized_keys|/etc/derper/.authorized_keys|' "$TMP/fleet.env" > "$TMP/fleet.env.dot"
mv -f "$TMP/fleet.env.dot" "$TMP/fleet.env"
chmod 0600 "$TMP/fleet.env"
if run_sync --dry-run >/dev/null 2>&1; then fail "hidden /etc/derper/.authorized_keys must fail closed"; fi
sed 's|/etc/derper/.authorized_keys|/etc/derper-region1/authorized_keys|' "$TMP/fleet.env" > "$TMP/fleet.env.instpath"
mv -f "$TMP/fleet.env.instpath" "$TMP/fleet.env"
chmod 0600 "$TMP/fleet.env"
run_sync --dry-run >/dev/null || fail "multi-instance /etc/derper-region1/authorized_keys should be accepted"
write_base_fleet_env

if run_sync --exclude unknown-relay --dry-run >/dev/null 2>&1; then
  fail "unknown --exclude relay must fail closed"
fi
if run_sync --exclude derp-a,derp-b --dry-run >/dev/null 2>&1; then
  fail "excluding all DERP relays must fail closed"
fi

: > "$TMP/ssh_down/derp-b"
if run_sync >/dev/null 2>&1; then
  fail "unreachable DERP relay without --exclude must fail non-zero"
fi
run_sync --exclude derp-b >/dev/null || fail "--exclude derp-b should allow syncing remaining healthy relays"
rm -f "$TMP/ssh_down/derp-b"

mkdir -m 0700 "$TMP/sync.lock"
printf '%s\n' "$$" > "$TMP/sync.lock/pid"
if run_sync >/dev/null 2>&1; then
  fail "concurrent live lock holder must block non-dry-run sync"
fi
run_sync --dry-run >/dev/null || fail "--dry-run must not fail when write lock is held"
printf '99999999\n' > "$TMP/sync.lock/pid"
run_sync >/dev/null || fail "stale dead-PID lock directory should be reclaimed cleanly"
ok "remote ha.env permissions, DERP path allowlist, --exclude, and lock contention/reclamation verified"

# 7. Legacy Headscale scripts retired & `onboard-node.sh` wired to `sync-derp-keys.sh`:
[ ! -e "$ROOT/scripts/hs-failover.sh" ] || fail "legacy scripts/hs-failover.sh should be retired and deleted"
[ ! -e "$ROOT/scripts/verify-hs-backup.sh" ] || fail "legacy scripts/verify-hs-backup.sh should be retired and deleted"
if grep -E 'hs-failover\.sh|headscale-sync-standby' "$ROOT/scripts/onboard-node.sh" >/dev/null 2>&1; then
  fail "onboard-node.sh still references hs-failover.sh or headscale-sync-standby"
fi
grep -Fq 'scripts/sync-derp-keys.sh' "$ROOT/scripts/onboard-node.sh" || fail "onboard-node.sh must invoke scripts/sync-derp-keys.sh"
ok "legacy Headscale scripts retired and onboard-node.sh wired to scripts/sync-derp-keys.sh"

# 8. Direct integration tests against real `scripts/control/derp-recv-authorized-keys` (including 0-byte pre-created file & FreeBSD/Linux stat):
RECV_REAL="$ROOT/scripts/control/derp-recv-authorized-keys"
mkdir -p "$TMP/real_recv_root/usr/local/etc/derper-edge"
chmod 0700 "$TMP/real_recv_root" "$TMP/real_recv_root/usr" "$TMP/real_recv_root/usr/local" "$TMP/real_recv_root/usr/local/etc" "$TMP/real_recv_root/usr/local/etc/derper-edge"
REAL_AK="$TMP/real_recv_root/usr/local/etc/derper-edge/authorized_keys"
# Pre-create a 0-byte empty file (`regular empty file` on GNU/BusyBox stat!):
: > "$REAL_AK"
chmod 0600 "$REAL_AK"
RECV_OUT1=$(printf '%s\n%s\n' "$K2_UPPER" "$K1" | KEEL_DERP_RECV_TEST_UID="$(id -u)" KEEL_DERP_RECV_TEST_ROOT="$TMP/real_recv_root" sh "$RECV_REAL" "$REAL_AK" none keel-derper) \
  || fail "real derp-recv-authorized-keys failed on 0-byte pre-created file: $RECV_OUT1"
[ "$RECV_OUT1" = "UPDATED count=2" ] || fail "expected UPDATED count=2, got: $RECV_OUT1"
[ "$(cat "$REAL_AK")" = "$(printf '%s\n%s\n' "$K1" "$K2_LOWER")" ] || fail "real derp-recv-authorized-keys content mismatch"
RECV_OUT2=$(printf '%s\n%s\n' "$K1" "$K2_LOWER" | KEEL_DERP_RECV_TEST_UID="$(id -u)" KEEL_DERP_RECV_TEST_ROOT="$TMP/real_recv_root" sh "$RECV_REAL" "$REAL_AK" none keel-derper) \
  || fail "real derp-recv-authorized-keys idempotent re-run failed: $RECV_OUT2"
[ "$RECV_OUT2" = "UNCHANGED count=2" ] || fail "expected UNCHANGED count=2, got: $RECV_OUT2"
if printf '%s\n' "$K1" | KEEL_DERP_RECV_TEST_UID="$(id -u)" KEEL_DERP_RECV_TEST_ROOT="$TMP/real_recv_root" sh "$RECV_REAL" "$TMP/real_recv_root/usr/local/etc/derper-edge/.authorized_keys" none keel-derper >/dev/null 2>&1; then
  fail "real derp-recv-authorized-keys must reject hidden .authorized_keys filename"
fi
mkdir -p "$TMP/outside_recv"
chmod 0700 "$TMP/outside_recv"
if printf '%s\n' "$K1" | DST_DIR_REL="/etc/derper" KEEL_DERP_RECV_TEST_UID="$(id -u)" KEEL_DERP_RECV_TEST_ROOT="$TMP/real_recv_root" sh "$RECV_REAL" "$TMP/outside_recv/authorized_keys" none keel-derper >/dev/null 2>&1; then
  fail "real derp-recv-authorized-keys must reject dst_path outside KEEL_DERP_RECV_TEST_ROOT even if DST_DIR_REL is set"
fi
if printf '%s\n' "$K1" | KEEL_DERP_RECV_TEST_UID="$(id -u)" KEEL_DERP_RECV_TEST_ROOT="/etc/derper" sh "$RECV_REAL" "/etc/derper/authorized_keys" none keel-derper >/dev/null 2>&1; then
  fail "real derp-recv-authorized-keys must reject KEEL_DERP_RECV_TEST_ROOT outside /tmp/*"
fi
chmod 1600 "$REAL_AK"
RECV_STICKY=$(printf '%s\n%s\n' "$K1" "$K2_LOWER" | KEEL_DERP_RECV_TEST_UID="$(id -u)" KEEL_DERP_RECV_TEST_ROOT="$TMP/real_recv_root" sh "$RECV_REAL" "$REAL_AK" none keel-derper) \
  || fail "real derp-recv-authorized-keys failed to repair sticky 1600 file back to 0600"
[ "$RECV_STICKY" = "UPDATED count=2" ] || fail "sticky 1600 destination must trigger UPDATED (mode repair to 0600), got: $RECV_STICKY"
ok "real scripts/control/derp-recv-authorized-keys verified on 0-byte destination, FreeBSD stat %Mp%Lp, /tmp confinement, and idempotent reload"

printf 'ALL sync-derp-keys tests passed\n'
