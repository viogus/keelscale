#!/bin/sh
# Idempotent SHA-256-aware staged deployment script for a Keelscale fleet.
# Stages: [control ->] canary -> vps -> routers -> derp -> tailnet-smoke.sh.
# OpenWrt 25.12+ routers (`procd` + `apk`) are deployed via native `.apk` packages; older
# OpenWrt routers (`opkg`) and VPS nodes (`systemd` / `openrc`) deploy static binaries directly.
# Requires a populated private/fleet.env or scripts/fleet.env (copy from scripts/fleet.env.example) or KEEL_FLEET_ENV.
#
# Usage:
#   deploy-fleet.sh [--no-build] [--stage control|canary|vps|routers|derp|all] [--with-control]
#                   [--nodes n1,n2] [--exclude n1,n2] [--apk PATH]
#                   [--force] [--dry-run] [--skip-smoke]
set -eu
umask 077
INTERRUPTED=0
on_signal() { INTERRUPTED="$1"; }
trap 'on_signal 129' HUP
trap 'on_signal 130' INT
trap 'on_signal 141' PIPE
trap 'on_signal 143' TERM

REPO_ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
BIN_X86="$REPO_ROOT/target/x86_64-unknown-linux-musl/release/keelscaled"
BIN_ARM="$REPO_ROOT/target/aarch64-unknown-linux-musl/release/keelscaled"
BIN_FREEBSD_X86="$REPO_ROOT/target/x86_64-unknown-freebsd/release/keelscaled"
BIN_FREEBSD_ARM="$REPO_ROOT/target/aarch64-unknown-freebsd/release/keelscaled"
BIN_CTRL_X86="$REPO_ROOT/target/x86_64-unknown-linux-musl/release/keel-control"
BIN_CTRL_ARM="$REPO_ROOT/target/aarch64-unknown-linux-musl/release/keel-control"
INIT_SVC="$REPO_ROOT/scripts/init/keelscaled.service"
INIT_OPENRC="$REPO_ROOT/scripts/init/keelscaled.openrc"
INIT_PROCD="$REPO_ROOT/scripts/init/keelscaled.procd"
INIT_CTRL_SVC="$REPO_ROOT/scripts/init/keel-control.service"
INIT_CTRL_HA_SVC="$REPO_ROOT/scripts/init/keel-control-ha.service"
INIT_CTRL_OPENRC="$REPO_ROOT/scripts/init/keel-control.openrc"
INIT_CTRL_HA_OPENRC="$REPO_ROOT/scripts/init/keel-control-ha.openrc"
CTRL_HA_SCRIPT="$REPO_ROOT/scripts/keel-control-ha.sh"
CTRL_BACKUP_SCRIPT="$REPO_ROOT/scripts/keel-control-backup.sh"
SWITCH_SCRIPT="$REPO_ROOT/scripts/keelscale-switch.sh"
PACKAGE_OPENWRT="$REPO_ROOT/scripts/package-openwrt.sh"
FLEET_ENV_EXPLICIT=0
FLEET_ENV_DUAL_WARN=0
if [ -n "${KEEL_FLEET_ENV:-}" ]; then
  FLEET_ENV="$KEEL_FLEET_ENV"
  FLEET_ENV_EXPLICIT=1
elif [ -e "$REPO_ROOT/private/fleet.env" ] || [ -L "$REPO_ROOT/private/fleet.env" ]; then
  FLEET_ENV="$REPO_ROOT/private/fleet.env"
  if [ -e "$REPO_ROOT/scripts/fleet.env" ] || [ -L "$REPO_ROOT/scripts/fleet.env" ]; then
    FLEET_ENV_DUAL_WARN=1
  fi
elif [ -e "$REPO_ROOT/scripts/fleet.env" ] || [ -L "$REPO_ROOT/scripts/fleet.env" ]; then
  FLEET_ENV="$REPO_ROOT/scripts/fleet.env"
else
  FLEET_ENV="$REPO_ROOT/private/fleet.env"
fi
MAX_BYTES=26214400
MAX_CTRL_BYTES=6291456

NO_BUILD=0
STAGE="all"
WITH_CONTROL=0
NODES_CSV=""
EXCLUDE_CSV=""
APK_FILE=""
FORCE=0
DRY_RUN=0
SKIP_SMOKE=0

SSH_OPTS="-o ConnectTimeout=10 -o ServerAliveInterval=5 -o ServerAliveCountMax=3 -o BatchMode=yes -o ControlMaster=no -o ControlPath=none -o StrictHostKeyChecking=yes"
RECONNECT_SSH_OPTS="-o ConnectTimeout=5 -o ServerAliveInterval=3 -o ServerAliveCountMax=2 -o BatchMode=yes -o ControlMaster=no -o ControlPath=none -o StrictHostKeyChecking=yes"

log()  { printf '[deploy-fleet] %s\n' "$*"; }
warn() { printf '[deploy-fleet] WARN: %s\n' "$*" >&2; }
die()  { printf '[deploy-fleet] ERROR: %s\n' "$*" >&2; exit 1; }
interrupted_exit() {
  if [ "${INTERRUPTED:-0}" != "0" ]; then
    printf '[deploy-fleet] ERROR: interrupted by signal %s; aborting\n' "$INTERRUPTED" >&2
    exit "$INTERRUPTED"
  fi
}

usage() {
  cat <<EOF
Usage: $0 [options]
  --no-build               Skip cargo build; validate existing target/*-musl/release/{keelscaled,keel-control}
  --stage STAGE            control | canary | vps | routers | derp | all (default: all)
  --with-control           Include 3-node HA control-plane rolling upgrade before --stage all
  --nodes CSV              Comma-separated node subset (validated against fleet.env nodes)
  --exclude CSV            Comma-separated nodes to exclude (validated against fleet.env nodes)
  --apk PATH               Prebuilt OpenWrt aarch64_cortex-a53 .apk for procd+apk routers
  --force                  Redeploy and restart even if SHA-256 and package state match
  --dry-run                Read-only inspection of binaries and remote arch/SHA-256/BackendState
  --skip-smoke             Skip trailing scripts/tailnet-smoke.sh gate
EOF
  exit "${1:-2}"
}

in_word_list() {
  local want="$1" item had_glob=0
  case "$-" in *f*) had_glob=1 ;; esac
  set -f
  for item in $2; do
    if [ "$item" = "$want" ]; then
      [ "$had_glob" = "1" ] || set +f
      return 0
    fi
  done
  [ "$had_glob" = "1" ] || set +f
  return 1
}

is_known_node() {
  in_word_list "$1" "$ALL_KNOWN"
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --no-build) NO_BUILD=1; shift ;;
    --stage)
      [ "$#" -ge 2 ] || die "missing value for --stage"
      STAGE="$2"
      shift 2
      ;;
    --nodes)
      [ "$#" -ge 2 ] || die "missing value for --nodes"
      [ -n "$2" ] || die "empty value for --nodes"
      NODES_CSV="${NODES_CSV:+$NODES_CSV,}$2"
      shift 2
      ;;
    --nodes=*)
      _nv="${1#--nodes=}"
      [ -n "$_nv" ] || die "empty value for --nodes="
      NODES_CSV="${NODES_CSV:+$NODES_CSV,}$_nv"
      shift
      ;;
    --exclude)
      [ "$#" -ge 2 ] || die "missing value for --exclude"
      [ -n "$2" ] || die "empty value for --exclude"
      EXCLUDE_CSV="${EXCLUDE_CSV:+$EXCLUDE_CSV,}$2"
      shift 2
      ;;
    --exclude=*)
      _ev="${1#--exclude=}"
      [ -n "$_ev" ] || die "empty value for --exclude="
      EXCLUDE_CSV="${EXCLUDE_CSV:+$EXCLUDE_CSV,}$_ev"
      shift
      ;;
    --apk)
      [ "$#" -ge 2 ] || die "missing value for --apk"
      APK_FILE="$2"
      shift 2
      ;;
    --with-control) WITH_CONTROL=1; shift ;;
    --force) FORCE=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    --skip-smoke) SKIP_SMOKE=1; shift ;;
    -h|--help) usage 0 ;;
    *) die "Unknown option: $1" ;;
  esac
done

case "$STAGE" in
  control|canary|vps|routers|derp|all) ;;
  *) die "Invalid --stage '$STAGE' (expected control|canary|vps|routers|derp|all)" ;;
esac
if [ "$WITH_CONTROL" = "1" ] && [ "$STAGE" != "all" ]; then
  die "--with-control is only valid with --stage all (use --stage control for control-only rollout)"
fi

if [ "$FLEET_ENV_DUAL_WARN" = "1" ]; then
  warn "both private/fleet.env and scripts/fleet.env exist; using private/fleet.env"
fi
check_local_ancestor_entry() {
  local anc="$1" my_uid="$2" label="$3" luid auid amode
  if [ -L "$anc" ]; then
    luid=$(stat -c %u "$anc" 2>/dev/null || stat -f %u "$anc" 2>/dev/null || true)
    if [ "$luid" != "0" ] && [ "$luid" != "$my_uid" ]; then
      echo "ERROR: $label ancestor symlink '$anc' is owned by untrusted uid '$luid'" >&2
      exit 2
    fi
  fi
  auid=$(stat -Lc %u "$anc" 2>/dev/null || stat -Lf %u "$anc" 2>/dev/null || true)
  if [ "$auid" != "0" ] && [ "$auid" != "$my_uid" ]; then
    echo "ERROR: $label ancestor '$anc' is owned by untrusted uid '$auid'" >&2
    exit 2
  fi
  amode=$(ls -ldL "$anc" 2>/dev/null | awk '{print $1}' || true)
  case "$amode" in
    ""|*+*)
      echo "ERROR: $label ancestor '$anc' carries extended ACLs or unreadable mode ($amode)" >&2
      exit 2
      ;;
    d????w*|d???????w*)
      case "$amode" in
        d????????[tT]*)
          if [ "$auid" != "0" ]; then
            echo "ERROR: $label sticky ancestor '$anc' must be owned by root" >&2
            exit 2
          fi
          ;;
        *)
          echo "ERROR: $label ancestor '$anc' must not be un-sticky group/world writable ($amode)" >&2
          exit 2
          ;;
      esac
      ;;
    d*) ;;
    *)
      echo "ERROR: $label ancestor '$anc' is not a directory ($amode)" >&2
      exit 2
      ;;
  esac
}

walk_local_namei_ancestors() {
  local in_dir="$1" my_uid="$2" label="$3" cur="/" rem seg nxt hops=0 rl
  case "$in_dir" in
    /*) ;;
    *) echo "ERROR: internal non-absolute path in $label ancestor check: $in_dir" >&2; exit 2 ;;
  esac
  check_local_ancestor_entry "/" "$my_uid" "$label"
  rem="${in_dir#/}"
  while [ -n "$rem" ]; do
    case "$rem" in
      */*) seg="${rem%%/*}"; rem="${rem#*/}" ;;
      *)   seg="$rem"; rem="" ;;
    esac
    case "$seg" in
      ""|".") continue ;;
      "..") cur=$(dirname "$cur"); continue ;;
    esac
    if [ "$cur" = "/" ]; then
      nxt="/$seg"
    else
      nxt="$cur/$seg"
    fi
    check_local_ancestor_entry "$nxt" "$my_uid" "$label"
    if [ -L "$nxt" ]; then
      hops=$((hops + 1))
      if [ "$hops" -gt 40 ]; then
        echo "ERROR: $label symlink chain exceeds 40 hops: $in_dir" >&2
        exit 2
      fi
      rl=$(readlink "$nxt" 2>/dev/null || true)
      if [ -z "$rl" ]; then
        echo "ERROR: unreadable symlink in $label ancestor: $nxt" >&2
        exit 2
      fi
      case "$rl" in
        /*) cur="/"; rem="${rl#/}${rem:+/$rem}" ;;
        *)  rem="${rl}${rem:+/$rem}" ;;
      esac
    else
      cur="$nxt"
    fi
  done
}

check_local_path_ancestors() {
  local p="$1" label="$2" my_uid dir amode cwd_p cwd_l
  my_uid=$(id -u)
  [ -n "$my_uid" ] || { echo "ERROR: cannot determine uid for $label" >&2; exit 2; }
  case "/$p/" in
    */../*)
      echo "ERROR: $label must not contain '..' path traversal: $p" >&2
      exit 2
      ;;
  esac
  dir=$(dirname "$p")
  if [ ! -d "$dir" ] || [ -L "$dir" ]; then
    echo "ERROR: $label parent must be a real directory: $dir" >&2
    exit 2
  fi
  if [ "$(stat -c %u "$dir" 2>/dev/null || stat -f %u "$dir" 2>/dev/null || true)" != "$my_uid" ]; then
    echo "ERROR: $label parent '$dir' must be owned by uid $my_uid" >&2
    exit 2
  fi
  amode=$(ls -ld "$dir" 2>/dev/null | awk '{print $1}' || true)
  case "$amode" in
    ""|?????w*|????????w*|*+*)
      echo "ERROR: $label parent '$dir' must not be group/world writable or carry extended ACLs ($amode)" >&2
      exit 2
      ;;
    d*) ;;
    *)
      echo "ERROR: $label parent '$dir' is not a directory ($amode)" >&2
      exit 2
      ;;
  esac
  case "$dir" in
    /*)
      walk_local_namei_ancestors "$dir" "$my_uid" "$label"
      ;;
    *)
      cwd_p=$(pwd -P) || { echo "ERROR: cannot resolve physical cwd for $label" >&2; exit 2; }
      cwd_l=$(pwd) || { echo "ERROR: cannot resolve logical cwd for $label" >&2; exit 2; }
      walk_local_namei_ancestors "$cwd_p/$dir" "$my_uid" "$label"
      if [ "$cwd_l" != "$cwd_p" ]; then
        walk_local_namei_ancestors "$cwd_l/$dir" "$my_uid" "$label"
      fi
      ;;
  esac
}

case "$FLEET_ENV" in
  */*) _fe_path="$FLEET_ENV" ;;
  *)   _fe_path="./$FLEET_ENV" ;;
esac
if [ "$FLEET_ENV_EXPLICIT" = "1" ] || [ -e "$_fe_path" ] || [ -L "$_fe_path" ]; then
  if [ -L "$_fe_path" ]; then
    echo "ERROR: Fleet inventory must not be a symlink: ${FLEET_ENV}" >&2
    exit 2
  fi
  if [ ! -f "$_fe_path" ]; then
    echo "ERROR: Fleet inventory is not a regular file: ${FLEET_ENV}" >&2
    exit 2
  fi
  if [ ! -r "$_fe_path" ]; then
    echo "ERROR: Fleet inventory exists but is not readable: ${FLEET_ENV}" >&2
    exit 2
  fi
  if [ "$(stat -c %u "$_fe_path" 2>/dev/null || stat -f %u "$_fe_path" 2>/dev/null || true)" != "$(id -u)" ]; then
    echo "ERROR: Fleet inventory '${FLEET_ENV}' must be owned by uid $(id -u)" >&2
    exit 2
  fi
  _fe_mode=$(ls -ld "$_fe_path" 2>/dev/null | awk '{print $1}' || true)
  case "$_fe_mode" in
    -[r-][w-][x-]------|-[r-][w-][x-]------.|-[r-][w-][x-]------@) ;;
    *)
      echo "ERROR: Fleet inventory '${FLEET_ENV}' has permissive mode (${_fe_mode}); run: chmod 0600 '${FLEET_ENV}'" >&2
      exit 2
      ;;
  esac
  check_local_path_ancestors "$_fe_path" "Fleet inventory"
  # shellcheck disable=SC1090
  . "$_fe_path"
fi

if [ "${FLEET_CONFIGURED:-0}" != "1" ]; then
  die "Fleet inventory not configured (${FLEET_ENV}). Copy scripts/fleet.env.example to private/fleet.env and chmod 0600 (or set KEEL_FLEET_ENV)."
fi

if [ -n "${FLEET_SSH_KNOWN_HOSTS:-}" ]; then
  case "$FLEET_SSH_KNOWN_HOSTS" in
    /*) ;;
    *) die "FLEET_SSH_KNOWN_HOSTS must be an absolute path: $FLEET_SSH_KNOWN_HOSTS" ;;
  esac
  case "${FLEET_SSH_KNOWN_HOSTS}/" in
    */../*|*/./*|*//*) die "Invalid FLEET_SSH_KNOWN_HOSTS path: $FLEET_SSH_KNOWN_HOSTS" ;;
  esac
  case "$FLEET_SSH_KNOWN_HOSTS" in
    *[!A-Za-z0-9./_-]*) die "Invalid characters in FLEET_SSH_KNOWN_HOSTS: $FLEET_SSH_KNOWN_HOSTS" ;;
  esac
  [ ! -L "$FLEET_SSH_KNOWN_HOSTS" ] || die "FLEET_SSH_KNOWN_HOSTS must not be a symlink: $FLEET_SSH_KNOWN_HOSTS"
  [ -f "$FLEET_SSH_KNOWN_HOSTS" ] && [ -r "$FLEET_SSH_KNOWN_HOSTS" ] || die "Unreadable FLEET_SSH_KNOWN_HOSTS file: $FLEET_SSH_KNOWN_HOSTS"
  [ "$(stat -c %u "$FLEET_SSH_KNOWN_HOSTS" 2>/dev/null || stat -f %u "$FLEET_SSH_KNOWN_HOSTS" 2>/dev/null || true)" = "$(id -u)" ] || die "FLEET_SSH_KNOWN_HOSTS must be owned by uid $(id -u): $FLEET_SSH_KNOWN_HOSTS"
  _kh_fmode=$(ls -ld "$FLEET_SSH_KNOWN_HOSTS" 2>/dev/null | awk '{print $1}' || true)
  case "$_kh_fmode" in
    ""|?????w*|????????w*|*+*) die "FLEET_SSH_KNOWN_HOSTS must not be group/world writable or carry extended ACLs: $FLEET_SSH_KNOWN_HOSTS" ;;
    -*) ;;
    *) die "FLEET_SSH_KNOWN_HOSTS must be a regular file: $FLEET_SSH_KNOWN_HOSTS" ;;
  esac
  check_local_path_ancestors "$FLEET_SSH_KNOWN_HOSTS" "FLEET_SSH_KNOWN_HOSTS"
  SSH_OPTS="-o ConnectTimeout=10 -o ServerAliveInterval=5 -o ServerAliveCountMax=3 -o BatchMode=yes -o ControlMaster=no -o ControlPath=none -o StrictHostKeyChecking=yes -o UserKnownHostsFile=${FLEET_SSH_KNOWN_HOSTS}"
  RECONNECT_SSH_OPTS="-o ConnectTimeout=5 -o ServerAliveInterval=3 -o ServerAliveCountMax=2 -o BatchMode=yes -o ControlMaster=no -o ControlPath=none -o StrictHostKeyChecking=yes -o UserKnownHostsFile=${FLEET_SSH_KNOWN_HOSTS}"
elif [ "${KEEL_ALLOW_SSH_TOFU:-0}" = "1" ]; then
  warn "KEEL_ALLOW_SSH_TOFU=1: SSH host-key checking is using TOFU (accept-new)"
  SSH_OPTS="-o ConnectTimeout=10 -o ServerAliveInterval=5 -o ServerAliveCountMax=3 -o BatchMode=yes -o ControlMaster=no -o ControlPath=none -o StrictHostKeyChecking=accept-new"
  RECONNECT_SSH_OPTS="-o ConnectTimeout=5 -o ServerAliveInterval=3 -o ServerAliveCountMax=2 -o BatchMode=yes -o ControlMaster=no -o ControlPath=none -o StrictHostKeyChecking=accept-new"
else
  die "FLEET_SSH_KNOWN_HOSTS is required for fail-closed SSH host-key checking (or set KEEL_ALLOW_SSH_TOFU=1 to explicitly opt in to TOFU)"
fi

DERP_RELAY_HOSTS=""
set -f
for _dr_entry in ${FLEET_DERP_RELAYS:-}; do
  _dr_host="${_dr_entry%%:*}"
  case "$_dr_host" in
    ""|-*|*[!a-zA-Z0-9._-]*) die "Invalid host '$_dr_host' in FLEET_DERP_RELAYS entry '$_dr_entry'" ;;
  esac
  DERP_RELAY_HOSTS="${DERP_RELAY_HOSTS:+$DERP_RELAY_HOSTS }$_dr_host"
done
set +f

CONTROL_HOSTS=""
for _ch_raw in "${HS_PRIMARY_HOST:-}" "${HS_STANDBY_CN_HOST:-}" "${HS_STANDBY_INTL_HOST:-}"; do
  [ -n "$_ch_raw" ] || continue
  case "$_ch_raw" in
    -*|*[!a-zA-Z0-9._-]*) die "Invalid control host '$_ch_raw' in fleet.env" ;;
  esac
  if ! in_word_list "$_ch_raw" "$CONTROL_HOSTS"; then
    CONTROL_HOSTS="${CONTROL_HOSTS:+$CONTROL_HOSTS }$_ch_raw"
  fi
done

ALL_KNOWN="${FLEET_CANARY_NODES:-} ${FLEET_VPS_NODES:-} ${FLEET_ROUTER_NODES:-} ${DERP_RELAY_HOSTS} ${CONTROL_HOSTS}"
[ -n "$(printf '%s' "$ALL_KNOWN" | tr -d ' \t\n')" ] || die "fleet.env defines no nodes (FLEET_CANARY_NODES/FLEET_VPS_NODES/FLEET_ROUTER_NODES/FLEET_DERP_RELAYS/HS_*_HOST)"

parse_node_csv() {
  local flag="$1" csv="$2" old_ifs="$IFS" out="" n=""
  [ -n "$csv" ] || return 0
  case "$csv" in
    ,*|*,|*,,*) die "Empty node name in $flag '$csv'" ;;
  esac
  set -f
  IFS=","
  # shellcheck disable=SC2086
  set -- $csv
  IFS="$old_ifs"
  set +f
  for n in "$@"; do
    [ -n "$n" ] || die "Empty node name in $flag '$csv'"
    is_known_node "$n" || die "Unknown node '$n' in $flag (known: $ALL_KNOWN)"
    in_word_list "$n" "$out" && continue
    out="${out:+$out }$n"
  done
  printf '%s' "$out"
}

FILTER_NODES=""
EXCLUDE_NODES=""
if [ -n "$NODES_CSV" ]; then
  FILTER_NODES=$(parse_node_csv "--nodes" "$NODES_CSV")
fi
if [ -n "$EXCLUDE_CSV" ]; then
  EXCLUDE_NODES=$(parse_node_csv "--exclude" "$EXCLUDE_CSV")
fi
if [ -n "$FILTER_NODES" ] && [ -n "$EXCLUDE_NODES" ]; then
  set -f
  for _fn in $FILTER_NODES; do
    set +f
    if in_word_list "$_fn" "$EXCLUDE_NODES"; then
      die "Node '$_fn' cannot appear in both --nodes and --exclude"
    fi
    set -f
  done
  set +f
fi

node_selected() {
  local n="$1"
  if [ -n "$EXCLUDE_NODES" ] && in_word_list "$n" "$EXCLUDE_NODES"; then
    return 1
  fi
  [ -z "$FILTER_NODES" ] && return 0
  in_word_list "$n" "$FILTER_NODES"
}

stage_enabled() {
  [ "$STAGE" = "all" ] || [ "$STAGE" = "$1" ]
}

make_rb_token() {
  local rand_hex=""
  if [ -r /dev/urandom ] && command -v od >/dev/null 2>&1; then
    rand_hex=$(od -An -N8 -tx1 /dev/urandom 2>/dev/null | tr -d ' \t\n' || true)
  fi
  case "$rand_hex" in
    ""|*[!0-9a-fA-F]*)
      if command -v python3 >/dev/null 2>&1; then
        rand_hex=$(python3 -c 'import secrets; print(secrets.token_hex(8))' 2>/dev/null || true)
      fi
      ;;
  esac
  case "$rand_hex" in
    ""|*[!0-9a-fA-F]*) rand_hex="$$" ;;
  esac
  printf '%s.%s.%s\n' "$(date +%s)" "$$" "$rand_hex"
}

control_stage_enabled() {
  [ "$STAGE" = "control" ] || { [ "$STAGE" = "all" ] && [ "$WITH_CONTROL" = "1" ]; }
}

control_node_meta() {
  # Sets globals: C_ARCH C_INIT C_SUDO
  local cn="$1"
  if in_word_list "$cn" "${HS_ARM_HOSTS:-} ${FLEET_ARM_SYSTEMD_NODES:-}"; then
    C_ARCH="aarch64"
  else
    C_ARCH="x86_64"
  fi
  if in_word_list "$cn" "${HS_SYSTEMD_HOSTS:-}"; then
    C_INIT="systemd"
  elif in_word_list "$cn" "${HS_OPENRC_HOSTS:-}"; then
    C_INIT="openrc"
  elif [ -z "${HS_SYSTEMD_HOSTS:-}" ] && in_word_list "$cn" "${FLEET_X86_SYSTEMD_NODES:-} ${FLEET_ARM_SYSTEMD_NODES:-}"; then
    C_INIT="systemd"
  else
    C_INIT="openrc"
  fi
  if in_word_list "$cn" "${KEEL_HA_SUDO_HOSTS:-${HS_SUDO_HOSTS:-}}"; then
    C_SUDO=1
  else
    C_SUDO=0
  fi
}

node_meta() {
  # Sets globals: N_ARCH N_INIT N_SUDO
  if in_word_list "$1" "${FLEET_X86_OPENRC_SUDO_NODES:-}"; then
    N_ARCH="x86_64"; N_INIT="openrc"; N_SUDO=1
  elif in_word_list "$1" "${FLEET_X86_SYSTEMD_NODES:-}"; then
    N_ARCH="x86_64"; N_INIT="systemd"; N_SUDO=0
  elif in_word_list "$1" "${FLEET_ARM_SYSTEMD_NODES:-}"; then
    N_ARCH="aarch64"; N_INIT="systemd"; N_SUDO=0
  elif in_word_list "$1" "${FLEET_ARM_PROCD_NODES:-}"; then
    N_ARCH="aarch64"; N_INIT="procd"; N_SUDO=0
  else
    die "Unknown node in node_meta (check FLEET_* role lists in fleet.env): $1"
  fi
}

# Determine which architectures / router packages are actually needed for this run.
NEED_X86=0
NEED_ARM_BIN=0
NEED_ROUTERS=0
for _stage_entry in "canary:${FLEET_CANARY_NODES:-}" "vps:${FLEET_VPS_NODES:-}" "routers:${FLEET_ROUTER_NODES:-}"; do
  _st="${_stage_entry%%:*}"
  _list="${_stage_entry#*:}"
  stage_enabled "$_st" || continue
  set -f
  for _nd in $_list; do
    set +f
    node_selected "$_nd" || { set -f; continue; }
    node_meta "$_nd"
    if [ "$N_ARCH" = "x86_64" ]; then
      NEED_X86=1
    elif [ "$N_INIT" = "procd" ]; then
      NEED_ROUTERS=1
      [ -n "$APK_FILE" ] || NEED_ARM_BIN=1
    else
      NEED_ARM_BIN=1
    fi
    set -f
  done
  set +f
done
NEED_FREEBSD_X86=0
NEED_FREEBSD_ARM=0
if stage_enabled "derp"; then
  set -f
  for _dr_entry in ${FLEET_DERP_RELAYS:-}; do
    _dr_old_ifs="$IFS"
    IFS=":"
    set -- $_dr_entry
    IFS="$_dr_old_ifs"
    [ "$#" -ge 5 ] || die "Invalid FLEET_DERP_RELAYS entry '$_dr_entry' (expected host:arch:init:sudo:service[:domain[:stun_port]])"
    _dr_host="$1"
    _dr_arch="$2"
    _dr_init="$3"
    set +f
    node_selected "$_dr_host" || { set -f; continue; }
    case "$_dr_init" in
      systemd|openrc|dinit)
        case "$_dr_arch" in
          x86_64)  NEED_X86=1 ;;
          aarch64) NEED_ARM_BIN=1 ;;
          *) die "Unsupported arch '$_dr_arch' in FLEET_DERP_RELAYS entry '$_dr_entry'" ;;
        esac
        ;;
      freebsd)
        case "$_dr_arch" in
          x86_64)  NEED_FREEBSD_X86=1 ;;
          aarch64) NEED_FREEBSD_ARM=1 ;;
          *) die "Unsupported arch '$_dr_arch' in FLEET_DERP_RELAYS entry '$_dr_entry'" ;;
        esac
        ;;
      *) die "Unsupported init system '$_dr_init' in FLEET_DERP_RELAYS entry '$_dr_entry' (expected systemd|openrc|dinit|freebsd)" ;;
    esac
    set -f
  done
  set +f
fi

NEED_CTRL_X86=0
NEED_CTRL_ARM=0
NEED_CONTROL_STAGE=0
SELECTED_CTRL_COUNT=0
if control_stage_enabled; then
  [ -n "${HS_PRIMARY_HOST:-}" ] && [ -n "${HS_STANDBY_CN_HOST:-}" ] && [ -n "${HS_STANDBY_INTL_HOST:-}" ] \
    || die "[control] fleet.env must define HS_PRIMARY_HOST, HS_STANDBY_CN_HOST, and HS_STANDBY_INTL_HOST"
  [ "$HS_PRIMARY_HOST" != "$HS_STANDBY_CN_HOST" ] \
    && [ "$HS_PRIMARY_HOST" != "$HS_STANDBY_INTL_HOST" ] \
    && [ "$HS_STANDBY_CN_HOST" != "$HS_STANDBY_INTL_HOST" ] \
    || die "[control] HS_PRIMARY_HOST, HS_STANDBY_CN_HOST, and HS_STANDBY_INTL_HOST must be 3 distinct hosts"
  for _cn in "$HS_PRIMARY_HOST" "$HS_STANDBY_CN_HOST" "$HS_STANDBY_INTL_HOST"; do
    node_selected "$_cn" || continue
    NEED_CONTROL_STAGE=1
    SELECTED_CTRL_COUNT=$((SELECTED_CTRL_COUNT + 1))
    control_node_meta "$_cn"
    case "$C_ARCH" in
      x86_64)  NEED_CTRL_X86=1 ;;
      aarch64) NEED_CTRL_ARM=1 ;;
      *) die "[control] unsupported control arch '$C_ARCH' for $_cn" ;;
    esac
  done
  if [ "$STAGE" = "control" ] && [ "$NEED_CONTROL_STAGE" = "0" ]; then
    die "[control] --stage control selected 0 control-plane hosts (control hosts: $HS_PRIMARY_HOST $HS_STANDBY_CN_HOST $HS_STANDBY_INTL_HOST)"
  fi
  if [ "$NEED_CONTROL_STAGE" = "1" ] && [ "$SELECTED_CTRL_COUNT" -lt 3 ] && [ "$FORCE" = "0" ]; then
    die "[control] selecting a partial subset (${SELECTED_CTRL_COUNT}/3) of HA control hosts requires --force to prevent accidental mixed-version quorum"
  fi
fi

ssh_target_for() {
  local node="$1" line raw=""
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line#"${line%%[![:space:]]*}"}"
    case "$line" in
      ""|\#*) continue ;;
      "${node}":*)
        raw="${line#*:}"
        raw="${raw#"${raw%%[![:space:]]*}"}"
        break
        ;;
    esac
  done <<EOF
${FLEET_SSH_OVERRIDES:-}
EOF
  printf '%s\n' "${raw:-$node}"
}

validate_ssh_target() {
  _vs_raw="$1"
  _vs_want=""
  _vs_host_seen=0
  _vs_glob=0
  case "$_vs_raw" in
    *[\'\"\\\;\|\&\$\`\<\>\(\)\*\?\[]*|*"]"*)
      die "Unsafe characters in SSH target: '$_vs_raw'"
      ;;
  esac
  case "$-" in *f*) _vs_glob=1 ;; esac
  set -f
  for _vs_tok in $_vs_raw; do
    if [ -n "$_vs_want" ]; then
      case "$_vs_want" in
        port)
          case "$_vs_tok" in
            ""|0*|*[!0-9]*) [ "$_vs_glob" = "1" ] || set +f; die "Invalid SSH port '$_vs_tok' in '$_vs_raw'" ;;
          esac
          [ "${#_vs_tok}" -le 5 ] && [ "$_vs_tok" -le 65535 ] || { [ "$_vs_glob" = "1" ] || set +f; die "Out-of-range SSH port '$_vs_tok'"; }
          ;;
        user)
          case "$_vs_tok" in
            ""|-*|*[!a-zA-Z0-9._-]*) [ "$_vs_glob" = "1" ] || set +f; die "Invalid SSH user '$_vs_tok' in '$_vs_raw'" ;;
          esac
          ;;
      esac
      _vs_want=""
      continue
    fi
    case "$_vs_tok" in
      -p|-l|-4|-6)
        [ "$_vs_host_seen" = "0" ] || { [ "$_vs_glob" = "1" ] || set +f; die "SSH options must precede the hostname in '$_vs_raw'"; }
        case "$_vs_tok" in -p) _vs_want="port" ;; -l) _vs_want="user" ;; esac
        ;;
      -*) [ "$_vs_glob" = "1" ] || set +f; die "Disallowed SSH option '$_vs_tok' in '$_vs_raw'" ;;
      *)
        [ "$_vs_host_seen" = "0" ] || { [ "$_vs_glob" = "1" ] || set +f; die "Unexpected extra SSH target token '$_vs_tok'"; }
        case "$_vs_tok" in
          *@*@*|*@|*:*|@*|*[!a-zA-Z0-9.@_:-]*)
            [ "$_vs_glob" = "1" ] || set +f
            die "Invalid SSH host specification '$_vs_tok'"
            ;;
        esac
        _vs_host_seen=1
        ;;
    esac
  done
  [ "$_vs_glob" = "1" ] || set +f
  [ -z "$_vs_want" ] || die "Missing value after SSH flag in '$_vs_raw'"
  [ "$_vs_host_seen" = "1" ] || die "Missing SSH hostname in '$_vs_raw'"
}

set -f
for _kn in $ALL_KNOWN; do
  set +f
  if node_selected "$_kn" || { [ "$NEED_CONTROL_STAGE" = "1" ] && in_word_list "$_kn" "$CONTROL_HOSTS" && ! in_word_list "$_kn" "$EXCLUDE_NODES"; }; then
    validate_ssh_target "$(ssh_target_for "$_kn")"
  fi
  set -f
done
set +f

ssh_node_io() {
  local node="$1" target
  shift
  target=$(ssh_target_for "$node")
  validate_ssh_target "$target"
  set -f
  # shellcheck disable=SC2086
  set -- $SSH_OPTS $target "$@"
  set +f
  ssh "$@"
}

validate_node_clean_path() {
  case "$1" in
    /*/*) ;;
    *) return 1 ;;
  esac
  case "$1" in
    */../*|*/..|*/./*|*/.|*//*|*[!A-Za-z0-9._/-]*) return 1 ;;
  esac
  return 0
}

validate_positive_int() {
  case "$2" in
    ""|0*|*[!0-9]*) die "$1 must be a positive integer: '$2'" ;;
  esac
  [ "${#2}" -le 9 ] || die "$1 is too large: '$2'"
}

validate_rb_token() {
  case "$1" in
    ""|*[!0-9A-Za-z._-]*|*..*|*/*) die "Invalid rollback token: '$1'" ;;
  esac
}

validate_sha256_hex() {
  case "$1" in
    *[!0-9a-f]*) return 1 ;;
  esac
  [ "${#1}" -eq 64 ]
}

node_proc_helpers_snippet() {
  # Must contain zero literal single quotes so it embeds safely in run_node_root_cmd.
  cat <<'EOF_NPROC'
node_init_pr() {
  PR=""
  if [ -z "$R" ]; then
    [ -d /proc ] || return 1
    PR="/proc"
  elif [ -d "$R/proc" ]; then
    PR="$R/proc"
  fi
  return 0
}
node_pid_alive_nz() {
  _npa_p="$1"
  case "$_npa_p" in ""|0*|*[!0-9]*) return 1 ;; esac
  if [ -n "$PR" ]; then
    if [ -d "${PR}/${_npa_p}" ]; then
      _npa_st=""
      if [ -r "${PR}/${_npa_p}/status" ]; then
        while read -r _npa_k _npa_v _npa_r; do
          if [ "$_npa_k" = "State:" ]; then _npa_st="$_npa_v"; break; fi
        done < "${PR}/${_npa_p}/status" 2>/dev/null || true
      fi
      [ "$_npa_st" = "Z" ] && return 1
      return 0
    fi
  fi
  kill -0 "$_npa_p" 2>/dev/null
}
node_enum_keel_pids() {
  _nek_raw=""
  if command -v pidof >/dev/null 2>&1; then
    _nek_rc=0
    _nek_raw=$(pidof keelscaled 2>/dev/null) || _nek_rc=$?
    case "$_nek_rc" in
      0|1)
        printf "%s\n" "$_nek_raw"
        return 0
        ;;
    esac
  fi
  if command -v pgrep >/dev/null 2>&1; then
    _nek_rc=0
    _nek_raw=$(pgrep -x keelscaled 2>/dev/null) || _nek_rc=$?
    case "$_nek_rc" in
      0|1)
        printf "%s\n" "$_nek_raw"
        return 0
        ;;
    esac
  fi
  if [ -n "$PR" ] && [ -d "$PR" ]; then
    _nek_out=""
    for _nek_d in "$PR"/[0-9]*; do
      [ -d "$_nek_d" ] || continue
      _nek_out="${_nek_out:+$_nek_out }${_nek_d##*/}"
    done
    printf "%s\n" "$_nek_out"
    return 0
  fi
  return 1
}
node_is_host_keel_pid() {
  _nih_p="$1"
  case "$_nih_p" in ""|0*|*[!0-9]*) return 1 ;; esac
  if [ -z "$PR" ]; then
    [ -z "$R" ] && return 1
    return 0
  fi
  [ -d "${PR}/${_nih_p}" ] || return 1
  _nih_init_mnt=$(readlink "${PR}/1/ns/mnt" 2>/dev/null || true)
  if [ -n "$_nih_init_mnt" ] && [ -L "${PR}/${_nih_p}/ns/mnt" ]; then
    _nih_pmnt=$(readlink "${PR}/${_nih_p}/ns/mnt" 2>/dev/null || true)
    [ -z "$_nih_pmnt" ] || [ "$_nih_pmnt" = "$_nih_init_mnt" ] || return 1
  fi
  _nih_uid=""
  _nih_st=""
  if [ -r "${PR}/${_nih_p}/status" ]; then
    while read -r _nih_k _nih_v _nih_r; do
      case "$_nih_k" in
        Uid:) _nih_uid="$_nih_v" ;;
        State:) _nih_st="$_nih_v" ;;
      esac
    done < "${PR}/${_nih_p}/status" 2>/dev/null || true
  fi
  [ "$_nih_st" = "Z" ] && return 1
  if [ -z "$R" ]; then
    [ "$_nih_uid" = "0" ] || return 1
  fi
  _nih_cmd=$(tr "\0" " " 2>/dev/null < "${PR}/${_nih_p}/cmdline" || true)
  case "$_nih_cmd" in
    "${R}/usr/local/bin/keelscaled"\ --*|"${R}/usr/local/bin/keelscaled"\ |"${R}/usr/local/bin/keelscaled"|/usr/local/bin/keelscaled\ --*|/usr/local/bin/keelscaled\ |/usr/local/bin/keelscaled)
      return 0
      ;;
  esac
  return 1
}
node_list_host_keel_pids() {
  _nlh_raw=$(node_enum_keel_pids) || return 1
  _nlh_out=""
  for _nlh_p in $_nlh_raw; do
    if node_is_host_keel_pid "$_nlh_p"; then
      case " $_nlh_out " in
        *" $_nlh_p "*) continue ;;
      esac
      _nlh_out="${_nlh_out:+$_nlh_out }$_nlh_p"
    fi
  done
  printf "%s\n" "$_nlh_out"
}
node_old_pids_alive() {
  _nop_list="$1"
  [ -n "$_nop_list" ] || return 1
  for _nop_p in $_nop_list; do
    if node_is_host_keel_pid "$_nop_p"; then
      return 0
    fi
  done
  return 1
}
node_is_new_keel_pid() {
  _nin_p="$1"
  _nin_sha="$2"
  node_is_host_keel_pid "$_nin_p" || return 1
  if [ -z "$R" ] && [ -d /proc ]; then
    [ -L "/proc/${_nin_p}/exe" ] || return 1
    _nin_exe=$(readlink "/proc/${_nin_p}/exe" 2>/dev/null || true)
    case "$_nin_exe" in
      ""|*" (deleted)"|*"(deleted)"*) return 1 ;;
      /usr/local/bin/keelscaled) ;;
      *) return 1 ;;
    esac
    [ -r "/proc/${_nin_p}/exe" ] || return 1
    _nin_es=$(sha256sum "/proc/${_nin_p}/exe" 2>/dev/null | cut -d" " -f1 || true)
    [ "$_nin_es" = "$_nin_sha" ] || return 1
  elif [ -n "$PR" ] && [ -L "${PR}/${_nin_p}/exe" ]; then
    _nin_exe=$(readlink "${PR}/${_nin_p}/exe" 2>/dev/null || true)
    case "$_nin_exe" in
      *"(deleted)"*) return 1 ;;
    esac
  fi
  return 0
}
node_find_new_keel_pid() {
  _nfn_excl="$1"
  _nfn_sha="$2"
  _nfn_list=$(node_list_host_keel_pids) || return 1
  for _nfn_p in $_nfn_list; do
    case " $_nfn_excl " in
      *" $_nfn_p "*) continue ;;
    esac
    if node_is_new_keel_pid "$_nfn_p" "$_nfn_sha"; then
      printf "%s\n" "$_nfn_p"
      return 0
    fi
  done
  return 1
}
EOF_NPROC
}

node_remote_root_snippet() {
  if [ -n "${KEEL_DEPLOY_NODE_TEST_ROOT:-}" ]; then
    validate_node_clean_path "$KEEL_DEPLOY_NODE_TEST_ROOT" || return 1
    [ ! -L "$KEEL_DEPLOY_NODE_TEST_ROOT" ] || return 1
    printf '%s' 'R="${KEEL_DEPLOY_NODE_TEST_ROOT:-}"; case "$R" in ""|*[!A-Za-z0-9._/-]*|*/../*|*/..|*/./*|*/.|*//*) echo INVALID_TEST_NODE_ROOT >&2; exit 1 ;; /*/*) [ -d "$R" ] && [ ! -L "$R" ] || { echo MISSING_TEST_NODE_ROOT >&2; exit 1; } ;; *) echo INVALID_TEST_NODE_ROOT >&2; exit 1 ;; esac'
  else
    printf '%s' 'R=""'
  fi
}

stream_to_node_stage() {
  local node="$1" use_sudo="$2" bin_src="$3" init_src="$4" sw_src="$5" st_token="${6:-}" r_snip
  r_snip=$(node_remote_root_snippet) || die "Invalid KEEL_DEPLOY_NODE_TEST_ROOT: ${KEEL_DEPLOY_NODE_TEST_ROOT:-}"
  validate_rb_token "$st_token"
  local sd_guard="SD=\"\$R/var/run/keelscale-deploy\"; if [ -e \"\$R/var/run/keelscale-rollback\" ] || [ -L \"\$R/var/run/keelscale-rollback\" ]; then echo FOREIGN_ROLLBACK_STAGE_GUARD >&2; exit 75; fi; if [ -L \"\$SD\" ]; then echo SYMLINK_DEPLOY_DIR >&2; exit 75; fi; if [ -d \"\$SD\" ]; then _s_own=\"\"; if [ -f \"\$SD/owner\" ] && [ ! -L \"\$SD/owner\" ]; then _s_own=\$(cat \"\$SD/owner\" 2>/dev/null || true); fi; if [ -n \"\$_s_own\" ] && [ \"\$_s_own\" != \"${st_token}\" ]; then _s_ts=0; if [ -f \"\$SD/ts\" ] && [ ! -L \"\$SD/ts\" ]; then _s_ts=\$(cat \"\$SD/ts\" 2>/dev/null || echo 0); fi; case \"\$_s_ts\" in \"\"|*[!0-9]*) _s_ts=0 ;; esac; _s_now=\$(date +%s 2>/dev/null || echo 0); if [ \"\$_s_ts\" -gt 0 ] && [ \"\$_s_now\" -ge \"\$_s_ts\" ] && [ \$((\$_s_now - \$_s_ts)) -lt 120 ]; then echo FOREIGN_STAGE_ACTIVE >&2; exit 75; fi; fi; fi"
  local own_check="SD=\"\$R/var/run/keelscale-deploy\"; if [ ! -d \"\$SD\" ] || [ -L \"\$SD\" ] || [ ! -f \"\$SD/owner\" ] || [ -L \"\$SD/owner\" ] || [ \"\$(cat \"\$SD/owner\" 2>/dev/null || true)\" != \"${st_token}\" ]; then echo FOREIGN_DEPLOY_DIR >&2; exit 75; fi"
  local init_stage="${r_snip}; umask 077; ${sd_guard}; rm -rf \"\$SD\" && mkdir -m 0700 \"\$SD\" && { printf \"%s\\n\" \"${st_token}\" > \"\$SD/owner\" && printf \"%s\\n\" \"\$(date +%s)\" > \"\$SD/ts\" && cat > \"\$SD/keelscaled.new\" || { rm -rf \"\$SD\"; exit 1; }; }"
  local init_file_stage="${r_snip}; umask 077; ${own_check}; [ ! -L \"\$SD/init.new\" ] || exit 75; { cat > \"\$SD/init.new\" || { rm -rf \"\$SD\"; exit 1; }; }"
  local sw_file_stage="${r_snip}; umask 077; ${own_check}; [ ! -L \"\$SD/switch.new\" ] || exit 75; { cat > \"\$SD/switch.new\" || { rm -rf \"\$SD\"; exit 1; }; }"
  local prefix=""
  [ "$use_sudo" = "1" ] && prefix="sudo -n "
  ssh_node_io "$node" "${prefix}sh -eu -c '$init_stage'" < "$bin_src" || return $?
  ssh_node_io "$node" "${prefix}sh -eu -c '$init_file_stage'" < "$init_src" || return $?
  ssh_node_io "$node" "${prefix}sh -eu -c '$sw_file_stage'" < "$sw_src" || return $?
}

stream_apk_to_node_stage() {
  local node="$1" use_sudo="$2" apk_src="$3" st_token="${4:-}" r_snip
  r_snip=$(node_remote_root_snippet) || die "Invalid KEEL_DEPLOY_NODE_TEST_ROOT: ${KEEL_DEPLOY_NODE_TEST_ROOT:-}"
  validate_rb_token "$st_token"
  local sd_guard="SD=\"\$R/var/run/keelscale-deploy\"; if [ -e \"\$R/var/run/keelscale-rollback\" ] || [ -L \"\$R/var/run/keelscale-rollback\" ]; then echo FOREIGN_ROLLBACK_STAGE_GUARD >&2; exit 75; fi; if [ -L \"\$SD\" ]; then echo SYMLINK_DEPLOY_DIR >&2; exit 75; fi; if [ -d \"\$SD\" ]; then _s_own=\"\"; if [ -f \"\$SD/owner\" ] && [ ! -L \"\$SD/owner\" ]; then _s_own=\$(cat \"\$SD/owner\" 2>/dev/null || true); fi; if [ -n \"\$_s_own\" ] && [ \"\$_s_own\" != \"${st_token}\" ]; then _s_ts=0; if [ -f \"\$SD/ts\" ] && [ ! -L \"\$SD/ts\" ]; then _s_ts=\$(cat \"\$SD/ts\" 2>/dev/null || echo 0); fi; case \"\$_s_ts\" in \"\"|*[!0-9]*) _s_ts=0 ;; esac; _s_now=\$(date +%s 2>/dev/null || echo 0); if [ \"\$_s_ts\" -gt 0 ] && [ \"\$_s_now\" -ge \"\$_s_ts\" ] && [ \$((\$_s_now - \$_s_ts)) -lt 120 ]; then echo FOREIGN_STAGE_ACTIVE >&2; exit 75; fi; fi; fi"
  local apk_stage="${r_snip}; umask 077; ${sd_guard}; rm -rf \"\$SD\" && mkdir -m 0700 \"\$SD\" && { printf \"%s\\n\" \"${st_token}\" > \"\$SD/owner\" && printf \"%s\\n\" \"\$(date +%s)\" > \"\$SD/ts\" && cat > \"\$SD/keelscale.apk\" || { rm -rf \"\$SD\"; exit 1; }; }"
  local prefix=""
  [ "$use_sudo" = "1" ] && prefix="sudo -n "
  ssh_node_io "$node" "${prefix}sh -eu -c '$apk_stage'" < "$apk_src" || return $?
}

stream_watchdog_to_node_stage() {
  _sw_node="$1"
  _sw_sudo="$2"
  _sw_src="$3"
  _sw_token="${4:-}"
  validate_rb_token "$_sw_token"
  _sw_rsnip=$(node_remote_root_snippet) || return 1
  _sw_stage="${_sw_rsnip}; umask 077; SD=\"\$R/var/run/keelscale-deploy\"; if [ ! -d \"\$SD\" ] || [ -L \"\$SD\" ] || [ ! -f \"\$SD/owner\" ] || [ -L \"\$SD/owner\" ] || [ \"\$(cat \"\$SD/owner\" 2>/dev/null || true)\" != \"$_sw_token\" ]; then echo FOREIGN_DEPLOY_DIR >&2; exit 75; fi; [ ! -L \"\$SD/watchdog.sh\" ] || exit 75; { cat > \"\$SD/watchdog.sh\" && chmod 0700 \"\$SD/watchdog.sh\" || { rm -rf \"\$SD\"; exit 1; }; }"
  _sw_prefix=""
  [ "$_sw_sudo" = "1" ] && _sw_prefix="sudo -n "
  ssh_node_io "$_sw_node" "${_sw_prefix}sh -eu -c '$_sw_stage'" < "$_sw_src" || return $?
}

stream_derp_to_node_stage() {
  local node="$1" use_sudo="$2" bin_src="$3" r_snip
  r_snip=$(node_remote_root_snippet) || die "Invalid KEEL_DEPLOY_NODE_TEST_ROOT: ${KEEL_DEPLOY_NODE_TEST_ROOT:-}"
  local derp_stage="${r_snip}; umask 077 && rm -rf \"\$R/var/run/keel-derper-deploy\" && mkdir -m 0700 \"\$R/var/run/keel-derper-deploy\" && { cat > \"\$R/var/run/keel-derper-deploy/keel-derper.new\" || { rm -rf \"\$R/var/run/keel-derper-deploy\"; exit 1; }; }"
  local prefix=""
  [ "$use_sudo" = "1" ] && prefix="sudo -n "
  ssh_node_io "$node" "${prefix}sh -eu -c '$derp_stage'" < "$bin_src" || return 1
}

run_node_root_cmd() {
  # $1 = node, $2 = N_SUDO (0|1), $3 = sh script (single-quote safe: must not contain literal '),
  # $4 = optional process-identity tag (validated via validate_rb_token; embedded in sh -c argv for /proc/$pid/cmdline)
  # Streams $3 over stdin with an atomic EOF sentinel trailer and redirects child fd 0 to /dev/null
  # before eval so SSH exec strings stay <200B (well under OpenWrt Dropbear's 9000B MAX_CMD_LEN)
  # and mid-stream TCP resets fail closed (exit 255) without evaluating partial scripts.
  [ "$#" -eq 3 ] || [ "$#" -eq 4 ] || die "Internal error: run_node_root_cmd expected 3 or 4 arguments, got $#"
  local node="$1" use_sudo="$2" cmd="$3" tag="${4:-}" hdr="" eof_tag="#__KEEL_EOF_$$__" runner=""
  case "$cmd" in
    *"'"*) die "Internal error: remote command contains literal single quote" ;;
    *"$eof_tag"*) die "Internal error: remote command contains reserved EOF sentinel" ;;
  esac
  if [ -n "$tag" ]; then
    validate_rb_token "$tag"
    hdr="# ${tag}
"
  fi
  runner="${hdr}_ks_s=\$(cat) && exec </dev/null && case \"\$_ks_s\" in *\"
${eof_tag}\") eval \"unset _ks_s
\$_ks_s\" ;; *) exit 255 ;; esac"
  if [ "$use_sudo" = "1" ]; then
    (trap - PIPE; printf '%s\n%s\n' "$cmd" "$eof_tag") | ssh_node_io "$node" "sudo -n sh -eu -c '$runner'"
  else
    (trap - PIPE; printf '%s\n%s\n' "$cmd" "$eof_tag") | ssh_node_io "$node" "sh -eu -c '$runner'"
  fi
}

local_sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$1"
  else
    die "Neither sha256sum, shasum, nor python3 is available locally"
  fi
}

validate_binary() {
  # $1 = path, $2 = expected_arch (x86_64|aarch64), $3 = optional max_bytes (default MAX_BYTES), $4 = optional os_kind (linux|freebsd)
  local path="$1" arch="$2" max_sz="${3:-$MAX_BYTES}" os_kind="${4:-linux}" sz finfo sha
  [ -f "$path" ] || die "Missing release binary: $path (run without --no-build)"
  sz=$(wc -c < "$path" | tr -d ' ')
  [ "$sz" -gt 0 ] && [ "$sz" -le "$max_sz" ] || die "$path size ${sz}B exceeds limit ${max_sz}B"
  finfo=$(file -b "$path")
  printf '%s' "$finfo" | grep -q 'ELF 64-bit' || die "$path is not ELF 64-bit: $finfo"
  case "$os_kind" in
    linux)
      printf '%s' "$finfo" | grep -q 'FreeBSD' && die "$path is a FreeBSD ELF binary, expected Linux: $finfo"
      printf '%s' "$finfo" | grep -q 'static' || die "$path is not statically linked: $finfo"
      ;;
    freebsd)
      printf '%s' "$finfo" | grep -q 'FreeBSD' || die "$path is not a FreeBSD ELF binary: $finfo"
      ;;
    *)
      die "Unsupported binary OS kind '$os_kind'"
      ;;
  esac
  case "$arch" in
    x86_64)  printf '%s' "$finfo" | grep -q 'x86-64' || die "$path arch mismatch: $finfo" ;;
    aarch64) printf '%s' "$finfo" | grep -q 'aarch64' || die "$path arch mismatch: $finfo" ;;
  esac
  sha=$(local_sha256 "$path")
  log "Artifact OK ($(basename "$path")/${arch}/${os_kind}): ${sz}B sha256=${sha}"
}

inspect_apk() {
  # Strictly validates an OpenWrt aarch64_cortex-a53 APK v2 file (structure, PAX SHA1s,
  # parent dir ordering, static ELF64 AArch64 payload, symlink, and metadata) and prints:
  #   <pkgver> <arch> <apk_sha256> <bin_sha256> <init_sha256> <switch_sha256>
  local apk_path="$1"
  [ -f "$apk_path" ] || die "APK file not found: $apk_path"
  command -v python3 >/dev/null 2>&1 || die "python3 is required to inspect .apk packages"
  python3 - "$apk_path" "$MAX_BYTES" <<'PY'
import hashlib, io, os, re, struct, sys, tarfile, zlib

path = sys.argv[1]
max_bytes = int(sys.argv[2])
max_apk_file = max_bytes + 4 * 1024 * 1024
if os.path.getsize(path) > max_apk_file:
    raise SystemExit(f"APK file exceeds {max_apk_file} byte limit")
raw = open(path, "rb").read()
apk_sha = hashlib.sha256(raw).hexdigest()

def gunzip_limited(buf, cap, label):
    dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
    out = bytearray()
    pos = 0
    while pos < len(buf) and not dec.eof:
        end = min(pos + 65536, len(buf))
        chunk = dec.decompress(buf[pos:end], cap - len(out) + 1)
        pos = end
        out.extend(chunk)
        if len(out) > cap or dec.unconsumed_tail:
            raise SystemExit(f"APK {label} gzip stream exceeds {cap} byte limit")
    tail = dec.flush(cap - len(out) + 1)
    out.extend(tail)
    if len(out) > cap or dec.unconsumed_tail:
        raise SystemExit(f"APK {label} gzip stream exceeds {cap} byte limit")
    if not dec.eof:
        raise SystemExit(f"APK truncated {label} gzip stream")
    return bytes(out), dec.unused_data + buf[pos:]

def validate_raw_tar(buf, allow_apk_pax, require_eof, label):
    if len(buf) == 0 or len(buf) % 512 != 0:
        raise SystemExit(f"APK {label} tar must be non-empty 512B-aligned")
    pos = 0
    saw_eof = False
    entries = []
    pending_pax_sha1 = None

    def read_ascii_field(raw_field, field_name):
        if b"\x00" in raw_field:
            nul = raw_field.index(b"\x00")
            raw_field = raw_field[:nul]
        if any(b < 0x20 or b >= 0x7f for b in raw_field):
            raise SystemExit(f"APK {label} tar non-ASCII byte in {field_name}")
        return raw_field.decode("ascii")

    def read_octal(raw_field, field_name):
        s = read_ascii_field(raw_field, field_name).strip()
        if not s:
            return 0
        if not re.fullmatch(r"[0-7]+", s):
            raise SystemExit(f"APK {label} tar invalid octal {field_name}: {s!r}")
        return int(s, 8)

    def parse_pax_block(pax_bytes):
        idx = 0
        parsed = {}
        while idx < len(pax_bytes):
            sp = pax_bytes.find(b" ", idx)
            if sp <= idx:
                raise SystemExit(f"APK {label} tar malformed PAX record length")
            len_bytes = pax_bytes[idx:sp]
            if not re.fullmatch(rb"[0-9]+", len_bytes):
                raise SystemExit(f"APK {label} tar non-decimal PAX record length")
            rec_len = int(len_bytes)
            if rec_len < 5 or idx + rec_len > len(pax_bytes):
                raise SystemExit(f"APK {label} tar truncated/invalid PAX record length {rec_len}")
            rec = pax_bytes[idx:idx + rec_len]
            if rec[-1:] != b"\n":
                raise SystemExit(f"APK {label} tar PAX record missing newline")
            body = rec[sp - idx + 1:-1]
            if b"\x00" in body:
                raise SystemExit(f"APK {label} tar NUL byte in PAX record")
            eq = body.find(b"=")
            if eq <= 0:
                raise SystemExit(f"APK {label} tar PAX record missing '='")
            k = body[:eq].decode("ascii", errors="strict")
            v = body[eq + 1:].decode("ascii", errors="strict")
            if k != "APK-TOOLS.checksum.SHA1":
                raise SystemExit(f"APK {label} tar forbidden PAX key: {k!r}")
            if k in parsed:
                raise SystemExit(f"APK {label} tar duplicate PAX key: {k!r}")
            if not re.fullmatch(r"[0-9a-f]{40}", v):
                raise SystemExit(f"APK {label} tar invalid PAX SHA1 digest: {v!r}")
            parsed[k] = v
            idx += rec_len
        if set(parsed.keys()) != {"APK-TOOLS.checksum.SHA1"}:
            raise SystemExit(f"APK {label} tar PAX block missing checksum")
        return parsed["APK-TOOLS.checksum.SHA1"]

    while pos < len(buf):
        hdr = buf[pos:pos + 512]
        if hdr == b"\x00" * 512:
            if not require_eof:
                raise SystemExit(f"APK {label} tar contains embedded zero EOF block")
            if pending_pax_sha1 is not None:
                raise SystemExit(f"APK {label} tar trailing orphan PAX header")
            if pos + 1024 > len(buf) or buf[pos + 512:pos + 1024] != b"\x00" * 512:
                raise SystemExit(f"APK {label} tar missing >=1024B zero EOF trailer")
            if any(buf[pos:]):
                raise SystemExit(f"APK {label} tar has non-zero trailing data after EOF")
            saw_eof = True
            break
        if hdr[257:263] != b"ustar\x00" or hdr[263:265] != b"00":
            raise SystemExit(f"APK {label} tar invalid ustar magic/version at {pos}")
        want_chk = read_octal(hdr[148:156], "chksum")
        got_chk = sum(hdr[:148]) + 8 * 32 + sum(hdr[156:])
        if want_chk != got_chk:
            raise SystemExit(f"APK {label} tar header checksum mismatch at {pos}")
        _mode = read_octal(hdr[100:108], "mode")
        _uid = read_octal(hdr[108:116], "uid")
        _gid = read_octal(hdr[116:124], "gid")
        size = read_octal(hdr[124:136], "size")
        typeflag = hdr[156:157]
        raw_name = hdr[0:100]
        raw_prefix = hdr[345:500]
        name_part = read_ascii_field(raw_name, "name")
        prefix_part = read_ascii_field(raw_prefix, "prefix")
        if b"\x00" in raw_name and any(raw_name[raw_name.index(b"\x00"):]):
            raise SystemExit(f"APK {label} tar non-zero bytes after NUL in name")
        if b"\x00" in raw_prefix and any(raw_prefix[raw_prefix.index(b"\x00"):]):
            raise SystemExit(f"APK {label} tar non-zero bytes after NUL in prefix")
        full_name = f"{prefix_part}/{name_part}" if prefix_part else name_part
        linkname = read_ascii_field(hdr[157:257], "linkname")
        data_off = pos + 512
        padded = ((size + 511) // 512) * 512
        if data_off + padded > len(buf):
            raise SystemExit(f"APK {label} tar truncated member payload at {pos}")
        if any(buf[data_off + size:data_off + padded]):
            raise SystemExit(f"APK {label} tar non-zero padding bytes in member {full_name!r}")
        if typeflag == b"x":
            if not allow_apk_pax:
                raise SystemExit(f"APK {label} tar disallowed PAX header")
            if pending_pax_sha1 is not None:
                raise SystemExit(f"APK {label} tar chained PAX headers refused")
            if size == 0 or size > 1024 or linkname:
                raise SystemExit(f"APK {label} tar invalid PAX header size/linkname")
            pending_pax_sha1 = parse_pax_block(buf[data_off:data_off + size])
        elif typeflag in (b"0", b"2", b"5"):
            if typeflag in (b"0", b"2") and full_name.endswith("/"):
                raise SystemExit(f"APK {label} tar trailing '/' disallowed on non-dir {full_name!r}")
            if typeflag in (b"2", b"5") and size != 0:
                raise SystemExit(f"APK {label} tar non-zero size on dir/symlink {full_name!r}")
            if typeflag == b"5" and pending_pax_sha1 is not None:
                raise SystemExit(f"APK {label} tar unexpected PAX header on dir {full_name!r}")
            norm = full_name.rstrip("/")
            if not norm or norm.startswith("/") or "//" in norm or ".." in norm.split("/"):
                raise SystemExit(f"APK {label} tar unsafe member path {full_name!r}")
            entries.append((typeflag.decode("ascii"), norm, size, pending_pax_sha1))
            pending_pax_sha1 = None
        else:
            raise SystemExit(f"APK {label} tar disallowed typeflag {typeflag!r} for {full_name!r}")
        pos = data_off + padded
    if pending_pax_sha1 is not None:
        raise SystemExit(f"APK {label} tar trailing orphan PAX header")
    if require_eof and not saw_eof:
        raise SystemExit(f"APK {label} tar missing >=1024B zero EOF trailer")
    return entries

ctrl_bytes, rem = gunzip_limited(raw, 1024 * 1024, "control")
if not rem:
    raise SystemExit("APK missing data.tar.gz stream")
raw_ctrl_entries = validate_raw_tar(ctrl_bytes, False, False, "control")

data_bytes, trailing = gunzip_limited(rem, max_bytes + 4 * 1024 * 1024, "data")
if trailing:
    raise SystemExit("APK has trailing garbage after data.tar.gz")
raw_data_entries = validate_raw_tar(data_bytes, True, True, "data")

pkgname = pkgver = arch = datahash = ""
allowed_ctrl = {".PKGINFO", ".post-install", ".post-upgrade", ".pre-deinstall"}
with tarfile.open(fileobj=io.BytesIO(ctrl_bytes + b"\x00" * 1024), mode="r:") as ctf:
    cmembers = ctf.getmembers()
    if ctf.pax_headers:
        raise SystemExit(f"APK control tar global PAX headers refused: {sorted(ctf.pax_headers.keys())}")
    if len(cmembers) != len(raw_ctrl_entries):
        raise SystemExit("APK control tar member count mismatch vs raw scan")
    cnames = set()
    for cm, (rtf, rnorm, rsize, rpax) in zip(cmembers, raw_ctrl_entries):
        cnorm = cm.name.rstrip("/")
        if rtf != "0" or rpax is not None or cnorm != rnorm or cm.size != rsize:
            raise SystemExit(f"APK control tar member mismatch vs raw scan: {cm.name!r}")
        if not cnorm or cnorm.startswith("/") or ".." in cnorm.split("/") or "/" in cnorm:
            raise SystemExit(f"APK unsafe control member path: {cm.name}")
        if (
            not cm.isfile()
            or cm.issparse()
            or cm.pax_headers
            or cm.size < 0
            or cm.size > 262144
        ):
            raise SystemExit(f"APK disallowed/oversized control member: {cm.name}")
        if (cm.mode & 0o6022) != 0:
            raise SystemExit(f"APK unsafe control member mode {oct(cm.mode & 0o7777)}: {cm.name}")
        if cm.uid != 0 or cm.gid != 0 or cm.uname not in ("", "root") or cm.gname not in ("", "root"):
            raise SystemExit(f"APK non-root control member owner: {cm.name} ({cm.uid}:{cm.gid} {cm.uname}:{cm.gname})")
        if cnorm in cnames:
            raise SystemExit(f"APK duplicate control member: {cm.name}")
        cnames.add(cnorm)
    if cnames != allowed_ctrl:
        raise SystemExit(f"APK control tar members {sorted(cnames)} != expected {sorted(allowed_ctrl)}")
    info = ctf.extractfile(".PKGINFO").read().decode("utf-8")
    allowed_info_keys = {
        "pkgname", "pkgver", "pkgdesc", "url", "size",
        "arch", "origin", "license", "depend", "datahash",
    }
    allowed_depends = {"kmod-tun", "firewall4"}
    seen_info_keys = set()
    for line in info.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if " = " not in line:
            raise SystemExit(f"APK malformed .PKGINFO line: {line!r}")
        k, v = line.split(" = ", 1)
        k = k.strip()
        v = v.strip()
        if k not in allowed_info_keys:
            raise SystemExit(f"APK unexpected .PKGINFO key: {k!r}")
        if k == "depend":
            if v not in allowed_depends:
                raise SystemExit(f"APK unexpected .PKGINFO depend: {v!r}")
        else:
            if k in seen_info_keys:
                raise SystemExit(f"APK duplicate .PKGINFO key: {k}")
            seen_info_keys.add(k)
        if k == "pkgname":
            pkgname = v
        elif k == "pkgver":
            pkgver = v
        elif k == "arch":
            arch = v
        elif k == "datahash":
            datahash = v
    expected_ctrl_shas = {
        # Published releases v0.8.7..v0.9.2 plus current hardened repo hooks.
        ".post-install": {
            "fe40c86ab0a377d282a5da7ac18df2a224fe63c6d4d04382a99dd36f2043e406",
            "df5e21433dc18f537532e33f1e5bf2b1745ff65eb2593bc5ac3dbfb9a8970454",
        },
        ".post-upgrade": {
            "8023ea903c72d74bd28f4163f5069323d30a91005da2b18c375810655beb0b9c",
            "a2b40f3417fc350730ed68c4cf94b54ce1bde89951367aa95213244b376d420e",
        },
        ".pre-deinstall": {
            "b6d3c975e3080cac1a4014f91b476170d21595ed2637d0692f532f863bb6d78e",
            "5345c373a7d5c8b05679400de6efd3e7961193d4d7161a92dc0f2c6cc08dd5d5",
            "48f7de292b52e70418733ebff80dd441fe9d528d055c9254f300efa83da1814d",
        },
    }
    for cname, ok_shas in expected_ctrl_shas.items():
        csha = hashlib.sha256(ctf.extractfile(cname).read()).hexdigest()
        if csha not in ok_shas:
            raise SystemExit(f"APK control script {cname} SHA-256 {csha} not in pinned allowlist")
    if ctf.offset != len(ctrl_bytes):
        raise SystemExit(f"APK control tar offset {ctf.offset} != {len(ctrl_bytes)}")

if pkgname != "keelscale":
    raise SystemExit(f"Unexpected APK pkgname '{pkgname}' (expected keelscale)")
if not re.fullmatch(r"[0-9]+(?:\.[0-9]+)*(?:_[a-z]+[0-9]*)?-r[0-9]+", pkgver):
    raise SystemExit(f"Invalid APK pkgver '{pkgver}'")
if arch != "aarch64_cortex-a53":
    raise SystemExit(f"Unsupported router APK arch '{arch}' (expected aarch64_cortex-a53)")
if hashlib.sha256(rem).hexdigest() != datahash:
    raise SystemExit("APK datahash mismatch")

wanted = {
    "usr/local/bin/keelscaled": None,
    "etc/init.d/keelscaled": None,
    "usr/local/sbin/keelscale-switch.sh": None,
}
allowed_files = set(wanted.keys()) | {
    "etc/uci-defaults/99-keelscale",
    "lib/upgrade/keep.d/keelscale",
    "usr/share/licenses/keelscale/LICENSE",
    "usr/share/licenses/keelscale/NOTICE",
}
allowed_dirs = {
    "etc",
    "etc/init.d",
    "etc/keelscale",
    "etc/uci-defaults",
    "lib",
    "lib/upgrade",
    "lib/upgrade/keep.d",
    "usr",
    "usr/bin",
    "usr/local",
    "usr/local/bin",
    "usr/local/sbin",
    "usr/share",
    "usr/share/licenses",
    "usr/share/licenses/keelscale",
}
seen_dirs = set()
seen_all = set()
found_symlink = False
bin_body = None
total_extracted = 0
max_total_extracted = max_bytes + 4 * 1024 * 1024

with tarfile.open(fileobj=io.BytesIO(data_bytes), mode="r:") as dtf:
    dmembers = dtf.getmembers()
    if dtf.pax_headers:
        raise SystemExit(f"APK data tar global PAX headers refused: {sorted(dtf.pax_headers.keys())}")
    if len(dmembers) != len(raw_data_entries):
        raise SystemExit("APK data tar member count mismatch vs raw scan")
    for m, (rtf, rnorm, rsize, rpax) in zip(dmembers, raw_data_entries):
        norm = m.name.rstrip("/")
        want_tf = "5" if m.isdir() else ("0" if m.isfile() else ("2" if m.issym() else "?"))
        if want_tf != rtf or norm != rnorm or m.size != rsize or m.pax_headers.get("APK-TOOLS.checksum.SHA1") != rpax:
            raise SystemExit(f"APK data tar member mismatch vs raw scan: {m.name!r}")
        if not norm or norm.startswith("/") or ".." in norm.split("/"):
            raise SystemExit(f"APK unsafe member path: {m.name}")
        if m.issparse():
            raise SystemExit(f"APK sparse tar member refused: {m.name}")
        if norm in seen_all:
            raise SystemExit(f"APK duplicate member: {norm}")
        seen_all.add(norm)
        parent = os.path.dirname(norm)
        if parent and parent not in seen_dirs:
            raise SystemExit(f"APK missing parent dir '{parent}' before '{m.name}'")
        if m.uid != 0 or m.gid != 0 or m.uname not in ("", "root") or m.gname not in ("", "root"):
            raise SystemExit(f"APK non-root member owner: {m.name} ({m.uid}:{m.gid} {m.uname}:{m.gname})")
        if m.isdir():
            if m.pax_headers:
                raise SystemExit(f"APK unexpected dir PAX headers for {norm}: {sorted(m.pax_headers.keys())}")
            if norm not in allowed_dirs:
                raise SystemExit(f"APK disallowed directory entry: {norm}")
            if (m.mode & 0o6022) != 0:
                raise SystemExit(f"APK unsafe dir mode {oct(m.mode & 0o7777)}: {norm}")
            if norm == "etc/keelscale" and (m.mode & 0o7777) != 0o700:
                raise SystemExit(f"APK etc/keelscale mode {oct(m.mode & 0o7777)} != 0o700")
            seen_dirs.add(norm)
        elif m.isfile():
            if norm not in allowed_files:
                raise SystemExit(f"APK disallowed file entry: {norm}")
            if (m.mode & 0o6022) != 0:
                raise SystemExit(f"APK unsafe file mode {oct(m.mode & 0o7777)}: {norm}")
            if m.size < 0 or m.size > max_bytes or (total_extracted + m.size) > max_total_extracted:
                raise SystemExit(f"APK file exceeds size budget: {norm} ({m.size} B)")
            if set(m.pax_headers.keys()) != {"APK-TOOLS.checksum.SHA1"}:
                raise SystemExit(f"APK unexpected PAX headers for {norm}: {sorted(m.pax_headers.keys())}")
            body = dtf.extractfile(m).read(max_bytes + 1)
            if len(body) != m.size:
                raise SystemExit(f"APK file size mismatch for {norm}")
            total_extracted += len(body)
            got_sha1 = m.pax_headers.get("APK-TOOLS.checksum.SHA1")
            if got_sha1 != hashlib.sha1(body).hexdigest():
                raise SystemExit(f"APK missing/mismatched PAX SHA1 for {norm}")
            if norm == "etc/uci-defaults/99-keelscale":
                uci_sha = hashlib.sha256(body).hexdigest()
                if uci_sha not in {
                    "e8f5b07a766a9ae997e514f4bb9da4996e7c06fb15b10fc2af7b04ed736739e9",
                    "17d9fc6d342a693365373f5596201d6bb4e5fe62bbe2f7fcbf950b8fc5a0d089",
                }:
                    raise SystemExit(f"APK etc/uci-defaults/99-keelscale SHA-256 {uci_sha} not in pinned allowlist")
            if norm == "lib/upgrade/keep.d/keelscale" and body != b"/etc/keelscale/\n":
                raise SystemExit("APK lib/upgrade/keep.d/keelscale content mismatch")
            if norm in wanted:
                wanted[norm] = hashlib.sha256(body).hexdigest()
            if norm == "usr/local/bin/keelscaled":
                bin_body = body
        elif m.issym():
            if set(m.pax_headers.keys()) != {"APK-TOOLS.checksum.SHA1"}:
                raise SystemExit(f"APK unexpected PAX headers for symlink {norm}: {sorted(m.pax_headers.keys())}")
            got_sha1 = m.pax_headers.get("APK-TOOLS.checksum.SHA1")
            if got_sha1 != hashlib.sha1(m.linkname.encode("utf-8")).hexdigest():
                raise SystemExit(f"APK missing/mismatched PAX SHA1 for symlink {norm}")
            if (norm, m.linkname) not in {
                ("usr/local/bin/keel", "keelscaled"),
                ("usr/bin/keel", "../local/bin/keelscaled"),
            }:
                raise SystemExit(f"APK disallowed symlink '{norm}' -> '{m.linkname}'")
            if norm == "usr/local/bin/keel" and m.linkname == "keelscaled":
                found_symlink = True
        else:
            raise SystemExit(f"APK disallowed non-regular member type for {norm}")
    if len(data_bytes) - dtf.offset < 1024:
        raise SystemExit("APK data tar missing >=1024B EOF trailer")
    if any(data_bytes[dtf.offset:]):
        raise SystemExit("APK data tar has non-zero trailing data after EOF")

for k, v in wanted.items():
    if not v:
        raise SystemExit(f"APK missing required payload file: {k}")
if not found_symlink:
    raise SystemExit("APK missing usr/local/bin/keel -> keelscaled symlink")

# Verify embedded keelscaled is static ELF64 little-endian AArch64 within size budget.
if not (bin_body and 0 < len(bin_body) <= max_bytes):
    raise SystemExit("APK keelscaled binary missing or exceeds size limit")
if len(bin_body) < 64 or bin_body[:6] != b"\x7fELF\x02\x01":
    raise SystemExit("APK keelscaled is not ELF 64-bit little-endian")
if struct.unpack_from("<H", bin_body, 18)[0] != 183:
    raise SystemExit("APK keelscaled ELF machine is not AArch64 (183)")
e_phoff = struct.unpack_from("<Q", bin_body, 32)[0]
e_phentsize = struct.unpack_from("<H", bin_body, 54)[0]
e_phnum = struct.unpack_from("<H", bin_body, 56)[0]
if e_phentsize < 4 or e_phoff + e_phentsize * e_phnum > len(bin_body):
    raise SystemExit("APK keelscaled ELF program headers truncated")
for idx in range(e_phnum):
    if struct.unpack_from("<I", bin_body, e_phoff + idx * e_phentsize)[0] == 3:
        raise SystemExit("APK keelscaled is dynamically linked (PT_INTERP present)")

shas = [apk_sha, wanted["usr/local/bin/keelscaled"], wanted["etc/init.d/keelscaled"], wanted["usr/local/sbin/keelscale-switch.sh"]]
for s in shas:
    if not re.fullmatch(r"[0-9a-f]{64}", s):
        raise SystemExit(f"Invalid SHA-256 digest: {s}")

print(f"{pkgver} {arch} {shas[0]} {shas[1]} {shas[2]} {shas[3]}")
PY
}

if [ -n "$APK_FILE" ] && [ "$NEED_ROUTERS" = "0" ]; then
  die "--apk '$APK_FILE' was supplied but no selected procd router node will use it"
fi

if [ "$NO_BUILD" = "0" ]; then
  BUILD_TARGETS=""
  [ "$NEED_X86" = "1" ] && BUILD_TARGETS="$BUILD_TARGETS --target x86_64-unknown-linux-musl"
  [ "$NEED_ARM_BIN" = "1" ] && BUILD_TARGETS="$BUILD_TARGETS --target aarch64-unknown-linux-musl"
  if [ -n "$BUILD_TARGETS" ]; then
    log "Building release static musl keelscaled binaries ($BUILD_TARGETS)..."
    # shellcheck disable=SC2086
    (cd "$REPO_ROOT" && cargo build --release --locked $BUILD_TARGETS -p keelscale --bin keelscaled --features portmapper)
  fi
  FREEBSD_BUILD_TARGETS=""
  [ "$NEED_FREEBSD_X86" = "1" ] && FREEBSD_BUILD_TARGETS="$FREEBSD_BUILD_TARGETS --target x86_64-unknown-freebsd"
  [ "$NEED_FREEBSD_ARM" = "1" ] && FREEBSD_BUILD_TARGETS="$FREEBSD_BUILD_TARGETS --target aarch64-unknown-freebsd"
  if [ -n "$FREEBSD_BUILD_TARGETS" ]; then
    log "Building release FreeBSD keelscaled binaries ($FREEBSD_BUILD_TARGETS)..."
    # shellcheck disable=SC2086
    (cd "$REPO_ROOT" && cargo build --release --locked $FREEBSD_BUILD_TARGETS -p keelscale --bin keelscaled --features portmapper)
  fi
  CTRL_BUILD_TARGETS=""
  [ "$NEED_CTRL_X86" = "1" ] && CTRL_BUILD_TARGETS="$CTRL_BUILD_TARGETS --target x86_64-unknown-linux-musl"
  [ "$NEED_CTRL_ARM" = "1" ] && CTRL_BUILD_TARGETS="$CTRL_BUILD_TARGETS --target aarch64-unknown-linux-musl"
  if [ -n "$CTRL_BUILD_TARGETS" ]; then
    log "Building release static musl keel-control binaries ($CTRL_BUILD_TARGETS)..."
    # shellcheck disable=SC2086
    (cd "$REPO_ROOT" && cargo build --release --locked $CTRL_BUILD_TARGETS -p keel-control --bin keel-control)
  fi
fi

SHA_X86=""
SHA_ARM=""
SHA_FREEBSD_X86=""
SHA_FREEBSD_ARM=""
if [ "$NEED_X86" = "1" ]; then
  validate_binary "$BIN_X86" x86_64 "$MAX_BYTES"
  SHA_X86=$(local_sha256 "$BIN_X86")
fi
if [ "$NEED_ARM_BIN" = "1" ]; then
  validate_binary "$BIN_ARM" aarch64 "$MAX_BYTES"
  SHA_ARM=$(local_sha256 "$BIN_ARM")
fi
if [ "$NEED_FREEBSD_X86" = "1" ]; then
  validate_binary "$BIN_FREEBSD_X86" x86_64 "$MAX_BYTES" freebsd
  SHA_FREEBSD_X86=$(local_sha256 "$BIN_FREEBSD_X86")
fi
if [ "$NEED_FREEBSD_ARM" = "1" ]; then
  validate_binary "$BIN_FREEBSD_ARM" aarch64 "$MAX_BYTES" freebsd
  SHA_FREEBSD_ARM=$(local_sha256 "$BIN_FREEBSD_ARM")
fi

SHA_CTRL_X86=""
SHA_CTRL_ARM=""
SHA_CTRL_HA=""
SHA_CTRL_BACKUP=""
SHA_CTRL_SVC=""
SHA_CTRL_HA_SVC=""
SHA_CTRL_OPENRC=""
SHA_CTRL_HA_OPENRC=""
if [ "$NEED_CTRL_X86" = "1" ]; then
  validate_binary "$BIN_CTRL_X86" x86_64 "$MAX_CTRL_BYTES"
  SHA_CTRL_X86=$(local_sha256 "$BIN_CTRL_X86")
fi
if [ "$NEED_CTRL_ARM" = "1" ]; then
  validate_binary "$BIN_CTRL_ARM" aarch64 "$MAX_CTRL_BYTES"
  SHA_CTRL_ARM=$(local_sha256 "$BIN_CTRL_ARM")
fi
if [ "$NEED_CONTROL_STAGE" = "1" ]; then
  for csf in "$CTRL_HA_SCRIPT" "$CTRL_BACKUP_SCRIPT" "$INIT_CTRL_SVC" "$INIT_CTRL_HA_SVC" "$INIT_CTRL_OPENRC" "$INIT_CTRL_HA_OPENRC"; do
    [ -f "$csf" ] || die "Missing control deployment asset: $csf"
  done
  for csh in "$CTRL_HA_SCRIPT" "$CTRL_BACKUP_SCRIPT" "$INIT_CTRL_OPENRC" "$INIT_CTRL_HA_OPENRC"; do
    sh -n "$csh" || die "Local syntax check failed: $csh"
  done
  SHA_CTRL_HA=$(local_sha256 "$CTRL_HA_SCRIPT")
  SHA_CTRL_BACKUP=$(local_sha256 "$CTRL_BACKUP_SCRIPT")
  SHA_CTRL_SVC=$(local_sha256 "$INIT_CTRL_SVC")
  SHA_CTRL_HA_SVC=$(local_sha256 "$INIT_CTRL_HA_SVC")
  SHA_CTRL_OPENRC=$(local_sha256 "$INIT_CTRL_OPENRC")
  SHA_CTRL_HA_OPENRC=$(local_sha256 "$INIT_CTRL_HA_OPENRC")
fi

for sf in "$INIT_SVC" "$INIT_OPENRC" "$INIT_PROCD" "$SWITCH_SCRIPT"; do
  [ -f "$sf" ] || die "Missing deployment asset: $sf"
done
SHA_SVC=$(local_sha256 "$INIT_SVC")
SHA_OPENRC=$(local_sha256 "$INIT_OPENRC")
SHA_PROCD=$(local_sha256 "$INIT_PROCD")
SHA_SWITCH=$(local_sha256 "$SWITCH_SCRIPT")

# Prepare OpenWrt .apk metadata for procd+apk routers.
PKG_VER=$(awk -F'"' '/^version =/{print $2; exit}' "$REPO_ROOT/Cargo.toml")
[ -n "$PKG_VER" ] || die "Failed to parse version from Cargo.toml"
OW_PKG_VER=$(printf '%s' "$PKG_VER" | sed -E 's/-([A-Za-z]+)\.([0-9]+)/_\1\2/g; s/-/_/g')
ROUTER_APK_PATH=""
ROUTER_APK_PKG="keelscale-${OW_PKG_VER}-r1"
ROUTER_APK_SHA=""
ROUTER_BIN_SHA="$SHA_ARM"
ROUTER_INIT_SHA="$SHA_PROCD"
ROUTER_SW_SHA="$SHA_SWITCH"

parse_apk_meta() {
  local meta="$1"
  set -f
  # shellcheck disable=SC2086
  set -- $meta
  set +f
  [ "$#" -eq 6 ] || die "Unexpected inspect_apk field count: $#"
  case "$1" in
    "${OW_PKG_VER}"-r[0-9]*)
      case "${1#"${OW_PKG_VER}"-r}" in
        ''|*[!0-9]*) die "Invalid APK pkgver '$1' (expected ${OW_PKG_VER}-r<N>)" ;;
      esac
      ;;
    *) die "APK pkgver '$1' does not match repo version ${OW_PKG_VER}-r<N>" ;;
  esac
  ROUTER_APK_PKG="keelscale-${1}"
  ROUTER_APK_SHA="$3"
  [ "$5" = "$SHA_PROCD" ] || die "APK etc/init.d/keelscaled SHA-256 ($5) != repo ($SHA_PROCD)"
  [ "$6" = "$SHA_SWITCH" ] || die "APK usr/local/sbin/keelscale-switch.sh SHA-256 ($6) != repo ($SHA_SWITCH)"
  if [ -n "$SHA_ARM" ]; then
    [ "$4" = "$SHA_ARM" ] || die "APK usr/local/bin/keelscaled SHA-256 ($4) != built binary ($SHA_ARM)"
    ROUTER_BIN_SHA="$SHA_ARM"
  else
    ROUTER_BIN_SHA="$4"
  fi
  ROUTER_INIT_SHA="$SHA_PROCD"
  ROUTER_SW_SHA="$SHA_SWITCH"
}

if [ "$NEED_ROUTERS" = "1" ]; then
  if [ -n "$APK_FILE" ]; then
    apk_meta=$(inspect_apk "$APK_FILE") || die "Failed to validate --apk '$APK_FILE'"
    ROUTER_APK_PATH="$APK_FILE"
    parse_apk_meta "$apk_meta"
    log "Router APK OK (${ROUTER_APK_PKG}): sha256=${ROUTER_APK_SHA} bin=$(printf '%s' "$ROUTER_BIN_SHA" | cut -c1-8)"
  elif [ "$DRY_RUN" = "0" ]; then
    [ -f "$PACKAGE_OPENWRT" ] || die "Missing OpenWrt packager: $PACKAGE_OPENWRT"
    APK_OUT_DIR="$REPO_ROOT/target/openwrt"
    sh "$PACKAGE_OPENWRT" \
      --bin "$BIN_ARM" \
      --arch aarch64_cortex-a53 \
      --version "$OW_PKG_VER" \
      --release 1 \
      --out-dir "$APK_OUT_DIR"
    ROUTER_APK_PATH="$APK_OUT_DIR/keelscale-${OW_PKG_VER}-r1-aarch64_cortex-a53.apk"
    apk_meta=$(inspect_apk "$ROUTER_APK_PATH") || die "Generated router APK failed validation"
    parse_apk_meta "$apk_meta"
    log "Router APK OK (${ROUTER_APK_PKG}): sha256=${ROUTER_APK_SHA}"
  fi
fi

if [ "$DRY_RUN" = "0" ] && [ -n "$SHA_X86" ] && [ -n "$SHA_ARM" ]; then
  cat > "$REPO_ROOT/target/SHA256SUMS.musl" <<EOF
$SHA_X86  x86_64-unknown-linux-musl/release/keelscaled
$SHA_ARM  aarch64-unknown-linux-musl/release/keelscaled
EOF
fi

init_script_meta() {
  # Sets globals: I_SRC I_DST I_MODE I_SHA
  case "$1" in
    systemd)
      I_SRC="$INIT_SVC"
      I_DST="/etc/systemd/system/keelscaled.service"
      I_MODE="0644"
      I_SHA="$SHA_SVC"
      ;;
    openrc)
      I_SRC="$INIT_OPENRC"
      I_DST="/etc/init.d/keelscaled"
      I_MODE="0755"
      I_SHA="$SHA_OPENRC"
      ;;
    procd)
      I_SRC="$INIT_PROCD"
      I_DST="/etc/init.d/keelscaled"
      I_MODE="0755"
      I_SHA="$ROUTER_INIT_SHA"
      ;;
    *)
      die "Unknown init type in init_script_meta: $1"
      ;;
  esac
}

render_node_watchdog_script() {
  _rw_init="$1"
  _rw_apk="$2"
  _rw_init_dst="$3"
  _rw_init_mode="$4"
  _rw_token="$5"
  _rw_want_sha="$6"
  _rw_wd_secs="$7"
  _rw_ttl_secs="$8"

  case "$_rw_init" in systemd|openrc|procd) ;; *) return 1 ;; esac
  case "$_rw_apk" in 0|1) ;; *) return 1 ;; esac
  case "$_rw_init_dst" in /etc/systemd/system/keelscaled.service|/etc/init.d/keelscaled) ;; *) return 1 ;; esac
  case "$_rw_init_mode" in 0644|0755) ;; *) return 1 ;; esac
  validate_rb_token "$_rw_token"
  validate_sha256_hex "$_rw_want_sha" || return 1
  validate_positive_int "KEEL_DEPLOY_NODE_WATCHDOG_SECS" "$_rw_wd_secs"
  validate_positive_int "KEEL_DEPLOY_COMMIT_MARKER_TTL_SECS" "$_rw_ttl_secs"
  _rw_rsnip=$(node_remote_root_snippet) || return 1

  printf '%s\n' '#!/bin/sh'
  printf '%s\n' 'set -u'
  printf '%s\n' 'umask 077'
  # Caught ':' (not SIG_IGN '') keeps watchdog immune to HUP/INT/TERM/PIPE while
  # POSIX execve resets caught signals to SIG_DFL in restarted child daemons.
  printf '%s\n' "trap ':' HUP INT TERM PIPE"
  printf '%s\n' "$_rw_rsnip"
  printf "INIT_SYS='%s'\n" "$_rw_init"
  printf "USE_APK='%s'\n" "$_rw_apk"
  printf "INIT_DST='%s'\n" "$_rw_init_dst"
  printf "INIT_MODE='%s'\n" "$_rw_init_mode"
  printf "RB_TOKEN='%s'\n" "$_rw_token"
  printf "WANT_SHA='%s'\n" "$_rw_want_sha"
  printf "WATCHDOG_SECS='%s'\n" "$_rw_wd_secs"
  printf "COMMIT_TTL_SECS='%s'\n" "$_rw_ttl_secs"
  node_proc_helpers_snippet
  cat <<'EOF_WD'
RB="${R}/var/run/keelscale-rollback"
COMMIT_FILE="${R}/var/run/keelscale-commit-${RB_TOKEN}"
node_init_pr || { echo "MISSING_PROCFS" >&2; exit 1; }

log_wd() {
  printf '[watchdog %s] %s\n' "$(date +%s 2>/dev/null || echo 0)" "$*"
}

wd_now_s() {
  if [ -z "$R" ] && [ -r /proc/uptime ]; then
    cut -d. -f1 /proc/uptime
  else
    date +%s
  fi
}

write_atomic_file() {
  _waf_dst="$1"
  _waf_content="$2"
  _waf_mode="$3"
  [ ! -L "$_waf_dst" ] && [ ! -d "$_waf_dst" ] || return 1
  _waf_dir=$(dirname "$_waf_dst")
  [ -d "$_waf_dir" ] || return 1
  _waf_tmp=$(mktemp "${_waf_dir}/.keelscale-wd.XXXXXX" 2>/dev/null) || return 1
  if printf '%s\n' "$_waf_content" > "$_waf_tmp" && chmod "$_waf_mode" "$_waf_tmp" && [ ! -L "$_waf_dst" ] && [ ! -d "$_waf_dst" ] && mv -f "$_waf_tmp" "$_waf_dst"; then
    return 0
  fi
  rm -f "$_waf_tmp"
  return 1
}

schedule_commit_ttl() {
  _sct_file="$1"
  _sct_ttl="$2"
  (
    trap ':' HUP INT TERM
    cd /
    exec </dev/null >/dev/null 2>&1
    _sct_now=$(wd_now_s)
    _sct_end=$(( _sct_now + _sct_ttl ))
    _sct_iter=0
    _sct_max=$((_sct_ttl + 10))
    while [ "$_sct_now" -lt "$_sct_end" ] && [ "$_sct_iter" -lt "$_sct_max" ]; do
      _sct_rem=$(( _sct_end - _sct_now ))
      if [ "$_sct_rem" -gt "$_sct_ttl" ]; then
        _sct_rem="$_sct_ttl"
      fi
      sleep "$_sct_rem"
      _sct_iter=$((_sct_iter + 1))
      _sct_now=$(wd_now_s)
    done
    if [ -f "$_sct_file" ] && [ ! -L "$_sct_file" ]; then
      rm -f "$_sct_file"
    fi
  ) &
}

procd_init_cmd() {
  _pic_svc="$1"
  _pic_op="$2"
  _pic_script="${R}/etc/init.d/${_pic_svc}"
  [ -f "$_pic_script" ] || return 1
  if [ -n "$R" ] && [ -x "${R}/etc/rc.common" ]; then
    "${R}/etc/rc.common" "$_pic_script" "$_pic_op"
  else
    "$_pic_script" "$_pic_op"
  fi
}

keel_svc_cmd() {
  _ksc_op="$1"
  case "$INIT_SYS" in
    systemd)
      case "$_ksc_op" in
        restart) systemctl restart keelscaled ;;
        stop) systemctl stop keelscaled ;;
        enable) systemctl enable keelscaled ;;
        disable) systemctl disable keelscaled ;;
        reload) systemctl daemon-reload ;;
        *) return 1 ;;
      esac
      ;;
    openrc)
      case "$_ksc_op" in
        restart) rc-service keelscaled restart ;;
        stop) rc-service keelscaled stop ;;
        enable) rc-update add keelscaled default ;;
        disable) rc-update del keelscaled default ;;
        reload) true ;;
        *) return 1 ;;
      esac
      ;;
    procd)
      case "$_ksc_op" in
        restart|stop|enable|disable) procd_init_cmd keelscaled "$_ksc_op" ;;
        reload) true ;;
        *) return 1 ;;
      esac
      ;;
    *) return 1 ;;
  esac
}

ts_svc_cmd() {
  _tsc_op="$1"
  case "$INIT_SYS" in
    systemd)
      case "$_tsc_op" in
        enable) systemctl enable tailscaled.service ;;
        disable) systemctl disable tailscaled.service ;;
        start) systemctl start tailscaled.service ;;
        stop) systemctl stop tailscaled.service ;;
        *) return 1 ;;
      esac
      ;;
    openrc)
      case "$_tsc_op" in
        enable) rc-update add tailscale default ;;
        disable) rc-update del tailscale default ;;
        start) rc-service tailscale start ;;
        stop) rc-service tailscale stop ;;
        *) return 1 ;;
      esac
      ;;
    procd)
      [ -x "${R}/etc/init.d/tailscale" ] || return 0
      procd_init_cmd tailscale "$_tsc_op"
      ;;
    *) return 1 ;;
  esac
}

keel_status_running() {
  if [ -z "$R" ]; then
    _ks_out=$(/usr/local/bin/keel status --json 2>/dev/null) || return 1
  elif [ -x "${R}/usr/local/bin/keel.mock" ]; then
    _ks_out=$("${R}/usr/local/bin/keel.mock" status --json 2>/dev/null) || return 1
  else
    _ks_out=$("${R}/usr/local/bin/keel" status --json 2>/dev/null) || return 1
  fi
  printf '%s\n' "$_ks_out" | grep -Eq '"backend_state"[[:space:]]*:[[:space:]]*"Running"'
}

host_keel_alive() {
  _hka_pids=$(node_list_host_keel_pids 2>/dev/null || true)
  [ -n "$_hka_pids" ]
}

kill_host_keel_pids() {
  _khk_pids=$(node_list_host_keel_pids 2>/dev/null || true)
  for _khk_p in $_khk_pids; do
    if node_is_host_keel_pid "$_khk_p"; then
      log_wd "sending SIGKILL to verified host keelscaled pid=${_khk_p}"
      kill -9 "$_khk_p" 2>/dev/null || true
    fi
  done
}

bin_sha_matches() {
  _bsm_bin="${R}/usr/local/bin/keelscaled"
  [ -f "$_bsm_bin" ] && [ ! -L "$_bsm_bin" ] || return 1
  _bsm_sha=$(sha256sum "$_bsm_bin" 2>/dev/null | cut -d' ' -f1 || true)
  [ "$_bsm_sha" = "$WANT_SHA" ]
}

verify_rb_owner() {
  [ -d "$RB" ] && [ ! -L "$RB" ] || return 1
  [ -f "${RB}/owner" ] && [ ! -L "${RB}/owner" ] || return 1
  _vro_own=$(cat "${RB}/owner" 2>/dev/null || true)
  [ "$_vro_own" = "$RB_TOKEN" ]
}

restore_file_atomic() {
  _rfa_src="$1"
  _rfa_abs="$2"
  _rfa_dst="$3"
  _rfa_mode="$4"
  if [ -f "$_rfa_abs" ] && [ ! -L "$_rfa_abs" ]; then
    rm -f "$_rfa_dst" || return 1
    if [ -e "$_rfa_dst" ] || [ -L "$_rfa_dst" ]; then return 1; fi
    return 0
  fi
  if [ -f "$_rfa_src" ] && [ ! -L "$_rfa_src" ] && [ ! -L "$_rfa_dst" ] && [ ! -d "$_rfa_dst" ]; then
    _rfa_dir=$(dirname "$_rfa_dst")
    mkdir -p "$_rfa_dir" || return 1
    _rfa_tmp=$(mktemp "${_rfa_dir}/.keelscale-rb.XXXXXX" 2>/dev/null) || return 1
    if cp -fp "$_rfa_src" "$_rfa_tmp" && chmod "$_rfa_mode" "$_rfa_tmp" && [ ! -L "$_rfa_dst" ] && [ ! -d "$_rfa_dst" ] && mv -f "$_rfa_tmp" "$_rfa_dst"; then
      return 0
    fi
    rm -f "$_rfa_tmp"
    return 1
  fi
  return 1
}

read_bool_marker() {
  _rbm_f="$1"
  [ -f "$_rbm_f" ] && [ ! -L "$_rbm_f" ] || return 1
  _rbm_v=$(cat "$_rbm_f" 2>/dev/null || true)
  case "$_rbm_v" in
    0|1) printf '%s\n' "$_rbm_v"; return 0 ;;
    *) return 1 ;;
  esac
}

finish_rollback_failure() {
  _frf_reason="$1"
  log_wd "ROLLED_BACK_FAILED ${_frf_reason}; preserving ${RB}"
  rmdir "${RB}/action.lock" 2>/dev/null || true
  write_atomic_file "$COMMIT_FILE" "ROLLED_BACK_FAILED ${_frf_reason}" 0600 || true
  if [ -f "$COMMIT_FILE" ] && [ ! -L "$COMMIT_FILE" ]; then
    schedule_commit_ttl "$COMMIT_FILE" "$COMMIT_TTL_SECS"
  fi
  exit 1
}

do_local_rollback() {
  _dlr_reason="${1:-timeout_not_running}"
  if ! verify_rb_owner; then
    log_wd "ROLLBACK_NOT_OWNED: refusing to touch ${RB}"
    exit 1
  fi
  if [ ! -f "${RB}/applied" ] || [ -L "${RB}/applied" ]; then
    rm -f "${R}/usr/local/bin/keelscaled.prev"
    rm -rf "$RB"
    if [ -e "$RB" ] || [ -L "$RB" ]; then
      finish_rollback_failure "rb_cleanup_failed"
    fi
    write_atomic_file "$COMMIT_FILE" "ROLLED_BACK_LOCAL not_applied" 0600 || true
    if [ -f "$COMMIT_FILE" ] && [ ! -L "$COMMIT_FILE" ]; then
      schedule_commit_ttl "$COMMIT_FILE" "$COMMIT_TTL_SECS"
    fi
    exit 0
  fi

  log_wd "starting autonomous local rollback (reason=${_dlr_reason}, use_apk=${USE_APK})"
  keel_svc_cmd stop >/dev/null 2>&1 || true
  # Wait >= 15 full 1s sleeps (strictly exceeding OpenWrt procd term_timeout 10).
  _stop_deadline=$(( $(wd_now_s) + 15 ))
  _stop_i=0
  while :; do
    if ! host_keel_alive; then break; fi
    if [ "$_stop_i" -ge 15 ] && [ "$(wd_now_s)" -ge "$_stop_deadline" ]; then
      break
    fi
    sleep 1
    _stop_i=$((_stop_i + 1))
    [ "$_stop_i" -lt 60 ] || break
  done
  if host_keel_alive; then
    log_wd "WARN: keelscaled still alive after 15s stop wait; invoking SIGKILL fallback"
    kill_host_keel_pids
    _kill_deadline=$(( $(wd_now_s) + 3 ))
    _kill_i=0
    while :; do
      if ! host_keel_alive; then break; fi
      if [ "$_kill_i" -ge 3 ] && [ "$(wd_now_s)" -ge "$_kill_deadline" ]; then
        break
      fi
      sleep 1
      _kill_i=$((_kill_i + 1))
      [ "$_kill_i" -lt 15 ] || break
    done
  fi
  if host_keel_alive; then
    finish_rollback_failure "stop_failed"
  fi

  RESTORE_OK=1
  RB_FAIL_REASON="restore_failed"
  RB_DB_INCOMPLETE=0
  HAVE_BIN=1

  if [ "$USE_APK" = "1" ]; then
    procd_init_cmd keelscaled disable >/dev/null 2>&1 || true
    if [ -f "${RB}/apk.absent" ] && [ ! -L "${RB}/apk.absent" ]; then
      if apk info -e keelscale >/dev/null 2>&1; then
        apk del --no-network --no-scripts keelscale >/dev/null 2>&1 || true
      fi
      if apk info -e keelscale >/dev/null 2>&1; then
        finish_rollback_failure "apk_del_failed"
      fi
    elif [ -f "${RB}/apk.present" ] && [ ! -L "${RB}/apk.present" ]; then
      RB_DB_INCOMPLETE=1
      log_wd "WARN: APK_ROLLBACK_DB_INCOMPLETE; restoring backed-up files locally (reinstall known-good .apk to reconcile apk db)"
    else
      finish_rollback_failure "apk_manifest_missing"
    fi

    mkdir -p "${R}/usr/local/bin" "${R}/usr/local/sbin" "${R}/etc/init.d" "${R}/usr/bin" || {
      RESTORE_OK=0
      RB_FAIL_REASON="mkdir_failed"
    }
    if [ "$RESTORE_OK" = "1" ]; then
      if [ -f "${RB}/keelscaled.absent" ] && [ ! -L "${RB}/keelscaled.absent" ]; then
        HAVE_BIN=0
        rm -f "${R}/usr/local/bin/keelscaled" "${R}/usr/local/bin/keel" "${R}/usr/bin/keel" || RESTORE_OK=0
      elif restore_file_atomic "${RB}/keelscaled" "${RB}/keelscaled.absent" "${R}/usr/local/bin/keelscaled" 0755; then
        if [ ! -d "${R}/usr/local/bin/keel" ]; then
          ln -sf keelscaled "${R}/usr/local/bin/keel" || RESTORE_OK=0
        else
          RESTORE_OK=0
        fi
        if [ -L "${R}/usr/bin/keel" ]; then
          rm -f "${R}/usr/bin/keel"
        fi
        if [ ! -e "${R}/usr/bin/keel" ] && [ ! -L "${R}/usr/bin/keel" ]; then
          ln -s ../local/bin/keelscaled "${R}/usr/bin/keel" || RESTORE_OK=0
        fi
      else
        RESTORE_OK=0
        RB_FAIL_REASON="bin_restore_failed"
      fi
    fi
    if [ "$RESTORE_OK" = "1" ]; then
      restore_file_atomic "${RB}/init" "${RB}/init.absent" "${R}/etc/init.d/keelscaled" 0755 || {
        RESTORE_OK=0
        RB_FAIL_REASON="init_restore_failed"
      }
    fi
    if [ "$RESTORE_OK" = "1" ]; then
      restore_file_atomic "${RB}/switch" "${RB}/switch.absent" "${R}/usr/local/sbin/keelscale-switch.sh" 0755 || {
        RESTORE_OK=0
        RB_FAIL_REASON="switch_restore_failed"
      }
    fi
  else
    if [ -f "${RB}/bin.absent" ] && [ ! -L "${RB}/bin.absent" ]; then
      HAVE_BIN=0
      rm -f "${R}/usr/local/bin/keelscaled" "${R}/usr/local/bin/keel" "${R}/usr/local/bin/keelscaled.prev" || RESTORE_OK=0
      if [ "$INIT_SYS" = "procd" ]; then
        rm -f "${R}/usr/bin/keel" || RESTORE_OK=0
      fi
    elif [ -f "${R}/usr/local/bin/keelscaled.prev" ] && [ ! -L "${R}/usr/local/bin/keelscaled.prev" ] && [ ! -L "${R}/usr/local/bin/keelscaled" ] && [ ! -d "${R}/usr/local/bin/keelscaled" ]; then
      mv -f "${R}/usr/local/bin/keelscaled.prev" "${R}/usr/local/bin/keelscaled" || {
        RESTORE_OK=0
        RB_FAIL_REASON="bin_restore_failed"
      }
      if [ "$RESTORE_OK" = "1" ]; then
        if [ -d "${R}/usr/local/bin/keel" ]; then
          RESTORE_OK=0
          RB_FAIL_REASON="keel_symlink_failed"
        else
          ln -sf keelscaled "${R}/usr/local/bin/keel" || RESTORE_OK=0
        fi
      fi
    else
      RESTORE_OK=0
      RB_FAIL_REASON="bin_backup_missing"
    fi
    if [ "$RESTORE_OK" = "1" ]; then
      restore_file_atomic "${RB}/init" "${RB}/init.absent" "${R}${INIT_DST}" "$INIT_MODE" || {
        RESTORE_OK=0
        RB_FAIL_REASON="init_restore_failed"
      }
    fi
    if [ "$RESTORE_OK" = "1" ]; then
      restore_file_atomic "${RB}/switch" "${RB}/switch.absent" "${R}/usr/local/sbin/keelscale-switch.sh" 0755 || {
        RESTORE_OK=0
        RB_FAIL_REASON="switch_restore_failed"
      }
    fi
    if [ "$RESTORE_OK" = "1" ]; then
      if [ -f "${RB}/sysupgrade.conf" ] && [ ! -L "${RB}/sysupgrade.conf" ] && [ ! -L "${R}/etc/sysupgrade.conf" ]; then
        restore_file_atomic "${RB}/sysupgrade.conf" "${RB}/sysupgrade.conf.absent" "${R}/etc/sysupgrade.conf" 0644 || {
          RESTORE_OK=0
          RB_FAIL_REASON="sysupgrade_restore_failed"
        }
      elif [ -f "${RB}/sysupgrade.conf.absent" ] && [ ! -L "${RB}/sysupgrade.conf.absent" ]; then
        rm -f "${R}/etc/sysupgrade.conf" || RESTORE_OK=0
      fi
    fi
    if [ "$RESTORE_OK" = "1" ]; then
      keel_svc_cmd reload >/dev/null 2>&1 || {
        RESTORE_OK=0
        RB_FAIL_REASON="reload_failed"
      }
    fi
  fi

  SVC_EN=0; SVC_RUN=0; TS_EN=0; TS_RUN=0
  if [ "$RESTORE_OK" = "1" ]; then
    SVC_EN=$(read_bool_marker "${RB}/svc.enabled") || { RESTORE_OK=0; RB_FAIL_REASON="state_marker_invalid"; }
    SVC_RUN=$(read_bool_marker "${RB}/svc.running") || { RESTORE_OK=0; RB_FAIL_REASON="state_marker_invalid"; }
    TS_EN=$(read_bool_marker "${RB}/ts.enabled") || { RESTORE_OK=0; RB_FAIL_REASON="state_marker_invalid"; }
    TS_RUN=$(read_bool_marker "${RB}/ts.running") || { RESTORE_OK=0; RB_FAIL_REASON="state_marker_invalid"; }
  fi

  if [ "$RESTORE_OK" = "1" ]; then
    if [ "$SVC_EN" = "1" ]; then
      keel_svc_cmd enable >/dev/null 2>&1 || { RESTORE_OK=0; RB_FAIL_REASON="svc_enable_failed"; }
    else
      keel_svc_cmd disable >/dev/null 2>&1 || true
    fi
    if [ "$TS_EN" = "1" ]; then
      ts_svc_cmd enable >/dev/null 2>&1 || true
    else
      ts_svc_cmd disable >/dev/null 2>&1 || true
    fi
    if [ "$TS_RUN" = "1" ]; then
      ts_svc_cmd start >/dev/null 2>&1 || true
    else
      ts_svc_cmd stop >/dev/null 2>&1 || true
    fi
  fi

  if [ "$RESTORE_OK" = "1" ]; then
    if [ "$HAVE_BIN" = "1" ] && [ "$SVC_RUN" = "1" ]; then
      if ! keel_svc_cmd restart >/dev/null 2>&1; then
        RESTORE_OK=0
        RB_FAIL_REASON="restart_failed"
      else
        _rb_deadline=$(( $(wd_now_s) + 20 ))
        _rb_i=0
        _rb_up=0
        while :; do
          if host_keel_alive && keel_status_running; then
            _rb_up=1
            break
          fi
          if [ "$(wd_now_s)" -ge "$_rb_deadline" ] || [ "$_rb_i" -ge 80 ]; then
            break
          fi
          sleep 1
          _rb_i=$((_rb_i + 1))
        done
        if [ "$_rb_up" != "1" ]; then
          RESTORE_OK=0
          RB_FAIL_REASON="restore_not_running"
        fi
      fi
    else
      keel_svc_cmd stop >/dev/null 2>&1 || true
      if host_keel_alive; then
        RESTORE_OK=0
        RB_FAIL_REASON="stop_failed"
      fi
    fi
  fi

  if [ "$RESTORE_OK" != "1" ]; then
    finish_rollback_failure "$RB_FAIL_REASON"
  fi

  _final_reason="$_dlr_reason"
  if [ "$RB_DB_INCOMPLETE" = "1" ]; then
    _final_reason="${_dlr_reason}_db_incomplete"
  fi
  rm -f "${R}/usr/local/bin/keelscaled.prev"
  # Single rename(2) atomically clears $RB before publishing ROLLED_BACK_LOCAL
  # so any controller observing ROLLED_BACK_LOCAL is guaranteed immediate retry works.
  RB_GC="${R}/var/run/.keelscale-rb-gc-${RB_TOKEN}"
  if [ -e "$RB_GC" ] || [ -L "$RB_GC" ] || ! mv "$RB" "$RB_GC"; then
    finish_rollback_failure "rb_cleanup_failed"
  fi
  if ! write_atomic_file "$COMMIT_FILE" "ROLLED_BACK_LOCAL ${_final_reason}" 0600; then
    rm -rf "$RB_GC"
    log_wd "COMMIT_MARKER_WRITE_FAILED after successful local restore and cleanup"
    exit 1
  fi
  rm -rf "$RB_GC"
  schedule_commit_ttl "$COMMIT_FILE" "$COMMIT_TTL_SECS"
  log_wd "ROLLED_BACK_LOCAL ${_final_reason}"
  exit 0
}

OLD_PIDS=""
if [ -f "${RB}/old_pids" ] && [ ! -L "${RB}/old_pids" ]; then
  _op_raw=$(tr '\n' ' ' 2>/dev/null < "${RB}/old_pids" || true)
  for _op_tok in $_op_raw; do
    case "$_op_tok" in
      ""|0*|*[!0-9]*) ;;
      *) OLD_PIDS="${OLD_PIDS:+$OLD_PIDS }$_op_tok" ;;
    esac
  done
elif [ -f "${RB}/old_pid" ] && [ ! -L "${RB}/old_pid" ]; then
  _op_raw=$(cat "${RB}/old_pid" 2>/dev/null || true)
  case "$_op_raw" in
    ""|0*|*[!0-9]*) ;;
    *) OLD_PIDS="$_op_raw" ;;
  esac
fi

if [ "${1:-}" = "--rollback-now" ]; then
  if ! verify_rb_owner; then
    log_wd "ROLLBACK_NOT_OWNED for --rollback-now"
    exit 75
  fi
  if ! mkdir "${RB}/action.lock" 2>/dev/null; then
    echo "ACTION_LOCK_HELD" >&2
    exit 78
  fi
  : > "${RB}/abort"
  _rl_i=0
  while [ -d "${RB}/restart.lock" ] && [ "$_rl_i" -lt 15 ]; do
    sleep 1
    _rl_i=$((_rl_i + 1))
  done
  if [ -d "${RB}/restart.lock" ]; then
    rmdir "${RB}/action.lock" 2>/dev/null || true
    echo "ACTION_LOCK_HELD" >&2
    exit 78
  fi
  do_local_rollback "phase1_abort"
fi

if ! verify_rb_owner; then
  log_wd "ROLLBACK_NOT_OWNED at watchdog start"
  exit 1
fi
if [ -d "${RB}/action.lock" ] || [ -e "${RB}/abort" ] || [ -L "${RB}/abort" ]; then
  log_wd "abort/action.lock set before watchdog.pid; exiting"
  exit 0
fi

if ! write_atomic_file "${RB}/watchdog.pid" "$$" 0600; then
  log_wd "FAILED to write watchdog.pid"
  exit 1
fi

# Give Phase 1 a brief chance to print WATCHDOG_ARMED and close SSH cleanly before restart.
_go_deadline=$(( $(wd_now_s) + 5 ))
_go_i=0
while [ "$_go_i" -lt 20 ]; do
  if [ -d "${RB}/action.lock" ] || [ -e "${RB}/abort" ] || [ -L "${RB}/abort" ]; then
    log_wd "abort/action.lock set during go wait; exiting"
    exit 0
  fi
  if [ -f "${RB}/go" ] && [ ! -L "${RB}/go" ]; then
    break
  fi
  [ "$(wd_now_s)" -lt "$_go_deadline" ] || break
  sleep 1
  _go_i=$((_go_i + 1))
done

if ! mkdir "${RB}/restart.lock" 2>/dev/null; then
  log_wd "restart.lock already held; exiting"
  exit 0
fi
if [ -d "${RB}/action.lock" ] || [ -e "${RB}/abort" ] || [ -L "${RB}/abort" ]; then
  rmdir "${RB}/restart.lock" 2>/dev/null || true
  log_wd "abort/action.lock set before restart; exiting without restarting"
  exit 0
fi
START_S=$(wd_now_s)
log_wd "restarting keelscaled (old_pids=${OLD_PIDS:-none}, watchdog_secs=${WATCHDOG_SECS})"
keel_svc_cmd restart >/dev/null 2>&1 || log_wd "WARN: restart command returned non-zero; continuing health watch"
rmdir "${RB}/restart.lock" 2>/dev/null || true

CONSEC=0
PREV_OK_PID=""
ITER=0
MAX_ITER=$((WATCHDOG_SECS * 4 + 20))
while :; do
  _tick_ok=0
  _new_pid=""
  if bin_sha_matches && ! node_old_pids_alive "$OLD_PIDS"; then
    _new_pid=$(node_find_new_keel_pid "$OLD_PIDS" "$WANT_SHA" 2>/dev/null || true)
    if [ -n "$_new_pid" ] && keel_status_running; then
      _tick_ok=1
    fi
  fi

  if [ "$_tick_ok" = "1" ]; then
    if [ "$CONSEC" -ge 1 ] && [ "$_new_pid" = "$PREV_OK_PID" ]; then
      if ! mkdir "${RB}/action.lock" 2>/dev/null; then
        log_wd "action.lock already held; deferring to concurrent rollback"
        exit 0
      fi
      _elapsed=$(( $(wd_now_s) - START_S ))
      if ! verify_rb_owner; then
        rmdir "${RB}/action.lock" 2>/dev/null || true
        log_wd "ROLLBACK_NOT_OWNED before commit; aborting"
        exit 1
      fi
      rm -f "${R}/usr/local/bin/keelscaled.prev"
      if ! write_atomic_file "$COMMIT_FILE" "COMMITTED_OK ${_elapsed} ${_new_pid}" 0600; then
        rmdir "${RB}/action.lock" 2>/dev/null || true
        log_wd "COMMIT_MARKER_WRITE_FAILED; preserving ${RB}"
        exit 1
      fi
      # Keep $RB/owner intact until single rename(2) removes $RB atomically.
      RB_GC="${R}/var/run/.keelscale-rb-gc-${RB_TOKEN}"
      if [ ! -e "$RB_GC" ] && [ ! -L "$RB_GC" ] && mv "$RB" "$RB_GC"; then
        rm -rf "$RB_GC"
      else
        rm -rf "$RB"
      fi
      schedule_commit_ttl "$COMMIT_FILE" "$COMMIT_TTL_SECS"
      log_wd "COMMITTED_OK elapsed=${_elapsed}s new_pid=${_new_pid}"
      exit 0
    fi
    CONSEC=1
    PREV_OK_PID="$_new_pid"
    log_wd "health tick 1/2 ok new_pid=${_new_pid}"
  else
    if [ "$CONSEC" -gt 0 ]; then
      log_wd "health tick reset after transient Running (prev_pid=${PREV_OK_PID})"
    fi
    CONSEC=0
    PREV_OK_PID=""
  fi

  _elapsed=$(( $(wd_now_s) - START_S ))
  if [ "$_elapsed" -ge "$WATCHDOG_SECS" ] || [ "$ITER" -ge "$MAX_ITER" ]; then
    break
  fi
  ITER=$((ITER + 1))
  sleep 1
done

if ! mkdir "${RB}/action.lock" 2>/dev/null; then
  log_wd "action.lock already held at expiry; deferring to concurrent rollback"
  exit 0
fi
log_wd "watchdog expired after ${WATCHDOG_SECS}s without 2 consecutive Running checks"
do_local_rollback "timeout_not_running"
EOF_WD
}

wait_for_node_watchdog_commit() {
  _wnwc_node="$1"
  _wnwc_sudo="$2"
  _wnwc_token="$3"
  _wnwc_want_sha="$4"
  _wnwc_timeout="$5"
  _wnwc_old_pids_raw="${6:-}"

  validate_rb_token "$_wnwc_token"
  validate_sha256_hex "$_wnwc_want_sha" || die "Invalid want_sha in wait_for_node_watchdog_commit: '$_wnwc_want_sha'"
  validate_positive_int "KEEL_DEPLOY_RECONNECT_TIMEOUT_SECS" "$_wnwc_timeout"
  _wnwc_old_pids=""
  _wnwc_old_ifs="$IFS"
  IFS=", "
  # shellcheck disable=SC2086
  for _wnwc_op in $_wnwc_old_pids_raw; do
    case "$_wnwc_op" in
      ""|0*|*[!0-9]*) ;;
      *) _wnwc_old_pids="${_wnwc_old_pids:+$_wnwc_old_pids }$_wnwc_op" ;;
    esac
  done
  IFS="$_wnwc_old_ifs"
  _wnwc_rsnip=$(node_remote_root_snippet) || die "Invalid KEEL_DEPLOY_NODE_TEST_ROOT"
  _wnwc_psnip=$(node_proc_helpers_snippet)

  _wnwc_now=$(date +%s)
  _wnwc_deadline=$((_wnwc_now + _wnwc_timeout))
  _wnwc_max_iter=$((_wnwc_timeout * 2 + 4))
  _wnwc_iter=0

  while :; do
    if [ "${INTERRUPTED:-0}" != "0" ]; then
      warn "[$_wnwc_node] interrupted while polling watchdog (remote watchdog remains armed autonomously)"
      return "$INTERRUPTED"
    fi
    _wnwc_rc=0
    _wnwc_out=$(
      SSH_OPTS="$RECONNECT_SSH_OPTS"
      run_node_root_cmd "$_wnwc_node" "$_wnwc_sudo" "
        $_wnwc_rsnip
        $_wnwc_psnip
        RB=\"\$R/var/run/keelscale-rollback\"
        CF=\"\$R/var/run/keelscale-commit-$_wnwc_token\"
        if ! node_init_pr; then
          echo \"PROBE_NO_PROCFS\"
          exit 0
        fi
        keel_running() {
          if [ -z \"\$R\" ]; then
            _kr_out=\$(/usr/local/bin/keel status --json 2>/dev/null) || return 1
          elif [ -x \"\$R/usr/local/bin/keel.mock\" ]; then
            _kr_out=\$(\"\$R/usr/local/bin/keel.mock\" status --json 2>/dev/null) || return 1
          else
            _kr_out=\$(\"\$R/usr/local/bin/keel\" status --json 2>/dev/null) || return 1
          fi
          printf \"%s\\n\" \"\$_kr_out\" | grep -Eq \"\\\"backend_state\\\"[[:space:]]*:[[:space:]]*\\\"Running\\\"\"
        }
        check_commit_file() {
          if [ -L \"\$CF\" ]; then
            echo \"COMMIT_MARKER_INVALID symlink\"
            return 0
          fi
          [ -f \"\$CF\" ] || return 1
          _cl=\"\"
          IFS= read -r _cl < \"\$CF\" 2>/dev/null || true
          set -f
          # shellcheck disable=SC2086
          set -- \$_cl
          set +f
          case \"\${1:-}\" in
            COMMITTED_OK)
              _el=\"\${2:-0}\"
              _np=\"\${3:-}\"
              case \"\$_np\" in \"\"|0*|*[!0-9]*) echo \"COMMIT_MARKER_INVALID bad_pid\"; return 0 ;; esac
              if [ -e \"\$RB\" ] || [ -L \"\$RB\" ]; then
                if [ -d \"\$RB\" ] && [ ! -L \"\$RB\" ] && [ -f \"\$RB/owner\" ] && [ ! -L \"\$RB/owner\" ] && [ \"\$(cat \"\$RB/owner\" 2>/dev/null || true)\" = \"$_wnwc_token\" ] && [ -f \"\$RB/watchdog.pid\" ] && [ ! -L \"\$RB/watchdog.pid\" ]; then
                  _rwp=\$(cat \"\$RB/watchdog.pid\" 2>/dev/null || true)
                  if node_pid_alive_nz \"\$_rwp\"; then
                    echo \"COMMIT_NOT_READY rollback_cleanup_in_progress\"
                    return 0
                  fi
                fi
                if [ ! -e \"\$RB\" ] && [ ! -L \"\$RB\" ]; then
                  echo \"COMMIT_NOT_READY rollback_cleanup_completed\"
                  return 0
                fi
                echo \"COMMIT_MISMATCH rollback_still_exists\"
                return 0
              fi
              if [ ! -f \"\$R/usr/local/bin/keelscaled\" ] || [ -L \"\$R/usr/local/bin/keelscaled\" ]; then
                echo \"COMMIT_MISMATCH missing_binary\"
                return 0
              fi
              _cs=\$(sha256sum \"\$R/usr/local/bin/keelscaled\" 2>/dev/null | cut -d\" \" -f1 || true)
              if [ \"\$_cs\" != \"$_wnwc_want_sha\" ]; then
                echo \"COMMIT_MISMATCH sha_mismatch\"
                return 0
              fi
              case \" $_wnwc_old_pids \" in
                *\" \$_np \"*)
                  echo \"COMMIT_MISMATCH old_pid_reused\"
                  return 0
                  ;;
              esac
              if node_old_pids_alive \"$_wnwc_old_pids\"; then
                echo \"COMMIT_MISMATCH live_old_pid\"
                return 0
              fi
              _cp=\$(node_find_new_keel_pid \"$_wnwc_old_pids\" \"$_wnwc_want_sha\" || true)
              if [ -z \"\$_cp\" ]; then
                echo \"COMMIT_NOT_READY no_live_pid\"
                return 0
              fi
              if ! keel_running; then
                echo \"COMMIT_NOT_READY not_running\"
                return 0
              fi
              rm -f \"\$CF\"
              echo \"COMMIT_VERIFIED \$_el \$_cp\"
              return 0
              ;;
            ROLLED_BACK_LOCAL)
              _rsn=\"\${2:-unknown}\"
              rm -f \"\$CF\"
              echo \"ROLLED_BACK_LOCAL \$_rsn\"
              return 0
              ;;
            ROLLED_BACK_FAILED)
              _rsn=\"\${2:-unknown}\"
              rm -f \"\$CF\"
              echo \"ROLLED_BACK_FAILED \$_rsn\"
              return 0
              ;;
            *)
              echo \"COMMIT_MARKER_INVALID unexpected_status\"
              return 0
              ;;
          esac
        }
        if check_commit_file; then
          exit 0
        fi
        if [ -L \"\$RB\" ]; then
          echo \"FOREIGN_ROLLBACK symlink\"
          exit 0
        fi
        if [ -d \"\$RB\" ]; then
          _own=\"\"
          if [ -f \"\$RB/owner\" ] && [ ! -L \"\$RB/owner\" ]; then
            _own=\$(cat \"\$RB/owner\" 2>/dev/null || true)
          fi
          if [ \"\$_own\" != \"$_wnwc_token\" ]; then
            if [ ! -e \"\$RB\" ] && [ ! -L \"\$RB\" ]; then
              if check_commit_file; then
                exit 0
              fi
              echo \"COMMIT_NOT_READY rollback_cleanup_completed\"
              exit 0
            fi
            echo \"FOREIGN_ROLLBACK owner_mismatch\"
            exit 0
          fi
          if [ -f \"\$RB/watchdog.pid\" ] && [ ! -L \"\$RB/watchdog.pid\" ]; then
            _wp=\$(cat \"\$RB/watchdog.pid\" 2>/dev/null || true)
            if node_pid_alive_nz \"\$_wp\"; then
              echo \"WATCHDOG_RUNNING \$_wp\"
              exit 0
            fi
            if check_commit_file; then
              exit 0
            fi
            echo \"WATCHDOG_DIED\"
            exit 0
          fi
          if [ -f \"\$RB/phase1.pid\" ] && [ ! -L \"\$RB/phase1.pid\" ]; then
            _p1=\$(cat \"\$RB/phase1.pid\" 2>/dev/null || true)
            if node_pid_alive_nz \"\$_p1\"; then
              echo \"COMMIT_NOT_READY phase1_still_running\"
              exit 0
            fi
          fi
          if [ -f \"\$RB/watchdog.pid\" ] && [ ! -L \"\$RB/watchdog.pid\" ]; then
            _wp=\$(cat \"\$RB/watchdog.pid\" 2>/dev/null || true)
            if node_pid_alive_nz \"\$_wp\"; then
              echo \"WATCHDOG_RUNNING \$_wp\"
              exit 0
            fi
          fi
          if check_commit_file; then
            exit 0
          fi
          echo \"PHASE1_ABORTED_NO_WATCHDOG\"
          exit 0
        fi
        # Brief re-check handles the window right after rm -rf RB before ROLLED_BACK_LOCAL rename.
        sleep 1
        if check_commit_file; then
          exit 0
        fi
        echo \"NOT_ARMED\"
        exit 0
      "
    ) || _wnwc_rc=$?

    if [ "$_wnwc_rc" -eq 0 ]; then
      _wnwc_line=$(printf '%s\n' "$_wnwc_out" | tail -n 1)
      case "$_wnwc_line" in
        COMMIT_VERIFIED\ *)
          return 0
          ;;
        ROLLED_BACK_LOCAL\ *)
          _wnwc_rsn="${_wnwc_line#ROLLED_BACK_LOCAL }"
          warn "[$_wnwc_node] remote watchdog autonomously rolled back locally: ROLLED_BACK_LOCAL ${_wnwc_rsn}"
          case "$_wnwc_rsn" in
            *db_incomplete*)
              warn "[$_wnwc_node] apk rollback restored files from backup; reinstall a known-good .apk to reconcile apk db"
              ;;
          esac
          return 1
          ;;
        ROLLED_BACK_FAILED\ *)
          _wnwc_rsn="${_wnwc_line#ROLLED_BACK_FAILED }"
          warn "[$_wnwc_node] remote watchdog local rollback FAILED: ROLLED_BACK_FAILED ${_wnwc_rsn} (/var/run/keelscale-rollback preserved; manual recovery required)"
          return 1
          ;;
        FOREIGN_ROLLBACK\ *)
          warn "[$_wnwc_node] foreign rollback detected at /var/run/keelscale-rollback (${_wnwc_line#FOREIGN_ROLLBACK })"
          return 75
          ;;
        COMMIT_MISMATCH\ *|COMMIT_MARKER_INVALID\ *|PROBE_NO_PROCFS)
          warn "[$_wnwc_node] post-upgrade verification failed closed: ${_wnwc_line}"
          return 1
          ;;
        PHASE1_ABORTED_NO_WATCHDOG|WATCHDOG_DIED)
          warn "[$_wnwc_node] ${_wnwc_line}; attempting controlled fallback cleanup/rollback"
          return 76
          ;;
        NOT_ARMED)
          warn "[$_wnwc_node] neither watchdog nor commit marker found for token ${_wnwc_token} (Phase 1 did not arm or marker expired)"
          return 77
          ;;
        WATCHDOG_RUNNING\ *|COMMIT_NOT_READY\ *)
          ;;
        *)
          warn "[$_wnwc_node] unexpected watchdog poll output: ${_wnwc_line}"
          return 1
          ;;
      esac
    elif [ "$_wnwc_rc" -ne 255 ]; then
      warn "[$_wnwc_node] watchdog poll failed with non-transient ssh exit rc=${_wnwc_rc}"
      return 1
    fi

    _wnwc_now=$(date +%s)
    if [ "$_wnwc_now" -ge "$_wnwc_deadline" ] || [ "$_wnwc_iter" -ge "$_wnwc_max_iter" ]; then
      warn "[$_wnwc_node] reconnect poll timed out after ${_wnwc_timeout}s; remote watchdog remains running autonomously"
      return 1
    fi
    _wnwc_rem=$((_wnwc_deadline - _wnwc_now))
    if [ "$_wnwc_rem" -ge 2 ]; then
      sleep 2
    else
      sleep 1
    fi
    _wnwc_iter=$((_wnwc_iter + 1))
  done
}

rollback_node_if_needed() {
  _rnin_node="$1"
  _rnin_sudo="$2"
  _rnin_token="$3"
  _rnin_use_apk="${4:-0}"
  _rnin_want_apk="${5:-}"
  _rnin_want_sha="${6:-}"
  _rnin_prev_apk="${7:-none}"
  _rnin_rsnip=$(node_remote_root_snippet) || return 1
  _rnin_psnip=$(node_proc_helpers_snippet)
  validate_rb_token "$_rnin_token"
  case "$_rnin_use_apk" in 0|1) ;; *) _rnin_use_apk=0 ;; esac
  case "$_rnin_want_apk" in *[!A-Za-z0-9._+-]*) _rnin_want_apk="" ;; esac
  case "$_rnin_prev_apk" in *[!A-Za-z0-9._+-]*) _rnin_prev_apk="none" ;; esac
  if [ -n "$_rnin_want_sha" ] && ! validate_sha256_hex "$_rnin_want_sha"; then
    _rnin_want_sha=""
  fi
  run_node_root_cmd "$_rnin_node" "$_rnin_sudo" "
    $_rnin_rsnip
    $_rnin_psnip
    node_init_pr || true
    RB=\"\$R/var/run/keelscale-rollback\"
    SD=\"\$R/var/run/keelscale-deploy\"
    clean_own_stage() {
      if [ -d \"\$SD\" ] && [ ! -L \"\$SD\" ] && [ -f \"\$SD/owner\" ] && [ ! -L \"\$SD/owner\" ]; then
        if [ \"\$(cat \"\$SD/owner\" 2>/dev/null || true)\" = \"$_rnin_token\" ]; then
          rm -rf \"\$SD\"
        fi
      fi
    }
    verify_phase1_identity() {
      _vp_p=\"\$1\"
      node_pid_alive_nz \"\$_vp_p\" || return 1
      if [ -n \"\$PR\" ] && [ -r \"\$PR/\$_vp_p/cmdline\" ]; then
        _vp_cmd=\$(tr \"\\0\" \" \" 2>/dev/null < \"\$PR/\$_vp_p/cmdline\" || true)
        case \"\$_vp_cmd\" in
          *\"$_rnin_token\"*) return 0 ;;
        esac
        return 1
      fi
      if command -v ps >/dev/null 2>&1; then
        _vp_args=\$(ps -p \"\$_vp_p\" -o args= 2>/dev/null || true)
        case \"\$_vp_args\" in
          *\"$_rnin_token\"*) return 0 ;;
        esac
        return 1
      fi
      return 1
    }
    if [ ! -e \"\$RB\" ] && [ ! -L \"\$RB\" ]; then
      clean_own_stage
      if [ \"$_rnin_use_apk\" = \"1\" ] && [ \"$_rnin_prev_apk\" != \"none\" ] && [ -n \"$_rnin_want_apk\" ] && [ -n \"$_rnin_want_sha\" ] && command -v apk >/dev/null 2>&1; then
        set -f
        set -- \$(apk list -I keelscale 2>/dev/null || true)
        set +f
        _cur_apk=\"\${1:-none}\"
        _cur_sha=\"\"
        if [ -f \"\$R/usr/local/bin/keelscaled\" ] && [ ! -L \"\$R/usr/local/bin/keelscaled\" ]; then
          set -- \$(sha256sum \"\$R/usr/local/bin/keelscaled\" 2>/dev/null || echo none)
          _cur_sha=\"\$1\"
        fi
        if [ \"\$_cur_apk\" = \"$_rnin_want_apk\" ] && [ \"\$_cur_sha\" != \"$_rnin_want_sha\" ]; then
          echo \"APK_ROLLBACK_DB_INCOMPLETE\"
        fi
      fi
      exit 0
    fi
    if [ -L \"\$RB\" ] || [ ! -d \"\$RB\" ]; then
      echo \"ROLLBACK_NOT_OWNED: symlink or non-dir\" >&2
      exit 75
    fi
    if [ ! -f \"\$RB/owner\" ] || [ -L \"\$RB/owner\" ] || [ \"\$(cat \"\$RB/owner\" 2>/dev/null || true)\" != \"$_rnin_token\" ]; then
      echo \"ROLLBACK_NOT_OWNED: foreign token\" >&2
      exit 75
    fi
    if [ -f \"\$RB/watchdog.pid\" ] && [ ! -L \"\$RB/watchdog.pid\" ]; then
      _wp=\$(cat \"\$RB/watchdog.pid\" 2>/dev/null || true)
      if node_pid_alive_nz \"\$_wp\"; then
        echo \"WATCHDOG_ALREADY_ACTIVE\" >&2
        exit 78
      fi
    fi
    if [ -f \"\$RB/phase1.pid\" ] && [ ! -L \"\$RB/phase1.pid\" ]; then
      _p1=\$(cat \"\$RB/phase1.pid\" 2>/dev/null || true)
      if verify_phase1_identity \"\$_p1\"; then
        kill \"\$_p1\" 2>/dev/null || true
        _p1_i=0
        while [ \"\$_p1_i\" -lt 5 ] && verify_phase1_identity \"\$_p1\"; do
          sleep 1
          _p1_i=\$((\$_p1_i + 1))
        done
        if verify_phase1_identity \"\$_p1\"; then
          kill -9 \"\$_p1\" 2>/dev/null || true
          _p1_k=0
          while [ \"\$_p1_k\" -lt 2 ] && verify_phase1_identity \"\$_p1\"; do
            sleep 1
            _p1_k=\$((\$_p1_k + 1))
          done
        fi
        if verify_phase1_identity \"\$_p1\"; then
          echo \"PHASE1_STILL_ALIVE\" >&2
          exit 1
        fi
      fi
    fi
    if [ -f \"\$RB/watchdog.pid\" ] && [ ! -L \"\$RB/watchdog.pid\" ]; then
      _wp=\$(cat \"\$RB/watchdog.pid\" 2>/dev/null || true)
      if node_pid_alive_nz \"\$_wp\"; then
        echo \"WATCHDOG_ALREADY_ACTIVE\" >&2
        exit 78
      fi
    fi
    clean_own_stage
    if [ ! -f \"\$RB/applied\" ] || [ -L \"\$RB/applied\" ]; then
      rm -f \"\$R/usr/local/bin/keelscaled.prev\"
      rm -rf \"\$RB\"
      exit 0
    fi
    if [ -f \"\$RB/watchdog.sh\" ] && [ ! -L \"\$RB/watchdog.sh\" ]; then
      _rb_now_rc=0
      sh \"\$RB/watchdog.sh\" --rollback-now || _rb_now_rc=\$?
      if [ \"\$_rb_now_rc\" -eq 0 ]; then
        rm -f \"\$R/var/run/keelscale-commit-$_rnin_token\"
      fi
      exit \"\$_rb_now_rc\"
    fi
    echo \"FALLBACK_ROLLBACK_NO_SCRIPT\" >&2
    exit 1
  "
}

check_foreign_node_rollback() {
  _cfnr_stage="$1"
  _cfnr_node="$2"
  _cfnr_sudo="$3"
  _cfnr_rsnip=$(node_remote_root_snippet) || die "Invalid KEEL_DEPLOY_NODE_TEST_ROOT"
  _cfnr_psnip=$(node_proc_helpers_snippet)
  _cfnr_rc=0
  run_node_root_cmd "$_cfnr_node" "$_cfnr_sudo" "
    $_cfnr_rsnip
    $_cfnr_psnip
    node_init_pr || true
    RB=\"\$R/var/run/keelscale-rollback\"
    if [ -e \"\$RB\" ] || [ -L \"\$RB\" ]; then
      if [ -L \"\$RB\" ]; then
        echo \"STALE_ROLLBACK_DIR: \$RB is a symlink; remove it manually before retrying\" >&2
        exit 75
      fi
      _own=\"unknown\"
      if [ -f \"\$RB/owner\" ] && [ ! -L \"\$RB/owner\" ]; then
        _own=\$(cat \"\$RB/owner\" 2>/dev/null || echo unknown)
      fi
      if [ -f \"\$RB/watchdog.pid\" ] && [ ! -L \"\$RB/watchdog.pid\" ]; then
        _wp=\$(cat \"\$RB/watchdog.pid\" 2>/dev/null || true)
        if node_pid_alive_nz \"\$_wp\"; then
          echo \"ACTIVE_ROLLBACK_WATCHDOG: \$RB (owner=\$_own, pid=\$_wp) is active; wait for it to finish before retrying\" >&2
          exit 75
        fi
      fi
      if [ -f \"\$RB/applied\" ] && [ ! -L \"\$RB/applied\" ]; then
        echo \"PREVIOUS_ROLLBACK_PENDING: \$RB/applied exists (owner=\$_own); restore or remove it manually before retrying\" >&2
      else
        echo \"STALE_ROLLBACK_DIR: \$RB already exists (owner=\$_own); remove it manually before retrying\" >&2
      fi
      exit 75
    fi
    exit 0
  " || _cfnr_rc=$?
  if [ "$_cfnr_rc" -eq 75 ]; then
    printf '[deploy-fleet] ERROR: [%s] %s: foreign/active rollback exists at /var/run/keelscale-rollback; aborting before mutating node (exit 75)\n' "$_cfnr_stage" "$_cfnr_node" >&2
    exit 75
  fi
  [ "$_cfnr_rc" -eq 0 ] || die "[$_cfnr_stage] $_cfnr_node: pre-deploy rollback guard failed (rc=$_cfnr_rc)"
}

deploy_one() {
  local stage="$1" node="$2"
  node_meta "$node"
  local arch="$N_ARCH" init_sys="$N_INIT" use_sudo="$N_SUDO"
  init_script_meta "$init_sys"
  local init_src="$I_SRC" init_dst="$I_DST" init_mode="$I_MODE" want_init_sha="$I_SHA"
  local local_bin want_sha want_sw_sha
  want_sw_sha="$SHA_SWITCH"
  if [ "$arch" = "x86_64" ]; then
    local_bin="$BIN_X86"
    want_sha="$SHA_X86"
  elif [ "$init_sys" = "procd" ]; then
    local_bin="$BIN_ARM"
    want_sha="$ROUTER_BIN_SHA"
    want_sw_sha="$ROUTER_SW_SHA"
  else
    local_bin="$BIN_ARM"
    want_sha="$SHA_ARM"
  fi
  local want_short
  want_short=$(printf '%s' "$want_sha" | cut -c1-8)
  local rb_token
  rb_token=$(make_rb_token)
  validate_rb_token "$rb_token"
  _do_wd_secs="${KEEL_DEPLOY_NODE_WATCHDOG_SECS:-45}"
  _do_ttl_secs="${KEEL_DEPLOY_COMMIT_MARKER_TTL_SECS:-120}"
  validate_positive_int "KEEL_DEPLOY_NODE_WATCHDOG_SECS" "$_do_wd_secs"
  validate_positive_int "KEEL_DEPLOY_COMMIT_MARKER_TTL_SECS" "$_do_ttl_secs"
  if [ "$_do_wd_secs" -gt 3600 ]; then
    die "KEEL_DEPLOY_NODE_WATCHDOG_SECS must be <= 3600: '$_do_wd_secs'"
  fi
  if [ "$_do_ttl_secs" -gt 86400 ]; then
    die "KEEL_DEPLOY_COMMIT_MARKER_TTL_SECS must be <= 86400: '$_do_ttl_secs'"
  fi
  if [ -n "${KEEL_DEPLOY_RECONNECT_TIMEOUT_SECS:-}" ]; then
    _do_rc_secs="$KEEL_DEPLOY_RECONNECT_TIMEOUT_SECS"
    validate_positive_int "KEEL_DEPLOY_RECONNECT_TIMEOUT_SECS" "$_do_rc_secs"
  else
    if [ "$_do_wd_secs" -gt 3550 ]; then
      _do_rc_secs=3600
    else
      _do_rc_secs=$((_do_wd_secs + 50))
    fi
  fi
  if [ "$_do_rc_secs" -gt 3600 ]; then
    die "KEEL_DEPLOY_RECONNECT_TIMEOUT_SECS must be <= 3600: '$_do_rc_secs'"
  fi
  _do_rsnip=$(node_remote_root_snippet) || die "Invalid KEEL_DEPLOY_NODE_TEST_ROOT: ${KEEL_DEPLOY_NODE_TEST_ROOT:-}"
  _do_psnip=$(node_proc_helpers_snippet)

  local probe
  probe=$(run_node_root_cmd "$node" "$use_sudo" "
    $_do_rsnip
    $_do_psnip
    ARCH=\$(uname -m)
    if [ -r \"\$R/usr/local/bin/keelscaled\" ]; then
      set -- \$(sha256sum \"\$R/usr/local/bin/keelscaled\")
      SHA=\"\$1\"
    else
      SHA=\"none\"
    fi
    if [ -r \"\$R$init_dst\" ]; then
      set -- \$(sha256sum \"\$R$init_dst\")
      ISHA=\"\$1\"
    else
      ISHA=\"none\"
    fi
    if [ -r \"\$R/usr/local/sbin/keelscale-switch.sh\" ]; then
      set -- \$(sha256sum \"\$R/usr/local/sbin/keelscale-switch.sh\")
      SWSHA=\"\$1\"
    else
      SWSHA=\"none\"
    fi
    STATE=\"not_running\"
    _ks_out=\"\"
    if [ -z \"\$R\" ]; then
      _ks_out=\$(/usr/local/bin/keel status --json 2>/dev/null || true)
    elif [ -x \"\$R/usr/local/bin/keel.mock\" ]; then
      _ks_out=\$(\"\$R/usr/local/bin/keel.mock\" status --json 2>/dev/null || true)
    else
      _ks_out=\$(\"\$R/usr/local/bin/keel\" status --json 2>/dev/null || true)
    fi
    if printf \"%s\\n\" \"\$_ks_out\" | grep -Eq \"\\\"backend_state\\\"[[:space:]]*:[[:space:]]*\\\"Running\\\"\"; then
      STATE=\"Running\"
    fi
    HAS_APK=0
    APK_VER=\"none\"
    if command -v apk >/dev/null 2>&1; then
      HAS_APK=1
      if apk info -e keelscale >/dev/null 2>&1; then
        set -f
        set -- \$(apk list -I keelscale 2>/dev/null || true)
        set +f
        APK_VER=\"\${1:-installed}\"
      fi
    fi
    node_init_pr || PR=\"\"
    GO_TS=0
    _init_mnt=\"\"
    [ -n \"\$PR\" ] && _init_mnt=\$(readlink \"\$PR/1/ns/mnt\" 2>/dev/null || true)
    if [ -n \"\$PR\" ]; then
      for p in \$(pidof tailscaled 2>/dev/null || true); do
        if [ -n \"\$_init_mnt\" ] && [ -L \"\$PR/\$p/ns/mnt\" ]; then
          _pmnt=\$(readlink \"\$PR/\$p/ns/mnt\" 2>/dev/null || true)
          [ -z \"\$_pmnt\" ] || [ \"\$_pmnt\" = \"\$_init_mnt\" ] || continue
        fi
        _uid=\"\"
        if [ ! -r \"\$PR/\$p/status\" ]; then
          [ -d \"\$PR/\$p\" ] && _uid=\"0\" || true
          [ -n \"\$_uid\" ] || continue
        else
          while read -r _k _v _rest; do
            if [ \"\$_k\" = \"Uid:\" ]; then
              _uid=\"\$_v\"
              break
            fi
          done < \"\$PR/\$p/status\" 2>/dev/null || true
          if [ -z \"\$_uid\" ]; then
            [ -d \"\$PR/\$p\" ] && _uid=\"0\" || true
            [ -n \"\$_uid\" ] || continue
          fi
        fi
        if [ \"\$_uid\" = \"0\" ]; then
          GO_TS=1
          break
        fi
      done
    fi
    OLD_PIDS_CSV=\"none\"
    _op_sp=\$(node_list_host_keel_pids 2>/dev/null || true)
    if [ -n \"\$_op_sp\" ]; then
      OLD_PIDS_CSV=\"\"
      for _op_i in \$_op_sp; do
        OLD_PIDS_CSV=\"\${OLD_PIDS_CSV:+\$OLD_PIDS_CSV,}\$_op_i\"
      done
    fi
    USR_KEEL=1
    if [ -f \"\$R/etc/openwrt_release\" ]; then
      if [ ! -L \"\$R/usr/bin/keel\" ] || [ ! -f \"\$R/usr/bin/keel\" ] || [ ! -x \"\$R/usr/bin/keel\" ]; then
        USR_KEEL=0
      fi
    fi
    echo \"\$ARCH \$SHA \$STATE \$ISHA \$SWSHA \$HAS_APK \$APK_VER \$GO_TS \$USR_KEEL \$OLD_PIDS_CSV\"
  ") || die "[$stage] $node: remote probe failed"

  set -f
  # shellcheck disable=SC2086
  set -- $probe
  set +f
  [ "$#" -eq 10 ] || die "[$stage] $node: unexpected remote probe output ($# fields)"
  local r_arch="$1" r_sha="$2" r_state="$3" r_init_sha="$4" r_sw_sha="$5" r_has_apk="$6" r_apk_ver="$7" r_go_ts="$8" r_usr_keel="$9"
  shift 9
  _do_old_pids="$1"
  [ "$_do_old_pids" = "none" ] && _do_old_pids=""
  [ "$r_arch" = "$arch" ] || die "[$stage] $node: remote arch '$r_arch' != expected '$arch'"

  if [ "$r_go_ts" = "1" ]; then
    if [ "$DRY_RUN" = "1" ]; then
      printf '  [%-7s] %-7s (%s/%s): BLOCKED (Go tailscaled is currently running; run keelscale-switch.sh to-keel first)\n' "$stage" "$node" "$arch" "$init_sys"
      return 0
    fi
    die "[$stage] $node: Go tailscaled is currently running; run /usr/local/sbin/keelscale-switch.sh to-keel before deploying keelscaled"
  fi

  local use_apk=0
  if [ "$init_sys" = "procd" ] && [ "$r_has_apk" = "1" ]; then
    use_apk=1
  fi
  if [ "$use_apk" = "0" ] && [ "$init_sys" = "procd" ] && [ -n "$APK_FILE" ]; then
    die "[$stage] $node: --apk requested, but remote router does not have apk installed"
  fi

  local r_short init_sync="ok" sw_sync="ok" apk_sync="ok" sym_sync="ok"
  r_short=$(printf '%s' "$r_sha" | cut -c1-8)
  [ "$r_init_sha" = "$want_init_sha" ] || init_sync="update"
  [ "$r_sw_sha" = "$want_sw_sha" ] || sw_sync="update"
  [ "$init_sys" != "procd" ] || [ "$r_usr_keel" = "1" ] || sym_sync="repair"
  if [ "$use_apk" = "1" ]; then
    if [ "$r_apk_ver" = "none" ]; then
      apk_sync="install"
    elif [ "$r_apk_ver" != "$ROUTER_APK_PKG" ]; then
      apk_sync="update"
    fi
  fi

  if [ "$DRY_RUN" = "1" ]; then
    if [ "$FORCE" = "0" ] && [ "$r_sha" = "$want_sha" ] && [ "$init_sync" = "ok" ] && [ "$sw_sync" = "ok" ] && [ "$apk_sync" = "ok" ] && [ "$sym_sync" = "ok" ] && [ "$r_state" = "Running" ]; then
      if [ "$use_apk" = "1" ]; then
        printf '  [%-7s] %-7s (%s/%s+apk): WOULD-SKIP (up-to-date %s, %s, %s)\n' "$stage" "$node" "$arch" "$init_sys" "$want_short" "$r_apk_ver" "$r_state"
      else
        printf '  [%-7s] %-7s (%s/%s): WOULD-SKIP (up-to-date %s, %s)\n' "$stage" "$node" "$arch" "$init_sys" "$want_short" "$r_state"
      fi
    else
      if [ "$use_apk" = "1" ]; then
        printf '  [%-7s] %-7s (%s/%s+apk): WOULD-UPDATE (%s -> %s, apk=%s [%s -> %s], init=%s, sw=%s, sym=%s, state=%s)\n' "$stage" "$node" "$arch" "$init_sys" "$r_short" "$want_short" "$apk_sync" "$r_apk_ver" "$ROUTER_APK_PKG" "$init_sync" "$sw_sync" "$sym_sync" "$r_state"
      else
        printf '  [%-7s] %-7s (%s/%s): WOULD-UPDATE (%s -> %s, init=%s, sw=%s, sym=%s, state=%s)\n' "$stage" "$node" "$arch" "$init_sys" "$r_short" "$want_short" "$init_sync" "$sw_sync" "$sym_sync" "$r_state"
      fi
    fi
    return 0
  fi

  if [ "$FORCE" = "0" ] && [ "$r_sha" = "$want_sha" ] && [ "$init_sync" = "ok" ] && [ "$sw_sync" = "ok" ] && [ "$apk_sync" = "ok" ] && [ "$sym_sync" = "ok" ] && [ "$r_state" = "Running" ]; then
    if [ "$use_apk" = "1" ]; then
      printf '  [%-7s] %-7s: UP-TO-DATE (%s, %s, Running)\n' "$stage" "$node" "$want_short" "$r_apk_ver"
    else
      printf '  [%-7s] %-7s: UP-TO-DATE (%s, Running)\n' "$stage" "$node" "$want_short"
    fi
    return 0
  fi

  # Pre-stream fail-closed guard against foreign/stale/active /var/run/keelscale-rollback (exit 75).
  check_foreign_node_rollback "$stage" "$node" "$use_sudo"

  # Render and syntax-check the detached POSIX watchdog locally before staging.
  _do_tmp_wd=$(mktemp "${TMPDIR:-/tmp}/keel-wd.XXXXXX") || die "[$stage] $node: mktemp for watchdog failed"
  if ! render_node_watchdog_script "$init_sys" "$use_apk" "$init_dst" "$init_mode" "$rb_token" "$want_sha" "$_do_wd_secs" "$_do_ttl_secs" > "$_do_tmp_wd"; then
    rm -f "$_do_tmp_wd"
    die "[$stage] $node: failed to render watchdog script"
  fi
  chmod 0700 "$_do_tmp_wd"
  if ! sh -n "$_do_tmp_wd"; then
    rm -f "$_do_tmp_wd"
    die "[$stage] $node: rendered watchdog failed syntax check"
  fi
  _do_wd_sha=""
  if ! _do_wd_sha=$(local_sha256 "$_do_tmp_wd") || ! validate_sha256_hex "$_do_wd_sha"; then
    rm -f "$_do_tmp_wd"
    die "[$stage] $node: failed to compute SHA-256 for rendered watchdog script"
  fi

  local reload_cmd=""
  if [ "$init_sys" = "systemd" ]; then
    reload_cmd="systemctl daemon-reload"
  else
    reload_cmd="true"
  fi

  _do_p1_out=""
  local up_rc=0
  if [ "$use_apk" = "1" ]; then
    printf '  [%-7s] %-7s: UPDATING via apk (%s -> %s, %s -> %s, init=%s, sw=%s)...\n' "$stage" "$node" "$r_short" "$want_short" "$r_apk_ver" "$ROUTER_APK_PKG" "$init_sync" "$sw_sync"
    _do_st_rc=0
    stream_apk_to_node_stage "$node" "$use_sudo" "$ROUTER_APK_PATH" "$rb_token" || _do_st_rc=$?
    if [ "$_do_st_rc" -eq 75 ]; then
      rm -f "$_do_tmp_wd"
      printf '[deploy-fleet] ERROR: [%s] %s: foreign rollback/deploy dir blocks staging (exit 75)\n' "$stage" "$node" >&2
      exit 75
    fi
    if [ "$_do_st_rc" -ne 0 ]; then
      rm -f "$_do_tmp_wd"
      die "[$stage] $node: apk stage stream failed"
    fi
    _do_st_rc=0
    stream_watchdog_to_node_stage "$node" "$use_sudo" "$_do_tmp_wd" "$rb_token" || _do_st_rc=$?
    if [ "$_do_st_rc" -eq 75 ]; then
      rm -f "$_do_tmp_wd"
      printf '[deploy-fleet] ERROR: [%s] %s: foreign deploy dir blocks watchdog staging (exit 75)\n' "$stage" "$node" >&2
      exit 75
    fi
    if [ "$_do_st_rc" -ne 0 ]; then
      rm -f "$_do_tmp_wd"
      die "[$stage] $node: watchdog stage stream failed"
    fi
    rm -f "$_do_tmp_wd"
    interrupted_exit

    _do_p1_out=$(run_node_root_cmd "$node" "$use_sudo" "
      $_do_rsnip
      $_do_psnip
      RB=\"\$R/var/run/keelscale-rollback\"
      SD=\"\$R/var/run/keelscale-deploy\"
      SKIP_DEPLOY_CLEANUP=1
      WATCHDOG_LAUNCHED=0
      cleanup_deploy() {
        if [ \"\$SKIP_DEPLOY_CLEANUP\" = \"0\" ] && [ -d \"\$SD\" ] && [ ! -L \"\$SD\" ] && [ -f \"\$SD/owner\" ] && [ ! -L \"\$SD/owner\" ]; then
          [ \"\$(cat \"\$SD/owner\" 2>/dev/null || true)\" = \"$rb_token\" ] && rm -rf \"\$SD\"
        fi
        if [ \"\$WATCHDOG_LAUNCHED\" = \"0\" ] && [ -d \"\$RB\" ] && [ ! -L \"\$RB\" ]; then
          if [ -f \"\$RB/owner\" ] && [ ! -L \"\$RB/owner\" ] && [ \"\$(cat \"\$RB/owner\" 2>/dev/null || true)\" = \"$rb_token\" ]; then
            rm -f \"\$RB/phase1.pid\"
            if [ ! -e \"\$RB/applied\" ] && [ ! -L \"\$RB/applied\" ]; then
              rm -rf \"\$RB\"
            fi
          fi
        fi
      }
      trap cleanup_deploy EXIT
      trap \"exit 129\" HUP
      trap \"exit 130\" INT
      trap \"exit 143\" TERM
      node_init_pr || PR=\"\"
      procd_cmd() {
        _pc_svc=\"\$1\"; _pc_op=\"\$2\"
        if [ -n \"\$R\" ] && [ -x \"\$R/etc/rc.common\" ]; then
          \"\$R/etc/rc.common\" \"\$R/etc/init.d/\$_pc_svc\" \"\$_pc_op\"
        else
          \"\$R/etc/init.d/\$_pc_svc\" \"\$_pc_op\"
        fi
      }
      if [ ! -d \"\$SD\" ] || [ -L \"\$SD\" ] || [ ! -f \"\$SD/owner\" ] || [ -L \"\$SD/owner\" ] || [ \"\$(cat \"\$SD/owner\" 2>/dev/null || true)\" != \"$rb_token\" ]; then
        echo \"FOREIGN_DEPLOY_DIR\" >&2
        exit 75
      fi
      SKIP_DEPLOY_CLEANUP=0
      [ -f \"\$SD/keelscale.apk\" ] && [ ! -L \"\$SD/keelscale.apk\" ]
      [ -f \"\$SD/watchdog.sh\" ] && [ ! -L \"\$SD/watchdog.sh\" ]
      set -- \$(sha256sum \"\$SD/keelscale.apk\")
      [ \"\$1\" = \"$ROUTER_APK_SHA\" ]
      set -- \$(sha256sum \"\$SD/watchdog.sh\")
      [ \"\$1\" = \"$_do_wd_sha\" ]
      if ! mkdir -m 0700 \"\$RB\" 2>/dev/null; then
        SKIP_DEPLOY_CLEANUP=1
        if [ -L \"\$RB\" ]; then
          echo \"STALE_ROLLBACK_DIR: \$RB is a symlink; remove it manually before retrying\" >&2
        elif [ -f \"\$RB/watchdog.pid\" ] && [ ! -L \"\$RB/watchdog.pid\" ]; then
          _wp=\$(cat \"\$RB/watchdog.pid\" 2>/dev/null || true)
          if node_pid_alive_nz \"\$_wp\"; then
            echo \"ACTIVE_ROLLBACK_WATCHDOG: \$RB (pid=\$_wp) is active; wait for it to finish before retrying\" >&2
            exit 75
          fi
          if [ -f \"\$RB/applied\" ] && [ ! -L \"\$RB/applied\" ]; then
            echo \"PREVIOUS_ROLLBACK_PENDING: \$RB/applied exists from an interrupted deployment; restore or remove it manually before retrying\" >&2
          else
            echo \"STALE_ROLLBACK_DIR: \$RB already exists; remove it manually before retrying\" >&2
          fi
        elif [ -f \"\$RB/applied\" ] && [ ! -L \"\$RB/applied\" ]; then
          echo \"PREVIOUS_ROLLBACK_PENDING: \$RB/applied exists from an interrupted deployment; restore or remove it manually before retrying\" >&2
        else
          echo \"STALE_ROLLBACK_DIR: \$RB already exists; remove it manually before retrying\" >&2
        fi
        exit 75
      fi
      printf \"%s\\n\" \"$rb_token\" > \"\$RB/owner\" || exit 1
      printf \"%s\\n\" \"\$\$\" > \"\$RB/phase1.pid\" || exit 1
      mv -f \"\$SD/watchdog.sh\" \"\$RB/watchdog.sh\" || exit 1
      chmod 0700 \"\$RB/watchdog.sh\" || exit 1
      sh -n \"\$RB/watchdog.sh\" || exit 1
      if [ -f \"\$R/usr/local/bin/keelscaled\" ] && [ ! -L \"\$R/usr/local/bin/keelscaled\" ]; then cp -fp \"\$R/usr/local/bin/keelscaled\" \"\$RB/keelscaled\" || exit 1; else : > \"\$RB/keelscaled.absent\" || exit 1; fi
      if [ -f \"\$R/etc/init.d/keelscaled\" ] && [ ! -L \"\$R/etc/init.d/keelscaled\" ]; then cp -fp \"\$R/etc/init.d/keelscaled\" \"\$RB/init\" || exit 1; else : > \"\$RB/init.absent\" || exit 1; fi
      if [ -f \"\$R/usr/local/sbin/keelscale-switch.sh\" ] && [ ! -L \"\$R/usr/local/sbin/keelscale-switch.sh\" ]; then cp -fp \"\$R/usr/local/sbin/keelscale-switch.sh\" \"\$RB/switch\" || exit 1; else : > \"\$RB/switch.absent\" || exit 1; fi
      if apk info -e keelscale >/dev/null 2>&1; then : > \"\$RB/apk.present\" || exit 1; else : > \"\$RB/apk.absent\" || exit 1; fi
      OLD_KEEL_ENABLED=0
      OLD_KEEL_RUNNING=0
      for _kl in \"\$R\"/etc/rc.d/S*keelscaled; do [ -e \"\$_kl\" ] && OLD_KEEL_ENABLED=1; done
      if [ -x \"\$R/etc/init.d/keelscaled\" ] && procd_cmd keelscaled running 2>/dev/null; then OLD_KEEL_RUNNING=1; fi
      printf \"%s\\n\" \"\$OLD_KEEL_ENABLED\" > \"\$RB/svc.enabled\" || exit 1
      printf \"%s\\n\" \"\$OLD_KEEL_RUNNING\" > \"\$RB/svc.running\" || exit 1
      TS_WAS_ENABLED=0
      TS_WAS_RUNNING=0
      for _tsl in \"\$R\"/etc/rc.d/S*tailscale; do [ -e \"\$_tsl\" ] && TS_WAS_ENABLED=1; done
      if [ -x \"\$R/etc/init.d/tailscale\" ] && procd_cmd tailscale running 2>/dev/null; then TS_WAS_RUNNING=1; fi
      printf \"%s\\n\" \"\$TS_WAS_ENABLED\" > \"\$RB/ts.enabled\" || exit 1
      printf \"%s\\n\" \"\$TS_WAS_RUNNING\" > \"\$RB/ts.running\" || exit 1
      : > \"\$SD/no-restart\"
      if [ -f \"\$R/etc/init.d/keelscaled.apk-new\" ] && [ ! -L \"\$R/etc/init.d/keelscaled.apk-new\" ]; then rm -f \"\$R/etc/init.d/keelscaled.apk-new\"; fi
      : > \"\$RB/applied\"
      if ! apk add --no-network --allow-untrusted --force-overwrite \"\$SD/keelscale.apk\"; then
        if apk info -e keelscale >/dev/null 2>&1; then
          apk del --no-network --no-scripts keelscale
          apk add --no-network --allow-untrusted --force-overwrite \"\$SD/keelscale.apk\"
        else
          exit 1
        fi
      fi
      if [ -f \"\$R/etc/init.d/keelscaled.apk-new\" ] && [ ! -L \"\$R/etc/init.d/keelscaled.apk-new\" ] && [ ! -L \"\$R/etc/init.d/keelscaled\" ] && [ ! -d \"\$R/etc/init.d/keelscaled\" ]; then
        mv -f \"\$R/etc/init.d/keelscaled.apk-new\" \"\$R/etc/init.d/keelscaled\"
        chmod 0755 \"\$R/etc/init.d/keelscaled\"
      fi
      set -- \$(sha256sum \"\$R/usr/local/bin/keelscaled\" 2>/dev/null || echo none)
      CUR_BIN_SHA=\"\$1\"
      set -- \$(sha256sum \"\$R/etc/init.d/keelscaled\" 2>/dev/null || echo none)
      CUR_INIT_SHA=\"\$1\"
      set -- \$(sha256sum \"\$R/usr/local/sbin/keelscale-switch.sh\" 2>/dev/null || echo none)
      CUR_SW_SHA=\"\$1\"
      set -f
      set -- \$(apk list -I keelscale 2>/dev/null || true)
      set +f
      CUR_APK_VER=\"\${1:-none}\"
      if [ \"\$CUR_BIN_SHA\" != \"$want_sha\" ] || [ \"\$CUR_INIT_SHA\" != \"$want_init_sha\" ] || [ \"\$CUR_SW_SHA\" != \"$want_sw_sha\" ] || [ \"\$CUR_APK_VER\" != \"$ROUTER_APK_PKG\" ] || [ ! -L \"\$R/usr/local/bin/keel\" ]; then
        if apk info -e keelscale >/dev/null 2>&1; then
          apk del --no-network --no-scripts keelscale
          apk add --no-network --allow-untrusted --force-overwrite \"\$SD/keelscale.apk\"
          if [ -f \"\$R/etc/init.d/keelscaled.apk-new\" ] && [ ! -L \"\$R/etc/init.d/keelscaled.apk-new\" ] && [ ! -L \"\$R/etc/init.d/keelscaled\" ] && [ ! -d \"\$R/etc/init.d/keelscaled\" ]; then
            mv -f \"\$R/etc/init.d/keelscaled.apk-new\" \"\$R/etc/init.d/keelscaled\"
            chmod 0755 \"\$R/etc/init.d/keelscaled\"
          fi
        fi
      fi
      [ -L \"\$R/usr/local/bin/keel\" ]
      if [ -L \"\$R/usr/bin/keel\" ]; then
        rm -f \"\$R/usr/bin/keel\"
      fi
      if [ ! -e \"\$R/usr/bin/keel\" ] && [ ! -L \"\$R/usr/bin/keel\" ]; then
        mkdir -p \"\$R/usr/bin\"
        ln -s ../local/bin/keelscaled \"\$R/usr/bin/keel\"
      fi
      [ -L \"\$R/usr/bin/keel\" ] && [ -f \"\$R/usr/bin/keel\" ] && [ -x \"\$R/usr/bin/keel\" ]
      set -- \$(sha256sum \"\$R/usr/local/bin/keelscaled\")
      [ \"\$1\" = \"$want_sha\" ]
      set -- \$(sha256sum \"\$R/etc/init.d/keelscaled\")
      [ \"\$1\" = \"$want_init_sha\" ]
      set -- \$(sha256sum \"\$R/usr/local/sbin/keelscale-switch.sh\")
      [ \"\$1\" = \"$want_sw_sha\" ]
      rm -rf \"\$SD\"
      if [ -x \"\$R/etc/init.d/tailscale\" ]; then procd_cmd tailscale disable 2>/dev/null || true; fi
      procd_cmd keelscaled enable
      OLD_PIDS=\$(node_list_host_keel_pids 2>/dev/null || true)
      printf \"%s\\n\" \"\$OLD_PIDS\" > \"\$RB/old_pids\" || exit 1
      [ ! -L \"\$RB/watchdog.log\" ] || exit 1
      : > \"\$RB/watchdog.log\"
      chmod 0600 \"\$RB/watchdog.log\"
      (
        trap \":\" HUP INT TERM
        cd /
        exec </dev/null >\"\$RB/watchdog.log\" 2>&1
        if command -v setsid >/dev/null 2>&1; then
          exec setsid sh \"\$RB/watchdog.sh\"
        else
          exec sh \"\$RB/watchdog.sh\"
        fi
      ) &
      _wd_child=\$!
      _wi=0
      while [ ! -s \"\$RB/watchdog.pid\" ] && [ \"\$_wi\" -lt 10 ]; do
        sleep 1
        _wi=\$((\$_wi + 1))
      done
      if [ ! -s \"\$RB/watchdog.pid\" ] || [ -L \"\$RB/watchdog.pid\" ]; then
        : > \"\$RB/abort\"
      fi
      if [ ! -s \"\$RB/watchdog.pid\" ] || [ -L \"\$RB/watchdog.pid\" ]; then
        kill \"\$_wd_child\" 2>/dev/null || true
        sleep 1
        if [ ! -s \"\$RB/watchdog.pid\" ] || [ -L \"\$RB/watchdog.pid\" ]; then
          kill -9 \"\$_wd_child\" 2>/dev/null || true
          wait \"\$_wd_child\" 2>/dev/null || true
        fi
      fi
      if [ ! -s \"\$RB/watchdog.pid\" ] || [ -L \"\$RB/watchdog.pid\" ]; then
        echo \"WATCHDOG_LAUNCH_FAILED\" >&2
        exit 1
      fi
      WATCHDOG_LAUNCHED=1
      _wd_pid=\$(cat \"\$RB/watchdog.pid\")
      : > \"\$RB/go\"
      rm -f \"\$RB/phase1.pid\"
      echo \"WATCHDOG_ARMED \$_wd_pid\"
      exit 0
    " "$rb_token") || up_rc=$?
  else
    printf '  [%-7s] %-7s: UPDATING (%s -> %s, %s, init=%s, sw=%s)...\n' "$stage" "$node" "$r_short" "$want_short" "$init_sys" "$init_sync" "$sw_sync"
    _do_st_rc=0
    stream_to_node_stage "$node" "$use_sudo" "$local_bin" "$init_src" "$SWITCH_SCRIPT" "$rb_token" || _do_st_rc=$?
    if [ "$_do_st_rc" -eq 75 ]; then
      rm -f "$_do_tmp_wd"
      printf '[deploy-fleet] ERROR: [%s] %s: foreign rollback/deploy dir blocks staging (exit 75)\n' "$stage" "$node" >&2
      exit 75
    fi
    if [ "$_do_st_rc" -ne 0 ]; then
      rm -f "$_do_tmp_wd"
      die "[$stage] $node: stage stream failed"
    fi
    _do_st_rc=0
    stream_watchdog_to_node_stage "$node" "$use_sudo" "$_do_tmp_wd" "$rb_token" || _do_st_rc=$?
    if [ "$_do_st_rc" -eq 75 ]; then
      rm -f "$_do_tmp_wd"
      printf '[deploy-fleet] ERROR: [%s] %s: foreign deploy dir blocks watchdog staging (exit 75)\n' "$stage" "$node" >&2
      exit 75
    fi
    if [ "$_do_st_rc" -ne 0 ]; then
      rm -f "$_do_tmp_wd"
      die "[$stage] $node: watchdog stage stream failed"
    fi
    rm -f "$_do_tmp_wd"
    interrupted_exit

    local procd_extra=""
    if [ "$init_sys" = "procd" ]; then
      procd_extra='
        if [ -L "$R/usr/bin/keel" ]; then
          rm -f "$R/usr/bin/keel"
        fi
        if [ ! -e "$R/usr/bin/keel" ] && [ ! -L "$R/usr/bin/keel" ]; then
          mkdir -p "$R/usr/bin"
          ln -s ../local/bin/keelscaled "$R/usr/bin/keel"
        fi
        [ -L "$R/usr/bin/keel" ] && [ -f "$R/usr/bin/keel" ] && [ -x "$R/usr/bin/keel" ]
        if [ -x "$R/etc/init.d/tailscale" ]; then procd_cmd tailscale disable 2>/dev/null || true; fi
        procd_cmd keelscaled enable
        [ ! -L "$R/etc/sysupgrade.conf" ] || { echo "refusing symlinked /etc/sysupgrade.conf" >&2; exit 1; }
        for sp in /etc/keelscale /usr/local/bin/keelscaled /usr/local/bin/keel /usr/bin/keel /etc/init.d/keelscaled /usr/local/sbin/keelscale-switch.sh; do
          grep -Fxq "$sp" "$R/etc/sysupgrade.conf" 2>/dev/null || printf "%s\n" "$sp" >> "$R/etc/sysupgrade.conf"
        done
      '
    fi

    _do_p1_out=$(run_node_root_cmd "$node" "$use_sudo" "
      $_do_rsnip
      $_do_psnip
      RB=\"\$R/var/run/keelscale-rollback\"
      SD=\"\$R/var/run/keelscale-deploy\"
      TMP_BIN=\"\"
      TMP_INIT=\"\"
      TMP_SW=\"\"
      SKIP_DEPLOY_CLEANUP=1
      WATCHDOG_LAUNCHED=0
      cleanup_deploy() {
        if [ \"\$SKIP_DEPLOY_CLEANUP\" = \"0\" ] && [ -d \"\$SD\" ] && [ ! -L \"\$SD\" ] && [ -f \"\$SD/owner\" ] && [ ! -L \"\$SD/owner\" ]; then
          [ \"\$(cat \"\$SD/owner\" 2>/dev/null || true)\" = \"$rb_token\" ] && rm -rf \"\$SD\"
        fi
        [ -z \"\$TMP_BIN\" ] || rm -f \"\$TMP_BIN\"
        [ -z \"\$TMP_INIT\" ] || rm -f \"\$TMP_INIT\"
        [ -z \"\$TMP_SW\" ] || rm -f \"\$TMP_SW\"
        if [ \"\$WATCHDOG_LAUNCHED\" = \"0\" ] && [ -d \"\$RB\" ] && [ ! -L \"\$RB\" ]; then
          if [ -f \"\$RB/owner\" ] && [ ! -L \"\$RB/owner\" ] && [ \"\$(cat \"\$RB/owner\" 2>/dev/null || true)\" = \"$rb_token\" ]; then
            rm -f \"\$RB/phase1.pid\"
            if [ ! -e \"\$RB/applied\" ] && [ ! -L \"\$RB/applied\" ]; then
              rm -rf \"\$RB\"
            fi
          fi
        fi
      }
      trap cleanup_deploy EXIT
      trap \"exit 129\" HUP
      trap \"exit 130\" INT
      trap \"exit 143\" TERM
      node_init_pr || PR=\"\"
      procd_cmd() {
        _pc_svc=\"\$1\"; _pc_op=\"\$2\"
        if [ -n \"\$R\" ] && [ -x \"\$R/etc/rc.common\" ]; then
          \"\$R/etc/rc.common\" \"\$R/etc/init.d/\$_pc_svc\" \"\$_pc_op\"
        else
          \"\$R/etc/init.d/\$_pc_svc\" \"\$_pc_op\"
        fi
      }
      if [ ! -d \"\$SD\" ] || [ -L \"\$SD\" ] || [ ! -f \"\$SD/owner\" ] || [ -L \"\$SD/owner\" ] || [ \"\$(cat \"\$SD/owner\" 2>/dev/null || true)\" != \"$rb_token\" ]; then
        echo \"FOREIGN_DEPLOY_DIR\" >&2
        exit 75
      fi
      SKIP_DEPLOY_CLEANUP=0
      for sf in \"\$SD/keelscaled.new\" \"\$SD/init.new\" \"\$SD/switch.new\" \"\$SD/watchdog.sh\"; do
        [ -f \"\$sf\" ] && [ ! -L \"\$sf\" ]
      done
      set -- \$(sha256sum \"\$SD/keelscaled.new\")
      [ \"\$1\" = \"$want_sha\" ]
      set -- \$(sha256sum \"\$SD/init.new\")
      [ \"\$1\" = \"$want_init_sha\" ]
      set -- \$(sha256sum \"\$SD/switch.new\")
      [ \"\$1\" = \"$want_sw_sha\" ]
      set -- \$(sha256sum \"\$SD/watchdog.sh\")
      [ \"\$1\" = \"$_do_wd_sha\" ]
      mkdir -p \"\$R/usr/local/bin\"
      if ! mkdir -m 0700 \"\$RB\" 2>/dev/null; then
        SKIP_DEPLOY_CLEANUP=1
        if [ -L \"\$RB\" ]; then
          echo \"STALE_ROLLBACK_DIR: \$RB is a symlink; remove it manually before retrying\" >&2
        elif [ -f \"\$RB/watchdog.pid\" ] && [ ! -L \"\$RB/watchdog.pid\" ]; then
          _wp=\$(cat \"\$RB/watchdog.pid\" 2>/dev/null || true)
          if node_pid_alive_nz \"\$_wp\"; then
            echo \"ACTIVE_ROLLBACK_WATCHDOG: \$RB (pid=\$_wp) is active; wait for it to finish before retrying\" >&2
            exit 75
          fi
          if [ -f \"\$RB/applied\" ] && [ ! -L \"\$RB/applied\" ]; then
            echo \"PREVIOUS_ROLLBACK_PENDING: \$RB/applied exists from an interrupted deployment; restore or remove it manually before retrying\" >&2
          else
            echo \"STALE_ROLLBACK_DIR: \$RB already exists; remove it manually before retrying\" >&2
          fi
        elif [ -f \"\$RB/applied\" ] && [ ! -L \"\$RB/applied\" ]; then
          echo \"PREVIOUS_ROLLBACK_PENDING: \$RB/applied exists from an interrupted deployment; restore or remove it manually before retrying\" >&2
        else
          echo \"STALE_ROLLBACK_DIR: \$RB already exists; remove it manually before retrying\" >&2
        fi
        exit 75
      fi
      printf \"%s\\n\" \"$rb_token\" > \"\$RB/owner\" || exit 1
      printf \"%s\\n\" \"\$\$\" > \"\$RB/phase1.pid\" || exit 1
      mv -f \"\$SD/watchdog.sh\" \"\$RB/watchdog.sh\" || exit 1
      chmod 0700 \"\$RB/watchdog.sh\" || exit 1
      sh -n \"\$RB/watchdog.sh\" || exit 1
      if [ -f \"\$R$init_dst\" ] && [ ! -L \"\$R$init_dst\" ]; then cp -fp \"\$R$init_dst\" \"\$RB/init\"; else : > \"\$RB/init.absent\"; fi
      if [ -f \"\$R/usr/local/sbin/keelscale-switch.sh\" ] && [ ! -L \"\$R/usr/local/sbin/keelscale-switch.sh\" ]; then cp -fp \"\$R/usr/local/sbin/keelscale-switch.sh\" \"\$RB/switch\"; else : > \"\$RB/switch.absent\"; fi
      if [ -f \"\$R/usr/local/bin/keelscaled\" ] && [ ! -L \"\$R/usr/local/bin/keelscaled\" ]; then
        ln -f \"\$R/usr/local/bin/keelscaled\" \"\$R/usr/local/bin/keelscaled.prev\" 2>/dev/null || cp -fp \"\$R/usr/local/bin/keelscaled\" \"\$R/usr/local/bin/keelscaled.prev\"
      else
        : > \"\$RB/bin.absent\"
      fi
      OLD_SVC_EN=0
      OLD_SVC_RUN=0
      case \"$init_sys\" in
        systemd)
          systemctl is-enabled --quiet keelscaled.service 2>/dev/null && OLD_SVC_EN=1
          systemctl is-active --quiet keelscaled.service 2>/dev/null && OLD_SVC_RUN=1
          ;;
        openrc)
          rc-update show default 2>/dev/null | grep -Eq \"(^|[[:space:]])keelscaled([[:space:]]|\$)\" && OLD_SVC_EN=1
          rc-service keelscaled status >/dev/null 2>&1 && OLD_SVC_RUN=1
          ;;
        procd)
          for _kl in \"\$R\"/etc/rc.d/S*keelscaled; do [ -e \"\$_kl\" ] && OLD_SVC_EN=1; done
          procd_cmd keelscaled running 2>/dev/null && OLD_SVC_RUN=1
          ;;
      esac
      printf \"%s\\n\" \"\$OLD_SVC_EN\" > \"\$RB/svc.enabled\" || exit 1
      printf \"%s\\n\" \"\$OLD_SVC_RUN\" > \"\$RB/svc.running\" || exit 1
      TS_EN=0
      TS_RUN=0
      case \"$init_sys\" in
        systemd)
          systemctl is-enabled --quiet tailscaled.service 2>/dev/null && TS_EN=1
          systemctl is-active --quiet tailscaled.service 2>/dev/null && TS_RUN=1
          ;;
        openrc)
          for _ts in tailscale tailscaled; do
            [ -x \"\$R/etc/init.d/\$_ts\" ] && rc-service \"\$_ts\" status >/dev/null 2>&1 && TS_RUN=1
            rc-update show default 2>/dev/null | grep -Eq \"(^|[[:space:]])\$_ts([[:space:]]|\$)\" && TS_EN=1
          done
          ;;
        procd)
          for _tsl in \"\$R\"/etc/rc.d/S*tailscale; do [ -e \"\$_tsl\" ] && TS_EN=1; done
          [ -x \"\$R/etc/init.d/tailscale\" ] && procd_cmd tailscale running 2>/dev/null && TS_RUN=1
          ;;
      esac
      printf \"%s\\n\" \"\$TS_EN\" > \"\$RB/ts.enabled\" || exit 1
      printf \"%s\\n\" \"\$TS_RUN\" > \"\$RB/ts.running\" || exit 1
      if [ -f \"\$R/etc/sysupgrade.conf\" ] && [ ! -L \"\$R/etc/sysupgrade.conf\" ]; then
        cp -fp \"\$R/etc/sysupgrade.conf\" \"\$RB/sysupgrade.conf\" || exit 1
      else
        : > \"\$RB/sysupgrade.conf.absent\" || exit 1
      fi
      TMP_BIN=\$(mktemp \"\$R/usr/local/bin/.keelscaled.tmp.XXXXXX\")
      cp -f \"\$SD/keelscaled.new\" \"\$TMP_BIN\"
      chown -h 0:0 \"\$TMP_BIN\" 2>/dev/null || true
      chmod 0755 \"\$TMP_BIN\"
      [ -d \"\$(dirname \"\$R$init_dst\")\" ]
      TMP_INIT=\$(mktemp \"\$R${init_dst}.tmp.XXXXXX\")
      cp -f \"\$SD/init.new\" \"\$TMP_INIT\"
      chown -h 0:0 \"\$TMP_INIT\" 2>/dev/null || true
      chmod $init_mode \"\$TMP_INIT\"
      mkdir -p \"\$R/usr/local/sbin\"
      TMP_SW=\$(mktemp \"\$R/usr/local/sbin/.keelscale-switch.tmp.XXXXXX\")
      cp -f \"\$SD/switch.new\" \"\$TMP_SW\"
      chown -h 0:0 \"\$TMP_SW\" 2>/dev/null || true
      chmod 0755 \"\$TMP_SW\"
      rm -rf \"\$SD\"
      [ ! -L \"\$R$init_dst\" ] && [ ! -d \"\$R$init_dst\" ]
      [ ! -L \"\$R/usr/local/sbin/keelscale-switch.sh\" ] && [ ! -d \"\$R/usr/local/sbin/keelscale-switch.sh\" ]
      [ ! -L \"\$R/usr/local/bin/keelscaled\" ] && [ ! -d \"\$R/usr/local/bin/keelscaled\" ]
      : > \"\$RB/applied\"
      mv -f \"\$TMP_INIT\" \"\$R$init_dst\"
      TMP_INIT=\"\"
      mv -f \"\$TMP_SW\" \"\$R/usr/local/sbin/keelscale-switch.sh\"
      TMP_SW=\"\"
      [ ! -d \"\$R/usr/local/bin/keel\" ] || { echo \"refusing directory /usr/local/bin/keel\" >&2; exit 1; }
      ln -sf keelscaled \"\$R/usr/local/bin/keel\"
      mv -f \"\$TMP_BIN\" \"\$R/usr/local/bin/keelscaled\"
      TMP_BIN=\"\"
      $reload_cmd
      $procd_extra
      OLD_PIDS=\$(node_list_host_keel_pids 2>/dev/null || true)
      printf \"%s\\n\" \"\$OLD_PIDS\" > \"\$RB/old_pids\" || exit 1
      [ ! -L \"\$RB/watchdog.log\" ] || exit 1
      : > \"\$RB/watchdog.log\"
      chmod 0600 \"\$RB/watchdog.log\"
      (
        trap \":\" HUP INT TERM
        cd /
        exec </dev/null >\"\$RB/watchdog.log\" 2>&1
        if command -v setsid >/dev/null 2>&1; then
          exec setsid sh \"\$RB/watchdog.sh\"
        else
          exec sh \"\$RB/watchdog.sh\"
        fi
      ) &
      _wd_child=\$!
      _wi=0
      while [ ! -s \"\$RB/watchdog.pid\" ] && [ \"\$_wi\" -lt 10 ]; do
        sleep 1
        _wi=\$((\$_wi + 1))
      done
      if [ ! -s \"\$RB/watchdog.pid\" ] || [ -L \"\$RB/watchdog.pid\" ]; then
        : > \"\$RB/abort\"
      fi
      if [ ! -s \"\$RB/watchdog.pid\" ] || [ -L \"\$RB/watchdog.pid\" ]; then
        kill \"\$_wd_child\" 2>/dev/null || true
        sleep 1
        if [ ! -s \"\$RB/watchdog.pid\" ] || [ -L \"\$RB/watchdog.pid\" ]; then
          kill -9 \"\$_wd_child\" 2>/dev/null || true
          wait \"\$_wd_child\" 2>/dev/null || true
        fi
      fi
      if [ ! -s \"\$RB/watchdog.pid\" ] || [ -L \"\$RB/watchdog.pid\" ]; then
        echo \"WATCHDOG_LAUNCH_FAILED\" >&2
        exit 1
      fi
      WATCHDOG_LAUNCHED=1
      _wd_pid=\$(cat \"\$RB/watchdog.pid\")
      : > \"\$RB/go\"
      rm -f \"\$RB/phase1.pid\"
      echo \"WATCHDOG_ARMED \$_wd_pid\"
      exit 0
    " "$rb_token") || up_rc=$?
  fi

  if [ "$up_rc" -eq 75 ]; then
    printf '[deploy-fleet] ERROR: [%s] %s: foreign/active rollback exists at /var/run/keelscale-rollback; aborting before mutating node (exit 75)\n' "$stage" "$node" >&2
    exit 75
  fi

  _do_wait_rc=0
  _do_enter_wait=0
  case "$up_rc" in
    0)
      if printf '%s\n' "$_do_p1_out" | grep -q '^WATCHDOG_ARMED '; then
        _do_enter_wait=1
      fi
      ;;
    129|130|141|143|255)
      _do_enter_wait=1
      ;;
    *)
      if printf '%s\n' "$_do_p1_out" | grep -q '^WATCHDOG_ARMED '; then
        _do_enter_wait=1
      fi
      ;;
  esac

  if [ "$_do_enter_wait" = "1" ]; then
    wait_for_node_watchdog_commit "$node" "$use_sudo" "$rb_token" "$want_sha" "$_do_rc_secs" "$_do_old_pids" || _do_wait_rc=$?
    if [ "$_do_wait_rc" -eq 0 ]; then
      if [ "$use_apk" = "1" ]; then
        printf '  [%-7s] %-7s: UPDATED OK via apk (%s, %s, Running)\n' "$stage" "$node" "$want_short" "$ROUTER_APK_PKG"
      else
        printf '  [%-7s] %-7s: UPDATED OK (%s, Running)\n' "$stage" "$node" "$want_short"
      fi
      return 0
    fi
    if [ "$_do_wait_rc" -eq 75 ]; then
      printf '[deploy-fleet] ERROR: [%s] %s: foreign rollback detected during reconnect (exit 75)\n' "$stage" "$node" >&2
      exit 75
    fi
    if [ "$_do_wait_rc" -eq 76 ]; then
      _do_fb_rc=0
      _do_fb_out=$(rollback_node_if_needed "$node" "$use_sudo" "$rb_token" "$use_apk" "${ROUTER_APK_PKG:-}" "$want_sha" "$r_apk_ver") || _do_fb_rc=$?
      case "$_do_fb_out" in
        *APK_ROLLBACK_DB_INCOMPLETE*|*db_incomplete*)
          warn "[$node] apk rollback restored files from backup; reinstall a known-good .apk to reconcile apk db"
          ;;
      esac
      if [ "$_do_fb_rc" -eq 75 ]; then
        printf '[deploy-fleet] ERROR: [%s] %s: foreign rollback exists at /var/run/keelscale-rollback (exit 75)\n' "$stage" "$node" >&2
        exit 75
      fi
      if [ "$_do_fb_rc" -eq 78 ]; then
        _do_wait_rc=0
        wait_for_node_watchdog_commit "$node" "$use_sudo" "$rb_token" "$want_sha" "$_do_rc_secs" "$_do_old_pids" || _do_wait_rc=$?
        if [ "$_do_wait_rc" -eq 75 ]; then
          printf '[deploy-fleet] ERROR: [%s] %s: foreign rollback detected during reconnect (exit 75)\n' "$stage" "$node" >&2
          exit 75
        fi
        if [ "$_do_wait_rc" -eq 0 ]; then
          if [ "$use_apk" = "1" ]; then
            printf '  [%-7s] %-7s: UPDATED OK via apk (%s, %s, Running)\n' "$stage" "$node" "$want_short" "$ROUTER_APK_PKG"
          else
            printf '  [%-7s] %-7s: UPDATED OK (%s, Running)\n' "$stage" "$node" "$want_short"
          fi
          return 0
        fi
        die "[$stage] $node: deployment did not commit after handing off to active watchdog (rc=$_do_wait_rc)"
      fi
      if [ "$_do_fb_rc" -ne 0 ]; then
        die "[$stage] $node: deployment failed before watchdog completed AND fallback rollback FAILED (rc=$_do_fb_rc); manual recovery required"
      fi
      die "[$stage] $node: Phase 1 aborted before watchdog completed; rolled back our staged state cleanly"
    fi
    if [ "$_do_wait_rc" -eq 77 ]; then
      _do_fb_rc=0
      _do_fb_out=$(rollback_node_if_needed "$node" "$use_sudo" "$rb_token" "$use_apk" "${ROUTER_APK_PKG:-}" "$want_sha" "$r_apk_ver") || _do_fb_rc=$?
      case "$_do_fb_out" in
        *APK_ROLLBACK_DB_INCOMPLETE*|*db_incomplete*)
          warn "[$node] apk rollback restored files from backup; reinstall a known-good .apk to reconcile apk db"
          ;;
      esac
      if [ "$_do_fb_rc" -eq 75 ]; then
        printf '[deploy-fleet] ERROR: [%s] %s: foreign rollback exists at /var/run/keelscale-rollback (exit 75)\n' "$stage" "$node" >&2
        exit 75
      fi
      if [ "$_do_fb_rc" -eq 78 ]; then
        _do_wait_rc=0
        wait_for_node_watchdog_commit "$node" "$use_sudo" "$rb_token" "$want_sha" "$_do_rc_secs" "$_do_old_pids" || _do_wait_rc=$?
        if [ "$_do_wait_rc" -eq 75 ]; then
          printf '[deploy-fleet] ERROR: [%s] %s: foreign rollback detected during reconnect (exit 75)\n' "$stage" "$node" >&2
          exit 75
        fi
        if [ "$_do_wait_rc" -eq 0 ]; then
          if [ "$use_apk" = "1" ]; then
            printf '  [%-7s] %-7s: UPDATED OK via apk (%s, %s, Running)\n' "$stage" "$node" "$want_short" "$ROUTER_APK_PKG"
          else
            printf '  [%-7s] %-7s: UPDATED OK (%s, Running)\n' "$stage" "$node" "$want_short"
          fi
          return 0
        fi
        die "[$stage] $node: deployment did not commit after handing off to active watchdog (rc=$_do_wait_rc)"
      fi
      if [ "$_do_fb_rc" -ne 0 ]; then
        die "[$stage] $node: watchdog/commit marker missing AND fallback rollback FAILED (rc=$_do_fb_rc); manual recovery required"
      fi
      die "[$stage] $node: Phase 1 did not arm watchdog (or commit marker expired); fail-closed abort"
    fi
    die "[$stage] $node: deployment did not commit (stopped before continuing)"
  fi

  # Non-0 Phase 1 failure without WATCHDOG_ARMED: run fallback rollback strictly for our token.
  warn "[$stage] $node: Phase 1 failed (rc=$up_rc); checking whether fallback rollback is needed..."
  _do_fb_rc=0
  _do_fb_out=$(rollback_node_if_needed "$node" "$use_sudo" "$rb_token" "$use_apk" "${ROUTER_APK_PKG:-}" "$want_sha" "$r_apk_ver") || _do_fb_rc=$?
  case "$_do_fb_out" in
    *APK_ROLLBACK_DB_INCOMPLETE*|*db_incomplete*)
      warn "[$node] apk rollback restored files from backup; reinstall a known-good .apk to reconcile apk db"
      ;;
  esac
  if [ "$_do_fb_rc" -eq 75 ]; then
    printf '[deploy-fleet] ERROR: [%s] %s: foreign rollback exists at /var/run/keelscale-rollback (exit 75)\n' "$stage" "$node" >&2
    exit 75
  fi
  if [ "$_do_fb_rc" -eq 78 ]; then
    _do_wait_rc=0
    wait_for_node_watchdog_commit "$node" "$use_sudo" "$rb_token" "$want_sha" "$_do_rc_secs" "$_do_old_pids" || _do_wait_rc=$?
    if [ "$_do_wait_rc" -eq 75 ]; then
      printf '[deploy-fleet] ERROR: [%s] %s: foreign rollback detected during reconnect (exit 75)\n' "$stage" "$node" >&2
      exit 75
    fi
    if [ "$_do_wait_rc" -eq 0 ]; then
      if [ "$use_apk" = "1" ]; then
        printf '  [%-7s] %-7s: UPDATED OK via apk (%s, %s, Running)\n' "$stage" "$node" "$want_short" "$ROUTER_APK_PKG"
      else
        printf '  [%-7s] %-7s: UPDATED OK (%s, Running)\n' "$stage" "$node" "$want_short"
      fi
      return 0
    fi
    die "[$stage] $node: deployment did not commit after handing off to active watchdog (rc=$_do_wait_rc)"
  fi
  if [ "$_do_fb_rc" -ne 0 ]; then
    die "[$stage] $node: Phase 1 failed AND fallback rollback FAILED (rc=$_do_fb_rc); inspect /var/run/keelscale-rollback on node"
  fi
  die "[$stage] $node: Phase 1 failed; previous state restored (stopped before continuing)"
}

run_stage() {
  local stage_name="$1" nodes_list="$2" n any=0
  stage_enabled "$stage_name" || return 0
  set -f
  for n in $nodes_list; do
    set +f
    node_selected "$n" || { set -f; continue; }
    if [ "$any" = "0" ]; then
      log "=== Stage: $stage_name ==="
      any=1
    fi
    interrupted_exit
    deploy_one "$stage_name" "$n"
    interrupted_exit
    set -f
  done
  set +f
}

deploy_derp_one() {
  local entry="$1" old_ifs="$IFS"
  set -f
  IFS=":"
  # shellcheck disable=SC2086
  set -- $entry
  IFS="$old_ifs"
  set +f
  [ "$#" -ge 5 ] || die "[derp] invalid relay spec '$entry'"
  local host="$1" arch="$2" init_sys="$3" use_sudo="$4" service="$5"
  local derp_port="${DERP_PORT:-8443}"

  case "$host" in
    ""|-*|*[!a-zA-Z0-9._-]*) die "[derp] invalid relay host '$host'" ;;
  esac
  case "$use_sudo" in
    0|1) ;;
    *) die "[derp] $host: invalid sudo flag '$use_sudo' (expected 0|1)" ;;
  esac
  case "$init_sys" in
    systemd|openrc|dinit|freebsd) ;;
    *) die "[derp] $host: unsupported init system '$init_sys' (expected systemd|openrc|dinit|freebsd)" ;;
  esac
  case "$service" in
    ""|-*|*[!A-Za-z0-9._@-]*) die "[derp] $host: invalid service name '$service'" ;;
  esac
  case "$derp_port" in
    ""|0*|*[!0-9]*) die "[derp] invalid DERP_PORT '$derp_port'" ;;
  esac
  [ "$derp_port" -le 65535 ] || die "[derp] invalid DERP_PORT '$derp_port'"

  local local_bin want_sha
  case "${init_sys}:${arch}" in
    freebsd:x86_64)
      local_bin="$BIN_FREEBSD_X86"
      want_sha="$SHA_FREEBSD_X86"
      ;;
    freebsd:aarch64)
      local_bin="$BIN_FREEBSD_ARM"
      want_sha="$SHA_FREEBSD_ARM"
      ;;
    *:x86_64)
      local_bin="$BIN_X86"
      want_sha="$SHA_X86"
      ;;
    *:aarch64)
      local_bin="$BIN_ARM"
      want_sha="$SHA_ARM"
      ;;
    *)
      die "[derp] $host: unsupported arch '$arch'"
      ;;
  esac
  local want_short
  want_short=$(printf '%s' "$want_sha" | cut -c1-8)
  local rb_token r_snip
  rb_token=$(make_rb_token)
  r_snip=$(node_remote_root_snippet) || die "Invalid KEEL_DEPLOY_NODE_TEST_ROOT: ${KEEL_DEPLOY_NODE_TEST_ROOT:-}"

  local probe
  probe=$(run_node_root_cmd "$host" "$use_sudo" "
    $r_snip
    ARCH=\$(uname -m)
    if [ \"$init_sys\" = \"freebsd\" ]; then
      case \"\$ARCH\" in
        amd64) ARCH=\"x86_64\" ;;
        arm64) ARCH=\"aarch64\" ;;
      esac
    fi
    if [ -r \"\$R/usr/local/bin/keel-derper\" ]; then
      if command -v sha256sum >/dev/null 2>&1; then
        set -- \$(sha256sum \"\$R/usr/local/bin/keel-derper\")
        SHA=\"\$1\"
      else
        SHA=\$(sha256 -q \"\$R/usr/local/bin/keel-derper\")
      fi
    else
      SHA=\"none\"
    fi
    ACTIVE=0
    case \"$init_sys\" in
      systemd)
        if systemctl is-active --quiet \"$service\" 2>/dev/null; then ACTIVE=1; fi
        ;;
      openrc)
        if rc-service \"$service\" status >/dev/null 2>&1; then ACTIVE=1; fi
        ;;
      dinit)
        if dinitctl is-started \"$service\" >/dev/null 2>&1; then ACTIVE=1; fi
        ;;
      freebsd)
        if service \"$service\" onestatus >/dev/null 2>&1; then ACTIVE=1; fi
        ;;
    esac
    DPID=\"\"
    GO_DERPER=0
    if [ \"$init_sys\" = \"freebsd\" ]; then
      _ps_hdr=1
      while read -r _p _u _cmd _rest; do
        if [ \"\$_ps_hdr\" = \"1\" ]; then _ps_hdr=0; continue; fi
        [ \"\$_u\" = \"0\" ] || continue
        case \"\$_cmd\" in
          /usr/local/bin/keel-derper|keel-derper)
            [ -n \"\$DPID\" ] || DPID=\"\$_p\"
            ;;
          derper|*/derper)
            GO_DERPER=1
            ;;
        esac
      done <<EOF_PS
\$(ps -axww -o pid,uid,args 2>/dev/null || true)
EOF_PS
    else
      _init_mnt=\$(readlink /proc/1/ns/mnt 2>/dev/null || true)
      for p in \$(pidof keel-derper 2>/dev/null || true); do
        if [ -n \"\$_init_mnt\" ] && [ -L \"/proc/\$p/ns/mnt\" ]; then
          _pmnt=\$(readlink \"/proc/\$p/ns/mnt\" 2>/dev/null || true)
          [ -z \"\$_pmnt\" ] || [ \"\$_pmnt\" = \"\$_init_mnt\" ] || continue
        fi
        _uid=\"\"
        if [ ! -r \"/proc/\$p/status\" ]; then
          [ -d \"/proc/\$p\" ] && _uid=\"0\" || true
          [ -n \"\$_uid\" ] || continue
        else
          while read -r _k _v _rest; do
            if [ \"\$_k\" = \"Uid:\" ]; then
              _uid=\"\$_v\"
              break
            fi
          done < \"/proc/\$p/status\" 2>/dev/null || true
          if [ -z \"\$_uid\" ]; then
            [ -d \"/proc/\$p\" ] && _uid=\"0\" || true
            [ -n \"\$_uid\" ] || continue
          fi
        fi
        [ \"\$_uid\" = \"0\" ] || continue
        cmdline=\$(tr \"\\0\" \" \" 2>/dev/null < \"/proc/\$p/cmdline\" || true)
        case \"\$cmdline\" in
          /usr/local/bin/keel-derper\\ *|keel-derper\\ *) DPID=\"\$p\"; break ;;
        esac
      done
      for p in \$(pidof derper 2>/dev/null || true); do
        if [ -n \"\$_init_mnt\" ] && [ -L \"/proc/\$p/ns/mnt\" ]; then
          _pmnt=\$(readlink \"/proc/\$p/ns/mnt\" 2>/dev/null || true)
          [ -z \"\$_pmnt\" ] || [ \"\$_pmnt\" = \"\$_init_mnt\" ] || continue
        fi
        _uid=\"\"
        if [ ! -r \"/proc/\$p/status\" ]; then
          [ -d \"/proc/\$p\" ] && _uid=\"0\" || true
          [ -n \"\$_uid\" ] || continue
        else
          while read -r _k _v _rest; do
            if [ \"\$_k\" = \"Uid:\" ]; then
              _uid=\"\$_v\"
              break
            fi
          done < \"/proc/\$p/status\" 2>/dev/null || true
          if [ -z \"\$_uid\" ]; then
            [ -d \"/proc/\$p\" ] && _uid=\"0\" || true
            [ -n \"\$_uid\" ] || continue
          fi
        fi
        if [ \"\$_uid\" = \"0\" ]; then
          GO_DERPER=1
          break
        fi
      done
    fi
    HEALTH=0
    if command -v curl >/dev/null 2>&1; then
      if curl -ksf --max-time 3 \"https://127.0.0.1:${derp_port}/derp/latency-check\" >/dev/null 2>&1; then
        HEALTH=1
      fi
    elif command -v fetch >/dev/null 2>&1; then
      if fetch -q -T 3 --no-verify-peer --no-verify-hostname -o /dev/null \"https://127.0.0.1:${derp_port}/derp/latency-check\" >/dev/null 2>&1; then
        HEALTH=1
      fi
    fi
    echo \"\$ARCH \$SHA \$ACTIVE \${DPID:-none} \$GO_DERPER \$HEALTH\"
  ") || die "[derp] $host: remote probe failed"

  set -f
  # shellcheck disable=SC2086
  set -- $probe
  set +f
  [ "$#" -eq 6 ] || die "[derp] $host: unexpected remote probe output ($# fields)"
  local r_arch="$1" r_sha="$2" r_active="$3" r_dpid="$4" r_go_derper="$5" r_health="$6"
  [ "$r_arch" = "$arch" ] || die "[derp] $host: remote arch '$r_arch' != expected '$arch'"

  if [ "$r_go_derper" = "1" ]; then
    if [ "$DRY_RUN" = "1" ]; then
      printf '  [%-7s] %-7s (%s/%s): BLOCKED (legacy Go derper process still running)\n' "derp" "$host" "$arch" "$init_sys"
      return 0
    fi
    die "[derp] $host: legacy Go derper process still running; complete initial cutover first"
  fi

  local r_short state_label
  r_short=$(printf '%s' "$r_sha" | cut -c1-8)
  if [ "$r_active" = "1" ] && [ "$r_dpid" != "none" ] && [ "$r_health" = "1" ]; then
    state_label="Active"
  else
    state_label="Unhealthy(act=${r_active},pid=${r_dpid},http=${r_health})"
  fi

  if [ "$DRY_RUN" = "1" ]; then
    if [ "$FORCE" = "0" ] && [ "$r_sha" = "$want_sha" ] && [ "$state_label" = "Active" ]; then
      printf '  [%-7s] %-7s (%s/%s): WOULD-SKIP (up-to-date %s, %s, %s)\n' "derp" "$host" "$arch" "$init_sys" "$want_short" "$service" "$state_label"
    else
      printf '  [%-7s] %-7s (%s/%s): WOULD-UPDATE (%s -> %s, svc=%s, state=%s)\n' "derp" "$host" "$arch" "$init_sys" "$r_short" "$want_short" "$service" "$state_label"
    fi
    return 0
  fi

  if [ "$FORCE" = "0" ] && [ "$r_sha" = "$want_sha" ] && [ "$state_label" = "Active" ]; then
    printf '  [%-7s] %-7s: UP-TO-DATE (%s, %s, Active)\n' "derp" "$host" "$want_short" "$service"
    return 0
  fi

  local derp_restart_cmd derp_stop_cmd
  case "$init_sys" in
    systemd) derp_restart_cmd="systemctl restart $service" ; derp_stop_cmd="systemctl stop $service" ;;
    openrc)  derp_restart_cmd="rc-service $service restart" ; derp_stop_cmd="rc-service $service stop" ;;
    dinit)   derp_restart_cmd="dinitctl restart $service" ; derp_stop_cmd="dinitctl stop $service" ;;
    freebsd) derp_restart_cmd="service $service restart" ; derp_stop_cmd="service $service stop" ;;
  esac

  printf '  [%-7s] %-7s: UPDATING keel-derper (%s -> %s, %s/%s)...\n' "derp" "$host" "$r_short" "$want_short" "$init_sys" "$service"
  stream_derp_to_node_stage "$host" "$use_sudo" "$local_bin" || die "[derp] $host: stage stream failed"
  interrupted_exit

  local up_rc=0
  run_node_root_cmd "$host" "$use_sudo" "
    $r_snip
    TMP_BIN=\"\"
    RB=\"\$R/var/run/keel-derper-rollback\"
    SD=\"\$R/var/run/keel-derper-deploy\"
    BIN=\"\$R/usr/local/bin/keel-derper\"
    cleanup_derp_deploy() { rm -rf \"\$SD\"; [ -z \"\$TMP_BIN\" ] || rm -f \"\$TMP_BIN\"; }
    trap cleanup_derp_deploy EXIT
    trap \"exit 129\" HUP
    trap \"exit 130\" INT
    trap \"exit 143\" TERM
    derp_http_ok() {
      if command -v curl >/dev/null 2>&1; then
        curl -ksf --max-time 3 \"https://127.0.0.1:${derp_port}/derp/latency-check\" >/dev/null 2>&1
      elif command -v fetch >/dev/null 2>&1; then
        fetch -q -T 3 --no-verify-peer --no-verify-hostname -o /dev/null \"https://127.0.0.1:${derp_port}/derp/latency-check\" >/dev/null 2>&1
      else
        return 1
      fi
    }
    listener_owned_by() {
      _lp_pid=\"\$1\"
      if [ \"$init_sys\" = \"freebsd\" ]; then
        _lp_hdr=1
        while read -r _u _c _p _fd _proto _rest; do
          if [ \"\$_lp_hdr\" = \"1\" ]; then _lp_hdr=0; continue; fi
          if [ \"\$_p\" = \"\$_lp_pid\" ]; then
            case \"\$_proto\" in
              tcp*) return 0 ;;
            esac
          fi
        done <<EOF_SS
\$(sockstat -46 -l -p \"\$2\" 2>/dev/null || true)
EOF_SS
        return 1
      fi
      _lp_port_hex=\$(printf \"%04X\" \"\$2\")
      _lp_inodes=\" \"
      for _lp_fd in /proc/\$_lp_pid/fd/*; do
        _lp_link=\$(readlink \"\$_lp_fd\" 2>/dev/null || true)
        case \"\$_lp_link\" in
          socket:\[*\])
            _lp_inode=\${_lp_link#socket:[}
            _lp_inode=\${_lp_inode%]}
            _lp_inodes=\"\$_lp_inodes\$_lp_inode \"
            ;;
        esac
      done
      for _lp_file in /proc/net/tcp /proc/net/tcp6; do
        [ -r \"\$_lp_file\" ] || continue
        while read -r _lp_sl _lp_local _lp_rem _lp_st _lp_rest; do
          [ \"\$_lp_st\" = \"0A\" ] || continue
          case \"\$_lp_local\" in
            *:\"\$_lp_port_hex\") ;;
            *) continue ;;
          esac
          _lp_inode=\$(printf \"%s\\n\" \"\$_lp_rest\" | awk \"{print \\\$6}\")
          case \"\$_lp_inodes\" in
            *\" \$_lp_inode \"*) return 0 ;;
          esac
        done < \"\$_lp_file\"
      done
      return 1
    }
    [ -d \"\$SD\" ] && [ ! -L \"\$SD\" ]
    [ -f \"\$SD/keel-derper.new\" ] && [ ! -L \"\$SD/keel-derper.new\" ]
    if command -v sha256sum >/dev/null 2>&1; then
      set -- \$(sha256sum \"\$SD/keel-derper.new\")
      _st_sha=\"\$1\"
    else
      _st_sha=\$(sha256 -q \"\$SD/keel-derper.new\")
    fi
    [ \"\$_st_sha\" = \"$want_sha\" ]
    mkdir -p \"\$R/usr/local/bin\"
    if ! mkdir -m 0700 \"\$RB\" 2>/dev/null; then
      if [ -f \"\$RB/applied\" ] && [ ! -L \"\$RB/applied\" ]; then
        echo \"PREVIOUS_ROLLBACK_PENDING: \$RB/applied exists from an interrupted keel-derper deployment; restore or remove it manually before retrying\" >&2
      else
        echo \"STALE_ROLLBACK_DIR: \$RB already exists; remove it manually before retrying\" >&2
      fi
      exit 75
    fi
    printf \"%s\\n\" \"$rb_token\" > \"\$RB/owner\" || exit 1
    if [ -f \"\$BIN\" ] && [ ! -L \"\$BIN\" ]; then
      ln -f \"\$BIN\" \"\${BIN}.prev\" 2>/dev/null || cp -fp \"\$BIN\" \"\${BIN}.prev\"
      [ -f \"\${BIN}.prev\" ] || { echo \"DERP_BACKUP_FAILED\" >&2; exit 1; }
    else
      : > \"\$RB/bin.absent\"
    fi
    TMP_BIN=\$(mktemp \"\$R/usr/local/bin/.keel-derper.tmp.XXXXXX\")
    cp -f \"\$SD/keel-derper.new\" \"\$TMP_BIN\"
    chown -h 0:0 \"\$TMP_BIN\" 2>/dev/null || true
    chmod 0755 \"\$TMP_BIN\"
    rm -rf \"\$SD\"
    [ ! -L \"\$BIN\" ] && [ ! -d \"\$BIN\" ]
    : > \"\$RB/applied\"
    mv -f \"\$TMP_BIN\" \"\$BIN\"
    TMP_BIN=\"\"
    OLD_PID=\"\"
    if [ \"$init_sys\" = \"freebsd\" ]; then
      _ps_hdr=1
      while read -r _p _u _cmd _rest; do
        if [ \"\$_ps_hdr\" = \"1\" ]; then _ps_hdr=0; continue; fi
        [ \"\$_u\" = \"0\" ] || continue
        case \"\$_cmd\" in
          /usr/local/bin/keel-derper|keel-derper)
            OLD_PID=\"\$_p\"
            break
            ;;
        esac
      done <<EOF_PS
\$(ps -axww -o pid,uid,args 2>/dev/null || true)
EOF_PS
    else
      _init_mnt=\$(readlink /proc/1/ns/mnt 2>/dev/null || true)
      for p in \$(pidof keel-derper 2>/dev/null || true); do
        if [ -n \"\$_init_mnt\" ] && [ -L \"/proc/\$p/ns/mnt\" ]; then
          _pmnt=\$(readlink \"/proc/\$p/ns/mnt\" 2>/dev/null || true)
          [ -z \"\$_pmnt\" ] || [ \"\$_pmnt\" = \"\$_init_mnt\" ] || continue
        fi
        _uid=\"\"
        if [ ! -r \"/proc/\$p/status\" ]; then
          [ -d \"/proc/\$p\" ] && _uid=\"0\" || true
          [ -n \"\$_uid\" ] || continue
        else
          while read -r _k _v _rest; do
            if [ \"\$_k\" = \"Uid:\" ]; then
              _uid=\"\$_v\"
              break
            fi
          done < \"/proc/\$p/status\" 2>/dev/null || true
          if [ -z \"\$_uid\" ]; then
            [ -d \"/proc/\$p\" ] && _uid=\"0\" || true
            [ -n \"\$_uid\" ] || continue
          fi
        fi
        [ \"\$_uid\" = \"0\" ] || continue
        cmdline=\$(tr \"\\0\" \" \" 2>/dev/null < \"/proc/\$p/cmdline\" || true)
        case \"\$cmdline\" in
          /usr/local/bin/keel-derper\\ *|keel-derper\\ *) OLD_PID=\"\$p\"; break ;;
        esac
      done
    fi
    $derp_restart_cmd
    i=0
    while [ \"\$i\" -lt 20 ]; do
      NEW_PID=\"\"
      if [ \"$init_sys\" = \"freebsd\" ]; then
        _ps_hdr=1
        while read -r _p _u _cmd _rest; do
          if [ \"\$_ps_hdr\" = \"1\" ]; then _ps_hdr=0; continue; fi
          [ \"\$_u\" = \"0\" ] || continue
          case \"\$_cmd\" in
            /usr/local/bin/keel-derper|keel-derper)
              if [ \"\$_p\" != \"\$OLD_PID\" ]; then
                NEW_PID=\"\$_p\"
                break
              fi
              ;;
          esac
        done <<EOF_PS
\$(ps -axww -o pid,uid,args 2>/dev/null || true)
EOF_PS
      else
        for p in \$(pidof keel-derper 2>/dev/null || true); do
          if [ -n \"\$_init_mnt\" ] && [ -L \"/proc/\$p/ns/mnt\" ]; then
            _pmnt=\$(readlink \"/proc/\$p/ns/mnt\" 2>/dev/null || true)
            [ -z \"\$_pmnt\" ] || [ \"\$_pmnt\" = \"\$_init_mnt\" ] || continue
          fi
          _uid=\"\"
          if [ ! -r \"/proc/\$p/status\" ]; then
            [ -d \"/proc/\$p\" ] && _uid=\"0\" || true
            [ -n \"\$_uid\" ] || continue
          else
            while read -r _k _v _rest; do
              if [ \"\$_k\" = \"Uid:\" ]; then
                _uid=\"\$_v\"
                break
              fi
            done < \"/proc/\$p/status\" 2>/dev/null || true
            if [ -z \"\$_uid\" ]; then
              [ -d \"/proc/\$p\" ] && _uid=\"0\" || true
              [ -n \"\$_uid\" ] || continue
            fi
          fi
          [ \"\$_uid\" = \"0\" ] || continue
          cmdline=\$(tr \"\\0\" \" \" 2>/dev/null < \"/proc/\$p/cmdline\" || true)
          case \"\$cmdline\" in
            /usr/local/bin/keel-derper\\ *|keel-derper\\ *)
              if [ \"\$p\" != \"\$OLD_PID\" ]; then
                NEW_PID=\"\$p\"
                break
              fi
              ;;
          esac
        done
      fi
      if [ -n \"\$NEW_PID\" ] && listener_owned_by \"\$NEW_PID\" \"$derp_port\" && derp_http_ok; then
        rm -f \"\${BIN}.prev\"
        if [ \"\$(cat \"\$RB/owner\" 2>/dev/null || true)\" = \"$rb_token\" ]; then rm -rf \"\$RB\"; fi
        echo \"ACTIVE_OK \$i\"
        exit 0
      fi
      i=\$((i + 1))
      sleep 1
    done
    echo \"TIMEOUT\" >&2
    exit 1
  " || up_rc=$?

  if [ "$up_rc" -eq 75 ]; then
    die "[derp] $host: previous rollback pending; restore or remove /var/run/keel-derper-rollback manually before retrying"
  fi
  if [ "${INTERRUPTED:-0}" != "0" ] && [ "$up_rc" -eq 0 ]; then
    warn "[derp] $host: interrupted by signal $INTERRUPTED during update; attempting rollback"
    up_rc="$INTERRUPTED"
  fi
  if [ "$up_rc" -ne 0 ]; then
    warn "[derp] $host: failed health check within 20s; checking whether rollback is needed..."
    local derp_rb_rc=0
    run_node_root_cmd "$host" "$use_sudo" "
      $r_snip
      RB=\"\$R/var/run/keel-derper-rollback\"
      BIN=\"\$R/usr/local/bin/keel-derper\"
      trap \"\" HUP INT TERM
      if [ -d \"\$RB\" ] && [ ! -L \"\$RB\" ]; then
        if [ ! -f \"\$RB/owner\" ] || [ \"\$(cat \"\$RB/owner\" 2>/dev/null || true)\" != \"$rb_token\" ]; then
          echo \"DERP_ROLLBACK_NOT_OWNED: \$RB belongs to another deployment\" >&2
          exit 1
        fi
      fi
      derp_http_ok() {
        if command -v curl >/dev/null 2>&1; then
          curl -ksf --max-time 3 \"https://127.0.0.1:${derp_port}/derp/latency-check\" >/dev/null 2>&1
        elif command -v fetch >/dev/null 2>&1; then
          fetch -q -T 3 --no-verify-peer --no-verify-hostname -o /dev/null \"https://127.0.0.1:${derp_port}/derp/latency-check\" >/dev/null 2>&1
        else
          return 1
        fi
      }
      listener_owned_by() {
        _lp_pid=\"\$1\"
        if [ \"$init_sys\" = \"freebsd\" ]; then
          _lp_hdr=1
          while read -r _u _c _p _fd _proto _rest; do
            if [ \"\$_lp_hdr\" = \"1\" ]; then _lp_hdr=0; continue; fi
            if [ \"\$_p\" = \"\$_lp_pid\" ]; then
              case \"\$_proto\" in
                tcp*) return 0 ;;
              esac
            fi
          done <<EOF_SS
\$(sockstat -46 -l -p \"\$2\" 2>/dev/null || true)
EOF_SS
          return 1
        fi
        _lp_port_hex=\$(printf \"%04X\" \"\$2\")
        _lp_inodes=\" \"
        for _lp_fd in /proc/\$_lp_pid/fd/*; do
          _lp_link=\$(readlink \"\$_lp_fd\" 2>/dev/null || true)
          case \"\$_lp_link\" in
            socket:\[*\])
              _lp_inode=\${_lp_link#socket:[}
              _lp_inode=\${_lp_inode%]}
              _lp_inodes=\"\$_lp_inodes\$_lp_inode \"
              ;;
          esac
        done
        for _lp_file in /proc/net/tcp /proc/net/tcp6; do
          [ -r \"\$_lp_file\" ] || continue
          while read -r _lp_sl _lp_local _lp_rem _lp_st _lp_rest; do
            [ \"\$_lp_st\" = \"0A\" ] || continue
            case \"\$_lp_local\" in
              *:\"\$_lp_port_hex\") ;;
              *) continue ;;
            esac
            _lp_inode=\$(printf \"%s\\n\" \"\$_lp_rest\" | awk \"{print \\\$6}\")
            case \"\$_lp_inodes\" in
              *\" \$_lp_inode \"*) return 0 ;;
            esac
          done < \"\$_lp_file\"
        done
        return 1
      }
      if [ -d \"\$RB\" ] && [ ! -L \"\$RB\" ] && [ -f \"\$RB/applied\" ] && [ ! -L \"\$RB/applied\" ]; then
        rc=0
        NO_PREV_BIN=0
        if [ -f \"\$RB/bin.absent\" ] && [ ! -L \"\$RB/bin.absent\" ]; then
          NO_PREV_BIN=1
          $derp_stop_cmd 2>/dev/null || true
          rm -f \"\$BIN\" || { echo \"DERP_ROLLBACK_REMOVE_FAILED\" >&2; rc=1; }
        elif [ -f \"\${BIN}.prev\" ] && [ ! -L \"\${BIN}.prev\" ] && [ ! -L \"\$BIN\" ] && [ ! -d \"\$BIN\" ]; then
          mv -f \"\${BIN}.prev\" \"\$BIN\" || { echo \"DERP_ROLLBACK_RESTORE_FAILED\" >&2; rc=1; }
        else
          echo \"DERP_ROLLBACK_MISSING_PREV\" >&2
          rc=1
        fi
        if [ \"\$rc\" = \"0\" ] && [ \"\$NO_PREV_BIN\" = \"0\" ]; then
          $derp_restart_cmd || { echo \"DERP_ROLLBACK_RESTART_FAILED\" >&2; rc=1; }
        fi
        if [ \"\$rc\" = \"0\" ] && [ \"\$NO_PREV_BIN\" = \"1\" ]; then
          :
        elif [ \"\$rc\" = \"0\" ]; then
          rb_ok=0
          rb_i=0
          _init_mnt=\$(readlink /proc/1/ns/mnt 2>/dev/null || true)
          while [ \"\$rb_i\" -lt 20 ]; do
            rb_pid=\"\"
            if [ \"$init_sys\" = \"freebsd\" ]; then
              _ps_hdr=1
              while read -r _p _u _cmd _rest; do
                if [ \"\$_ps_hdr\" = \"1\" ]; then _ps_hdr=0; continue; fi
                [ \"\$_u\" = \"0\" ] || continue
                case \"\$_cmd\" in
                  /usr/local/bin/keel-derper|keel-derper)
                    if listener_owned_by \"\$_p\" \"$derp_port\"; then rb_pid=\"\$_p\"; break; fi
                    ;;
                esac
              done <<EOF_PS
\$(ps -axww -o pid,uid,args 2>/dev/null || true)
EOF_PS
            else
              for p in \$(pidof keel-derper 2>/dev/null || true); do
                if [ -n \"\$_init_mnt\" ] && [ -L \"/proc/\$p/ns/mnt\" ]; then
                  _pmnt=\$(readlink \"/proc/\$p/ns/mnt\" 2>/dev/null || true)
                  [ -z \"\$_pmnt\" ] || [ \"\$_pmnt\" = \"\$_init_mnt\" ] || continue
                fi
                if listener_owned_by \"\$p\" \"$derp_port\"; then rb_pid=\"\$p\"; break; fi
              done
            fi
            if [ -n \"\$rb_pid\" ] && derp_http_ok; then
              rb_ok=1
              break
            fi
            rb_i=\$((rb_i + 1))
            sleep 1
          done
          [ \"\$rb_ok\" = \"1\" ] || { echo \"DERP_ROLLBACK_HEALTH_FAILED\" >&2; rc=1; }
        fi
        if [ \"\$rc\" = \"0\" ]; then
          rm -f \"\${BIN}.prev\"
          rm -rf \"\$RB\"
          if [ \"\$NO_PREV_BIN\" = \"1\" ]; then exit 76; fi
        else
          echo \"DERP_ROLLBACK_FAILED\" >&2
        fi
        exit \"\$rc\"
      else
        rm -f \"\${BIN}.prev\"
        rm -rf \"\$RB\"
      fi
    " || derp_rb_rc=$?
    if [ "$derp_rb_rc" -eq 76 ]; then
      die "[derp] $host: keel-derper deployment failed; removed broken binary (no previous binary existed)"
    fi
    if [ "$derp_rb_rc" -ne 0 ]; then
      die "[derp] $host: keel-derper deployment failed AND rollback failed (rc=$derp_rb_rc); manual recovery required"
    fi
    die "[derp] $host: keel-derper deployment failed; previous binary restored and healthy"
  fi
  printf '  [%-7s] %-7s: UPDATED OK (%s, %s, Active)\n' "derp" "$host" "$want_short" "$service"
}

run_derp_stage() {
  local entry host any=0
  stage_enabled "derp" || return 0
  set -f
  for entry in ${FLEET_DERP_RELAYS:-}; do
    set +f
    host="${entry%%:*}"
    node_selected "$host" || { set -f; continue; }
    if [ "$any" = "0" ]; then
      log "=== Stage: derp ==="
      any=1
    fi
    interrupted_exit
    deploy_derp_one "$entry"
    interrupted_exit
    set -f
  done
  set +f
}

ctrl_remote_root_snippet() {
  if [ "${KEEL_DEPLOY_CONTROL_TEST_ROOTS:-0}" = "1" ]; then
    printf '%s' 'R="${KEEL_DEPLOY_CONTROL_NODE_ROOT:-}"; case "$R" in ""|*[!A-Za-z0-9._/-]*|*/../*|*/..|*/./*|*/.|*//*) echo INVALID_TEST_NODE_ROOT >&2; exit 1 ;; /*/*) [ -d "$R" ] && [ ! -L "$R" ] || { echo MISSING_TEST_NODE_ROOT >&2; exit 1; } ;; *) echo INVALID_TEST_NODE_ROOT >&2; exit 1 ;; esac'
  else
    printf '%s' 'R=""'
  fi
}

validate_ctrl_clean_path() {
  local p="$1"
  case "$p" in
    /*/*) ;;
    *) return 1 ;;
  esac
  case "$p" in
    */../*|*/..|*/./*|*/.|*//*|*[!A-Za-z0-9._/-]*) return 1 ;;
  esac
  return 0
}

verify_control_health_json() {
  # $1 = JSON text, $2 = require_state_readable (1|0, default 0)
  printf '%s' "$1" | python3 -c '
import json, sys
req_state = sys.argv[1] == "1"
try:
    d = json.load(sys.stdin)
except Exception:
    sys.exit(1)
if not isinstance(d, dict):
    sys.exit(1)
if d.get("status") != "ok" or d.get("manifestValid") is not True:
    sys.exit(1)
sr = d.get("stateReadable")
if not isinstance(sr, bool):
    sys.exit(1)
if req_state and sr is not True:
    sys.exit(1)
' "${2:-0}" >/dev/null 2>&1
}

evaluate_control_quorum() {
  # $1 = newline-delimited "host|ha_status_line", $2 = space-separated expected hosts
  printf '%s' "$1" | python3 -c '
import sys
lines = [ln.rstrip("\n") for ln in sys.stdin if ln.strip()]
want = [h for h in sys.argv[1].split() if h]
want_set = set(want)
nodes = {}
ssh_failed = []
probe_errors = []
ha_unavail = []
for ln in lines:
    host, _, rest = ln.partition("|")
    s = rest.strip()
    if s == "__ssh_fail__":
        if host in want_set:
            ssh_failed.append(host)
        nodes[host] = {}
        continue
    if s == "__probe_error__":
        if host in want_set:
            probe_errors.append(host)
        nodes[host] = {}
        continue
    if s == "__ha_unavailable__":
        if host in want_set:
            ha_unavail.append(host)
        nodes[host] = {}
        continue
    kv = {}
    for tok in s.split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            kv[k] = v
    nodes[host] = kv

# Split-brain checks inspect EVERY probed line (including --exclude hosts probed read-only).
leaders = [h for h, kv in nodes.items() if kv.get("role") == "leader"]
active_svcs = [h for h, kv in nodes.items() if kv.get("service") == "active"]
non_leader_active = [h for h, kv in nodes.items() if kv.get("service") == "active" and kv.get("role") != "leader"]
if len(leaders) > 1:
    print("SPLIT_BRAIN multiple_leaders=" + ",".join(sorted(leaders)))
    sys.exit(0)
if len(active_svcs) > 1:
    print("SPLIT_BRAIN multiple_active_services=" + ",".join(sorted(active_svcs)))
    sys.exit(0)
if len(leaders) == 1 and len(active_svcs) == 1 and leaders[0] != active_svcs[0]:
    print("SPLIT_BRAIN leader=%s_but_active_service=%s" % (leaders[0], active_svcs[0]))
    sys.exit(0)
if non_leader_active:
    print("SPLIT_BRAIN non_leader_active_service=" + ",".join(sorted(non_leader_active)))
    sys.exit(0)

errs = []
if probe_errors:
    errs.append("probe_error:" + ",".join(sorted(probe_errors)))
if ssh_failed:
    errs.append("ssh_fail:" + ",".join(sorted(ssh_failed)))
if ha_unavail:
    errs.append("ha_unavailable:" + ",".join(sorted(ha_unavail)))
missing = sorted(want_set - set(nodes.keys()))
if missing:
    errs.append("missing:" + ",".join(missing))
want_leaders = [h for h in want if nodes.get(h, {}).get("role") == "leader"]
if len(want_leaders) != 1:
    errs.append("leaders=" + (",".join(want_leaders) if want_leaders else "none"))
leader = want_leaders[0] if len(want_leaders) == 1 else ""
terms = set()
min_lease = None
for h in want:
    kv = nodes.get(h, {})
    if not kv:
        continue
    rep_node = kv.get("node", "")
    if rep_node != h:
        errs.append(h + ":node_mismatch=" + (rep_node or "?"))
    role = kv.get("role", "?")
    if role not in ("leader", "follower"):
        errs.append(h + ":role=" + role)
    if leader and kv.get("leader") != leader:
        errs.append(h + ":leader=" + kv.get("leader", "?"))
    term = kv.get("term", "")
    if not term or not term.isdigit():
        errs.append(h + ":term=" + (term or "?"))
    else:
        terms.add(term)
    if kv.get("quorum_lost_since") != "0":
        errs.append(h + ":quorum_lost=" + kv.get("quorum_lost_since", "?"))
    if kv.get("unhealthy_since") != "0":
        errs.append(h + ":unhealthy=" + kv.get("unhealthy_since", "?"))
    svc = kv.get("service", "?")
    if h == leader:
        if svc != "active":
            errs.append(h + ":leader_service=" + svc)
    elif svc != "inactive":
        errs.append(h + ":follower_service=" + svc)
    if kv.get("daemon") != "active":
        errs.append(h + ":ha_daemon=" + kv.get("daemon", "?"))
    try:
        until = int(kv.get("lease_until", "0"))
        now = int(kv.get("now", "0"))
        lease_secs = int(kv.get("lease_secs", "0"))
        last_hb = int(kv.get("last_heartbeat", "0"))
        if now <= 0 or until <= now:
            errs.append(h + ":lease_expired")
        if lease_secs <= 0 or last_hb <= 0 or last_hb > now + 5 or now - last_hb > lease_secs:
            errs.append(h + ":heartbeat_stale")
        rem = until - now
        min_lease = rem if min_lease is None else min(min_lease, rem)
    except Exception:
        errs.append(h + ":lease=parse")
if len(terms) > 1:
    errs.append("term_mismatch=" + ",".join(sorted(terms)))
if errs:
    print("FAIL " + "; ".join(errs))
else:
    term = next(iter(terms)) if terms else "0"
    print("OK leader=%s term=%s lease=%ss" % (leader, term, min_lease if min_lease is not None else 0))
' "$2"
}

probe_control_one() {
  # $1 = node, $2 = init_sys (openrc|systemd), $3 = use_sudo (0|1)
  local node="$1" init_sys="$2" use_sudo="$3"
  local iha_rel ictrl_rel r_snip
  r_snip=$(ctrl_remote_root_snippet)
  case "$init_sys" in
    systemd)
      iha_rel="/etc/systemd/system/keel-control-ha.service"
      ictrl_rel="/etc/systemd/system/keel-control.service"
      ;;
    openrc)
      iha_rel="/etc/init.d/keel-control-ha"
      ictrl_rel="/etc/init.d/keel-control"
      ;;
    *) die "[control] $node: unsupported init '$init_sys'" ;;
  esac
  run_node_root_cmd "$node" "$use_sudo" "
    $r_snip
    ARCH=\$(uname -m)
    sha_or_none() {
      if [ -f \"\$1\" ] && [ ! -L \"\$1\" ] && [ -r \"\$1\" ]; then
        set -- \$(sha256sum \"\$1\")
        printf \"%s\" \"\$1\"
      else
        printf \"none\"
      fi
    }
    BIN_SHA=\$(sha_or_none \"\$R/usr/local/bin/keel-control\")
    HA_SHA=\$(sha_or_none \"\$R/usr/local/bin/keel-control-ha.sh\")
    BK_SHA=\$(sha_or_none \"\$R/usr/local/bin/keel-control-backup\")
    IHA_SHA=\$(sha_or_none \"\$R$iha_rel\")
    if [ \"$init_sys\" = \"systemd\" ] && [ -L \"\$R$ictrl_rel\" ]; then
      ICTRL_SHA=\"symlink\"
    else
      ICTRL_SHA=\$(sha_or_none \"\$R$ictrl_rel\")
    fi
    HA_ENV_P=\"\"
    for _hec in \"\$R/etc/keelscale/ha.env\" \"\$R/usr/local/etc/keelscale/ha.env\"; do
      if [ -L \"\$_hec\" ]; then
        echo \"SYMLINKED_HA_ENV:\$_hec\" >&2
        exit 1
      fi
      if [ -e \"\$_hec\" ] && [ ! -f \"\$_hec\" ]; then
        echo \"NON_REGULAR_HA_ENV:\$_hec\" >&2
        exit 1
      fi
    done
    if [ -f \"\$R/etc/keelscale/ha.env\" ]; then
      HA_ENV_P=\"\$R/etc/keelscale/ha.env\"
    elif [ -f \"\$R/usr/local/etc/keelscale/ha.env\" ]; then
      HA_ENV_P=\"\$R/usr/local/etc/keelscale/ha.env\"
    fi
    file_uid() {
      stat -c \"%u\" \"\$1\" 2>/dev/null || stat -f \"%u\" \"\$1\" 2>/dev/null || true
    }
    _tab=\$(printf \"\\t\")
    _cr=\$(printf \"\\r\")
    _sq=\$(printf \"\\\\047\")
    trim_ws() {
      _tw=\"\$1\"
      while :; do
        case \"\$_tw\" in
          \" \"*|\"\$_tab\"*|\"\$_cr\"*) _tw=\"\${_tw#?}\" ;;
          *\" \"|*\"\$_tab\"|*\"\$_cr\") _tw=\"\${_tw%?}\" ;;
          *) break ;;
        esac
      done
      printf \"%s\" \"\$_tw\"
    }
    parse_env_val() {
      _raw=\"\$1\"
      while :; do
        case \"\$_raw\" in
          *\"\$_cr\") _raw=\"\${_raw%?}\" ;;
          *) break ;;
        esac
      done
      case \"\$_raw\" in *\"\$_cr\"*) return 1 ;; esac
      if [ -z \"\$_raw\" ]; then
        printf \"\"
        return 0
      fi
      case \"\$_raw\" in
        \" \"*|\"\$_tab\"*)
          _lead_trim=\$(trim_ws \"\$_raw\")
          case \"\$_lead_trim\" in
            \"\"|\\#*) printf \"\"; return 0 ;;
          esac
          ;;
      esac
      _pv=\$(trim_ws \"\$_raw\")
      case \"\$_pv\" in
        \\\"*)
          _pv=\"\${_pv#\\\"}\"
          case \"\$_pv\" in
            *\\\"*)
              _val=\"\${_pv%%\\\"*}\"
              _rest_raw=\"\${_pv#*\\\"}\"
              case \"\$_val\" in *\\\\*) return 1 ;; esac
              if [ -n \"\$_rest_raw\" ]; then
                case \"\$_rest_raw\" in \" \"*|\"\$_tab\"*) ;; *) return 1 ;; esac
                _after=\$(trim_ws \"\$_rest_raw\")
                case \"\$_after\" in \"\"|\\#*) ;; *) return 1 ;; esac
              fi
              _pv=\"\$_val\"
              ;;
            *) return 1 ;;
          esac
          ;;
        \"\$_sq\"*)
          _pv=\"\${_pv#\"\$_sq\"}\"
          case \"\$_pv\" in
            *\"\$_sq\"*)
              _val=\"\${_pv%%\"\$_sq\"*}\"
              _rest_raw=\"\${_pv#*\"\$_sq\"}\"
              if [ -n \"\$_rest_raw\" ]; then
                case \"\$_rest_raw\" in \" \"*|\"\$_tab\"*) ;; *) return 1 ;; esac
                _after=\$(trim_ws \"\$_rest_raw\")
                case \"\$_after\" in \"\"|\\#*) ;; *) return 1 ;; esac
              fi
              _pv=\"\$_val\"
              ;;
            *) return 1 ;;
          esac
          ;;
        *)
          _clean=\"\"
          _rem=\"\$_pv\"
          while [ -n \"\$_rem\" ]; do
            case \"\$_rem\" in
              \" #\"*|\"\$_tab#\"*) break ;;
            esac
            _rest=\"\${_rem#?}\"
            _ch=\"\${_rem%\"\$_rest\"}\"
            _clean=\"\${_clean}\${_ch}\"
            _rem=\"\$_rest\"
          done
          _pv=\$(trim_ws \"\$_clean\")
          case \"\$_pv\" in *\\\"*|*\"\$_sq\"*|*\\\\*|*\" \"*|*\"\$_tab\"*) return 1 ;; esac
          ;;
      esac
      printf \"%s\" \"\$_pv\"
    }
    MAN_P=\"\"
    NK_P=\"\"
    ST_P=\"\"
    ST_LEGACY_P=\"\"
    if [ -n \"\$HA_ENV_P\" ]; then
      [ -r \"\$HA_ENV_P\" ] || { echo \"UNREADABLE_HA_ENV\" >&2; exit 1; }
      _hd=\$(dirname \"\$HA_ENV_P\")
      [ -d \"\$_hd\" ] && [ ! -L \"\$_hd\" ] || { echo \"UNTRUSTED_HA_ENV_DIR:\$_hd\" >&2; exit 1; }
      _my_uid=\$(id -u)
      [ \"\$(file_uid \"\$HA_ENV_P\")\" = \"\$_my_uid\" ] || { echo \"UNTRUSTED_HA_ENV_OWNER\" >&2; exit 1; }
      [ \"\$(file_uid \"\$_hd\")\" = \"\$_my_uid\" ] || { echo \"UNTRUSTED_HA_ENV_DIR_OWNER\" >&2; exit 1; }
      _dm=\$(ls -ld \"\$_hd\" 2>/dev/null | awk \"{print \\\$1}\" || true)
      case \"\$_dm\" in
        \"\"|?????w*|????????w*|*+*) echo \"WRITABLE_HA_ENV_DIR:\$_dm\" >&2; exit 1 ;;
        d*) ;;
        *) echo \"INVALID_HA_ENV_DIR_MODE:\$_dm\" >&2; exit 1 ;;
      esac
      _hm=\$(ls -ld \"\$HA_ENV_P\" 2>/dev/null | awk \"{print \\\$1}\" || true)
      case \"\$_hm\" in
        -[r-][w-][x-]------|-[r-][w-][x-]------.|-[r-][w-][x-]------@) ;;
        *) echo \"PERMISSIVE_HA_ENV:\$_hm\" >&2; exit 1 ;;
      esac
      while IFS=\"=\" read -r _hk _hv || [ -n \"\$_hk\" ]; do
        _hk=\$(trim_ws \"\$_hk\")
        case \"\$_hk\" in
          \"\"|\\#*) continue ;;
          export\" \"*|export\"\$_tab\"*) _hk=\$(trim_ws \"\${_hk#export}\") ;;
        esac
        case \"\$_hk\" in
          KEEL_HA_MANIFEST|KEEL_HA_NOISE_KEY|KEEL_HA_CONTROL_STATE_FILE|KEEL_HA_STATE_FILE)
            _parsed=\$(parse_env_val \"\$_hv\") || { echo \"MALFORMED_HA_ENV_KEY:\$_hk\" >&2; exit 1; }
            case \"\$_hk\" in
              KEEL_HA_MANIFEST) MAN_P=\"\$_parsed\" ;;
              KEEL_HA_NOISE_KEY) NK_P=\"\$_parsed\" ;;
              KEEL_HA_CONTROL_STATE_FILE) ST_P=\"\$_parsed\" ;;
              KEEL_HA_STATE_FILE) ST_LEGACY_P=\"\$_parsed\" ;;
            esac
            ;;
        esac
      done < \"\$HA_ENV_P\"
      [ -n \"\$ST_P\" ] || ST_P=\"\$ST_LEGACY_P\"
    fi
    if [ -z \"\$MAN_P\" ]; then
      if [ -f \"\$R/usr/local/etc/keelscale/tailnet.hujson\" ]; then
        MAN_P=\"\$R/usr/local/etc/keelscale/tailnet.hujson\"
      else
        MAN_P=\"\$R/etc/keelscale/tailnet.hujson\"
      fi
    fi
    if [ -z \"\$NK_P\" ]; then
      if [ -f \"\$R/usr/local/etc/keelscale/tailnet.hujson\" ]; then
        NK_P=\"\$R/var/db/keelscale/control-noise.key\"
      else
        NK_P=\"\$R/var/lib/keelscale/control-noise.key\"
      fi
    fi
    if [ -z \"\$ST_P\" ]; then
      _nkb=\$(basename \"\$NK_P\")
      _nkd=\$(dirname \"\$NK_P\")
      case \"\$_nkb\" in
        *-noise.key)
          _pfx=\"\${_nkb%-noise.key}\"
          [ -n \"\$_pfx\" ] && ST_P=\"\$_nkd/\${_pfx}-state.json\"
          ;;
        *.key)
          _pfx=\"\${_nkb%.key}\"
          [ -n \"\$_pfx\" ] && ST_P=\"\$_nkd/\${_pfx}.state.json\"
          ;;
      esac
      [ -n \"\$ST_P\" ] || ST_P=\"\$_nkd/\${_nkb}.state.json\"
    fi
    for _cp in \"\$MAN_P\" \"\$NK_P\" \"\$ST_P\"; do
      case \"\$_cp\" in
        /*/*) ;;
        *) echo \"INVALID_CTRL_PATH:\$_cp\" >&2; exit 1 ;;
      esac
      case \"\$_cp\" in
        */../*|*/..|*/./*|*/.|*//*|*[!A-Za-z0-9._/-]*) echo \"UNSAFE_CTRL_PATH:\$_cp\" >&2; exit 1 ;;
      esac
    done
    HA_BIN=\"\"
    for _hc in \"\$R/usr/local/bin/keel-control-ha.sh\" \"\$R/usr/local/sbin/keel-control-ha.sh\"; do
      if [ -x \"\$_hc\" ] && [ ! -L \"\$_hc\" ]; then HA_BIN=\"\$_hc\"; break; fi
    done
    HA_OUT=\"__ha_unavailable__\"
    if [ -n \"\$HA_BIN\" ]; then
      if [ -n \"\$R\" ] && [ -n \"\$HA_ENV_P\" ]; then
        HA_RAW=\$(\"\$HA_BIN\" --env \"\$HA_ENV_P\" status) || exit 1
      else
        HA_RAW=\$(\"\$HA_BIN\" status) || exit 1
      fi
      [ -n \"\$HA_RAW\" ] || exit 1
      HA_OUT=\$(printf \"%s\" \"\$HA_RAW\" | tr \"\\n\" \" \")
    fi
    printf \"META %s %s %s %s %s %s %s %s %s\\nHA %s\\n\" \"\$ARCH\" \"\$BIN_SHA\" \"\$HA_SHA\" \"\$BK_SHA\" \"\$IHA_SHA\" \"\$ICTRL_SHA\" \"\$MAN_P\" \"\$NK_P\" \"\$ST_P\" \"\$HA_OUT\"
  "
}

ctrl_remote_proc_helpers_snippet() {
  local init_sys="$1"
  cat <<EOF_PROC_HELPERS
    resolve_ha_env_p() {
      HA_ENV_P=""
      for _hec in "\$R/etc/keelscale/ha.env" "\$R/usr/local/etc/keelscale/ha.env"; do
        if [ -L "\$_hec" ]; then
          echo "SYMLINKED_HA_ENV:\$_hec" >&2
          return 1
        fi
        if [ -e "\$_hec" ] && [ ! -f "\$_hec" ]; then
          echo "NON_REGULAR_HA_ENV:\$_hec" >&2
          return 1
        fi
      done
      if [ -f "\$R/etc/keelscale/ha.env" ]; then
        HA_ENV_P="\$R/etc/keelscale/ha.env"
      elif [ -f "\$R/usr/local/etc/keelscale/ha.env" ]; then
        HA_ENV_P="\$R/usr/local/etc/keelscale/ha.env"
      fi
      return 0
    }
    file_dev_ino() {
      stat -Lc "%d:%i" "\$1" 2>/dev/null || stat -Lf "%d:%i" "\$1" 2>/dev/null || true
    }
    file_dev_only() {
      stat -Lc "%d" "\$1" 2>/dev/null || stat -Lf "%d" "\$1" 2>/dev/null || true
    }
    host_kc_pid() {
      _allow_del="\${1:-}"
      _sys_mpid=""
      if [ "$init_sys" = "systemd" ]; then
        _mp=\$(systemctl show -p MainPID --value keel-control.service 2>/dev/null) || return 2
        case "\$_mp" in
          0) ;;
          ""|0*|*[!0-9]*) return 2 ;;
          *) _sys_mpid="\$_mp" ;;
        esac
      fi
      _PR=""
      if [ -z "\$R" ]; then
        _PR="/proc"
      elif [ -d "\$R/proc" ]; then
        _PR="\$R/proc"
      fi
      _raw_pids=""
      _enum_ok=0
      if command -v pidof >/dev/null 2>&1; then
        _po_rc=0
        _raw_pids=\$(pidof keel-control 2>/dev/null) || _po_rc=\$?
        case "\$_po_rc" in
          0|1) _enum_ok=1 ;;
          *) _raw_pids="" ;;
        esac
      fi
      if [ "\$_enum_ok" = "0" ]; then
        if command -v pgrep >/dev/null 2>&1; then
          _pg_rc=0
          _pg_out=\$(pgrep -x keel-control 2>/dev/null) || _pg_rc=\$?
          case "\$_pg_rc" in
            0|1)
              _enum_ok=1
              _raw_pids="\$_pg_out"
              ;;
          esac
        fi
      fi
      if [ "\$_enum_ok" = "0" ]; then
        if [ -n "\$_PR" ] && [ -d "\$_PR/1" ]; then
          for _pd in "\$_PR"/[0-9]*; do
            [ -d "\$_pd" ] || continue
            _raw_pids="\${_raw_pids:+\$_raw_pids }\${_pd##*/}"
          done
          _enum_ok=1
        else
          return 2
        fi
      fi
      if [ -n "\$_sys_mpid" ] && [ "\$_allow_del" != "allow_deleted" ]; then
        _pids="\$_sys_mpid"
      elif [ -n "\$_sys_mpid" ]; then
        _pids="\$_sys_mpid \$_raw_pids"
      else
        _pids="\$_raw_pids"
      fi
      _has_init_pidns=0
      _init_pidns=""
      if [ -n "\$_PR" ] && { [ -e "\$_PR/1/ns/pid" ] || [ -L "\$_PR/1/ns/pid" ]; }; then
        _has_init_pidns=1
        _init_pidns=\$(readlink "\$_PR/1/ns/pid" 2>/dev/null || true)
        [ -n "\$_init_pidns" ] || return 2
      fi
      _want_bin_di=""
      if [ "\$_allow_del" != "allow_deleted" ]; then
        [ -f "\$R/usr/local/bin/keel-control" ] && [ ! -L "\$R/usr/local/bin/keel-control" ] || return 2
        _want_bin_di=\$(file_dev_ino "\$R/usr/local/bin/keel-control")
        [ -n "\$_want_bin_di" ] || return 2
      fi
      _want_dir_dev=\$(file_dev_only "\$R/usr/local/bin")
      if [ -n "\$_PR" ] && [ "\$_allow_del" = "allow_deleted" ] && [ -z "\$_want_dir_dev" ]; then
        return 2
      fi
      _seen_p=" "
      for _p in \$_pids; do
        case "\$_seen_p" in *" \$_p "*) continue ;; esac
        _seen_p="\${_seen_p}\${_p} "
        if [ -n "\$_PR" ]; then
          if [ ! -d "\$_PR/\$_p" ]; then
            continue
          fi
          if [ ! -r "\$_PR/\$_p/status" ] || [ ! -r "\$_PR/\$_p/cmdline" ]; then
            [ ! -d "\$_PR/\$_p" ] && continue
            return 2
          fi
          _a0=""; _a1=""; _a2=""; _ai=0; _bad_flag=0
          while IFS= read -r _arg; do
            case "\$_ai" in
              0) _a0="\$_arg" ;;
              1) _a1="\$_arg" ;;
              2) _a2="\$_arg" ;;
            esac
            if [ "\$_ai" -ge 1 ]; then
              case "\$_arg" in
                --version|-V|--help|-h) _bad_flag=1 ;;
              esac
            fi
            _ai=\$((_ai + 1))
          done <<EOF_ARGV
\$(tr "\\0" "\\n" 2>/dev/null < "\$_PR/\$_p/cmdline" || true)
EOF_ARGV
          # Empty cmdline (kernel threads during /proc/[0-9]* fallback) or non-keel-control processes are skipped cleanly:
          [ -n "\$_a0" ] || continue
          [ "\$_bad_flag" = "0" ] || continue
          case "\$_a0" in
            "\$R/usr/local/bin/keel-control"|/usr/local/bin/keel-control|keel-control) ;;
            *) continue ;;
          esac
          _sub="\$_a1"
          if [ "\$_sub" = "control" ]; then
            _sub="\$_a2"
          fi
          case "\$_sub" in
            serve|--*|"") ;;
            *) continue ;;
          esac
          _uid=""
          while read -r _k _u1 _u2 _rest; do
            if [ "\$_k" = "Uid:" ]; then _uid="\${_u1}:\${_u2}"; break; fi
          done < "\$_PR/\$_p/status" 2>/dev/null || true
          if [ -z "\$_uid" ]; then
            [ ! -d "\$_PR/\$_p" ] && continue
            return 2
          fi
          [ "\$_uid" = "0:0" ] || continue
          if [ "\$_has_init_pidns" = "1" ]; then
            if [ ! -L "\$_PR/\$_p/ns/pid" ]; then
              [ ! -d "\$_PR/\$_p" ] && continue
              return 2
            fi
            _ppidns=\$(readlink "\$_PR/\$_p/ns/pid" 2>/dev/null || true)
            if [ -z "\$_ppidns" ]; then
              [ ! -d "\$_PR/\$_p" ] && continue
              return 2
            fi
            [ "\$_ppidns" = "\$_init_pidns" ] || continue
          fi
          if [ ! -L "\$_PR/\$_p/exe" ]; then
            [ ! -d "\$_PR/\$_p" ] && continue
            return 2
          fi
          _exe=\$(readlink "\$_PR/\$_p/exe" 2>/dev/null || true)
          if [ -z "\$_exe" ]; then
            [ ! -d "\$_PR/\$_p" ] && continue
            return 2
          fi
          case "\$_exe" in
            "\$R/usr/local/bin/keel-control"|/usr/local/bin/keel-control)
              if [ "\$_allow_del" != "allow_deleted" ]; then
                _p_di=\$(file_dev_ino "\$_PR/\$_p/exe")
                if [ -z "\$_p_di" ]; then
                  [ ! -d "\$_PR/\$_p" ] && continue
                  return 2
                fi
                [ "\$_p_di" = "\$_want_bin_di" ] || continue
              elif [ -n "\$_want_dir_dev" ] && [ -e "\$_PR/\$_p/exe" ]; then
                _p_dev=\$(file_dev_only "\$_PR/\$_p/exe")
                if [ -z "\$_p_dev" ]; then
                  [ ! -d "\$_PR/\$_p" ] && continue
                  return 2
                fi
                [ "\$_p_dev" = "\$_want_dir_dev" ] || continue
              fi
              ;;
            "\$R/usr/local/bin/keel-control (deleted)"|"/usr/local/bin/keel-control (deleted)")
              [ "\$_allow_del" = "allow_deleted" ] || continue
              if [ -n "\$_want_dir_dev" ] && [ -e "\$_PR/\$_p/exe" ]; then
                _p_dev=\$(file_dev_only "\$_PR/\$_p/exe")
                if [ -z "\$_p_dev" ]; then
                  [ ! -d "\$_PR/\$_p" ] && continue
                  return 2
                fi
                [ "\$_p_dev" = "\$_want_dir_dev" ] || continue
              fi
              ;;
            *) continue ;;
          esac
        fi
        printf "%s" "\$_p"
        return 0
      done
      return 1
    }
    pid_owns_tcp_listener() {
      _lp_pid="\$1"
      _PR=""
      if [ -z "\$R" ]; then
        _PR="/proc"
      elif [ -d "\$R/proc" ]; then
        _PR="\$R/proc"
      else
        return 0
      fi
      [ -d "\$_PR/\$_lp_pid/fd" ] || return 1
      _want_hex=""
      _saw_listen=0
      _prev_listen=0
      _lval=""
      while IFS= read -r _larg; do
        if [ "\$_prev_listen" = "1" ]; then
          _lval="\$_larg"
          _prev_listen=0
        else
          case "\$_larg" in
            --listen)
              _saw_listen=1
              _prev_listen=1
              _lval=""
              ;;
            --listen=*)
              _saw_listen=1
              _lval="\${_larg#--listen=}"
              ;;
          esac
        fi
      done <<EOF_LARGV
\$(tr "\\0" "\\n" 2>/dev/null < "\$_PR/\$_lp_pid/cmdline" || true)
EOF_LARGV
      if [ "\$_prev_listen" = "1" ]; then
        return 1
      fi
      if [ "\$_saw_listen" = "1" ]; then
        [ -n "\$_lval" ] || return 1
        _lport="\${_lval##*:}"
        case "\$_lport" in
          ""|0*|*[!0-9]*) return 1 ;;
          *)
            if [ "\${#_lport}" -le 5 ] && [ "\$_lport" -ge 1 ] && [ "\$_lport" -le 65535 ]; then
              _want_hex=\$(printf "%04X" "\$_lport")
            else
              return 1
            fi
            ;;
        esac
      else
        # Built-in DEFAULT_CONTROL_LISTEN in crates/keel-control/src/cli.rs is [::]:8443 (:20FB).
        _want_hex="20FB"
      fi
      [ -n "\$_want_hex" ] || return 1
      _lp_inodes=" "
      for _lp_fd in "\$_PR"/"\$_lp_pid"/fd/*; do
        _lp_link=\$(readlink "\$_lp_fd" 2>/dev/null || true)
        case "\$_lp_link" in
          socket:\[*\])
            _lp_inode=\${_lp_link#socket:[}
            _lp_inode=\${_lp_inode%]}
            if [ -n "\$_lp_inode" ] && [ "\$_lp_inode" != "0" ]; then
              _lp_inodes="\$_lp_inodes\$_lp_inode "
            fi
            ;;
        esac
      done
      for _lp_file in "\$_PR/net/tcp" "\$_PR/net/tcp6"; do
        [ -r "\$_lp_file" ] || continue
        while read -r _lp_sl _lp_local _lp_rem _lp_st _lp_rest; do
          [ "\$_lp_st" = "0A" ] || continue
          case "\$_lp_local" in
            *:"\$_want_hex") ;;
            *) continue ;;
          esac
          _lp_inode=\$(printf "%s\\n" "\$_lp_rest" | awk "{print \\\$6}")
          [ -n "\$_lp_inode" ] && [ "\$_lp_inode" != "0" ] || continue
          case "\$_lp_inodes" in
            *" \$_lp_inode "*) return 0 ;;
          esac
        done < "\$_lp_file"
      done
      return 1
    }
    ctrl_unit_settled_inactive() {
      if [ "$init_sys" = "systemd" ]; then
        _ast=\$(systemctl show -p ActiveState --value keel-control.service 2>/dev/null) || return 1
        case "\$_ast" in
          inactive|failed|dead) ;;
          *) return 1 ;;
        esac
      fi
      _hk_rc=0
      host_kc_pid allow_deleted >/dev/null 2>&1 || _hk_rc=\$?
      [ "\$_hk_rc" -eq 1 ] || return 1
      return 0
    }
EOF_PROC_HELPERS
}

probe_control_ha_status_only() {
  local node="$1" use_sudo="$2" r_snip
  r_snip=$(ctrl_remote_root_snippet)
  run_node_root_cmd "$node" "$use_sudo" "
    $r_snip
    HA_ENV_P=\"\"
    for _hec in \"\$R/etc/keelscale/ha.env\" \"\$R/usr/local/etc/keelscale/ha.env\"; do
      if [ -L \"\$_hec\" ]; then exit 1; fi
      if [ -e \"\$_hec\" ] && [ ! -f \"\$_hec\" ]; then exit 1; fi
    done
    if [ -f \"\$R/etc/keelscale/ha.env\" ]; then
      HA_ENV_P=\"\$R/etc/keelscale/ha.env\"
    elif [ -f \"\$R/usr/local/etc/keelscale/ha.env\" ]; then
      HA_ENV_P=\"\$R/usr/local/etc/keelscale/ha.env\"
    fi
    HA_BIN=\"\"
    for _hc in \"\$R/usr/local/bin/keel-control-ha.sh\" \"\$R/usr/local/sbin/keel-control-ha.sh\"; do
      if [ -x \"\$_hc\" ] && [ ! -L \"\$_hc\" ]; then HA_BIN=\"\$_hc\"; break; fi
    done
    if [ -z \"\$HA_BIN\" ]; then
      echo \"__ha_unavailable__\"
      exit 0
    fi
    if [ -n \"\$R\" ] && [ -n \"\$HA_ENV_P\" ]; then
      HA_RAW=\$(\"\$HA_BIN\" --env \"\$HA_ENV_P\" status) || exit 1
    else
      HA_RAW=\$(\"\$HA_BIN\" status) || exit 1
    fi
    [ -n \"\$HA_RAW\" ] || exit 1
    printf \"%s\\n\" \"\$HA_RAW\"
  "
}

run_remote_control_health() {
  # $1 = node, $2 = use_sudo, $3 = kc_bin_rel_to_R, $4 = man_p, $5 = nk_p, $6 = st_p
  local node="$1" use_sudo="$2" kc_rel="$3" man_p="$4" nk_p="$5" st_p="$6"
  local r_snip out st_present hjson
  validate_ctrl_clean_path "$man_p" && validate_ctrl_clean_path "$nk_p" && validate_ctrl_clean_path "$st_p" || return 1
  r_snip=$(ctrl_remote_root_snippet)
  out=$(run_node_root_cmd "$node" "$use_sudo" "
    $r_snip
    [ -f \"\$R$kc_rel\" ] && [ -x \"\$R$kc_rel\" ] && [ ! -L \"\$R$kc_rel\" ]
    [ -f \"$man_p\" ] && [ ! -L \"$man_p\" ]
    [ -f \"$nk_p\" ] && [ ! -L \"$nk_p\" ]
    [ ! -L \"$st_p\" ]
    if [ -e \"$st_p\" ]; then
      [ -f \"$st_p\" ]
      printf \"STATE_PRESENT=1\\n\"
    else
      printf \"STATE_PRESENT=0\\n\"
    fi
    \"\$R$kc_rel\" health --manifest \"$man_p\" --noise-key-path \"$nk_p\" --state-file \"$st_p\"
  " 2>/dev/null) || return 1
  st_present=$(printf '%s\n' "$out" | sed -n '1s/^STATE_PRESENT=//p')
  case "$st_present" in 0|1) ;; *) return 1 ;; esac
  hjson=$(printf '%s\n' "$out" | sed '1d')
  verify_control_health_json "$hjson" "$st_present"
}

stream_control_file_to_node() {
  local node="$1" use_sudo="$2" rb_token="$3" src="$4" dst_name="$5" reset_dir="$6"
  local prefix="" r_snip cmd stage_rel
  case "$rb_token" in
    ""|*[!0-9A-Za-z._-]*) die "Internal error: invalid rb_token '$rb_token'" ;;
  esac
  stage_rel="/usr/local/bin/.keel-control-deploy.$rb_token"
  [ "$use_sudo" = "1" ] && prefix="sudo -n "
  r_snip=$(ctrl_remote_root_snippet)
  if [ "$reset_dir" = "1" ]; then
    cmd="umask 077 && $r_snip && mkdir -p \"\$R/usr/local/bin\" && [ ! -L \"\$R/usr/local/bin\" ] && rm -rf \"\$R$stage_rel\" && mkdir -m 0700 \"\$R$stage_rel\" && { cat > \"\$R$stage_rel/$dst_name\" || { rm -rf \"\$R$stage_rel\"; exit 1; }; }"
  else
    cmd="umask 077 && $r_snip && [ -d \"\$R$stage_rel\" ] && [ ! -L \"\$R$stage_rel\" ] && { cat > \"\$R$stage_rel/$dst_name\" || { rm -rf \"\$R$stage_rel\"; exit 1; }; }"
  fi
  case "$cmd" in
    *"'"*) die "Internal error: stream_control_file_to_node command contains literal single quote" ;;
  esac
  ssh_node_io "$node" "${prefix}sh -eu -c '$cmd'" < "$src"
}

stream_and_validate_control_stage() {
  # Pre-stages all 5 control artifacts into /usr/local/bin/.keel-control-deploy.<rb_token>
  # and validates SHA-256, sh -n, keel-control --version, check --manifest, and health
  # BEFORE any node's live files or services are touched.
  local node="$1" init_sys="$2" use_sudo="$3" rb_token="$4" bin_src="$5" want_bin_sha="$6"
  local iha_src="$7" want_iha_sha="$8" ictrl_src="$9"
  shift 9
  local want_ictrl_sha="$1" man_p="$2" nk_p="$3" st_p="$4"
  local r_snip stage_rel
  case "$rb_token" in
    ""|*[!0-9A-Za-z._-]*) return 1 ;;
  esac
  stage_rel="/usr/local/bin/.keel-control-deploy.$rb_token"
  validate_ctrl_clean_path "$man_p" && validate_ctrl_clean_path "$nk_p" && validate_ctrl_clean_path "$st_p" || return 1
  r_snip=$(ctrl_remote_root_snippet)

  stream_control_file_to_node "$node" "$use_sudo" "$rb_token" "$bin_src" "keel-control.new" 1 || return 1
  stream_control_file_to_node "$node" "$use_sudo" "$rb_token" "$CTRL_HA_SCRIPT" "ha.new" 0 || return 1
  stream_control_file_to_node "$node" "$use_sudo" "$rb_token" "$CTRL_BACKUP_SCRIPT" "backup.new" 0 || return 1
  stream_control_file_to_node "$node" "$use_sudo" "$rb_token" "$iha_src" "init_ha.new" 0 || return 1
  stream_control_file_to_node "$node" "$use_sudo" "$rb_token" "$ictrl_src" "init_ctrl.new" 0 || return 1

  run_node_root_cmd "$node" "$use_sudo" "
    $r_snip
    SD=\"\$R$stage_rel\"
    [ -d \"\$SD\" ] && [ ! -L \"\$SD\" ]
    for _sf in keel-control.new ha.new backup.new init_ha.new init_ctrl.new; do
      [ -f \"\$SD/\$_sf\" ] && [ ! -L \"\$SD/\$_sf\" ]
    done
    set -- \$(sha256sum \"\$SD/keel-control.new\"); [ \"\$1\" = \"$want_bin_sha\" ]
    set -- \$(sha256sum \"\$SD/ha.new\"); [ \"\$1\" = \"$SHA_CTRL_HA\" ]
    set -- \$(sha256sum \"\$SD/backup.new\"); [ \"\$1\" = \"$SHA_CTRL_BACKUP\" ]
    set -- \$(sha256sum \"\$SD/init_ha.new\"); [ \"\$1\" = \"$want_iha_sha\" ]
    set -- \$(sha256sum \"\$SD/init_ctrl.new\"); [ \"\$1\" = \"$want_ictrl_sha\" ]
    sh -n \"\$SD/ha.new\"
    sh -n \"\$SD/backup.new\"
    if [ \"$init_sys\" = \"openrc\" ]; then
      sh -n \"\$SD/init_ha.new\"
      sh -n \"\$SD/init_ctrl.new\"
    fi
    chmod 0755 \"\$SD/keel-control.new\"
    \"\$SD/keel-control.new\" --version >/dev/null
    [ -f \"$man_p\" ] && [ ! -L \"$man_p\" ]
    \"\$SD/keel-control.new\" check --manifest \"$man_p\" >/dev/null
  " || return 1

  run_remote_control_health "$node" "$use_sudo" "$stage_rel/keel-control.new" "$man_p" "$nk_p" "$st_p" || return 1
}

cleanup_staged_control_nodes() {
  local nodes_list="$1" rb_token="$2" cn r_snip
  case "$rb_token" in
    ""|*[!0-9A-Za-z._-]*) return 0 ;;
  esac
  r_snip=$(ctrl_remote_root_snippet)
  set -f
  for cn in $nodes_list; do
    set +f
    control_node_meta "$cn"
    run_node_root_cmd "$cn" "$C_SUDO" "$r_snip; rm -rf \"\$R/usr/local/bin/.keel-control-deploy.$rb_token\"" >/dev/null 2>&1 || true
    set -f
  done
  set +f
}

lookup_probed_ctrl_paths() {
  # Sets globals L_MAN L_NK L_ST for host $1 using probed_count $2
  local want_h="$1" count="$2" k=1 kh=""
  L_MAN=""; L_NK=""; L_ST=""
  while [ "$k" -le "$count" ]; do
    eval "kh=\$CP_HOST_${k}"
    if [ "$kh" = "$want_h" ]; then
      eval "L_MAN=\$CP_MAN_${k}"
      eval "L_NK=\$CP_NK_${k}"
      eval "L_ST=\$CP_ST_${k}"
      return 0
    fi
    k=$((k + 1))
  done
  return 1
}

mono_secs() {
  python3 -c 'import time; print(int(time.monotonic()))' 2>/dev/null || date +%s
}

wait_for_control_cluster_quorum() {
  # $1 = space-separated expected quorum hosts, $2 = all hosts to probe for split-brain,
  # $3 = probed_count, $4 = timeout_secs
  local expected_hosts="$1" probe_hosts="$2" probed_count="$3" timeout_secs="$4"
  local start_ts now_ts raw="" verdict="" h line out leader_h
  start_ts=$(mono_secs)
  while :; do
    if [ "${INTERRUPTED:-0}" != "0" ]; then
      CTRL_LAST_QUORUM_VERDICT="INTERRUPTED signal=$INTERRUPTED"
      return 1
    fi
    raw=""
    set -f
    for h in $probe_hosts; do
      set +f
      control_node_meta "$h"
      _ha_rc=0
      out=$(probe_control_ha_status_only "$h" "$C_SUDO" 2>/dev/null) || _ha_rc=$?
      if [ "$_ha_rc" -eq 0 ]; then
        line=$(printf '%s' "$out" | tr '\n' ' ')
      elif [ "$_ha_rc" -eq 255 ]; then
        line="__ssh_fail__"
      else
        line="__probe_error__"
      fi
      raw="${raw}${h}|${line}
"
      set -f
    done
    set +f
    verdict=$(evaluate_control_quorum "$raw" "$expected_hosts")
    case "$verdict" in
      OK\ *)
        leader_h=$(printf '%s' "$verdict" | sed -n 's/.*leader=\([^ ]*\).*/\1/p')
        if [ -n "$leader_h" ] && lookup_probed_ctrl_paths "$leader_h" "$probed_count"; then
          control_node_meta "$leader_h"
          if run_remote_control_health "$leader_h" "$C_SUDO" "/usr/local/bin/keel-control" "$L_MAN" "$L_NK" "$L_ST"; then
            CTRL_LAST_QUORUM_VERDICT="$verdict"
            return 0
          fi
          verdict="FAIL ${leader_h}:leader_health_failed"
        else
          verdict="FAIL ${leader_h:-unknown}:leader_paths_unavailable"
        fi
        ;;
      SPLIT_BRAIN\ *)
        CTRL_LAST_QUORUM_VERDICT="$verdict"
        return 1
        ;;
    esac
    CTRL_LAST_QUORUM_VERDICT="$verdict"
    if [ "${INTERRUPTED:-0}" != "0" ]; then
      CTRL_LAST_QUORUM_VERDICT="INTERRUPTED signal=$INTERRUPTED"
      return 1
    fi
    now_ts=$(mono_secs)
    if [ $((now_ts - start_ts)) -ge "$timeout_secs" ]; then
      return 1
    fi
    sleep 1
  done
}

apply_control_node() {
  local node="$1" init_sys="$2" use_sudo="$3" ha_changed="$4" rb_token="$5"
  local want_bin_sha="$6" want_iha_sha="$7" want_ictrl_sha="$8" man_p="$9"
  local iha_rel ictrl_rel iha_mode ictrl_mode reload_cmd enable_ha_cmd restart_ha_cmd restart_ctrl_cmd
  local r_snip p_snip node_timeout="${KEEL_DEPLOY_CONTROL_NODE_TIMEOUT_SECS:-30}"
  validate_ctrl_clean_path "$man_p" || die "[control] $node: invalid manifest path '$man_p'"
  r_snip=$(ctrl_remote_root_snippet)
  p_snip=$(ctrl_remote_proc_helpers_snippet "$init_sys")
  case "$init_sys" in
    systemd)
      iha_rel="/etc/systemd/system/keel-control-ha.service"
      ictrl_rel="/etc/systemd/system/keel-control.service"
      iha_mode="0644"
      ictrl_mode="0644"
      reload_cmd="systemctl daemon-reload"
      enable_ha_cmd="systemctl enable keel-control-ha.service >/dev/null 2>&1 || true"
      restart_ha_cmd="systemctl restart keel-control-ha.service"
      restart_ctrl_cmd="systemctl restart keel-control.service"
      ;;
    openrc)
      iha_rel="/etc/init.d/keel-control-ha"
      ictrl_rel="/etc/init.d/keel-control"
      iha_mode="0755"
      ictrl_mode="0755"
      reload_cmd="true"
      enable_ha_cmd="rc-update add keel-control-ha default >/dev/null 2>&1 || true"
      restart_ha_cmd="rc-service keel-control-ha restart"
      restart_ctrl_cmd="rc-service keel-control restart"
      ;;
    *) die "[control] $node: unsupported init '$init_sys'" ;;
  esac

  run_node_root_cmd "$node" "$use_sudo" "
    $r_snip
    TMP_BIN=\"\"
    TMP_HA=\"\"
    TMP_BK=\"\"
    TMP_IHA=\"\"
    TMP_ICTRL=\"\"
    RB_OWNED=0
    PREV_OWNED=0
    SD=\"\$R/usr/local/bin/.keel-control-deploy.$rb_token\"
    RB=\"\$R/var/run/keel-control-rollback\"
    cleanup_ctrl_apply() {
      _ec=\$?
      rm -rf \"\$SD\"
      [ -z \"\$TMP_BIN\" ] || rm -f \"\$TMP_BIN\"
      [ -z \"\$TMP_HA\" ] || rm -f \"\$TMP_HA\"
      [ -z \"\$TMP_BK\" ] || rm -f \"\$TMP_BK\"
      [ -z \"\$TMP_IHA\" ] || rm -f \"\$TMP_IHA\"
      [ -z \"\$TMP_ICTRL\" ] || rm -f \"\$TMP_ICTRL\"
      if [ \"\$_ec\" -ne 0 ] && [ \"\$RB_OWNED\" = \"1\" ] && [ ! -f \"\$RB/applied\" ]; then
        if [ \"\$PREV_OWNED\" = \"1\" ]; then
          rm -f \"\$R/usr/local/bin/keel-control.prev\" || true
        fi
        rm -rf \"\$RB\"
      fi
    }
    trap cleanup_ctrl_apply EXIT
    trap \"exit 129\" HUP
    trap \"exit 130\" INT
    trap \"exit 143\" TERM
    [ -d \"\$SD\" ] && [ ! -L \"\$SD\" ]
    mkdir -p \"\$R/usr/local/bin\" \"\$R/var/run\" \"\$(dirname \"\$R$iha_rel\")\"
    if ! mkdir -m 0700 \"\$RB\" 2>/dev/null; then
      if [ -f \"\$RB/applied\" ] && [ ! -L \"\$RB/applied\" ]; then
        echo \"PREVIOUS_CONTROL_ROLLBACK_PENDING: \$RB/applied exists\" >&2
      else
        echo \"STALE_CONTROL_ROLLBACK_DIR: \$RB already exists\" >&2
      fi
      exit 75
    fi
    RB_OWNED=1
    printf \"%s\\n\" \"$rb_token\" > \"\$RB/owner\"
    for _sf in keel-control.new ha.new backup.new init_ha.new init_ctrl.new; do
      [ -f \"\$SD/\$_sf\" ] && [ ! -L \"\$SD/\$_sf\" ]
    done
    set -- \$(sha256sum \"\$SD/keel-control.new\"); [ \"\$1\" = \"$want_bin_sha\" ]
    set -- \$(sha256sum \"\$SD/ha.new\"); [ \"\$1\" = \"$SHA_CTRL_HA\" ]
    set -- \$(sha256sum \"\$SD/backup.new\"); [ \"\$1\" = \"$SHA_CTRL_BACKUP\" ]
    set -- \$(sha256sum \"\$SD/init_ha.new\"); [ \"\$1\" = \"$want_iha_sha\" ]
    set -- \$(sha256sum \"\$SD/init_ctrl.new\"); [ \"\$1\" = \"$want_ictrl_sha\" ]
    [ ! -d \"\$R/usr/local/bin/keel-control.prev\" ] || { echo \"REFUSING_DIR_PREV\" >&2; exit 1; }
    if [ -f \"\$R/usr/local/bin/keel-control\" ] && [ ! -L \"\$R/usr/local/bin/keel-control\" ]; then
      PREV_OWNED=1
      rm -f \"\$R/usr/local/bin/keel-control.prev\"
      [ ! -e \"\$R/usr/local/bin/keel-control.prev\" ] && [ ! -L \"\$R/usr/local/bin/keel-control.prev\" ]
      ln -f \"\$R/usr/local/bin/keel-control\" \"\$R/usr/local/bin/keel-control.prev\" 2>/dev/null || cp -fp \"\$R/usr/local/bin/keel-control\" \"\$R/usr/local/bin/keel-control.prev\"
      [ -f \"\$R/usr/local/bin/keel-control.prev\" ] && [ ! -L \"\$R/usr/local/bin/keel-control.prev\" ]
    else
      : > \"\$RB/bin.absent\"
    fi
    if [ -f \"\$R/usr/local/bin/keel-control-ha.sh\" ] && [ ! -L \"\$R/usr/local/bin/keel-control-ha.sh\" ]; then
      cp -fp \"\$R/usr/local/bin/keel-control-ha.sh\" \"\$RB/ha.prev\"
    else
      : > \"\$RB/ha.absent\"
    fi
    if [ -f \"\$R/usr/local/bin/keel-control-backup\" ] && [ ! -L \"\$R/usr/local/bin/keel-control-backup\" ]; then
      cp -fp \"\$R/usr/local/bin/keel-control-backup\" \"\$RB/backup.prev\"
    else
      : > \"\$RB/backup.absent\"
    fi
    if [ -f \"\$R$iha_rel\" ] && [ ! -L \"\$R$iha_rel\" ]; then
      cp -fp \"\$R$iha_rel\" \"\$RB/init_ha.prev\"
    else
      : > \"\$RB/init_ha.absent\"
    fi
    INSTALL_ICTRL=0
    if [ \"$init_sys\" = \"openrc\" ]; then
      INSTALL_ICTRL=1
      if [ -f \"\$R$ictrl_rel\" ] && [ ! -L \"\$R$ictrl_rel\" ]; then
        cp -fp \"\$R$ictrl_rel\" \"\$RB/init_ctrl.prev\"
      else
        : > \"\$RB/init_ctrl.absent\"
      fi
    else
      # systemd: NEVER overwrite an existing host-customized keel-control.service (including symlinks)
      if [ ! -e \"\$R$ictrl_rel\" ] && [ ! -L \"\$R$ictrl_rel\" ]; then
        INSTALL_ICTRL=1
        : > \"\$RB/init_ctrl.absent\"
      fi
    fi
    HA_EN=0; HA_RUN=0; CTRL_RUN=0
    case \"$init_sys\" in
      systemd)
        systemctl is-enabled --quiet keel-control-ha.service 2>/dev/null && HA_EN=1 || true
        systemctl is-active --quiet keel-control-ha.service 2>/dev/null && HA_RUN=1 || true
        [ \"\$(systemctl show -p ActiveState --value keel-control 2>/dev/null || true)\" = \"active\" ] && CTRL_RUN=1 || true
        ;;
      openrc)
        rc-update show default 2>/dev/null | grep -Eq \"(^|[[:space:]])keel-control-ha([[:space:]]|\$)\" && HA_EN=1 || true
        rc-service keel-control-ha status >/dev/null 2>&1 && HA_RUN=1 || true
        rc-service keel-control status >/dev/null 2>&1 && CTRL_RUN=1 || true
        ;;
    esac
    printf \"%s\\n\" \"\$HA_EN\" > \"\$RB/ha.enabled\"
    printf \"%s\\n\" \"\$HA_RUN\" > \"\$RB/ha.running\"
    printf \"%s\\n\" \"\$CTRL_RUN\" > \"\$RB/ctrl.running\"
    printf \"%s\\n\" \"$ha_changed\" > \"\$RB/ha.changed\"
    printf \"0\\n\" > \"\$RB/ha.restarted\"

    TMP_BIN=\$(mktemp \"\$R/usr/local/bin/.keel-control.tmp.XXXXXX\")
    cp -f \"\$SD/keel-control.new\" \"\$TMP_BIN\"
    chown -h 0:0 \"\$TMP_BIN\" 2>/dev/null || true
    chmod 0755 \"\$TMP_BIN\"

    TMP_HA=\$(mktemp \"\$R/usr/local/bin/.keel-control-ha.tmp.XXXXXX\")
    cp -f \"\$SD/ha.new\" \"\$TMP_HA\"
    chown -h 0:0 \"\$TMP_HA\" 2>/dev/null || true
    chmod 0755 \"\$TMP_HA\"

    TMP_BK=\$(mktemp \"\$R/usr/local/bin/.keel-control-backup.tmp.XXXXXX\")
    cp -f \"\$SD/backup.new\" \"\$TMP_BK\"
    chown -h 0:0 \"\$TMP_BK\" 2>/dev/null || true
    chmod 0755 \"\$TMP_BK\"

    TMP_IHA=\$(mktemp \"\$R${iha_rel}.tmp.XXXXXX\")
    cp -f \"\$SD/init_ha.new\" \"\$TMP_IHA\"
    chown -h 0:0 \"\$TMP_IHA\" 2>/dev/null || true
    chmod $iha_mode \"\$TMP_IHA\"

    if [ \"\$INSTALL_ICTRL\" = \"1\" ]; then
      TMP_ICTRL=\$(mktemp \"\$R${ictrl_rel}.tmp.XXXXXX\")
      cp -f \"\$SD/init_ctrl.new\" \"\$TMP_ICTRL\"
      chown -h 0:0 \"\$TMP_ICTRL\" 2>/dev/null || true
      chmod $ictrl_mode \"\$TMP_ICTRL\"
    fi
    rm -rf \"\$SD\"

    [ ! -L \"\$R/usr/local/bin/keel-control\" ] && [ ! -d \"\$R/usr/local/bin/keel-control\" ]
    [ ! -L \"\$R/usr/local/bin/keel-control-ha.sh\" ] && [ ! -d \"\$R/usr/local/bin/keel-control-ha.sh\" ]
    [ ! -L \"\$R/usr/local/bin/keel-control-backup\" ] && [ ! -d \"\$R/usr/local/bin/keel-control-backup\" ]
    [ ! -L \"\$R$iha_rel\" ] && [ ! -d \"\$R$iha_rel\" ]
    if [ \"\$INSTALL_ICTRL\" = \"1\" ]; then
      [ ! -L \"\$R$ictrl_rel\" ] && [ ! -d \"\$R$ictrl_rel\" ]
    fi

    : > \"\$RB/applied\"
    mv -f \"\$TMP_HA\" \"\$R/usr/local/bin/keel-control-ha.sh\"; TMP_HA=\"\"
    mv -f \"\$TMP_BK\" \"\$R/usr/local/bin/keel-control-backup\"; TMP_BK=\"\"
    mv -f \"\$TMP_IHA\" \"\$R$iha_rel\"; TMP_IHA=\"\"
    if [ \"\$INSTALL_ICTRL\" = \"1\" ]; then
      : > \"\$RB/init_ctrl.touched\"
      mv -f \"\$TMP_ICTRL\" \"\$R$ictrl_rel\"; TMP_ICTRL=\"\"
    fi
    mv -f \"\$TMP_BIN\" \"\$R/usr/local/bin/keel-control\"; TMP_BIN=\"\"

    $reload_cmd
    $enable_ha_cmd

    $p_snip
    resolve_ha_env_p || exit 1
    ha_status_now() {
      if [ -n \"\$R\" ] && [ -n \"\$HA_ENV_P\" ]; then
        \"\$R/usr/local/bin/keel-control-ha.sh\" --env \"\$HA_ENV_P\" status 2>/dev/null || true
      else
        \"\$R/usr/local/bin/keel-control-ha.sh\" status 2>/dev/null || true
      fi
    }
    CUR_ST=\$(ha_status_now)
    CUR_ROLE=\"\"; CUR_SVC=\"\"; CUR_DMN=\"\"
    set -f
    for _tok in \$CUR_ST; do
      case \"\$_tok\" in
        role=*) CUR_ROLE=\"\${_tok#role=}\" ;;
        service=*) CUR_SVC=\"\${_tok#service=}\" ;;
        daemon=*) CUR_DMN=\"\${_tok#daemon=}\" ;;
      esac
    done
    set +f

    if [ \"\$CUR_ROLE\" = \"leader\" ] || [ \"\$CUR_SVC\" = \"active\" ]; then
      if [ \"$ha_changed\" = \"0\" ] && [ \"$FORCE\" = \"0\" ] && [ \"\$CUR_DMN\" = \"active\" ]; then
        OLD_PID=\$(host_kc_pid allow_deleted || true)
        $restart_ctrl_cmd
        i=0
        while [ \"\$i\" -lt \"$node_timeout\" ]; do
          NEW_PID=\$(host_kc_pid || true)
          ST_A=\$(ha_status_now)
          S_SVC=\"\"; S_DMN=\"\"; S_UNH=\"\"
          set -f
          for _tok in \$ST_A; do
            case \"\$_tok\" in
              service=*) S_SVC=\"\${_tok#service=}\" ;;
              daemon=*) S_DMN=\"\${_tok#daemon=}\" ;;
              unhealthy_since=*) S_UNH=\"\${_tok#unhealthy_since=}\" ;;
            esac
          done
          set +f
          if [ \"\$S_SVC\" = \"active\" ] && [ \"\$S_DMN\" = \"active\" ] && [ \"\$S_UNH\" = \"0\" ] && [ -n \"\$NEW_PID\" ] && { [ -z \"\$OLD_PID\" ] || [ \"\$NEW_PID\" != \"\$OLD_PID\" ]; } && pid_owns_tcp_listener \"\$NEW_PID\"; then
            sleep 1
            NEW_PID2=\$(host_kc_pid || true)
            ST_B=\$(ha_status_now)
            S_SVC2=\"\"; S_DMN2=\"\"; S_UNH2=\"\"
            set -f
            for _tok in \$ST_B; do
              case \"\$_tok\" in
                service=*) S_SVC2=\"\${_tok#service=}\" ;;
                daemon=*) S_DMN2=\"\${_tok#daemon=}\" ;;
                unhealthy_since=*) S_UNH2=\"\${_tok#unhealthy_since=}\" ;;
              esac
            done
            set +f
            if [ \"\$S_SVC2\" = \"active\" ] && [ \"\$S_DMN2\" = \"active\" ] && [ \"\$S_UNH2\" = \"0\" ] && [ \"\$NEW_PID2\" = \"\$NEW_PID\" ] && pid_owns_tcp_listener \"\$NEW_PID2\"; then
              \"\$R/usr/local/bin/keel-control\" check --manifest \"$man_p\" >/dev/null
              echo \"APPLIED_ROLE=leader HA_RESTARTED=0\"
              exit 0
            fi
            i=\$((i + 1))
            continue
          fi
          i=\$((i + 1))
          [ \"\$i\" -ge \"$node_timeout\" ] || sleep 1
        done
        echo \"LEADER_CTRL_RESTART_TIMEOUT\" >&2
        exit 1
      else
        printf \"1\\n\" > \"\$RB/ha.restarted\"
        $restart_ha_cmd
        i=0
        while [ \"\$i\" -lt \"$node_timeout\" ]; do
          ST_A=\$(ha_status_now)
          case \" \$ST_A \" in
            *\" daemon=active \"*)
              sleep 1
              ST_B=\$(ha_status_now)
              case \" \$ST_B \" in
                *\" daemon=active \"*)
                  echo \"APPLIED_ROLE=leader HA_RESTARTED=1\"
                  exit 0
                  ;;
              esac
              i=\$((i + 1))
              continue
              ;;
          esac
          i=\$((i + 1))
          [ \"\$i\" -ge \"$node_timeout\" ] || sleep 1
        done
        echo \"LEADER_HA_RESTART_TIMEOUT\" >&2
        exit 1
      fi
    else
      DID_HA_R=0
      if [ \"$ha_changed\" = \"1\" ] || [ \"$FORCE\" = \"1\" ] || [ \"\$CUR_DMN\" != \"active\" ]; then
        printf \"1\\n\" > \"\$RB/ha.restarted\"
        DID_HA_R=1
        $restart_ha_cmd
      fi
      i=0
      while [ \"\$i\" -lt \"$node_timeout\" ]; do
        ST_A=\$(ha_status_now)
        S_SVC=\"\"; S_DMN=\"\"; S_UNH=\"\"
        set -f
        for _tok in \$ST_A; do
          case \"\$_tok\" in
            service=*) S_SVC=\"\${_tok#service=}\" ;;
            daemon=*) S_DMN=\"\${_tok#daemon=}\" ;;
            unhealthy_since=*) S_UNH=\"\${_tok#unhealthy_since=}\" ;;
          esac
        done
        set +f
        if [ \"\$S_DMN\" = \"active\" ] && [ \"\$S_SVC\" = \"inactive\" ] && [ \"\$S_UNH\" = \"0\" ] && ctrl_unit_settled_inactive; then
          if [ \"\$DID_HA_R\" = \"1\" ]; then
            sleep 1
            ST_B=\$(ha_status_now)
            S_SVC2=\"\"; S_DMN2=\"\"; S_UNH2=\"\"
            set -f
            for _tok in \$ST_B; do
              case \"\$_tok\" in
                service=*) S_SVC2=\"\${_tok#service=}\" ;;
                daemon=*) S_DMN2=\"\${_tok#daemon=}\" ;;
                unhealthy_since=*) S_UNH2=\"\${_tok#unhealthy_since=}\" ;;
              esac
            done
            set +f
            if [ \"\$S_DMN2\" != \"active\" ] || [ \"\$S_SVC2\" != \"inactive\" ] || [ \"\$S_UNH2\" != \"0\" ] || ! ctrl_unit_settled_inactive; then
              i=\$((i + 1))
              continue
            fi
          fi
          echo \"APPLIED_ROLE=follower HA_RESTARTED=\$DID_HA_R\"
          exit 0
        fi
        i=\$((i + 1))
        [ \"\$i\" -ge \"$node_timeout\" ] || sleep 1
      done
      echo \"FOLLOWER_READY_TIMEOUT\" >&2
      exit 1
    fi
  "
}

rollback_control_one() {
  local node="$1" init_sys="$2" use_sudo="$3" rb_token="$4"
  local iha_rel ictrl_rel iha_mode ictrl_mode reload_cmd enable_ha_cmd disable_ha_cmd restart_ha_cmd stop_ha_cmd restart_ctrl_cmd stop_ctrl_cmd r_snip p_snip
  local rb_timeout="${KEEL_DEPLOY_CONTROL_ROLLBACK_TIMEOUT_SECS:-${KEEL_DEPLOY_CONTROL_QUORUM_TIMEOUT_SECS:-120}}"
  case "$rb_timeout" in
    ""|0*|*[!0-9]*) rb_timeout=120 ;;
  esac
  r_snip=$(ctrl_remote_root_snippet)
  p_snip=$(ctrl_remote_proc_helpers_snippet "$init_sys")
  case "$init_sys" in
    systemd)
      iha_rel="/etc/systemd/system/keel-control-ha.service"
      ictrl_rel="/etc/systemd/system/keel-control.service"
      iha_mode="0644"
      ictrl_mode="0644"
      reload_cmd="systemctl daemon-reload"
      enable_ha_cmd="systemctl enable keel-control-ha.service"
      disable_ha_cmd="systemctl disable keel-control-ha.service"
      restart_ha_cmd="systemctl restart keel-control-ha.service"
      stop_ha_cmd="systemctl stop keel-control-ha.service"
      restart_ctrl_cmd="systemctl restart keel-control.service"
      stop_ctrl_cmd="systemctl stop keel-control.service"
      ;;
    openrc)
      iha_rel="/etc/init.d/keel-control-ha"
      ictrl_rel="/etc/init.d/keel-control"
      iha_mode="0755"
      ictrl_mode="0755"
      reload_cmd="true"
      enable_ha_cmd="rc-update add keel-control-ha default"
      disable_ha_cmd="rc-update del keel-control-ha default"
      restart_ha_cmd="rc-service keel-control-ha restart"
      stop_ha_cmd="rc-service keel-control-ha stop"
      restart_ctrl_cmd="rc-service keel-control restart"
      stop_ctrl_cmd="rc-service keel-control stop"
      ;;
    *) return 1 ;;
  esac

  run_node_root_cmd "$node" "$use_sudo" "
    $r_snip
    RB=\"\$R/var/run/keel-control-rollback\"
    SD=\"\$R/usr/local/bin/.keel-control-deploy.$rb_token\"
    trap \"\" HUP INT PIPE TERM
    if [ ! -d \"\$RB\" ] && [ ! -L \"\$RB\" ]; then
      rm -rf \"\$SD\"
      exit 0
    fi
    [ -d \"\$RB\" ] && [ ! -L \"\$RB\" ] || exit 1
    [ -f \"\$RB/owner\" ] && [ ! -L \"\$RB/owner\" ] && [ \"\$(cat \"\$RB/owner\" 2>/dev/null || true)\" = \"$rb_token\" ] || {
      echo \"CONTROL_ROLLBACK_NOT_OWNED\" >&2
      exit 1
    }
    rm -rf \"\$SD\"
    if [ ! -f \"\$RB/applied\" ] || [ -L \"\$RB/applied\" ]; then
      rm -f \"\$R/usr/local/bin/keel-control.prev\"
      rm -rf \"\$RB\"
      exit 0
    fi
    RESTORE_OK=1
    restore_file() {
      _src=\"\$1\"; _abs=\"\$2\"; _dst=\"\$3\"; _mode=\"\$4\"
      if [ -f \"\$_abs\" ] && [ ! -L \"\$_abs\" ]; then
        rm -f \"\$_dst\" || RESTORE_OK=0
      elif [ -f \"\$_src\" ] && [ ! -L \"\$_src\" ] && [ ! -L \"\$_dst\" ] && [ ! -d \"\$_dst\" ]; then
        _tmp=\$(mktemp \"\${_dst}.rb.XXXXXX\" 2>/dev/null || true)
        if [ -n \"\$_tmp\" ] && cp -fp \"\$_src\" \"\$_tmp\" && chmod \"\$_mode\" \"\$_tmp\" && mv -f \"\$_tmp\" \"\$_dst\"; then
          :
        else
          [ -z \"\$_tmp\" ] || rm -f \"\$_tmp\"
          RESTORE_OK=0
        fi
      else
        RESTORE_OK=0
      fi
    }
    read_bool_marker() {
      _mf=\"\$1\"
      [ -f \"\$_mf\" ] && [ ! -L \"\$_mf\" ] || return 1
      _mv=\$(cat \"\$_mf\" 2>/dev/null || true)
      case \"\$_mv\" in 0|1) printf \"%s\" \"\$_mv\"; return 0 ;; esac
      return 1
    }
    HAVE_BIN=1
    if [ -f \"\$RB/bin.absent\" ] && [ ! -L \"\$RB/bin.absent\" ]; then
      HAVE_BIN=0
      rm -f \"\$R/usr/local/bin/keel-control\" \"\$R/usr/local/bin/keel-control.prev\" || RESTORE_OK=0
    elif [ -f \"\$R/usr/local/bin/keel-control.prev\" ] && [ ! -L \"\$R/usr/local/bin/keel-control.prev\" ] && [ ! -L \"\$R/usr/local/bin/keel-control\" ] && [ ! -d \"\$R/usr/local/bin/keel-control\" ]; then
      mv -f \"\$R/usr/local/bin/keel-control.prev\" \"\$R/usr/local/bin/keel-control\" || RESTORE_OK=0
    else
      RESTORE_OK=0
    fi
    restore_file \"\$RB/ha.prev\" \"\$RB/ha.absent\" \"\$R/usr/local/bin/keel-control-ha.sh\" 0755
    restore_file \"\$RB/backup.prev\" \"\$RB/backup.absent\" \"\$R/usr/local/bin/keel-control-backup\" 0755
    restore_file \"\$RB/init_ha.prev\" \"\$RB/init_ha.absent\" \"\$R$iha_rel\" \"$iha_mode\"
    if [ -f \"\$RB/init_ctrl.touched\" ] && [ ! -L \"\$RB/init_ctrl.touched\" ]; then
      restore_file \"\$RB/init_ctrl.prev\" \"\$RB/init_ctrl.absent\" \"\$R$ictrl_rel\" \"$ictrl_mode\"
    fi
    $reload_cmd >/dev/null 2>&1 || RESTORE_OK=0

    HA_WAS_EN=\$(read_bool_marker \"\$RB/ha.enabled\") || RESTORE_OK=0
    HA_WAS_RUN=\$(read_bool_marker \"\$RB/ha.running\") || RESTORE_OK=0
    HA_CHANGED=\$(read_bool_marker \"\$RB/ha.changed\") || RESTORE_OK=0
    HA_RESTARTED=\$(read_bool_marker \"\$RB/ha.restarted\") || RESTORE_OK=0

    if [ \"\$RESTORE_OK\" = \"1\" ]; then
      if [ \"\$HA_WAS_EN\" = \"1\" ]; then
        $enable_ha_cmd >/dev/null 2>&1 || RESTORE_OK=0
      else
        $disable_ha_cmd >/dev/null 2>&1 || RESTORE_OK=0
      fi
    fi

    $p_snip
    if ! resolve_ha_env_p; then
      RESTORE_OK=0
    fi
    ha_status_now() {
      if [ -n \"\$R\" ] && [ -n \"\$HA_ENV_P\" ]; then
        \"\$R/usr/local/bin/keel-control-ha.sh\" --env \"\$HA_ENV_P\" status 2>/dev/null || true
      else
        \"\$R/usr/local/bin/keel-control-ha.sh\" status 2>/dev/null || true
      fi
    }
    rb_now_s() {
      if [ -r /proc/uptime ]; then cut -d. -f1 /proc/uptime; else date +%s; fi
    }
    if [ \"\$RESTORE_OK\" = \"1\" ]; then
      if [ \"\$HA_WAS_RUN\" = \"1\" ]; then
        CUR_ST=\$(ha_status_now)
        CUR_DMN=\"\"
        set -f
        for _tok in \$CUR_ST; do
          case \"\$_tok\" in
            daemon=*) CUR_DMN=\"\${_tok#daemon=}\" ;;
          esac
        done
        set +f
        rb_deadline=\$(( \$(rb_now_s) + $rb_timeout ))
        rb_max_iter=\$(( $rb_timeout * 2 + 4 ))
        if [ \"\$HA_RESTARTED\" = \"1\" ] || [ \"\$HA_CHANGED\" = \"1\" ] || [ \"\$CUR_DMN\" != \"active\" ]; then
          $restart_ha_cmd >/dev/null 2>&1 || RESTORE_OK=0
          rb_i=0; rb_ok=0
          while [ \"\$RESTORE_OK\" = \"1\" ] && [ \"\$rb_i\" -lt \"\$rb_max_iter\" ]; do
            case \" \$(ha_status_now) \" in
              *\" daemon=active \"*)
                sleep 1
                case \" \$(ha_status_now) \" in *\" daemon=active \"*) rb_ok=1; break ;; esac
                ;;
            esac
            rb_i=\$((rb_i + 1))
            [ \"\$(rb_now_s)\" -lt \"\$rb_deadline\" ] || break
            sleep 1
          done
          [ \"\$rb_ok\" = \"1\" ] || RESTORE_OK=0
        else
          # Re-entrant bounded state-machine handling arbitrary leader<->follower/candidate transitions
          # within rb_timeout without ever stopping keel-control unless live role=follower && service=active!
          NEED_LEADER_RESTART=1
          OLD_RB_PID=\"\"
          rb_i=0; rb_ok=0
          while [ \"\$rb_i\" -lt \"\$rb_max_iter\" ]; do
            ST_NOW=\$(ha_status_now)
            R_ROLE=\"\"; R_SVC=\"\"; R_DMN=\"\"; R_UNH=\"\"
            set -f
            for _tok in \$ST_NOW; do
              case \"\$_tok\" in
                role=*) R_ROLE=\"\${_tok#role=}\" ;;
                service=*) R_SVC=\"\${_tok#service=}\" ;;
                daemon=*) R_DMN=\"\${_tok#daemon=}\" ;;
                unhealthy_since=*) R_UNH=\"\${_tok#unhealthy_since=}\" ;;
              esac
            done
            set +f
            if [ \"\$R_ROLE\" = \"leader\" ]; then
              if [ \"\$HAVE_BIN\" != \"1\" ]; then
                $stop_ctrl_cmd >/dev/null 2>&1 || true
                break
              fi
              if [ \"\$NEED_LEADER_RESTART\" = \"1\" ] || [ \"\$R_SVC\" != \"active\" ]; then
                OLD_RB_PID=\$(host_kc_pid allow_deleted || true)
                if $restart_ctrl_cmd >/dev/null 2>&1; then
                  NEED_LEADER_RESTART=0
                fi
              else
                RB_PID=\$(host_kc_pid || true)
                if [ \"\$R_SVC\" = \"active\" ] && [ \"\$R_DMN\" = \"active\" ] && [ \"\$R_UNH\" = \"0\" ] && [ -n \"\$RB_PID\" ] && { [ -z \"\$OLD_RB_PID\" ] || [ \"\$RB_PID\" != \"\$OLD_RB_PID\" ]; } && pid_owns_tcp_listener \"\$RB_PID\"; then
                  sleep 1
                  RB_PID2=\$(host_kc_pid || true)
                  ST_NOW2=\$(ha_status_now)
                  if [ \"\$RB_PID2\" = \"\$RB_PID\" ] && pid_owns_tcp_listener \"\$RB_PID2\"; then
                    case \" \$ST_NOW2 \" in
                      *\" role=leader \"*)
                        case \" \$ST_NOW2 \" in
                          *\" service=active \"*)
                            case \" \$ST_NOW2 \" in
                              *\" daemon=active \"*)
                                case \" \$ST_NOW2 \" in
                                  *\" unhealthy_since=0 \"*) rb_ok=1; break ;;
                                esac
                                ;;
                            esac
                            ;;
                        esac
                        ;;
                    esac
                  fi
                  rb_i=\$((rb_i + 1))
                  [ \"\$(rb_now_s)\" -lt \"\$rb_deadline\" ] || break
                  continue
                fi
              fi
            elif [ \"\$R_ROLE\" = \"follower\" ]; then
              if [ \"\$R_SVC\" = \"active\" ] || ! ctrl_unit_settled_inactive; then
                $stop_ctrl_cmd >/dev/null 2>&1 || true
                NEED_LEADER_RESTART=1
              elif [ \"\$R_SVC\" = \"inactive\" ] && [ \"\$R_DMN\" = \"active\" ] && ctrl_unit_settled_inactive; then
                sleep 1
                ST_NOW2=\$(ha_status_now)
                if ctrl_unit_settled_inactive; then
                  case \" \$ST_NOW2 \" in
                    *\" role=follower \"*)
                      case \" \$ST_NOW2 \" in
                        *\" service=inactive \"*)
                          case \" \$ST_NOW2 \" in
                            *\" daemon=active \"*) rb_ok=1; break ;;
                          esac
                          ;;
                      esac
                      ;;
                  esac
                fi
                rb_i=\$((rb_i + 1))
                [ \"\$(rb_now_s)\" -lt \"\$rb_deadline\" ] || break
                continue
              fi
            fi
            rb_i=\$((rb_i + 1))
            [ \"\$(rb_now_s)\" -lt \"\$rb_deadline\" ] || break
            sleep 1
          done
          [ \"\$rb_ok\" = \"1\" ] || RESTORE_OK=0
        fi
      else
        $stop_ctrl_cmd >/dev/null 2>&1 || true
        $stop_ha_cmd >/dev/null 2>&1 || true
      fi
    fi

    if [ \"\$RESTORE_OK\" = \"1\" ]; then
      rm -f \"\$R/usr/local/bin/keel-control.prev\"
      rm -rf \"\$RB\"
      exit 0
    fi
    echo \"CONTROL_ROLLBACK_INCOMPLETE\" >&2
    exit 1
  "
}

rollback_control_nodes() {
  # $1 = applied_nodes, $2 = rb_token, $3 = reachable_hosts, $4 = all_cluster_hosts, $5 = probed_count, $6 = quorum_timeout
  local applied_list="$1" rb_token="$2" reachable_hosts="$3" all_hosts="$4" probed_count="$5" quorum_timeout="$6"
  local rev="" n rb_fail=0
  [ -n "$applied_list" ] || return 0
  set -f
  for n in $applied_list; do
    rev="$n${rev:+ $rev}"
  done
  for n in $rev; do
    set +f
    control_node_meta "$n"
    warn "[control] $n: rolling back to pre-deploy snapshot..."
    if ! rollback_control_one "$n" "$C_INIT" "$C_SUDO" "$rb_token"; then
      warn "[control] $n: rollback FAILED (inspect /var/run/keel-control-rollback)"
      rb_fail=1
    fi
    set -f
  done
  set +f
  if [ "$rb_fail" -eq 0 ] && [ "$probed_count" -ge 2 ]; then
    local saved_int="$INTERRUPTED"
    INTERRUPTED=0
    if ! wait_for_control_cluster_quorum "$reachable_hosts" "$all_hosts" "$probed_count" "$quorum_timeout"; then
      warn "[control] post-rollback HA quorum did not converge within ${quorum_timeout}s (${CTRL_LAST_QUORUM_VERDICT:-unknown})"
      rb_fail=1
    fi
    if [ "${INTERRUPTED:-0}" = "0" ]; then
      INTERRUPTED="$saved_int"
    fi
  fi
  return "$rb_fail"
}

finalize_control_nodes() {
  local applied_list="$1" rb_token="$2" n r_snip
  r_snip=$(ctrl_remote_root_snippet)
  set -f
  for n in $applied_list; do
    set +f
    control_node_meta "$n"
    run_node_root_cmd "$n" "$C_SUDO" "
      $r_snip
      RB=\"\$R/var/run/keel-control-rollback\"
      if [ -d \"\$RB\" ] && [ ! -L \"\$RB\" ] && [ -f \"\$RB/owner\" ] && [ ! -L \"\$RB/owner\" ] && [ \"\$(cat \"\$RB/owner\" 2>/dev/null || true)\" = \"$rb_token\" ]; then
        rm -f \"\$R/usr/local/bin/keel-control.prev\"
        rm -rf \"\$RB\"
      fi
    " || warn "[control] $n: failed to clean rollback snapshot directory"
    set -f
  done
  set +f
}

run_control_stage() {
  control_stage_enabled || return 0
  [ "$NEED_CONTROL_STAGE" = "1" ] || return 0
  command -v python3 >/dev/null 2>&1 || die "[control] python3 is required locally for HA quorum and health JSON validation"

  local node_timeout="${KEEL_DEPLOY_CONTROL_NODE_TIMEOUT_SECS:-30}"
  local quorum_timeout="${KEEL_DEPLOY_CONTROL_QUORUM_TIMEOUT_SECS:-120}"
  case "$node_timeout" in
    ""|0*|*[!0-9]*) die "[control] KEEL_DEPLOY_CONTROL_NODE_TIMEOUT_SECS must be a positive integer: '$node_timeout'" ;;
  esac
  case "$quorum_timeout" in
    ""|0*|*[!0-9]*) die "[control] KEEL_DEPLOY_CONTROL_QUORUM_TIMEOUT_SECS must be a positive integer: '$quorum_timeout'" ;;
  esac

  local cluster_hosts="$HS_PRIMARY_HOST $HS_STANDBY_CN_HOST $HS_STANDBY_INTL_HOST"
  local reachable_hosts="" h p_out meta_line ha_line ha_raw=""
  local r_arch r_bin_sha r_ha_sha r_bk_sha r_iha_sha r_ictrl_sha man_p nk_p st_p
  local active_leader="" followers_list="" leader_list="" ordered_hosts=""
  local rb_token
  CTRL_LAST_QUORUM_VERDICT="SKIP (single-node --force)"
  rb_token=$(make_rb_token)

  log "=== Stage: control ==="

  local idx=0
  set -f
  for h in $cluster_hosts; do
    set +f
    if in_word_list "$h" "$EXCLUDE_NODES" && [ "$FORCE" = "0" ]; then
      die "[control] refusing to exclude control host '$h' without --force (all 3 HA nodes required for safe quorum rollout)"
    fi
    control_node_meta "$h"
    validate_ssh_target "$(ssh_target_for "$h")"
    # Probe all 3 HA hosts read-only (even --exclude hosts under --force):
    # - Only a genuine SSH transport failure (exit 255) on an unselected --force host is downgraded to __ssh_fail__.
    # - Any non-255 remote integrity/config failure (e.g. symlinked/permissive/malformed ha.env) fails closed!
    local probe_rc=0
    p_out=$(probe_control_one "$h" "$C_INIT" "$C_SUDO") || probe_rc=$?
    if [ "$probe_rc" -ne 0 ]; then
      if [ "$probe_rc" -eq 255 ]; then
        if { [ "$FORCE" = "1" ] && ! node_selected "$h"; } || { [ "$DRY_RUN" = "1" ] && [ "$FORCE" = "0" ]; }; then
          ha_raw="${ha_raw}${h}|__ssh_fail__
"
          set -f
          continue
        fi
      elif [ "$DRY_RUN" = "1" ] && [ "$FORCE" = "0" ]; then
        ha_raw="${ha_raw}${h}|__probe_error__
"
        set -f
        continue
      fi
      die "[control] $h: remote probe failed (rc=$probe_rc)"
    fi
    meta_line=$(printf '%s\n' "$p_out" | sed -n '1s/^META //p')
    ha_line=$(printf '%s\n' "$p_out" | sed -n '2s/^HA //p')
    [ -n "$meta_line" ] && [ -n "$ha_line" ] || die "[control] $h: malformed remote probe output"
    set -f
    # shellcheck disable=SC2086
    set -- $meta_line
    set +f
    [ "$#" -eq 9 ] || die "[control] $h: unexpected META field count ($#)"
    r_arch="$1"; r_bin_sha="$2"; r_ha_sha="$3"; r_bk_sha="$4"; r_iha_sha="$5"; r_ictrl_sha="$6"
    man_p="$7"; nk_p="$8"; st_p="$9"
    [ "$r_arch" = "$C_ARCH" ] || die "[control] $h: remote arch '$r_arch' != expected '$C_ARCH'"
    validate_ctrl_clean_path "$man_p" || die "[control] $h: unsafe remote manifest path '$man_p'"
    validate_ctrl_clean_path "$nk_p" || die "[control] $h: unsafe remote noise-key path '$nk_p'"
    validate_ctrl_clean_path "$st_p" || die "[control] $h: unsafe remote state-file path '$st_p'"
    idx=$((idx + 1))
    reachable_hosts="${reachable_hosts:+$reachable_hosts }$h"
    ha_raw="${ha_raw}${h}|${ha_line}
"
    # Store per-host probe metadata in positional variables keyed by 1..probed_count index.
    eval "CP_HOST_${idx}=\$h"
    eval "CP_ARCH_${idx}=\$C_ARCH"
    eval "CP_INIT_${idx}=\$C_INIT"
    eval "CP_SUDO_${idx}=\$C_SUDO"
    eval "CP_BIN_SHA_${idx}=\$r_bin_sha"
    eval "CP_HA_SHA_${idx}=\$r_ha_sha"
    eval "CP_BK_SHA_${idx}=\$r_bk_sha"
    eval "CP_IHA_SHA_${idx}=\$r_iha_sha"
    eval "CP_ICTRL_SHA_${idx}=\$r_ictrl_sha"
    eval "CP_MAN_${idx}=\$man_p"
    eval "CP_NK_${idx}=\$nk_p"
    eval "CP_ST_${idx}=\$st_p"
    eval "CP_HA_LINE_${idx}=\$ha_line"
    set -f
  done
  set +f
  local probed_count="$idx"

  local pre_verdict
  pre_verdict=$(evaluate_control_quorum "$ha_raw" "$cluster_hosts")
  case "$pre_verdict" in
    SPLIT_BRAIN\ *)
      die "[control] refusing rollout due to HA split-brain: ${pre_verdict#SPLIT_BRAIN }"
      ;;
    OK\ *)
      active_leader=$(printf '%s' "$pre_verdict" | sed -n 's/.*leader=\([^ ]*\).*/\1/p')
      log "HA pre-flight quorum OK (${pre_verdict#OK })"
      ;;
    FAIL\ *)
      if [ "$FORCE" = "0" ]; then
        if [ "$DRY_RUN" = "1" ]; then
          printf '  [control] CLUSTER: BLOCKED (pre-flight quorum unhealthy: %s)\n' "${pre_verdict#FAIL }"
          return 0
        fi
        die "[control] pre-flight HA quorum unhealthy (use --force only for degraded recovery without split-brain): ${pre_verdict#FAIL }"
      fi
      warn "[control] proceeding under --force despite degraded pre-flight quorum: ${pre_verdict#FAIL }"
      ;;
  esac

  # Order probed hosts strictly: followers first -> active leader last.
  local i=1 cur_h cur_ha cur_role
  while [ "$i" -le "$probed_count" ]; do
    eval "cur_h=\$CP_HOST_${i}"
    eval "cur_ha=\$CP_HA_LINE_${i}"
    cur_role=""
    set -f
    for _tok in $cur_ha; do
      case "$_tok" in role=*) cur_role="${_tok#role=}" ;; esac
    done
    set +f
    if [ "$cur_h" = "$active_leader" ] || [ "$cur_role" = "leader" ]; then
      leader_list="${leader_list:+$leader_list }$i"
    else
      followers_list="${followers_list:+$followers_list }$i"
    fi
    i=$((i + 1))
  done
  ordered_hosts="$followers_list${leader_list:+ $leader_list}"

  local update_indices="" staged_nodes="" applied_nodes=""
  local c_arch c_init c_sudo bin_src want_bin_sha iha_src want_iha_sha ictrl_src want_ictrl_sha
  local cur_term cur_svc cur_dmn cur_unh cur_qlost
  local bin_sync ha_sync bk_sync iha_sync ictrl_sync node_healthy want_short r_short ha_changed

  set -f
  for i in $ordered_hosts; do
    set +f
    eval "cur_h=\$CP_HOST_${i}"
    node_selected "$cur_h" || { set -f; continue; }
    eval "c_arch=\$CP_ARCH_${i}"
    eval "c_init=\$CP_INIT_${i}"
    eval "c_sudo=\$CP_SUDO_${i}"
    eval "r_bin_sha=\$CP_BIN_SHA_${i}"
    eval "r_ha_sha=\$CP_HA_SHA_${i}"
    eval "r_bk_sha=\$CP_BK_SHA_${i}"
    eval "r_iha_sha=\$CP_IHA_SHA_${i}"
    eval "r_ictrl_sha=\$CP_ICTRL_SHA_${i}"
    eval "cur_ha=\$CP_HA_LINE_${i}"

    if [ "$c_arch" = "x86_64" ]; then
      bin_src="$BIN_CTRL_X86"; want_bin_sha="$SHA_CTRL_X86"
    else
      bin_src="$BIN_CTRL_ARM"; want_bin_sha="$SHA_CTRL_ARM"
    fi
    if [ "$c_init" = "systemd" ]; then
      iha_src="$INIT_CTRL_HA_SVC"; want_iha_sha="$SHA_CTRL_HA_SVC"
      ictrl_src="$INIT_CTRL_SVC"; want_ictrl_sha="$SHA_CTRL_SVC"
    else
      iha_src="$INIT_CTRL_HA_OPENRC"; want_iha_sha="$SHA_CTRL_HA_OPENRC"
      ictrl_src="$INIT_CTRL_OPENRC"; want_ictrl_sha="$SHA_CTRL_OPENRC"
    fi

    cur_role="?"; cur_term="?"; cur_svc="?"; cur_dmn="?"; cur_unh="?"; cur_qlost="?"
    set -f
    for _tok in $cur_ha; do
      case "$_tok" in
        role=*) cur_role="${_tok#role=}" ;;
        term=*) cur_term="${_tok#term=}" ;;
        service=*) cur_svc="${_tok#service=}" ;;
        daemon=*) cur_dmn="${_tok#daemon=}" ;;
        unhealthy_since=*) cur_unh="${_tok#unhealthy_since=}" ;;
        quorum_lost_since=*) cur_qlost="${_tok#quorum_lost_since=}" ;;
      esac
    done
    set +f

    bin_sync="ok"; ha_sync="ok"; bk_sync="ok"; iha_sync="ok"; ictrl_sync="ok"
    [ "$r_bin_sha" = "$want_bin_sha" ] || bin_sync="update"
    [ "$r_ha_sha" = "$SHA_CTRL_HA" ] || ha_sync="update"
    [ "$r_bk_sha" = "$SHA_CTRL_BACKUP" ] || bk_sync="update"
    [ "$r_iha_sha" = "$want_iha_sha" ] || iha_sync="update"
    if [ "$c_init" = "systemd" ]; then
      if [ "$r_ictrl_sha" = "none" ]; then
        ictrl_sync="install"
      else
        ictrl_sync="preserve"
      fi
    else
      [ "$r_ictrl_sha" = "$want_ictrl_sha" ] || ictrl_sync="update"
    fi

    node_healthy=0
    if [ "$cur_dmn" = "active" ] && [ "$cur_unh" = "0" ] && [ "$cur_qlost" = "0" ]; then
      if [ "$cur_role" = "leader" ] && [ "$cur_svc" = "active" ]; then
        node_healthy=1
      elif [ "$cur_role" = "follower" ] && [ "$cur_svc" = "inactive" ]; then
        node_healthy=1
      fi
    fi

    want_short=$(printf '%s' "$want_bin_sha" | cut -c1-8)
    r_short=$(printf '%s' "$r_bin_sha" | cut -c1-8)
    ha_changed=0
    if [ "$ha_sync" != "ok" ] || [ "$iha_sync" != "ok" ]; then
      ha_changed=1
    fi
    eval "CP_BIN_SRC_${i}=\$bin_src"
    eval "CP_WANT_BIN_SHA_${i}=\$want_bin_sha"
    eval "CP_IHA_SRC_${i}=\$iha_src"
    eval "CP_WANT_IHA_SHA_${i}=\$want_iha_sha"
    eval "CP_ICTRL_SRC_${i}=\$ictrl_src"
    eval "CP_WANT_ICTRL_SHA_${i}=\$want_ictrl_sha"
    eval "CP_HA_CHANGED_${i}=\$ha_changed"
    eval "CP_ROLE_${i}=\$cur_role"
    eval "CP_R_SHORT_${i}=\$r_short"
    eval "CP_W_SHORT_${i}=\$want_short"

    if [ "$FORCE" = "0" ] && [ "$bin_sync" = "ok" ] && [ "$ha_sync" = "ok" ] && [ "$bk_sync" = "ok" ] && [ "$iha_sync" = "ok" ] && { [ "$ictrl_sync" = "ok" ] || [ "$ictrl_sync" = "preserve" ]; } && [ "$node_healthy" = "1" ]; then
      if [ "$DRY_RUN" = "1" ]; then
        printf '  [%-7s] %-15s (%s/%s): WOULD-SKIP (up-to-date %s, role=%s, term=%s, svc=%s)\n' "control" "$cur_h" "$c_arch" "$c_init" "$want_short" "$cur_role" "$cur_term" "$cur_svc"
      else
        printf '  [%-7s] %-15s: UP-TO-DATE (%s, role=%s, term=%s, svc=%s)\n' "control" "$cur_h" "$want_short" "$cur_role" "$cur_term" "$cur_svc"
      fi
    else
      if [ "$DRY_RUN" = "1" ]; then
        printf '  [%-7s] %-15s (%s/%s): WOULD-UPDATE (%s -> %s, role=%s, ha=%s, bk=%s, iha=%s, ictrl=%s, svc=%s, daemon=%s)\n' "control" "$cur_h" "$c_arch" "$c_init" "$r_short" "$want_short" "$cur_role" "$ha_sync" "$bk_sync" "$iha_sync" "$ictrl_sync" "$cur_svc" "$cur_dmn"
      else
        update_indices="${update_indices:+$update_indices }$i"
      fi
    fi
    set -f
  done
  set +f

  [ "$DRY_RUN" = "0" ] || return 0
  [ -n "$update_indices" ] || return 0

  # Phase 1: Pre-stage and pre-flight validate on EVERY selected target node before touching any live file or service.
  set -f
  for i in $update_indices; do
    set +f
    if [ "${INTERRUPTED:-0}" != "0" ]; then
      cleanup_staged_control_nodes "$staged_nodes" "$rb_token"
      interrupted_exit
    fi
    eval "cur_h=\$CP_HOST_${i}"
    eval "c_init=\$CP_INIT_${i}"
    eval "c_sudo=\$CP_SUDO_${i}"
    eval "bin_src=\$CP_BIN_SRC_${i}"
    eval "want_bin_sha=\$CP_WANT_BIN_SHA_${i}"
    eval "iha_src=\$CP_IHA_SRC_${i}"
    eval "want_iha_sha=\$CP_WANT_IHA_SHA_${i}"
    eval "ictrl_src=\$CP_ICTRL_SRC_${i}"
    eval "want_ictrl_sha=\$CP_WANT_ICTRL_SHA_${i}"
    eval "man_p=\$CP_MAN_${i}"
    eval "nk_p=\$CP_NK_${i}"
    eval "st_p=\$CP_ST_${i}"
    staged_nodes="${staged_nodes:+$staged_nodes }$cur_h"
    if ! stream_and_validate_control_stage "$cur_h" "$c_init" "$c_sudo" "$rb_token" "$bin_src" "$want_bin_sha" "$iha_src" "$want_iha_sha" "$ictrl_src" "$want_ictrl_sha" "$man_p" "$nk_p" "$st_p"; then
      cleanup_staged_control_nodes "$staged_nodes" "$rb_token"
      die "[control] $cur_h: pre-flight staging or manifest/health validation failed (aborted before touching any live node)"
    fi
    if [ "${INTERRUPTED:-0}" != "0" ]; then
      cleanup_staged_control_nodes "$staged_nodes" "$rb_token"
      interrupted_exit
    fi
    set -f
  done
  set +f

  # Phase 2: Sequential atomic swap + minimally-disruptive restart (followers -> active leader) + quorum gate.
  # Re-checks live role before applying so a leadership shift during Phase 1 still defers the current leader to last
  # (each host may be deferred at most once to guarantee termination under flapping leadership).
  local pending_indices="$update_indices" deferred_leaders="" up_rc step_quorum_wait apply_out applied_role applied_ha_r live_st
  while [ -n "$pending_indices" ]; do
    set -f
    # shellcheck disable=SC2086
    set -- $pending_indices
    set +f
    i="$1"
    shift
    pending_indices="$*"

    if [ "${INTERRUPTED:-0}" != "0" ]; then
      cleanup_staged_control_nodes "$staged_nodes" "$rb_token"
      rollback_control_nodes "$applied_nodes" "$rb_token" "$reachable_hosts" "$cluster_hosts" "$probed_count" "$quorum_timeout" || true
      interrupted_exit
    fi

    eval "cur_h=\$CP_HOST_${i}"
    eval "c_init=\$CP_INIT_${i}"
    eval "c_sudo=\$CP_SUDO_${i}"
    eval "ha_changed=\$CP_HA_CHANGED_${i}"
    eval "want_bin_sha=\$CP_WANT_BIN_SHA_${i}"
    eval "want_iha_sha=\$CP_WANT_IHA_SHA_${i}"
    eval "want_ictrl_sha=\$CP_WANT_ICTRL_SHA_${i}"
    eval "man_p=\$CP_MAN_${i}"
    eval "nk_p=\$CP_NK_${i}"
    eval "st_p=\$CP_ST_${i}"
    eval "cur_role=\$CP_ROLE_${i}"
    eval "r_short=\$CP_R_SHORT_${i}"
    eval "want_short=\$CP_W_SHORT_${i}"

    if [ -n "$pending_indices" ] && ! in_word_list "$cur_h" "$deferred_leaders"; then
      live_st=$(probe_control_ha_status_only "$cur_h" "$c_sudo" 2>/dev/null || true)
      case " $live_st " in
        *" role=leader "*|*" service=active "*)
          deferred_leaders="${deferred_leaders:+$deferred_leaders }$cur_h"
          cur_role="leader"
          eval "CP_ROLE_${i}=leader"
          pending_indices="$pending_indices $i"
          continue
          ;;
      esac
    fi

    printf '  [%-7s] %-15s: UPDATING (%s -> %s, %s, role=%s, ha_restart=%s)...\n' "control" "$cur_h" "$r_short" "$want_short" "$c_init" "$cur_role" "$ha_changed" || true
    applied_nodes="${applied_nodes:+$applied_nodes }$cur_h"
    up_rc=0
    apply_out=""
    apply_out=$(apply_control_node "$cur_h" "$c_init" "$c_sudo" "$ha_changed" "$rb_token" "$want_bin_sha" "$want_iha_sha" "$want_ictrl_sha" "$man_p") || up_rc=$?
    if [ "${INTERRUPTED:-0}" != "0" ] && [ "$up_rc" -eq 0 ]; then
      up_rc="$INTERRUPTED"
    fi
    if [ "$up_rc" -eq 75 ]; then
      cleanup_staged_control_nodes "$staged_nodes" "$rb_token"
      applied_nodes=$(printf '%s' "$applied_nodes" | awk -v drop="$cur_h" '{out=""; for(k=1;k<=NF;k++) if($k!=drop) out=out (out?" ":"") $k; print out}')
      if ! rollback_control_nodes "$applied_nodes" "$rb_token" "$reachable_hosts" "$cluster_hosts" "$probed_count" "$quorum_timeout"; then
        die "[control] $cur_h: previous control rollback pending (/var/run/keel-control-rollback exists) AND rollback of earlier nodes failed; manual recovery required"
      fi
      die "[control] $cur_h: previous control rollback pending (/var/run/keel-control-rollback exists); earlier nodes rolled back, resolve manually before retrying"
    fi
    if [ "$up_rc" -ne 0 ]; then
      warn "[control] $cur_h: node swap/restart failed (rc=$up_rc); initiating cluster-atomic rollback..."
      cleanup_staged_control_nodes "$staged_nodes" "$rb_token"
      if ! rollback_control_nodes "$applied_nodes" "$rb_token" "$reachable_hosts" "$cluster_hosts" "$probed_count" "$quorum_timeout"; then
        die "[control] $cur_h: deployment failed AND automatic cluster rollback had errors; manual inspection required"
      fi
      interrupted_exit
      die "[control] $cur_h: deployment failed; rolled back updated control nodes to previous state"
    fi

    applied_role="$cur_role"
    applied_ha_r="$ha_changed"
    set -f
    for _atok in $apply_out; do
      case "$_atok" in
        APPLIED_ROLE=*) applied_role="${_atok#APPLIED_ROLE=}" ;;
        HA_RESTARTED=*) applied_ha_r="${_atok#HA_RESTARTED=}" ;;
      esac
    done
    set +f

    if [ "$probed_count" -ge 2 ]; then
      step_quorum_wait="$node_timeout"
      if [ "$applied_role" = "leader" ] || [ "$applied_ha_r" = "1" ] || [ "$ha_changed" = "1" ] || [ "$FORCE" = "1" ]; then
        step_quorum_wait="$quorum_timeout"
      fi
      if ! wait_for_control_cluster_quorum "$reachable_hosts" "$cluster_hosts" "$probed_count" "$step_quorum_wait"; then
        warn "[control] $cur_h: cluster quorum failed to converge within ${step_quorum_wait}s (${CTRL_LAST_QUORUM_VERDICT:-unknown}); initiating cluster-atomic rollback..."
        cleanup_staged_control_nodes "$staged_nodes" "$rb_token"
        if ! rollback_control_nodes "$applied_nodes" "$rb_token" "$reachable_hosts" "$cluster_hosts" "$probed_count" "$quorum_timeout"; then
          die "[control] $cur_h: quorum check failed AND automatic cluster rollback had errors; manual inspection required"
        fi
        interrupted_exit
        die "[control] $cur_h: cluster quorum check failed after update; rolled back updated control nodes"
      fi
    else
      if ! run_remote_control_health "$cur_h" "$c_sudo" "/usr/local/bin/keel-control" "$man_p" "$nk_p" "$st_p"; then
        cleanup_staged_control_nodes "$staged_nodes" "$rb_token"
        rollback_control_nodes "$applied_nodes" "$rb_token" "$reachable_hosts" "$cluster_hosts" "$probed_count" "$quorum_timeout" || true
        interrupted_exit
        die "[control] $cur_h: post-swap health validation failed in single-node --force recovery"
      fi
      CTRL_LAST_QUORUM_VERDICT="OK single-node-force=$cur_h"
    fi
    printf '  [%-7s] %-15s: UPDATED OK (%s, %s)\n' "control" "$cur_h" "$want_short" "${CTRL_LAST_QUORUM_VERDICT#OK }" || true
  done

  if [ "${INTERRUPTED:-0}" != "0" ]; then
    cleanup_staged_control_nodes "$staged_nodes" "$rb_token"
    rollback_control_nodes "$applied_nodes" "$rb_token" "$reachable_hosts" "$cluster_hosts" "$probed_count" "$quorum_timeout" || true
    interrupted_exit
  fi

  # Phase 3: Finalize and clean .prev / rollback directories across all applied control nodes.
  finalize_control_nodes "$applied_nodes" "$rb_token"
}

run_control_stage
run_stage canary  "${FLEET_CANARY_NODES:-}"
run_stage vps     "${FLEET_VPS_NODES:-}"
run_stage routers "${FLEET_ROUTER_NODES:-}"
run_derp_stage

interrupted_exit
if [ "$DRY_RUN" = "0" ] && [ "$SKIP_SMOKE" = "0" ]; then
  log "Running post-deploy tailnet-smoke.sh..."
  if [ -n "$EXCLUDE_CSV" ]; then
    KEEL_FLEET_ENV="$FLEET_ENV" "$REPO_ROOT/scripts/tailnet-smoke.sh" --exclude "$EXCLUDE_CSV"
  else
    KEEL_FLEET_ENV="$FLEET_ENV" "$REPO_ROOT/scripts/tailnet-smoke.sh"
  fi
fi
