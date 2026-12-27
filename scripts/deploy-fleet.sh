#!/bin/sh
# Idempotent SHA-256-aware staged deployment script for a Keelscale fleet.
# Stages: canary -> vps -> routers -> tailnet-smoke.sh.
# OpenWrt 25.12+ routers (`procd` + `apk`) are deployed via native `.apk` packages; older
# OpenWrt routers (`opkg`) and VPS nodes (`systemd` / `openrc`) deploy static binaries directly.
# Requires a populated private/fleet.env or scripts/fleet.env (copy from scripts/fleet.env.example) or KEEL_FLEET_ENV.
#
# Usage:
#   deploy-fleet.sh [--no-build] [--stage canary|vps|routers|derp|all]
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
INIT_SVC="$REPO_ROOT/scripts/init/keelscaled.service"
INIT_OPENRC="$REPO_ROOT/scripts/init/keelscaled.openrc"
INIT_PROCD="$REPO_ROOT/scripts/init/keelscaled.procd"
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

NO_BUILD=0
STAGE="all"
NODES_CSV=""
EXCLUDE_CSV=""
APK_FILE=""
FORCE=0
DRY_RUN=0
SKIP_SMOKE=0

SSH_OPTS="-o ConnectTimeout=10 -o BatchMode=yes -o ControlMaster=no -o ControlPath=none -o StrictHostKeyChecking=yes"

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
  --no-build               Skip cargo build; validate existing target/*-musl/release/keelscaled
  --stage STAGE            canary | vps | routers | derp | all (default: all)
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
    --force) FORCE=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    --skip-smoke) SKIP_SMOKE=1; shift ;;
    -h|--help) usage 0 ;;
    *) die "Unknown option: $1" ;;
  esac
done

case "$STAGE" in
  canary|vps|routers|derp|all) ;;
  *) die "Invalid --stage '$STAGE' (expected canary|vps|routers|derp|all)" ;;
esac

if [ "$FLEET_ENV_DUAL_WARN" = "1" ]; then
  warn "both private/fleet.env and scripts/fleet.env exist; using private/fleet.env"
fi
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
  _fe_mode=$(ls -ldL "$_fe_path" 2>/dev/null | awk '{print $1}' || true)
  case "$_fe_mode" in
    ""|????------*) ;;
    *)
      echo "ERROR: Fleet inventory '${FLEET_ENV}' has permissive mode (${_fe_mode}); run: chmod 0600 '${FLEET_ENV}'" >&2
      exit 2
      ;;
  esac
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
  [ -f "$FLEET_SSH_KNOWN_HOSTS" ] && [ -r "$FLEET_SSH_KNOWN_HOSTS" ] || die "Unreadable FLEET_SSH_KNOWN_HOSTS file: $FLEET_SSH_KNOWN_HOSTS"
  [ ! -L "$FLEET_SSH_KNOWN_HOSTS" ] || die "FLEET_SSH_KNOWN_HOSTS must not be a symlink: $FLEET_SSH_KNOWN_HOSTS"
  [ "$(stat -c %u "$FLEET_SSH_KNOWN_HOSTS" 2>/dev/null || stat -f %u "$FLEET_SSH_KNOWN_HOSTS" 2>/dev/null || true)" = "$(id -u)" ] || die "FLEET_SSH_KNOWN_HOSTS must be owned by uid $(id -u): $FLEET_SSH_KNOWN_HOSTS"
  _kh_dir=$(dirname "$FLEET_SSH_KNOWN_HOSTS")
  [ -d "$_kh_dir" ] && [ ! -L "$_kh_dir" ] || die "FLEET_SSH_KNOWN_HOSTS parent must be a real directory: $_kh_dir"
  [ "$(stat -c %u "$_kh_dir" 2>/dev/null || stat -f %u "$_kh_dir" 2>/dev/null || true)" = "$(id -u)" ] || die "FLEET_SSH_KNOWN_HOSTS parent must be owned by uid $(id -u): $_kh_dir"
  case "$(ls -ld "$_kh_dir" 2>/dev/null | awk '{print $1}' || true)" in ?????w*|????????w*) die "FLEET_SSH_KNOWN_HOSTS parent must not be group/world writable: $_kh_dir" ;; esac
  SSH_OPTS="-o ConnectTimeout=10 -o BatchMode=yes -o ControlMaster=no -o ControlPath=none -o StrictHostKeyChecking=yes -o UserKnownHostsFile=${FLEET_SSH_KNOWN_HOSTS}"
elif [ "${KEEL_ALLOW_SSH_TOFU:-0}" = "1" ]; then
  warn "KEEL_ALLOW_SSH_TOFU=1: SSH host-key checking is using TOFU (accept-new)"
  SSH_OPTS="-o ConnectTimeout=10 -o BatchMode=yes -o ControlMaster=no -o ControlPath=none -o StrictHostKeyChecking=accept-new"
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

ALL_KNOWN="${FLEET_CANARY_NODES:-} ${FLEET_VPS_NODES:-} ${FLEET_ROUTER_NODES:-} ${DERP_RELAY_HOSTS}"
[ -n "$(printf '%s' "$ALL_KNOWN" | tr -d ' \t\n')" ] || die "fleet.env defines no nodes (FLEET_CANARY_NODES/FLEET_VPS_NODES/FLEET_ROUTER_NODES/FLEET_DERP_RELAYS)"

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
    set +f
    node_selected "$_dr_host" || { set -f; continue; }
    case "$_dr_arch" in
      x86_64)  NEED_X86=1 ;;
      aarch64) NEED_ARM_BIN=1 ;;
      *) die "Unsupported arch '$_dr_arch' in FLEET_DERP_RELAYS entry '$_dr_entry'" ;;
    esac
    set -f
  done
  set +f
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
  node_selected "$_kn" || { set -f; continue; }
  validate_ssh_target "$(ssh_target_for "$_kn")"
  set -f
done
set +f

ssh_node_n() {
  local node="$1" target
  shift
  target=$(ssh_target_for "$node")
  validate_ssh_target "$target"
  set -f
  # shellcheck disable=SC2086
  set -- $SSH_OPTS $target "$@"
  set +f
  ssh -n "$@"
}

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

stream_to_node_stage() {
  local node="$1" use_sudo="$2" bin_src="$3" init_src="$4" sw_src="$5"
  local init_stage='umask 077 && rm -rf /var/run/keelscale-deploy && mkdir -m 0700 /var/run/keelscale-deploy && { cat > /var/run/keelscale-deploy/keelscaled.new || { rm -rf /var/run/keelscale-deploy; exit 1; }; }'
  local init_file_stage='umask 077 && [ -d /var/run/keelscale-deploy ] && [ ! -L /var/run/keelscale-deploy ] && { cat > /var/run/keelscale-deploy/init.new || { rm -rf /var/run/keelscale-deploy; exit 1; }; }'
  local sw_file_stage='umask 077 && [ -d /var/run/keelscale-deploy ] && [ ! -L /var/run/keelscale-deploy ] && { cat > /var/run/keelscale-deploy/switch.new || { rm -rf /var/run/keelscale-deploy; exit 1; }; }'
  local prefix=""
  [ "$use_sudo" = "1" ] && prefix="sudo -n "
  ssh_node_io "$node" "${prefix}sh -eu -c '$init_stage'" < "$bin_src" || return 1
  ssh_node_io "$node" "${prefix}sh -eu -c '$init_file_stage'" < "$init_src" || return 1
  ssh_node_io "$node" "${prefix}sh -eu -c '$sw_file_stage'" < "$sw_src" || return 1
}

stream_apk_to_node_stage() {
  local node="$1" use_sudo="$2" apk_src="$3"
  local apk_stage='umask 077 && rm -rf /var/run/keelscale-deploy && mkdir -m 0700 /var/run/keelscale-deploy && { cat > /var/run/keelscale-deploy/keelscale.apk || { rm -rf /var/run/keelscale-deploy; exit 1; }; }'
  local prefix=""
  [ "$use_sudo" = "1" ] && prefix="sudo -n "
  ssh_node_io "$node" "${prefix}sh -eu -c '$apk_stage'" < "$apk_src" || return 1
}

stream_derp_to_node_stage() {
  local node="$1" use_sudo="$2" bin_src="$3"
  local derp_stage='umask 077 && rm -rf /var/run/keel-derper-deploy && mkdir -m 0700 /var/run/keel-derper-deploy && { cat > /var/run/keel-derper-deploy/keel-derper.new || { rm -rf /var/run/keel-derper-deploy; exit 1; }; }'
  local prefix=""
  [ "$use_sudo" = "1" ] && prefix="sudo -n "
  ssh_node_io "$node" "${prefix}sh -eu -c '$derp_stage'" < "$bin_src" || return 1
}

run_node_root_cmd() {
  # $1 = node, $2 = N_SUDO (0|1), $3 = sh script (single-quote safe: must not contain literal ')
  [ "$#" -eq 3 ] || die "Internal error: run_node_root_cmd expected 3 arguments, got $#"
  local node="$1" use_sudo="$2" cmd="$3"
  case "$cmd" in
    *"'"*) die "Internal error: remote command contains literal single quote" ;;
  esac
  if [ "$use_sudo" = "1" ]; then
    ssh_node_n "$node" "sudo -n sh -eu -c '$cmd'"
  else
    ssh_node_n "$node" "sh -eu -c '$cmd'"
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
  # $1 = path, $2 = expected_arch (x86_64|aarch64)
  local path="$1" arch="$2" sz finfo sha
  [ -f "$path" ] || die "Missing release binary: $path (run without --no-build)"
  sz=$(wc -c < "$path" | tr -d ' ')
  [ "$sz" -gt 0 ] && [ "$sz" -le "$MAX_BYTES" ] || die "$path size ${sz}B exceeds limit ${MAX_BYTES}B"
  finfo=$(file -b "$path")
  printf '%s' "$finfo" | grep -q 'ELF 64-bit' || die "$path is not ELF 64-bit: $finfo"
  printf '%s' "$finfo" | grep -q 'static' || die "$path is not statically linked: $finfo"
  case "$arch" in
    x86_64)  printf '%s' "$finfo" | grep -q 'x86-64' || die "$path arch mismatch: $finfo" ;;
    aarch64) printf '%s' "$finfo" | grep -q 'aarch64' || die "$path arch mismatch: $finfo" ;;
  esac
  sha=$(local_sha256 "$path")
  log "Artifact OK ($arch): ${sz}B sha256=${sha}"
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
    log "Building release static musl binaries ($BUILD_TARGETS)..."
    # shellcheck disable=SC2086
    (cd "$REPO_ROOT" && cargo build --release --locked $BUILD_TARGETS -p keelscale --bin keelscaled --features portmapper)
  fi
fi

SHA_X86=""
SHA_ARM=""
if [ "$NEED_X86" = "1" ]; then
  validate_binary "$BIN_X86" x86_64
  SHA_X86=$(local_sha256 "$BIN_X86")
fi
if [ "$NEED_ARM_BIN" = "1" ]; then
  validate_binary "$BIN_ARM" aarch64
  SHA_ARM=$(local_sha256 "$BIN_ARM")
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

restart_service_cmd() {
  case "$1" in
    systemd) echo 'systemctl restart keelscaled' ;;
    openrc)  echo 'rc-service keelscaled restart' ;;
    procd)   echo '/etc/init.d/keelscaled restart' ;;
    *)       die "Unknown init type: $1" ;;
  esac
}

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
  rb_token="$(date +%s).$$.$RANDOM"

  local probe
  probe=$(run_node_root_cmd "$node" "$use_sudo" "
    ARCH=\$(uname -m)
    if [ -r /usr/local/bin/keelscaled ]; then
      set -- \$(sha256sum /usr/local/bin/keelscaled)
      SHA=\"\$1\"
    else
      SHA=\"none\"
    fi
    if [ -r \"$init_dst\" ]; then
      set -- \$(sha256sum \"$init_dst\")
      ISHA=\"\$1\"
    else
      ISHA=\"none\"
    fi
    if [ -r /usr/local/sbin/keelscale-switch.sh ]; then
      set -- \$(sha256sum /usr/local/sbin/keelscale-switch.sh)
      SWSHA=\"\$1\"
    else
      SWSHA=\"none\"
    fi
    STATE=\"not_running\"
    if /usr/local/bin/keel status --json 2>/dev/null | grep -q \"\\\"backend_state\\\": \\\"Running\\\"\"; then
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
    GO_TS=0
    _init_mnt=\$(readlink /proc/1/ns/mnt 2>/dev/null || true)
    for p in \$(pidof tailscaled 2>/dev/null || true); do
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
        GO_TS=1
        break
      fi
    done
    USR_KEEL=1
    if [ -f /etc/openwrt_release ]; then
      if [ ! -L /usr/bin/keel ] || [ ! -f /usr/bin/keel ] || [ ! -x /usr/bin/keel ]; then
        USR_KEEL=0
      fi
    fi
    echo \"\$ARCH \$SHA \$STATE \$ISHA \$SWSHA \$HAS_APK \$APK_VER \$GO_TS \$USR_KEEL\"
  ") || die "[$stage] $node: remote probe failed"

  set -f
  # shellcheck disable=SC2086
  set -- $probe
  set +f
  [ "$#" -eq 9 ] || die "[$stage] $node: unexpected remote probe output ($# fields)"
  local r_arch="$1" r_sha="$2" r_state="$3" r_init_sha="$4" r_sw_sha="$5" r_has_apk="$6" r_apk_ver="$7" r_go_ts="$8" r_usr_keel="$9"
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

  local restart_cmd reload_cmd="" rb_reload=""
  restart_cmd=$(restart_service_cmd "$init_sys")
  if [ "$init_sys" = "systemd" ]; then
    reload_cmd="systemctl daemon-reload"
    rb_reload="systemctl daemon-reload"
  else
    rb_reload="true"
  fi

  if [ "$use_apk" = "1" ]; then
    printf '  [%-7s] %-7s: UPDATING via apk (%s -> %s, %s -> %s, init=%s, sw=%s)...\n' "$stage" "$node" "$r_short" "$want_short" "$r_apk_ver" "$ROUTER_APK_PKG" "$init_sync" "$sw_sync"
    stream_apk_to_node_stage "$node" "$use_sudo" "$ROUTER_APK_PATH" || die "[$stage] $node: apk stage stream failed"
    interrupted_exit

    local up_rc=0
    run_node_root_cmd "$node" "$use_sudo" "
      cleanup_deploy() { rm -rf /var/run/keelscale-deploy; }
      trap cleanup_deploy EXIT
      trap \"exit 129\" HUP
      trap \"exit 130\" INT
      trap \"exit 143\" TERM
      RB=/var/run/keelscale-rollback
      [ -d /var/run/keelscale-deploy ] && [ ! -L /var/run/keelscale-deploy ]
      [ -f /var/run/keelscale-deploy/keelscale.apk ] && [ ! -L /var/run/keelscale-deploy/keelscale.apk ]
      set -- \$(sha256sum /var/run/keelscale-deploy/keelscale.apk)
      [ \"\$1\" = \"$ROUTER_APK_SHA\" ]
      if ! mkdir -m 0700 \"\$RB\" 2>/dev/null; then
        if [ -f \"\$RB/applied\" ] && [ ! -L \"\$RB/applied\" ]; then
          echo \"PREVIOUS_ROLLBACK_PENDING: \$RB/applied exists from an interrupted deployment; restore or remove it manually before retrying\" >&2
        else
          echo \"STALE_ROLLBACK_DIR: \$RB already exists; remove it manually before retrying\" >&2
        fi
        exit 75
      fi
      printf \"%s\\n\" \"$rb_token\" > \"\$RB/owner\" || exit 1
      if [ -f /usr/local/bin/keelscaled ] && [ ! -L /usr/local/bin/keelscaled ]; then cp -fp /usr/local/bin/keelscaled \"\$RB/keelscaled\" || exit 1; else : > \"\$RB/keelscaled.absent\" || exit 1; fi
      if [ -f /etc/init.d/keelscaled ] && [ ! -L /etc/init.d/keelscaled ]; then cp -fp /etc/init.d/keelscaled \"\$RB/init\" || exit 1; else : > \"\$RB/init.absent\" || exit 1; fi
      if [ -f /usr/local/sbin/keelscale-switch.sh ] && [ ! -L /usr/local/sbin/keelscale-switch.sh ]; then cp -fp /usr/local/sbin/keelscale-switch.sh \"\$RB/switch\" || exit 1; else : > \"\$RB/switch.absent\" || exit 1; fi
      if apk info -e keelscale >/dev/null 2>&1; then : > \"\$RB/apk.present\" || exit 1; else : > \"\$RB/apk.absent\" || exit 1; fi
      OLD_KEEL_ENABLED=0
      OLD_KEEL_RUNNING=0
      for _kl in /etc/rc.d/S*keelscaled; do [ -e \"\$_kl\" ] && OLD_KEEL_ENABLED=1; done
      if [ -x /etc/init.d/keelscaled ] && /etc/init.d/keelscaled running 2>/dev/null; then OLD_KEEL_RUNNING=1; fi
      printf \"%s\\n\" \"\$OLD_KEEL_ENABLED\" > \"\$RB/svc.enabled\" || exit 1
      printf \"%s\\n\" \"\$OLD_KEEL_RUNNING\" > \"\$RB/svc.running\" || exit 1
      TS_WAS_ENABLED=0
      TS_WAS_RUNNING=0
      for _tsl in /etc/rc.d/S*tailscale; do [ -e \"\$_tsl\" ] && TS_WAS_ENABLED=1; done
      if [ -x /etc/init.d/tailscale ] && /etc/init.d/tailscale running 2>/dev/null; then TS_WAS_RUNNING=1; fi
      printf \"%s\\n\" \"\$TS_WAS_ENABLED\" > \"\$RB/ts.enabled\" || exit 1
      printf \"%s\\n\" \"\$TS_WAS_RUNNING\" > \"\$RB/ts.running\" || exit 1
      : > /var/run/keelscale-deploy/no-restart
      if [ -f /etc/init.d/keelscaled.apk-new ] && [ ! -L /etc/init.d/keelscaled.apk-new ]; then rm -f /etc/init.d/keelscaled.apk-new; fi
      : > \"\$RB/applied\"
      if ! apk add --no-network --allow-untrusted --force-overwrite /var/run/keelscale-deploy/keelscale.apk; then
        if apk info -e keelscale >/dev/null 2>&1; then
          apk del --no-network --no-scripts keelscale
          apk add --no-network --allow-untrusted --force-overwrite /var/run/keelscale-deploy/keelscale.apk
        else
          exit 1
        fi
      fi
      if [ -f /etc/init.d/keelscaled.apk-new ] && [ ! -L /etc/init.d/keelscaled.apk-new ] && [ ! -L /etc/init.d/keelscaled ] && [ ! -d /etc/init.d/keelscaled ]; then
        mv -f /etc/init.d/keelscaled.apk-new /etc/init.d/keelscaled
        chmod 0755 /etc/init.d/keelscaled
      fi
      set -- \$(sha256sum /usr/local/bin/keelscaled 2>/dev/null || echo none)
      CUR_BIN_SHA=\"\$1\"
      set -- \$(sha256sum /etc/init.d/keelscaled 2>/dev/null || echo none)
      CUR_INIT_SHA=\"\$1\"
      set -- \$(sha256sum /usr/local/sbin/keelscale-switch.sh 2>/dev/null || echo none)
      CUR_SW_SHA=\"\$1\"
      set -f
      set -- \$(apk list -I keelscale 2>/dev/null || true)
      set +f
      CUR_APK_VER=\"\${1:-none}\"
      if [ \"\$CUR_BIN_SHA\" != \"$want_sha\" ] || [ \"\$CUR_INIT_SHA\" != \"$want_init_sha\" ] || [ \"\$CUR_SW_SHA\" != \"$want_sw_sha\" ] || [ \"\$CUR_APK_VER\" != \"$ROUTER_APK_PKG\" ] || [ ! -L /usr/local/bin/keel ]; then
        if apk info -e keelscale >/dev/null 2>&1; then
          apk del --no-network --no-scripts keelscale
          apk add --no-network --allow-untrusted --force-overwrite /var/run/keelscale-deploy/keelscale.apk
          if [ -f /etc/init.d/keelscaled.apk-new ] && [ ! -L /etc/init.d/keelscaled.apk-new ] && [ ! -L /etc/init.d/keelscaled ] && [ ! -d /etc/init.d/keelscaled ]; then
            mv -f /etc/init.d/keelscaled.apk-new /etc/init.d/keelscaled
            chmod 0755 /etc/init.d/keelscaled
          fi
        fi
      fi
      [ -L /usr/local/bin/keel ]
      if [ -L /usr/bin/keel ]; then
        rm -f /usr/bin/keel
      fi
      if [ ! -e /usr/bin/keel ] && [ ! -L /usr/bin/keel ]; then
        mkdir -p /usr/bin
        ln -s ../local/bin/keelscaled /usr/bin/keel
      fi
      [ -L /usr/bin/keel ] && [ -f /usr/bin/keel ] && [ -x /usr/bin/keel ]
      set -- \$(sha256sum /usr/local/bin/keelscaled)
      [ \"\$1\" = \"$want_sha\" ]
      set -- \$(sha256sum /etc/init.d/keelscaled)
      [ \"\$1\" = \"$want_init_sha\" ]
      set -- \$(sha256sum /usr/local/sbin/keelscale-switch.sh)
      [ \"\$1\" = \"$want_sw_sha\" ]
      rm -rf /var/run/keelscale-deploy
      if [ -x /etc/init.d/tailscale ]; then /etc/init.d/tailscale disable 2>/dev/null || true; fi
      /etc/init.d/keelscaled enable
      OLD_PID=\"\"
      _init_mnt=\$(readlink /proc/1/ns/mnt 2>/dev/null || true)
      for p in \$(pidof keelscaled 2>/dev/null || true); do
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
          /usr/local/bin/keelscaled\\ --*|/usr/local/bin/keelscaled\\ |/usr/local/bin/keelscaled) OLD_PID=\"\$p\"; break ;;
        esac
      done
      $restart_cmd
      i=0
      while [ \"\$i\" -lt 30 ]; do
        if [ -n \"\$OLD_PID\" ] && [ -d \"/proc/\$OLD_PID\" ]; then
          i=\$((i + 1)); sleep 1; continue
        fi
        if /usr/local/bin/keel status --json 2>/dev/null | grep -q \"\\\"backend_state\\\": \\\"Running\\\"\"; then
          rm -f /usr/local/bin/keelscaled.prev
          if [ \"\$(cat /var/run/keelscale-rollback/owner 2>/dev/null || true)\" = \"$rb_token\" ]; then rm -rf /var/run/keelscale-rollback; fi
          echo \"RUNNING_OK \$i\"
          exit 0
        fi
        i=\$((i + 1))
        sleep 1
      done
      echo \"TIMEOUT\" >&2
      exit 1
    " || up_rc=$?

    if [ "$up_rc" -eq 75 ]; then
      die "[$stage] $node: previous rollback pending; restore or remove /var/run/keelscale-rollback manually before retrying"
    fi
    if [ "${INTERRUPTED:-0}" != "0" ] && [ "$up_rc" -eq 0 ]; then
      warn "[$stage] $node: interrupted by signal $INTERRUPTED during apk update; attempting rollback"
      up_rc="$INTERRUPTED"
    fi
    if [ "$up_rc" -ne 0 ]; then
      warn "[$stage] $node: apk deployment failed; checking whether rollback is needed..."
      local apk_rb_rc=0
      run_node_root_cmd "$node" "$use_sudo" "
        RB=/var/run/keelscale-rollback
        TMP_RB=\"\"
        TMP_INIT=\"\"
        TMP_SW=\"\"
        cleanup_rb() { [ -z \"\$TMP_RB\" ] || rm -f \"\$TMP_RB\"; [ -z \"\$TMP_INIT\" ] || rm -f \"\$TMP_INIT\"; [ -z \"\$TMP_SW\" ] || rm -f \"\$TMP_SW\"; }
        trap cleanup_rb EXIT
        trap \"\" HUP INT TERM
        if [ -d \"\$RB\" ] && [ ! -L \"\$RB\" ]; then
          if [ ! -f \"\$RB/owner\" ] || [ \"\$(cat \"\$RB/owner\" 2>/dev/null || true)\" != \"$rb_token\" ]; then
            echo \"APK_ROLLBACK_NOT_OWNED: \$RB belongs to another deployment\" >&2
            exit 1
          fi
        fi
        if [ -d \"\$RB\" ] && [ ! -L \"\$RB\" ] && [ -f \"\$RB/applied\" ] && [ ! -L \"\$RB/applied\" ]; then
          RESTORE_OK=1
          RB_DB_INCOMPLETE=0
          /etc/init.d/keelscaled stop 2>/dev/null || true
          /etc/init.d/keelscaled disable 2>/dev/null || true
          if [ -f \"\$RB/apk.absent\" ] && [ ! -L \"\$RB/apk.absent\" ]; then
            if apk info -e keelscale >/dev/null 2>&1; then apk del --no-network --no-scripts keelscale >/dev/null 2>&1 || true; fi
            if apk info -e keelscale >/dev/null 2>&1; then echo \"APK_ROLLBACK_DEL_FAILED\" >&2; exit 1; fi
          elif [ -f \"\$RB/apk.present\" ] && [ ! -L \"\$RB/apk.present\" ]; then
            echo \"APK_ROLLBACK_DB_INCOMPLETE: prior keelscale package cannot be restored offline\" >&2
            RB_DB_INCOMPLETE=1
          else
            echo \"APK_ROLLBACK_MANIFEST_MISSING\" >&2
            exit 1
          fi
          mkdir -p /usr/local/bin /usr/local/sbin /etc/init.d
          if [ ! -f \"\$RB/keelscaled\" ] && [ ! -f \"\$RB/keelscaled.absent\" ]; then RESTORE_OK=0; fi
          if [ -f \"\$RB/keelscaled\" ] && [ ! -L \"\$RB/keelscaled\" ] && [ ! -L /usr/local/bin/keelscaled ] && [ ! -d /usr/local/bin/keelscaled ]; then
            TMP_RB=\$(mktemp /usr/local/bin/.keelscaled.rb.XXXXXX 2>/dev/null || true)
            if [ -n \"\$TMP_RB\" ] && cp -fp \"\$RB/keelscaled\" \"\$TMP_RB\" && chmod 0755 \"\$TMP_RB\" && mv -f \"\$TMP_RB\" /usr/local/bin/keelscaled; then
              TMP_RB=\"\"
              if [ ! -d /usr/local/bin/keel ]; then ln -sf keelscaled /usr/local/bin/keel || RESTORE_OK=0; else RESTORE_OK=0; fi
              if [ -L /usr/bin/keel ]; then
                rm -f /usr/bin/keel
              fi
              if [ ! -e /usr/bin/keel ] && [ ! -L /usr/bin/keel ]; then
                ln -s ../local/bin/keelscaled /usr/bin/keel
              fi
            else
              [ -z \"\$TMP_RB\" ] || rm -f \"\$TMP_RB\"; TMP_RB=\"\"
              /etc/init.d/keelscaled stop 2>/dev/null || true
              rm -f /usr/local/bin/keelscaled
              TMP_RB=\$(mktemp /usr/local/bin/.keelscaled.rb.XXXXXX 2>/dev/null || true)
              if [ -n \"\$TMP_RB\" ] && cp -fp \"\$RB/keelscaled\" \"\$TMP_RB\" && chmod 0755 \"\$TMP_RB\" && mv -f \"\$TMP_RB\" /usr/local/bin/keelscaled; then
                TMP_RB=\"\"
                if [ ! -d /usr/local/bin/keel ]; then ln -sf keelscaled /usr/local/bin/keel || RESTORE_OK=0; else RESTORE_OK=0; fi
                if [ -L /usr/bin/keel ]; then
                  rm -f /usr/bin/keel
                fi
                if [ ! -e /usr/bin/keel ] && [ ! -L /usr/bin/keel ]; then
                  ln -s ../local/bin/keelscaled /usr/bin/keel
                fi
              else
                [ -z \"\$TMP_RB\" ] || rm -f \"\$TMP_RB\"; TMP_RB=\"\"
                RESTORE_OK=0
              fi
            fi
          else
            RESTORE_OK=0
          fi
          if [ ! -f \"\$RB/init\" ] && [ ! -f \"\$RB/init.absent\" ]; then RESTORE_OK=0; fi
          if [ -f \"\$RB/init\" ] && [ ! -L \"\$RB/init\" ] && [ ! -L /etc/init.d/keelscaled ] && [ ! -d /etc/init.d/keelscaled ]; then
            TMP_INIT=\$(mktemp /etc/init.d/.keelscaled.rb.XXXXXX 2>/dev/null || true)
            if [ -n \"\$TMP_INIT\" ] && cp -fp \"\$RB/init\" \"\$TMP_INIT\" && chmod 0755 \"\$TMP_INIT\" && mv -f \"\$TMP_INIT\" /etc/init.d/keelscaled; then
              TMP_INIT=\"\"
            else
              [ -z \"\$TMP_INIT\" ] || rm -f \"\$TMP_INIT\"; TMP_INIT=\"\"
              RESTORE_OK=0
            fi
          else
            RESTORE_OK=0
          fi
          if [ ! -f \"\$RB/switch\" ] && [ ! -f \"\$RB/switch.absent\" ]; then RESTORE_OK=0; fi
          if [ -f \"\$RB/switch\" ] && [ ! -L \"\$RB/switch\" ] && [ ! -L /usr/local/sbin/keelscale-switch.sh ] && [ ! -d /usr/local/sbin/keelscale-switch.sh ]; then
            TMP_SW=\$(mktemp /usr/local/sbin/.keelscale-switch.rb.XXXXXX 2>/dev/null || true)
            if [ -n \"\$TMP_SW\" ] && cp -fp \"\$RB/switch\" \"\$TMP_SW\" && chmod 0755 \"\$TMP_SW\" && mv -f \"\$TMP_SW\" /usr/local/sbin/keelscale-switch.sh; then
              TMP_SW=\"\"
            else
              [ -z \"\$TMP_SW\" ] || rm -f \"\$TMP_SW\"; TMP_SW=\"\"
              RESTORE_OK=0
            fi
          else
            RESTORE_OK=0
          fi
          if [ -f \"\$RB/keelscaled.absent\" ] && [ ! -L \"\$RB/keelscaled.absent\" ]; then
            rm -f /usr/local/bin/keelscaled /usr/local/bin/keel /usr/bin/keel || RESTORE_OK=0
            if [ -e /usr/local/bin/keelscaled ] || [ -L /usr/local/bin/keelscaled ]; then RESTORE_OK=0; fi
          fi
          if [ -f \"\$RB/init.absent\" ] && [ ! -L \"\$RB/init.absent\" ]; then
            rm -f /etc/init.d/keelscaled || RESTORE_OK=0
            if [ -e /etc/init.d/keelscaled ] || [ -L /etc/init.d/keelscaled ]; then RESTORE_OK=0; fi
          fi
          if [ -f \"\$RB/switch.absent\" ] && [ ! -L \"\$RB/switch.absent\" ]; then
            rm -f /usr/local/sbin/keelscale-switch.sh || RESTORE_OK=0
            if [ -e /usr/local/sbin/keelscale-switch.sh ] || [ -L /usr/local/sbin/keelscale-switch.sh ]; then RESTORE_OK=0; fi
          fi
          SVC_EN=\"\"
          SVC_RUN=\"\"
          TS_EN=\"\"
          TS_RUN=\"\"
          if [ \"\$RESTORE_OK\" = \"1\" ] && [ -f \"\$RB/svc.enabled\" ] && [ ! -L \"\$RB/svc.enabled\" ] && [ -f \"\$RB/svc.running\" ] && [ ! -L \"\$RB/svc.running\" ] && [ -f \"\$RB/ts.enabled\" ] && [ ! -L \"\$RB/ts.enabled\" ] && [ -f \"\$RB/ts.running\" ] && [ ! -L \"\$RB/ts.running\" ]; then
            SVC_EN=\$(cat \"\$RB/svc.enabled\")
            SVC_RUN=\$(cat \"\$RB/svc.running\")
            TS_EN=\$(cat \"\$RB/ts.enabled\")
            TS_RUN=\$(cat \"\$RB/ts.running\")
            case \"\$SVC_EN\" in 0|1) ;; *) RESTORE_OK=0 ;; esac
            case \"\$SVC_RUN\" in 0|1) ;; *) RESTORE_OK=0 ;; esac
            case \"\$TS_EN\" in 0|1) ;; *) RESTORE_OK=0 ;; esac
            case \"\$TS_RUN\" in 0|1) ;; *) RESTORE_OK=0 ;; esac
          else
            RESTORE_OK=0
          fi
          if [ \"\$RESTORE_OK\" = \"1\" ]; then
            if [ \"\$SVC_EN\" = \"1\" ] && [ -x /etc/init.d/keelscaled ]; then /etc/init.d/keelscaled enable || exit 1; else /etc/init.d/keelscaled disable 2>/dev/null || true; fi
            if [ \"\$SVC_RUN\" = \"1\" ]; then
              $restart_cmd || { echo \"APK_ROLLBACK_RESTART_FAILED\" >&2; exit 1; }
            else
              if [ -n \"\$(pidof keelscaled 2>/dev/null || true)\" ]; then echo \"APK_ROLLBACK_STOP_FAILED\" >&2; exit 1; fi
            fi
            if [ \"\$TS_EN\" = \"1\" ] && [ -x /etc/init.d/tailscale ]; then /etc/init.d/tailscale enable >/dev/null 2>&1 || true; fi
            if [ \"\$TS_RUN\" = \"1\" ] && [ -x /etc/init.d/tailscale ]; then /etc/init.d/tailscale start >/dev/null 2>&1 || true; fi
            if [ \"\$RB_DB_INCOMPLETE\" = \"1\" ]; then
              rm -f \"\$RB/applied\"
              echo \"APK_ROLLBACK_DB_INCOMPLETE\" >&2
              exit 2
            fi
            rm -rf \"\$RB\" || exit 1
          else
            echo \"APK_ROLLBACK_RESTORE_FAILED\" >&2
            exit 1
          fi
        else
          rm -rf \"\$RB\"
        fi
      " || apk_rb_rc=$?
      if [ "$apk_rb_rc" -ne 0 ]; then
        warn "[$stage] $node: apk rollback failed (rc=$apk_rb_rc); manual recovery required"
      else
        warn "[$stage] $node: apk rollback completed; reinstall a known-good .apk to reconcile apk db if needed"
      fi
      die "[$stage] $node: apk deployment failed (stopped before continuing)"
    fi
    printf '  [%-7s] %-7s: UPDATED OK via apk (%s, %s, Running)\n' "$stage" "$node" "$want_short" "$ROUTER_APK_PKG"
    return 0
  fi

  printf '  [%-7s] %-7s: UPDATING (%s -> %s, %s, init=%s, sw=%s)...\n' "$stage" "$node" "$r_short" "$want_short" "$init_sys" "$init_sync" "$sw_sync"
  stream_to_node_stage "$node" "$use_sudo" "$local_bin" "$init_src" "$SWITCH_SCRIPT" || die "[$stage] $node: stage stream failed"
  interrupted_exit

  local procd_extra=""
  if [ "$init_sys" = "procd" ]; then
    procd_extra='
      if [ -L /usr/bin/keel ]; then
        rm -f /usr/bin/keel
      fi
      if [ ! -e /usr/bin/keel ] && [ ! -L /usr/bin/keel ]; then
        mkdir -p /usr/bin
        ln -s ../local/bin/keelscaled /usr/bin/keel
      fi
      [ -L /usr/bin/keel ] && [ -f /usr/bin/keel ] && [ -x /usr/bin/keel ]
      if [ -x /etc/init.d/tailscale ]; then /etc/init.d/tailscale disable 2>/dev/null || true; fi
      /etc/init.d/keelscaled enable
      [ ! -L /etc/sysupgrade.conf ] || { echo "refusing symlinked /etc/sysupgrade.conf" >&2; exit 1; }
      for sp in /etc/keelscale /usr/local/bin/keelscaled /usr/local/bin/keel /usr/bin/keel /etc/init.d/keelscaled /usr/local/sbin/keelscale-switch.sh; do
        grep -Fxq "$sp" /etc/sysupgrade.conf 2>/dev/null || printf "%s\n" "$sp" >> /etc/sysupgrade.conf
      done
    '
  fi
  # Routers have tiny /overlay flash: drop the hard-linked .prev once the new binary is Running.
  local prev_cleanup=""
  if [ "$init_sys" = "procd" ]; then
    prev_cleanup="rm -f /usr/local/bin/keelscaled.prev"
  fi

  local enable_cmd disable_cmd ts_enable_cmd ts_disable_cmd ts_start_cmd ts_stop_cmd
  case "$init_sys" in
    systemd)
      enable_cmd="systemctl enable keelscaled"
      disable_cmd="systemctl disable keelscaled"
      ts_enable_cmd="systemctl enable tailscaled.service"
      ts_disable_cmd="systemctl disable tailscaled.service"
      ts_start_cmd="systemctl start tailscaled.service"
      ts_stop_cmd="systemctl stop tailscaled.service"
      ;;
    openrc)
      enable_cmd="rc-update add keelscaled default"
      disable_cmd="rc-update del keelscaled default"
      ts_enable_cmd="rc-update add tailscale default"
      ts_disable_cmd="rc-update del tailscale default"
      ts_start_cmd="rc-service tailscale start"
      ts_stop_cmd="rc-service tailscale stop"
      ;;
    procd)
      enable_cmd="/etc/init.d/keelscaled enable"
      disable_cmd="/etc/init.d/keelscaled disable"
      ts_enable_cmd="/etc/init.d/tailscale enable"
      ts_disable_cmd="/etc/init.d/tailscale disable"
      ts_start_cmd="/etc/init.d/tailscale start"
      ts_stop_cmd="/etc/init.d/tailscale stop"
      ;;
    *)
      die "Unknown init type: $init_sys"
      ;;
  esac

  local up_rc=0
  run_node_root_cmd "$node" "$use_sudo" "
    TMP_BIN=\"\"
    TMP_INIT=\"\"
    TMP_SW=\"\"
    cleanup_deploy() { rm -rf /var/run/keelscale-deploy; [ -z \"\$TMP_BIN\" ] || rm -f \"\$TMP_BIN\"; [ -z \"\$TMP_INIT\" ] || rm -f \"\$TMP_INIT\"; [ -z \"\$TMP_SW\" ] || rm -f \"\$TMP_SW\"; }
    trap cleanup_deploy EXIT
    trap \"exit 129\" HUP
    trap \"exit 130\" INT
    trap \"exit 143\" TERM
    [ -d /var/run/keelscale-deploy ] && [ ! -L /var/run/keelscale-deploy ]
    for sf in /var/run/keelscale-deploy/keelscaled.new /var/run/keelscale-deploy/init.new /var/run/keelscale-deploy/switch.new; do
      [ -f \"\$sf\" ] && [ ! -L \"\$sf\" ]
    done
    set -- \$(sha256sum /var/run/keelscale-deploy/keelscaled.new)
    [ \"\$1\" = \"$want_sha\" ]
    set -- \$(sha256sum /var/run/keelscale-deploy/init.new)
    [ \"\$1\" = \"$want_init_sha\" ]
    set -- \$(sha256sum /var/run/keelscale-deploy/switch.new)
    [ \"\$1\" = \"$want_sw_sha\" ]
    mkdir -p /usr/local/bin
    RB=/var/run/keelscale-rollback
    if ! mkdir -m 0700 \"\$RB\" 2>/dev/null; then
      if [ -f \"\$RB/applied\" ] && [ ! -L \"\$RB/applied\" ]; then
        echo \"PREVIOUS_ROLLBACK_PENDING: \$RB/applied exists from an interrupted deployment; restore or remove it manually before retrying\" >&2
      else
        echo \"STALE_ROLLBACK_DIR: \$RB already exists; remove it manually before retrying\" >&2
      fi
      exit 75
    fi
    printf \"%s\\n\" \"$rb_token\" > \"\$RB/owner\" || exit 1
    if [ -f \"$init_dst\" ] && [ ! -L \"$init_dst\" ]; then cp -fp \"$init_dst\" \"\$RB/init\"; else : > \"\$RB/init.absent\"; fi
    if [ -f /usr/local/sbin/keelscale-switch.sh ] && [ ! -L /usr/local/sbin/keelscale-switch.sh ]; then cp -fp /usr/local/sbin/keelscale-switch.sh \"\$RB/switch\"; else : > \"\$RB/switch.absent\"; fi
    if [ -f /usr/local/bin/keelscaled ] && [ ! -L /usr/local/bin/keelscaled ]; then
      ln -f /usr/local/bin/keelscaled /usr/local/bin/keelscaled.prev 2>/dev/null || cp -fp /usr/local/bin/keelscaled /usr/local/bin/keelscaled.prev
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
        for _kl in /etc/rc.d/S*keelscaled; do [ -e \"\$_kl\" ] && OLD_SVC_EN=1; done
        /etc/init.d/keelscaled running 2>/dev/null && OLD_SVC_RUN=1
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
          [ -x \"/etc/init.d/\$_ts\" ] && rc-service \"\$_ts\" status >/dev/null 2>&1 && TS_RUN=1
          rc-update show default 2>/dev/null | grep -Eq \"(^|[[:space:]])\$_ts([[:space:]]|\$)\" && TS_EN=1
        done
        ;;
      procd)
        for _tsl in /etc/rc.d/S*tailscale; do [ -e \"\$_tsl\" ] && TS_EN=1; done
        [ -x /etc/init.d/tailscale ] && /etc/init.d/tailscale running 2>/dev/null && TS_RUN=1
        ;;
    esac
    printf \"%s\\n\" \"\$TS_EN\" > \"\$RB/ts.enabled\" || exit 1
    printf \"%s\\n\" \"\$TS_RUN\" > \"\$RB/ts.running\" || exit 1
    if [ -f /etc/sysupgrade.conf ] && [ ! -L /etc/sysupgrade.conf ]; then
      cp -fp /etc/sysupgrade.conf \"\$RB/sysupgrade.conf\" || exit 1
    else
      : > \"\$RB/sysupgrade.conf.absent\" || exit 1
    fi
    TMP_BIN=\$(mktemp /usr/local/bin/.keelscaled.tmp.XXXXXX)
    cp -f /var/run/keelscale-deploy/keelscaled.new \"\$TMP_BIN\"
    chown -h 0:0 \"\$TMP_BIN\" 2>/dev/null || true
    chmod 0755 \"\$TMP_BIN\"
    [ -d \"\$(dirname \"$init_dst\")\" ]
    TMP_INIT=\$(mktemp \"${init_dst}.tmp.XXXXXX\")
    cp -f /var/run/keelscale-deploy/init.new \"\$TMP_INIT\"
    chown -h 0:0 \"\$TMP_INIT\" 2>/dev/null || true
    chmod $init_mode \"\$TMP_INIT\"
    mkdir -p /usr/local/sbin
    TMP_SW=\$(mktemp /usr/local/sbin/.keelscale-switch.tmp.XXXXXX)
    cp -f /var/run/keelscale-deploy/switch.new \"\$TMP_SW\"
    chown -h 0:0 \"\$TMP_SW\" 2>/dev/null || true
    chmod 0755 \"\$TMP_SW\"
    rm -rf /var/run/keelscale-deploy
    [ ! -L \"$init_dst\" ] && [ ! -d \"$init_dst\" ]
    [ ! -L /usr/local/sbin/keelscale-switch.sh ] && [ ! -d /usr/local/sbin/keelscale-switch.sh ]
    [ ! -L /usr/local/bin/keelscaled ] && [ ! -d /usr/local/bin/keelscaled ]
    : > \"\$RB/applied\"
    mv -f \"\$TMP_INIT\" \"$init_dst\"
    TMP_INIT=\"\"
    mv -f \"\$TMP_SW\" /usr/local/sbin/keelscale-switch.sh
    TMP_SW=\"\"
    [ ! -d /usr/local/bin/keel ] || { echo \"refusing directory /usr/local/bin/keel\" >&2; exit 1; }
    ln -sf keelscaled /usr/local/bin/keel
    mv -f \"\$TMP_BIN\" /usr/local/bin/keelscaled
    TMP_BIN=\"\"
    $reload_cmd
    $procd_extra
    OLD_PID=\"\"
    _init_mnt=\$(readlink /proc/1/ns/mnt 2>/dev/null || true)
    for p in \$(pidof keelscaled 2>/dev/null || true); do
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
        /usr/local/bin/keelscaled\\ --*|/usr/local/bin/keelscaled\\ |/usr/local/bin/keelscaled) OLD_PID=\"\$p\"; break ;;
      esac
    done
    $restart_cmd
    i=0
    while [ \"\$i\" -lt 30 ]; do
      if [ -n \"\$OLD_PID\" ] && [ -d \"/proc/\$OLD_PID\" ]; then
        i=\$((i + 1)); sleep 1; continue
      fi
      if /usr/local/bin/keel status --json 2>/dev/null | grep -q \"\\\"backend_state\\\": \\\"Running\\\"\"; then
        $prev_cleanup
        if [ \"\$(cat /var/run/keelscale-rollback/owner 2>/dev/null || true)\" = \"$rb_token\" ]; then rm -rf /var/run/keelscale-rollback; fi
        echo \"RUNNING_OK \$i\"
        exit 0
      fi
      i=\$((i + 1))
      sleep 1
    done
    echo \"TIMEOUT\" >&2
    exit 1
  " || up_rc=$?

  if [ "$up_rc" -eq 75 ]; then
    die "[$stage] $node: previous rollback pending; restore or remove /var/run/keelscale-rollback manually before retrying"
  fi
  if [ "${INTERRUPTED:-0}" != "0" ] && [ "$up_rc" -eq 0 ]; then
    warn "[$stage] $node: interrupted by signal $INTERRUPTED during deployment; attempting rollback"
    up_rc="$INTERRUPTED"
  fi
  local stop_cmd=""
  case "$init_sys" in
    systemd) stop_cmd="systemctl stop keelscaled" ;;
    openrc) stop_cmd="rc-service keelscaled stop" ;;
    procd) stop_cmd="/etc/init.d/keelscaled stop" ;;
    *) die "Unknown init type: $init_sys" ;;
  esac

  if [ "$up_rc" -ne 0 ]; then
    warn "[$stage] $node: failed to reach Running within 30s; attempting automatic rollback to previous state..."
    local rollback_rc=0
    run_node_root_cmd "$node" "$use_sudo" "
      RB=/var/run/keelscale-rollback
      TMP_INIT=\"\"
      TMP_SW=\"\"
      cleanup_rb() { [ -z \"\$TMP_INIT\" ] || rm -f \"\$TMP_INIT\"; [ -z \"\$TMP_SW\" ] || rm -f \"\$TMP_SW\"; }
      trap cleanup_rb EXIT
      trap \"\" HUP INT TERM
      if [ -d \"\$RB\" ] && [ ! -L \"\$RB\" ]; then
        if [ ! -f \"\$RB/owner\" ] || [ \"\$(cat \"\$RB/owner\" 2>/dev/null || true)\" != \"$rb_token\" ]; then
          echo \"ROLLBACK_NOT_OWNED: \$RB belongs to another deployment\" >&2
          exit 1
        fi
      fi
      if [ -d \"\$RB\" ] && [ ! -L \"\$RB\" ] && [ -f \"\$RB/applied\" ] && [ ! -L \"\$RB/applied\" ]; then
        # Stop the new service before touching any restored file, even if a later
        # restore step fails; a partially restored live service is unsafe.
        $stop_cmd >/dev/null 2>&1 || true
        host_keel_alive() {
          _init_mnt=\$(readlink /proc/1/ns/mnt 2>/dev/null || true)
          for _hp in \$(pidof keelscaled 2>/dev/null || true); do
            if [ -n \"\$_init_mnt\" ] && [ -L \"/proc/\$_hp/ns/mnt\" ]; then
              _pmnt=\$(readlink \"/proc/\$_hp/ns/mnt\" 2>/dev/null || true)
              [ -z \"\$_pmnt\" ] || [ \"\$_pmnt\" = \"\$_init_mnt\" ] || continue
            fi
            return 0
          done
          return 1
        }
        i=0
        while [ \"\$i\" -lt 10 ]; do
          if ! host_keel_alive; then break; fi
          i=\$((i + 1))
          [ \"\$i\" -ge 10 ] || sleep 1
        done
        if host_keel_alive; then
          echo \"ROLLBACK_STOP_FAILED\" >&2
          exit 1
        fi
        RESTORE_OK=1
        HAVE_BIN=1
        if [ -f \"\$RB/bin.absent\" ] && [ ! -L \"\$RB/bin.absent\" ]; then
          HAVE_BIN=0
          rm -f /usr/local/bin/keelscaled /usr/local/bin/keel /usr/local/bin/keelscaled.prev || RESTORE_OK=0
        elif [ -f /usr/local/bin/keelscaled.prev ] && [ ! -L /usr/local/bin/keelscaled.prev ] && [ ! -L /usr/local/bin/keelscaled ] && [ ! -d /usr/local/bin/keelscaled ]; then
          mv -f /usr/local/bin/keelscaled.prev /usr/local/bin/keelscaled || RESTORE_OK=0
          if [ -d /usr/local/bin/keel ]; then RESTORE_OK=0; else ln -sf keelscaled /usr/local/bin/keel || RESTORE_OK=0; fi
        else
          RESTORE_OK=0
        fi
        if [ -f \"\$RB/init\" ] && [ ! -L \"\$RB/init\" ] && [ ! -L \"$init_dst\" ] && [ ! -d \"$init_dst\" ]; then
          TMP_INIT=\$(mktemp \"${init_dst}.tmp.XXXXXX\" 2>/dev/null || true)
          if [ -n \"\$TMP_INIT\" ] && cp -fp \"\$RB/init\" \"\$TMP_INIT\" && chmod $init_mode \"\$TMP_INIT\" && mv -f \"\$TMP_INIT\" \"$init_dst\"; then
            TMP_INIT=\"\"
          else
            [ -z \"\$TMP_INIT\" ] || rm -f \"\$TMP_INIT\"; TMP_INIT=\"\"
            RESTORE_OK=0
          fi
        elif [ -f \"\$RB/init.absent\" ] && [ ! -L \"\$RB/init.absent\" ] && [ ! -L \"$init_dst\" ] && [ ! -d \"$init_dst\" ]; then
          rm -f \"$init_dst\" || RESTORE_OK=0
        else
          RESTORE_OK=0
        fi
        if [ -f \"\$RB/switch\" ] && [ ! -L \"\$RB/switch\" ] && [ ! -L /usr/local/sbin/keelscale-switch.sh ] && [ ! -d /usr/local/sbin/keelscale-switch.sh ]; then
          mkdir -p /usr/local/sbin
          TMP_SW=\$(mktemp /usr/local/sbin/.keelscale-switch.rb.XXXXXX 2>/dev/null || true)
          if [ -n \"\$TMP_SW\" ] && cp -fp \"\$RB/switch\" \"\$TMP_SW\" && chmod 0755 \"\$TMP_SW\" && mv -f \"\$TMP_SW\" /usr/local/sbin/keelscale-switch.sh; then
            TMP_SW=\"\"
          else
            [ -z \"\$TMP_SW\" ] || rm -f \"\$TMP_SW\"; TMP_SW=\"\"
            RESTORE_OK=0
          fi
        elif [ -f \"\$RB/switch.absent\" ] && [ ! -L \"\$RB/switch.absent\" ] && [ ! -L /usr/local/sbin/keelscale-switch.sh ] && [ ! -d /usr/local/sbin/keelscale-switch.sh ]; then
          rm -f /usr/local/sbin/keelscale-switch.sh || RESTORE_OK=0
        else
          RESTORE_OK=0
        fi
        if [ -f \"\$RB/sysupgrade.conf\" ] && [ ! -L \"\$RB/sysupgrade.conf\" ] && [ ! -L /etc/sysupgrade.conf ]; then
          cp -fp \"\$RB/sysupgrade.conf\" /etc/sysupgrade.conf || RESTORE_OK=0
        elif [ -f \"\$RB/sysupgrade.conf.absent\" ] && [ ! -L \"\$RB/sysupgrade.conf.absent\" ]; then
          rm -f /etc/sysupgrade.conf || RESTORE_OK=0
        fi
        if [ \"\$RESTORE_OK\" = \"1\" ]; then
          $rb_reload || RESTORE_OK=0
        fi
        if [ \"\$RESTORE_OK\" = \"1\" ]; then
          SVC_EN=\"\"
          SVC_RUN=\"\"
          TS_EN=\"\"
          TS_RUN=\"\"
          if [ -f \"\$RB/svc.enabled\" ] && [ ! -L \"\$RB/svc.enabled\" ] && [ -f \"\$RB/svc.running\" ] && [ ! -L \"\$RB/svc.running\" ] && [ -f \"\$RB/ts.enabled\" ] && [ ! -L \"\$RB/ts.enabled\" ] && [ -f \"\$RB/ts.running\" ] && [ ! -L \"\$RB/ts.running\" ]; then
            SVC_EN=\$(cat \"\$RB/svc.enabled\")
            SVC_RUN=\$(cat \"\$RB/svc.running\")
            TS_EN=\$(cat \"\$RB/ts.enabled\")
            TS_RUN=\$(cat \"\$RB/ts.running\")
            case \"\$SVC_EN\" in 0|1) ;; *) RESTORE_OK=0 ;; esac
            case \"\$SVC_RUN\" in 0|1) ;; *) RESTORE_OK=0 ;; esac
            case \"\$TS_EN\" in 0|1) ;; *) RESTORE_OK=0 ;; esac
            case \"\$TS_RUN\" in 0|1) ;; *) RESTORE_OK=0 ;; esac
          else
            RESTORE_OK=0
          fi
        fi
        if [ \"\$RESTORE_OK\" = \"1\" ]; then
          if [ \"\$SVC_EN\" = \"1\" ]; then $enable_cmd >/dev/null 2>&1 || RESTORE_OK=0; else $disable_cmd >/dev/null 2>&1 || true; fi
          if [ \"\$TS_EN\" = \"1\" ]; then $ts_enable_cmd >/dev/null 2>&1 || true; else $ts_disable_cmd >/dev/null 2>&1 || true; fi
          if [ \"\$TS_RUN\" = \"1\" ]; then $ts_start_cmd >/dev/null 2>&1 || true; else $ts_stop_cmd >/dev/null 2>&1 || true; fi
          if [ \"\$HAVE_BIN\" = \"1\" ] && [ \"\$SVC_RUN\" = \"1\" ]; then
            $restart_cmd || RESTORE_OK=0
            if [ \"\$RESTORE_OK\" = \"1\" ]; then
              i=0
              while [ \"\$i\" -lt 20 ]; do
                if /usr/local/bin/keel status --json 2>/dev/null | grep -q \"\\\"backend_state\\\": \\\"Running\\\"\"; then break; fi
                i=\$((i + 1))
                if [ \"\$i\" -lt 20 ]; then sleep 1; fi
              done
              if [ \"\$i\" -ge 20 ] && ! /usr/local/bin/keel status --json 2>/dev/null | grep -q \"\\\"backend_state\\\": \\\"Running\\\"\"; then
                RESTORE_OK=0
              fi
            fi
          else
            $stop_cmd 2>/dev/null || true
          fi
        fi
        if [ \"\$RESTORE_OK\" = \"1\" ]; then
          rm -rf \"\$RB\"
          exit 0
        fi
        echo \"ROLLBACK_INCOMPLETE\" >&2
        exit 1
      else
        rm -rf \"\$RB\"
        exit 0
      fi
    " || rollback_rc=$?
    if [ "$rollback_rc" -ne 0 ]; then
      die "[$stage] $node: deployment failed; automatic rollback FAILED (inspect /var/run/keelscale-rollback on node); stopping before continuing"
    fi
    die "[$stage] $node: deployment failed; previous state restored (stopped before continuing)"
  fi
  printf '  [%-7s] %-7s: UPDATED OK (%s, Running)\n' "$stage" "$node" "$want_short"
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
    systemd|openrc) ;;
    *) die "[derp] $host: unsupported init system '$init_sys' (expected systemd|openrc)" ;;
  esac
  case "$service" in
    ""|-*|*[!A-Za-z0-9._@-]*) die "[derp] $host: invalid service name '$service'" ;;
  esac
  case "$derp_port" in
    ""|0*|*[!0-9]*) die "[derp] invalid DERP_PORT '$derp_port'" ;;
  esac
  [ "$derp_port" -le 65535 ] || die "[derp] invalid DERP_PORT '$derp_port'"

  local local_bin want_sha
  case "$arch" in
    x86_64)
      local_bin="$BIN_X86"
      want_sha="$SHA_X86"
      ;;
    aarch64)
      local_bin="$BIN_ARM"
      want_sha="$SHA_ARM"
      ;;
    *)
      die "[derp] $host: unsupported arch '$arch'"
      ;;
  esac
  local want_short
  want_short=$(printf '%s' "$want_sha" | cut -c1-8)
  local rb_token
  rb_token="$(date +%s).$$.$RANDOM"

  local probe
  probe=$(run_node_root_cmd "$host" "$use_sudo" "
    ARCH=\$(uname -m)
    if [ -r /usr/local/bin/keel-derper ]; then
      set -- \$(sha256sum /usr/local/bin/keel-derper)
      SHA=\"\$1\"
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
    esac
    DPID=\"\"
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
    GO_DERPER=0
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
    HEALTH=0
    if curl -ksf --max-time 3 \"https://127.0.0.1:${derp_port}/derp/latency-check\" >/dev/null 2>&1; then
      HEALTH=1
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
  esac

  printf '  [%-7s] %-7s: UPDATING keel-derper (%s -> %s, %s/%s)...\n' "derp" "$host" "$r_short" "$want_short" "$init_sys" "$service"
  stream_derp_to_node_stage "$host" "$use_sudo" "$local_bin" || die "[derp] $host: stage stream failed"
  interrupted_exit

  local up_rc=0
  run_node_root_cmd "$host" "$use_sudo" "
    TMP_BIN=\"\"
    RB=/var/run/keel-derper-rollback
    cleanup_derp_deploy() { rm -rf /var/run/keel-derper-deploy; [ -z \"\$TMP_BIN\" ] || rm -f \"\$TMP_BIN\"; }
    trap cleanup_derp_deploy EXIT
    trap \"exit 129\" HUP
    trap \"exit 130\" INT
    trap \"exit 143\" TERM
    listener_owned_by() {
      _lp_pid=\"\$1\"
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
    RB=/var/run/keel-derper-rollback
    [ -d /var/run/keel-derper-deploy ] && [ ! -L /var/run/keel-derper-deploy ]
    [ -f /var/run/keel-derper-deploy/keel-derper.new ] && [ ! -L /var/run/keel-derper-deploy/keel-derper.new ]
    set -- \$(sha256sum /var/run/keel-derper-deploy/keel-derper.new)
    [ \"\$1\" = \"$want_sha\" ]
    mkdir -p /usr/local/bin
    if ! mkdir -m 0700 \"\$RB\" 2>/dev/null; then
      if [ -f \"\$RB/applied\" ] && [ ! -L \"\$RB/applied\" ]; then
        echo \"PREVIOUS_ROLLBACK_PENDING: \$RB/applied exists from an interrupted keel-derper deployment; restore or remove it manually before retrying\" >&2
      else
        echo \"STALE_ROLLBACK_DIR: \$RB already exists; remove it manually before retrying\" >&2
      fi
      exit 75
    fi
    printf \"%s\\n\" \"$rb_token\" > \"\$RB/owner\" || exit 1
    if [ -f /usr/local/bin/keel-derper ] && [ ! -L /usr/local/bin/keel-derper ]; then
      ln -f /usr/local/bin/keel-derper /usr/local/bin/keel-derper.prev 2>/dev/null || cp -fp /usr/local/bin/keel-derper /usr/local/bin/keel-derper.prev
      [ -f /usr/local/bin/keel-derper.prev ] || { echo \"DERP_BACKUP_FAILED\" >&2; exit 1; }
    else
      : > \"\$RB/bin.absent\"
    fi
    TMP_BIN=\$(mktemp /usr/local/bin/.keel-derper.tmp.XXXXXX)
    cp -f /var/run/keel-derper-deploy/keel-derper.new \"\$TMP_BIN\"
    chown -h 0:0 \"\$TMP_BIN\" 2>/dev/null || true
    chmod 0755 \"\$TMP_BIN\"
    rm -rf /var/run/keel-derper-deploy
    [ ! -L /usr/local/bin/keel-derper ] && [ ! -d /usr/local/bin/keel-derper ]
    : > \"\$RB/applied\"
    mv -f \"\$TMP_BIN\" /usr/local/bin/keel-derper
    TMP_BIN=\"\"
    OLD_PID=\"\"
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
    $derp_restart_cmd
    i=0
    while [ \"\$i\" -lt 20 ]; do
      NEW_PID=\"\"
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
      if [ -n \"\$NEW_PID\" ] && listener_owned_by \"\$NEW_PID\" \"$derp_port\" && curl -ksf --max-time 3 \"https://127.0.0.1:${derp_port}/derp/latency-check\" >/dev/null 2>&1; then
        rm -f /usr/local/bin/keel-derper.prev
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
      RB=/var/run/keel-derper-rollback
      trap \"\" HUP INT TERM
      if [ -d \"\$RB\" ] && [ ! -L \"\$RB\" ]; then
        if [ ! -f \"\$RB/owner\" ] || [ \"\$(cat \"\$RB/owner\" 2>/dev/null || true)\" != \"$rb_token\" ]; then
          echo \"DERP_ROLLBACK_NOT_OWNED: \$RB belongs to another deployment\" >&2
          exit 1
        fi
      fi
      listener_owned_by() {
        _lp_pid=\"\$1\"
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
          rm -f /usr/local/bin/keel-derper || { echo \"DERP_ROLLBACK_REMOVE_FAILED\" >&2; rc=1; }
        elif [ -f /usr/local/bin/keel-derper.prev ] && [ ! -L /usr/local/bin/keel-derper.prev ] && [ ! -L /usr/local/bin/keel-derper ] && [ ! -d /usr/local/bin/keel-derper ]; then
          mv -f /usr/local/bin/keel-derper.prev /usr/local/bin/keel-derper || { echo \"DERP_ROLLBACK_RESTORE_FAILED\" >&2; rc=1; }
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
            for p in \$(pidof keel-derper 2>/dev/null || true); do
              if [ -n \"\$_init_mnt\" ] && [ -L \"/proc/\$p/ns/mnt\" ]; then
                _pmnt=\$(readlink \"/proc/\$p/ns/mnt\" 2>/dev/null || true)
                [ -z \"\$_pmnt\" ] || [ \"\$_pmnt\" = \"\$_init_mnt\" ] || continue
              fi
              if listener_owned_by \"\$p\" \"$derp_port\"; then rb_pid=\"\$p\"; break; fi
            done
            if [ -n \"\$rb_pid\" ] && curl -ksf --max-time 3 \"https://127.0.0.1:${derp_port}/derp/latency-check\" >/dev/null 2>&1; then
              rb_ok=1
              break
            fi
            rb_i=\$((rb_i + 1))
            sleep 1
          done
          [ \"\$rb_ok\" = \"1\" ] || { echo \"DERP_ROLLBACK_HEALTH_FAILED\" >&2; rc=1; }
        fi
        if [ \"\$rc\" = \"0\" ]; then
          rm -f /usr/local/bin/keel-derper.prev
          rm -rf \"\$RB\"
          if [ \"\$NO_PREV_BIN\" = \"1\" ]; then exit 76; fi
        else
          echo \"DERP_ROLLBACK_FAILED\" >&2
        fi
        exit \"\$rc\"
      else
        rm -f /usr/local/bin/keel-derper.prev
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
