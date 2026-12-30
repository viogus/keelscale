#!/bin/sh
# One-command onboarding for a new Keelscale node (Linux systemd / Alpine OpenRC / OpenWrt apk / FreeBSD & OPNsense rc.d).
#
# Automates:
#   1. Remote arch / init / sudo capability preflight
#   2. Artifact resolution & SHA256SUMS + ELF/APK verification (local cache or GitHub Release)
#   3. Optional Headscale single-use preauth key minting (never printed or passed via argv)
#   4. Atomic remote binary/init (or .apk) installation & service activation
#   5. `keel up` registration with KEEL_AUTHKEY delivered strictly over stdin
#   6. Immediate private DERP allowlist synchronization (`scripts/sync-derp-keys.sh`)
#
# Usage:
#   onboard-node.sh --ssh <target> --name <hostname> [options]
set -eu
umask 077

REPO_ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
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
SSH_OPTS="-o ConnectTimeout=10 -o BatchMode=yes -o ControlMaster=no -o ControlPath=none -o StrictHostKeyChecking=accept-new"

TARGET_SSH_RAW=""
NODE_NAME=""
TAGS="tag:vps"
ADV_TAGS=""
HS_USER="1"
EXPIRATION="1h"
CONTROL_HOST=""
CONTROL_HOST_EXPLICIT=0
LOGIN_SERVER=""
AUTH_KEY_ENV=0
REQ_VERSION=""
BIN_OVERRIDE=""
APK_OVERRIDE=""
EXPECTED_SHA=""
ACCEPT_ROUTES="true"
ACCEPT_DNS="false"
ADV_ROUTES=""
SNAT_ROUTES=""
ADV_EXIT=""
PREF_DERP=""
FORCE_REAUTH=0
SKIP_DERP_SYNC=0
DRY_RUN=0
TMPD=""
RESOLVED_ASSET=""
SNAP_DIR=""
ONBOARD_ROLLBACK_ARMED=0

log()  { printf '[onboard] %s\n' "$*"; }
warn() { printf '[onboard] WARN: %s\n' "$*" >&2; }
die()  { printf '[onboard] ERROR: %s\n' "$*" >&2; exit 1; }

cleanup_tmp() {
  _rc=$?
  if [ "$_rc" -ne 0 ] && [ "${ONBOARD_ROLLBACK_ARMED:-0}" = "1" ]; then
    if command -v rollback_activation_remote >/dev/null 2>&1; then
      if rollback_activation_remote; then
        warn "partial onboarding rollback completed on '$TARGET_SSH_RAW'"
      else
        warn "partial onboarding rollback FAILED on '$TARGET_SSH_RAW'; manual recovery required"
      fi
    fi
  fi
  if [ -n "$TMPD" ] && [ -d "$TMPD" ]; then
    rm -rf "$TMPD"
  fi
  if [ -n "$SNAP_DIR" ] && [ -d "$SNAP_DIR" ]; then
    rm -rf "$SNAP_DIR"
  fi
  return "$_rc"
}
trap cleanup_tmp EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 141' PIPE
trap 'exit 143' TERM

usage() {
  cat <<EOF
Usage: $0 --ssh <target> --name <hostname> [options]
  --ssh TARGET               SSH alias, user@host, or "-p PORT user@host"
  --name HOSTNAME            Tailnet node hostname (RFC 1123 label, max 63 chars)
  --tag TAGS                 Pre-auth key ACL tags for Headscale minting, or 'none' (default: tag:vps)
  --advertise-tags TAGS      Explicit client RequestTags passed to 'keel up' (default: none; omit for Headscale tagged preauthkeys)
  --user UINT                Headscale user ID for preauthkeys create (default: 1)
  --expiration DUR           Pre-auth key TTL (default: 1h, e.g. 30m, 1h, 24h)
  --control-host SSH         Control host to mint key / sync (default: HS_PRIMARY_HOST)
  --login-server URL         Headscale HTTPS URL (default: https://\$HS_DOMAIN)
  --auth-key-env             Use KEEL_AUTHKEY or TS_AUTHKEY from environment
  --version TAG              Release tag (v0.9.11 | 0.9.11 | latest; default: Cargo.toml)
  --bin PATH                 Prebuilt local keelscaled binary (systemd/openrc/freebsd-rc; requires --sha256)
  --apk PATH                 Prebuilt local OpenWrt .apk package (procd+apk; requires --sha256)
  --sha256 HEX               Expected SHA-256 for --bin/--apk (required with overrides)
  --accept-routes[=BOOL]     Accept peer subnet routes (default: true)
  --accept-dns[=BOOL]        Enable MagicDNS / native Split-DNS (default: false)
  --advertise-routes CIDRS   Comma-separated LAN CIDRs to advertise
  --snat-subnet-routes[=B]   Configure SNAT on advertised subnet routes
  --advertise-exit-node[=B]  Advertise this node as an exit node
  --preferred-derp ID        Pin preferred DERP region id (or auto/0)
  --force-reauth             Force NodeKey rotation / re-registration
  --skip-derp-sync           Skip post-up DERP authorized_keys sync (`scripts/sync-derp-keys.sh`)
  --dry-run                  Read-only preflight check (mints no key, edits nothing)
  -h, --help                 Show this help
EOF
  exit "${1:-2}"
}

parse_bool() {
  case "${2:-}" in
    true|1)  printf 'true' ;;
    false|0) printf 'false' ;;
    *) die "Invalid boolean '${2:-}' for $1 (expected true or false)" ;;
  esac
}

take_val() {
  if [ "$5" = "1" ]; then
    [ -n "$3" ] || die "Missing value for $1"
    printf '%s' "$3"
  elif [ "$2" -ge 2 ]; then
    printf '%s' "$4"
  else
    die "Missing value for $1"
  fi
}

shift_opt() {
  if [ "$has_inline" = "1" ]; then
    shift_count=1
  else
    shift_count=2
  fi
}

while [ "$#" -gt 0 ]; do
  opt="$1"
  inline=""
  has_inline=0
  case "$opt" in
    --*=*)
      has_inline=1
      inline="${opt#*=}"
      opt="${opt%%=*}"
      ;;
  esac
  shift_count=1
  case "$opt" in
    --ssh)
      TARGET_SSH_RAW=$(take_val "$opt" "$#" "$inline" "${2:-}" "$has_inline")
      shift_opt
      ;;
    --name)
      NODE_NAME=$(take_val "$opt" "$#" "$inline" "${2:-}" "$has_inline")
      shift_opt
      ;;
    --tag|--tags)
      TAGS=$(take_val "$opt" "$#" "$inline" "${2:-}" "$has_inline")
      shift_opt
      ;;
    --advertise-tags)
      ADV_TAGS=$(take_val "$opt" "$#" "$inline" "${2:-}" "$has_inline")
      shift_opt
      ;;
    --user)
      HS_USER=$(take_val "$opt" "$#" "$inline" "${2:-}" "$has_inline")
      shift_opt
      ;;
    --expiration)
      EXPIRATION=$(take_val "$opt" "$#" "$inline" "${2:-}" "$has_inline")
      shift_opt
      ;;
    --control-host)
      CONTROL_HOST=$(take_val "$opt" "$#" "$inline" "${2:-}" "$has_inline")
      CONTROL_HOST_EXPLICIT=1
      shift_opt
      ;;
    --login-server)
      LOGIN_SERVER=$(take_val "$opt" "$#" "$inline" "${2:-}" "$has_inline")
      shift_opt
      ;;
    --auth-key-env)
      [ "$has_inline" = "0" ] || die "--auth-key-env does not take a value"
      AUTH_KEY_ENV=1
      ;;
    --version)
      REQ_VERSION=$(take_val "$opt" "$#" "$inline" "${2:-}" "$has_inline")
      shift_opt
      ;;
    --bin)
      BIN_OVERRIDE=$(take_val "$opt" "$#" "$inline" "${2:-}" "$has_inline")
      shift_opt
      ;;
    --apk)
      APK_OVERRIDE=$(take_val "$opt" "$#" "$inline" "${2:-}" "$has_inline")
      shift_opt
      ;;
    --sha256)
      EXPECTED_SHA=$(take_val "$opt" "$#" "$inline" "${2:-}" "$has_inline")
      shift_opt
      ;;
    --accept-routes)
      if [ "$has_inline" = "1" ]; then
        ACCEPT_ROUTES=$(parse_bool "$opt" "$inline")
      else
        ACCEPT_ROUTES="true"
      fi
      ;;
    --accept-dns)
      if [ "$has_inline" = "1" ]; then
        ACCEPT_DNS=$(parse_bool "$opt" "$inline")
      else
        ACCEPT_DNS="true"
      fi
      ;;
    --advertise-routes)
      ADV_ROUTES=$(take_val "$opt" "$#" "$inline" "${2:-}" "$has_inline")
      shift_opt
      ;;
    --snat-subnet-routes)
      if [ "$has_inline" = "1" ]; then
        SNAT_ROUTES=$(parse_bool "$opt" "$inline")
      else
        SNAT_ROUTES="true"
      fi
      ;;
    --advertise-exit-node)
      if [ "$has_inline" = "1" ]; then
        ADV_EXIT=$(parse_bool "$opt" "$inline")
      else
        ADV_EXIT="true"
      fi
      ;;
    --preferred-derp)
      PREF_DERP=$(take_val "$opt" "$#" "$inline" "${2:-}" "$has_inline")
      shift_opt
      ;;
    --force-reauth)
      if [ "$has_inline" = "1" ]; then
        _fr_bool=$(parse_bool "$opt" "$inline")
        if [ "$_fr_bool" = "true" ]; then
          FORCE_REAUTH=1
        else
          FORCE_REAUTH=0
        fi
      else
        FORCE_REAUTH=1
      fi
      ;;
    --skip-derp-sync)
      [ "$has_inline" = "0" ] || die "--skip-derp-sync does not take a value"
      SKIP_DERP_SYNC=1
      ;;
    --dry-run)
      [ "$has_inline" = "0" ] || die "--dry-run does not take a value"
      DRY_RUN=1
      ;;
    -h|--help)
      usage 0
      ;;
    *)
      die "Unknown option: $1 (try --help)"
      ;;
  esac
  shift "$shift_count"
done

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
  [ -f "$FLEET_SSH_KNOWN_HOSTS" ] && [ ! -L "$FLEET_SSH_KNOWN_HOSTS" ] && [ -r "$FLEET_SSH_KNOWN_HOSTS" ] || die "Unreadable FLEET_SSH_KNOWN_HOSTS file: $FLEET_SSH_KNOWN_HOSTS"
  [ "$(stat -c %u "$FLEET_SSH_KNOWN_HOSTS" 2>/dev/null || stat -f %u "$FLEET_SSH_KNOWN_HOSTS" 2>/dev/null || true)" = "$(id -u)" ] || die "FLEET_SSH_KNOWN_HOSTS must be owned by uid $(id -u): $FLEET_SSH_KNOWN_HOSTS"
  _kh_dir=$(dirname "$FLEET_SSH_KNOWN_HOSTS")
  [ -d "$_kh_dir" ] && [ ! -L "$_kh_dir" ] || die "FLEET_SSH_KNOWN_HOSTS parent must be a real directory: $_kh_dir"
  [ "$(stat -c %u "$_kh_dir" 2>/dev/null || stat -f %u "$_kh_dir" 2>/dev/null || true)" = "$(id -u)" ] || die "FLEET_SSH_KNOWN_HOSTS parent must be owned by uid $(id -u): $_kh_dir"
  case "$(ls -ld "$_kh_dir" 2>/dev/null | awk '{print $1}' || true)" in ?????w*|????????w*) die "FLEET_SSH_KNOWN_HOSTS parent must not be group/world writable: $_kh_dir" ;; esac
  SSH_OPTS="-o ConnectTimeout=10 -o BatchMode=yes -o ControlMaster=no -o ControlPath=none -o StrictHostKeyChecking=yes -o UserKnownHostsFile=${FLEET_SSH_KNOWN_HOSTS}"
elif [ "${KEEL_ALLOW_SSH_TOFU:-0}" = "1" ]; then
  printf '[onboard] WARN: KEEL_ALLOW_SSH_TOFU=1: SSH host-key checking is using TOFU (accept-new)\n' >&2
else
  die "FLEET_SSH_KNOWN_HOSTS is required for fail-closed SSH host-key checking (or set KEEL_ALLOW_SSH_TOFU=1 to explicitly opt in to TOFU)"
fi

[ -n "$TARGET_SSH_RAW" ] || die "Missing required --ssh <target>"
[ -n "$NODE_NAME" ] || die "Missing required --name <hostname>"
[ -z "$BIN_OVERRIDE" ] || [ -z "$APK_OVERRIDE" ] || die "Pass either --bin or --apk, not both"
[ -n "$LOGIN_SERVER" ] || { [ -n "${HS_DOMAIN:-}" ] && LOGIN_SERVER="https://${HS_DOMAIN}"; }
[ -n "$LOGIN_SERVER" ] || die "Missing --login-server and HS_DOMAIN is unset"

# Validate inputs strictly against safe character sets.
case "$NODE_NAME" in
  -*|*-|*[![:alnum:]-]*)
    die "Invalid --name '$NODE_NAME' (expected RFC 1123 hostname label)"
    ;;
esac
[ "${#NODE_NAME}" -ge 1 ] && [ "${#NODE_NAME}" -le 63 ] || die "Invalid --name length: '$NODE_NAME'"

validate_tags() {
  case "$1" in
    ""|,*|*,|*,,*) die "Malformed comma syntax in --tag '$1'" ;;
  esac
  # Subshell avoids mutating caller IFS (safe even when IFS was unset).
  (
    IFS=","
    set -f
    _vt_count=0
    for _vt_t in $1; do
      case "$_vt_t" in
        tag:) die "Empty tag name in --tag '$1'" ;;
        tag:[a-zA-Z]*)
          _vt_name="${_vt_t#tag:}"
          case "$_vt_name" in
            *[!a-zA-Z0-9-]*) die "Invalid characters in tag '$_vt_t' (allowed: letters, digits, '-')" ;;
          esac
          _vt_count=$((_vt_count + 1))
          ;;
        *) die "Invalid --tag item '$_vt_t' (must match tag:<letter>[alnum|-]*)" ;;
      esac
    done
    [ "$_vt_count" -ge 1 ] || die "Empty --tag value"
  )
}
case "$TAGS" in
  none|NONE) TAGS="" ;;
esac
[ -z "$TAGS" ] || validate_tags "$TAGS"
[ -z "$ADV_TAGS" ] || validate_tags "$ADV_TAGS"

case "$HS_USER" in
  ""|0|*[!0-9]*) die "Invalid --user '$HS_USER' (expected positive integer)" ;;
esac
case "$EXPIRATION" in
  *[!0-9smhd]*) die "Invalid --expiration '$EXPIRATION' (expected e.g. 30m, 1h, 24h)" ;;
  *[smhd])
    _exp_num="${EXPIRATION%[smhd]}"
    case "$_exp_num" in
      ""|0|*[!0-9]*) die "Invalid --expiration '$EXPIRATION'" ;;
    esac
    ;;
  *) die "Invalid --expiration '$EXPIRATION' (must end in s|m|h|d)" ;;
esac

LOGIN_SERVER="${LOGIN_SERVER%/}"
case "$LOGIN_SERVER" in
  https://*[!a-zA-Z0-9.:_-]*)
    die "Invalid --login-server '$LOGIN_SERVER'"
    ;;
  https://?*) ;;
  *) die "Invalid --login-server '$LOGIN_SERVER' (must be https://...)" ;;
esac

if [ -n "$ADV_ROUTES" ]; then
  case "$ADV_ROUTES" in
    ,*|*,|*,,*) die "Malformed comma syntax in --advertise-routes '$ADV_ROUTES'" ;;
  esac
  (
    IFS=","
    set -f
    for _cidr in $ADV_ROUTES; do
      case "$_cidr" in
        ""|*[!0-9a-fA-F:./]*) die "Invalid CIDR '$_cidr' in --advertise-routes" ;;
        */*) ;;
        *) die "Expected CIDR prefix length in --advertise-routes entry '$_cidr'" ;;
      esac
    done
  )
fi

if [ -n "$PREF_DERP" ]; then
  case "$PREF_DERP" in
    auto|none|0) ;;
    [1-9]*)
      case "$PREF_DERP" in
        *[!0-9]*) die "Invalid --preferred-derp '$PREF_DERP'" ;;
      esac
      ;;
    *) die "Invalid --preferred-derp '$PREF_DERP'" ;;
  esac
fi

if [ -z "$REQ_VERSION" ]; then
  [ -r "$REPO_ROOT/Cargo.toml" ] || die "Cannot determine version: missing Cargo.toml (pass --version)"
  REQ_VERSION=$(awk -F'"' '/^version =/{print "v" $2; exit}' "$REPO_ROOT/Cargo.toml")
fi
case "$REQ_VERSION" in
  latest) ;;
  v*)
    case "${REQ_VERSION#v}" in
      *[!0-9.a-zA-Z_-]*|"") die "Invalid --version '$REQ_VERSION'" ;;
    esac
    ;;
  [0-9]*)
    case "$REQ_VERSION" in
      *[!0-9.a-zA-Z_-]*) die "Invalid --version '$REQ_VERSION'" ;;
    esac
    REQ_VERSION="v$REQ_VERSION"
    ;;
  *) die "Invalid --version '$REQ_VERSION'" ;;
esac

ssh_target_for() {
  _st_node="$1"
  _st_raw=""
  while IFS= read -r _st_line || [ -n "$_st_line" ]; do
    _st_line="${_st_line#"${_st_line%%[![:space:]]*}"}"
    case "$_st_line" in
      ""|\#*) continue ;;
      "${_st_node}":*)
        _st_raw="${_st_line#*:}"
        _st_raw="${_st_raw#"${_st_raw%%[![:space:]]*}"}"
        break
        ;;
    esac
  done <<EOF
${FLEET_SSH_OVERRIDES:-}
EOF
  printf '%s\n' "${_st_raw:-$_st_node}"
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

ssh_resolved_n() {
  _sr_target="$1"
  shift
  set -f
  # shellcheck disable=SC2086
  set -- $SSH_OPTS $_sr_target "$@"
  set +f
  ssh -n "$@"
}

ssh_resolved_io() {
  _sr_target="$1"
  shift
  set -f
  # shellcheck disable=SC2086
  set -- $SSH_OPTS $_sr_target "$@"
  set +f
  ssh "$@"
}

ssh_stdin_script() {
  # $1 = resolved SSH target, $2 = root prefix ("sudo -n " or ""), $3 = sh script, $4.. = single-quote-safe positional args
  # Streams $3 over stdin with an atomic EOF sentinel trailer and redirects child fd 0 to /dev/null
  # so SSH exec strings stay <300B (well below OpenWrt/Alpine Dropbear's 9000B MAX_CMD_LEN).
  _sss_target="$1"; _sss_pfx="$2"; _sss_cmd="$3"; shift 3
  case "$_sss_pfx" in
    ""|"sudo -n ") ;;
    *) printf '[onboard] ERROR: invalid root prefix in ssh_stdin_script: %s\n' "$_sss_pfx" >&2; return 1 ;;
  esac
  _sss_eof="#__KEEL_ONBOARD_EOF_$$__"
  case "$_sss_cmd" in
    *"$_sss_eof"*) printf '[onboard] ERROR: internal onboard script contains reserved EOF sentinel\n' >&2; return 1 ;;
  esac
  _sss_args=""
  for _sss_a in "$@"; do
    case "$_sss_a" in
      *"'"*) printf '[onboard] ERROR: unsafe single quote in ssh_stdin_script arg\n' >&2; return 1 ;;
    esac
    _sss_args="${_sss_args} '$_sss_a'"
  done
  _sss_runner="_ks_s=\$(cat) && exec </dev/null && case \"\$_ks_s\" in *\"
${_sss_eof}\") eval \"unset _ks_s
\$_ks_s\" ;; *) exit 255 ;; esac"
  validate_ssh_target "$_sss_target"
  set -f
  # shellcheck disable=SC2086
  set -- $SSH_OPTS $_sss_target "${_sss_pfx}sh -eu -c '$_sss_runner' _${_sss_args}"
  set +f
  (trap - PIPE; printf '%s\n%s\n' "$_sss_cmd" "$_sss_eof") | ssh "$@"
}

# Resolve the current keel-control HA leader instead of blindly using HS_PRIMARY_HOST.
# Legacy Headscale control hosts do not run keel-control-ha.sh and fall back to primary.
pick_active_control_host() {
  for _pch in "${HS_PRIMARY_HOST:-}" "${HS_STANDBY_CN_HOST:-}" "${HS_STANDBY_INTL_HOST:-}"; do
    [ -n "$_pch" ] || continue
    _pch_ssh=$(ssh_target_for "$_pch")
    validate_ssh_target "$_pch_ssh"
    _pch_leader=$(ssh_resolved_n "$_pch_ssh" '
      ha=""
      for p in /usr/local/bin/keel-control-ha.sh /usr/local/sbin/keel-control-ha.sh; do
        if [ -x "$p" ]; then ha="$p"; break; fi
      done
      [ -n "$ha" ] || exit 0
      uid=$(id -u); pfx=""
      if [ "$uid" != "0" ]; then
        if sudo -n true 2>/dev/null; then pfx="sudo -n "; else exit 2; fi
      fi
      ${pfx}"$ha" assert-leader >/dev/null 2>&1 && echo leader
    ' 2>/dev/null || true)
    case "$_pch_leader" in
      *leader*) printf '%s\n' "$_pch"; return 0 ;;
    esac
  done
  if [ -n "${HS_PRIMARY_HOST:-}" ]; then printf '%s\n' "$HS_PRIMARY_HOST"; return 0; fi
  return 1
}

# Mint a pre-auth key in one remote session. The HA wrapper re-checks fresh
# leadership immediately before minting; legacy single-node keel-control hosts
# without HA markers use the direct CLI. HA markers with no installed script are
# fail-closed rather than being mistaken for a legacy host.
keel_mint_remote_cmd() {
  [ -n "${CTRL_BIN:-}" ] || die "keel-control binary path was not resolved on the control host"
  _kmr_args="--user '$HS_USER' --manifest '$CTRL_MANIFEST'"
  if [ -n "$TAGS" ]; then _kmr_args="$_kmr_args --tags '$TAGS'"; fi
  _kmr_args="$_kmr_args --expiration '$EXPIRATION' --json"
  printf '%s' '
    ha=""
    for p in /usr/local/bin/keel-control-ha.sh /usr/local/sbin/keel-control-ha.sh; do
      if [ -x "$p" ]; then ha="$p"; break; fi
    done
    markers=0
    for f in /etc/keelscale/ha.env /usr/local/etc/keelscale/ha.env /var/lib/keelscale/ha/agent.state /var/db/keelscale/ha/agent.state; do
      if [ -e "$f" ] || [ -L "$f" ]; then markers=1; fi
    done
    if [ -n "$ha" ] || [ "$markers" = "1" ]; then
      if [ -z "$ha" ]; then echo "HA markers present without keel-control-ha.sh" >&2; exit 42; fi
      uid=$(id -u); pfx=""
      if [ "$uid" != "0" ]; then sudo -n true 2>/dev/null && pfx="sudo -n " || exit 42; fi
      exec ${pfx}"$ha" preauth-create '"$_kmr_args"'
    fi
    exec '"${CTRL_SUDO}${CTRL_BIN}"' preauthkeys create '"$_kmr_args"'
  '
}

sha256_local() {
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  elif command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    die "Neither shasum nor sha256sum is available locally"
  fi
}

is_hex64() {
  case "$1" in
    *[!0-9a-fA-F]*) return 1 ;;
  esac
  [ "${#1}" -eq 64 ]
}

if [ -n "$BIN_OVERRIDE" ] || [ -n "$APK_OVERRIDE" ]; then
  is_hex64 "$EXPECTED_SHA" || die "--bin/--apk require --sha256 <64 lowercase/uppercase hex digest>"
else
  [ -z "$EXPECTED_SHA" ] || die "--sha256 requires --bin or --apk"
fi
if [ -n "$EXPECTED_SHA" ]; then
  EXPECTED_SHA=$(printf '%s' "$EXPECTED_SHA" | tr 'A-F' 'a-f')
fi

TARGET_SSH=$(ssh_target_for "$TARGET_SSH_RAW")
validate_ssh_target "$TARGET_SSH"

if [ "$AUTH_KEY_ENV" = "1" ]; then
  RAW_AUTHKEY="${KEEL_AUTHKEY:-${TS_AUTHKEY:-}}"
  [ -n "$RAW_AUTHKEY" ] || die "--auth-key-env requires non-empty KEEL_AUTHKEY or TS_AUTHKEY"
  case "$RAW_AUTHKEY" in
    *[[:space:]]*) die "--auth-key-env key contains forbidden whitespace or newline characters" ;;
  esac
else
  if [ "$CONTROL_HOST_EXPLICIT" = "0" ] && [ -z "$CONTROL_HOST" ]; then
    CONTROL_HOST=$(pick_active_control_host || true)
  fi
  [ -n "$CONTROL_HOST" ] || die "Missing --control-host (or HA control hosts in fleet.env)"
  if [ "$DRY_RUN" = "0" ]; then
    command -v python3 >/dev/null 2>&1 || die "python3 is required to parse control-plane preauthkey JSON output"
  fi
  CONTROL_SSH=$(ssh_target_for "$CONTROL_HOST")
  validate_ssh_target "$CONTROL_SSH"
fi

log "Probing target '$TARGET_SSH_RAW' ($TARGET_SSH)..."
# shellcheck disable=SC2016
PROBE=$(ssh_resolved_n "$TARGET_SSH" '
  os=$(uname -s)
  arch=$(uname -m)
  if [ "$os" = "FreeBSD" ]; then
    init="freebsd-rc"
  elif [ -r /etc/openwrt_release ] && command -v apk >/dev/null 2>&1; then
    init="procd+apk"
  elif [ -d /run/systemd/system ]; then
    init="systemd"
  elif [ -x /sbin/openrc-run ]; then
    init="openrc"
  else
    init="unknown"
  fi
  uid=$(id -u)
  sudo_ok=1
  keel_pfx=""
  if [ "$uid" != "0" ]; then
    if sudo -n true 2>/dev/null; then
      keel_pfx="sudo -n "
    else
      sudo_ok=0
    fi
  fi
  cur_state=$(${keel_pfx}/usr/local/bin/keel status --json 2>/dev/null | sed -n "s/.*\"backend_state\":[[:space:]]*\"\([^\"]*\)\".*/\1/p" | head -n 1 || true)
  echo "$arch $init $uid $sudo_ok ${cur_state:-none}"
') || die "SSH probe failed for '$TARGET_SSH'"

set -f
# shellcheck disable=SC2086
set -- $PROBE
set +f
[ "$#" -eq 5 ] || die "Unexpected probe output from '$TARGET_SSH': '$PROBE'"
R_ARCH="$1"
R_INIT="$2"
R_UID="$3"
R_SUDO_OK="$4"
R_STATE="$5"

if [ "$R_STATE" = "Running" ]; then
  die "Target '$TARGET_SSH_RAW' already has keelscaled Running; refusing re-onboard/overwrite (use deploy-fleet.sh to upgrade, or stop keelscaled first)"
fi

[ "$R_SUDO_OK" = "1" ] || die "Target user uid=$R_UID lacks passwordless sudo -n"
T_SUDO=""
[ "$R_UID" = "0" ] || T_SUDO="sudo -n "

if [ "$R_INIT" = "freebsd-rc" ]; then
  OW_ARCH=""
  case "$R_ARCH" in
    x86_64|amd64)  MUSL_TRIPLE="x86_64-unknown-freebsd" ;;
    aarch64|arm64) MUSL_TRIPLE="aarch64-unknown-freebsd" ;;
    *) die "Unsupported FreeBSD architecture '$R_ARCH' (expected amd64/x86_64 or arm64/aarch64)" ;;
  esac
else
  case "$R_ARCH" in
    x86_64|amd64)  MUSL_TRIPLE="x86_64-unknown-linux-musl";        OW_ARCH="x86_64" ;;
    aarch64|arm64) MUSL_TRIPLE="aarch64-unknown-linux-musl";       OW_ARCH="aarch64_cortex-a53" ;;
    armv7l|armv7*) MUSL_TRIPLE="armv7-unknown-linux-musleabihf";   OW_ARCH="arm_cortex-a7_neon-vfpv4" ;;
    riscv64)       MUSL_TRIPLE="riscv64gc-unknown-linux-musl";     OW_ARCH="riscv64_riscv64" ;;
    i686|i386)     MUSL_TRIPLE="i686-unknown-linux-musl";          OW_ARCH="i386_pentium4" ;;
    *) die "Unsupported remote architecture '$R_ARCH' (expected x86_64, aarch64, armv7l, riscv64, or i686)" ;;
  esac
fi

case "$R_INIT" in
  systemd|openrc|procd+apk|freebsd-rc) ;;
  *) die "Unsupported remote init system '$R_INIT' (expected systemd, openrc, OpenWrt procd+apk, or FreeBSD rc.d)" ;;
esac

if [ "$R_INIT" = "procd+apk" ] && [ -n "$BIN_OVERRIDE" ]; then
  die "--bin is for systemd/openrc/freebsd-rc targets; pass --apk (or omit --bin) for OpenWrt procd+apk"
fi
if [ "$R_INIT" != "procd+apk" ] && [ -n "$APK_OVERRIDE" ]; then
  die "--apk is only valid for OpenWrt procd+apk targets (target init is '$R_INIT')"
fi

# Resolve effective release tag if --version latest was requested.
REL_TAG="$REQ_VERSION"
if [ "$REL_TAG" = "latest" ] && [ -z "$BIN_OVERRIDE" ] && [ -z "$APK_OVERRIDE" ]; then
  if command -v gh >/dev/null 2>&1; then
    _gh_tag=$(gh release view -R viogus/keelscale --json tagName --jq .tagName 2>/dev/null || true)
    case "$_gh_tag" in
      ""|-*|*/*|*..*|*[!0-9a-zA-Z._-]*) ;;
      *) REL_TAG="$_gh_tag" ;;
    esac
  fi
fi

# Verify binary or APK artifact locally (fail-closed).
verify_elf_bin() {
  _ve_p="$1"
  _ve_arch="$2"
  _ve_init="${3:-}"
  [ -f "$_ve_p" ] && [ -r "$_ve_p" ] || die "Binary not found: $_ve_p"
  _ve_sz=$(wc -c < "$_ve_p" | tr -d ' ')
  [ "$_ve_sz" -gt 0 ] && [ "$_ve_sz" -le "$MAX_BYTES" ] || die "Binary size ${_ve_sz}B exceeds ${MAX_BYTES}B: $_ve_p"
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$_ve_p" "$_ve_arch" "$_ve_init" <<'PY' || die "ELF check failed for $_ve_p"
import struct, sys
b = open(sys.argv[1], "rb").read()
arch = sys.argv[2]
init_kind = sys.argv[3]
specs = {
    "x86_64": (2, 62),
    "amd64": (2, 62),
    "aarch64": (2, 183),
    "arm64": (2, 183),
    "riscv64": (2, 243),
    "armv7l": (1, 40),
    "i686": (1, 3),
    "i386": (1, 3),
}
want_cls, want = specs.get(arch, (1, 40) if arch.startswith("armv7") else (0, 0))
if want_cls == 0:
    raise SystemExit(f"unsupported arch '{arch}'")
min_hdr = 64 if want_cls == 2 else 52
if len(b) < min_hdr or b[:4] != b"\x7fELF" or b[4] != want_cls or b[5] != 1:
    raise SystemExit("invalid ELF class/endianness")
mach = struct.unpack_from("<H", b, 18)[0]
if mach != want:
    raise SystemExit(f"ELF machine {mach} != {want}")
if want_cls == 2:
    phoff, phent, phnum = struct.unpack_from("<Q", b, 32)[0], struct.unpack_from("<H", b, 54)[0], struct.unpack_from("<H", b, 56)[0]
else:
    phoff, phent, phnum = struct.unpack_from("<I", b, 28)[0], struct.unpack_from("<H", b, 42)[0], struct.unpack_from("<H", b, 44)[0]
if phent < 4 or phoff + phent * phnum > len(b):
    raise SystemExit("ELF program headers truncated")
if init_kind == "freebsd-rc":
    if b[7] != 9:
        raise SystemExit(f"expected ELFOSABI_FREEBSD (9), got {b[7]}")
else:
    for i in range(phnum):
        if struct.unpack_from("<I", b, phoff + i * phent)[0] == 3:
            raise SystemExit("dynamically linked (PT_INTERP)")
PY
  elif command -v file >/dev/null 2>&1; then
    _ve_finfo=$(file -b "$_ve_p")
    printf '%s' "$_ve_finfo" | grep -qE 'ELF (32|64)-bit' || die "Not ELF executable: $_ve_p"
    case "$_ve_arch" in
      x86_64|amd64) _ve_arch_re='x86-64' ;;
      aarch64|arm64) _ve_arch_re='aarch64|ARM aarch64' ;;
      riscv64) _ve_arch_re='RISC-V' ;;
      armv7l|armv7*) _ve_arch_re='ARM' ;;
      i686|i386) _ve_arch_re='Intel 80386' ;;
      *) _ve_arch_re='' ;;
    esac
    [ -n "$_ve_arch_re" ] && printf '%s' "$_ve_finfo" | grep -Eq "$_ve_arch_re" || die "ELF architecture mismatch for $_ve_arch: $_ve_finfo"
    if [ "$_ve_init" = "freebsd-rc" ]; then
      printf '%s' "$_ve_finfo" | grep -q 'FreeBSD' || die "Not FreeBSD ELF binary: $_ve_p"
    else
      printf '%s' "$_ve_finfo" | grep -q 'static' || die "Not statically linked: $_ve_p"
    fi
  else
    die "Neither python3 nor file is available to verify ELF binary $_ve_p"
  fi
}

verify_apk_pkg() {
  _va_p="$1"
  _va_arch="$2"
  [ -f "$_va_p" ] && [ -r "$_va_p" ] || die "APK not found: $_va_p"
  _va_sz=$(wc -c < "$_va_p" | tr -d ' ')
  [ "$_va_sz" -gt 0 ] && [ "$_va_sz" -le "$MAX_BYTES" ] || die "APK size ${_va_sz}B exceeds ${MAX_BYTES}B: $_va_p"
  command -v python3 >/dev/null 2>&1 || die "python3 is required to verify OpenWrt .apk packages"
  _va_repo_ver=""
  [ -r "$REPO_ROOT/Cargo.toml" ] && _va_repo_ver=$(awk -F'"' '/^version =/{print $2; exit}' "$REPO_ROOT/Cargo.toml")
  _va_ow_repo_ver=$(printf '%s' "$_va_repo_ver" | sed -E 's/-([A-Za-z]+)\.([0-9]+)/_\1\2/g; s/-/_/g')
  _va_check_repo=0
  if [ -n "$APK_OVERRIDE" ] || { [ -n "$_va_repo_ver" ] && [ "$REL_TAG" = "v$_va_repo_ver" ]; }; then
    _va_check_repo=1
  fi
  _va_init_sha=""
  _va_sw_sha=""
  if [ "$_va_check_repo" = "1" ]; then
    [ -r "$REPO_ROOT/scripts/init/keelscaled.procd" ] || die "Missing scripts/init/keelscaled.procd for APK verification"
    [ -r "$REPO_ROOT/scripts/keelscale-switch.sh" ] || die "Missing scripts/keelscale-switch.sh for APK verification"
    _va_init_sha=$(sha256_local "$REPO_ROOT/scripts/init/keelscaled.procd")
    _va_sw_sha=$(sha256_local "$REPO_ROOT/scripts/keelscale-switch.sh")
  fi
  python3 - "$_va_p" "$_va_arch" "$MAX_BYTES" "$_va_check_repo" "$_va_ow_repo_ver" "$_va_init_sha" "$_va_sw_sha" <<'PY' || die "APK verification failed for $_va_p"
import hashlib, io, os, re, struct, sys, tarfile, zlib

max_bytes = int(sys.argv[3])
check_repo = sys.argv[4] == "1"
ow_repo_ver = sys.argv[5]
want_init_sha = sys.argv[6]
want_sw_sha = sys.argv[7]
max_apk_file = max_bytes + 4 * 1024 * 1024
if os.path.getsize(sys.argv[1]) > max_apk_file:
    raise SystemExit(f"APK file exceeds {max_apk_file} byte limit")
raw = open(sys.argv[1], "rb").read()
want_arch = sys.argv[2]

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

ctrl, rem = gunzip_limited(raw, 1024 * 1024, "control")
if not rem:
    raise SystemExit("APK missing data.tar.gz stream")
raw_ctrl_entries = validate_raw_tar(ctrl, False, False, "control")

data, trailing = gunzip_limited(rem, max_bytes + 4 * 1024 * 1024, "data")
if trailing:
    raise SystemExit("APK has trailing garbage after data.tar.gz")
raw_data_entries = validate_raw_tar(data, True, True, "data")

pkgname = pkgver = arch = datahash = ""
allowed_ctrl = {".PKGINFO", ".post-install", ".post-upgrade", ".pre-deinstall"}
with tarfile.open(fileobj=io.BytesIO(ctrl + b"\x00" * 1024), mode="r:") as ctf:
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
    if ctf.offset != len(ctrl):
        raise SystemExit(f"APK control tar offset {ctf.offset} != {len(ctrl)}")

if pkgname != "keelscale":
    raise SystemExit(f"unexpected pkgname '{pkgname}'")
if not re.fullmatch(r"[0-9]+(?:\.[0-9]+)*(?:_[a-z]+[0-9]*)?-r[0-9]+", pkgver):
    raise SystemExit(f"invalid APK pkgver '{pkgver}'")
if check_repo and ow_repo_ver and not re.fullmatch(re.escape(ow_repo_ver) + r"-r[0-9]+", pkgver):
    raise SystemExit(f"APK pkgver '{pkgver}' does not match repo version {ow_repo_ver}-r<N>")
if arch != want_arch:
    raise SystemExit(f"APK arch '{arch}' != '{want_arch}'")
if hashlib.sha256(rem).hexdigest() != datahash:
    raise SystemExit("APK datahash mismatch")

required_files = {
    "usr/local/bin/keelscaled",
    "etc/init.d/keelscaled",
    "usr/local/sbin/keelscale-switch.sh",
}
allowed_files = required_files | {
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
seen_files = set()
seen_dirs = set()
seen_all = set()
found_keel_symlink = False
bin_body = None
total_extracted = 0
max_total_extracted = max_bytes + 4 * 1024 * 1024

with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as dtf:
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
            seen_files.add(norm)
            if norm == "etc/uci-defaults/99-keelscale":
                uci_sha = hashlib.sha256(body).hexdigest()
                if uci_sha not in {
                    "e8f5b07a766a9ae997e514f4bb9da4996e7c06fb15b10fc2af7b04ed736739e9",
                    "17d9fc6d342a693365373f5596201d6bb4e5fe62bbe2f7fcbf950b8fc5a0d089",
                }:
                    raise SystemExit(f"APK etc/uci-defaults/99-keelscale SHA-256 {uci_sha} not in pinned allowlist")
            if norm == "lib/upgrade/keep.d/keelscale" and body != b"/etc/keelscale/\n":
                raise SystemExit("APK lib/upgrade/keep.d/keelscale content mismatch")
            if check_repo and norm == "etc/init.d/keelscaled":
                got_init_sha = hashlib.sha256(body).hexdigest()
                if got_init_sha != want_init_sha:
                    raise SystemExit(f"APK etc/init.d/keelscaled SHA-256 {got_init_sha} != repo {want_init_sha}")
            if check_repo and norm == "usr/local/sbin/keelscale-switch.sh":
                got_sw_sha = hashlib.sha256(body).hexdigest()
                if got_sw_sha != want_sw_sha:
                    raise SystemExit(f"APK usr/local/sbin/keelscale-switch.sh SHA-256 {got_sw_sha} != repo {want_sw_sha}")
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
                found_keel_symlink = True
        else:
            raise SystemExit(f"APK disallowed non-regular member type for {norm}")
    if len(data) - dtf.offset < 1024:
        raise SystemExit("APK data tar missing >=1024B EOF trailer")
    if any(data[dtf.offset:]):
        raise SystemExit("APK data tar has non-zero trailing data after EOF")

missing_files = sorted(required_files - seen_files)
if missing_files:
    raise SystemExit(f"APK missing required files: {missing_files}")
if not found_keel_symlink:
    raise SystemExit("APK missing usr/local/bin/keel -> keelscaled symlink")

if not (bin_body and 0 < len(bin_body) <= max_bytes):
    raise SystemExit("APK keelscaled binary missing or exceeds size limit")
if want_arch == "x86_64":
    want_cls, want_mach = 2, 62
elif want_arch.startswith("aarch64"):
    want_cls, want_mach = 2, 183
elif want_arch.startswith("riscv64"):
    want_cls, want_mach = 2, 243
elif want_arch.startswith("arm"):
    want_cls, want_mach = 1, 40
elif want_arch.startswith(("i386", "i686")):
    want_cls, want_mach = 1, 3
else:
    raise SystemExit(f"unsupported OpenWrt APK arch '{want_arch}'")
min_hdr = 64 if want_cls == 2 else 52
if len(bin_body) < min_hdr or bin_body[:4] != b"\x7fELF" or bin_body[4] != want_cls or bin_body[5] != 1:
    raise SystemExit("APK keelscaled invalid ELF class/endianness")
got_mach = struct.unpack_from("<H", bin_body, 18)[0]
if got_mach != want_mach:
    raise SystemExit(f"APK keelscaled ELF machine {got_mach} != {want_mach}")
if want_cls == 2:
    e_phoff = struct.unpack_from("<Q", bin_body, 32)[0]
    e_phent = struct.unpack_from("<H", bin_body, 54)[0]
    e_phnum = struct.unpack_from("<H", bin_body, 56)[0]
else:
    e_phoff = struct.unpack_from("<I", bin_body, 28)[0]
    e_phent = struct.unpack_from("<H", bin_body, 42)[0]
    e_phnum = struct.unpack_from("<H", bin_body, 44)[0]
if e_phent < 4 or e_phoff + e_phent * e_phnum > len(bin_body):
    raise SystemExit("APK keelscaled ELF program headers truncated")
for idx in range(e_phnum):
    if struct.unpack_from("<I", bin_body, e_phoff + idx * e_phent)[0] == 3:
        raise SystemExit("APK keelscaled is dynamically linked (PT_INTERP)")
PY
}

download_release_asset() {
  # $1 = release_dir, $2 = asset_pattern_or_exact, $3 = exact_flag (1|0)
  _dr_dir="$1"
  _dr_pat="$2"
  _dr_exact="$3"
  TMPD=$(mktemp -d)
  _dr_dl="$TMPD/dl"
  mkdir -p "$_dr_dl" "$_dr_dir"
  if [ "$REL_TAG" = "latest" ]; then
    _dr_base="https://github.com/viogus/keelscale/releases/latest/download"
  else
    _dr_base="https://github.com/viogus/keelscale/releases/download/$REL_TAG"
  fi
  log "Fetching SHA256SUMS from $REL_TAG..."
  if [ "$REL_TAG" != "latest" ] && command -v gh >/dev/null 2>&1; then
    gh release download "$REL_TAG" -R viogus/keelscale -p SHA256SUMS -D "$_dr_dl" --clobber >/dev/null 2>&1 \
      || curl -fsSL --proto '=https' --tlsv1.2 --max-time 120 --max-filesize 1048576 "$_dr_base/SHA256SUMS" -o "$_dr_dl/SHA256SUMS"
  else
    curl -fsSL --proto '=https' --tlsv1.2 --max-time 120 --max-filesize 1048576 "$_dr_base/SHA256SUMS" -o "$_dr_dl/SHA256SUMS"
  fi
  if [ "$_dr_exact" = "1" ]; then
    _dr_line=$(awk -v f="$_dr_pat" '$2 == f {print $1 " " $2; exit}' "$_dr_dl/SHA256SUMS")
  else
    _dr_line=$(awk -v p="$_dr_pat" '$2 ~ p {print $1 " " $2; exit}' "$_dr_dl/SHA256SUMS")
  fi
  [ -n "$_dr_line" ] || die "Asset matching '$_dr_pat' not found in $REL_TAG SHA256SUMS"
  _dr_sha="${_dr_line%% *}"
  _dr_sha=$(printf '%s' "$_dr_sha" | tr 'A-F' 'a-f')
  _dr_name="${_dr_line#* }"
  is_hex64 "$_dr_sha" || die "Malformed SHA-256 digest in $REL_TAG SHA256SUMS: '$_dr_sha'"
  case "$_dr_name" in
    ""|-*|*/*|*..*|*[!A-Za-z0-9._-]*)
      die "Unsafe asset name '$_dr_name' in $REL_TAG SHA256SUMS"
      ;;
  esac
  log "Downloading $_dr_name ($REL_TAG)..."
  if [ "$REL_TAG" != "latest" ] && command -v gh >/dev/null 2>&1; then
    gh release download "$REL_TAG" -R viogus/keelscale -p "$_dr_name" -D "$_dr_dl" --clobber >/dev/null 2>&1 \
      || curl -fsSL --proto '=https' --tlsv1.2 --max-time 120 --max-filesize 26214400 "$_dr_base/$_dr_name" -o "$_dr_dl/$_dr_name"
  else
    curl -fsSL --proto '=https' --tlsv1.2 --max-time 120 --max-filesize 26214400 "$_dr_base/$_dr_name" -o "$_dr_dl/$_dr_name"
  fi
  _dr_got=$(sha256_local "$_dr_dl/$_dr_name" | tr 'A-F' 'a-f')
  [ "$_dr_got" = "$_dr_sha" ] || die "SHA-256 mismatch for $_dr_name: got $_dr_got, expected $_dr_sha"
  EXPECTED_SHA="$_dr_sha"
  mv -f "$_dr_dl/SHA256SUMS" "$_dr_dir/SHA256SUMS"
  mv -f "$_dr_dl/$_dr_name" "$_dr_dir/$_dr_name"
  rm -rf "$TMPD"
  TMPD=""
  RESOLVED_ASSET="$_dr_dir/$_dr_name"
}

REL_DIR="$REPO_ROOT/target/release-${REL_TAG}"
ARTIFACT_KIND="bin"
ARTIFACT_PATH=""
if [ "$R_INIT" = "procd+apk" ]; then
  ARTIFACT_KIND="apk"
  if [ -n "$APK_OVERRIDE" ]; then
    ARTIFACT_PATH="$APK_OVERRIDE"
  else
    apk_pat="^keelscale-[^/]*-${OW_ARCH}[.]apk$"
    if [ "$REL_TAG" != "latest" ] && [ -r "$REL_DIR/SHA256SUMS" ]; then
      cand=$(awk -v p="$apk_pat" '$2 ~ p {print $1 " " $2; exit}' "$REL_DIR/SHA256SUMS")
      if [ -n "$cand" ]; then
        _c_sha="${cand%% *}"
        _c_sha=$(printf '%s' "$_c_sha" | tr 'A-F' 'a-f')
        _c_name="${cand#* }"
        case "$_c_name" in
          ""|-*|*/*|*..*|*[!A-Za-z0-9._-]*) ;;
          *)
            if is_hex64 "$_c_sha" && [ -r "$REL_DIR/$_c_name" ]; then
              _c_got=$(sha256_local "$REL_DIR/$_c_name" | tr 'A-F' 'a-f')
              if [ "$_c_got" = "$_c_sha" ]; then
                ARTIFACT_PATH="$REL_DIR/$_c_name"
                EXPECTED_SHA="$_c_sha"
              fi
            fi
            ;;
        esac
      fi
    fi
    if [ -z "$ARTIFACT_PATH" ] && [ "$DRY_RUN" = "0" ]; then
      download_release_asset "$REL_DIR" "$apk_pat" 0
      ARTIFACT_PATH="$RESOLVED_ASSET"
    fi
  fi
else
  if [ -n "$BIN_OVERRIDE" ]; then
    ARTIFACT_PATH="$BIN_OVERRIDE"
  else
    bin_name="keelscaled-${MUSL_TRIPLE}"
    if [ "$REL_TAG" != "latest" ] && [ -r "$REL_DIR/$bin_name" ] && [ -r "$REL_DIR/SHA256SUMS" ]; then
      want=$(awk -v f="$bin_name" '$2 == f {print $1; exit}' "$REL_DIR/SHA256SUMS")
      want=$(printf '%s' "$want" | tr 'A-F' 'a-f')
      if is_hex64 "$want"; then
        _b_got=$(sha256_local "$REL_DIR/$bin_name" | tr 'A-F' 'a-f')
        if [ "$_b_got" = "$want" ]; then
          ARTIFACT_PATH="$REL_DIR/$bin_name"
          EXPECTED_SHA="$want"
        fi
      fi
    fi
    if [ -z "$ARTIFACT_PATH" ] && [ "$DRY_RUN" = "0" ]; then
      download_release_asset "$REL_DIR" "$bin_name" 1
      ARTIFACT_PATH="$RESOLVED_ASSET"
    fi
  fi
fi

WANT_SHA="will-fetch-${REL_TAG}"
if [ -n "$BIN_OVERRIDE" ] || [ -n "$APK_OVERRIDE" ]; then
  [ -f "$ARTIFACT_PATH" ] && [ ! -L "$ARTIFACT_PATH" ] || die "Override artifact must be a regular non-symlink file: $ARTIFACT_PATH"
fi
if [ -n "$ARTIFACT_PATH" ]; then
  is_hex64 "$EXPECTED_SHA" || die "Refusing artifact without a pinned SHA-256 (use release SHA256SUMS or --sha256)"
  # Snapshot the artifact into a private 0700 directory and verify/hash/stream only
  # that snapshot, closing the verify/stream TOCTOU window.
  SNAP_DIR=$(mktemp -d "${TMPDIR:-/tmp}/.keelscale-onboard-src.XXXXXX")
  chmod 0700 "$SNAP_DIR"
  SNAP_PATH="$SNAP_DIR/artifact"
  cp -f -- "$ARTIFACT_PATH" "$SNAP_PATH"
  chmod 0400 "$SNAP_PATH"
  ARTIFACT_PATH="$SNAP_PATH"
  if [ "$ARTIFACT_KIND" = "apk" ]; then
    verify_apk_pkg "$ARTIFACT_PATH" "$OW_ARCH"
  else
    verify_elf_bin "$ARTIFACT_PATH" "$R_ARCH" "$R_INIT"
  fi
  WANT_SHA=$(sha256_local "$ARTIFACT_PATH" | tr 'A-F' 'a-f')
  is_hex64 "$WANT_SHA" || die "Unexpected local SHA-256 '$WANT_SHA'"
  [ "$WANT_SHA" = "$EXPECTED_SHA" ] || die "Artifact SHA-256 mismatch: expected $EXPECTED_SHA, got $WANT_SHA"
fi

# Probe control host status (read-only) before any changes.
CTRL_SUDO=""
CTRL_BIN=""
if [ "$AUTH_KEY_ENV" = "0" ]; then
  # shellcheck disable=SC2016
  CTRL_PROBE=$(ssh_stdin_script "$CONTROL_SSH" "" '
    uid=$(id -u)
    sudo_ok=1
    pfx=""
    if [ "$uid" != "0" ]; then
      if sudo -n true 2>/dev/null; then
        pfx="sudo -n "
      else
        sudo_ok=0
      fi
    fi
    paused=0
    kmanifest=""
    if [ "$sudo_ok" = "1" ]; then
      ${pfx}test -e /etc/headscale/SYNC_PAUSED && paused=1
      for _he in /etc/keelscale/ha.env /usr/local/etc/keelscale/ha.env; do
        if [ -z "$kmanifest" ] && ${pfx}test -f "$_he" && ! ${pfx}test -L "$_he"; then
          _hm=$(${pfx}awk "BEGIN { sq = sprintf(\"%c\", 39); dq = sprintf(\"%c\", 34); cr = sprintf(\"%c\", 13); v = \"\" }
            /^[[:space:]]*(export[[:space:]]+)?KEEL_HA_MANIFEST=/ {
              line = \$0
              if (substr(line, length(line), 1) == cr) line = substr(line, 1, length(line) - 1)
              sub(/^[[:space:]]*(export[[:space:]]+)?KEEL_HA_MANIFEST=/, \"\", line)
              sub(/^[[:space:]]+/, \"\", line)
              c1 = substr(line, 1, 1)
              if (c1 == sq || c1 == dq) {
                q = c1
                rest = substr(line, 2)
                qi = index(rest, q)
                if (qi > 0) {
                  tail = substr(rest, qi + 1)
                  if (tail ~ /^[[:space:]]*(#.*)?\$/) v = substr(rest, 1, qi - 1)
                }
              } else {
                sub(/[[:space:]]+#.*\$/, \"\", line)
                sub(/[[:space:]]+\$/, \"\", line)
                v = line
              }
            }
            END { if (v != \"\") print v }" "$_he" 2>/dev/null || true)
          case "$_hm" in
            ""|*[!A-Za-z0-9._/-]*) _hm="" ;;
          esac
          if [ -n "$_hm" ] && ${pfx}test -f "$_hm" && ! ${pfx}test -L "$_hm"; then
            kmanifest="$_hm"
          fi
        fi
      done
      if [ -z "$kmanifest" ]; then
        if ${pfx}test -f /etc/keelscale/tailnet.hujson; then
          kmanifest=/etc/keelscale/tailnet.hujson
        elif ${pfx}test -f /usr/local/etc/keelscale/tailnet.hujson; then
          kmanifest=/usr/local/etc/keelscale/tailnet.hujson
        fi
      fi
    fi
    mode=headscale
    kbin=""
    for p in /usr/local/bin/keel-control /usr/local/sbin/keel-control /usr/bin/keel-control; do
      if [ "$sudo_ok" = "1" ] && ${pfx}test -x "$p" 2>/dev/null; then
        kbin="$p"; break
      fi
    done
    if [ -n "$kmanifest" ]; then
      mode=keel
    fi
    echo "$uid $paused $sudo_ok $mode ${kmanifest:-none} ${kbin:-none}"
  ') || die "SSH probe failed for control host '$CONTROL_HOST' ($CONTROL_SSH)"
  set -f
  # shellcheck disable=SC2086
  set -- $CTRL_PROBE
  set +f
  [ "$#" -eq 6 ] || die "Unexpected probe from control host '$CONTROL_HOST': '$CTRL_PROBE'"
  [ "$3" = "1" ] || die "Control host user uid=$1 lacks passwordless sudo -n"
  [ "$1" = "0" ] || CTRL_SUDO="sudo -n "
  CTRL_MODE="$4"
  CTRL_MANIFEST="$5"
  CTRL_BIN="$6"
  [ "$CTRL_MANIFEST" = "none" ] && CTRL_MANIFEST=""
  [ "$CTRL_BIN" = "none" ] && CTRL_BIN=""
  case "$CTRL_MODE" in
    keel|headscale) ;;
    *) die "Unrecognized control plane mode '$CTRL_MODE' on '$CONTROL_HOST'" ;;
  esac
  if [ "$CTRL_MODE" = "keel" ]; then
    [ -n "$CTRL_MANIFEST" ] || die "Keel control host '$CONTROL_HOST' has no tailnet.hujson manifest"
    case "${CTRL_MANIFEST}/" in
      /*/*)
        case "${CTRL_MANIFEST}/" in
          */../*|*/./*|*//*) die "Unsafe keel-control manifest path '$CTRL_MANIFEST' on '$CONTROL_HOST'" ;;
        esac
        case "$CTRL_MANIFEST" in
          *[!A-Za-z0-9._/-]*) die "Unsafe keel-control manifest path '$CTRL_MANIFEST' on '$CONTROL_HOST'" ;;
        esac
        ;;
      *) die "Unsafe keel-control manifest path '$CTRL_MANIFEST' on '$CONTROL_HOST'" ;;
    esac
    case "$CTRL_BIN" in
      /*) case "$CTRL_BIN" in *[!A-Za-z0-9._/-]*) die "Unsafe keel-control binary path '$CTRL_BIN' on '$CONTROL_HOST'" ;; esac ;;
      *) die "Keel control host '$CONTROL_HOST' has no trusted keel-control binary at /usr/local/bin, /usr/local/sbin, or /usr/bin" ;;
    esac
    # A follower's manifest is overwritten by HA sync; minting there loses the key.
    # Detect HA via absolute paths/markers (not PATH lookup) and require a fresh
    # leader lease; legacy single-node keel-control hosts remain supported.
    CTRL_HA_ROLE=$(ssh_resolved_n "$CONTROL_SSH" '
      ha=""
      for p in /usr/local/bin/keel-control-ha.sh /usr/local/sbin/keel-control-ha.sh; do
        if [ -x "$p" ]; then ha="$p"; break; fi
      done
      markers=0
      for f in /etc/keelscale/ha.env /usr/local/etc/keelscale/ha.env /var/lib/keelscale/ha/agent.state /var/db/keelscale/ha/agent.state; do
        if [ -e "$f" ] || [ -L "$f" ]; then markers=1; fi
      done
      if [ -n "$ha" ] || [ "$markers" = "1" ]; then
        if [ -z "$ha" ]; then echo broken; exit 0; fi
        uid=$(id -u); pfx=""
        if [ "$uid" != "0" ]; then
          if sudo -n true 2>/dev/null; then pfx="sudo -n "; else echo broken; exit 0; fi
        fi
        if ${pfx}"$ha" assert-leader >/dev/null 2>&1; then echo leader; else echo notleader; fi
      else
        echo legacy
      fi
    ' 2>/dev/null || true)
    case "$CTRL_HA_ROLE" in
      leader|legacy) ;;
      broken) die "Control host '$CONTROL_HOST' has HA markers but no usable keel-control-ha.sh; refusing to mint pre-auth key" ;;
      *) die "Control host '$CONTROL_HOST' is not the active keel-control HA leader; refusing to mint pre-auth key (pass --control-host with the leader or fix leader discovery)" ;;
    esac
  else
    [ "$2" = "0" ] || die "Control host '$CONTROL_HOST' has /etc/headscale/SYNC_PAUSED; refusing to mint key there (pass active standby via --control-host)"
  fi
fi

if [ "$DRY_RUN" = "1" ]; then
  log "DRY-RUN summary:"
  log "  target       : $TARGET_SSH_RAW ($TARGET_SSH)"
  if [ "$R_UID" = "0" ]; then
    log "  remote       : arch=$R_ARCH init=$R_INIT uid=$R_UID sudo=n/a keel_state=$R_STATE"
  else
    log "  remote       : arch=$R_ARCH init=$R_INIT uid=$R_UID sudo=ok keel_state=$R_STATE"
  fi
  log "  node         : name=$NODE_NAME key_tags=${TAGS:-none} advertise_tags=${ADV_TAGS:-none} server=$LOGIN_SERVER accept_routes=$ACCEPT_ROUTES accept_dns=$ACCEPT_DNS"
  log "  artifact     : kind=$ARTIFACT_KIND version=$REL_TAG path=${ARTIFACT_PATH:-"(download on apply)"} sha256=${WANT_SHA}"
  if [ "$AUTH_KEY_ENV" = "1" ]; then
    log "  authkey      : from KEEL_AUTHKEY/TS_AUTHKEY env (read-only verified)"
  else
    log "  control-host : $CONTROL_HOST ($CONTROL_SSH) mode=$CTRL_MODE (no key minted in --dry-run)"
  fi
  RAW_AUTHKEY=""
  exit 0
fi

if [ "$AUTH_KEY_ENV" = "1" ]; then
  KEY="$RAW_AUTHKEY"
  RAW_AUTHKEY=""
else
  if [ -n "$TAGS" ]; then
    log "Minting single-use pre-auth key on '$CONTROL_HOST' (mode=$CTRL_MODE user=$HS_USER tags=$TAGS exp=$EXPIRATION)..."
    if [ "$CTRL_MODE" = "keel" ]; then
      KEY_JSON=$(ssh_stdin_script "$CONTROL_SSH" "" "$(keel_mint_remote_cmd)") \
        || die "Failed to create pre-auth key on '$CONTROL_HOST'"
    else
      KEY_JSON=$(ssh_stdin_script "$CONTROL_SSH" "" "exec ${CTRL_SUDO}headscale preauthkeys create -u '$HS_USER' --tags '$TAGS' --expiration '$EXPIRATION' -o json") \
        || die "Failed to create pre-auth key on '$CONTROL_HOST'"
    fi
  else
    log "Minting single-use pre-auth key on '$CONTROL_HOST' (mode=$CTRL_MODE user=$HS_USER tags=none exp=$EXPIRATION)..."
    if [ "$CTRL_MODE" = "keel" ]; then
      KEY_JSON=$(ssh_stdin_script "$CONTROL_SSH" "" "$(keel_mint_remote_cmd)") \
        || die "Failed to create pre-auth key on '$CONTROL_HOST'"
    else
      KEY_JSON=$(ssh_stdin_script "$CONTROL_SSH" "" "exec ${CTRL_SUDO}headscale preauthkeys create -u '$HS_USER' --expiration '$EXPIRATION' -o json") \
        || die "Failed to create pre-auth key on '$CONTROL_HOST'"
    fi
  fi
  KEY=$(printf '%s\n' "$KEY_JSON" | python3 -c 'import sys,json; d=json.load(sys.stdin); print(d["key"] if isinstance(d,dict) else d)')
  KEY_JSON=""
  [ "${#KEY}" -ge 20 ] || die "Control host returned malformed pre-auth key"
  case "$KEY" in
    *[[:space:]]*) die "Control host returned pre-auth key containing forbidden whitespace" ;;
  esac
fi

log "Preflight activation state check on '$TARGET_SSH_RAW'..."
_pre_state=$(ssh_resolved_n "$TARGET_SSH" "${T_SUDO}sh -c 'if /usr/local/bin/keel status --json 2>/dev/null | grep -Eq backend_state[^A-Za-z0-9_]*:[^A-Za-z0-9_]*Running; then echo RUNNING; else echo NOT_RUNNING; fi'" 2>/dev/null) \
  || die "Failed to read keelscaled status on '$TARGET_SSH_RAW'"
[ "$_pre_state" = "NOT_RUNNING" ] \
  || die "Target '$TARGET_SSH_RAW' reports keelscaled Running (or unrecognized state); refusing overwrite/activation"

RESTORE_HELPER_SRC="$REPO_ROOT/scripts/onboard-node-restore.sh"
[ -r "$RESTORE_HELPER_SRC" ] || die "Missing restore helper: $RESTORE_HELPER_SRC"
rollback_activation_remote() {
  _rar_script='
rm -f /var/run/keelscale-onboard.apk
if [ -f /var/run/keelscale-onboard.restore.sh ] && [ ! -L /var/run/keelscale-onboard.restore.sh ]; then
  _rar_rc=0
  /bin/sh /var/run/keelscale-onboard.restore.sh || _rar_rc=$?
  if [ "$_rar_rc" -eq 0 ] && [ ! -e /var/run/keelscale-onboard.backup ] && [ ! -L /var/run/keelscale-onboard.backup ] && [ ! -e /var/run/keelscale-onboard.rollback ] && [ ! -L /var/run/keelscale-onboard.rollback ]; then
    rm -f /var/run/keelscale-onboard.restore.sh
  fi
  exit "$_rar_rc"
fi
if [ -f /var/run/keelscale-onboard.rollback ] || [ -d /var/run/keelscale-onboard.backup ]; then
  echo "ONBOARD_ROLLBACK_HELPER_MISSING" >&2
  exit 1
fi
exit 0
'
  ssh_stdin_script "$TARGET_SSH" "$T_SUDO" "$_rar_script"
}
log "Installing restore helper on '$TARGET_SSH_RAW'..."
ssh_resolved_io "$TARGET_SSH" "${T_SUDO}sh -eu -c '
  dst=/var/run/keelscale-onboard.restore.sh
  [ ! -L \"\$dst\" ] && [ ! -d \"\$dst\" ]
  umask 077
  tmp=\$(mktemp /var/run/.keelscale-onboard-restore.XXXXXX)
  cleanup_restore() { [ -z \"\${tmp:-}\" ] || rm -f \"\$tmp\"; }
  trap cleanup_restore EXIT
  cat > \"\$tmp\"
  chmod 0700 \"\$tmp\"
  mv -f \"\$tmp\" \"\$dst\"
  tmp=\"\"
'" < "$RESTORE_HELPER_SRC" || die "Failed to install restore helper on '$TARGET_SSH_RAW'"
ONBOARD_ROLLBACK_ARMED=1

log "Installing ${ARTIFACT_KIND} (${WANT_SHA}) on '$TARGET_SSH_RAW'..."
if [ "$ARTIFACT_KIND" = "apk" ]; then
  ssh_resolved_io "$TARGET_SSH" "${T_SUDO}sh -eu -c '
    want_sha=\"\$1\"
    dst=/var/run/keelscale-onboard.apk
    [ ! -e \"\$dst\" ] && [ ! -L \"\$dst\" ]
    umask 077
    tmp=\$(mktemp /var/run/.keelscale-onboard-apk.XXXXXX)
    cleanup_apk_stage() { [ -z \"\${tmp:-}\" ] || rm -f \"\$tmp\"; }
    trap cleanup_apk_stage EXIT
    trap \"exit 129\" HUP
    trap \"exit 130\" INT
    trap \"exit 143\" TERM
    cat > \"\$tmp\"
    set -- \$(sha256sum \"\$tmp\")
    [ \"\$1\" = \"\$want_sha\" ] || { echo \"Remote APK SHA-256 mismatch\" >&2; exit 1; }
    chmod 0600 \"\$tmp\"
    [ ! -e \"\$dst\" ] && [ ! -L \"\$dst\" ]
    mv -f \"\$tmp\" \"\$dst\"
    tmp=\"\"
  ' _ '$WANT_SHA'" < "$ARTIFACT_PATH" || die "Failed to stage .apk on '$TARGET_SSH_RAW'"

  # shellcheck disable=SC2016
  _apk_activate_script='
    want_sha="$1"
    TMP_APK=/var/run/keelscale-onboard.apk
    TS_WAS_RUNNING=0
    TS_WAS_ENABLED=0
    SKIP_ROLLBACK=0
    for _ts_link in /etc/rc.d/S*tailscale; do
      [ -e "$_ts_link" ] && TS_WAS_ENABLED=1
    done
    if /etc/init.d/tailscale running 2>/dev/null; then TS_WAS_RUNNING=1; fi
    APPLIED=0
    rollback_tailscale() {
      [ "$APPLIED" = "1" ] && return 0
      if [ -f /var/run/keelscale-onboard.restore.sh ] && [ ! -L /var/run/keelscale-onboard.restore.sh ]; then
        /bin/sh /var/run/keelscale-onboard.restore.sh || return 1
      else
        echo "ONBOARD_ROLLBACK_HELPER_MISSING" >&2
        return 1
      fi
    }
    cleanup() {
      rc=$?
      rm -f /var/run/keelscale-onboard.apk
      if [ "$rc" -ne 0 ] && [ "$SKIP_ROLLBACK" != "1" ]; then rollback_tailscale || true; fi
    }
    trap cleanup EXIT
    trap "exit 129" HUP
    trap "exit 130" INT
    trap "exit 143" TERM
    if /usr/local/bin/keel status --json 2>/dev/null | grep -Eq "backend_state[^A-Za-z0-9_]*:[^A-Za-z0-9_]*Running"; then
      SKIP_ROLLBACK=1
      echo "keelscaled already Running; refusing APK activation" >&2
      exit 42
    fi
    [ -f "$TMP_APK" ] && [ ! -L "$TMP_APK" ] || { echo "Missing staged APK" >&2; exit 1; }
    _got_sha=$(sha256sum "$TMP_APK" | cut -d" " -f1)
    [ "$_got_sha" = "$want_sha" ] || { echo "Remote APK SHA-256 mismatch" >&2; exit 1; }
    BK=/var/run/keelscale-onboard.backup
    RB=/var/run/keelscale-onboard.rollback
    [ ! -e "$BK" ] && [ ! -L "$BK" ] || { echo "stale onboard backup exists" >&2; exit 1; }
    [ ! -e "$RB" ] && [ ! -L "$RB" ] || { echo "stale onboard rollback marker exists" >&2; exit 1; }
    umask 077
    mkdir -m 0700 "$BK" || exit 1
    if [ -f /usr/local/bin/keelscaled ] && [ ! -L /usr/local/bin/keelscaled ]; then cp -fp /usr/local/bin/keelscaled "$BK/keelscaled" || exit 1; else : > "$BK/keelscaled.absent" || exit 1; fi
    if [ -f /etc/init.d/keelscaled ] && [ ! -L /etc/init.d/keelscaled ]; then cp -fp /etc/init.d/keelscaled "$BK/init" || exit 1; else : > "$BK/init.absent" || exit 1; fi
    if [ -f /usr/local/sbin/keelscale-switch.sh ] && [ ! -L /usr/local/sbin/keelscale-switch.sh ]; then cp -fp /usr/local/sbin/keelscale-switch.sh "$BK/switch" || exit 1; else : > "$BK/switch.absent" || exit 1; fi
    if apk info -e keelscale >/dev/null 2>&1; then : > "$BK/apk.present" || exit 1; else : > "$BK/apk.absent" || exit 1; fi
    OLD_KEEL_ENABLED=0
    OLD_KEEL_RUNNING=0
    for _kl in /etc/rc.d/S*keelscaled; do [ -e "$_kl" ] && OLD_KEEL_ENABLED=1; done
    if [ -x /etc/init.d/keelscaled ] && /etc/init.d/keelscaled running 2>/dev/null; then OLD_KEEL_RUNNING=1; fi
    printf "%s\n" "$OLD_KEEL_ENABLED" > "$BK/svc.enabled" || exit 1
    printf "%s\n" "$OLD_KEEL_RUNNING" > "$BK/svc.running" || exit 1
    TMP_RB=$(mktemp /var/run/.keelscale-onboard-rb.XXXXXX) || exit 1
    printf "BRANCH=apk\nINIT_KIND=procd\nTS_WAS_RUNNING=%s\nTS_WAS_ENABLED=%s\n" "$TS_WAS_RUNNING" "$TS_WAS_ENABLED" > "$TMP_RB" || exit 1
    chmod 0600 "$TMP_RB" || exit 1
    mv -f "$TMP_RB" "$RB" || exit 1
    if /etc/init.d/tailscale running 2>/dev/null; then
      /etc/init.d/tailscale stop 2>/dev/null || true
    fi
    if [ -x /etc/init.d/tailscale ]; then
      /etc/init.d/tailscale disable 2>/dev/null || true
    fi
    j=0
    while :; do
      _ts=0
      for _p in $(pidof tailscaled 2>/dev/null || true); do
        _uid=""
        if [ ! -r "/proc/$_p/status" ]; then
          [ -d "/proc/$_p" ] && _uid="0" || true
          [ -n "$_uid" ] || continue
        else
          while read -r _k _v _rest; do
            if [ "$_k" = "Uid:" ]; then
              _uid="$_v"
              break
            fi
          done < "/proc/$_p/status" 2>/dev/null || true
          if [ -z "$_uid" ]; then
            [ -d "/proc/$_p" ] && _uid="0" || true
            [ -n "$_uid" ] || continue
          fi
        fi
        if [ "$_uid" = "0" ]; then
          _ts=1
          break
        fi
      done
      [ "$_ts" = "1" ] || break
      [ "$j" -lt 12 ] || { echo "Timed out waiting for legacy tailscaled to exit" >&2; exit 1; }
      j=$((j + 1))
      sleep 1
    done
    apk add --no-network --allow-untrusted --force-overwrite "$TMP_APK"
    rm -f "$TMP_APK"
    if [ -L /usr/bin/keel ]; then
      rm -f /usr/bin/keel
    fi
    if [ ! -e /usr/bin/keel ] && [ ! -L /usr/bin/keel ]; then
      mkdir -p /usr/bin
      ln -s ../local/bin/keelscaled /usr/bin/keel
    fi
    [ -L /usr/bin/keel ] && [ -f /usr/bin/keel ] && [ -x /usr/bin/keel ]
    /etc/init.d/keelscaled enable || exit 1
    if /etc/init.d/keelscaled running 2>/dev/null; then
      /etc/init.d/keelscaled restart || exit 1
    else
      /etc/init.d/keelscaled start || exit 1
    fi
    APPLIED=1
  '
  ssh_stdin_script "$TARGET_SSH" "$T_SUDO" "$_apk_activate_script" "$WANT_SHA" \
    || die "Failed to install .apk on '$TARGET_SSH_RAW'"
else
  case "$R_INIT" in
    systemd)    INIT_SRC="$REPO_ROOT/scripts/init/keelscaled.service"; INIT_DST="/etc/systemd/system/keelscaled.service"; INIT_MODE="0644" ;;
    openrc)     INIT_SRC="$REPO_ROOT/scripts/init/keelscaled.openrc";  INIT_DST="/etc/init.d/keelscaled";                  INIT_MODE="0755" ;;
    freebsd-rc) INIT_SRC="$REPO_ROOT/packaging/freebsd/keelscaled";    INIT_DST="/usr/local/etc/rc.d/keelscaled";          INIT_MODE="0755" ;;
  esac
  SWITCH_SRC="$REPO_ROOT/scripts/keelscale-switch.sh"
  [ -r "$INIT_SRC" ] || die "Missing init template: $INIT_SRC"
  [ -r "$SWITCH_SRC" ] || die "Missing switch helper: $SWITCH_SRC"
  INIT_SHA=$(sha256_local "$INIT_SRC")
  SW_SHA=$(sha256_local "$SWITCH_SRC")
  is_hex64 "$INIT_SHA" || die "Unexpected init SHA-256 '$INIT_SHA'"
  is_hex64 "$SW_SHA" || die "Unexpected switch script SHA-256 '$SW_SHA'"
  BACKUP_HELPER_SRC="$REPO_ROOT/scripts/onboard-node-backup.sh"
  [ -r "$BACKUP_HELPER_SRC" ] || die "Missing backup helper: $BACKUP_HELPER_SRC"
  log "Backing up existing keelscaled state on '$TARGET_SSH_RAW'..."
  _backup_helper_body=$(cat "$BACKUP_HELPER_SRC")
  ssh_stdin_script "$TARGET_SSH" "$T_SUDO" "$_backup_helper_body" "$R_INIT" "$INIT_DST" \
    || die "Failed to back up existing keelscaled state on '$TARGET_SSH_RAW'"

  ssh_resolved_io "$TARGET_SSH" "${T_SUDO}sh -eu -c '
    want_sha=\"\$1\"
    sha256_f() { if command -v sha256sum >/dev/null 2>&1; then set -- \$(sha256sum \"\$1\"); echo \"\$1\"; else /sbin/sha256 -q \"\$1\"; fi; }
    mkdir -p /usr/local/bin
    [ ! -L /usr/local/bin/keelscaled ] && [ ! -d /usr/local/bin/keelscaled ]
    [ ! -d /usr/local/bin/keel ]
    TMP_BIN=\$(mktemp /usr/local/bin/.keelscaled.XXXXXX)
    cleanup() { [ -z \"\${TMP_BIN:-}\" ] || rm -f \"\$TMP_BIN\"; }
    trap cleanup EXIT
    trap \"exit 129\" HUP
    trap \"exit 130\" INT
    trap \"exit 143\" TERM
    cat > \"\$TMP_BIN\"
    [ \"\$(sha256_f \"\$TMP_BIN\")\" = \"\$want_sha\" ] || { echo \"Remote binary SHA-256 mismatch\" >&2; exit 1; }
    chown 0:0 \"\$TMP_BIN\" 2>/dev/null || true
    chmod 0755 \"\$TMP_BIN\"
    mv -f \"\$TMP_BIN\" /usr/local/bin/keelscaled
    TMP_BIN=\"\"
    rm -f /usr/local/bin/keel
    ln -s keelscaled /usr/local/bin/keel
  ' _ '$WANT_SHA'" < "$ARTIFACT_PATH" || die "Failed to deploy keelscaled binary to '$TARGET_SSH_RAW'"

  ssh_resolved_io "$TARGET_SSH" "${T_SUDO}sh -eu -c '
    init_sha=\"\$1\" init_dst=\"\$2\" init_mode=\"\$3\"
    sha256_f() { if command -v sha256sum >/dev/null 2>&1; then set -- \$(sha256sum \"\$1\"); echo \"\$1\"; else /sbin/sha256 -q \"\$1\"; fi; }
    mkdir -p \"\$(dirname \"\$init_dst\")\"
    [ ! -L \"\$init_dst\" ] && [ ! -d \"\$init_dst\" ]
    TMP_INIT=\$(mktemp \"\$(dirname \"\$init_dst\")/.keelscaled-init.XXXXXX\")
    cleanup() { [ -z \"\${TMP_INIT:-}\" ] || rm -f \"\$TMP_INIT\"; }
    trap cleanup EXIT
    trap \"exit 129\" HUP
    trap \"exit 130\" INT
    trap \"exit 143\" TERM
    cat > \"\$TMP_INIT\"
    [ \"\$(sha256_f \"\$TMP_INIT\")\" = \"\$init_sha\" ] || { echo \"Remote init SHA-256 mismatch\" >&2; exit 1; }
    chown 0:0 \"\$TMP_INIT\" 2>/dev/null || true
    chmod \"\$init_mode\" \"\$TMP_INIT\"
    mv -f \"\$TMP_INIT\" \"\$init_dst\"
    TMP_INIT=\"\"
  ' _ '$INIT_SHA' '$INIT_DST' '$INIT_MODE'" < "$INIT_SRC" || die "Failed to deploy init service to '$TARGET_SSH_RAW'"

  ssh_resolved_io "$TARGET_SSH" "${T_SUDO}sh -eu -c '
    sw_sha=\"\$1\"
    sha256_f() { if command -v sha256sum >/dev/null 2>&1; then set -- \$(sha256sum \"\$1\"); echo \"\$1\"; else /sbin/sha256 -q \"\$1\"; fi; }
    mkdir -p /usr/local/sbin
    [ ! -L /usr/local/sbin/keelscale-switch.sh ] && [ ! -d /usr/local/sbin/keelscale-switch.sh ]
    TMP_SW=\$(mktemp /usr/local/sbin/.keelscale-switch.XXXXXX)
    cleanup() { [ -z \"\${TMP_SW:-}\" ] || rm -f \"\$TMP_SW\"; }
    trap cleanup EXIT
    trap \"exit 129\" HUP
    trap \"exit 130\" INT
    trap \"exit 143\" TERM
    cat > \"\$TMP_SW\"
    [ \"\$(sha256_f \"\$TMP_SW\")\" = \"\$sw_sha\" ] || { echo \"Remote switch script SHA-256 mismatch\" >&2; exit 1; }
    chown 0:0 \"\$TMP_SW\" 2>/dev/null || true
    chmod 0755 \"\$TMP_SW\"
    mv -f \"\$TMP_SW\" /usr/local/sbin/keelscale-switch.sh
    TMP_SW=\"\"
  ' _ '$SW_SHA'" < "$SWITCH_SRC" || die "Failed to deploy keelscale-switch.sh to '$TARGET_SSH_RAW'"

  # shellcheck disable=SC2016
  _bin_activate_script='
    INIT_KIND="$1"
    APPLIED=0
    SKIP_ROLLBACK=0
    TS_WAS_RUNNING=0
    TS_WAS_ENABLED=0
    TS_SVC=""
    TS_EN_SVC=""
    write_marker() {
      RB=/var/run/keelscale-onboard.rollback
      [ ! -L "$RB" ] && [ ! -d "$RB" ] || exit 1
      umask 077
      TMP_RB=$(mktemp /var/run/.keelscale-onboard-rb.XXXXXX) || exit 1
      printf "BRANCH=bin\nINIT_KIND=%s\nTS_WAS_RUNNING=%s\nTS_WAS_ENABLED=%s\nTS_SVC=%s\nTS_EN_SVC=%s\n" "$INIT_KIND" "$TS_WAS_RUNNING" "$TS_WAS_ENABLED" "$TS_SVC" "$TS_EN_SVC" > "$TMP_RB" || exit 1
      chmod 0600 "$TMP_RB" || exit 1
      mv -f "$TMP_RB" "$RB" || exit 1
    }
    rollback_tailscale() {
      [ "$APPLIED" = "1" ] && return 0
      if [ -f /var/run/keelscale-onboard.restore.sh ] && [ ! -L /var/run/keelscale-onboard.restore.sh ]; then
        /bin/sh /var/run/keelscale-onboard.restore.sh || return 1
        return 0
      fi
      if [ "$INIT_KIND" = "systemd" ]; then
        systemctl stop keelscaled.service 2>/dev/null || true
        systemctl disable keelscaled.service 2>/dev/null || true
        if [ "$TS_WAS_ENABLED" = "1" ]; then systemctl enable tailscaled.service 2>/dev/null || true; fi
        if [ "$TS_WAS_RUNNING" = "1" ]; then systemctl start tailscaled.service 2>/dev/null || true; fi
      elif [ "$INIT_KIND" = "freebsd-rc" ]; then
        service keelscaled onestop 2>/dev/null || true
        if command -v sysrc >/dev/null 2>&1; then
          if [ -f /conf/config.xml ] && [ -d /usr/local/etc/rc.syshook.d/start ]; then
            if [ -f /usr/local/etc/rc.conf.d/keelscaled ] && [ ! -L /usr/local/etc/rc.conf.d/keelscaled ]; then
              sysrc -f /usr/local/etc/rc.conf.d/keelscaled keelscaled_enable="NO" >/dev/null 2>&1 || true
            fi
            rm -f /usr/local/etc/rc.syshook.d/start/90-keelscale 2>/dev/null || true
          else
            sysrc keelscaled_enable="NO" >/dev/null 2>&1 || true
          fi
          if [ -f /conf/config.xml ]; then
            if [ "$TS_WAS_ENABLED" = "1" ] && [ -f /usr/local/etc/rc.conf.d/tailscaled ] && [ ! -L /usr/local/etc/rc.conf.d/tailscaled ]; then
              sysrc -f /usr/local/etc/rc.conf.d/tailscaled tailscaled_enable="YES" >/dev/null 2>&1 || true
            fi
          elif [ "$TS_WAS_ENABLED" = "1" ]; then
            sysrc tailscaled_enable="YES" >/dev/null 2>&1 || true
          fi
        fi
        if [ "$TS_WAS_RUNNING" = "1" ]; then
          if [ "$TS_WAS_ENABLED" = "1" ]; then
            /usr/local/etc/rc.d/tailscaled restart 2>/dev/null || true
          else
            /usr/local/etc/rc.d/tailscaled onestart 2>/dev/null || true
          fi
        fi
      else
        rc-service keelscaled stop 2>/dev/null || true
        rc-update del keelscaled default 2>/dev/null || true
        if [ "$TS_WAS_ENABLED" = "1" ] && [ -n "$TS_EN_SVC" ]; then
          rc-update add "$TS_EN_SVC" default 2>/dev/null || true
        fi
        if [ "$TS_WAS_RUNNING" = "1" ] && [ -n "$TS_SVC" ]; then
          rc-service "$TS_SVC" start 2>/dev/null || true
        fi
      fi
    }
    cleanup() {
      rc=$?
      if [ "$rc" -ne 0 ] && [ "$SKIP_ROLLBACK" != "1" ]; then rollback_tailscale || true; fi
    }
    trap cleanup EXIT
    trap "exit 129" HUP
    trap "exit 130" INT
    trap "exit 143" TERM
    if [ ! -f /var/run/keelscale-onboard.rollback ] || [ -L /var/run/keelscale-onboard.rollback ]; then
      echo "missing onboard rollback marker" >&2
      exit 1
    fi
    if /usr/local/bin/keel status --json 2>/dev/null | grep -Eq "backend_state[^A-Za-z0-9_]*:[^A-Za-z0-9_]*Running"; then
      SKIP_ROLLBACK=1
      echo "keelscaled already Running; refusing activation/restart" >&2
      exit 42
    fi
    if [ "$1" = "systemd" ]; then
      if systemctl is-active --quiet tailscaled.service 2>/dev/null; then TS_WAS_RUNNING=1; fi
      if systemctl is-enabled --quiet tailscaled.service 2>/dev/null; then TS_WAS_ENABLED=1; fi
      write_marker
      systemctl stop tailscaled.service 2>/dev/null || true
      systemctl disable tailscaled.service 2>/dev/null || true
      j=0
      while :; do
        _ts=0
        for _p in $(pidof tailscaled 2>/dev/null || true); do
          _uid=""
          if [ ! -r "/proc/$_p/status" ]; then
            [ -d "/proc/$_p" ] && _uid="0" || true
            [ -n "$_uid" ] || continue
          else
            while read -r _k _v _rest; do
              if [ "$_k" = "Uid:" ]; then
                _uid="$_v"
                break
              fi
            done < "/proc/$_p/status" 2>/dev/null || true
            if [ -z "$_uid" ]; then
              [ -d "/proc/$_p" ] && _uid="0" || true
              [ -n "$_uid" ] || continue
            fi
          fi
          if [ "$_uid" = "0" ]; then
            _ts=1
            break
          fi
        done
        [ "$_ts" = "1" ] || break
        [ "$j" -lt 12 ] || { echo "Timed out waiting for legacy tailscaled to exit" >&2; exit 1; }
        j=$((j + 1))
        sleep 1
      done
      systemctl daemon-reload || exit 1
      systemctl enable keelscaled.service || exit 1
      systemctl restart keelscaled.service || exit 1
    elif [ "$1" = "freebsd-rc" ]; then
      if pgrep -u 0 -x tailscaled >/dev/null 2>&1; then TS_WAS_RUNNING=1; fi
      if command -v sysrc >/dev/null 2>&1; then
        if [ ! -f /conf/config.xml ]; then
          if [ "$(sysrc -n tailscaled_enable 2>/dev/null || true)" = "YES" ]; then TS_WAS_ENABLED=1; fi
        elif [ -f /usr/local/etc/rc.conf.d/tailscaled ] && [ ! -L /usr/local/etc/rc.conf.d/tailscaled ]; then
          if [ "$(sysrc -f /usr/local/etc/rc.conf.d/tailscaled -n tailscaled_enable 2>/dev/null || true)" = "YES" ]; then TS_WAS_ENABLED=1; fi
        fi
      fi
      write_marker
      service tailscaled onestop 2>/dev/null || true
      if command -v sysrc >/dev/null 2>&1; then
        if [ ! -f /conf/config.xml ]; then
          sysrc tailscaled_enable="NO" >/dev/null 2>&1 || true
        elif [ -f /usr/local/etc/rc.conf.d/tailscaled ] && [ ! -L /usr/local/etc/rc.conf.d/tailscaled ]; then
          sysrc -f /usr/local/etc/rc.conf.d/tailscaled tailscaled_enable="NO" >/dev/null 2>&1 || true
        fi
      fi
      j=0
      while pgrep -u 0 -x tailscaled >/dev/null 2>&1; do
        [ "$j" -lt 12 ] || { echo "Timed out waiting for legacy tailscaled to exit" >&2; exit 1; }
        j=$((j + 1))
        sleep 1
      done
      if [ -f /conf/config.xml ] && [ -d /usr/local/etc/rc.syshook.d/start ]; then
        mkdir -p /usr/local/etc/rc.conf.d
        [ ! -L /usr/local/etc/rc.conf.d/keelscaled ] && [ ! -d /usr/local/etc/rc.conf.d/keelscaled ]
        sysrc -f /usr/local/etc/rc.conf.d/keelscaled keelscaled_enable="YES" >/dev/null
        HOOK_DST=/usr/local/etc/rc.syshook.d/start/90-keelscale
        [ ! -L "$HOOK_DST" ] && [ ! -d "$HOOK_DST" ]
        TMP_HOOK=$(mktemp /usr/local/etc/rc.syshook.d/start/.90-keelscale.XXXXXX)
        printf "#!/bin/sh\n/usr/local/etc/rc.d/keelscaled start\n" > "$TMP_HOOK"
        chmod 0755 "$TMP_HOOK"
        mv -f "$TMP_HOOK" "$HOOK_DST"
      else
        sysrc keelscaled_enable="YES" >/dev/null
      fi
      /usr/local/etc/rc.d/keelscaled restart || /usr/local/etc/rc.d/keelscaled start || exit 1
    else
      for ts_svc in tailscale tailscaled; do
        if [ -x "/etc/init.d/$ts_svc" ]; then
          if rc-service "$ts_svc" status >/dev/null 2>&1; then
            TS_WAS_RUNNING=1
            TS_SVC="$ts_svc"
          fi
          if rc-update show default 2>/dev/null | grep -Eq "(^|[[:space:]])${ts_svc}([[:space:]]|\$)"; then
            TS_WAS_ENABLED=1
            [ -n "$TS_EN_SVC" ] || TS_EN_SVC="$ts_svc"
          fi
        fi
      done
      write_marker
      for ts_svc in tailscale tailscaled; do
        if [ -x "/etc/init.d/$ts_svc" ]; then
          rc-service "$ts_svc" stop 2>/dev/null || true
          rc-update del "$ts_svc" default 2>/dev/null || true
        fi
      done
      j=0
      while :; do
        _ts=0
        for _p in $(pidof tailscaled 2>/dev/null || true); do
          _uid=""
          if [ ! -r "/proc/$_p/status" ]; then
            [ -d "/proc/$_p" ] && _uid="0" || true
            [ -n "$_uid" ] || continue
          else
            while read -r _k _v _rest; do
              if [ "$_k" = "Uid:" ]; then
                _uid="$_v"
                break
              fi
            done < "/proc/$_p/status" 2>/dev/null || true
            if [ -z "$_uid" ]; then
              [ -d "/proc/$_p" ] && _uid="0" || true
              [ -n "$_uid" ] || continue
            fi
          fi
          if [ "$_uid" = "0" ]; then
            _ts=1
            break
          fi
        done
        [ "$_ts" = "1" ] || break
        [ "$j" -lt 12 ] || { echo "Timed out waiting for legacy tailscaled to exit" >&2; exit 1; }
        j=$((j + 1))
        sleep 1
      done
      rc-update add keelscaled default >/dev/null 2>&1 || exit 1
      rc-update show default 2>/dev/null | grep -qw keelscaled || exit 1
      rc-service keelscaled restart || rc-service keelscaled start || exit 1
    fi
    APPLIED=1
  '
  ssh_stdin_script "$TARGET_SSH" "$T_SUDO" "$_bin_activate_script" "$R_INIT" \
    || die "Failed to activate keelscaled service on '$TARGET_SSH_RAW'"
fi

log "Registering node '$NODE_NAME' against $LOGIN_SERVER (KEEL_AUTHKEY delivered over stdin)..."
keel_up_rc=0
_kup_eof="#__KEEL_ONBOARD_EOF_$$__"
(
  trap - PIPE
  printf '%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n' \
    "$KEY" "$LOGIN_SERVER" "$NODE_NAME" "$ADV_TAGS" \
    "$ACCEPT_ROUTES" "$ACCEPT_DNS" "$ADV_ROUTES" \
    "$SNAT_ROUTES" "$ADV_EXIT" "$PREF_DERP" "$FORCE_REAUTH" \
    "$_kup_eof"
) | ssh_resolved_io "$TARGET_SSH" "${T_SUDO}sh -eu -c '
  eof_tag=\"\$1\"
  IFS= read -r KEEL_AUTHKEY || exit 255
  IFS= read -r login_server || exit 255
  IFS= read -r node_name || exit 255
  IFS= read -r adv_tags || exit 255
  IFS= read -r accept_routes || exit 255
  IFS= read -r accept_dns || exit 255
  IFS= read -r adv_routes || exit 255
  IFS= read -r snat_routes || exit 255
  IFS= read -r adv_exit || exit 255
  IFS= read -r pref_derp || exit 255
  IFS= read -r force_reauth || exit 255
  IFS= read -r got_eof || exit 255
  exec </dev/null
  [ \"\$got_eof\" = \"\$eof_tag\" ] || exit 255
  if [ -z \"\$KEEL_AUTHKEY\" ]; then
    echo \"Missing KEEL_AUTHKEY on stdin\" >&2
    exit 1
  fi
  export KEEL_AUTHKEY
  i=0
  while [ ! -S /var/run/keelscale/keelscaled.sock ]; do
    [ \"\$i\" -lt 20 ] || { echo \"Timed out waiting for /var/run/keelscale/keelscaled.sock\" >&2; exit 1; }
    i=\$((i + 1))
    sleep 1
  done
  set -- /usr/local/bin/keel up \
    --login-server \"\$login_server\" \
    --hostname \"\$node_name\" \
    --accept-routes=\"\$accept_routes\" \
    --accept-dns=\"\$accept_dns\"
  [ -z \"\$adv_tags\" ] || set -- \"\$@\" --advertise-tags \"\$adv_tags\"
  [ -z \"\$adv_routes\" ] || set -- \"\$@\" --advertise-routes \"\$adv_routes\"
  [ -z \"\$snat_routes\" ] || set -- \"\$@\" --snat-subnet-routes=\"\$snat_routes\"
  [ -z \"\$adv_exit\" ] || set -- \"\$@\" --advertise-exit-node=\"\$adv_exit\"
  [ -z \"\$pref_derp\" ] || set -- \"\$@\" --preferred-derp \"\$pref_derp\"
  [ \"\$force_reauth\" != \"1\" ] || set -- \"\$@\" --force-reauth
  exec \"\$@\"
' _ '$_kup_eof'" \
  || keel_up_rc=$?
if [ "$keel_up_rc" -ne 0 ]; then
  warn "keel up failed on '$TARGET_SSH_RAW'; rolling back activation..."
  if rollback_activation_remote; then
    warn "activation rollback completed on '$TARGET_SSH_RAW'"
  else
    warn "activation rollback FAILED on '$TARGET_SSH_RAW'; manual recovery required"
  fi
  ONBOARD_ROLLBACK_ARMED=0
  die "keel up failed on '$TARGET_SSH_RAW'"
fi
ssh_resolved_n "$TARGET_SSH" "${T_SUDO}sh -eu -c 'rm -f /var/run/keelscale-onboard.apk /var/run/keelscale-onboard.rollback /var/run/keelscale-onboard.restore.sh; BK=/var/run/keelscale-onboard.backup; if [ -d \"\$BK\" ] && [ ! -L \"\$BK\" ]; then rm -rf \"\$BK\"; fi'" \
  || warn "failed to remove onboard rollback state on '$TARGET_SSH_RAW'"
ONBOARD_ROLLBACK_ARMED=0
KEY=""

ONBOARD_DEGRADED=0
if [ "$SKIP_DERP_SYNC" = "0" ]; then
  if [ "${CTRL_MODE:-keel}" = "headscale" ] && [ "$AUTH_KEY_ENV" = "0" ]; then
    warn "Control host '$CONTROL_HOST' is running upstream Headscale; pass --skip-derp-sync or sync DERP allowlists separately"
    ONBOARD_DEGRADED=1
  elif [ "${FLEET_CONFIGURED:-0}" = "1" ] && [ -n "${FLEET_DERP_RELAYS:-}" ]; then
    log "Syncing private DERP authorized_keys via scripts/sync-derp-keys.sh..."
    _from_in_fleet=0
    if [ -n "$CONTROL_HOST" ]; then
      for _fch in \
        "${KEEL_HA_PRIMARY_HOST:-${HS_PRIMARY_HOST:-}}" \
        "${KEEL_HA_STANDBY_CN_HOST:-${HS_STANDBY_CN_HOST:-}}" \
        "${KEEL_HA_STANDBY_INTL_HOST:-${HS_STANDBY_INTL_HOST:-}}"; do
        if [ -n "$_fch" ] && [ "$CONTROL_HOST" = "$_fch" ]; then
          _from_in_fleet=1
          break
        fi
      done
    fi
    if [ "$CONTROL_HOST_EXPLICIT" = "1" ]; then
      if [ "$_from_in_fleet" = "1" ]; then
        if ! KEEL_FLEET_ENV="$FLEET_ENV" "$REPO_ROOT/scripts/sync-derp-keys.sh" --from "$CONTROL_HOST"; then
          warn "scripts/sync-derp-keys.sh returned non-zero"
          ONBOARD_DEGRADED=1
        fi
      else
        warn "Explicit --control-host '$CONTROL_HOST' is not in ${FLEET_ENV}; run ./scripts/sync-derp-keys.sh manually or pass --skip-derp-sync"
        ONBOARD_DEGRADED=1
      fi
    elif [ "${CTRL_HA_ROLE:-}" = "legacy" ] && [ "$_from_in_fleet" = "1" ]; then
      if ! KEEL_FLEET_ENV="$FLEET_ENV" "$REPO_ROOT/scripts/sync-derp-keys.sh" --from "$CONTROL_HOST"; then
        warn "scripts/sync-derp-keys.sh returned non-zero"
        ONBOARD_DEGRADED=1
      fi
    else
      if ! KEEL_FLEET_ENV="$FLEET_ENV" "$REPO_ROOT/scripts/sync-derp-keys.sh"; then
        warn "scripts/sync-derp-keys.sh returned non-zero"
        ONBOARD_DEGRADED=1
      fi
    fi
  elif [ "${FLEET_CONFIGURED:-0}" = "1" ]; then
    log "FLEET_DERP_RELAYS is empty; skipping private DERP allowlist sync"
  else
    warn "No fleet.env configured; run ./scripts/sync-derp-keys.sh (or pass --skip-derp-sync) to propagate DERP allowlists"
    ONBOARD_DEGRADED=1
  fi
fi

log "Verifying target '$TARGET_SSH_RAW'..."
if ! ssh_resolved_n "$TARGET_SSH" "${T_SUDO}sh -eu -c '/usr/local/bin/keel version && /usr/local/bin/keel netcheck && /usr/local/bin/keel status'"; then
  warn "Post-onboard verification returned non-zero"
  ONBOARD_DEGRADED=1
fi
if [ "$ONBOARD_DEGRADED" != "0" ]; then
  die "Onboarded '$NODE_NAME' ($TARGET_SSH_RAW) but one or more post-onboard sync/verification steps failed"
fi

log "Onboarded '$NODE_NAME' ($TARGET_SSH_RAW)."
log "Next: add '$TARGET_SSH_RAW' to FLEET_VPS_NODES (or FLEET_ROUTER_NODES) + its arch list in ${FLEET_ENV}, and increment FLEET_MIN_NODES_ONLINE."
