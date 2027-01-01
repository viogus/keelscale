#!/bin/sh
# Automatic 3-node quorum HA supervisor for keel-control.
#
# Every node runs this supervisor.  A node becomes leader only after winning a
# majority vote in a new term; leaders renew their lease with a majority of the
# cluster and self-fence keel-control if quorum is lost.  Only the leader starts
# keel-control, keeps the Cloudflare A record pointed at itself, and replicates
# the manifest, Noise key, and control state to the standby nodes.
#
# Usage:
#   keel-control-ha.sh [--node NODE] [--env FILE] status
#   keel-control-ha.sh [--node NODE] [--env FILE] tick
#   keel-control-ha.sh [--node NODE] [--env FILE] daemon
#
# Configuration is loaded from:
#   1. KEEL_HA_ENV_FILE (or /etc/keelscale/ha.env, /usr/local/etc/keelscale/ha.env)
#   2. KEEL_FLEET_ENV (or private/fleet.env, scripts/fleet.env)
#      KEEL_HA_* variables override the HS_* control-plane variables.
set -eu
umask 077

REPO_ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
CLI_NODE=""
CLI_ENV=""
COMMAND=""
HEALTH_DEADLINE_EPOCH=0

log()  { printf '[keel-control-ha] %s\n' "$*"; }
warn() { printf '[keel-control-ha] WARN: %s\n' "$*" >&2; }
die()  { printf '[keel-control-ha] ERROR: %s\n' "$*" >&2; exit 1; }

with_timeout() {
  _wt_secs="$1"
  shift
  if command -v timeout >/dev/null 2>&1; then
    timeout "$_wt_secs" "$@"
    return $?
  fi
  if command -v gtimeout >/dev/null 2>&1; then
    gtimeout "$_wt_secs" "$@"
    return $?
  fi
  # Background jobs in a non-interactive POSIX shell get stdin from /dev/null.
  # Preserve caller stdin through a private temporary file instead of a fixed
  # descriptor: fixed descriptors can collide with a caller's fd and closing
  # stdin before a background read makes pipelines fail in fallback mode.
  _wt_tmp=""
  if [ -t 0 ]; then
    "$@" < /dev/null &
  else
    _wt_tmp=$(mktemp "${TMPDIR:-/tmp}/keel-ha-stdin.XXXXXX") || return 1
    _HA_WT_TMP="$_wt_tmp"
    cat > "$_wt_tmp" &
    _wt_cat_pid=$!
    _wt_cat_elapsed=0
    while kill -0 "$_wt_cat_pid" 2>/dev/null; do
      if [ "$_wt_cat_elapsed" -ge "$_wt_secs" ]; then
        kill -TERM "$_wt_cat_pid" 2>/dev/null || true
        sleep 0.2 2>/dev/null || sleep 1
        kill -KILL "$_wt_cat_pid" 2>/dev/null || true
        wait "$_wt_cat_pid" 2>/dev/null || true
        rm -f "$_wt_tmp" 2>/dev/null || true
        _HA_WT_TMP=""
        return 124
      fi
      sleep 1
      _wt_cat_elapsed=$((_wt_cat_elapsed + 1))
    done
    if ! wait "$_wt_cat_pid"; then
      rm -f "$_wt_tmp" 2>/dev/null || true
      _HA_WT_TMP=""
      return 1
    fi
    "$@" < "$_wt_tmp" &
  fi
  _wt_pid=$!
  _wt_elapsed=0
  while kill -0 "$_wt_pid" 2>/dev/null; do
    if [ "$_wt_elapsed" -ge "$_wt_secs" ]; then
      kill -TERM "$_wt_pid" 2>/dev/null || true
      sleep 1
      kill -KILL "$_wt_pid" 2>/dev/null || true
      wait "$_wt_pid" 2>/dev/null || true
      [ -n "$_wt_tmp" ] && rm -f "$_wt_tmp" 2>/dev/null || true
      _HA_WT_TMP=""
      return 124
    fi
    sleep 1
    _wt_elapsed=$((_wt_elapsed + 1))
  done
  wait "$_wt_pid"
  _wt_rc=$?
  [ -n "$_wt_tmp" ] && rm -f "$_wt_tmp" 2>/dev/null || true
  _HA_WT_TMP=""
  return "$_wt_rc"
}

usage() {
cat <<EOF
Usage:
$0 [--node NODE] [--env FILE] status
$0 [--node NODE] [--env FILE] tick
$0 [--node NODE] [--env FILE] daemon
$0 [--node NODE] [--env FILE] fence-local
$0 [--node NODE] [--env FILE] assert-leader
$0 [--node NODE] [--env FILE] assert-leader-state
$0 [--node NODE] [--env FILE] preauth-create [ARGS...]
EOF
  exit "${1:-2}"
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --node|-n)
      [ "$#" -ge 2 ] || die "missing value for $1"
      CLI_NODE="$2"
      shift 2
      ;;
    --env|-e)
      [ "$#" -ge 2 ] || die "missing value for $1"
      CLI_ENV="$2"
      shift 2
      ;;
    --help|-h)
      usage 0
      ;;
    --)
      shift
      break
      ;;
    *)
      if [ -z "$COMMAND" ]; then
        COMMAND="$1"
        shift
        break
      fi
      die "unexpected argument: $1"
      ;;
  esac
done
[ -n "$COMMAND" ] || usage 2

if [ -n "$CLI_ENV" ]; then
  KEEL_HA_ENV_FILE="$CLI_ENV"
fi

file_mode_is_private() {
  _f="$1"
  _mode=$(ls -ld "$_f" 2>/dev/null | awk '{print $1}' || true)
  case "$_mode" in
    -[r-][w-][x-]------|-[r-][w-][x-]------.|-[r-][w-][x-]------@) return 0 ;;
    *) return 1 ;;
  esac
}

file_uid() {
  stat -c '%u' "$1" 2>/dev/null || stat -f '%u' "$1" 2>/dev/null || true
}

file_uid_deref() {
  stat -Lc '%u' "$1" 2>/dev/null || stat -Lf '%u' "$1" 2>/dev/null || true
}

dir_is_not_group_world_writable() {
  _dm=$(ls -ld "$1" 2>/dev/null | awk '{print $1}' || true)
  case "$_dm" in
    ""|?????w*|????????w*|*+*) return 1 ;;
    d*) return 0 ;;
    *) return 1 ;;
  esac
}

check_ancestor_dir_entry() {
  _cae="$1"
  _cmy="$2"
  if [ -L "$_cae" ]; then
    _cluid=$(file_uid "$_cae")
    [ "$_cluid" = "0" ] || [ "$_cluid" = "$_cmy" ] || return 1
  fi
  _cauid=$(file_uid_deref "$_cae")
  [ "$_cauid" = "0" ] || [ "$_cauid" = "$_cmy" ] || return 1
  _camode=$(ls -ldL "$_cae" 2>/dev/null | awk '{print $1}' || true)
  case "$_camode" in
    ""|*+*) return 1 ;;
    d????w*|d???????w*)
      case "$_camode" in
        d????????[tT]*) [ "$_cauid" = "0" ] || return 1 ;;
        *) return 1 ;;
      esac
      ;;
    d*) ;;
    *) return 1 ;;
  esac
  return 0
}

walk_namei_dir_ancestors() {
  _wn_in="$1"
  _wn_uid="$2"
  case "$_wn_in" in
    /*) ;;
    *) return 1 ;;
  esac
  check_ancestor_dir_entry "/" "$_wn_uid" || return 1
  _wn_cur="/"
  _wn_rem="${_wn_in#/}"
  _wn_hops=0
  while [ -n "$_wn_rem" ]; do
    case "$_wn_rem" in
      */*) _wn_seg="${_wn_rem%%/*}"; _wn_rem="${_wn_rem#*/}" ;;
      *)   _wn_seg="$_wn_rem"; _wn_rem="" ;;
    esac
    case "$_wn_seg" in
      ""|".") continue ;;
      "..")
        _wn_cur=$(dirname "$_wn_cur")
        continue
        ;;
    esac
    if [ "$_wn_cur" = "/" ]; then
      _wn_next="/$_wn_seg"
    else
      _wn_next="$_wn_cur/$_wn_seg"
    fi
    check_ancestor_dir_entry "$_wn_next" "$_wn_uid" || return 1
    if [ -L "$_wn_next" ]; then
      _wn_hops=$((_wn_hops + 1))
      [ "$_wn_hops" -le 40 ] || return 1
      _wn_rl=$(readlink "$_wn_next" 2>/dev/null || true)
      [ -n "$_wn_rl" ] || return 1
      case "$_wn_rl" in
        /*)
          _wn_cur="/"
          _wn_rem="${_wn_rl#/}${_wn_rem:+/$_wn_rem}"
          ;;
        *)
          _wn_rem="${_wn_rl}${_wn_rem:+/$_wn_rem}"
          ;;
      esac
    else
      _wn_cur="$_wn_next"
    fi
  done
  return 0
}

check_safe_path_and_ancestors() {
  _sp="$1"
  _my_uid=$(id -u)
  [ -n "$_my_uid" ] || return 1
  case "/$_sp/" in
    */../*) return 1 ;;
  esac
  _sdir=$(dirname "$_sp")
  [ -d "$_sdir" ] && [ ! -L "$_sdir" ] || return 1
  [ "$(file_uid "$_sdir")" = "$_my_uid" ] || return 1
  dir_is_not_group_world_writable "$_sdir" || return 1
  # Kernel-style left-to-right namei resolution from `/` inspects EVERY traversed directory
  # and EVERY interior/chained symlink target component before descending or following links!
  case "$_sdir" in
    /*)
      walk_namei_dir_ancestors "$_sdir" "$_my_uid" || return 1
      ;;
    *)
      _cwd_p=$(pwd -P) || return 1
      _cwd_l=$(pwd) || return 1
      walk_namei_dir_ancestors "$_cwd_p/$_sdir" "$_my_uid" || return 1
      if [ "$_cwd_l" != "$_cwd_p" ]; then
        walk_namei_dir_ancestors "$_cwd_l/$_sdir" "$_my_uid" || return 1
      fi
      ;;
  esac
  return 0
}

file_is_trusted_private() {
  _tf="$1"
  [ -f "$_tf" ] && [ ! -L "$_tf" ] && [ -r "$_tf" ] || return 1
  [ "$(file_uid "$_tf")" = "$(id -u)" ] || return 1
  check_safe_path_and_ancestors "$_tf" || return 1
  file_mode_is_private "$_tf"
}

file_is_trusted_known_hosts() {
  _kh="$1"
  [ -f "$_kh" ] && [ ! -L "$_kh" ] && [ -r "$_kh" ] || return 1
  [ "$(file_uid "$_kh")" = "$(id -u)" ] || return 1
  check_safe_path_and_ancestors "$_kh" || return 1
  _km=$(ls -ld "$_kh" 2>/dev/null | awk '{print $1}' || true)
  case "$_km" in
    ""|?????w*|????????w*|*+*) return 1 ;;
    -*) return 0 ;;
    *) return 1 ;;
  esac
}

_LOADED_HA_ENV_PATH=""

validate_and_source_ha_env() {
  _vhp="$1"
  [ -f "$_vhp" ] && [ ! -L "$_vhp" ] || die "HA env file is not a regular non-symlink file: $_vhp"
  [ -r "$_vhp" ] || die "HA env file is not readable: $_vhp"
  [ "$(file_uid "$_vhp")" = "$(id -u)" ] || die "HA env file '$_vhp' is not owned by uid $(id -u)"
  check_safe_path_and_ancestors "$_vhp" || die "HA env file '$_vhp' has unsafe path or group/world-writable/ACL directory"
  file_mode_is_private "$_vhp" || die "HA env file '$_vhp' has permissive mode; run: chmod 0600 '$_vhp'"
  # shellcheck disable=SC1090
  . "$_vhp"
}

load_ha_env_file() {
  _hp=""
  if [ -n "${KEEL_HA_ENV_FILE:-}" ]; then
    _hp="$KEEL_HA_ENV_FILE"
  else
    for _hec in /etc/keelscale/ha.env /usr/local/etc/keelscale/ha.env; do
      [ ! -L "$_hec" ] || die "HA env file must not be a symlink: $_hec"
      if [ -e "$_hec" ]; then
        [ -f "$_hec" ] || die "HA env file is not a regular file: $_hec"
        [ -n "$_hp" ] || _hp="$_hec"
      fi
    done
    [ -n "$_hp" ] || return 0
  fi
  validate_and_source_ha_env "$_hp"
  _LOADED_HA_ENV_PATH="$_hp"
}

load_ha_env_file

FLEET_ENV_EXPLICIT=0
if [ -n "${KEEL_FLEET_ENV:-}" ]; then
  FLEET_ENV="$KEEL_FLEET_ENV"
  FLEET_ENV_EXPLICIT=1
elif [ -e /etc/keelscale/fleet.env ] || [ -L /etc/keelscale/fleet.env ]; then
  FLEET_ENV="/etc/keelscale/fleet.env"
elif [ -e /usr/local/etc/keelscale/fleet.env ] || [ -L /usr/local/etc/keelscale/fleet.env ]; then
  FLEET_ENV="/usr/local/etc/keelscale/fleet.env"
elif [ -e "$REPO_ROOT/private/fleet.env" ] || [ -L "$REPO_ROOT/private/fleet.env" ]; then
  FLEET_ENV="$REPO_ROOT/private/fleet.env"
elif [ -e "$REPO_ROOT/scripts/fleet.env" ] || [ -L "$REPO_ROOT/scripts/fleet.env" ]; then
  FLEET_ENV="$REPO_ROOT/scripts/fleet.env"
else
  FLEET_ENV="$REPO_ROOT/private/fleet.env"
fi

DOMAIN=""
ZONE_NAME=""
PRIMARY_HOST=""
PRIMARY_IP=""
STANDBY_CN_HOST=""
STANDBY_CN_IP=""
STANDBY_INTL_HOST=""
STANDBY_INTL_IP=""
CLUSTER_HOSTS=""
NODE=""
SELF_IP=""
SSH_OPTS="-o ConnectTimeout=4 -o ServerAliveInterval=2 -o ServerAliveCountMax=2 -o BatchMode=yes -o ControlMaster=no -o ControlPath=none -o StrictHostKeyChecking=accept-new"

_PROTECTHOME_FLEET_HIDDEN=0
_PROTECTHOME_KH_HIDDEN=0

load_fleet_env() {
  _fe="$FLEET_ENV"
  case "$_fe" in
    */*) ;;
    *) _fe="./$_fe" ;;
  esac
  if [ "$COMMAND" = "assert-leader-state" ] && [ ! -e "$_fe" ] && [ ! -L "$_fe" ]; then
    case "$_fe" in
      /root/*|/home/*) _PROTECTHOME_FLEET_HIDDEN=1 ;;
    esac
  fi
  if [ "$_PROTECTHOME_FLEET_HIDDEN" != "1" ] && { [ "$FLEET_ENV_EXPLICIT" = "1" ] || [ -e "$_fe" ] || [ -L "$_fe" ]; }; then
    [ -f "$_fe" ] && [ ! -L "$_fe" ] || die "Fleet inventory is not a regular non-symlink file: $FLEET_ENV"
    [ -r "$_fe" ] || die "Fleet inventory is not readable: $FLEET_ENV"
    [ "$(file_uid "$_fe")" = "$(id -u)" ] || die "Fleet inventory '$FLEET_ENV' is not owned by uid $(id -u)"
    check_safe_path_and_ancestors "$_fe" || die "Fleet inventory '$FLEET_ENV' has unsafe path or group/world-writable/ACL directory"
    file_mode_is_private "$_fe" || die "Fleet inventory '$FLEET_ENV' has permissive mode; run: chmod 0600 '$FLEET_ENV'"
    # shellcheck disable=SC1090
    . "$_fe"
    if [ -n "${_LOADED_HA_ENV_PATH:-}" ]; then
      validate_and_source_ha_env "$_LOADED_HA_ENV_PATH"
    fi
  fi
  DOMAIN="${KEEL_HA_DOMAIN:-${HS_DOMAIN:-}}"
  ZONE_NAME="${KEEL_HA_ZONE_NAME:-${HS_ZONE_NAME:-}}"
  PRIMARY_HOST="${KEEL_HA_PRIMARY_HOST:-${HS_PRIMARY_HOST:-}}"
  PRIMARY_IP="${KEEL_HA_PRIMARY_IP:-${HS_PRIMARY_IP:-}}"
  STANDBY_CN_HOST="${KEEL_HA_STANDBY_CN_HOST:-${HS_STANDBY_CN_HOST:-}}"
  STANDBY_CN_IP="${KEEL_HA_STANDBY_CN_IP:-${HS_STANDBY_CN_IP:-}}"
  STANDBY_INTL_HOST="${KEEL_HA_STANDBY_INTL_HOST:-${HS_STANDBY_INTL_HOST:-}}"
  STANDBY_INTL_IP="${KEEL_HA_STANDBY_INTL_IP:-${HS_STANDBY_INTL_IP:-}}"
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
    if [ "$COMMAND" = "assert-leader-state" ] && [ ! -e "$FLEET_SSH_KNOWN_HOSTS" ] && [ ! -L "$FLEET_SSH_KNOWN_HOSTS" ]; then
      case "$FLEET_SSH_KNOWN_HOSTS" in
        /root/*|/home/*) _PROTECTHOME_KH_HIDDEN=1 ;;
      esac
    fi
    if [ "$_PROTECTHOME_KH_HIDDEN" != "1" ]; then
      file_is_trusted_known_hosts "$FLEET_SSH_KNOWN_HOSTS" || die "FLEET_SSH_KNOWN_HOSTS must be a regular non-symlink file owned by uid $(id -u) in a non-group/world-writable directory: $FLEET_SSH_KNOWN_HOSTS"
      SSH_OPTS="-o ConnectTimeout=4 -o ServerAliveInterval=2 -o ServerAliveCountMax=2 -o BatchMode=yes -o ControlMaster=no -o ControlPath=none -o StrictHostKeyChecking=yes -o UserKnownHostsFile=$FLEET_SSH_KNOWN_HOSTS"
    fi
  fi
}

load_fleet_env

validate_clean_abs_path() {
  _cp="$1"
  case "$_cp" in
    /*) ;;
    *) die "Expected an absolute path: $_cp" ;;
  esac
  case "$_cp" in
    */../*|*/..|*/./*|*//*|*[!A-Za-z0-9._/-]*) die "Unsafe path: $_cp" ;;
  esac
  case "$_cp" in
    /*/*) ;;
    *) die "Refusing top-level absolute path: $_cp" ;;
  esac
}

in_word_list() {
  _want="$1"
  _had_glob=0
  case "$-" in *f*) _had_glob=1 ;; esac
  set -f
  for _item in $2; do
    if [ "$_item" = "$_want" ]; then
      [ "$_had_glob" = "1" ] || set +f
      return 0
    fi
  done
  [ "$_had_glob" = "1" ] || set +f
  return 1
}

control_ip_for() {
  case "$1" in
    "$PRIMARY_HOST") printf '%s\n' "$PRIMARY_IP" ;;
    "$STANDBY_CN_HOST") printf '%s\n' "$STANDBY_CN_IP" ;;
    "$STANDBY_INTL_HOST") printf '%s\n' "$STANDBY_INTL_IP" ;;
    *) return 1 ;;
  esac
}

normalize_ip() {
  _ni_ip=$(printf '%s' "$1" | tr 'ABCDEF' 'abcdef')
  _ni_ip="${_ni_ip%%%*}"
  case "$_ni_ip" in "::ffff:"*) _ni_ip="${_ni_ip#::ffff:}" ;; esac
  case "$_ni_ip" in
    *:*) ;;
    *) printf '%s\n' "$_ni_ip"; return 0 ;;
  esac
  printf '%s\n' "$_ni_ip" | awk '{
    ip=$0
    n=split(ip, p, "::")
    if (n==1) {
      ng=split(ip, g, ":")
      if (ng!=8) { print ip; exit }
      for (i=1;i<=8;i++) out[i]=g[i]
    } else if (n==2) {
      nl=0; if (p[1]!="") nl=split(p[1], l, ":")
      nr=0; if (p[2]!="") nr=split(p[2], r, ":")
      if (nl+nr>7) { print ip; exit }
      for (i=1;i<=nl;i++) out[i]=l[i]
      for (i=nl+1;i<=8-nr;i++) out[i]="0"
      for (i=1;i<=nr;i++) out[8-nr+i]=r[i]
    } else { print ip; exit }
    s=""
    for (i=1;i<=8;i++) {
      h=out[i]; sub(/^0+/, "", h); if (h=="") h="0"
      s = s (i>1?":":"") h
    }
    print s
  }'
}

caller_source_ok() {
  _cso_caller="$1"
  # Offline tests exercise peer commands through the explicit SSH hook.
  [ -n "${KEEL_HA_SSH_HOOK:-}" ] && return 0
  # Explicit opt-out for NAT/bastion/multi-homed control links. Default stays
  # fail-closed: the SSH TCP source must match the claimed node's control IP.
  [ "${KEEL_HA_ALLOW_SSH_SOURCE_MISMATCH:-0}" = "1" ] && return 0
  _cso_conn="${SSH_CONNECTION:-${KEEL_HA_SSH_CONNECTION:-}}"
  [ -n "$_cso_conn" ] || return 1
  _cso_expected=$(control_ip_for "$_cso_caller" 2>/dev/null || true)
  [ -n "$_cso_expected" ] || return 1
  _cso_src=$(normalize_ip "${_cso_conn%% *}")
  _cso_expected=$(normalize_ip "$_cso_expected")
  [ "$_cso_src" = "$_cso_expected" ]
}

probe_field() {
  printf '%s\n' "$1" | awk -v k="$2" '{ for (i = 1; i <= NF; i++) { split($i, a, "="); if (a[1] == k) { print a[2]; exit } } }'
}

parse_reply_term() {
  case "$1" in
    *"term="*)
      _prt="${1##*term=}"
      _prt="${_prt%% *}"
      case "$_prt" in ""|*[!0-9]*) return 1 ;; esac
      [ "${#_prt}" -le 18 ] || return 1
      printf '%s\n' "$_prt"
      return 0
      ;;
  esac
  return 1
}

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
      -p) _vs_want="port" ;;
      -l) _vs_want="user" ;;
      -4|-6) ;;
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

require_cluster_env() {
  [ "${FLEET_CONFIGURED:-0}" = "1" ] || die "Fleet inventory not configured (${FLEET_ENV}); set KEEL_FLEET_ENV or copy scripts/fleet.env.example"
  [ -n "$DOMAIN" ] && [ -n "$ZONE_NAME" ] && [ -n "$PRIMARY_HOST" ] && [ -n "$PRIMARY_IP" ] \
    && [ -n "$STANDBY_CN_HOST" ] && [ -n "$STANDBY_CN_IP" ] \
    && [ -n "$STANDBY_INTL_HOST" ] && [ -n "$STANDBY_INTL_IP" ] \
    || die "fleet.env is missing required control-plane variables"
  for _rd in "$DOMAIN" "$ZONE_NAME"; do
    case "$_rd" in
      ""|.*|*.|*..*|*[!A-Za-z0-9.-]*) die "Invalid domain/zone name '$_rd'" ;;
    esac
  done
  for _ri in "$PRIMARY_IP" "$STANDBY_CN_IP" "$STANDBY_INTL_IP"; do
    case "$_ri" in
      ""|*[!0-9A-Fa-f:.]*) die "Invalid control IP '$_ri'" ;;
    esac
  done
  for _rh in "$PRIMARY_HOST" "$STANDBY_CN_HOST" "$STANDBY_INTL_HOST"; do
    case "$_rh" in
      ""|-*|*@*@*|*@|*:*|@*|*[!A-Za-z0-9.@_:-]*) die "Invalid control host '$_rh'" ;;
    esac
    validate_ssh_target "$(ssh_target_for "$_rh")"
  done
  [ "$PRIMARY_HOST" != "$STANDBY_CN_HOST" ] && [ "$PRIMARY_HOST" != "$STANDBY_INTL_HOST" ] \
    && [ "$STANDBY_CN_HOST" != "$STANDBY_INTL_HOST" ] \
    || die "The three control-plane node hostnames must be distinct"
  CLUSTER_HOSTS="$PRIMARY_HOST $STANDBY_CN_HOST $STANDBY_INTL_HOST"
  MAJORITY=2
  NODE="${CLI_NODE:-${KEEL_HA_NODE:-}}"
  if [ -z "$NODE" ]; then
    _hn=$(hostname 2>/dev/null || true)
    if in_word_list "$_hn" "$CLUSTER_HOSTS"; then
      NODE="$_hn"
    fi
  fi
  [ -n "$NODE" ] || die "Cannot determine node identity; set KEEL_HA_NODE or pass --node"
  in_word_list "$NODE" "$CLUSTER_HOSTS" || die "Unknown node '$NODE' (expected one of: $CLUSTER_HOSTS)"
  SELF_IP="${KEEL_HA_SELF_IP:-}"
  if [ -z "$SELF_IP" ]; then
    case "$NODE" in
      "$PRIMARY_HOST") SELF_IP="$PRIMARY_IP" ;;
      "$STANDBY_CN_HOST") SELF_IP="$STANDBY_CN_IP" ;;
      "$STANDBY_INTL_HOST") SELF_IP="$STANDBY_INTL_IP" ;;
    esac
  fi
  case "$SELF_IP" in
    ""|*[!0-9A-Fa-f:.]*) die "Invalid KEEL_HA_SELF_IP '${SELF_IP}'" ;;
  esac
  if [ -z "${KEEL_HA_SSH_HOOK:-}" ] && [ -z "${FLEET_SSH_KNOWN_HOSTS:-}" ]; then
    [ "${KEEL_HA_ALLOW_SSH_TOFU:-0}" = "1" ] || die "FLEET_SSH_KNOWN_HOSTS is required for fail-closed SSH host-key checking; set it to a trusted known_hosts file (or set KEEL_HA_ALLOW_SSH_TOFU=1 to explicitly opt in to TOFU)"
    warn "FLEET_SSH_KNOWN_HOSTS is unset; using intentionally insecure TOFU host-key checking"
  fi
}

is_sudo_host() {
  in_word_list "$1" "${KEEL_HA_SUDO_HOSTS:-${HS_SUDO_HOSTS:-}}"
}

setup_runtime_paths() {
  KEEL_HA_STATE_DIR="${KEEL_HA_STATE_DIR:-}"
  if [ -z "$KEEL_HA_STATE_DIR" ]; then
    if [ "$(uname -s 2>/dev/null || true)" = "FreeBSD" ]; then
      KEEL_HA_STATE_DIR="/var/db/keelscale/ha"
    else
      KEEL_HA_STATE_DIR="/var/lib/keelscale/ha"
    fi
  fi
  validate_clean_abs_path "$KEEL_HA_STATE_DIR"
  if [ -L "$KEEL_HA_STATE_DIR" ] || { [ -e "$KEEL_HA_STATE_DIR" ] && [ ! -d "$KEEL_HA_STATE_DIR" ]; }; then
    die "HA state directory is symlinked or not a directory: $KEEL_HA_STATE_DIR"
  fi
  mkdir -p "$KEEL_HA_STATE_DIR"
  if [ -L "$KEEL_HA_STATE_DIR" ] || [ ! -d "$KEEL_HA_STATE_DIR" ]; then
    die "HA state directory is symlinked or not a directory: $KEEL_HA_STATE_DIR"
  fi
  [ "$(file_uid "$KEEL_HA_STATE_DIR")" = "$(id -u)" ] || die "HA state directory '$KEEL_HA_STATE_DIR' is not owned by uid $(id -u)"
  chmod 0700 "$KEEL_HA_STATE_DIR" 2>/dev/null || die "cannot set mode 0700 on HA state directory: $KEEL_HA_STATE_DIR"
  HA_STATE_FILE="$KEEL_HA_STATE_DIR/agent.state"
  LOCK_DIR="$KEEL_HA_STATE_DIR/state.lock"

  if [ -z "${KEEL_HA_MANIFEST:-}" ]; then
    if [ "$(uname -s 2>/dev/null || true)" = "FreeBSD" ] || [ -f /usr/local/etc/keelscale/tailnet.hujson ]; then
      KEEL_HA_MANIFEST="/usr/local/etc/keelscale/tailnet.hujson"
    else
      KEEL_HA_MANIFEST="/etc/keelscale/tailnet.hujson"
    fi
  fi
  if [ -z "${KEEL_HA_NOISE_KEY:-}" ]; then
    if [ "$(uname -s 2>/dev/null || true)" = "FreeBSD" ] || [ -f /usr/local/etc/keelscale/tailnet.hujson ]; then
      KEEL_HA_NOISE_KEY="/var/db/keelscale/control-noise.key"
    else
      KEEL_HA_NOISE_KEY="/var/lib/keelscale/control-noise.key"
    fi
  fi
  validate_clean_abs_path "$KEEL_HA_MANIFEST"
  validate_clean_abs_path "$KEEL_HA_NOISE_KEY"
  if [ -z "${KEEL_HA_CONTROL_STATE_FILE:-}" ] && [ -n "${KEEL_HA_STATE_FILE:-}" ]; then
    KEEL_HA_CONTROL_STATE_FILE="$KEEL_HA_STATE_FILE"
  fi
  if [ -z "${KEEL_HA_CONTROL_STATE_FILE:-}" ]; then
    _nk_name=$(basename "$KEEL_HA_NOISE_KEY")
    _nk_dir=$(dirname "$KEEL_HA_NOISE_KEY")
    case "$_nk_name" in
      *-noise.key)
        _prefix="${_nk_name%-noise.key}"
        [ -n "$_prefix" ] && KEEL_HA_CONTROL_STATE_FILE="$_nk_dir/$_prefix-state.json"
        ;;
      *.key)
        _prefix="${_nk_name%.key}"
        [ -n "$_prefix" ] && KEEL_HA_CONTROL_STATE_FILE="$_nk_dir/$_prefix.state.json"
        ;;
    esac
    if [ -z "${KEEL_HA_CONTROL_STATE_FILE:-}" ]; then
      KEEL_HA_CONTROL_STATE_FILE="$_nk_dir/$_nk_name.state.json"
    fi
    if [ "$KEEL_HA_CONTROL_STATE_FILE" = "$KEEL_HA_NOISE_KEY" ]; then
      KEEL_HA_CONTROL_STATE_FILE="$KEEL_HA_NOISE_KEY.state.json"
    fi
  fi
  validate_clean_abs_path "$KEEL_HA_CONTROL_STATE_FILE"

  SERVICE_NAME="${KEEL_HA_SERVICE_NAME:-}"
  if [ -z "$SERVICE_NAME" ]; then
    if [ "$(uname -s 2>/dev/null || true)" = "FreeBSD" ]; then
      SERVICE_NAME="keel_control"
    else
      SERVICE_NAME="keel-control"
    fi
  fi
  case "$SERVICE_NAME" in
    ""|*[!A-Za-z0-9._-]*) die "Invalid service name: $SERVICE_NAME" ;;
  esac
  CONTROL_PORT="${KEEL_HA_CONTROL_PORT:-8443}"
  case "$CONTROL_PORT" in
    ""|*[!0-9]*) die "Invalid KEEL_HA_CONTROL_PORT: $CONTROL_PORT" ;;
  esac
  TICK_SECS="${KEEL_HA_TICK_SECS:-2}"
  LEASE_SECS="${KEEL_HA_LEASE_SECS:-30}"
  QUORUM_GRACE_SECS="${KEEL_HA_QUORUM_GRACE_SECS:-10}"
  ELECTION_TIMEOUT_SECS="${KEEL_HA_ELECTION_TIMEOUT_SECS:-35}"
  ELECTION_BUDGET_SECS="${KEEL_HA_ELECTION_BUDGET_SECS:-45}"
  WATCHDOG_SECS="${KEEL_HA_WATCHDOG_SECS:-120}"
  PROMOTION_DELAY_SECS="${KEEL_HA_PROMOTION_DELAY_SECS:-3}"
  SYNC_SECS="${KEEL_HA_SYNC_SECS:-10}"
  HEALTH_GRACE_SECS="${KEEL_HA_HEALTH_GRACE_SECS:-20}"
  ELECTION_JITTER_SECS="${KEEL_HA_ELECTION_JITTER_SECS:-5}"
  SSH_TIMEOUT_SECS="${KEEL_HA_SSH_TIMEOUT_SECS:-8}"
  DNS_CHECK_SECS="${KEEL_HA_DNS_CHECK_SECS:-60}"
  DNS_SETTLE_SECS="${KEEL_HA_DNS_SETTLE_SECS:-20}"
  DNS_LOCK_STALE_SECS="${KEEL_HA_DNS_LOCK_STALE_SECS:-30}"
  CF_API_TIMEOUT_SECS="${KEEL_HA_CF_API_TIMEOUT_SECS:-8}"
  for _num in "$TICK_SECS" "$LEASE_SECS" "$QUORUM_GRACE_SECS" "$ELECTION_TIMEOUT_SECS" "$ELECTION_BUDGET_SECS" "$PROMOTION_DELAY_SECS" "$SYNC_SECS" "$HEALTH_GRACE_SECS" "$ELECTION_JITTER_SECS" "$SSH_TIMEOUT_SECS" "$DNS_CHECK_SECS" "$DNS_SETTLE_SECS" "$DNS_LOCK_STALE_SECS" "$CF_API_TIMEOUT_SECS" "$WATCHDOG_SECS"; do
    case "$_num" in
      ""|*[!0-9]*) die "HA timing values must be non-negative integers: '$_num'" ;;
    esac
  done
  [ "$TICK_SECS" -gt 0 ] || die "KEEL_HA_TICK_SECS must be >= 1"
  [ "$LEASE_SECS" -gt 0 ] || die "KEEL_HA_LEASE_SECS must be >= 1"
  [ "$ELECTION_TIMEOUT_SECS" -gt 0 ] || die "KEEL_HA_ELECTION_TIMEOUT_SECS must be >= 1"
  [ "$ELECTION_BUDGET_SECS" -gt 0 ] || die "KEEL_HA_ELECTION_BUDGET_SECS must be >= 1"
  [ "$ELECTION_BUDGET_SECS" -ge "$ELECTION_TIMEOUT_SECS" ] || die "KEEL_HA_ELECTION_BUDGET_SECS must be >= KEEL_HA_ELECTION_TIMEOUT_SECS"
  [ "$QUORUM_GRACE_SECS" -gt 0 ] || die "KEEL_HA_QUORUM_GRACE_SECS must be >= 1"
  [ "$SYNC_SECS" -gt 0 ] || die "KEEL_HA_SYNC_SECS must be >= 1"
  [ "$HEALTH_GRACE_SECS" -gt 0 ] || die "KEEL_HA_HEALTH_GRACE_SECS must be >= 1"
  [ "$SSH_TIMEOUT_SECS" -gt 0 ] || die "KEEL_HA_SSH_TIMEOUT_SECS must be >= 1"
  [ "$SSH_TIMEOUT_SECS" -le 30 ] || die "KEEL_HA_SSH_TIMEOUT_SECS must be <= 30"
  [ "$DNS_CHECK_SECS" -gt 0 ] || die "KEEL_HA_DNS_CHECK_SECS must be >= 1"
  [ "$DNS_SETTLE_SECS" -ge 0 ] && [ "$DNS_SETTLE_SECS" -le 300 ] || die "KEEL_HA_DNS_SETTLE_SECS must be 0..300"
  [ "$DNS_LOCK_STALE_SECS" -gt 0 ] || die "KEEL_HA_DNS_LOCK_STALE_SECS must be >= 1"
  [ "$DNS_LOCK_STALE_SECS" -le 300 ] || die "KEEL_HA_DNS_LOCK_STALE_SECS must be <= 300"
  [ "$CF_API_TIMEOUT_SECS" -gt 0 ] || die "KEEL_HA_CF_API_TIMEOUT_SECS must be >= 1"
  [ "$CF_API_TIMEOUT_SECS" -le 60 ] || die "KEEL_HA_CF_API_TIMEOUT_SECS must be <= 60"
  [ "$QUORUM_GRACE_SECS" -lt "$LEASE_SECS" ] || die "KEEL_HA_QUORUM_GRACE_SECS must be < KEEL_HA_LEASE_SECS"
  [ "$QUORUM_GRACE_SECS" -lt "$ELECTION_TIMEOUT_SECS" ] || die "KEEL_HA_QUORUM_GRACE_SECS must be < KEEL_HA_ELECTION_TIMEOUT_SECS"
  _node_hash=$(printf '%s' "$NODE" | cksum | awk '{print $1}')
  ELECTION_TIMEOUT_EFFECTIVE=$((ELECTION_TIMEOUT_SECS + (_node_hash % (ELECTION_JITTER_SECS + 1))))
  [ "$ELECTION_BUDGET_SECS" -ge "$ELECTION_TIMEOUT_EFFECTIVE" ] || die "KEEL_HA_ELECTION_BUDGET_SECS must be >= effective ELECTION_TIMEOUT (${ELECTION_TIMEOUT_EFFECTIVE}s)"
  [ "$WATCHDOG_SECS" -gt 0 ] || die "KEEL_HA_WATCHDOG_SECS must be >= 1"
  # Only blocking tick work counts here; DNS settlement runs in the detached
  # refresh worker, while synchronous state sync blocks the tick when enabled.
  _ha_worst=$((ELECTION_BUDGET_SECS + (SSH_TIMEOUT_SECS * 2) + HEALTH_GRACE_SECS + 10))
  if [ "${KEEL_HA_SYNC_STATE:-0}" = "1" ]; then
    # sync_state calls every peer sequentially, so budget the full peer count.
    _ha_peers=0
    for _ha_host in $CLUSTER_HOSTS; do
      [ "$_ha_host" = "$NODE" ] || _ha_peers=$((_ha_peers + 1))
    done
    _ha_worst=$((_ha_worst + (_ha_peers * SSH_TIMEOUT_SECS)))
  fi
  [ "$_ha_worst" -lt "$WATCHDOG_SECS" ] || die "HA worst-case tick (${_ha_worst}s) must be < WATCHDOG_SECS (${WATCHDOG_SECS}s)"
  if [ $((TICK_SECS + SSH_TIMEOUT_SECS + 3)) -ge "$LEASE_SECS" ] || [ $((TICK_SECS + SSH_TIMEOUT_SECS + 3)) -ge "$ELECTION_TIMEOUT_EFFECTIVE" ]; then
    warn "HA timing risk: TICK(${TICK_SECS}s)+SSH_TIMEOUT(${SSH_TIMEOUT_SECS}s)+health margin >= LEASE(${LEASE_SECS}s) or ELECTION(${ELECTION_TIMEOUT_EFFECTIVE}s), budget=${ELECTION_BUDGET_SECS}s"
  fi
  REMOTE_SCRIPT="${KEEL_HA_REMOTE_SCRIPT:-/usr/local/bin/keel-control-ha.sh}"
  validate_clean_abs_path "$REMOTE_SCRIPT"
}

now_epoch() {
  if [ -n "${KEEL_HA_FAKE_NOW_FILE:-}" ] && [ -f "$KEEL_HA_FAKE_NOW_FILE" ]; then
    _n=$(cat "$KEEL_HA_FAKE_NOW_FILE" 2>/dev/null || true)
    case "$_n" in
      ""|*[!0-9]*) printf '0\n' ;;
      *) printf '%s\n' "$_n" ;;
    esac
    return 0
  fi
  date +%s 2>/dev/null || printf '0\n'
}

local_sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

file_sha256_stdin() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum | awk '{print $1}'
  else
    shasum -a 256 | awk '{print $1}'
  fi
}

LOCK_KIND=""

lock_state() {
  if command -v flock >/dev/null 2>&1; then
    if [ -L "$KEEL_HA_STATE_DIR/state.lockfile" ]; then
      return 1
    fi
    (set -C; : >> "$KEEL_HA_STATE_DIR/state.lockfile") 2>/dev/null || {
      [ -f "$KEEL_HA_STATE_DIR/state.lockfile" ] && [ ! -L "$KEEL_HA_STATE_DIR/state.lockfile" ] || return 1
    }
    exec 9<>"$KEEL_HA_STATE_DIR/state.lockfile" || return 1
    chmod 0600 "$KEEL_HA_STATE_DIR/state.lockfile" 2>/dev/null || true
    _lk_attempts=0
    while [ "$_lk_attempts" -lt 100 ]; do
      if flock -n 9 2>/dev/null; then
        LOCK_KIND=flock
        return 0
      fi
      sleep 0.1 2>/dev/null || sleep 1
      _lk_attempts=$((_lk_attempts + 1))
    done
    exec 9>&- || true
    return 1
  fi
  _attempts=0
  while [ "$_attempts" -lt 100 ]; do
    # Atomic symlink acquisition: the owner PID and process start signature
    # are published in the same operation as lock creation, so there is no
    # empty-pid window and a reused PID cannot pin a stale lock forever.
    _ls_sig=$(process_start_signature "$$" 2>/dev/null || true)
    if [ -n "$_ls_sig" ]; then
      _ls_target="$$|$_ls_sig"
    else
      _ls_target="$$"
    fi
    if ln -s "$_ls_target" "$LOCK_DIR" 2>/dev/null; then
      LOCK_KIND="symlink"
      LOCK_SYMLINK_TARGET="$_ls_target"
      return 0
    fi
    if [ -L "$LOCK_DIR" ]; then
      _owner=$(readlink "$LOCK_DIR" 2>/dev/null || true)
      case "$_owner" in
        *'|'*) _pid="${_owner%%|*}"; _sig="${_owner#*|}" ;;
        *) _pid="$_owner"; _sig="" ;;
      esac
      case "$_pid" in
        ""|*[!0-9]*) ;;
        *)
          _stale=0
          if ! kill -0 "$_pid" 2>/dev/null; then
            _stale=1
          elif [ -n "$_sig" ]; then
            _now_sig=$(process_start_signature "$_pid" 2>/dev/null || true)
            if [ -n "$_now_sig" ] && [ "$_now_sig" != "$_sig" ]; then
              _stale=1
            fi
          fi
          if [ "$_stale" = "1" ]; then
            if mkdir -m 0700 "$LOCK_DIR.reclaim" 2>/dev/null; then
              _owner2=$(readlink "$LOCK_DIR" 2>/dev/null || true)
              if [ "$_owner2" = "$_owner" ] && [ ! -L "$LOCK_DIR.reclaim" ]; then
                rm -f "$LOCK_DIR" 2>/dev/null || true
              fi
              rmdir "$LOCK_DIR.reclaim" 2>/dev/null || true
            fi
          fi
          ;;
      esac
    elif [ -d "$LOCK_DIR" ] && [ ! -L "$LOCK_DIR" ]; then
      # Legacy directory lock created by an older version: reclaim only when
      # its owner PID is published and definitively dead.
      _pid=$(cat "$LOCK_DIR/pid" 2>/dev/null || true)
      case "$_pid" in
        ""|*[!0-9]*) ;;
        *)
          if ! kill -0 "$_pid" 2>/dev/null; then
            if mkdir -m 0700 "$LOCK_DIR.reclaim" 2>/dev/null; then
              _pid2=$(cat "$LOCK_DIR/pid" 2>/dev/null || true)
              if [ "$_pid2" = "$_pid" ]; then
                rm -rf "$LOCK_DIR" 2>/dev/null || true
              fi
              rmdir "$LOCK_DIR.reclaim" 2>/dev/null || true
            fi
          fi
          ;;
      esac
    fi
    sleep 0.1 2>/dev/null || sleep 1
    _attempts=$((_attempts + 1))
  done
  return 1
}

unlock_state() {
  if [ "$LOCK_KIND" = "flock" ]; then
    flock -u 9 2>/dev/null || true
    exec 9>&- || true
    LOCK_KIND=""
    return 0
  fi
  if [ "$LOCK_KIND" = "symlink" ]; then
    if [ "$(readlink "$LOCK_DIR" 2>/dev/null || true)" = "${LOCK_SYMLINK_TARGET:-$$}" ]; then
      rm -f "$LOCK_DIR" 2>/dev/null || true
    fi
    LOCK_KIND=""
    LOCK_SYMLINK_TARGET=""
    return 0
  fi
  if [ "$(cat "$LOCK_DIR/pid" 2>/dev/null || true)" = "$$" ]; then
    rm -rf "$LOCK_DIR" 2>/dev/null || true
  fi
  LOCK_KIND=""
}

load_state() {
  HA_TERM=0
  HA_VOTED_TERM=0
  HA_VOTED_FOR=""
  HA_LEADER=""
  HA_LEASE_UNTIL=0
  HA_LAST_HEARTBEAT=0
  HA_ROLE="follower"
  HA_QUORUM_LOST_SINCE=0
  HA_UNHEALTHY_SINCE=0
  HA_LAST_SYNC=0
  HA_LAST_DNS_CHECK=0
  HA_STATE_EPOCH=0
  HA_STATE_DIGEST=""
  if [ -f "$HA_STATE_FILE" ] && [ ! -L "$HA_STATE_FILE" ]; then
    while IFS='=' read -r _k _v; do
      case "$_k" in
        HA_TERM) HA_TERM="$_v" ;;
        HA_VOTED_TERM) HA_VOTED_TERM="$_v" ;;
        HA_VOTED_FOR) HA_VOTED_FOR="$_v" ;;
        HA_LEADER) HA_LEADER="$_v" ;;
        HA_LEASE_UNTIL) HA_LEASE_UNTIL="$_v" ;;
        HA_LAST_HEARTBEAT) HA_LAST_HEARTBEAT="$_v" ;;
        HA_ROLE) HA_ROLE="$_v" ;;
        HA_QUORUM_LOST_SINCE) HA_QUORUM_LOST_SINCE="$_v" ;;
        HA_UNHEALTHY_SINCE) HA_UNHEALTHY_SINCE="$_v" ;;
        HA_LAST_SYNC) HA_LAST_SYNC="$_v" ;;
        HA_LAST_DNS_CHECK) HA_LAST_DNS_CHECK="$_v" ;;
        HA_STATE_EPOCH) HA_STATE_EPOCH="$_v" ;;
        HA_STATE_DIGEST) HA_STATE_DIGEST="$_v" ;;
      esac
    done < "$HA_STATE_FILE" 2>/dev/null || true
  fi
  for _ls_pair in "HA_TERM=$HA_TERM" "HA_VOTED_TERM=$HA_VOTED_TERM" "HA_LEASE_UNTIL=$HA_LEASE_UNTIL" \
    "HA_LAST_HEARTBEAT=$HA_LAST_HEARTBEAT" "HA_QUORUM_LOST_SINCE=$HA_QUORUM_LOST_SINCE" \
    "HA_UNHEALTHY_SINCE=$HA_UNHEALTHY_SINCE" "HA_LAST_SYNC=$HA_LAST_SYNC" \
    "HA_LAST_DNS_CHECK=$HA_LAST_DNS_CHECK" "HA_STATE_EPOCH=$HA_STATE_EPOCH"; do
    _ls_key="${_ls_pair%%=*}"
    _ls_val="${_ls_pair#*=}"
    case "$_ls_val" in
      "") _ls_val=0 ;;
      *[!0-9]*) die "Invalid non-numeric state field $_ls_key" ;;
      *) [ "${#_ls_val}" -le 18 ] || die "Invalid oversized state field $_ls_key" ;;
    esac
    eval "$_ls_key=\$_ls_val"
  done
  case "$HA_STATE_DIGEST" in ""|*[!0-9a-f]*) HA_STATE_DIGEST="" ;; esac
  [ "${#HA_STATE_DIGEST}" -le 64 ] || HA_STATE_DIGEST=""
  if [ "$_PROTECTHOME_FLEET_HIDDEN" = "1" ] && [ -z "$PRIMARY_HOST" ]; then
    for _ls_h in "$HA_LEADER" "$HA_VOTED_FOR"; do
      [ -n "$_ls_h" ] || continue
      case "$_ls_h" in
        -*|*@*|*:*|*[!A-Za-z0-9.@_:-]*) die "Invalid host token in HA state: $_ls_h" ;;
      esac
    done
  else
    if [ -n "$HA_LEADER" ] && ! in_word_list "$HA_LEADER" "$CLUSTER_HOSTS"; then
      die "Invalid leader in HA state: $HA_LEADER"
    fi
    if [ -n "$HA_VOTED_FOR" ] && ! in_word_list "$HA_VOTED_FOR" "$CLUSTER_HOSTS"; then
      die "Invalid voted_for in HA state: $HA_VOTED_FOR"
    fi
  fi
  case "$HA_ROLE" in leader|follower|candidate) ;; *) HA_ROLE="follower" ;; esac
}

is_leader_for_term() {
  _ilf_term="${1:-}"
  _ilf_require_lease="${2:-}"
  case "$_ilf_term" in ""|*[!0-9]*) return 1 ;; esac
  lock_state || return 1
  load_state
  if [ "$HA_ROLE" = "leader" ] && [ "$HA_LEADER" = "$NODE" ] && [ "$HA_TERM" = "$_ilf_term" ]; then
    _ilf_ok=1
    if [ "$_ilf_require_lease" = "require_lease" ] && [ "$HA_LEASE_UNTIL" -le "$(now_epoch)" ]; then
      _ilf_ok=0
    fi
    unlock_state
    [ "$_ilf_ok" = "1" ] && return 0
    return 1
  fi
  unlock_state
  return 1
}

fsync_path() {
  _fs_path="$1"
  _fs_kind="${2:-file}"
  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import os,sys; p=sys.argv[1]; kind=sys.argv[2]; flags=os.O_RDONLY | (getattr(os, "O_DIRECTORY", 0) if kind == "dir" else 0); fd=os.open(p, flags); os.fsync(fd); os.close(fd)' "$_fs_path" "$_fs_kind" >/dev/null 2>&1 || true
  else
    sync 2>/dev/null || true
  fi
}

save_state() {
  _tmp=$(mktemp "$HA_STATE_FILE.tmp.XXXXXX") || return 1
  {
    printf 'HA_TERM=%s\n' "$HA_TERM"
    printf 'HA_VOTED_TERM=%s\n' "$HA_VOTED_TERM"
    printf 'HA_VOTED_FOR=%s\n' "$HA_VOTED_FOR"
    printf 'HA_LEADER=%s\n' "$HA_LEADER"
    printf 'HA_LEASE_UNTIL=%s\n' "$HA_LEASE_UNTIL"
    printf 'HA_LAST_HEARTBEAT=%s\n' "$HA_LAST_HEARTBEAT"
    printf 'HA_ROLE=%s\n' "$HA_ROLE"
    printf 'HA_QUORUM_LOST_SINCE=%s\n' "$HA_QUORUM_LOST_SINCE"
    printf 'HA_UNHEALTHY_SINCE=%s\n' "$HA_UNHEALTHY_SINCE"
    printf 'HA_LAST_SYNC=%s\n' "$HA_LAST_SYNC"
    printf 'HA_LAST_DNS_CHECK=%s\n' "$HA_LAST_DNS_CHECK"
    printf 'HA_STATE_EPOCH=%s\n' "$HA_STATE_EPOCH"
    printf 'HA_STATE_DIGEST=%s\n' "$HA_STATE_DIGEST"
  } > "$_tmp" || { rm -f "$_tmp" 2>/dev/null || true; return 1; }
  chmod 0600 "$_tmp" 2>/dev/null || { rm -f "$_tmp" 2>/dev/null || true; return 1; }
  fsync_path "$_tmp" file
  mv -f "$_tmp" "$HA_STATE_FILE" || { rm -f "$_tmp" 2>/dev/null || true; return 1; }
  fsync_path "$(dirname "$HA_STATE_FILE")" dir
}

service_kind() {
  case "${KEEL_HA_SERVICE_MANAGER:-auto}" in
    systemd|openrc|freebsd|fake) printf '%s\n' "${KEEL_HA_SERVICE_MANAGER}" ;;
    auto)
      if [ "$(uname -s 2>/dev/null || true)" = "FreeBSD" ]; then
        printf 'freebsd\n'
      elif [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
        printf 'systemd\n'
      elif command -v rc-service >/dev/null 2>&1; then
        printf 'openrc\n'
      else
        printf 'none\n'
      fi
      ;;
    *) die "Invalid KEEL_HA_SERVICE_MANAGER: ${KEEL_HA_SERVICE_MANAGER}" ;;
  esac
}

service_active() {
  _sk=$(service_kind)
  case "$_sk" in
    systemd)
      _sa_state=$(systemctl show -p ActiveState --value "$SERVICE_NAME" 2>/dev/null || true)
      [ "$_sa_state" = "active" ]
      ;;
    openrc)
      rc-service "$SERVICE_NAME" status >/dev/null 2>&1 \
        && pgrep -x "${KEEL_HA_PROCESS_NAME:-keel-control}" >/dev/null 2>&1
      ;;
    freebsd) service "$SERVICE_NAME" status >/dev/null 2>&1 ;;
    fake) [ -f "$KEEL_HA_STATE_DIR/service.running" ] ;;
    *) return 1 ;;
  esac
}

service_possibly_active() {
  _spa_kind=$(service_kind)
  case "$_spa_kind" in
    systemd)
      _spa_state=$(systemctl show -p ActiveState --value "$SERVICE_NAME" 2>/dev/null || true)
      case "$_spa_state" in
        inactive|failed|dead|unknown) return 1 ;;
        active|activating|deactivating|reloading|refreshing|maintenance) return 0 ;;
        *) return 0 ;;
      esac
      ;;
    openrc|freebsd) service_active ;;
    fake) [ -f "$KEEL_HA_STATE_DIR/service.running" ] ;;
    *) return 1 ;;
  esac
}

kill_process_tree() {
  _kpt_pid="$1"
  _kpt_sig="${2:-TERM}"
  _kpt_table=$(ps -ax -o pid=,ppid= 2>/dev/null || ps -eo pid=,ppid= 2>/dev/null || true)
  _kpt_children=$(printf '%s\n' "$_kpt_table" | awk -v parent="$_kpt_pid" '$2 == parent {print $1}' || true)
  for _kpt_child in $_kpt_children; do
    kill_process_tree "$_kpt_child" "$_kpt_sig"
  done
  kill "-$_kpt_sig" "$_kpt_pid" 2>/dev/null || true
}

service_start_impl() {
  _sk=$(service_kind)
  case "$_sk" in
    systemd) systemctl start "$SERVICE_NAME" >/dev/null 2>&1 ;;
    openrc)
      if rc-service "$SERVICE_NAME" status >/dev/null 2>&1 \
        && ! pgrep -x "${KEEL_HA_PROCESS_NAME:-keel-control}" >/dev/null 2>&1; then
        rc-service "$SERVICE_NAME" zap >/dev/null 2>&1 || true
      fi
      rc-service "$SERVICE_NAME" start >/dev/null 2>&1
      ;;
    freebsd) service "$SERVICE_NAME" onestart >/dev/null 2>&1 ;;
    fake)
      : > "$KEEL_HA_STATE_DIR/service.running"
      if [ -n "${KEEL_HA_FAKE_SERVICE_LOG:-}" ]; then printf 'start %s\n' "$NODE" >> "$KEEL_HA_FAKE_SERVICE_LOG"; fi
      ;;
    *) warn "No supported service manager found for $SERVICE_NAME"; return 1 ;;
  esac
}

service_start() {
  # Bound the supervisor call by the remaining lease budget, reserving time to
  # kill descendants and explicitly cancel a pending service-manager start job.
  _ss_budget=$(health_remaining_secs)
  [ "$_ss_budget" -gt 0 ] || return 1
  if [ "$_ss_budget" -ge 999999 ]; then
    service_start_impl
    return $?
  fi
  _ss_start_impl_budget="$_ss_budget"
  if [ "$_ss_budget" -gt 2 ]; then
    _ss_budget=$((_ss_budget - 2))
  fi
  [ "$_ss_budget" -lt 1 ] && _ss_budget=1
  service_start_impl &
  _ss_pid=$!
  _ss_elapsed=0
  while kill -0 "$_ss_pid" 2>/dev/null; do
    if [ "$_ss_elapsed" -ge "$_ss_budget" ]; then
      kill_process_tree "$_ss_pid" TERM
      sleep 0.2 2>/dev/null || true
      kill_process_tree "$_ss_pid" KILL
      wait "$_ss_pid" 2>/dev/null || true
      service_stop 2>/dev/null || true
      service_force_stop 2>/dev/null || true
      _ss_verify=0
      while [ "$_ss_verify" -lt 5 ]; do
        service_possibly_active || break
        service_force_stop 2>/dev/null || true
        sleep 0.2 2>/dev/null || true
        _ss_verify=$((_ss_verify + 1))
      done
      if service_possibly_active; then
        warn "service start on $NODE timed out and $SERVICE_NAME could not be confirmed stopped"
        return 1
      fi
      warn "service start on $NODE exceeded lease-safe budget (${_ss_start_impl_budget}s)"
      return 124
    fi
    sleep 1
    _ss_elapsed=$((_ss_elapsed + 1))
  done
  wait "$_ss_pid"
  return $?
}

service_stop() {
  _sk=$(service_kind)
  case "$_sk" in
    systemd) systemctl stop "$SERVICE_NAME" >/dev/null 2>&1 ;;
    openrc) rc-service "$SERVICE_NAME" stop >/dev/null 2>&1 ;;
    freebsd) service "$SERVICE_NAME" onestop >/dev/null 2>&1 ;;
    fake)
      if [ -f "$KEEL_HA_STATE_DIR/service.stop_fail" ]; then
        return 1
      fi
      rm -f "$KEEL_HA_STATE_DIR/service.running"
      if [ -n "${KEEL_HA_FAKE_SERVICE_LOG:-}" ]; then printf 'stop %s\n' "$NODE" >> "$KEEL_HA_FAKE_SERVICE_LOG"; fi
      ;;
    *) return 0 ;;
  esac
}

force_kill_control_processes() {
  _fk_name="${KEEL_HA_PROCESS_NAME:-keel-control}"
  for _fk_pf in "/run/${_fk_name}.pid" "/var/run/${_fk_name}.pid" "/var/run/${SERVICE_NAME}.pid"; do
    [ -f "$_fk_pf" ] && [ ! -L "$_fk_pf" ] || continue
    _fk_pid=$(cat "$_fk_pf" 2>/dev/null || true)
    case "$_fk_pid" in
      ""|*[!0-9]*) continue ;;
    esac
    _fk_comm=$(ps -p "$_fk_pid" -o comm= 2>/dev/null | awk 'NR==1 {print $1}' || true)
    _fk_comm="${_fk_comm##*/}"
    case "$_fk_comm" in
      *"$_fk_name"*) kill -KILL "$_fk_pid" 2>/dev/null || true ;;
    esac
  done
  if command -v pgrep >/dev/null 2>&1; then
    for _fk_pid in $(pgrep -x "$_fk_name" 2>/dev/null || true); do
      kill -KILL "$_fk_pid" 2>/dev/null || true
    done
  fi
}

service_force_stop() {
  _sk=$(service_kind)
  case "$_sk" in
    systemd)
      systemctl kill -s SIGKILL "$SERVICE_NAME" >/dev/null 2>&1 || true
      systemctl stop "$SERVICE_NAME" >/dev/null 2>&1 || true
      ;;
    openrc)
      force_kill_control_processes
      rc-service "$SERVICE_NAME" stop >/dev/null 2>&1 || true
      ;;
    freebsd)
      service "$SERVICE_NAME" onestop >/dev/null 2>&1 || true
      force_kill_control_processes
      ;;
    fake)
      if [ ! -f "$KEEL_HA_STATE_DIR/service.force_fail" ]; then
        rm -f "$KEEL_HA_STATE_DIR/service.running"
        if [ -n "${KEEL_HA_FAKE_SERVICE_LOG:-}" ]; then printf 'force-stop %s\n' "$NODE" >> "$KEEL_HA_FAKE_SERVICE_LOG"; fi
      fi
      ;;
  esac
}

health_remaining_secs() {
  if [ "${HEALTH_DEADLINE_EPOCH:-0}" -le 0 ]; then
    printf '999999\n'
    return 0
  fi
  _hrs_now=$(now_epoch)
  printf '%s\n' $((HEALTH_DEADLINE_EPOCH - _hrs_now))
}

health_check() {
  _hc_budget=$(health_remaining_secs)
  [ "$_hc_budget" -gt 0 ] || return 1
  if [ -n "${KEEL_HA_HEALTH_CHECK_CMD:-}" ]; then
    _hc_timeout=10
    [ "$_hc_budget" -lt "$_hc_timeout" ] && _hc_timeout="$_hc_budget"
    if ! with_timeout "$_hc_timeout" sh -c "$KEEL_HA_HEALTH_CHECK_CMD" >/dev/null 2>&1; then
      return 1
    fi
  else
    _hu="${KEEL_HA_HEALTH_URL:-}"
    if [ -z "$_hu" ]; then
      _hu="https://${DOMAIN}:${CONTROL_PORT}/health"
    fi
    case "$_hu" in
      https://*) ;;
      *) warn "KEEL_HA_HEALTH_URL must use https://: $_hu"; return 1 ;;
    esac
    _hc_ca="${KEEL_HA_CA_CERT:-}"
    if [ -n "$_hc_ca" ]; then
      file_is_trusted_known_hosts "$_hc_ca" || { warn "KEEL_HA_CA_CERT must be a trusted regular file: $_hc_ca"; return 1; }
    fi
    _hc_budget=$(health_remaining_secs)
    [ "$_hc_budget" -gt 0 ] || return 1
    _hc_curl=3
    [ "$_hc_budget" -lt "$_hc_curl" ] && _hc_curl="$_hc_budget"
    _hc_resolve=""
    _hc_rest="${_hu#https://}"
    _hc_hostport="${_hc_rest%%/*}"
    _hc_hostport="${_hc_hostport%%\?*}"
    _hc_hostport="${_hc_hostport%%#*}"
    case "$_hc_hostport" in
      \[*\]:*)
        _hc_host="${_hc_hostport#\[}"
        _hc_host="${_hc_host%%\]*}"
        _hc_port="${_hc_hostport##*\]:}"
        ;;
      \[*\])
        _hc_host="${_hc_hostport#\[}"
        _hc_host="${_hc_host%%\]*}"
        _hc_port=443
        ;;
      *:*)
        _hc_host="${_hc_hostport%:*}"
        _hc_port="${_hc_hostport##*:}"
        ;;
      *)
        _hc_host="$_hc_hostport"
        _hc_port=443
        ;;
    esac
    case "$_hc_port" in ""|*[!0-9]*) warn "invalid KEEL_HA_HEALTH_URL port: $_hu"; return 1 ;; esac
    [ "$_hc_port" -ge 1 ] && [ "$_hc_port" -le 65535 ] || { warn "invalid KEEL_HA_HEALTH_URL port: $_hu"; return 1; }
    [ -n "$_hc_host" ] || { warn "invalid KEEL_HA_HEALTH_URL host: $_hu"; return 1; }
    _hc_host=$(printf '%s' "$_hc_host" | tr 'ABCDEF' 'abcdef')
    _hc_host="${_hc_host%.}"
    _hc_domain=$(printf '%s' "$DOMAIN" | tr 'ABCDEF' 'abcdef')
    _hc_domain="${_hc_domain%.}"
    if [ "$_hc_host" = "$_hc_domain" ]; then
      _hc_resolve="${DOMAIN}:${_hc_port}:127.0.0.1"
    fi
    if [ -n "$_hc_resolve" ]; then
      if [ -n "$_hc_ca" ]; then
        curl -fsS --max-time "$_hc_curl" --cacert "$_hc_ca" --resolve "$_hc_resolve" --url "$_hu" 2>/dev/null | grep -q '"status"[[:space:]]*:[[:space:]]*"pass"' || return 1
      else
        curl -fsS --max-time "$_hc_curl" --resolve "$_hc_resolve" --url "$_hu" 2>/dev/null | grep -q '"status"[[:space:]]*:[[:space:]]*"pass"' || return 1
      fi
    else
      if [ -n "$_hc_ca" ]; then
        curl -fsS --max-time "$_hc_curl" --cacert "$_hc_ca" --url "$_hu" 2>/dev/null | grep -q '"status"[[:space:]]*:[[:space:]]*"pass"' || return 1
      else
        curl -fsS --max-time "$_hc_curl" --url "$_hu" 2>/dev/null | grep -q '"status"[[:space:]]*:[[:space:]]*"pass"' || return 1
      fi
    fi
  fi
  if [ -n "${KEEL_HA_PUBLIC_HEALTH_CHECK_CMD:-}" ]; then
    _hc_budget=$(health_remaining_secs)
    [ "$_hc_budget" -gt 0 ] || return 1
    _hc_timeout=10
    [ "$_hc_budget" -lt "$_hc_timeout" ] && _hc_timeout="$_hc_budget"
    if ! with_timeout "$_hc_timeout" sh -c "$KEEL_HA_PUBLIC_HEALTH_CHECK_CMD" >/dev/null 2>&1; then
      warn "public health check failed on $NODE"
      return 1
    fi
  fi
  return 0
}

ensure_service_stopped() {
  if service_possibly_active; then
    service_stop || warn "failed to stop $SERVICE_NAME"
    if service_possibly_active; then
      warn "$SERVICE_NAME is still active or activating after stop"
      return 1
    fi
    log "stopped $SERVICE_NAME on $NODE"
  fi
  return 0
}

stop_service_and_fence() {
  ensure_service_stopped && return 0
  warn "normal stop failed for $SERVICE_NAME on $NODE; forcing termination"
  service_force_stop || true
  _sf_i=0
  while [ "$_sf_i" -lt 5 ]; do
    if ! service_possibly_active; then
      log "force-stopped $SERVICE_NAME on $NODE"
      return 0
    fi
    _sf_i=$((_sf_i + 1))
    sleep 1
  done
  warn "FATAL: could not stop $SERVICE_NAME on $NODE"
  return 1
}

ensure_service_started_healthy() {
  if [ "$(health_remaining_secs)" -le 0 ]; then
    warn "lease deadline reached before checking $SERVICE_NAME health on $NODE"
    return 1
  fi
  if ! service_active; then
    log "starting $SERVICE_NAME on $NODE"
    service_start || { warn "failed to start $SERVICE_NAME on $NODE"; return 1; }
  fi
  _i=0
  while [ "$_i" -lt 5 ]; do
    [ "$(health_remaining_secs)" -le 0 ] && { warn "lease deadline reached during $SERVICE_NAME health check on $NODE"; return 1; }
    if health_check; then return 0; fi
    _i=$((_i + 1))
    [ "$_i" -lt 5 ] && sleep 1
  done
  warn "$SERVICE_NAME health check failed on $NODE"
  return 1
}

ssh_run_n() {
  _sr_node="$1"
  shift
  _sr_target=$(ssh_target_for "$_sr_node")
  validate_ssh_target "$_sr_target"
  set -f
  # shellcheck disable=SC2086
  set -- $SSH_OPTS $_sr_target "$@"
  set +f
  with_timeout "$SSH_TIMEOUT_SECS" ssh -n "$@"
}

ssh_run_io() {
  _sr_node="$1"
  shift
  _sr_target=$(ssh_target_for "$_sr_node")
  validate_ssh_target "$_sr_target"
  set -f
  # shellcheck disable=SC2086
  set -- $SSH_OPTS $_sr_target "$@"
  set +f
  with_timeout "$SSH_TIMEOUT_SECS" ssh "$@"
}

_cf_api_script() {
  cat <<'PY_HA_CF'
import json
import os
import stat
import sys
import urllib.error
import urllib.parse
import urllib.request

op, zone_name, domain, new_ip = sys.argv[1:5]
tok_path = "/root/.secrets/cf.ini"
try:
    st = os.lstat(tok_path)
except OSError as exc:
    sys.stderr.write(f"Cannot stat {tok_path}: {exc}\n")
    sys.exit(11)
if not stat.S_ISREG(st.st_mode):
    sys.stderr.write("Refusing non-regular or symlinked Cloudflare token file: /root/.secrets/cf.ini\n")
    sys.exit(11)
if os.geteuid() == 0 and st.st_uid != 0:
    sys.stderr.write("Cloudflare token file must be owned by root: /root/.secrets/cf.ini\n")
    sys.exit(11)
if st.st_mode & 0o077:
    sys.stderr.write("Cloudflare token file must not be group/world readable: chmod 0600 /root/.secrets/cf.ini\n")
    sys.exit(11)
tok = ""
fd = os.open(tok_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
with os.fdopen(fd, "r", encoding="utf-8") as f:
    for line in f:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("dns_cloudflare_api_token"):
            _, v = line.split("=", 1)
            tok = v.strip().strip('"').strip("'")
            break
if not tok:
    sys.stderr.write("Missing dns_cloudflare_api_token in /root/.secrets/cf.ini\n")
    sys.exit(2)

def api(method, path, payload=None):
    url = "https://api.cloudflare.com/client/v4" + path
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        method=method,
        headers={"Authorization": "Bearer " + tok, "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            body = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        sys.stderr.write(f"Cloudflare HTTP {e.code} on {method} {path}\n")
        sys.exit(3)
    if not body.get("success"):
        sys.stderr.write(f"Cloudflare API success=false on {method} {path}\n")
        sys.exit(4)
    return body["result"]

zones = api("GET", "/zones?" + urllib.parse.urlencode({"name": zone_name}))
z = next((item for item in zones if item.get("name") == zone_name), None)
if not z:
    sys.stderr.write(f"Cloudflare zone not found: {zone_name}\n")
    sys.exit(5)

recs = api("GET", f"/zones/{z['id']}/dns_records?" + urllib.parse.urlencode({"type": "A", "name": domain}))
matches = [item for item in recs if item.get("name") == domain and item.get("type") == "A"]
if not matches:
    sys.stderr.write(f"Cloudflare A record not found: {domain}\n")
    sys.exit(6)
if len(matches) != 1:
    sys.stderr.write(f"Expected exactly one Cloudflare A record for {domain}, found {len(matches)}\n")
    sys.exit(8)
r = matches[0]
if bool(r.get("proxied")):
    sys.stderr.write(
        f"Refusing Cloudflare A record for {domain}: proxied (orange-cloud) records "
        "cannot be managed by keel-control-ha; set proxied=false first\n"
    )
    sys.exit(9)

if op == "read":
    print(f"content={r['content']}")
    print(f"ttl={r['ttl']}")
    print(f"proxied={str(bool(r['proxied'])).lower()}")
elif op == "update":
    if not new_ip:
        sys.stderr.write("new_ip required for update\n")
        sys.exit(2)
    upd = api(
        "PUT",
        f"/zones/{z['id']}/dns_records/{r['id']}",
        {"type": "A", "name": domain, "content": new_ip, "ttl": 60, "proxied": False},
    )
    if upd.get("content") != new_ip:
        sys.stderr.write("Cloudflare update returned mismatched content\n")
        sys.exit(7)
    print(f"content={upd['content']}")
    print(f"ttl={upd['ttl']}")
    print(f"proxied={str(bool(upd['proxied'])).lower()}")
else:
    sys.stderr.write(f"Unknown op: {op}\n")
    sys.exit(2)
PY_HA_CF
}

cf_api_op() {
  _cfh="$1"
  _cfop="$2"
  _cfnew="${3:-}"
  case "$_cfop$ZONE_NAME$DOMAIN$_cfnew" in
    *"'"*) die "Cloudflare API argument contains forbidden single quote" ;;
  esac
  if [ "$_cfh" = "$NODE" ]; then
    _cf_api_script | with_timeout "$CF_API_TIMEOUT_SECS" python3 - "$_cfop" "$ZONE_NAME" "$DOMAIN" "$_cfnew"
    return $?
  fi
  _py="python3 - '$_cfop' '$ZONE_NAME' '$DOMAIN' '$_cfnew'"
  if is_sudo_host "$_cfh"; then
    _py="sudo -n $_py"
  fi
  _cf_api_script | ssh_run_io "$_cfh" "$_py"
}
cf_api_with_fallback() {
  _cw_pref="$1"
  _cw_op="$2"
  _cw_ip="${3:-}"
  _cw_err=""
  _cw_seen=""
  for _cw_h in "$NODE" "$_cw_pref" "$PRIMARY_HOST" "$STANDBY_CN_HOST" "$STANDBY_INTL_HOST"; do
    [ -n "$_cw_h" ] || continue
    case " $_cw_seen " in *" $_cw_h "*) continue ;; esac
    _cw_seen="$_cw_seen $_cw_h"
    if [ "$_cw_h" != "$NODE" ] && ! ssh_run_n "$_cw_h" 'true' 2>/dev/null; then
      _cw_err="${_cw_err}${_cw_h}:ssh_unreachable; "
      continue
    fi
    if _cw_out=$(cf_api_op "$_cw_h" "$_cw_op" "$_cw_ip" 2>&1); then
      printf '%s\n' "$_cw_out"
      return 0
    fi
    _cw_err="${_cw_err}${_cw_h}:$(printf '%s' "$_cw_out" | tr '\n' ' '); "
    # A failed/timed-out update may still have reached Cloudflare on the first
    # reachable host. Retrying a PUT through another host can land a second,
    # stale write after a newer leader's update; fail closed instead.
    if [ "$_cw_op" = "update" ]; then break; fi
  done
  [ -n "$_cw_err" ] && printf '%s\n' "$_cw_err" >&2
  return 1
}

dns_read_ip() {
  if [ -n "${KEEL_HA_DNS_READ_CMD:-}" ]; then
    if ! _dr_out=$("$KEEL_HA_DNS_READ_CMD" 2>/dev/null); then
      warn "DNS read command failed"
      return 1
    fi
    printf '%s\n' "$_dr_out" | head -n 1
    return 0
  fi
  if ! _dr_out=$(cf_api_with_fallback "$NODE" read "" 2>&1); then
    warn "DNS read failed: $(printf '%s' "$_dr_out" | tr '\n' ' ')"
    return 1
  fi
  printf '%s\n' "$_dr_out" | awk -F= '$1 == "content" { print $2; exit }'
}

dns_update_ip() {
  _du_ip="$1"
  if [ "${KEEL_HA_DNS_DISABLE:-0}" = "1" ]; then
    return 0
  fi
  if [ -n "${KEEL_HA_DNS_UPDATE_CMD:-}" ]; then
    if ! "$KEEL_HA_DNS_UPDATE_CMD" "$_du_ip" >/dev/null 2>&1; then
      warn "DNS update command failed for $_du_ip"
      return 1
    fi
    return 0
  fi
  if ! _du_out=$(cf_api_with_fallback "$NODE" update "$_du_ip" 2>&1); then
    warn "DNS update failed: $(printf '%s' "$_du_out" | tr '\n' ' ')"
    return 1
  fi
}

ensure_dns_points_to_self() {
  _ed_term="${1:-$HA_TERM}"
  if [ "${KEEL_HA_DNS_DISABLE:-0}" = "1" ]; then
    return 0
  fi
  if ! is_leader_for_term "$_ed_term" require_lease; then
    warn "DNS refresh skipped on $NODE: term $_ed_term is not the active leader"
    return 1
  fi
  if ! _cur=$(dns_read_ip); then
    return 1
  fi
  if [ "$_cur" = "$SELF_IP" ]; then
    return 0
  fi
  if ! is_leader_for_term "$_ed_term" require_lease; then
    warn "DNS refresh aborted on $NODE before update: leadership changed"
    return 1
  fi
  log "updating DNS $DOMAIN -> $SELF_IP (currently ${_cur:-unknown})"
  if ! dns_update_ip "$SELF_IP"; then
    warn "DNS update failed on $NODE; will retry"
    return 1
  fi
  if ! is_leader_for_term "$_ed_term" require_lease; then
    warn "DNS update on $NODE raced with a leadership change; new leader will reconcile"
    return 1
  fi
  return 0
}

track_background_worker() {
  case "${1:-}" in
    ""|*[!0-9]*) return 0 ;;
  esac
  BG_WORKER_PIDS="${BG_WORKER_PIDS:-} $1"
}

reap_background_workers() {
  _rb_keep=""
  for _rb_pid in ${BG_WORKER_PIDS:-}; do
    _rb_done=0
    if ! kill -0 "$_rb_pid" 2>/dev/null; then
      _rb_done=1
    else
      _rb_st=$(ps -o stat= -p "$_rb_pid" 2>/dev/null | tr -d ' ' || true)
      case "$_rb_st" in
        Z*) _rb_done=1 ;;
      esac
    fi
    if [ "$_rb_done" = "1" ]; then
      wait "$_rb_pid" 2>/dev/null || true
    else
      _rb_keep="$_rb_keep $_rb_pid"
    fi
  done
  BG_WORKER_PIDS="${_rb_keep# }"
}

schedule_dns_refresh() {
  reap_background_workers
  _sd_term="${1:-$HA_TERM}"
  _sd_verify="${2:-0}"
  _sd_lock="$KEEL_HA_STATE_DIR/dns.lock"
  _sd_token="${_sd_term}.$$.$(now_epoch)"
  # A live worker may spend CF_API_TIMEOUT on the provider plus DNS_SETTLE on
  # reconciliation after writing its token. All liveness checks must allow that
  # full budget before treating an alive PID/token as stale and reclaiming.
  _sd_stale=$((DNS_LOCK_STALE_SECS + DNS_SETTLE_SECS + (CF_API_TIMEOUT_SECS + 2 * SSH_TIMEOUT_SECS) * 5))
  _sd_got=0
  if mkdir -m 0700 "$_sd_lock" 2>/dev/null; then
    _sd_got=1
  else
    _sd_wait=0
    _sd_pid=""
    _sd_owner=""
    while [ "$_sd_wait" -lt 10 ]; do
      _sd_pid=$(cat "$_sd_lock/pid" 2>/dev/null || true)
      _sd_owner=$(cat "$_sd_lock/owner" 2>/dev/null || true)
      case "$_sd_pid" in ""|*[!0-9]*) _sd_pid="" ;; esac
      case "$_sd_owner" in ""|*[!0-9]*) _sd_owner="" ;; esac
      _sd_live=0
      _sd_tok=$(cat "$_sd_lock/token" 2>/dev/null || true)
      _sd_ts="${_sd_tok##*.}"
      case "$_sd_ts" in ""|*[!0-9]*) _sd_ts="" ;; esac
      if [ -n "$_sd_pid" ]; then
        if kill -0 "$_sd_pid" 2>/dev/null; then
          if [ -z "$_sd_ts" ] || [ $(( $(now_epoch) - _sd_ts )) -lt "$_sd_stale" ]; then
            _sd_live=1
          fi
        fi
      elif [ -n "$_sd_owner" ] && kill -0 "$_sd_owner" 2>/dev/null; then
        # The owner is the daemon, not the worker. Only treat it as a live
        # owner during the short window before the worker records its pid;
        # a dead worker must not leave the lock wedged for the daemon lifetime.
        if [ -z "$_sd_ts" ] || [ $(( $(now_epoch) - _sd_ts )) -lt "$_sd_stale" ]; then
          _sd_live=1
        fi
      fi
      if [ "$_sd_live" = "1" ]; then
        if [ "$_sd_verify" = "1" ]; then
          warn "DNS refresh worker already active on $NODE; cannot verify initial update"
          return 1
        fi
        return 0
      fi
      if [ -n "$_sd_pid" ] || [ -n "$_sd_owner" ]; then
        break
      fi
      sleep 0.2 2>/dev/null || sleep 1
      _sd_wait=$((_sd_wait + 1))
    done
    if [ -z "$_sd_pid" ] && [ -z "$_sd_owner" ]; then
      # The lock directory is created before its owner/token files are written.
      # Do not reclaim an ownerless directory until its mtime is older than the
      # stale threshold, otherwise a slow acquirer can have its live lock removed
      # in that window.
      _sd_mtime=$(stat -c '%Y' "$_sd_lock" 2>/dev/null || stat -f '%m' "$_sd_lock" 2>/dev/null || true)
      case "$_sd_mtime" in ""|*[!0-9]*) _sd_mtime=0 ;; esac
      if [ "$_sd_mtime" -eq 0 ] || [ $(( $(now_epoch) - _sd_mtime )) -lt "$_sd_stale" ]; then
        if [ "$_sd_verify" = "1" ]; then
          warn "DNS refresh lock on $NODE is still initializing; cannot verify initial update"
          return 1
        fi
        return 0
      fi
      warn "DNS refresh lock on $NODE has no live or recorded owner after stale threshold; reclaiming stale lock"
    fi
    _sd_reclaim="$KEEL_HA_STATE_DIR/dns.lock.reclaim"
    _sd_reclaim_ok=0
    if mkdir -m 0700 "$_sd_reclaim" 2>/dev/null; then
      _sd_reclaim_ok=1
    else
      _sd_reclaim_owner=$(cat "$_sd_reclaim/owner" 2>/dev/null || true)
      case "$_sd_reclaim_owner" in ""|*[!0-9]*) _sd_reclaim_owner="" ;; esac
      _sd_reclaim_mtime=$(stat -c '%Y' "$_sd_reclaim" 2>/dev/null || stat -f '%m' "$_sd_reclaim" 2>/dev/null || true)
      case "$_sd_reclaim_mtime" in ""|*[!0-9]*) _sd_reclaim_mtime=0 ;; esac
      _sd_reclaim_stale="$DNS_LOCK_STALE_SECS"
      case "$_sd_reclaim_stale" in ""|*[!0-9]*) _sd_reclaim_stale=30 ;; esac
      _sd_reclaim_dead=0
      if [ -n "$_sd_reclaim_owner" ] && ! kill -0 "$_sd_reclaim_owner" 2>/dev/null; then
        _sd_reclaim_dead=1
      fi
      if [ "$_sd_reclaim_dead" = "1" ] || { [ "$_sd_reclaim_mtime" -gt 0 ] && [ $(( $(now_epoch) - _sd_reclaim_mtime )) -ge "$_sd_reclaim_stale" ]; }; then
        warn "DNS refresh reclaim mutex on $NODE is stale; reclaiming"
        rm -f "$_sd_reclaim/owner" 2>/dev/null || true
        rmdir "$_sd_reclaim" 2>/dev/null || true
        if mkdir -m 0700 "$_sd_reclaim" 2>/dev/null; then
          _sd_reclaim_ok=1
        fi
      fi
    fi
    if [ "$_sd_reclaim_ok" != "1" ]; then
      if [ "$_sd_verify" = "1" ]; then
        warn "DNS refresh lock reclaim already in progress on $NODE; cannot verify initial update"
        return 1
      fi
      return 0
    fi
    if ! printf '%s\n' "$$" > "$_sd_reclaim/owner" 2>/dev/null; then
      rm -f "$_sd_reclaim/owner" 2>/dev/null || true
      rmdir "$_sd_reclaim" 2>/dev/null || true
      return 1
    fi
    # Re-check under the reclaim mutex: another process may have replaced the
    # stale lock or published a new owner since the wait loop above.
    _sd_pid2=$(cat "$_sd_lock/pid" 2>/dev/null || true)
    _sd_owner2=$(cat "$_sd_lock/owner" 2>/dev/null || true)
    case "$_sd_pid2" in ""|*[!0-9]*) _sd_pid2="" ;; esac
    case "$_sd_owner2" in ""|*[!0-9]*) _sd_owner2="" ;; esac
    _sd_live2=0
    _sd_tok2=$(cat "$_sd_lock/token" 2>/dev/null || true)
    _sd_ts2="${_sd_tok2##*.}"
    case "$_sd_ts2" in ""|*[!0-9]*) _sd_ts2="" ;; esac
    if [ -n "$_sd_pid2" ]; then
      if kill -0 "$_sd_pid2" 2>/dev/null; then
        if [ -z "$_sd_ts2" ] || [ $(( $(now_epoch) - _sd_ts2 )) -lt "$_sd_stale" ]; then
          _sd_live2=1
        fi
      fi
    elif [ -n "$_sd_owner2" ] && kill -0 "$_sd_owner2" 2>/dev/null; then
      if [ -z "$_sd_ts2" ] || [ $(( $(now_epoch) - _sd_ts2 )) -lt "$_sd_stale" ]; then
        _sd_live2=1
      fi
    fi
    if [ "$_sd_live2" = "1" ]; then
      rm -f "$_sd_reclaim/owner" 2>/dev/null || true
      rmdir "$_sd_reclaim" 2>/dev/null || true
      if [ "$_sd_verify" = "1" ]; then
        warn "DNS refresh worker already active on $NODE; cannot verify initial update"
        return 1
      fi
      return 0
    fi
    rm -rf "$_sd_lock" 2>/dev/null || true
    if ! mkdir -m 0700 "$_sd_lock" 2>/dev/null; then
      rm -f "$_sd_reclaim/owner" 2>/dev/null || true
      rmdir "$_sd_reclaim" 2>/dev/null || true
      return 1
    fi
    if ! printf '%s\n' "$_sd_token" > "$_sd_lock/token" 2>/dev/null || ! printf '%s\n' "$$" > "$_sd_lock/owner" 2>/dev/null; then
      rm -rf "$_sd_lock" 2>/dev/null || true
      rm -f "$_sd_reclaim/owner" 2>/dev/null || true
      rmdir "$_sd_reclaim" 2>/dev/null || true
      return 1
    fi
    rm -f "$_sd_reclaim/owner" 2>/dev/null || true
    rmdir "$_sd_reclaim" 2>/dev/null || true
    _sd_got=1
  fi
  [ "$_sd_got" = "1" ] || return 1
  if ! printf '%s\n' "$_sd_token" > "$_sd_lock/token" 2>/dev/null || ! printf '%s\n' "$$" > "$_sd_lock/owner" 2>/dev/null; then
    rm -rf "$_sd_lock" 2>/dev/null || true
    return 1
  fi
  (
    _sd_wait=0
    while [ ! -s "$_sd_lock/pid" ] && [ "$_sd_wait" -lt 50 ]; do
      [ -d "$_sd_lock" ] || exit 1
      sleep 0.1 2>/dev/null || sleep 1
      _sd_wait=$((_sd_wait + 1))
    done
    _sd_rc=0
    ensure_dns_points_to_self "$_sd_term" || _sd_rc=$?
    if [ "$_sd_rc" -eq 0 ] && [ "$_sd_verify" = "1" ]; then
      # A stale worker from a deposed leader can land its PUT asynchronously
      # after the new leader's initial update. Wait out the oldest request
      # timeout, then always re-read/reconcile (including custom read commands).
      _sd_settle="$DNS_SETTLE_SECS"
      [ "$_sd_settle" -gt 0 ] && sleep "$_sd_settle"
      ensure_dns_points_to_self "$_sd_term" || _sd_rc=$?
    fi
    if ! lock_state; then
      warn "cannot lock state to record DNS result on $NODE"
      [ "$_sd_rc" -eq 0 ] && _sd_rc=1
    else
      load_state
      if [ "$HA_ROLE" = "leader" ] && [ "$HA_LEADER" = "$NODE" ] && [ "$HA_TERM" = "$_sd_term" ] && [ "$HA_LEASE_UNTIL" -gt "$(now_epoch)" ]; then
        if [ "$_sd_rc" -eq 0 ]; then
          HA_LAST_DNS_CHECK=$(now_epoch)
        else
          HA_LAST_DNS_CHECK=0
        fi
        save_state
      fi
      unlock_state
    fi
    if [ "$(cat "$_sd_lock/token" 2>/dev/null || true)" = "$_sd_token" ]; then
      rm -rf "$_sd_lock" 2>/dev/null || true
    fi
    exit "$_sd_rc"
  ) &
  _sd_worker=$!
  if ! printf '%s\n' "$_sd_worker" > "$_sd_lock/pid" 2>/dev/null; then
    kill "$_sd_worker" 2>/dev/null || true
    wait "$_sd_worker" 2>/dev/null || true
    if [ "$(cat "$_sd_lock/token" 2>/dev/null || true)" = "$_sd_token" ]; then
      rm -rf "$_sd_lock" 2>/dev/null || true
    fi
    return 1
  fi
  track_background_worker "$_sd_worker"
  return 0
}

validate_transfer_arg() {
  _ta="$1"
  case "$_ta" in
    ""|*[!A-Za-z0-9._=:/+-]*) die "Unsafe transfer argument: '$_ta'" ;;
  esac
}

ha_ssh_command() {
  _hc_node="$1"
  _hc_remote="$2"
  if [ -n "${KEEL_HA_SSH_HOOK:-}" ]; then
    KEEL_HA_HOOK_SOURCE="$NODE" "$KEEL_HA_SSH_HOOK" "$_hc_node" "$_hc_remote"
    return $?
  fi
  _hc_target=$(ssh_target_for "$_hc_node")
  validate_ssh_target "$_hc_target"
  set -f
  # shellcheck disable=SC2086
  set -- $SSH_OPTS $_hc_target "$_hc_remote"
  set +f
  _hc_timeout="$SSH_TIMEOUT_SECS"
  if [ -n "${HA_CALL_DEADLINE_EPOCH:-}" ] && [ "${HA_CALL_DEADLINE_EPOCH:-0}" -gt 0 ]; then
    _hc_rem=$((HA_CALL_DEADLINE_EPOCH - $(now_epoch)))
    [ "$_hc_rem" -lt 1 ] && _hc_rem=1
    [ "$_hc_rem" -lt "$_hc_timeout" ] && _hc_timeout="$_hc_rem"
  fi
  with_timeout "$_hc_timeout" ssh -n "$@"
}

ha_ssh_command_io() {
  _hc_node="$1"
  _hc_remote="$2"
  if [ -n "${KEEL_HA_SSH_HOOK:-}" ]; then
    KEEL_HA_HOOK_SOURCE="$NODE" "$KEEL_HA_SSH_HOOK" "$_hc_node" "$_hc_remote"
    return $?
  fi
  _hc_target=$(ssh_target_for "$_hc_node")
  validate_ssh_target "$_hc_target"
  set -f
  # shellcheck disable=SC2086
  set -- $SSH_OPTS $_hc_target "$_hc_remote"
  set +f
  _hc_timeout="$SSH_TIMEOUT_SECS"
  if [ -n "${HA_CALL_DEADLINE_EPOCH:-}" ] && [ "${HA_CALL_DEADLINE_EPOCH:-0}" -gt 0 ]; then
    _hc_rem=$((HA_CALL_DEADLINE_EPOCH - $(now_epoch)))
    [ "$_hc_rem" -lt 1 ] && _hc_rem=1
    [ "$_hc_rem" -lt "$_hc_timeout" ] && _hc_timeout="$_hc_rem"
  fi
  with_timeout "$_hc_timeout" ssh "$@"
}

peer_call() {
  _pc_node="$1"
  shift
  _pc_args=""
  for _pc_a in "$@"; do
    validate_transfer_arg "$_pc_a"
    _pc_args="$_pc_args $_pc_a"
  done
  _pc_base="env KEEL_HA_NODE=$_pc_node KEEL_HA_CALLER=$NODE $REMOTE_SCRIPT --node $_pc_node peer$_pc_args"
  if is_sudo_host "$_pc_node"; then
    # Capture sshd's SSH_CONNECTION in the remote shell before sudo env_reset.
    _pc_base="sudo -n env KEEL_HA_NODE=$_pc_node KEEL_HA_CALLER=$NODE KEEL_HA_SSH_CONNECTION=\"\$SSH_CONNECTION\" $REMOTE_SCRIPT --node $_pc_node peer$_pc_args"
  fi
  ha_ssh_command "$_pc_node" "$_pc_base"
}

peer_call_io() {
  _pc_node="$1"
  shift
  _pc_args=""
  for _pc_a in "$@"; do
    validate_transfer_arg "$_pc_a"
    _pc_args="$_pc_args $_pc_a"
  done
  _pc_base="env KEEL_HA_NODE=$_pc_node KEEL_HA_CALLER=$NODE $REMOTE_SCRIPT --node $_pc_node peer$_pc_args"
  if is_sudo_host "$_pc_node"; then
    # Capture sshd's SSH_CONNECTION in the remote shell before sudo env_reset.
    _pc_base="sudo -n env KEEL_HA_NODE=$_pc_node KEEL_HA_CALLER=$NODE KEEL_HA_SSH_CONNECTION=\"\$SSH_CONNECTION\" $REMOTE_SCRIPT --node $_pc_node peer$_pc_args"
  fi
  ha_ssh_command_io "$_pc_node" "$_pc_base"
}

peer_probe() {
  load_state
  printf 'role=%s term=%s leader=%s lease_until=%s voted_term=%s voted_for=%s now=%s\n' \
    "$HA_ROLE" "$HA_TERM" "${HA_LEADER:--}" "$HA_LEASE_UNTIL" "$HA_VOTED_TERM" "${HA_VOTED_FOR:--}" "$(now_epoch)"
}

# A leader heartbeat is accepted for a new/different leader only when it proves
# a majority of the current cluster persisted a vote/leadership for that leader
# in the claimed term. Never assume the sender's own vote and probe every peer,
# including the claimed leader: a node must present real persisted state (its
# own vote record or itself as leader in that term) to count.
heartbeat_has_quorum_proof() {
  _hq_term="$1"
  _hq_leader="$2"
  _hq_local_vote="${3:-0}"
  _hq_votes=0
  if [ "$_hq_local_vote" = "1" ]; then
    _hq_votes=1
  fi
  for _hq_peer in $CLUSTER_HOSTS; do
    [ "$_hq_peer" = "$NODE" ] && continue
    _hq_out=""
    _hq_out=$(peer_call "$_hq_peer" probe 2>/dev/null) || continue
    _hq_rt=$(probe_field "$_hq_out" term)
    _hq_rl=$(probe_field "$_hq_out" leader)
    _hq_vt=$(probe_field "$_hq_out" voted_term)
    _hq_vf=$(probe_field "$_hq_out" voted_for)
    case "$_hq_rt" in ""|*[!0-9]*) continue ;; esac
    if [ "$_hq_vt" = "$_hq_term" ] && [ "$_hq_vf" = "$_hq_leader" ]; then
      _hq_votes=$((_hq_votes + 1))
    elif [ "$_hq_peer" = "$_hq_leader" ] && [ "$_hq_rt" -ge "$_hq_term" ] && [ "$_hq_rl" = "$_hq_leader" ]; then
      _hq_votes=$((_hq_votes + 1))
    fi
    if [ "$_hq_votes" -ge "$MAJORITY" ]; then
      return 0
    fi
  done
  [ "$_hq_votes" -ge "$MAJORITY" ]
}

peer_heartbeat() {
  [ "$#" -eq 3 ] || die "peer heartbeat requires term leader lease_until"
  _ph_term="$1" _ph_leader="$2" _ph_lease="$3"
  # _ph_lease is validated for wire compatibility; followers recompute their
  # local fence deadline from their own clock + LEASE_SECS, never the sender's.
  [ "${KEEL_HA_CALLER:-}" = "$_ph_leader" ] || { printf 'REJECT caller\n'; return 1; }
  caller_source_ok "$_ph_leader" || { printf 'REJECT source\n'; return 1; }
  [ "$_ph_leader" != "$NODE" ] || { printf 'REJECT self\n'; return 1; }
  case "$_ph_term" in ""|*[!0-9]*) die "invalid heartbeat term" ;; esac
  case "$_ph_lease" in ""|*[!0-9]*) die "invalid heartbeat lease" ;; esac
  [ "${#_ph_term}" -le 18 ] && [ "${#_ph_lease}" -le 18 ] || die "oversized heartbeat term or lease"
  in_word_list "$_ph_leader" "$CLUSTER_HOSTS" || die "unknown heartbeat leader: $_ph_leader"
  lock_state || { printf 'REJECT busy\n'; return 1; }
  load_state
  _ph_now=$(now_epoch)
  if [ "$_ph_term" -lt "$HA_TERM" ]; then
    _ph_local_term="$HA_TERM"
    unlock_state
    printf 'REJECT term=%s\n' "$_ph_local_term"
    return 1
  fi
  _ph_proof_ok=0
  if [ "$_ph_leader" != "$NODE" ] && ! { [ "$HA_LEADER" = "$_ph_leader" ] && [ "$HA_TERM" = "$_ph_term" ]; }; then
    _ph_local_vote=0
    if [ "$HA_VOTED_TERM" -eq "$_ph_term" ] && [ "$HA_VOTED_FOR" = "$_ph_leader" ]; then
      _ph_local_vote=1
    fi
    unlock_state
    if ! heartbeat_has_quorum_proof "$_ph_term" "$_ph_leader" "$_ph_local_vote"; then
      unlock_state 2>/dev/null || true
      printf 'REJECT no_quorum\n'
      return 1
    fi
    _ph_proof_ok=1
    lock_state || { printf 'REJECT busy\n'; return 1; }
    load_state
    _ph_now=$(now_epoch)
    if [ "$_ph_term" -lt "$HA_TERM" ]; then
      _ph_local_term="$HA_TERM"
      unlock_state
      printf 'REJECT term=%s\n' "$_ph_local_term"
      return 1
    fi
  fi
  if [ "$_ph_proof_ok" != "1" ] && [ "$_ph_leader" != "$NODE" ]; then
    if ! { [ "$HA_LEADER" = "$_ph_leader" ] && [ "$HA_TERM" = "$_ph_term" ]; }; then
      unlock_state
      printf 'REJECT retry\n'
      return 1
    fi
  fi
  _ph_fence=0
  if ! stop_service_and_fence; then
    unlock_state
    printf 'REJECT fence_failed\n'
    return 1
  fi
  HA_ROLE="follower"
  if [ "$_ph_term" -gt "$HA_TERM" ]; then
    HA_TERM="$_ph_term"
    HA_VOTED_TERM="$_ph_term"
    HA_VOTED_FOR="$_ph_leader"
  else
    HA_VOTED_TERM="$_ph_term"
    HA_VOTED_FOR="$_ph_leader"
  fi
  HA_LEADER="$_ph_leader"
  HA_LEASE_UNTIL=$((_ph_now + LEASE_SECS))
  HA_LAST_HEARTBEAT="$_ph_now"
  HA_QUORUM_LOST_SINCE=0
  warn "fenced local service and accepted heartbeat from $_ph_leader"
  save_state
  unlock_state
  printf 'OK term=%s leader=%s lease_until=%s\n' "$HA_TERM" "$HA_LEADER" "$HA_LEASE_UNTIL"
}

peer_vote() {
  [ "$#" -eq 3 ] || die "peer vote requires term candidate state_epoch"
  _pv_term="$1" _pv_cand="$2" _pv_epoch="$3"
  [ "${KEEL_HA_CALLER:-}" = "$_pv_cand" ] || { printf 'DENY caller\n'; return 1; }
  caller_source_ok "$_pv_cand" || { printf 'DENY source\n'; return 1; }
  case "$_pv_term" in ""|*[!0-9]*) die "invalid vote term" ;; esac
  case "$_pv_epoch" in ""|*[!0-9]*) die "invalid vote state epoch" ;; esac
  [ "${#_pv_term}" -le 18 ] && [ "${#_pv_epoch}" -le 18 ] || die "oversized vote term or state epoch"
  in_word_list "$_pv_cand" "$CLUSTER_HOSTS" || die "unknown candidate: $_pv_cand"
  lock_state || { printf 'DENY busy\n'; return 1; }
  load_state
  _pv_now=$(now_epoch)
  if [ -n "$_pv_epoch" ] && [ "$_pv_epoch" -lt "$HA_STATE_EPOCH" ]; then
    unlock_state
    printf 'DENY stale_state=%s\n' "$HA_STATE_EPOCH"
    return 1
  fi
  if [ "$_pv_term" -lt "$HA_TERM" ]; then
    _pv_local="$HA_TERM"
    unlock_state
    printf 'DENY term=%s\n' "$_pv_local"
    return 1
  fi
  if [ "$_pv_term" -gt $((HA_TERM + 1)) ]; then
    _pv_local="$HA_TERM"
    unlock_state
    printf 'DENY term_jump=%s\n' "$_pv_local"
    return 1
  fi
  if [ "$_pv_term" -eq "$HA_TERM" ]; then
    if [ "$HA_VOTED_TERM" -eq "$_pv_term" ] && [ "$HA_VOTED_FOR" = "$_pv_cand" ]; then
      if ! stop_service_and_fence; then
        unlock_state
        printf 'DENY fence_failed\n'
        return 1
      fi
      HA_ROLE="follower"
      HA_LAST_HEARTBEAT="$_pv_now"
      save_state
      _pv_out="GRANT term=$_pv_term candidate=$_pv_cand"
      unlock_state
      printf '%s\n' "$_pv_out"
      return 0
    fi
    if [ "$HA_VOTED_TERM" -eq "$_pv_term" ] && [ -n "$HA_VOTED_FOR" ] && [ "$HA_VOTED_FOR" != "$_pv_cand" ]; then
      unlock_state
      printf 'DENY voted=%s\n' "$HA_VOTED_FOR"
      return 1
    fi
    if [ "$HA_ROLE" = "leader" ] && [ "$HA_LEADER" = "$NODE" ]; then
      unlock_state
      printf 'DENY leader=%s\n' "$NODE"
      return 1
    fi
    if [ -n "$HA_LEADER" ] && [ "$_pv_now" -lt "$HA_LEASE_UNTIL" ] && [ "$HA_LEADER" != "$_pv_cand" ]; then
      unlock_state
      printf 'DENY leader=%s\n' "$HA_LEADER"
      return 1
    fi
    if ! stop_service_and_fence; then
      unlock_state
      printf 'DENY fence_failed\n'
      return 1
    fi
    HA_ROLE="follower"
    HA_VOTED_TERM="$_pv_term"
    HA_VOTED_FOR="$_pv_cand"
    HA_LAST_HEARTBEAT="$_pv_now"
    save_state
    unlock_state
    printf 'GRANT term=%s candidate=%s\n' "$_pv_term" "$_pv_cand"
    return 0
  fi
  # term > local term
  if [ "$HA_ROLE" != "leader" ] && [ -n "$HA_LEADER" ] && [ "$_pv_now" -lt "$HA_LEASE_UNTIL" ] && [ "$HA_LEADER" != "$_pv_cand" ]; then
    unlock_state
    printf 'DENY leader=%s\n' "$HA_LEADER"
    return 1
  fi
  if [ "$HA_ROLE" = "leader" ]; then
    # A healthy leader with a valid lease does not step down on a single
    # peer's higher-term claim; a partitioned/skewed candidate must wait for
    # the lease to expire or for this node to observe quorum loss.
    if [ "$HA_QUORUM_LOST_SINCE" -eq 0 ] && [ "$_pv_now" -lt "$HA_LEASE_UNTIL" ]; then
      unlock_state
      printf 'DENY leader=%s\n' "$NODE"
      return 1
    fi
    if ! stop_service_and_fence; then
      unlock_state
      printf 'DENY fence_failed\n'
      return 1
    fi
  fi
  if ! stop_service_and_fence; then
    unlock_state
    printf 'DENY fence_failed\n'
    return 1
  fi
  HA_TERM="$_pv_term"
  HA_VOTED_TERM="$_pv_term"
  HA_VOTED_FOR="$_pv_cand"
  HA_LEADER=""
  HA_LEASE_UNTIL=0
  HA_LAST_HEARTBEAT="$_pv_now"
  HA_ROLE="follower"
  HA_QUORUM_LOST_SINCE=0
  save_state
  unlock_state
  warn "stepped down while granting vote to $_pv_cand"
  printf 'GRANT term=%s candidate=%s\n' "$_pv_term" "$_pv_cand"
}

peer_release() {
  [ "$#" -eq 2 ] || die "peer release requires term leader"
  _pr_term="$1" _pr_leader="$2"
  case "$_pr_term" in ""|*[!0-9]*) die "invalid release term" ;; esac
  in_word_list "$_pr_leader" "$CLUSTER_HOSTS" || die "unknown release leader: $_pr_leader"
  if [ "${KEEL_HA_CALLER:-}" != "$_pr_leader" ]; then
    printf 'REJECT caller\n'
    return 1
  fi
  caller_source_ok "$_pr_leader" || { printf 'REJECT source\n'; return 1; }
  lock_state || { printf 'REJECT busy\n'; return 1; }
  load_state
  _pr_now=$(now_epoch)
  if [ "$HA_LEADER" = "$_pr_leader" ] && [ "$_pr_term" -ge "$HA_TERM" ]; then
    HA_LEADER=""
    HA_LEASE_UNTIL=0
    HA_LAST_HEARTBEAT="$_pr_now"
    if [ "$HA_ROLE" = "leader" ] && [ "$_pr_leader" = "$NODE" ]; then
      HA_ROLE="follower"
    fi
    save_state
    unlock_state
    printf 'OK term=%s\n' "$HA_TERM"
    return 0
  fi
  unlock_state
  printf 'IGNORED term=%s leader=%s\n' "$HA_TERM" "${HA_LEADER:--}"
}

peer_sync_receive() {
  [ "$#" -eq 3 ] || die "peer sync-receive requires expected_hash epoch term"
  _ps_expected="$1" _ps_epoch_arg="$2" _ps_term="$3"
  case "$_ps_expected" in *[!0-9a-f]*|"") die "invalid sync hash" ;; esac
  [ "${#_ps_expected}" -eq 64 ] || die "invalid sync hash length"
  case "$_ps_epoch_arg" in ""|*[!0-9]*) die "invalid sync epoch" ;; esac
  case "$_ps_term" in ""|*[!0-9]*) die "invalid sync term" ;; esac
  [ "${#_ps_epoch_arg}" -le 18 ] && [ "${#_ps_term}" -le 18 ] || die "oversized sync epoch or term"
  _ps_caller="${KEEL_HA_CALLER:-}"
  if [ -z "$_ps_caller" ] || ! in_word_list "$_ps_caller" "$CLUSTER_HOSTS"; then
    die "unauthorized sync caller: ${_ps_caller:-unset}"
  fi
  caller_source_ok "$_ps_caller" || die "unauthorized sync source: ${KEEL_HA_SSH_CONNECTION:-${SSH_CONNECTION:-unset}}"
  # Authenticate caller/leader/term before reading or unpacking attacker data.
  lock_state || { warn "cannot lock state for sync-receive auth"; return 1; }
  load_state
  if [ "$HA_LEADER" != "$_ps_caller" ] || [ "$HA_TERM" -ne "$_ps_term" ]; then
    warn "refusing sync from non-leader $_ps_caller term=$_ps_term (local leader=${HA_LEADER:--} term=$HA_TERM)"
    unlock_state
    return 1
  fi
  if [ "$_ps_epoch_arg" -lt "$HA_STATE_EPOCH" ]; then
    warn "refusing stale state sync epoch=$_ps_epoch_arg local_epoch=$HA_STATE_EPOCH"
    unlock_state
    return 1
  fi
  unlock_state
  mkdir -p "$KEEL_HA_STATE_DIR"
  _ps_stage=$(mktemp -d "$KEEL_HA_STATE_DIR/sync.XXXXXX")
  _ps_archive=$(mktemp "$KEEL_HA_STATE_DIR/sync-archive.XXXXXX")
  _ps_bak=""
  _ps_list="$_ps_stage/.members"
  _ps_cleanup() { rm -rf "$_ps_stage" "$_ps_archive" ${_ps_bak:+"$_ps_bak"} 2>/dev/null || true; }
  _ps_restore_bak() {
    for _ps_pair in "manifest:$KEEL_HA_MANIFEST" "noise-key:$KEEL_HA_NOISE_KEY" "state:$KEEL_HA_CONTROL_STATE_FILE"; do
      _ps_name="${_ps_pair%%:*}"
      _ps_dst="${_ps_pair#*:}"
      if [ -f "$_ps_bak/existing.$_ps_name" ]; then
        cp -p "$_ps_bak/$_ps_name" "$_ps_dst" 2>/dev/null || warn "failed to restore prior $_ps_name"
      elif [ -f "$_ps_bak/installed.$_ps_name" ]; then
        rm -f "$_ps_dst" 2>/dev/null || true
      fi
      fsync_path "$_ps_dst" file >/dev/null 2>&1 || true
    done
    fsync_path "$(dirname "$KEEL_HA_MANIFEST")" dir >/dev/null 2>&1 || true
    fsync_path "$(dirname "$KEEL_HA_NOISE_KEY")" dir >/dev/null 2>&1 || true
    fsync_path "$(dirname "$KEEL_HA_CONTROL_STATE_FILE")" dir >/dev/null 2>&1 || true
  }
  trap _ps_cleanup EXIT HUP INT TERM
  if ! dd of="$_ps_archive" bs=65536 count=256 2>/dev/null; then
    warn "failed to read sync archive"
    return 1
  fi
  if [ "$(wc -c < "$_ps_archive")" -ge 16777216 ]; then
    warn "sync archive exceeds 16 MiB limit"
    return 1
  fi
  if ! tar -tf "$_ps_archive" > "$_ps_list" 2>/dev/null; then
    warn "failed to list sync archive"
    return 1
  fi
  _ps_seen_names=" "
  _ps_count=0
  while IFS= read -r _ps_member; do
    case "$_ps_member" in
      manifest|noise-key|state|version) ;;
      *) warn "refusing unexpected sync archive member: $_ps_member"; return 1 ;;
    esac
    case "$_ps_seen_names" in *" $_ps_member "*) warn "refusing duplicate sync archive member: $_ps_member"; return 1 ;; esac
    _ps_seen_names="$_ps_seen_names$_ps_member "
    _ps_count=$((_ps_count + 1))
  done < "$_ps_list"
  [ "$_ps_count" -le 4 ] || { warn "sync archive has too many members"; return 1; }
  if ! tar -tvf "$_ps_archive" 2>/dev/null | awk '{ if (substr($1,1,1) != "-") bad=1; if ($NF != "manifest" && $NF != "noise-key" && $NF != "state" && $NF != "version") bad=1 } END { exit bad ? 1 : 0 }'; then
    warn "refusing non-regular or unexpected sync archive entry"
    return 1
  fi
  if ! tar -xf "$_ps_archive" -C "$_ps_stage"; then
    warn "failed to extract sync archive"
    return 1
  fi
  for _ps_req in manifest noise-key state version; do
    _ps_req_file="$_ps_stage/$_ps_req"
    if [ ! -f "$_ps_req_file" ] || [ -L "$_ps_req_file" ]; then
      warn "sync archive missing required member: $_ps_req"
      return 1
    fi
  done
  if [ ! -s "$_ps_stage/manifest" ]; then
    warn "sync archive has empty manifest"
    return 1
  fi
  _ps_noise_norm=$(tr -d '\r\n' < "$_ps_stage/noise-key")
  case "$_ps_noise_norm" in
    privkey:*)
      _ps_noise_hex="${_ps_noise_norm#privkey:}"
      case "$_ps_noise_hex" in
        ""|*[!0-9a-fA-F]*) warn "invalid noise key in sync archive"; return 1 ;;
      esac
      [ "${#_ps_noise_hex}" -eq 64 ] || { warn "invalid noise key length in sync archive"; return 1; }
      ;;
    *) warn "invalid noise key in sync archive"; return 1 ;;
  esac
  _ps_version_norm=$(tr -d '\r\n' < "$_ps_stage/version")
  [ "$_ps_version_norm" = "$_ps_epoch_arg" ] || { warn "sync version/file epoch mismatch"; return 1; }
  if [ -f "$_ps_stage/state" ]; then
    if ! command -v python3 >/dev/null 2>&1; then
      warn "cannot validate control state JSON: python3 unavailable"
      return 1
    fi
    if ! python3 -c 'import json,sys; json.load(open(sys.argv[1], "r", encoding="utf-8"))' "$_ps_stage/state" >/dev/null 2>&1; then
      warn "invalid control state JSON in sync archive"
      return 1
    fi
  fi
  _ps_actual=""
  for _ps_name in manifest noise-key state version; do
    _ps_file="$_ps_stage/$_ps_name"
    if [ -e "$_ps_file" ] || [ -L "$_ps_file" ]; then
      if [ -L "$_ps_file" ] || [ ! -f "$_ps_file" ]; then
        warn "refusing non-regular synced file: $_ps_name"
        return 1
      fi
      _ps_actual="$_ps_actual
$_ps_name:$(local_sha256 "$_ps_file")"
    fi
  done
  _ps_actual_hash=$(printf '%s\n' "$_ps_actual" | file_sha256_stdin)
  if [ "$_ps_actual_hash" != "$_ps_expected" ]; then
    warn "sync checksum mismatch (expected $_ps_expected, got $_ps_actual_hash)"
    return 1
  fi
  _ps_content=""
  for _ps_name in manifest noise-key state; do
    _ps_file="$_ps_stage/$_ps_name"
    if [ -f "$_ps_file" ]; then
      _ps_content="$_ps_content
$_ps_name:$(local_sha256 "$_ps_file")"
    fi
  done
  _ps_content_hash=$(printf '%s\n' "$_ps_content" | file_sha256_stdin)
  lock_state || { warn "cannot lock state for sync-receive"; return 1; }
  load_state
  if [ "$HA_LEADER" != "$_ps_caller" ] || [ "$HA_TERM" -ne "$_ps_term" ]; then
    warn "refusing sync from non-leader $_ps_caller term=$_ps_term (local leader=${HA_LEADER:--} term=$HA_TERM)"
    unlock_state
    return 1
  fi
  if [ "$_ps_epoch_arg" -lt "$HA_STATE_EPOCH" ]; then
    warn "refusing stale state sync epoch=$_ps_epoch_arg local_epoch=$HA_STATE_EPOCH"
    unlock_state
    return 1
  fi
  if [ "$_ps_epoch_arg" -eq "$HA_STATE_EPOCH" ]; then
    if [ "$HA_STATE_DIGEST" = "$_ps_content_hash" ]; then
      unlock_state
      printf 'SYNCED %s\n' "$_ps_actual_hash"
      return 0
    fi
    warn "refusing conflicting state sync at equal epoch=$_ps_epoch_arg"
    unlock_state
    return 1
  fi
  for _ps_pair in "manifest:$KEEL_HA_MANIFEST" "noise-key:$KEEL_HA_NOISE_KEY" "state:$KEEL_HA_CONTROL_STATE_FILE"; do
    _ps_src="$_ps_stage/${_ps_pair%%:*}"
    _ps_dst="${_ps_pair#*:}"
    [ -f "$_ps_src" ] || continue
    _ps_dir=$(dirname "$_ps_dst")
    if [ -L "$_ps_dir" ]; then unlock_state; die "refusing symlinked sync directory: $_ps_dir"; fi
    mkdir -p "$_ps_dir"
    if [ -L "$_ps_dst" ] || { [ -e "$_ps_dst" ] && [ ! -f "$_ps_dst" ]; }; then
      unlock_state
      die "refusing symlinked or non-regular sync target: $_ps_dst"
    fi
  done
  _ps_bak="$KEEL_HA_STATE_DIR/sync-backup.$$"
  rm -rf "$_ps_bak" 2>/dev/null || true
  mkdir -m 0700 "$_ps_bak" || { unlock_state; warn "cannot create sync backup dir"; return 1; }
  _ps_ok=1
  for _ps_pair in "manifest:$KEEL_HA_MANIFEST" "noise-key:$KEEL_HA_NOISE_KEY" "state:$KEEL_HA_CONTROL_STATE_FILE"; do
    _ps_name="${_ps_pair%%:*}"
    _ps_dst="${_ps_pair#*:}"
    _ps_src="$_ps_stage/$_ps_name"
    if [ -f "$_ps_src" ]; then
      _ps_dir=$(dirname "$_ps_dst")
      _ps_tmp=$(mktemp "$_ps_dir/.ha-sync.XXXXXX") || { _ps_ok=0; break; }
      if ! cp "$_ps_src" "$_ps_tmp" || ! chmod 0600 "$_ps_tmp"; then
        rm -f "$_ps_tmp" 2>/dev/null || true
        _ps_ok=0
        break
      fi
    else
      _ps_tmp=""
    fi
    if [ -e "$_ps_dst" ]; then
      cp -p "$_ps_dst" "$_ps_bak/$_ps_name" 2>/dev/null || { rm -f "$_ps_tmp" 2>/dev/null || true; _ps_ok=0; break; }
      : > "$_ps_bak/existing.$_ps_name"
    fi
    if [ -n "$_ps_tmp" ]; then
      if ! mv -f "$_ps_tmp" "$_ps_dst"; then
        rm -f "$_ps_tmp" 2>/dev/null || true
        _ps_ok=0
        break
      fi
      : > "$_ps_bak/installed.$_ps_name"
      fsync_path "$_ps_dst" file >/dev/null 2>&1 || true
    fi
  done
  if [ "$_ps_ok" != "1" ]; then
    warn "failed to install sync archive; restoring prior files"
    _ps_restore_bak
    rm -rf "$_ps_bak" 2>/dev/null || true
    unlock_state
    return 1
  fi
  fsync_path "$(dirname "$KEEL_HA_MANIFEST")" dir >/dev/null 2>&1 || true
  fsync_path "$(dirname "$KEEL_HA_NOISE_KEY")" dir >/dev/null 2>&1 || true
  fsync_path "$(dirname "$KEEL_HA_CONTROL_STATE_FILE")" dir >/dev/null 2>&1 || true
  _ps_old_epoch="$HA_STATE_EPOCH"
  _ps_old_digest="$HA_STATE_DIGEST"
  HA_STATE_EPOCH="$_ps_epoch_arg"
  HA_STATE_DIGEST="$_ps_content_hash"
  if ! save_state; then
    warn "failed to persist HA state after sync; restoring prior files"
    HA_STATE_EPOCH="$_ps_old_epoch"
    HA_STATE_DIGEST="$_ps_old_digest"
    _ps_restore_bak
    rm -rf "$_ps_bak" 2>/dev/null || true
    unlock_state
    return 1
  fi
  unlock_state
  rm -rf "$_ps_bak" 2>/dev/null || true
  printf 'SYNCED %s\n' "$_ps_actual_hash"
}

sync_state() {
  _ss_term="${1:-$HA_TERM}"
  if ! is_leader_for_term "$_ss_term"; then
    warn "state sync skipped on $NODE: term $_ss_term is not the active leader"
    return 1
  fi
  _ss_stage=$(mktemp -d "$KEEL_HA_STATE_DIR/sync-out.XXXXXX")
  _ss_cleanup() { rm -rf "$_ss_stage" 2>/dev/null || true; }
  _ss_have=0
  for _ss_pair in "manifest:$KEEL_HA_MANIFEST" "noise-key:$KEEL_HA_NOISE_KEY" "state:$KEEL_HA_CONTROL_STATE_FILE"; do
    _ss_name="${_ss_pair%%:*}"
    _ss_path="${_ss_pair#*:}"
    if [ -L "$_ss_path" ] || { [ -e "$_ss_path" ] && [ ! -f "$_ss_path" ]; }; then
      warn "refusing symlinked/non-regular sync source: $_ss_path"
      _ss_cleanup
      return 1
    fi
    if [ -f "$_ss_path" ]; then
      cp "$_ss_path" "$_ss_stage/$_ss_name"
      chmod 0600 "$_ss_stage/$_ss_name" 2>/dev/null || true
      _ss_have=1
    fi
  done
  if [ "$_ss_have" = "0" ]; then
    _ss_cleanup
    return 0
  fi
  if [ ! -s "$_ss_stage/manifest" ] || [ ! -f "$_ss_stage/noise-key" ] || [ ! -f "$_ss_stage/state" ]; then
    warn "refusing incomplete state sync snapshot (manifest/noise-key/state required)"
    _ss_cleanup
    return 1
  fi
  _ss_noise_norm=$(tr -d '\r\n' < "$_ss_stage/noise-key")
  case "$_ss_noise_norm" in
    privkey:*)
      _ss_noise_hex="${_ss_noise_norm#privkey:}"
      case "$_ss_noise_hex" in ""|*[!0-9a-fA-F]*) warn "invalid local noise key"; _ss_cleanup; return 1 ;; esac
      [ "${#_ss_noise_hex}" -eq 64 ] || { warn "invalid local noise key length"; _ss_cleanup; return 1; }
      ;;
    *) warn "invalid local noise key format"; _ss_cleanup; return 1 ;;
  esac
  if [ -f "$_ss_stage/state" ]; then
    if ! command -v python3 >/dev/null 2>&1; then
      warn "refusing control state snapshot: python3 unavailable"
      _ss_cleanup
      return 1
    fi
    if ! python3 -c 'import json,sys; json.load(open(sys.argv[1], "r", encoding="utf-8"))' "$_ss_stage/state" >/dev/null 2>&1; then
      warn "refusing invalid control state snapshot"
      _ss_cleanup
      return 1
    fi
  fi
  _ss_actual=""
  for _ss_name in manifest noise-key state; do
    if [ -f "$_ss_stage/$_ss_name" ]; then
      _ss_actual="$_ss_actual
$_ss_name:$(local_sha256 "$_ss_stage/$_ss_name")"
    fi
  done
  _ss_state_hash=$(printf '%s\n' "$_ss_actual" | file_sha256_stdin)
  lock_state || { _ss_cleanup; return 1; }
  load_state
  if [ "$HA_ROLE" != "leader" ] || [ "$HA_LEADER" != "$NODE" ] || [ "$HA_TERM" != "$_ss_term" ]; then
    unlock_state
    _ss_cleanup
    warn "state sync aborted on $NODE: leadership changed before snapshot"
    return 1
  fi
  _ss_changed=0
  _ss_prev_epoch="$HA_STATE_EPOCH"
  _ss_prev_digest="$HA_STATE_DIGEST"
  _ss_send_epoch="$HA_STATE_EPOCH"
  if [ "$HA_STATE_DIGEST" != "$_ss_state_hash" ]; then
    _ss_changed=1
    _ss_send_epoch=$((HA_STATE_EPOCH + 1))
  fi
  unlock_state
  printf '%s\n' "$_ss_send_epoch" > "$_ss_stage/version"
  chmod 0600 "$_ss_stage/version" 2>/dev/null || true
  _ss_actual="$_ss_actual
version:$(local_sha256 "$_ss_stage/version")"
  _ss_hash=$(printf '%s\n' "$_ss_actual" | file_sha256_stdin)
  _ss_tar="$_ss_stage/snapshot.tar"
  _ss_list=""
  for _ss_name in manifest noise-key state version; do
    if [ -f "$_ss_stage/$_ss_name" ]; then
      _ss_list="${_ss_list:+$_ss_list }$_ss_name"
    fi
  done
  # shellcheck disable=SC2086
  if ! tar -cf "$_ss_tar" -C "$_ss_stage" $_ss_list; then
    warn "failed to create sync archive"
    _ss_cleanup
    return 1
  fi
  _ss_ok=0
  for _ss_peer in $CLUSTER_HOSTS; do
    [ "$_ss_peer" = "$NODE" ] && continue
    if ! is_leader_for_term "$_ss_term" require_lease; then
      warn "state sync aborted on $NODE: lost leadership before peer $_ss_peer"
      _ss_cleanup
      return 1
    fi
    _ss_reply=""
    if _ss_reply=$(peer_call_io "$_ss_peer" sync-receive "$_ss_hash" "$_ss_send_epoch" "$_ss_term" < "$_ss_tar" 2>&1); then
      _ss_ok=$((_ss_ok + 1))
      log "synced state to $_ss_peer"
    else
      warn "state sync to $_ss_peer failed: ${_ss_reply:-no response}"
    fi
  done
  _ss_commit_ok=1
  if [ "$_ss_ok" -ge $((MAJORITY - 1)) ] && [ "$_ss_changed" = "1" ]; then
    if lock_state; then
      load_state
      if [ "$HA_ROLE" = "leader" ] && [ "$HA_LEADER" = "$NODE" ] && [ "$HA_TERM" = "$_ss_term" ] \
        && [ "$HA_STATE_DIGEST" = "$_ss_prev_digest" ] && [ "$HA_STATE_EPOCH" = "$_ss_prev_epoch" ]; then
        HA_STATE_EPOCH="$_ss_send_epoch"
        HA_STATE_DIGEST="$_ss_state_hash"
        save_state || _ss_commit_ok=0
      fi
      unlock_state
    else
      _ss_commit_ok=0
    fi
  fi
  _ss_cleanup
  [ "$_ss_ok" -ge $((MAJORITY - 1)) ] && [ "$_ss_commit_ok" = "1" ]
}

schedule_sync_refresh() {
  reap_background_workers
  _sy_term="${1:-$HA_TERM}"
  _sy_lock="$KEEL_HA_STATE_DIR/sync.lock"
  if ! mkdir -m 0700 "$_sy_lock" 2>/dev/null; then
    _sy_pid=$(cat "$_sy_lock/pid" 2>/dev/null || true)
    case "$_sy_pid" in
      ""|*[!0-9]*) _sy_pid="" ;;
    esac
    if [ -z "$_sy_pid" ]; then
      sleep 1
      _sy_pid=$(cat "$_sy_lock/pid" 2>/dev/null || true)
      case "$_sy_pid" in
        ""|*[!0-9]*) _sy_pid="" ;;
      esac
    fi
    if [ -n "$_sy_pid" ] && kill -0 "$_sy_pid" 2>/dev/null; then
      return 0
    fi
    rm -rf "$_sy_lock" 2>/dev/null || true
    mkdir -m 0700 "$_sy_lock" 2>/dev/null || return 1
  fi
  _sy_token=$(mktemp "$_sy_lock/owner.XXXXXX" 2>/dev/null) || {
    rm -rf "$_sy_lock" 2>/dev/null || true
    return 1
  }
  (
    _sy_wait=0
    while [ ! -s "$_sy_lock/pid" ] && [ "$_sy_wait" -lt 50 ]; do
      sleep 0.1 2>/dev/null || sleep 1
      _sy_wait=$((_sy_wait + 1))
    done
    _sy_rc=0
    sync_state "$_sy_term" || _sy_rc=$?
    if lock_state; then
      load_state
      if [ "$HA_ROLE" = "leader" ] && [ "$HA_LEADER" = "$NODE" ] && [ "$HA_TERM" = "$_sy_term" ]; then
        if [ "$_sy_rc" -eq 0 ]; then
          HA_LAST_SYNC=$(now_epoch)
        else
          HA_LAST_SYNC=0
        fi
        save_state
      fi
      unlock_state
    fi
    if [ -f "$_sy_token" ]; then
      rm -rf "$_sy_lock" 2>/dev/null || true
    fi
    exit "$_sy_rc"
  ) &
  _sy_worker=$!
  printf '%s\n' "$_sy_worker" > "$_sy_lock/pid" 2>/dev/null || {
    kill "$_sy_worker" 2>/dev/null || true
    wait "$_sy_worker" 2>/dev/null || true
    if [ -f "$_sy_token" ]; then
      rm -rf "$_sy_lock" 2>/dev/null || true
    fi
    return 1
  }
  track_background_worker "$_sy_worker"
  return 0
}

fence_self() {
  _fs_reason="${1:-fence}"
  log "self-fencing on $NODE ($_fs_reason)"
  if ! stop_service_and_fence; then
    warn "self-fence failed: $SERVICE_NAME is still active on $NODE; keeping current state"
    return 1
  fi
  if lock_state; then
    load_state
    HA_ROLE="follower"
    HA_LEADER=""
    HA_LEASE_UNTIL=0
    HA_QUORUM_LOST_SINCE=0
    HA_UNHEALTHY_SINCE=0
    if ! save_state; then
      warn "self-fence stopped $SERVICE_NAME but failed to demote local state on $NODE"
      unlock_state
      return 1
    fi
    unlock_state
  else
    warn "self-fence stopped $SERVICE_NAME but could not lock state to demote $NODE"
    return 1
  fi
}

fence_on_lease_expiry() {
  _fle_reason="${1:-lease expired}"
  if fence_self "$_fle_reason"; then
    return 0
  fi
  warn "FATAL: lease-expiry fence failed on $NODE ($_fle_reason); forcing process kill and demoting state"
  force_kill_control_processes || true
  if lock_state; then
    load_state
    HA_ROLE="follower"
    HA_LEADER=""
    HA_LEASE_UNTIL=0
    HA_QUORUM_LOST_SINCE=0
    HA_UNHEALTHY_SINCE=0
    save_state || true
    unlock_state
  fi
  return 1
}

release_peers() {
  _rp_term="$1"
  _rp_leader="$2"
  for _rp_peer in $CLUSTER_HOSTS; do
    [ "$_rp_peer" = "$NODE" ] && continue
    peer_call "$_rp_peer" release "$_rp_term" "$_rp_leader" >/dev/null 2>&1 || true
  done
}

dns_and_service_after_win() {
  _dsw_term="${1:-$HA_TERM}"
  _dsw_deadline=0
  if ! lock_state; then
    warn "cannot lock HA state before starting $SERVICE_NAME on $NODE; fencing"
    stop_service_and_fence || warn "failed to stop $SERVICE_NAME after state lock failure"
    return 1
  fi
  load_state
  _dsw_margin=$((SSH_TIMEOUT_SECS + 2))
  _dsw_max_margin=$((LEASE_SECS - 1))
  [ "$_dsw_max_margin" -lt 1 ] && _dsw_max_margin=1
  [ "$_dsw_margin" -gt "$_dsw_max_margin" ] && _dsw_margin="$_dsw_max_margin"
  if [ "$HA_ROLE" = "leader" ] && [ "$HA_LEADER" = "$NODE" ] && [ "$HA_TERM" = "$_dsw_term" ] && [ "$HA_LEASE_UNTIL" -gt 1 ]; then
    _dsw_deadline=$((HA_LEASE_UNTIL - _dsw_margin))
  fi
  unlock_state
  if [ "$_dsw_deadline" -le 0 ] || [ "$(now_epoch)" -ge "$_dsw_deadline" ]; then
    warn "missing or expired lease before starting $SERVICE_NAME on $NODE; fencing"
    stop_service_and_fence || warn "failed to stop $SERVICE_NAME after lease validation failure"
    return 1
  fi
  HEALTH_DEADLINE_EPOCH="$_dsw_deadline"
  if ! ensure_service_started_healthy; then
    HEALTH_DEADLINE_EPOCH=0
    stop_service_and_fence || warn "failed to stop $SERVICE_NAME after failed promotion"
    return 1
  fi
  HEALTH_DEADLINE_EPOCH=0
  if [ "$(now_epoch)" -ge "$_dsw_deadline" ]; then
    warn "lease expired while starting $SERVICE_NAME on $NODE; fencing"
    stop_service_and_fence || warn "failed to stop $SERVICE_NAME after lease expiry"
    return 1
  fi
  if ! is_leader_for_term "$_dsw_term" require_lease; then
    warn "leadership changed while starting $SERVICE_NAME on $NODE; fencing"
    stop_service_and_fence || warn "failed to stop $SERVICE_NAME after leadership change"
    return 1
  fi
  # Never hold the promotion/sync path on Cloudflare/SSH DNS I/O: a slow
  # provider timeout can otherwise outlast the lease and allow a second
  # leader to start while this node already owns the service. The async
  # worker records HA_LAST_DNS_CHECK only after a successful update.
  if ! schedule_dns_refresh "$_dsw_term" 1; then
    _dsw_wait="${KEEL_HA_DNS_SCHEDULE_WAIT_SECS:-5}"
    case "$_dsw_wait" in ""|*[!0-9]*) _dsw_wait=5 ;; esac
    [ "$_dsw_wait" -le 30 ] || _dsw_wait=30
    _dsw_ticks=$((_dsw_wait * 5))
    _dsw_i=0
    while [ "$_dsw_i" -lt "$_dsw_ticks" ]; do
      if [ "$(now_epoch)" -ge "$_dsw_deadline" ]; then
        _dsw_i=$_dsw_ticks
        break
      fi
      sleep 0.2 2>/dev/null || sleep 1
      if schedule_dns_refresh "$_dsw_term" 1; then break; fi
      _dsw_i=$((_dsw_i + 1))
    done
    if [ "$_dsw_i" -ge "$_dsw_ticks" ]; then
      warn "initial DNS verification worker still busy on $NODE; failing promotion rather than serving with unverified DNS"
      if lock_state; then
        load_state
        if [ "$HA_ROLE" = "leader" ] && [ "$HA_LEADER" = "$NODE" ] && [ "$HA_TERM" = "$_dsw_term" ]; then
          HA_LAST_DNS_CHECK=0
          save_state
        fi
        unlock_state
      fi
      return 1
    fi
  fi
  if ! is_leader_for_term "$_dsw_term" require_lease; then
    warn "leadership changed or lease expired during DNS promotion on $NODE; fencing"
    stop_service_and_fence || warn "failed to stop $SERVICE_NAME after leadership change"
    return 1
  fi
  return 0
}

attempt_election() {
  _ae_now=$(now_epoch)
  if ! lock_state; then
    warn "cannot lock state for election"
    return 1
  fi
  load_state
  if [ -n "$HA_LEADER" ] && [ "$_ae_now" -lt "$HA_LEASE_UNTIL" ]; then
    unlock_state
    return 0
  fi
  _ae_prev_term="$HA_TERM"
  _ae_prev_vterm="$HA_VOTED_TERM"
  _ae_prev_vfor="$HA_VOTED_FOR"
  _ae_epoch="$HA_STATE_EPOCH"
  unlock_state

  # Pre-vote / active-leader check: never increment HA_TERM (which could
  # disrupt a healthy leader) if a peer reports an unexpired leader lease or
  # if this node cannot reach a quorum of cluster peers.
  _ae_deadline=$((_ae_now + ELECTION_BUDGET_SECS))
  _ae_pv_reachable=1
  _ae_pv_active_leader=""
  _ae_pv_higher=""
  HA_CALL_DEADLINE_EPOCH="$_ae_deadline"
  for _ae_peer in $CLUSTER_HOSTS; do
    [ "$_ae_peer" = "$NODE" ] && continue
    if [ "$(now_epoch)" -ge "$_ae_deadline" ]; then
      break
    fi
    _ae_pout=""
    _ae_pout=$(peer_call "$_ae_peer" probe 2>/dev/null) || continue
    _ae_pt=$(probe_field "$_ae_pout" term)
    _ae_pl=$(probe_field "$_ae_pout" leader)
    _ae_pr=$(probe_field "$_ae_pout" role)
    _ae_plu=$(probe_field "$_ae_pout" lease_until)
    _ae_pnow=$(probe_field "$_ae_pout" now)
    case "$_ae_pt" in ""|*[!0-9]*) continue ;; esac
    case "$_ae_plu" in ""|*[!0-9]*) _ae_plu=0 ;; esac
    case "$_ae_pnow" in ""|*[!0-9]*) _ae_pnow=0 ;; esac
    _ae_pv_reachable=$((_ae_pv_reachable + 1))
    if [ "$_ae_pt" -gt "$_ae_prev_term" ]; then
      if [ -z "$_ae_pv_higher" ] || [ "$_ae_pt" -gt "$_ae_pv_higher" ]; then
        _ae_pv_higher="$_ae_pt"
      fi
    fi
    if [ "$_ae_plu" -gt "$_ae_pnow" ]; then
      if [ "$_ae_pr" = "leader" ]; then
        _ae_pv_active_leader="$_ae_peer"
      elif [ -n "$_ae_pl" ] && [ "$_ae_pl" != "-" ]; then
        _ae_pv_active_leader="$_ae_pl"
      fi
    fi
  done
  HA_CALL_DEADLINE_EPOCH=0
  if [ -n "$_ae_pv_active_leader" ]; then
    log "election pre-vote deferred: active leader $_ae_pv_active_leader reported by peer"
    if lock_state; then
      load_state
      HA_LAST_HEARTBEAT=$(now_epoch)
      save_state || true
      unlock_state
    fi
    return 1
  fi
  if [ "$_ae_pv_reachable" -lt "$MAJORITY" ]; then
    log "election pre-vote deferred: reachable cluster peers (${_ae_pv_reachable}/${MAJORITY}) below majority"
    if lock_state; then
      load_state
      HA_LAST_HEARTBEAT=$(now_epoch)
      save_state || true
      unlock_state
    fi
    return 1
  fi

  if ! lock_state; then
    warn "cannot lock state for election"
    return 1
  fi
  load_state
  _ae_now=$(now_epoch)
  if [ -n "$HA_LEADER" ] && [ "$_ae_now" -lt "$HA_LEASE_UNTIL" ]; then
    unlock_state
    return 0
  fi
  _ae_prev_term="$HA_TERM"
  _ae_prev_vterm="$HA_VOTED_TERM"
  _ae_prev_vfor="$HA_VOTED_FOR"
  _ae_base_term="$HA_TERM"
  if [ -n "$_ae_pv_higher" ] && [ "$_ae_pv_higher" -gt "$_ae_base_term" ]; then
    _ae_base_term="$_ae_pv_higher"
  fi
  _ae_term=$((_ae_base_term + 1))
  _ae_epoch="$HA_STATE_EPOCH"
  HA_TERM="$_ae_term"
  HA_VOTED_TERM="$_ae_term"
  HA_VOTED_FOR="$NODE"
  HA_ROLE="candidate"
  HA_LEADER=""
  HA_LEASE_UNTIL=0
  HA_LAST_HEARTBEAT="$_ae_now"
  HA_QUORUM_LOST_SINCE=0
  save_state
  unlock_state

  _ae_deadline=$((_ae_now + ELECTION_BUDGET_SECS))
  _ae_timed_out=0
  _ae_votes=1
  _ae_higher=""
  _ae_denied_leader=0
  HA_CALL_DEADLINE_EPOCH="$_ae_deadline"
  for _ae_peer in $CLUSTER_HOSTS; do
    [ "$_ae_peer" = "$NODE" ] && continue
    if [ "$(now_epoch)" -ge "$_ae_deadline" ]; then
      _ae_timed_out=1
      break
    fi
    _ae_out=""
    _ae_rc=0
    _ae_out=$(peer_call "$_ae_peer" vote "$_ae_term" "$NODE" "$_ae_epoch" 2>/dev/null) || _ae_rc=$?
    if [ "$_ae_rc" -eq 0 ]; then
      case "$_ae_out" in
        GRANT*) _ae_votes=$((_ae_votes + 1)) ;;
        *) warn "vote denied by $_ae_peer: $_ae_out" ;;
      esac
    else
      warn "vote request to $_ae_peer failed: ${_ae_out:-no response}"
    fi
    case "$_ae_out" in
      *"DENY leader="*) _ae_denied_leader=1 ;;
    esac
    if _ae_rt=$(parse_reply_term "$_ae_out" 2>/dev/null); then
      [ "$_ae_rt" -gt "$_ae_term" ] && _ae_higher="$_ae_rt"
    fi
  done
  HA_CALL_DEADLINE_EPOCH=0
  if [ "$_ae_timed_out" = "1" ]; then
    warn "election term $_ae_term exceeded ${ELECTION_BUDGET_SECS}s budget"
    if lock_state; then
      load_state
      [ "$HA_ROLE" = "candidate" ] && [ "$HA_TERM" = "$_ae_term" ] && { HA_ROLE="follower"; save_state; }
      unlock_state
    fi
    return 1
  fi
  if [ -n "$_ae_higher" ]; then
    warn "election term $_ae_term aborted by higher term $_ae_higher"
    if lock_state; then
      load_state
      if [ "$HA_ROLE" = "candidate" ] && [ "$HA_TERM" = "$_ae_term" ]; then
        HA_ROLE="follower"
        HA_LEADER=""
        HA_LEASE_UNTIL=0
        [ "$HA_TERM" -lt "$_ae_higher" ] && HA_TERM="$_ae_higher"
        save_state
      fi
      unlock_state
    fi
    return 1
  fi
  if [ "$_ae_votes" -lt "$MAJORITY" ]; then
    log "election term $_ae_term failed (votes=$_ae_votes)"
    if lock_state; then
      load_state
      if [ "$HA_ROLE" = "candidate" ] && [ "$HA_TERM" = "$_ae_term" ]; then
        HA_ROLE="follower"
        if [ "$_ae_votes" -eq 1 ] && [ "$_ae_denied_leader" = "1" ]; then
          # No peer granted this term and an active leader exists: roll back
          # the unaccepted term bump so heartbeats from the healthy leader are
          # not rejected with a spurious higher term.
          HA_TERM="$_ae_prev_term"
          HA_VOTED_TERM="$_ae_prev_vterm"
          HA_VOTED_FOR="$_ae_prev_vfor"
          HA_LAST_HEARTBEAT=$(now_epoch)
        fi
        save_state
      fi
      unlock_state
    fi
    return 1
  fi
  log "won vote for term $_ae_term (votes=$_ae_votes)"

  # Tell peers about the new term before the promotion delay, fencing a
  # reachable old leader immediately.
  _ae_lease=$((_ae_now + LEASE_SECS))
  HA_CALL_DEADLINE_EPOCH="$_ae_deadline"
  for _ae_peer in $CLUSTER_HOSTS; do
    [ "$_ae_peer" = "$NODE" ] && continue
    if [ "$(now_epoch)" -ge "$_ae_deadline" ]; then
      _ae_timed_out=1
      break
    fi
    peer_call "$_ae_peer" heartbeat "$_ae_term" "$NODE" "$_ae_lease" >/dev/null 2>&1 || true
  done
  HA_CALL_DEADLINE_EPOCH=0
  if [ "$_ae_timed_out" = "1" ]; then
    warn "leadership term $_ae_term announcement exceeded ${ELECTION_BUDGET_SECS}s budget"
    if lock_state; then
      load_state
      [ "$HA_ROLE" = "candidate" ] && [ "$HA_TERM" = "$_ae_term" ] && { HA_ROLE="follower"; save_state; }
      unlock_state
    fi
    release_peers "$_ae_term" "$NODE" || true
    return 1
  fi
  if [ "$PROMOTION_DELAY_SECS" -gt 0 ]; then
    sleep "$PROMOTION_DELAY_SECS"
  fi

  _ae_now2=$(now_epoch)
  _ae_lease2=$((_ae_now2 + LEASE_SECS))
  _ae_accepted=1
  _ae_higher=""
  _ae_timed_out=0
  HA_CALL_DEADLINE_EPOCH="$_ae_deadline"
  for _ae_peer in $CLUSTER_HOSTS; do
    [ "$_ae_peer" = "$NODE" ] && continue
    if [ "$(now_epoch)" -ge "$_ae_deadline" ]; then
      _ae_timed_out=1
      break
    fi
    _ae_out=""
    _ae_out=$(peer_call "$_ae_peer" heartbeat "$_ae_term" "$NODE" "$_ae_lease2" 2>/dev/null) || true
    case "$_ae_out" in
      OK*) _ae_accepted=$((_ae_accepted + 1)) ;;
    esac
    if _ae_rt=$(parse_reply_term "$_ae_out" 2>/dev/null); then
      [ "$_ae_rt" -gt "$_ae_term" ] && _ae_higher="$_ae_rt"
    fi
  done
  HA_CALL_DEADLINE_EPOCH=0
  if [ -n "$_ae_higher" ] || [ "$_ae_accepted" -lt "$MAJORITY" ] || [ "$_ae_timed_out" = "1" ]; then
    warn "leadership term $_ae_term not confirmed (accepted=$_ae_accepted${_ae_higher:+, higher=$_ae_higher}${_ae_timed_out:+, timed_out=1})"
    if lock_state; then
      load_state
      if [ "$HA_ROLE" = "candidate" ] && [ "$HA_TERM" = "$_ae_term" ]; then
        HA_ROLE="follower"
        HA_LEADER=""
        HA_LEASE_UNTIL=0
        if [ -n "$_ae_higher" ]; then HA_TERM="$_ae_higher"; fi
        save_state
      fi
      unlock_state
    fi
    release_peers "$_ae_term" "$NODE" || true
    return 1
  fi

  if ! lock_state; then
    warn "cannot lock state for promotion"
    release_peers "$_ae_term" "$NODE" || true
    return 1
  fi
  load_state
  if [ "$HA_ROLE" != "candidate" ] || [ "$HA_TERM" != "$_ae_term" ]; then
    unlock_state
    warn "state changed during promotion; not starting $SERVICE_NAME"
    release_peers "$_ae_term" "$NODE" || true
    return 1
  fi
  HA_ROLE="leader"
  HA_LEADER="$NODE"
  HA_LEASE_UNTIL="$_ae_lease2"
  HA_LAST_HEARTBEAT="$_ae_now2"
  HA_QUORUM_LOST_SINCE=0
  HA_UNHEALTHY_SINCE=0
  HA_LAST_DNS_CHECK=0
  save_state
  unlock_state

  if ! dns_and_service_after_win "$_ae_term"; then
    warn "promotion of $NODE failed health check; fencing"
    if fence_self "promotion health check failed"; then
      release_peers "$_ae_term" "$NODE"
    else
      warn "not releasing peers because local fence failed"
    fi
    return 1
  fi
  if ! is_leader_for_term "$_ae_term" require_lease; then
    warn "state changed or lease expired during promotion after service start; fencing"
    if stop_service_and_fence; then
      release_peers "$_ae_term" "$NODE"
    else
      warn "failed to stop $SERVICE_NAME after leadership change; not releasing peers"
    fi
    return 1
  fi

  # Do not extend HA_LEASE_UNTIL after promotion without a fresh majority
  # heartbeat: the lease remains bounded by the confirming quorum grant, and
  # the next tick must renew it before the old grant expires.
  log "became leader for term $_ae_term"
  _ae_sync_ok=0
  if [ "${HA_ASYNC_SYNC:-0}" = "1" ]; then
    schedule_sync_refresh "$_ae_term" && _ae_sync_ok=1 || warn "initial state sync could not be scheduled"
  else
    sync_state "$_ae_term" && _ae_sync_ok=1 || warn "initial state sync failed"
  fi
  if [ "$_ae_sync_ok" = "1" ] && [ "${HA_ASYNC_SYNC:-0}" != "1" ] && lock_state; then
    load_state
    [ "$HA_ROLE" = "leader" ] && [ "$HA_LEADER" = "$NODE" ] && [ "$HA_TERM" = "$_ae_term" ] && { HA_LAST_SYNC=$(now_epoch); save_state; }
    unlock_state
  fi
  return 0
}

tick_leader() {
  if ! lock_state; then
    warn "could not acquire state lock"
    return 1
  fi
  load_state
  _tl_term="$HA_TERM"
  _tl_old_lease="$HA_LEASE_UNTIL"
  if [ "$HA_ROLE" != "leader" ] || [ "$HA_LEADER" != "$NODE" ]; then
    unlock_state
    return 0
  fi
  _tl_start_now=$(now_epoch)
  if [ "$_tl_old_lease" -le "$_tl_start_now" ]; then
    unlock_state
    warn "leader lease expired before tick on $NODE; fencing self"
    fence_on_lease_expiry "lease expired before tick" || die "FATAL: unable to fence after lease expiry"
    return 0
  fi
  unlock_state

  _tl_started="$_tl_start_now"
  HA_CALL_DEADLINE_EPOCH="$_tl_old_lease"
  _tl_accepted=1
  _tl_higher=""
  for _tl_peer in $CLUSTER_HOSTS; do
    [ "$_tl_peer" = "$NODE" ] && continue
    _tl_now=$(now_epoch)
    if [ "$_tl_now" -ge "$_tl_old_lease" ]; then
      HA_CALL_DEADLINE_EPOCH=0
      warn "lease expired while renewing quorum on $NODE; fencing self"
      fence_on_lease_expiry "lease expired during tick" || die "FATAL: unable to fence after lease expiry"
      return 0
    fi
    _tl_lease=$((_tl_now + LEASE_SECS))
    _tl_out=""
    if _tl_out=$(peer_call "$_tl_peer" heartbeat "$_tl_term" "$NODE" "$_tl_lease" 2>/dev/null); then
      case "$_tl_out" in
        OK*) _tl_accepted=$((_tl_accepted + 1)) ;;
      esac
    fi
    case "$_tl_out" in
      *"term="*)
        _tl_rt="${_tl_out##*term=}"
        _tl_rt="${_tl_rt%% *}"
        case "$_tl_rt" in
          ""|*[!0-9]*) ;;
          *) [ "$_tl_rt" -gt "$_tl_term" ] && _tl_higher="$_tl_rt" ;;
        esac
        ;;
    esac
  done
  HA_CALL_DEADLINE_EPOCH=0
  _tl_now=$(now_epoch)
  if [ "$_tl_now" -ge "$_tl_old_lease" ]; then
    warn "lease expired while waiting for quorum renewal on $NODE; fencing self"
    fence_on_lease_expiry "lease expired during tick" || die "FATAL: unable to fence after lease expiry"
    return 0
  fi
  _tl_lease=$((_tl_now + LEASE_SECS))

  if [ -n "$_tl_higher" ]; then
    if [ "$_tl_accepted" -ge "$MAJORITY" ]; then
      # By quorum intersection, no other leader can hold a majority in a higher
      # term while a majority still accepted our term; ignore a single minority
      # peer's unconfirmed term bump instead of stepping down unnecessarily.
      warn "ignoring unconfirmed higher term $_tl_higher from minority peer while holding quorum (${_tl_accepted}/${MAJORITY})"
    else
      warn "higher term $_tl_higher observed; stepping down"
      fence_on_lease_expiry "higher term $_tl_higher" || die "FATAL: unable to fence after higher term $_tl_higher"
      if lock_state; then
        load_state
        [ "$HA_TERM" -lt "$_tl_higher" ] && HA_TERM="$_tl_higher"
        if ! save_state; then
          unlock_state
          die "FATAL: unable to persist higher term $_tl_higher"
        fi
        unlock_state
      else
        die "FATAL: unable to lock state for higher term $_tl_higher"
      fi
      return 0
    fi
  fi

  if [ "$_tl_accepted" -ge "$MAJORITY" ]; then
    # Re-check leadership after peer calls; a concurrent vote/heartbeat may have demoted us.
    _tl_still_leader=0
    if lock_state; then
      load_state
      if [ "$HA_ROLE" = "leader" ] && [ "$HA_LEADER" = "$NODE" ] && [ "$HA_TERM" = "$_tl_term" ]; then
        _tl_still_leader=1
      fi
      unlock_state
    fi
    if [ "$_tl_still_leader" != "1" ]; then
      fence_on_lease_expiry "leadership changed" || die "FATAL: unable to stop $SERVICE_NAME after leadership change"
      return 0
    fi

    # Never let the health check extend past the old lease; peers may elect a
    # new leader once that lease expires, so the deadline is the lease itself.
    _tl_safe_deadline="$_tl_old_lease"
    if [ "$(now_epoch)" -ge "$_tl_safe_deadline" ]; then
      warn "lease deadline reached before health check on $NODE; fencing self"
      fence_on_lease_expiry "lease deadline reached during tick" || die "FATAL: unable to fence after lease expiry"
      return 0
    fi
    HEALTH_DEADLINE_EPOCH="$_tl_safe_deadline"
    _tl_healthy=1
    if ! ensure_service_started_healthy; then
      _tl_healthy=0
    fi
    HEALTH_DEADLINE_EPOCH=0
    if [ "$(now_epoch)" -ge "$_tl_safe_deadline" ]; then
      warn "lease expired while checking $SERVICE_NAME health on $NODE; fencing self"
      fence_on_lease_expiry "lease expired during tick" || die "FATAL: unable to fence after lease expiry"
      return 0
    fi
    _tl_now=$(now_epoch)
    _tl_still_leader=0
    if lock_state; then
      load_state
      if [ "$HA_ROLE" = "leader" ] && [ "$HA_LEADER" = "$NODE" ] && [ "$HA_TERM" = "$_tl_term" ]; then
        _tl_still_leader=1
      fi
      unlock_state
    fi
    if [ "$_tl_still_leader" != "1" ]; then
      fence_on_lease_expiry "leadership changed" || die "FATAL: unable to stop $SERVICE_NAME after leadership change"
      return 0
    fi
    _tl_dns_due=0
    _tl_sync_due=0
    _tl_not_leader=0
    _tl_unhealthy_since=0
    _tl_lost_since=0
    if lock_state; then
      load_state
      if [ "$HA_ROLE" = "leader" ] && [ "$HA_LEADER" = "$NODE" ] && [ "$HA_TERM" = "$_tl_term" ]; then
        _tl_now=$(now_epoch)
        _tl_lease=$((_tl_now + LEASE_SECS))
        HA_LEASE_UNTIL="$_tl_lease"
        HA_LAST_HEARTBEAT="$_tl_now"
        HA_QUORUM_LOST_SINCE=0
        if [ "$_tl_healthy" = "1" ]; then
          HA_UNHEALTHY_SINCE=0
          if [ "$HA_LAST_DNS_CHECK" -eq 0 ] || [ $((_tl_now - HA_LAST_DNS_CHECK)) -ge "$DNS_CHECK_SECS" ]; then
            _tl_dns_due=1
          fi
        else
          [ "$HA_UNHEALTHY_SINCE" -eq 0 ] && HA_UNHEALTHY_SINCE="$_tl_now"
          _tl_unhealthy_since="$HA_UNHEALTHY_SINCE"
        fi
        if [ "$HA_LAST_SYNC" -eq 0 ] || [ $((_tl_now - HA_LAST_SYNC)) -ge "$SYNC_SECS" ]; then
          _tl_sync_due=1
        fi
        save_state
      else
        _tl_not_leader=1
      fi
      unlock_state
    fi
    if [ "$_tl_not_leader" = "1" ]; then
      HA_DNS_FAIL_SINCE=0
      fence_on_lease_expiry "leadership changed" || die "FATAL: unable to stop $SERVICE_NAME after leadership change"
      return 0
    fi
    if [ "$_tl_healthy" != "1" ]; then
      if [ "$_tl_unhealthy_since" -eq 0 ] || [ $((_tl_now - _tl_unhealthy_since)) -ge "$HEALTH_GRACE_SECS" ]; then
        warn "$SERVICE_NAME unhealthy for ${HEALTH_GRACE_SECS}s; resigning"
        if fence_on_lease_expiry "health check failed"; then
          release_peers "$_tl_term" "$NODE"
        else
          die "FATAL: unable to fence after health check failure"
        fi
        return 0
      fi
      return 0
    fi
    if [ "$_tl_dns_due" = "1" ]; then
      if ! schedule_dns_refresh "$_tl_term"; then
        warn "DNS refresh could not be scheduled; will retry"
      fi
      if [ "$HA_LAST_DNS_CHECK" -eq 0 ] || [ $((_tl_now - HA_LAST_DNS_CHECK)) -ge $((DNS_CHECK_SECS * 3)) ]; then
        [ "$HA_DNS_FAIL_SINCE" -eq 0 ] && HA_DNS_FAIL_SINCE="$_tl_now"
      else
        HA_DNS_FAIL_SINCE=0
      fi
      if [ "$HA_DNS_FAIL_SINCE" -gt 0 ] && [ $((_tl_now - HA_DNS_FAIL_SINCE)) -ge $((DNS_CHECK_SECS * 3)) ]; then
        warn "DNS verification has been stale beyond the ${DNS_CHECK_SECS}s refresh grace; resigning instead of serving a stale record"
        if fence_on_lease_expiry "stale DNS verification"; then
          release_peers "$_tl_term" "$NODE"
        else
          die "FATAL: unable to fence after stale DNS verification"
        fi
        HA_DNS_FAIL_SINCE=0
        return 0
      fi
    fi
    if [ "$_tl_sync_due" = "1" ]; then
      _tl_sync_ok=0
      if [ "${HA_ASYNC_SYNC:-0}" = "1" ]; then
        schedule_sync_refresh "$_tl_term" && _tl_sync_ok=1
      else
        sync_state "$_tl_term" && _tl_sync_ok=1
      fi
      if [ "$_tl_sync_ok" = "1" ] && [ "${HA_ASYNC_SYNC:-0}" != "1" ]; then
        if lock_state; then
          load_state
          if [ "$HA_ROLE" = "leader" ] && [ "$HA_LEADER" = "$NODE" ] && [ "$HA_TERM" = "$_tl_term" ]; then
            HA_LAST_SYNC=$(now_epoch)
            save_state
          fi
          unlock_state
        fi
      elif [ "${HA_ASYNC_SYNC:-0}" != "1" ]; then
        warn "state sync failed"
      fi
    fi
    return 0
  fi

  # No quorum: retain service only for the short grace window, then fence.
  _tl_now=$(now_epoch)
  _tl_lost_start="$_tl_now"
  _tl_still_leader=0
  if lock_state; then
    load_state
    if [ "$HA_ROLE" = "leader" ] && [ "$HA_LEADER" = "$NODE" ] && [ "$HA_TERM" = "$_tl_term" ]; then
      _tl_still_leader=1
      _tl_now=$(now_epoch)
      if [ "$HA_QUORUM_LOST_SINCE" -eq 0 ]; then
        # Start the grace clock before the blocking peer calls, not after:
        # otherwise slow/blackholed SSH can consume the entire fencing margin.
        HA_QUORUM_LOST_SINCE="$_tl_started"
        _tl_lost_start="$_tl_started"
        save_state
      else
        _tl_lost_start="$HA_QUORUM_LOST_SINCE"
      fi
    fi
    unlock_state
  fi
  if [ "$_tl_still_leader" != "1" ]; then
    fence_on_lease_expiry "leadership changed" || die "FATAL: unable to stop $SERVICE_NAME after leadership change"
    return 0
  fi
  if [ $((_tl_now - _tl_lost_start)) -ge "$QUORUM_GRACE_SECS" ]; then
    log "lost quorum for ${QUORUM_GRACE_SECS}s; self-fencing"
    fence_on_lease_expiry "lost quorum" || die "FATAL: unable to fence after losing quorum"
  else
    warn "lost quorum (${_tl_accepted}/${MAJORITY}); retaining leadership for grace period"
  fi
}

tick() {
  if ! lock_state; then
    warn "could not acquire state lock"
    return 1
  fi
  _tk_now=$(now_epoch)
  if [ ! -f "$HA_STATE_FILE" ]; then
    HA_LAST_HEARTBEAT="$_tk_now"
    HA_ROLE="follower"
    HA_TERM=0
    HA_VOTED_TERM=0
    HA_VOTED_FOR=""
    HA_LEADER=""
    HA_LEASE_UNTIL=0
    HA_QUORUM_LOST_SINCE=0
    HA_UNHEALTHY_SINCE=0
    HA_LAST_SYNC=0
    HA_LAST_DNS_CHECK=0
    HA_STATE_EPOCH=0
    HA_STATE_DIGEST=""
    save_state
  fi
  load_state
  unlock_state
  _tk_now=$(now_epoch)

  if [ "$HA_ROLE" = "leader" ]; then
    tick_leader
    return 0
  fi

  if [ -n "$HA_LEADER" ] && [ "$_tk_now" -lt "$HA_LEASE_UNTIL" ]; then
    if ! stop_service_and_fence; then
      warn "standby could not stop $SERVICE_NAME; refusing to serve/election"
      return 0
    fi
    if [ "$HA_ROLE" != "follower" ]; then
      if lock_state; then
        load_state
        if [ "$HA_ROLE" != "leader" ]; then HA_ROLE="follower"; save_state; fi
        unlock_state
      fi
    fi
    return 0
  fi

  # No live leader lease: a standby must never keep keel-control running.
  if ! stop_service_and_fence; then
    warn "standby could not stop $SERVICE_NAME; refusing election"
    return 0
  fi
  if [ "$HA_LAST_HEARTBEAT" -eq 0 ]; then
    if lock_state; then
      load_state
      [ "$HA_LAST_HEARTBEAT" -eq 0 ] && { HA_LAST_HEARTBEAT="$_tk_now"; save_state; }
      unlock_state
    fi
    return 0
  fi
  if [ "$HA_ROLE" = "candidate" ]; then
    if [ $((_tk_now - HA_LAST_HEARTBEAT)) -lt "$ELECTION_TIMEOUT_EFFECTIVE" ]; then
      return 0
    fi
  fi
  if [ $((_tk_now - HA_LAST_HEARTBEAT)) -ge "$ELECTION_TIMEOUT_EFFECTIVE" ]; then
    attempt_election || true
  fi
  return 0
}

DAEMON_WATCHDOG_PID=""
DAEMON_HEARTBEAT_FILE=""
DAEMON_HEARTBEAT_SEQ=0
HA_DNS_FAIL_SINCE=0

daemon_cleanup() {
  _dc_rc=$?
  trap - EXIT INT TERM HUP ABRT SEGV BUS QUIT
  if [ -n "${DAEMON_WATCHDOG_PID:-}" ]; then
    kill "$DAEMON_WATCHDOG_PID" 2>/dev/null || true
    wait "$DAEMON_WATCHDOG_PID" 2>/dev/null || true
    DAEMON_WATCHDOG_PID=""
  fi
  if [ -n "${DAEMON_HEARTBEAT_FILE:-}" ]; then
    rm -f "$DAEMON_HEARTBEAT_FILE" 2>/dev/null || true
    DAEMON_HEARTBEAT_FILE=""
  fi
  if [ -n "${_HA_WT_TMP:-}" ]; then
    rm -f "$_HA_WT_TMP" 2>/dev/null || true
  fi
  fence_self "daemon stopping" || true
  exit "$_dc_rc"
}

ha_daemon_active() {
  _hsk=$(service_kind)
  case "$_hsk" in
    systemd) systemctl is-active --quiet "${KEEL_HA_DAEMON_SERVICE:-keel-control-ha.service}" >/dev/null 2>&1 ;;
    openrc) rc-service keel-control-ha status >/dev/null 2>&1 ;;
    freebsd) service keel_control_ha status >/dev/null 2>&1 ;;
    fake) return 0 ;;
    *) return 1 ;;
  esac
}

cmd_status() {
  load_state
  _now=$(now_epoch)
  _active="inactive"
  if service_active; then _active="active"; fi
  _daemon="inactive"
  if ha_daemon_active; then _daemon="active"; fi
  printf 'node=%s role=%s term=%s leader=%s lease_until=%s now=%s lease_secs=%s quorum_lost_since=%s unhealthy_since=%s service=%s last_heartbeat=%s daemon=%s\n' \
    "$NODE" "$HA_ROLE" "$HA_TERM" "${HA_LEADER:--}" "$HA_LEASE_UNTIL" "$_now" "$LEASE_SECS" "$HA_QUORUM_LOST_SINCE" "$HA_UNHEALTHY_SINCE" "$_active" "$HA_LAST_HEARTBEAT" "$_daemon"
}

cmd_assert_leader() {
  _al_margin="${1:-0}"
  case "$_al_margin" in ""|*[!0-9]*) _al_margin=0 ;; esac
  if ! lock_state; then
    die "cannot lock HA state for leader assertion"
  fi
  load_state
  _al_term="$HA_TERM"
  _al_lease="$HA_LEASE_UNTIL"
  _al_ok=0
  _al_now=$(now_epoch)
  if [ "$HA_ROLE" = "leader" ] && [ "$HA_LEADER" = "$NODE" ] && [ "$HA_LEASE_UNTIL" -gt $((_al_now + _al_margin)) ]; then
    _al_ok=1
  fi
  unlock_state
  [ "$_al_ok" = "1" ] || die "not active HA leader on $NODE (term=$_al_term lease_until=$_al_lease now=$_al_now margin=$_al_margin)"
  service_active || die "$SERVICE_NAME is not active on $NODE"
  ha_daemon_active || die "HA daemon is not active on $NODE"
  printf 'node=%s role=leader term=%s lease_until=%s now=%s\n' "$NODE" "$_al_term" "$_al_lease" "$_al_now"
}

cmd_assert_leader_state() {
  if ! lock_state; then
    die "cannot lock HA state for leader-state assertion"
  fi
  load_state
  _als_role="$HA_ROLE"
  _als_leader="$HA_LEADER"
  _als_term="$HA_TERM"
  _als_lease="$HA_LEASE_UNTIL"
  _als_now=$(now_epoch)
  unlock_state
  if [ "$_als_role" != "leader" ] || [ "$_als_leader" != "$NODE" ] || [ "$_als_lease" -le $((_als_now + 1)) ]; then
    die "not active HA leader state on $NODE (role=$_als_role leader=${_als_leader:--} term=$_als_term lease_until=$_als_lease now=$_als_now)"
  fi
  ha_daemon_active || die "HA daemon is not active on $NODE"
  printf 'node=%s role=leader term=%s lease_until=%s now=%s\n' "$NODE" "$_als_term" "$_als_lease" "$_als_now"
}

cmd_preauth_create() {
  cmd_assert_leader 2 >/dev/null || die "not active HA leader"
  _pc_bin="${KEEL_HA_CONTROL_CLI:-}"
  if [ -n "$_pc_bin" ]; then
    validate_clean_abs_path "$_pc_bin"
  else
    for _pc_candidate in /usr/local/bin/keel-control /usr/local/sbin/keel-control /usr/bin/keel-control; do
      if [ -x "$_pc_candidate" ]; then _pc_bin="$_pc_candidate"; break; fi
    done
    [ -n "$_pc_bin" ] || die "keel-control binary not found in trusted absolute paths"
  fi
  _pc_tmp=$(mktemp "$KEEL_HA_STATE_DIR/preauth.out.XXXXXX") || die "cannot create preauth output temp file"
  if ! "$_pc_bin" preauthkeys create "$@" > "$_pc_tmp"; then
    _pc_rc=$?
    cat "$_pc_tmp" 2>/dev/null || true
    rm -f "$_pc_tmp" 2>/dev/null || true
    exit "$_pc_rc"
  fi
  if ! cmd_assert_leader 1 >/dev/null 2>&1; then
    rm -f "$_pc_tmp" 2>/dev/null || true
    die "leadership lost during preauth mint; refusing to return key"
  fi
  cat "$_pc_tmp"
  rm -f "$_pc_tmp" 2>/dev/null || true
}

notify_watchdog() {
  DAEMON_HEARTBEAT_SEQ=$((DAEMON_HEARTBEAT_SEQ + 1))
  if [ -n "${DAEMON_HEARTBEAT_FILE:-}" ]; then
    printf '%s\n' "$DAEMON_HEARTBEAT_SEQ" > "$DAEMON_HEARTBEAT_FILE" 2>/dev/null || true
  fi
}

process_start_signature() {
  _pss_pid="$1"
  _pss_ps=$(ps -o lstart= -p "$_pss_pid" 2>/dev/null || true)
  if [ -n "$_pss_ps" ]; then
    printf '%s\n' "$_pss_ps"
    return 0
  fi
  if [ -r "/proc/$_pss_pid/stat" ]; then
    sed 's/^.*) //' "/proc/$_pss_pid/stat" 2>/dev/null | awk '{print $20}'
    return 0
  fi
  return 1
}

start_daemon_watchdog() {
  _dw_tag="$$.$(now_epoch)"
  for _dw_old in "$KEEL_HA_STATE_DIR"/watchdog.heartbeat.*; do
    [ -e "$_dw_old" ] || continue
    rm -f "$_dw_old" 2>/dev/null || true
  done
  DAEMON_HEARTBEAT_FILE="$KEEL_HA_STATE_DIR/watchdog.heartbeat.$_dw_tag"
  DAEMON_HEARTBEAT_SEQ=0
  printf '0\n' > "$DAEMON_HEARTBEAT_FILE" 2>/dev/null || die "cannot initialize HA daemon watchdog heartbeat"
  _dw_hb="$DAEMON_HEARTBEAT_FILE"
  _dw_parent=$$
  _dw_parent_start=$(process_start_signature "$_dw_parent" 2>/dev/null || true)
  [ -n "$_dw_parent_start" ] || die "cannot determine daemon start signature for watchdog PID-reuse guard"
  (
    _dw_fence() {
      if [ -n "${KEEL_HA_ENV_FILE:-}" ]; then
        "$0" --node "$NODE" --env "$KEEL_HA_ENV_FILE" fence-local >/dev/null 2>&1 || true
      else
        "$0" --node "$NODE" fence-local >/dev/null 2>&1 || true
      fi
    }
    trap '' HUP
    _dw_cleanup() { rm -f "$_dw_hb" 2>/dev/null || true; }
    trap _dw_cleanup EXIT
    _dw_last=$(cat "$_dw_hb" 2>/dev/null || true)
    _dw_missed=0
    while :; do
      if ! sleep 1 2>/dev/null; then
        printf '[%s] ERROR: HA daemon watchdog cannot sleep; forcing exit\n' "$NODE" >&2
        kill -TERM "$_dw_parent" 2>/dev/null || true
        exit 1
      fi
      if ! kill -0 "$_dw_parent" 2>/dev/null; then
        _dw_fence
        exit 0
      fi
      _dw_now_start=$(process_start_signature "$_dw_parent" 2>/dev/null || true)
      if [ -n "$_dw_now_start" ] && [ "$_dw_now_start" != "$_dw_parent_start" ]; then
        _dw_fence
        exit 0
      fi
      _dw_cur=$(cat "$_dw_hb" 2>/dev/null || true)
      if [ -n "$_dw_cur" ] && [ "$_dw_cur" != "$_dw_last" ]; then
        _dw_last="$_dw_cur"
        _dw_missed=0
      else
        _dw_missed=$((_dw_missed + 1))
      fi
      if [ "$_dw_missed" -ge "$WATCHDOG_SECS" ]; then
        if ! kill -0 "$_dw_parent" 2>/dev/null; then
          _dw_fence
          exit 0
        fi
        _dw_now_start=$(process_start_signature "$_dw_parent" 2>/dev/null || true)
        if [ -n "$_dw_now_start" ] && [ "$_dw_now_start" != "$_dw_parent_start" ]; then
          _dw_fence
          exit 0
        fi
        printf '[%s] ERROR: HA daemon watchdog expired after %ss without heartbeat; forcing exit\n' "$NODE" "$WATCHDOG_SECS" >&2
        kill -TERM "$_dw_parent" 2>/dev/null || true
        sleep 2 2>/dev/null || true
        _dw_after_start=$(process_start_signature "$_dw_parent" 2>/dev/null || true)
        if [ -n "$_dw_after_start" ] && [ "$_dw_after_start" != "$_dw_parent_start" ]; then
          exit 0
        fi
        if ! kill -0 "$_dw_parent" 2>/dev/null; then
          exit 0
        fi
        kill -KILL "$_dw_parent" 2>/dev/null || true
        _dw_fence
        exit 0
      fi
    done
  ) &
  DAEMON_WATCHDOG_PID=$!
}

minimal_fence_local() {
  NODE="${CLI_NODE:-${KEEL_HA_NODE:-$(hostname 2>/dev/null || printf unknown)}}"
  case "$NODE" in
    ""|*[!A-Za-z0-9._:-]*) NODE="unknown" ;;
  esac
  SERVICE_NAME="${KEEL_HA_SERVICE_NAME:-}"
  if [ -z "$SERVICE_NAME" ]; then
    if [ "$(uname -s 2>/dev/null || true)" = "FreeBSD" ]; then
      SERVICE_NAME="keel_control"
    else
      SERVICE_NAME="keel-control"
    fi
  fi
  case "$SERVICE_NAME" in
    ""|*[!A-Za-z0-9._-]*)
      if [ "$(uname -s 2>/dev/null || true)" = "FreeBSD" ]; then SERVICE_NAME="keel_control"; else SERVICE_NAME="keel-control"; fi
      ;;
  esac
  _mf_dir="${KEEL_HA_STATE_DIR:-}"
  if [ -z "$_mf_dir" ]; then
    if [ "$(uname -s 2>/dev/null || true)" = "FreeBSD" ]; then
      _mf_dir="/var/db/keelscale/ha"
    else
      _mf_dir="/var/lib/keelscale/ha"
    fi
  fi
  case "$_mf_dir" in
    /*) KEEL_HA_STATE_DIR="$_mf_dir" ;;
    *) KEEL_HA_STATE_DIR="/var/lib/keelscale/ha" ;;
  esac
  case "${KEEL_HA_SERVICE_MANAGER:-auto}" in
    systemd|openrc|freebsd|fake|auto) ;;
    *) KEEL_HA_SERVICE_MANAGER="auto" ;;
  esac
  case "${KEEL_HA_PROCESS_NAME:-keel-control}" in
    ""|*[!A-Za-z0-9._-]*) KEEL_HA_PROCESS_NAME="keel-control" ;;
  esac
  log "minimal self-fencing on $NODE (configuration validation failed)"
  if ! stop_service_and_fence; then
    warn "minimal self-fence failed: $SERVICE_NAME is still active on $NODE"
    return 1
  fi
  if [ -d "$KEEL_HA_STATE_DIR" ] && [ ! -L "$KEEL_HA_STATE_DIR" ] \
    && [ "$(file_uid "$KEEL_HA_STATE_DIR")" = "$(id -u)" ]; then
    HA_STATE_FILE="$KEEL_HA_STATE_DIR/agent.state"
    LOCK_DIR="$KEEL_HA_STATE_DIR/state.lock"
    if lock_state; then
      _mf_term=0; _mf_vterm=0; _mf_vfor=""; _mf_hb=0; _mf_sync=0
      _mf_dns=0; _mf_epoch=0; _mf_digest=""
      if [ -f "$HA_STATE_FILE" ] && [ ! -L "$HA_STATE_FILE" ]; then
        while IFS='=' read -r _mf_k _mf_v; do
          case "$_mf_k" in
            HA_TERM) case "$_mf_v" in ""|*[!0-9]*) : ;; *) _mf_term="$_mf_v" ;; esac ;;
            HA_VOTED_TERM) case "$_mf_v" in ""|*[!0-9]*) : ;; *) _mf_vterm="$_mf_v" ;; esac ;;
            HA_VOTED_FOR) _mf_vfor="$_mf_v" ;;
            HA_LAST_HEARTBEAT) case "$_mf_v" in ""|*[!0-9]*) : ;; *) _mf_hb="$_mf_v" ;; esac ;;
            HA_LAST_SYNC) case "$_mf_v" in ""|*[!0-9]*) : ;; *) _mf_sync="$_mf_v" ;; esac ;;
            HA_LAST_DNS_CHECK) case "$_mf_v" in ""|*[!0-9]*) : ;; *) _mf_dns="$_mf_v" ;; esac ;;
            HA_STATE_EPOCH) case "$_mf_v" in ""|*[!0-9]*) : ;; *) _mf_epoch="$_mf_v" ;; esac ;;
            HA_STATE_DIGEST) case "$_mf_v" in ""|*[!0-9a-f]*) : ;; *) _mf_digest="$_mf_v" ;; esac ;;
          esac
        done < "$HA_STATE_FILE" || true
      fi
      HA_TERM="$_mf_term"
      HA_VOTED_TERM="$_mf_vterm"
      HA_VOTED_FOR="$_mf_vfor"
      HA_LEADER=""
      HA_LEASE_UNTIL=0
      HA_LAST_HEARTBEAT="$_mf_hb"
      HA_ROLE="follower"
      HA_QUORUM_LOST_SINCE=0
      HA_UNHEALTHY_SINCE=0
      HA_LAST_SYNC="$_mf_sync"
      HA_LAST_DNS_CHECK="$_mf_dns"
      HA_STATE_EPOCH="$_mf_epoch"
      HA_STATE_DIGEST="$_mf_digest"
      save_state || warn "minimal self-fence could not persist follower state"
      unlock_state
    fi
  fi
  return 0
}

cmd_daemon() {
  # On agent startup always clear any stale leadership claim and stop the
  # local control service; only a fresh quorum election may start it again.
  fence_self "daemon startup" || die "cannot fence local service at startup"
  # Give an existing healthy leader a full election timeout window to deliver a
  # heartbeat before this freshly started/rebooted node considers campaigning.
  if lock_state; then
    load_state
    HA_LAST_HEARTBEAT=$(now_epoch)
    save_state || warn "could not persist startup heartbeat grace timestamp"
    unlock_state
  fi
  if [ "${KEEL_HA_SYNC_STATE:-0}" != "1" ]; then
    HA_ASYNC_SYNC=1
  fi
  trap '' HUP
  trap 'daemon_cleanup' EXIT INT TERM ABRT SEGV BUS QUIT
  if [ -n "${KEEL_HA_SSH_HOOK:-}" ]; then
    warn "KEEL_HA_SSH_HOOK is set; peer SSH source-IP verification is bypassed by the hook transport"
  elif [ "${KEEL_HA_ALLOW_SSH_SOURCE_MISMATCH:-0}" != "1" ]; then
    warn "strict SSH source-IP verification is active: peer SSH TCP source must equal each node's configured control IP; set KEEL_HA_ALLOW_SSH_SOURCE_MISMATCH=1 for NAT/bastion/multi-homed/override links"
  fi
  log "starting HA daemon on $NODE (cluster: $CLUSTER_HOSTS)"
  start_daemon_watchdog
  notify_watchdog
  while :; do
    reap_background_workers
    tick || warn "tick failed"
    notify_watchdog
    sleep "$TICK_SECS"
  done
}

main() {
  if [ "$COMMAND" = "fence-local" ]; then
    if (require_cluster_env && setup_runtime_paths) >/dev/null 2>&1; then
      require_cluster_env
      setup_runtime_paths
      fence_self "fence-local"
    else
      warn "HA configuration validation failed; using minimal fence-local"
      minimal_fence_local
    fi
    return $?
  fi
  if [ "$COMMAND" = "assert-leader-state" ] && [ "$_PROTECTHOME_FLEET_HIDDEN" = "1" ] && { \
    [ "${FLEET_CONFIGURED:-0}" != "1" ] || [ -z "$DOMAIN" ] || [ -z "$ZONE_NAME" ] \
    || [ -z "$PRIMARY_HOST" ] || [ -z "$PRIMARY_IP" ] \
    || [ -z "$STANDBY_CN_HOST" ] || [ -z "$STANDBY_CN_IP" ] \
    || [ -z "$STANDBY_INTL_HOST" ] || [ -z "$STANDBY_INTL_IP" ]; \
  }; then
    NODE="${CLI_NODE:-${KEEL_HA_NODE:-$(hostname 2>/dev/null || true)}}"
    case "$NODE" in
      ""|-*|*[!A-Za-z0-9.@_:-]*) die "Cannot determine valid local node identity for assert-leader-state under ProtectHome=true" ;;
    esac
    CLUSTER_HOSTS="$NODE${PRIMARY_HOST:+ $PRIMARY_HOST}${STANDBY_CN_HOST:+ $STANDBY_CN_HOST}${STANDBY_INTL_HOST:+ $STANDBY_INTL_HOST}"
    setup_runtime_paths
    cmd_assert_leader_state
    return $?
  fi
  if [ "$COMMAND" = "daemon" ]; then
    if ! (require_cluster_env && setup_runtime_paths) >/dev/null 2>&1; then
      warn "HA configuration validation failed; fencing local service before exit"
      minimal_fence_local || true
      die "HA configuration validation failed"
    fi
  fi
  require_cluster_env
  setup_runtime_paths
  case "$COMMAND" in
    status) cmd_status ;;
    tick) tick ;;
    daemon) cmd_daemon ;;
    fence-local) fence_self "fence-local" ;;
    assert-leader) cmd_assert_leader ;;
    assert-leader-state) cmd_assert_leader_state ;;
    preauth-create) cmd_preauth_create "$@" ;;
    peer)
      [ "$#" -ge 1 ] || die "missing peer operation"
      _pop="$1"
      shift
      case "$_pop" in
        probe) [ "$#" -eq 0 ] || die "probe takes no arguments"; peer_probe ;;
        heartbeat) peer_heartbeat "$@" ;;
        vote) peer_vote "$@" ;;
        release) peer_release "$@" ;;
        sync-receive) peer_sync_receive "$@" ;;
        *) die "unknown peer operation: $_pop" ;;
      esac
      ;;
    -h|--help) usage 0 ;;
    *) usage 2 ;;
  esac
}

main "$@"
