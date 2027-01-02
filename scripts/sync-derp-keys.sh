#!/bin/sh
# Synchronize non-expired `keel-control` node public keys to private `keel-derper`
# allowlists (`--authorized-keys-file`) via `/usr/local/sbin/derp-recv-authorized-keys`.
#
# Automatically discovers the active 3-node HA `keel-control` leader (aborting
# fail-closed on split-brain, inactive supervisor, or expired leader lease), safely
# resolves manifest and state-file paths from `/etc/keelscale/ha.env` without
# shell-sourcing, filters out `expired: true` and revoked dynamic node records
# (note: offline `nodes list --json` exports static + durable dynamic nodes;
# transient `ephemeral: true` dynamic nodes are managed in-memory when co-located
# `--authorized-keys-out` is used), enforces `>= FLEET_MIN_NODES_ONLINE`, and
# pushes sorted `nodekey:<64hex>` allowlists to `FLEET_DERP_RELAYS`.
#
# Usage:
#   sync-derp-keys.sh [--from <control-host>] [--exclude <relay1,relay2>] [--dry-run]
set -eu
umask 077
CDPATH=''
unset CDPATH

REPO_ROOT=$(cd -- "$(dirname -- "$0")/.." && pwd)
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

DERP_SYNC_TMPD=""
LOCK_DIR=""
LOCK_HELD=0

log()  { printf '[sync-derp-keys] %s\n' "$*"; }
warn() { printf '[sync-derp-keys] WARN: %s\n' "$*" >&2; }
die()  { printf '[sync-derp-keys] ERROR: %s\n' "$*" >&2; exit 1; }
die_usage() { printf '[sync-derp-keys] ERROR: %s\n' "$*" >&2; exit 2; }

cleanup_all() {
  _rc=$?
  trap - EXIT HUP INT PIPE TERM
  if [ -n "$DERP_SYNC_TMPD" ] && [ -d "$DERP_SYNC_TMPD" ]; then
    rm -rf "$DERP_SYNC_TMPD"
  fi
  if [ "$LOCK_HELD" = "1" ] && [ -n "$LOCK_DIR" ] && [ ! -L "$LOCK_DIR" ]; then
    _cur_lpid=""
    if [ -f "$LOCK_DIR/pid" ] && [ ! -L "$LOCK_DIR/pid" ]; then
      _cur_lpid=$(tr -d ' \t\r\n' < "$LOCK_DIR/pid" 2>/dev/null || true)
    fi
    if [ -z "$_cur_lpid" ] || [ "$_cur_lpid" = "$$" ]; then
      rm -f "$LOCK_DIR/pid" 2>/dev/null || true
      rmdir "$LOCK_DIR" 2>/dev/null || true
    fi
  fi
  return "$_rc"
}
trap cleanup_all EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 141' PIPE
trap 'exit 143' TERM

usage() {
  cat <<EOF
Usage: $0 [--from <control-host>] [--exclude <relay1,relay2>] [--dry-run]

Options:
  --from HOST        Export node keys from a specific configured keel-control host
                     (default: auto-discover active HA leader via quorum status)
  --exclude LIST     Comma-separated DERP relay hostnames to skip during maintenance
  --dry-run          Validate HA leader, export & verify keys, and print WOULD-SYNC
                     summary without modifying remote DERP relays
  -h, --help         Show this help
EOF
  exit "${1:-0}"
}

if [ "${1:-}" = "sync-derp-keys" ]; then
  shift
fi

SRC_HOST_ARG=""
EXCLUDE_RELAYS=""
DRY_RUN=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --from)
      [ "$#" -ge 2 ] || die_usage "missing value for --from"
      SRC_HOST_ARG="$2"
      shift 2
      ;;
    --from=*)
      SRC_HOST_ARG="${1#--from=}"
      [ -n "$SRC_HOST_ARG" ] || die_usage "empty value for --from"
      shift
      ;;
    --exclude)
      [ "$#" -ge 2 ] || die_usage "missing value for --exclude"
      EXCLUDE_RELAYS="${EXCLUDE_RELAYS:+$EXCLUDE_RELAYS }$(printf '%s' "$2" | tr ',' ' ')"
      shift 2
      ;;
    --exclude=*)
      _ex_v="${1#--exclude=}"
      [ -n "$_ex_v" ] || die_usage "empty value for --exclude"
      EXCLUDE_RELAYS="${EXCLUDE_RELAYS:+$EXCLUDE_RELAYS }$(printf '%s' "$_ex_v" | tr ',' ' ')"
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage 0
      ;;
    *)
      die_usage "unknown option: $1"
      ;;
  esac
done

if [ -n "$SRC_HOST_ARG" ]; then
  case "$SRC_HOST_ARG" in
    -*|*[!A-Za-z0-9._-]*) die_usage "invalid --from host '$SRC_HOST_ARG'" ;;
  esac
fi

if [ -n "$EXCLUDE_RELAYS" ]; then
  set -f
  for _ex_h in $EXCLUDE_RELAYS; do
    case "$_ex_h" in
      -*|*[!A-Za-z0-9._-]*) set +f; die_usage "invalid --exclude relay host '$_ex_h'" ;;
    esac
  done
  set +f
fi

file_uid() {
  stat -c %u "$1" 2>/dev/null || stat -f %u "$1" 2>/dev/null || true
}

file_uid_deref() {
  stat -Lc %u "$1" 2>/dev/null || stat -Lf %u "$1" 2>/dev/null || true
}

local_sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  elif [ -x /sbin/sha256 ]; then
    /sbin/sha256 -q "$1"
  else
    python3 -c 'import hashlib, pathlib, sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())' "$1"
  fi
}

check_local_ancestor_entry() {
  _cla_anc="$1"
  _cla_uid="$2"
  _cla_lbl="$3"
  if [ -L "$_cla_anc" ]; then
    _cla_luid=$(file_uid "$_cla_anc")
    if [ "$_cla_luid" != "0" ] && [ "$_cla_luid" != "$_cla_uid" ]; then
      die_usage "$_cla_lbl ancestor symlink '$_cla_anc' is owned by untrusted uid '$_cla_luid'"
    fi
  fi
  _cla_auid=$(file_uid_deref "$_cla_anc")
  if [ "$_cla_auid" != "0" ] && [ "$_cla_auid" != "$_cla_uid" ]; then
    die_usage "$_cla_lbl ancestor '$_cla_anc' is owned by untrusted uid '$_cla_auid'"
  fi
  _cla_mode=$(ls -ldL "$_cla_anc" 2>/dev/null | awk '{print $1}' || true)
  case "$_cla_mode" in
    ""|*+*)
      die_usage "$_cla_lbl ancestor '$_cla_anc' carries extended ACLs or unreadable mode ($_cla_mode)"
      ;;
    d????w*|d???????w*)
      case "$_cla_mode" in
        d????????[tT]*)
          if [ "$_cla_auid" != "0" ]; then
            die_usage "$_cla_lbl sticky ancestor '$_cla_anc' must be owned by root"
          fi
          ;;
        *)
          die_usage "$_cla_lbl ancestor '$_cla_anc' must not be un-sticky group/world writable ($_cla_mode)"
          ;;
      esac
      ;;
    d*) ;;
    *)
      die_usage "$_cla_lbl ancestor '$_cla_anc' is not a directory ($_cla_mode)"
      ;;
  esac
}

walk_local_namei_ancestors() {
  _wln_in="$1"
  _wln_uid="$2"
  _wln_lbl="$3"
  case "$_wln_in" in
    /*) ;;
    *) die_usage "internal non-absolute path in $_wln_lbl ancestor check: $_wln_in" ;;
  esac
  check_local_ancestor_entry "/" "$_wln_uid" "$_wln_lbl"
  _wln_cur="/"
  _wln_rem="${_wln_in#/}"
  _wln_hops=0
  while [ -n "$_wln_rem" ]; do
    case "$_wln_rem" in
      */*) _wln_seg="${_wln_rem%%/*}"; _wln_rem="${_wln_rem#*/}" ;;
      *)   _wln_seg="$_wln_rem"; _wln_rem="" ;;
    esac
    case "$_wln_seg" in
      ""|".") continue ;;
      "..") _wln_cur=$(dirname "$_wln_cur"); continue ;;
    esac
    if [ "$_wln_cur" = "/" ]; then
      _wln_nxt="/$_wln_seg"
    else
      _wln_nxt="$_wln_cur/$_wln_seg"
    fi
    check_local_ancestor_entry "$_wln_nxt" "$_wln_uid" "$_wln_lbl"
    if [ -L "$_wln_nxt" ]; then
      _wln_hops=$((_wln_hops + 1))
      if [ "$_wln_hops" -gt 40 ]; then
        die_usage "$_wln_lbl symlink chain exceeds 40 hops: $_wln_in"
      fi
      _wln_rl=$(readlink "$_wln_nxt" 2>/dev/null || true)
      if [ -z "$_wln_rl" ]; then
        die_usage "unreadable symlink in $_wln_lbl ancestor: $_wln_nxt"
      fi
      case "$_wln_rl" in
        /*) _wln_cur="/"; _wln_rem="${_wln_rl#/}${_wln_rem:+/$_wln_rem}" ;;
        *)  _wln_rem="${_wln_rl}${_wln_rem:+/$_wln_rem}" ;;
      esac
    else
      _wln_cur="$_wln_nxt"
    fi
  done
}

check_local_path_ancestors() {
  _clp_p="$1"
  _clp_lbl="$2"
  _clp_uid=$(id -u)
  [ -n "$_clp_uid" ] || die_usage "cannot determine uid for $_clp_lbl"
  case "/$_clp_p/" in
    */../*) die_usage "$_clp_lbl must not contain '..' path traversal: $_clp_p" ;;
  esac
  _clp_dir=$(dirname "$_clp_p")
  if [ ! -d "$_clp_dir" ] || [ -L "$_clp_dir" ]; then
    die_usage "$_clp_lbl parent must be a real directory: $_clp_dir"
  fi
  _clp_duid=$(file_uid "$_clp_dir")
  if [ "$_clp_duid" != "0" ] && [ "$_clp_duid" != "$_clp_uid" ]; then
    die_usage "$_clp_lbl parent '$_clp_dir' must be owned by root or uid $_clp_uid"
  fi
  _clp_dm=$(ls -ld "$_clp_dir" 2>/dev/null | awk '{print $1}' || true)
  case "$_clp_dm" in
    ""|*+*)
      die_usage "$_clp_lbl parent '$_clp_dir' carries extended ACLs or unreadable mode ($_clp_dm)"
      ;;
    d????w*|d???????w*)
      case "$_clp_dm" in
        d????????[tT]*)
          [ "$_clp_duid" = "0" ] || die_usage "$_clp_lbl sticky parent '$_clp_dir' must be owned by root"
          ;;
        *)
          die_usage "$_clp_lbl parent '$_clp_dir' must not be group/world writable ($_clp_dm)"
          ;;
      esac
      ;;
    d*) ;;
    *) die_usage "$_clp_lbl parent '$_clp_dir' is not a directory ($_clp_dm)" ;;
  esac
  case "$_clp_dir" in
    /*)
      walk_local_namei_ancestors "$_clp_dir" "$_clp_uid" "$_clp_lbl"
      ;;
    *)
      _clp_cwd_p=$(pwd -P) || die_usage "cannot resolve working directory for $_clp_lbl"
      _clp_cwd_l=$(pwd) || die_usage "cannot read logical working directory for $_clp_lbl"
      walk_local_namei_ancestors "$_clp_cwd_p/$_clp_dir" "$_clp_uid" "$_clp_lbl"
      if [ "$_clp_cwd_l" != "$_clp_cwd_p" ]; then
        walk_local_namei_ancestors "$_clp_cwd_l/$_clp_dir" "$_clp_uid" "$_clp_lbl"
      fi
      ;;
  esac
}

load_fleet_env() {
  if [ "$FLEET_ENV_DUAL_WARN" = "1" ]; then
    warn "both private/fleet.env and scripts/fleet.env exist; using private/fleet.env"
  fi
  case "$FLEET_ENV" in
    */*) _fe_path="$FLEET_ENV" ;;
    *)   _fe_path="./$FLEET_ENV" ;;
  esac
  if [ "$FLEET_ENV_EXPLICIT" = "1" ] || [ -e "$_fe_path" ] || [ -L "$_fe_path" ]; then
    [ ! -L "$_fe_path" ] || die_usage "Fleet inventory must not be a symlink: ${FLEET_ENV}"
    [ -f "$_fe_path" ] || die_usage "Fleet inventory is not a regular file: ${FLEET_ENV}"
    [ -r "$_fe_path" ] || die_usage "Fleet inventory is not readable: ${FLEET_ENV}"
    [ "$(file_uid "$_fe_path")" = "$(id -u)" ] || die_usage "Fleet inventory '${FLEET_ENV}' must be owned by uid $(id -u)"
    check_local_path_ancestors "$_fe_path" "Fleet inventory"
    _fe_dir=$(dirname "$_fe_path")
    _fe_dm=$(ls -ld "$_fe_dir" 2>/dev/null | awk '{print $1}' || true)
    case "$_fe_dm" in
      ""|?????w*|????????w*|*+*) die_usage "Fleet inventory parent '${_fe_dir}' must not be group/world writable (${_fe_dm})" ;;
    esac
    _fe_mode=$(ls -ld "$_fe_path" 2>/dev/null | awk '{print $1}' || true)
    case "$_fe_mode" in
      -[r-][w-][x-]------|-[r-][w-][x-]------.|-[r-][w-][x-]------@) ;;
      *) die_usage "Fleet inventory '${FLEET_ENV}' has permissive mode (${_fe_mode}); run: chmod 0600 '${FLEET_ENV}'" ;;
    esac
    # shellcheck disable=SC1090
    . "$_fe_path"
  else
    die_usage "Missing ${FLEET_ENV}; copy scripts/fleet.env.example to private/fleet.env (mode 0600) or set KEEL_FLEET_ENV"
  fi
  [ "${FLEET_CONFIGURED:-0}" = "1" ] || die_usage "${FLEET_ENV} does not set FLEET_CONFIGURED=1"

  if [ -n "${FLEET_SSH_KNOWN_HOSTS:-}" ]; then
    case "$FLEET_SSH_KNOWN_HOSTS" in
      /*/*) ;;
      *) die_usage "FLEET_SSH_KNOWN_HOSTS must be an absolute path: $FLEET_SSH_KNOWN_HOSTS" ;;
    esac
    case "${FLEET_SSH_KNOWN_HOSTS}/" in
      */../*|*/./*|*//*) die_usage "Invalid FLEET_SSH_KNOWN_HOSTS path: $FLEET_SSH_KNOWN_HOSTS" ;;
    esac
    case "$FLEET_SSH_KNOWN_HOSTS" in
      *[!A-Za-z0-9./_-]*) die_usage "Invalid characters in FLEET_SSH_KNOWN_HOSTS: $FLEET_SSH_KNOWN_HOSTS" ;;
    esac
    [ -f "$FLEET_SSH_KNOWN_HOSTS" ] && [ ! -L "$FLEET_SSH_KNOWN_HOSTS" ] && [ -r "$FLEET_SSH_KNOWN_HOSTS" ] \
      || die_usage "Unreadable or symlinked FLEET_SSH_KNOWN_HOSTS: $FLEET_SSH_KNOWN_HOSTS"
    [ "$(file_uid "$FLEET_SSH_KNOWN_HOSTS")" = "$(id -u)" ] \
      || die_usage "FLEET_SSH_KNOWN_HOSTS must be owned by uid $(id -u): $FLEET_SSH_KNOWN_HOSTS"
    check_local_path_ancestors "$FLEET_SSH_KNOWN_HOSTS" "FLEET_SSH_KNOWN_HOSTS"
    _kh_dir=$(dirname "$FLEET_SSH_KNOWN_HOSTS")
    case "$(ls -ld "$_kh_dir" 2>/dev/null | awk '{print $1}' || true)" in
      ""|?????w*|????????w*|*+*) die_usage "FLEET_SSH_KNOWN_HOSTS parent must not be group/world writable: $_kh_dir" ;;
    esac
    case "$(ls -ld "$FLEET_SSH_KNOWN_HOSTS" 2>/dev/null | awk '{print $1}' || true)" in
      ""|?????w*|????????w*|*+*) die_usage "FLEET_SSH_KNOWN_HOSTS must not be group/world writable: $FLEET_SSH_KNOWN_HOSTS" ;;
    esac
    SSH_OPTS="-o ConnectTimeout=8 -o ServerAliveInterval=5 -o ServerAliveCountMax=3 -o BatchMode=yes -o ControlMaster=no -o ControlPath=none -o StrictHostKeyChecking=yes -o UserKnownHostsFile=${FLEET_SSH_KNOWN_HOSTS}"
  elif [ "${KEEL_ALLOW_SSH_TOFU:-0}" = "1" ]; then
    warn "KEEL_ALLOW_SSH_TOFU=1: SSH host-key checking is using TOFU (accept-new)"
    SSH_OPTS="-o ConnectTimeout=8 -o ServerAliveInterval=5 -o ServerAliveCountMax=3 -o BatchMode=yes -o ControlMaster=no -o ControlPath=none -o StrictHostKeyChecking=accept-new"
  else
    die_usage "FLEET_SSH_KNOWN_HOSTS is required for fail-closed SSH host-key checking (or set KEEL_ALLOW_SSH_TOFU=1)"
  fi
}

in_word_list() {
  _iw_want="$1"
  _iw_glob=0
  case "$-" in *f*) _iw_glob=1 ;; esac
  set -f
  for _iw_item in $2; do
    if [ "$_iw_item" = "$_iw_want" ]; then
      [ "$_iw_glob" = "1" ] || set +f
      return 0
    fi
  done
  [ "$_iw_glob" = "1" ] || set +f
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
${FLEET_SSH_OVERRIDES:-${FLEET_SSH_TARGET_OVERRIDES:-}}
EOF
  if [ -n "$_st_raw" ]; then
    printf '%s\n' "$_st_raw"
  else
    printf '%s\n' "$_st_node"
  fi
}

validate_ssh_target() {
  _vs_raw="$1"
  case "$_vs_raw" in
    *[!A-Za-z0-9._@:\ -]*) die_usage "Unsafe characters in SSH target '$_vs_raw'" ;;
  esac
  _vs_glob=0
  case "$-" in *f*) _vs_glob=1 ;; esac
  set -f
  _vs_want=""
  _vs_host_seen=0
  for _vs_tok in $_vs_raw; do
    if [ -n "$_vs_want" ]; then
      case "$_vs_want" in
        port)
          case "$_vs_tok" in
            ""|0*|*[!0-9]*) [ "$_vs_glob" = "1" ] || set +f; die_usage "Invalid SSH port '$_vs_tok' in '$_vs_raw'" ;;
          esac
          [ "${#_vs_tok}" -le 5 ] && [ "$_vs_tok" -le 65535 ] || { [ "$_vs_glob" = "1" ] || set +f; die_usage "Out-of-range SSH port '$_vs_tok'"; }
          ;;
        user)
          case "$_vs_tok" in
            ""|-*|*[!a-zA-Z0-9._-]*) [ "$_vs_glob" = "1" ] || set +f; die_usage "Invalid SSH user '$_vs_tok' in '$_vs_raw'" ;;
          esac
          ;;
      esac
      _vs_want=""
      continue
    fi
    case "$_vs_tok" in
      -p|-l|-4|-6)
        [ "$_vs_host_seen" = "0" ] || { [ "$_vs_glob" = "1" ] || set +f; die_usage "SSH flags must precede host in '$_vs_raw'"; }
        case "$_vs_tok" in -p) _vs_want="port" ;; -l) _vs_want="user" ;; esac
        ;;
      -*)
        [ "$_vs_glob" = "1" ] || set +f
        die_usage "Disallowed SSH option '$_vs_tok' in '$_vs_raw'"
        ;;
      *)
        [ "$_vs_host_seen" = "0" ] || { [ "$_vs_glob" = "1" ] || set +f; die_usage "Unexpected extra SSH token '$_vs_tok' in '$_vs_raw'"; }
        case "$_vs_tok" in
          *@*@*|*@|*:*|@*|*[!a-zA-Z0-9.@_-]*)
            [ "$_vs_glob" = "1" ] || set +f
            die_usage "Invalid SSH host '$_vs_tok' in '$_vs_raw'"
            ;;
        esac
        _vs_host_seen=1
        ;;
    esac
  done
  [ "$_vs_glob" = "1" ] || set +f
  [ -z "$_vs_want" ] || die_usage "Missing value after SSH flag in '$_vs_raw'"
  [ "$_vs_host_seen" = "1" ] || die_usage "Missing SSH hostname in '$_vs_raw'"
}

ssh_run_n() {
  _srn_host="$1"
  shift
  _srn_target=$(ssh_target_for "$_srn_host")
  set -f
  # shellcheck disable=SC2086
  set -- $SSH_OPTS $_srn_target "$@"
  set +f
  ssh -n "$@"
}

ssh_run_io() {
  _sri_host="$1"
  shift
  _sri_target=$(ssh_target_for "$_sri_host")
  set -f
  # shellcheck disable=SC2086
  set -- $SSH_OPTS $_sri_target "$@"
  set +f
  ssh "$@"
}

control_root_prefix() {
  if in_word_list "$1" "${KEEL_HA_SUDO_HOSTS:-${HS_SUDO_HOSTS:-}}"; then
    printf 'sudo -n '
  else
    printf ''
  fi
}

ctrl_test_root_snippet() {
  if [ "${KEEL_DEPLOY_CONTROL_TEST_ROOTS:-0}" = "1" ]; then
    cat <<'EOF_TR'
R="${KEEL_DEPLOY_CONTROL_NODE_ROOT:?}"
R="${R%/}"
case "$R" in /*/*) ;; *) exit 1 ;; esac
case "$R" in */../*|*/..|*/./*|*/.|*//*|*[!A-Za-z0-9._/-]*) exit 1 ;; esac
EOF_TR
  else
    printf '%s\n' 'R=""'
  fi
}

reclaim_stale_sync_lock() {
  _rsl_reclaim="${LOCK_DIR}.reclaim"
  if ! mkdir -m 0700 "$_rsl_reclaim" 2>/dev/null; then
    sleep 0.5 2>/dev/null || sleep 1
    return 1
  fi
  _rsl_ok=0
  if [ -d "$LOCK_DIR" ] && [ ! -L "$LOCK_DIR" ] && [ "$(file_uid "$LOCK_DIR")" = "$(id -u)" ]; then
    if [ -f "$LOCK_DIR/pid" ] && [ ! -L "$LOCK_DIR/pid" ]; then
      _rsl_pid=$(tr -d ' \t\r\n' < "$LOCK_DIR/pid" 2>/dev/null || true)
      case "$_rsl_pid" in
        ""|*[!0-9]*) ;;
        *)
          if ! kill -0 "$_rsl_pid" 2>/dev/null; then
            _rsl_stale="${LOCK_DIR}.stale.$$"
            rm -rf "$_rsl_stale" 2>/dev/null || true
            if mv "$LOCK_DIR" "$_rsl_stale" 2>/dev/null; then
              rm -f "$_rsl_stale/pid" 2>/dev/null || true
              rmdir "$_rsl_stale" 2>/dev/null || true
              _rsl_ok=1
            fi
          fi
          ;;
      esac
    fi
  fi
  rmdir "$_rsl_reclaim" 2>/dev/null || true
  [ "$_rsl_ok" = "1" ]
}

acquire_sync_lock() {
  if [ -n "${KEEL_DERP_SYNC_LOCK_DIR:-}" ]; then
    LOCK_DIR="$KEEL_DERP_SYNC_LOCK_DIR"
  elif [ "$(id -u)" = "0" ]; then
    if [ -d /run ] && [ ! -L /run ]; then
      LOCK_DIR="/run/keelscale-sync-derp-keys.lock"
    elif [ -d /var/run ] && [ ! -L /var/run ]; then
      LOCK_DIR="/var/run/keelscale-sync-derp-keys.lock"
    else
      LOCK_DIR="/tmp/keelscale-sync-derp-keys.lock"
    fi
  else
    if [ -n "${XDG_RUNTIME_DIR:-}" ]; then
      _lb_root="$XDG_RUNTIME_DIR"
    elif [ -n "${HOME:-}" ]; then
      _lb_root="${HOME}/.cache"
    else
      die "Cannot determine a private runtime directory for sync lock (set XDG_RUNTIME_DIR or HOME)"
    fi
    [ ! -L "$_lb_root" ] || die_usage "Refusing symlinked runtime/cache directory: $_lb_root"
    if [ ! -d "$_lb_root" ]; then
      mkdir -p "$_lb_root" 2>/dev/null || die "Cannot create runtime directory: $_lb_root"
      chmod 0700 "$_lb_root" 2>/dev/null || true
    fi
    _lb="${_lb_root}/keelscale"
    [ ! -L "$_lb" ] || die_usage "Refusing symlinked lock directory parent: $_lb"
    if [ ! -d "$_lb" ]; then
      mkdir -p "$_lb" 2>/dev/null || die "Cannot create lock parent directory: $_lb"
    fi
    chmod 0700 "$_lb" 2>/dev/null || true
    LOCK_DIR="$_lb/sync-derp-keys.lock"
  fi
  check_local_path_ancestors "$LOCK_DIR" "DERP sync lock"
  _att=0
  while [ "$_att" -lt 2 ]; do
    if mkdir -m 0700 "$LOCK_DIR" 2>/dev/null; then
      LOCK_HELD=1
      printf '%s\n' "$$" > "$LOCK_DIR/pid"
      return 0
    fi
    [ ! -L "$LOCK_DIR" ] || die "Refusing symlinked sync lock: $LOCK_DIR"
    [ -d "$LOCK_DIR" ] || die "Sync lock path is not a directory: $LOCK_DIR"
    _lowner=$(file_uid "$LOCK_DIR")
    [ "$_lowner" = "$(id -u)" ] || die "Refusing sync lock owned by uid '$_lowner': $LOCK_DIR"
    if [ -f "$LOCK_DIR/pid" ] && [ ! -L "$LOCK_DIR/pid" ]; then
      _lpid=$(tr -d ' \t\r\n' < "$LOCK_DIR/pid" 2>/dev/null || true)
      case "$_lpid" in
        ""|*[!0-9]*)
          sleep 0.5 2>/dev/null || sleep 1
          _lpid=$(tr -d ' \t\r\n' < "$LOCK_DIR/pid" 2>/dev/null || true)
          case "$_lpid" in
            ""|*[!0-9]*) die "Sync lock has invalid pid file; refusing to preempt: $LOCK_DIR" ;;
          esac
          ;;
      esac
      if kill -0 "$_lpid" 2>/dev/null; then
        die "Another sync-derp-keys operation is running (pid $_lpid, lock $LOCK_DIR)"
      fi
      reclaim_stale_sync_lock || true
      _att=$((_att + 1))
      continue
    fi
    sleep 0.5 2>/dev/null || sleep 1
    if [ -f "$LOCK_DIR/pid" ] && [ ! -L "$LOCK_DIR/pid" ]; then
      _lpid=$(tr -d ' \t\r\n' < "$LOCK_DIR/pid" 2>/dev/null || true)
      case "$_lpid" in
        ""|*[!0-9]*) die "Sync lock has invalid pid file; refusing to preempt: $LOCK_DIR" ;;
      esac
      if kill -0 "$_lpid" 2>/dev/null; then
        die "Another sync-derp-keys operation is running (pid $_lpid, lock $LOCK_DIR)"
      fi
      reclaim_stale_sync_lock || true
      _att=$((_att + 1))
      continue
    fi
    die "Sync lock directory has no pid file; refusing to preempt: $LOCK_DIR"
  done
  die "Another sync-derp-keys operation holds lock: $LOCK_DIR"
}

resolve_source_control_host() {
  _want_src="$1"
  _rsnip=$(ctrl_test_root_snippet)
  _ha_report=""
  for _ch in $CTRL_HOSTS; do
    _cpfx=$(control_root_prefix "$_ch")
    _hrc=0
    _hout=$(ssh_run_n "$_ch" "${_cpfx}sh -eu -c '
      $_rsnip
      HA_ENV_P=\"\"
      for _hec in \"\$R/etc/keelscale/ha.env\" \"\$R/usr/local/etc/keelscale/ha.env\"; do
        [ ! -L \"\$_hec\" ] || exit 1
        if [ -e \"\$_hec\" ]; then
          [ -f \"\$_hec\" ] || exit 1
          [ -n \"\$HA_ENV_P\" ] || HA_ENV_P=\"\$_hec\"
        fi
      done
      ha=\"\"
      for p in \"\$R/usr/local/bin/keel-control-ha.sh\" \"\$R/usr/local/sbin/keel-control-ha.sh\"; do
        if [ -x \"\$p\" ] && [ ! -L \"\$p\" ]; then ha=\"\$p\"; break; fi
      done
      if [ -z \"\$ha\" ]; then
        markers=0
        for mf in \"\$R/etc/keelscale/ha.env\" \"\$R/usr/local/etc/keelscale/ha.env\" \"\$R/var/lib/keelscale/ha/agent.state\" \"\$R/var/db/keelscale/ha/agent.state\"; do
          if [ -e \"\$mf\" ] || [ -L \"\$mf\" ]; then markers=1; fi
        done
        if [ \"\$markers\" = \"1\" ]; then
          echo \"__ha_broken__\"
        else
          echo \"__ha_unavailable__\"
        fi
        exit 0
      fi
      if [ -n \"\$R\" ] && [ -n \"\$HA_ENV_P\" ]; then
        \"\$ha\" --env \"\$HA_ENV_P\" status
      else
        \"\$ha\" status
      fi
    '" 2>/dev/null) || _hrc=$?
    if [ "$_hrc" -eq 0 ]; then
      _hline=$(printf '%s' "$_hout" | tr '\n' ' ' | sed 's/[[:space:]]*$//')
      [ -n "$_hline" ] || _hline="__probe_error__"
    elif [ "$_hrc" -eq 255 ]; then
      _hline="__ssh_fail__"
    else
      _hline="__probe_error__"
    fi
    _ha_report="${_ha_report}${_ch}|${_hline}
"
  done

  _resolved=$(python3 - "$_want_src" "$CTRL_HOSTS" "$_ha_report" <<'PY'
import sys

want = sys.argv[1]
ctrl_hosts = sys.argv[2].split()
records = {}
for raw in sys.argv[3].splitlines():
    if "|" not in raw:
        continue
    h, rest = raw.split("|", 1)
    records[h] = rest.strip()

parsed = {}
ha_present = False
for h in ctrl_hosts:
    st = records.get(h, "__ssh_fail__")
    if st == "__ha_broken__":
        print(f"ERR:{h} has HA state markers without executable keel-control-ha.sh")
        sys.exit(0)
    if st == "__probe_error__":
        print(f"ERR:HA status probe failed on {h}")
        sys.exit(0)
    if st in ("__ssh_fail__", "__ha_unavailable__"):
        parsed[h] = {"state": st}
        continue
    ha_present = True
    kv = {}
    for tok in st.split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            kv[k] = v
    rep_node = kv.get("node", "")
    if rep_node and rep_node != h:
        print(f"ERR:HA node identity mismatch on {h} (reported node={rep_node})")
        sys.exit(0)
    role = kv.get("role", "")
    term_s = kv.get("term", "")
    ldr = kv.get("leader", "")
    svc = kv.get("service", "")
    daemon = kv.get("daemon", "")
    qlost = kv.get("quorum_lost_since", "0")
    unhlth = kv.get("unhealthy_since", "0")
    if role not in ("leader", "follower", "candidate") or not term_s.isdigit():
        print(f"ERR:malformed HA status on {h}: {st}")
        sys.exit(0)
    try:
        if "lease_until" in kv and "now" in kv:
            now_v = int(kv["now"])
            until_v = int(kv["lease_until"])
            if now_v <= 0:
                raise ValueError("non-positive clock")
            lease_v = until_v - now_v
        else:
            lease_v = int(kv.get("lease_rem", "").rstrip("s"))
    except ValueError:
        print(f"ERR:malformed HA lease timing on {h}: {st}")
        sys.exit(0)
    parsed[h] = {
        "state": "ha",
        "role": role,
        "term": int(term_s),
        "leader": ldr,
        "lease": lease_v,
        "service": svc,
        "daemon": daemon,
        "quorum_lost_since": qlost,
        "unhealthy_since": unhlth,
    }

if not ha_present:
    if want:
        if records.get(want) == "__ssh_fail__":
            print(f"ERR:control host {want} is unreachable via SSH")
        else:
            print(f"OK:{want}")
        sys.exit(0)
    if len(ctrl_hosts) == 1 and records.get(ctrl_hosts[0]) == "__ha_unavailable__":
        print(f"OK:{ctrl_hosts[0]}")
    else:
        print("ERR:cannot auto-detect active HA leader (no keel-control-ha status); pass --from <control-host>")
    sys.exit(0)

unavail_in_ha = [h for h, p in parsed.items() if p.get("state") == "__ha_unavailable__"]
if unavail_in_ha:
    print("ERR:inconsistent HA cluster (keel-control-ha missing on " + ",".join(unavail_in_ha) + "); refusing DERP key sync")
    sys.exit(0)

claimed_leaders = [h for h, p in parsed.items() if p.get("state") == "ha" and p.get("role") == "leader"]
active_svcs = [h for h, p in parsed.items() if p.get("state") == "ha" and p.get("service") == "active"]
non_leader_active = [
    h for h, p in parsed.items()
    if p.get("state") == "ha" and p.get("service") == "active" and p.get("role") != "leader"
]
if len(claimed_leaders) > 1:
    print("ERR:SPLIT_BRAIN detected across HA control hosts (" + ",".join(claimed_leaders) + "); refusing DERP key sync")
    sys.exit(0)
if len(active_svcs) > 1 or non_leader_active:
    bad_s = active_svcs if len(active_svcs) > 1 else non_leader_active
    print("ERR:SPLIT_BRAIN active keel-control service on non-leader/multiple hosts (" + ",".join(bad_s) + "); refusing DERP key sync")
    sys.exit(0)

max_term = max(p["term"] for p in parsed.values() if p.get("state") == "ha")

if len(claimed_leaders) == 1:
    ldr = claimed_leaders[0]
    lp = parsed[ldr]
    lease_now = lp["lease"]
    term_now = lp["term"]
    if lp.get("leader") != ldr:
        print(f"ERR:HA leader {ldr} reports conflicting leader={lp.get('leader')}; refusing DERP key sync")
        sys.exit(0)
    if lp.get("service") != "active":
        print(f"ERR:HA leader {ldr} keel-control service is not active ({lp.get('service') or 'unknown'}); refusing DERP key sync")
        sys.exit(0)
    if lp.get("daemon") != "active":
        print(f"ERR:HA leader {ldr} keel-control-ha supervisor daemon is not active ({lp.get('daemon') or 'unknown'}); refusing DERP key sync")
        sys.exit(0)
    if lp.get("quorum_lost_since", "0") != "0":
        print(f"ERR:HA leader {ldr} has quorum_lost_since={lp.get('quorum_lost_since')}; refusing DERP key sync")
        sys.exit(0)
    if lp.get("unhealthy_since", "0") != "0":
        print(f"ERR:HA leader {ldr} has unhealthy_since={lp.get('unhealthy_since')}; refusing DERP key sync")
        sys.exit(0)
    if lease_now <= 0:
        print(f"ERR:HA leader {ldr} has expired lease ({lease_now}s); refusing DERP key sync")
        sys.exit(0)
    if term_now < max_term:
        print(f"ERR:HA leader {ldr} term {term_now} < cluster max term {max_term}; refusing DERP key sync")
        sys.exit(0)
    if want and want != ldr:
        print(f"ERR:--from {want} is not the active HA leader ({ldr}); omit --from or target {ldr}")
        sys.exit(0)
    agree = sum(
        1 for p in parsed.values()
        if p.get("state") == "ha"
        and p.get("daemon") == "active"
        and p.get("lease", 0) > 0
        and p.get("leader") == ldr
        and p.get("term") == term_now
    )
    if len(ctrl_hosts) >= 2 and agree * 2 <= len(ctrl_hosts):
        print(f"ERR:HA leader {ldr} lacks majority quorum agreement (agree={agree}/{len(ctrl_hosts)})")
        sys.exit(0)
    print(f"OK:{ldr}")
    sys.exit(0)

if want:
    wp = parsed.get(want, {})
    if wp.get("state") == "__ssh_fail__":
        print(f"ERR:control host {want} is unreachable via SSH")
    else:
        w_role = wp.get("role", wp.get("state", "unknown"))
        print(f"ERR:HA cluster has no active leader (--from {want} is {w_role}); refusing stale DERP key sync")
    sys.exit(0)

print("ERR:no active HA leader found across control cluster")
PY
)

  case "$_resolved" in
    OK:*) printf '%s\n' "${_resolved#OK:}" ;;
    ERR:*) die "${_resolved#ERR:}" ;;
    *) die "Failed to resolve active control host" ;;
  esac
}

export_remote_node_keys_json() {
  _ek_host="$1"
  _ek_pfx=$(control_root_prefix "$_ek_host")
  _ek_rsnip=$(ctrl_test_root_snippet)
  ssh_run_n "$_ek_host" "${_ek_pfx}sh -eu -c '
    $_ek_rsnip
    if [ -z \"\$R\" ]; then
      PATH=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\"
      export PATH
    fi
    _my_uid=\$(id -u)
    _tab=\$(printf \"\\t\")
    _cr=\$(printf \"\\r\")
    _sq=\$(printf \"\\\\047\")
    file_uid() { stat -c \"%u\" \"\$1\" 2>/dev/null || stat -f \"%u\" \"\$1\" 2>/dev/null || true; }
    file_uid_deref() { stat -Lc \"%u\" \"\$1\" 2>/dev/null || stat -Lf \"%u\" \"\$1\" 2>/dev/null || true; }
    check_anc_entry() {
      _cae=\"\$1\"
      if [ -L \"\$_cae\" ]; then
        _cluid=\$(file_uid \"\$_cae\")
        [ \"\$_cluid\" = \"0\" ] || [ \"\$_cluid\" = \"\$_my_uid\" ] || return 1
      fi
      _cauid=\$(file_uid_deref \"\$_cae\")
      [ \"\$_cauid\" = \"0\" ] || [ \"\$_cauid\" = \"\$_my_uid\" ] || return 1
      _camode=\$(ls -ldL \"\$_cae\" 2>/dev/null | awk \"{print \\\$1}\" || true)
      case \"\$_camode\" in
        \"\"|*+*) return 1 ;;
        d????w*|d???????w*)
          case \"\$_camode\" in
            d????????[tT]*) [ \"\$_cauid\" = \"0\" ] || return 1 ;;
            *) return 1 ;;
          esac
          ;;
        d*) ;;
        *) return 1 ;;
      esac
      return 0
    }
    walk_namei_ancestors() {
      _wn_in=\"\$1\"
      case \"\$_wn_in\" in /*) ;; *) return 1 ;; esac
      check_anc_entry \"/\" || return 1
      _wn_cur=\"/\"
      _wn_rem=\"\${_wn_in#/}\"
      _wn_hops=0
      while [ -n \"\$_wn_rem\" ]; do
        case \"\$_wn_rem\" in
          */*) _wn_seg=\"\${_wn_rem%%/*}\"; _wn_rem=\"\${_wn_rem#*/}\" ;;
          *)   _wn_seg=\"\$_wn_rem\"; _wn_rem=\"\" ;;
        esac
        case \"\$_wn_seg\" in
          \"\"|\".\") continue ;;
          \"..\") _wn_cur=\$(dirname \"\$_wn_cur\"); continue ;;
        esac
        if [ \"\$_wn_cur\" = \"/\" ]; then _wn_next=\"/\$_wn_seg\"; else _wn_next=\"\$_wn_cur/\$_wn_seg\"; fi
        check_anc_entry \"\$_wn_next\" || return 1
        if [ -L \"\$_wn_next\" ]; then
          _wn_hops=\$((_wn_hops + 1))
          [ \"\$_wn_hops\" -le 40 ] || return 1
          _wn_rl=\$(readlink \"\$_wn_next\" 2>/dev/null || true)
          [ -n \"\$_wn_rl\" ] || return 1
          case \"\$_wn_rl\" in
            /*) _wn_cur=\"/\"; _wn_rem=\"\${_wn_rl#/}\${_wn_rem:+/\$_wn_rem}\" ;;
            *)  _wn_rem=\"\${_wn_rl}\${_wn_rem:+/\$_wn_rem}\" ;;
          esac
        else
          _wn_cur=\"\$_wn_next\"
        fi
      done
      return 0
    }
    check_real_dir_and_ancestors() {
      _crd=\"\$1\"
      case \"\$_crd\" in /*) ;; *) return 1 ;; esac
      case \"\${_crd}/\" in */../*|*/./*|*//*) return 1 ;; esac
      [ -d \"\$_crd\" ] && [ ! -L \"\$_crd\" ] || return 1
      _duid=\$(file_uid \"\$_crd\")
      { [ \"\$_duid\" = \"0\" ] || [ \"\$_duid\" = \"\$_my_uid\" ]; } || return 1
      _dm=\$(ls -ld \"\$_crd\" 2>/dev/null | awk \"{print \\\$1}\" || true)
      case \"\$_dm\" in \"\"|?????w*|????????w*|*+*) return 1 ;; d*) ;; *) return 1 ;; esac
      walk_namei_ancestors \"\$_crd\"
    }
    check_priv_regular_file() {
      _pf=\"\$1\"
      case \"\$_pf\" in /*/*) ;; *) return 1 ;; esac
      case \"\$_pf\" in */../*|*/..|*/./*|*/.|*//*|*[!A-Za-z0-9._/-]*) return 1 ;; esac
      [ -f \"\$_pf\" ] && [ ! -L \"\$_pf\" ] && [ -r \"\$_pf\" ] || return 1
      _fuid=\$(file_uid \"\$_pf\")
      { [ \"\$_fuid\" = \"0\" ] || [ \"\$_fuid\" = \"\$_my_uid\" ]; } || return 1
      check_real_dir_and_ancestors \"\$(dirname \"\$_pf\")\" || return 1
      _fm=\$(ls -ld \"\$_pf\" 2>/dev/null | awk \"{print \\\$1}\" || true)
      case \"\$_fm\" in -[r-][w-][x-]------|-[r-][w-][x-]------.|-[r-][w-][x-]------@) return 0 ;; *) return 1 ;; esac
    }
    check_trusted_ro_file() {
      _tf=\"\$1\"
      case \"\$_tf\" in /*/*) ;; *) return 1 ;; esac
      case \"\$_tf\" in */../*|*/..|*/./*|*/.|*//*|*[!A-Za-z0-9._/-]*) return 1 ;; esac
      [ -f \"\$_tf\" ] && [ ! -L \"\$_tf\" ] && [ -r \"\$_tf\" ] || return 1
      _fuid=\$(file_uid \"\$_tf\")
      { [ \"\$_fuid\" = \"0\" ] || [ \"\$_fuid\" = \"\$_my_uid\" ]; } || return 1
      check_real_dir_and_ancestors \"\$(dirname \"\$_tf\")\" || return 1
      _fm=\$(ls -ld \"\$_tf\" 2>/dev/null | awk \"{print \\\$1}\" || true)
      case \"\$_fm\" in \"\"|?????w*|????????w*|*+*) return 1 ;; -*) return 0 ;; *) return 1 ;; esac
    }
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
        case \"\$_raw\" in *\"\$_cr\") _raw=\"\${_raw%?}\" ;; *) break ;; esac
      done
      case \"\$_raw\" in *\"\$_cr\"*) return 1 ;; esac
      [ -n \"\$_raw\" ] || { printf \"\"; return 0; }
      case \"\$_raw\" in
        \" \"*|\"\$_tab\"*)
          _lt=\$(trim_ws \"\$_raw\")
          case \"\$_lt\" in \"\"|\\#*) printf \"\"; return 0 ;; esac
          ;;
      esac
      _pv=\$(trim_ws \"\$_raw\")
      case \"\$_pv\" in
        \\\"*)
          _pv=\"\${_pv#\\\"}\"
          case \"\$_pv\" in
            *\\\"*)
              _val=\"\${_pv%%\\\"*}\"
              _rr=\"\${_pv#*\\\"}\"
              case \"\$_val\" in *\\\\*) return 1 ;; esac
              if [ -n \"\$_rr\" ]; then
                case \"\$_rr\" in \" \"*|\"\$_tab\"*) ;; *) return 1 ;; esac
                _af=\$(trim_ws \"\$_rr\")
                case \"\$_af\" in \"\"|\\#*) ;; *) return 1 ;; esac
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
              _rr=\"\${_pv#*\"\$_sq\"}\"
              if [ -n \"\$_rr\" ]; then
                case \"\$_rr\" in \" \"*|\"\$_tab\"*) ;; *) return 1 ;; esac
                _af=\$(trim_ws \"\$_rr\")
                case \"\$_af\" in \"\"|\\#*) ;; *) return 1 ;; esac
              fi
              _pv=\"\$_val\"
              ;;
            *) return 1 ;;
          esac
          ;;
        *)
          _clean=\"\"; _rem=\"\$_pv\"
          while [ -n \"\$_rem\" ]; do
            case \"\$_rem\" in \" #\"*|\"\$_tab#\"*) break ;; esac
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

    KC_BIN=\"\"
    for _kb in \"\$R/usr/local/bin/keel-control\" \"\$R/usr/local/sbin/keel-control\" \"\$R/usr/bin/keel-control\"; do
      if [ -x \"\$_kb\" ] && [ ! -L \"\$_kb\" ]; then
        check_trusted_ro_file \"\$_kb\" || exit 1
        KC_BIN=\"\$_kb\"
        break
      fi
    done
    [ -n \"\$KC_BIN\" ] || exit 1

    HA_ENV_P=\"\"
    for _hec in \"\$R/etc/keelscale/ha.env\" \"\$R/usr/local/etc/keelscale/ha.env\"; do
      [ ! -L \"\$_hec\" ] || exit 1
      if [ -e \"\$_hec\" ]; then
        check_priv_regular_file \"\$_hec\" || exit 1
        [ -n \"\$HA_ENV_P\" ] || HA_ENV_P=\"\$_hec\"
      fi
    done
    MAN_P=\"\"; NK_P=\"\"; ST_P=\"\"; ST_LEGACY_P=\"\"
    if [ -n \"\$HA_ENV_P\" ]; then
      while IFS=\"=\" read -r _hk _hv || [ -n \"\$_hk\" ]; do
        _hk=\$(trim_ws \"\$_hk\")
        case \"\$_hk\" in
          \"\"|\\#*) continue ;;
          export\" \"*|export\"\$_tab\"*) _hk=\$(trim_ws \"\${_hk#export}\") ;;
        esac
        case \"\$_hk\" in
          KEEL_HA_MANIFEST|KEEL_HA_NOISE_KEY|KEEL_HA_CONTROL_STATE_FILE|KEEL_HA_STATE_FILE)
            _parsed=\$(parse_env_val \"\$_hv\") || exit 1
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
      if [ \"\$(uname -s 2>/dev/null || true)\" = \"FreeBSD\" ] || [ -f \"\$R/usr/local/etc/keelscale/tailnet.hujson\" ]; then
        MAN_P=\"\$R/usr/local/etc/keelscale/tailnet.hujson\"
      else
        MAN_P=\"\$R/etc/keelscale/tailnet.hujson\"
      fi
    fi
    if [ -z \"\$NK_P\" ]; then
      if [ \"\$(uname -s 2>/dev/null || true)\" = \"FreeBSD\" ] || [ -f \"\$R/usr/local/etc/keelscale/tailnet.hujson\" ]; then
        NK_P=\"\$R/var/db/keelscale/control-noise.key\"
      else
        NK_P=\"\$R/var/lib/keelscale/control-noise.key\"
      fi
    fi
    if [ -z \"\$ST_P\" ]; then
      _nkb=\$(basename \"\$NK_P\"); _nkd=\$(dirname \"\$NK_P\")
      case \"\$_nkb\" in
        ?*-noise.key) _pfx=\"\${_nkb%-noise.key}\"; ST_P=\"\$_nkd/\${_pfx}-state.json\" ;;
        ?*.key) _pfx=\"\${_nkb%.key}\"; ST_P=\"\$_nkd/\${_pfx}.state.json\" ;;
      esac
      [ -n \"\$ST_P\" ] || ST_P=\"\$_nkd/\${_nkb}.state.json\"
    fi
    if [ -n \"\$R\" ]; then
      case \"\$MAN_P\" in \"\$R\"/*) ;; /*) MAN_P=\"\${R}\${MAN_P}\" ;; esac
      case \"\$NK_P\" in \"\$R\"/*) ;; /*) NK_P=\"\${R}\${NK_P}\" ;; esac
      case \"\$ST_P\" in \"\$R\"/*) ;; /*) ST_P=\"\${R}\${ST_P}\" ;; esac
    fi
    check_trusted_ro_file \"\$MAN_P\" || exit 1
    check_priv_regular_file \"\$NK_P\" || exit 1
    case \"\$ST_P\" in /*/*) ;; *) exit 1 ;; esac
    case \"\$ST_P\" in */../*|*/..|*/./*|*/.|*//*|*[!A-Za-z0-9._/-]*) exit 1 ;; esac
    [ ! -L \"\$ST_P\" ] || exit 1
    check_real_dir_and_ancestors \"\$(dirname \"\$ST_P\")\" || exit 1
    if [ -e \"\$ST_P\" ]; then
      check_priv_regular_file \"\$ST_P\" || exit 1
    fi
    \"\$KC_BIN\" nodes list --json --manifest \"\$MAN_P\" --noise-key-path \"\$NK_P\" --state-file \"\$ST_P\"
  '"
}

probe_derp_auth_keys_path() {
  _pd_host="$1"
  _pd_sudo="$2"
  _pd_pfx=""
  [ "$_pd_sudo" = "1" ] && _pd_pfx="sudo -n "
  _pd_rsnip=$(ctrl_test_root_snippet)
  ssh_run_n "$_pd_host" "${_pd_pfx}sh -eu -c '
    $_pd_rsnip
    _my_uid=\$(id -u)
    file_uid() { stat -c \"%u\" \"\$1\" 2>/dev/null || stat -f \"%u\" \"\$1\" 2>/dev/null || true; }
    dev_ino() { stat -Lc \"%d:%i\" \"\$1\" 2>/dev/null || stat -Lf \"%d:%i\" \"\$1\" 2>/dev/null || true; }
    _proc_root=\"/proc\"
    [ -n \"\$R\" ] && _proc_root=\"\$R/proc\"
    [ -d \"\$_proc_root\" ] || exit 0
    _p1_pidns=\"\"; _p1_netns=\"\"; _p1_userns=\"\"; _host_root_di=\"\"; _derp_di=\"\"; _scaled_di=\"\"
    [ -L \"\$_proc_root/1/ns/pid\" ] && _p1_pidns=\$(readlink \"\$_proc_root/1/ns/pid\" 2>/dev/null || true)
    [ -L \"\$_proc_root/1/ns/net\" ] && _p1_netns=\$(readlink \"\$_proc_root/1/ns/net\" 2>/dev/null || true)
    [ -L \"\$_proc_root/1/ns/user\" ] && _p1_userns=\$(readlink \"\$_proc_root/1/ns/user\" 2>/dev/null || true)
    _root_ref=\"\${R:-/}\"
    _host_root_di=\$(dev_ino \"\$_root_ref\")
    [ -e \"\$R/usr/local/bin/keel-derper\" ] && _derp_di=\$(dev_ino \"\$R/usr/local/bin/keel-derper\")
    [ -e \"\$R/usr/local/bin/keelscaled\" ] && _scaled_di=\$(dev_ino \"\$R/usr/local/bin/keelscaled\")
    found=\"\"
    _derp_procs=0
    _unconfigured_procs=0
    for _pdir in \"\$_proc_root\"/[0-9]*; do
      [ \"\$_pdir\" != \"\$_proc_root/1\" ] || continue
      [ -r \"\$_pdir/cmdline\" ] || continue
      _puid=\$(file_uid \"\$_pdir\")
      if [ -z \"\$R\" ]; then
        [ \"\$_puid\" = \"0\" ] || continue
      else
        { [ \"\$_puid\" = \"0\" ] || [ \"\$_puid\" = \"\$_my_uid\" ]; } || continue
      fi
      if [ -n \"\$_p1_pidns\" ] && [ -L \"\$_pdir/ns/pid\" ]; then
        [ \"\$(readlink \"\$_pdir/ns/pid\" 2>/dev/null || true)\" = \"\$_p1_pidns\" ] || continue
      fi
      if [ -n \"\$_p1_netns\" ] && [ -L \"\$_pdir/ns/net\" ]; then
        [ \"\$(readlink \"\$_pdir/ns/net\" 2>/dev/null || true)\" = \"\$_p1_netns\" ] || continue
      fi
      if [ -n \"\$_p1_userns\" ] && [ -L \"\$_pdir/ns/user\" ]; then
        [ \"\$(readlink \"\$_pdir/ns/user\" 2>/dev/null || true)\" = \"\$_p1_userns\" ] || continue
      fi
      if [ -e \"\$_pdir/root\" ] && [ -n \"\$_host_root_di\" ]; then
        [ \"\$(dev_ino \"\$_pdir/root\")\" = \"\$_host_root_di\" ] || continue
      fi
      _exe=\$(readlink \"\$_pdir/exe\" 2>/dev/null || true)
      case \"\$_exe\" in
        \"\$R\"/usr/local/bin/keel-derper|\"\$R\"/usr/local/bin/keelscaled|/usr/local/bin/keel-derper|/usr/local/bin/keelscaled)
          if [ -z \"\$R\" ] || [ -e \"\$_pdir/exe\" ]; then
            _p_edi=\$(dev_ino \"\$_pdir/exe\")
            if [ -n \"\$_p_edi\" ] && { [ -n \"\$_derp_di\" ] || [ -n \"\$_scaled_di\" ]; }; then
              { [ \"\$_p_edi\" = \"\$_derp_di\" ] || [ \"\$_p_edi\" = \"\$_scaled_di\" ]; } || continue
            fi
          fi
          ;;
        \"/usr/local/bin/keel-derper (deleted)\"|\"/usr/local/bin/keelscaled (deleted)\") ;;
        *) continue ;;
      esac
      _args=\$(LC_ALL=C tr \"\\000\" \"\\n\" < \"\$_pdir/cmdline\" 2>/dev/null || true)
      [ -n \"\$_args\" ] || continue
      _a0=\$(printf \"%s\\n\" \"\$_args\" | sed -n \"1p\")
      _a1=\$(printf \"%s\\n\" \"\$_args\" | sed -n \"2p\")
      case \"\$_a0\" in
        keel-derper|*/keel-derper) ;;
        keelscaled|*/keelscaled|keel|*/keel) [ \"\$_a1\" = \"derper\" ] || continue ;;
        *) continue ;;
      esac
      _derp_procs=\$((_derp_procs + 1))
      _cand=\$(printf \"%s\\n\" \"\$_args\" | awk \"
        BEGIN { nxt = 0; c = \\\"\\\" }
        {
          if (\\\$0 == \\\"--\\\") exit
          if (nxt == 1) { c = \\\$0; nxt = 0; next }
          if (\\\$0 == \\\"--authorized-keys-file\\\") { c = \\\"\\\"; nxt = 1; next }
          if (index(\\\$0, \\\"--authorized-keys-file=\\\") == 1) { c = substr(\\\$0, 24); next }
        }
        END {
          lc = tolower(c)
          if (lc == \\\"none\\\" || lc == \\\"off\\\") c = \\\"\\\"
          printf \\\"%s\\\\n\\\", c
        }
      \")
      if [ -n \"\$_cand\" ]; then
        if [ -n \"\$found\" ] && [ \"\$found\" != \"\$_cand\" ]; then
          echo \"Conflicting --authorized-keys-file values across keel-derper processes\" >&2
          exit 1
        fi
        found=\"\$_cand\"
      else
        _unconfigured_procs=\$((_unconfigured_procs + 1))
      fi
    done
    if [ \"\$_derp_procs\" -gt 1 ] && [ \"\$_unconfigured_procs\" -gt 0 ]; then
      echo \"Ambiguous multiple keel-derper processes (one or more without --authorized-keys-file)\" >&2
      exit 1
    fi
    [ -n \"\$found\" ] && printf \"%s\\n\" \"\$found\"
    exit 0
  '"
}

validate_derp_ak_path() {
  _vda_host="$1"
  _vda_path="$2"
  case "$_vda_path" in
    /*/*) ;;
    *) warn "$_vda_host: authorized_keys path must be absolute: '$_vda_path'"; return 1 ;;
  esac
  case "${_vda_path}/" in
    */../*|*/./*|*//*) warn "$_vda_host: path traversal in authorized_keys path '$_vda_path'"; return 1 ;;
  esac
  case "$_vda_path" in
    */|*[!A-Za-z0-9._/-]*) warn "$_vda_host: unsafe characters in authorized_keys path '$_vda_path'"; return 1 ;;
  esac
  _vda_dir=$(dirname "$_vda_path")
  _vda_base=$(basename "$_vda_path")
  case "$_vda_dir" in
    /etc/derper|/etc/derper/*|/etc/derper-?*|\
    /etc/keelscale|/etc/keelscale/*|/etc/keelscale-?*|\
    /var/lib/derper|/var/lib/derper/*|/var/lib/derper-?*|\
    /var/lib/keelscale|/var/lib/keelscale/*|/var/lib/keelscale-?*|\
    /usr/local/etc/derper|/usr/local/etc/derper/*|/usr/local/etc/derper-?*|\
    /usr/local/etc/keelscale|/usr/local/etc/keelscale/*|/usr/local/etc/keelscale-?*|\
    /var/db/derper|/var/db/derper/*|/var/db/derper-?*|\
    /var/db/keelscale|/var/db/keelscale/*|/var/db/keelscale-?*) ;;
    *) warn "$_vda_host: destination directory outside DERP allowlist: '$_vda_dir'"; return 1 ;;
  esac
  case "$_vda_base" in
    .*|*[!A-Za-z0-9._-]*) warn "$_vda_host: hidden or unsafe destination filename: '$_vda_base'"; return 1 ;;
    *authorized*keys*) ;;
    *) warn "$_vda_host: destination filename outside authorized_keys allowlist: '$_vda_base'"; return 1 ;;
  esac
  return 0
}

command -v python3 >/dev/null 2>&1 || die "python3 is required to run sync-derp-keys.sh"
load_fleet_env

[ -n "${FLEET_DERP_RELAYS:-}" ] || die "FLEET_DERP_RELAYS is empty in ${FLEET_ENV}"
case "${FLEET_MIN_NODES_ONLINE:-}" in
  ""|0*|*[!0-9]*) die "Invalid FLEET_MIN_NODES_ONLINE '${FLEET_MIN_NODES_ONLINE:-}' (expected positive integer)" ;;
esac

CTRL_HOSTS=""
for _ch_cand in \
  "${KEEL_HA_PRIMARY_HOST:-${HS_PRIMARY_HOST:-}}" \
  "${KEEL_HA_STANDBY_CN_HOST:-${HS_STANDBY_CN_HOST:-}}" \
  "${KEEL_HA_STANDBY_INTL_HOST:-${HS_STANDBY_INTL_HOST:-}}"; do
  [ -n "$_ch_cand" ] || continue
  case "$_ch_cand" in
    -*|*[!A-Za-z0-9._-]*) die_usage "Invalid control host '$_ch_cand' in ${FLEET_ENV}" ;;
  esac
  if in_word_list "$_ch_cand" "$CTRL_HOSTS"; then
    die_usage "Duplicate control host '$_ch_cand' in ${FLEET_ENV}"
  fi
  validate_ssh_target "$(ssh_target_for "$_ch_cand")"
  CTRL_HOSTS="${CTRL_HOSTS:+$CTRL_HOSTS }$_ch_cand"
done
[ -n "$CTRL_HOSTS" ] || die_usage "No control hosts configured in ${FLEET_ENV}"

if [ -n "$SRC_HOST_ARG" ] && ! in_word_list "$SRC_HOST_ARG" "$CTRL_HOSTS"; then
  die_usage "Unsupported --from control host '$SRC_HOST_ARG' (expected one of: $CTRL_HOSTS)"
fi

# Pre-validate all configured FLEET_DERP_RELAYS entries before touching SSH or locks!
DERP_RELAY_NAMES=""
set -f
for _pre_entry in $FLEET_DERP_RELAYS; do
  _oifs="$IFS"
  IFS=":"
  # shellcheck disable=SC2086
  set -- $_pre_entry
  IFS="$_oifs"
  set +f
  [ "$#" -ge 5 ] || die_usage "Invalid FLEET_DERP_RELAYS entry '$_pre_entry' (expected >= 5 colon-separated fields)"
  _ph="${1:-}"
  _pi="${3:-}"
  _ps="${4:-0}"
  _pv="${5:-}"
  _pa="${8:-}"
  case "$_ph" in ""|-*|*[!A-Za-z0-9._-]*) die_usage "Invalid DERP relay host '$_ph'" ;; esac
  validate_ssh_target "$(ssh_target_for "$_ph")"
  DERP_RELAY_NAMES="${DERP_RELAY_NAMES:+$DERP_RELAY_NAMES }$_ph"
  case "$_pi" in systemd|openrc|freebsd|dinit|none) ;; *) die_usage "$_ph: invalid init system '$_pi' (expected systemd|openrc|freebsd|dinit|none)" ;; esac
  case "$_ps" in 0|1) ;; *) die_usage "$_ph: invalid sudo flag '$_ps' (expected 0 or 1)" ;; esac
  case "$_pv" in ""|-*|*@*@*|*[!A-Za-z0-9._@-]*) die_usage "$_ph: invalid service name '$_pv'" ;; esac
  if [ "$_pi" = "systemd" ] || [ "$_pi" = "openrc" ] || [ "$_pi" = "freebsd" ] || [ "$_pi" = "dinit" ]; then
    case "${_pv%%@*}" in *derp*) ;; *) die_usage "$_ph: refusing non-DERP service '$_pv' for init '$_pi'" ;; esac
    case "$_pv" in *@*) [ "$_pi" = "systemd" ] || die_usage "$_ph: template '@' service requires systemd" ;; esac
  else
    case "$_pv" in *@*) die_usage "$_ph: template '@' service unsupported with init 'none'" ;; esac
  fi
  if [ -n "$_pa" ]; then
    validate_derp_ak_path "$_ph" "$_pa" || exit 2
  fi
  set -f
done
set +f

if [ -n "$EXCLUDE_RELAYS" ]; then
  set -f
  for _ex_chk in $EXCLUDE_RELAYS; do
    if ! in_word_list "$_ex_chk" "$DERP_RELAY_NAMES"; then
      set +f
      die_usage "Unknown --exclude DERP relay '$_ex_chk' (configured: $DERP_RELAY_NAMES)"
    fi
  done
  set +f
fi

[ "$DRY_RUN" = "1" ] || acquire_sync_lock

SRC_HOST=$(resolve_source_control_host "$SRC_HOST_ARG")

DERP_SYNC_TMPD=$(mktemp -d "${TMPDIR:-/tmp}/keel-sync-derp.XXXXXX")
chmod 0700 "$DERP_SYNC_TMPD"
RAW_JSON="$DERP_SYNC_TMPD/nodes.json"
EXPORT_RC_FILE="$DERP_SYNC_TMPD/export.rc"
VALID_KEYS="$DERP_SYNC_TMPD/authorized_keys"

{
  export_remote_node_keys_json "$SRC_HOST" || printf '%s\n' "$?" > "$EXPORT_RC_FILE"
} | head -c 16777217 > "$RAW_JSON"
if [ -f "$EXPORT_RC_FILE" ]; then
  die "Failed to export nodes JSON from keel-control on '$SRC_HOST' (rc=$(tr -d ' \t\r\n' < "$EXPORT_RC_FILE"))"
fi
_json_bytes=$(wc -c < "$RAW_JSON" | tr -d ' \t\r\n')
case "$_json_bytes" in ""|*[!0-9]*) die "Cannot determine exported JSON size from '$SRC_HOST'" ;; esac
[ "$_json_bytes" -gt 0 ] || die "Empty nodes JSON returned by keel-control on '$SRC_HOST'"
[ "$_json_bytes" -le 16777216 ] || die "Exported nodes JSON from '$SRC_HOST' exceeds 16 MiB safety cap"

_parse_diag=$(python3 - "$RAW_JSON" "$VALID_KEYS" "$FLEET_MIN_NODES_ONLINE" <<'PY'
import json, pathlib, re, sys

src_json = pathlib.Path(sys.argv[1])
dst_keys = pathlib.Path(sys.argv[2])
min_online = int(sys.argv[3])
key_re = re.compile(r"^nodekey:[0-9a-f]{64}$")
zero_key = "nodekey:" + ("0" * 64)

try:
    data = json.loads(src_json.read_text(encoding="utf-8"))
except Exception as exc:
    print(f"ERR:invalid JSON from keel-control nodes list: {exc}")
    sys.exit(0)

if not isinstance(data, list):
    print("ERR:keel-control nodes list --json did not return a JSON array")
    sys.exit(0)

active = set()
expired_skipped = 0
for idx, row in enumerate(data):
    if not isinstance(row, dict):
        print(f"ERR:node entry #{idx} is not a JSON object")
        sys.exit(0)
    exp = row.get("expired")
    if not isinstance(exp, bool):
        print(f"ERR:node entry #{idx} missing boolean 'expired' field")
        sys.exit(0)
    if exp:
        expired_skipped += 1
        continue
    nk = row.get("nodeKey")
    if not isinstance(nk, str):
        print(f"ERR:non-expired node entry #{idx} missing string 'nodeKey'")
        sys.exit(0)
    nk_norm = nk.strip().lower()
    if not key_re.match(nk_norm) or nk_norm == zero_key:
        print(f"ERR:invalid or zero nodeKey on entry #{idx}")
        sys.exit(0)
    active.add(nk_norm)

sorted_keys = sorted(active)
if len(sorted_keys) < min_online:
    print(f"ERR:active non-expired key count {len(sorted_keys)} < FLEET_MIN_NODES_ONLINE ({min_online}) (expired_skipped={expired_skipped})")
    sys.exit(0)

payload = "".join(k + "\n" for k in sorted_keys).encode("ascii")
if len(payload) > 65536:
    print(f"ERR:authorized_keys payload ({len(payload)} B) exceeds 65536-byte derp-recv-authorized-keys limit")
    sys.exit(0)

dst_keys.write_bytes(payload)
print(f"OK:{len(sorted_keys)}:{expired_skipped}")
PY
)

case "$_parse_diag" in
  OK:*)
    _rest="${_parse_diag#OK:}"
    KEY_COUNT="${_rest%%:*}"
    EXPIRED_SKIPPED="${_rest#*:}"
    ;;
  ERR:*)
    die "${_parse_diag#ERR:} (source=$SRC_HOST)"
    ;;
  *)
    die "Unexpected key validation failure (source=$SRC_HOST)"
    ;;
esac
chmod 0600 "$VALID_KEYS"

KEYS_SHA=$(local_sha256 "$VALID_KEYS")
SHORT_SHA=$(printf '%s' "$KEYS_SHA" | cut -c1-8)
log "Exported $KEY_COUNT active node keys from $SRC_HOST (expired_skipped=$EXPIRED_SKIPPED, sha256=${SHORT_SHA}...)..."

OK_COUNT=0
FAIL_COUNT=0
SKIP_COUNT=0
set -f
for _entry in $FLEET_DERP_RELAYS; do
  _oifs="$IFS"
  IFS=":"
  # shellcheck disable=SC2086
  set -- $_entry
  IFS="$_oifs"
  set +f
  _r_host="${1:-}"
  _r_init="${3:-}"
  _r_sudo="${4:-0}"
  _r_svc="${5:-}"
  _r_ak_path="${8:-}"

  if in_word_list "$_r_host" "$EXCLUDE_RELAYS"; then
    log "Skipping excluded DERP relay '$_r_host' (--exclude)"
    SKIP_COUNT=$((SKIP_COUNT + 1))
    set -f
    continue
  fi

  _sudo_pfx=""
  [ "$_r_sudo" = "1" ] && _sudo_pfx="sudo -n "

  if ! ssh_run_n "$_r_host" 'true' 2>/dev/null; then
    warn "$_r_host ($_r_init/$_r_svc): SSH unreachable"
    FAIL_COUNT=$((FAIL_COUNT + 1))
    set -f
    continue
  fi

  if [ -z "$_r_ak_path" ]; then
    if ! _r_ak_path=$(probe_derp_auth_keys_path "$_r_host" "$_r_sudo"); then
      warn "$_r_host ($_r_init/$_r_svc): probe for --authorized-keys-file failed (refusing sync)"
      FAIL_COUNT=$((FAIL_COUNT + 1))
      set -f
      continue
    fi
  fi
  if [ -z "$_r_ak_path" ]; then
    warn "$_r_host ($_r_init/$_r_svc): missing authorized_keys path (set 8th field in FLEET_DERP_RELAYS or pass --authorized-keys-file)"
    FAIL_COUNT=$((FAIL_COUNT + 1))
    set -f
    continue
  fi
  if ! validate_derp_ak_path "$_r_host" "$_r_ak_path"; then
    FAIL_COUNT=$((FAIL_COUNT + 1))
    set -f
    continue
  fi

  if [ "$DRY_RUN" = "1" ]; then
    printf '  [DRY-RUN] %-10s (%s/%s -> %s): WOULD-SYNC (%s keys, sha256=%s)\n' \
      "$_r_host" "$_r_init" "$_r_svc" "$_r_ak_path" "$KEY_COUNT" "$SHORT_SHA"
    OK_COUNT=$((OK_COUNT + 1))
  else
    _recv_bin="/usr/local/sbin/derp-recv-authorized-keys"
    if [ "${KEEL_DEPLOY_CONTROL_TEST_ROOTS:-0}" = "1" ]; then
      _recv_cmd="${_sudo_pfx}sh -eu -c 'R=\"\${KEEL_DEPLOY_CONTROL_NODE_ROOT:?}\"; exec \"\$R/usr/local/sbin/derp-recv-authorized-keys\" \"\$1\" \"\$2\" \"\$3\"' _ '$_r_ak_path' '$_r_init' '$_r_svc'"
    else
      _recv_cmd="${_sudo_pfx}${_recv_bin} '$_r_ak_path' '$_r_init' '$_r_svc'"
    fi
    if _sync_out=$(ssh_run_io "$_r_host" "$_recv_cmd" < "$VALID_KEYS"); then
      printf '  %-10s (%s/%s -> %s): %s\n' "$_r_host" "$_r_init" "$_r_svc" "$_r_ak_path" "${_sync_out:-OK}"
      OK_COUNT=$((OK_COUNT + 1))
    else
      warn "$_r_host ($_r_init/$_r_svc -> $_r_ak_path): derp-recv-authorized-keys failed"
      FAIL_COUNT=$((FAIL_COUNT + 1))
    fi
  fi
  set -f
done
set +f

rm -rf "$DERP_SYNC_TMPD"
DERP_SYNC_TMPD=""
if [ "$OK_COUNT" -eq 0 ] && [ "$FAIL_COUNT" -eq 0 ]; then
  die_usage "All configured DERP relays were excluded; nothing synced"
fi
log "DERP key sync finished (ok=$OK_COUNT fail=$FAIL_COUNT skipped=$SKIP_COUNT)."
[ "$FAIL_COUNT" -eq 0 ]
