#!/bin/sh
# tailnet smoke test: keel-control HA quorum/manifest, off-host backup freshness,
# control/DERP disk headroom, self-hosted DERPs,
# TLS certs, nodes online, router links, fleet keelscaled & VPS sshd auth audit,
# and OpenWrt router apk + split-DNS status.
# Requires a populated private/fleet.env or scripts/fleet.env (copy from scripts/fleet.env.example) or KEEL_FLEET_ENV.
# Usage: tailnet-smoke.sh [--quick] [--control-only] [--verbose] [--exclude n1,n2]
set -u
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

QUICK=0
CONTROL_ONLY=0
VERBOSE=0
EXCLUDE_CSV=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --quick) QUICK=1; shift ;;
    --control-only) CONTROL_ONLY=1; shift ;;
    --verbose|-v) VERBOSE=1; shift ;;
    --exclude)
      if [ "$#" -lt 2 ] || [ -z "$2" ]; then
        echo "ERROR: missing value for --exclude" >&2
        exit 2
      fi
      EXCLUDE_CSV="${EXCLUDE_CSV:+$EXCLUDE_CSV,}$2"
      shift 2
      ;;
    --exclude=*)
      _ex_val="${1#--exclude=}"
      if [ -z "$_ex_val" ]; then
        echo "ERROR: missing value for --exclude=" >&2
        exit 2
      fi
      EXCLUDE_CSV="${EXCLUDE_CSV:+$EXCLUDE_CSV,}$_ex_val"
      shift
      ;;
    -h|--help)
      echo "Usage: $0 [--quick] [--control-only] [--verbose] [--exclude n1,n2]"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

if [ "$FLEET_ENV_DUAL_WARN" = "1" ]; then
  echo "[tailnet-smoke] WARN: both private/fleet.env and scripts/fleet.env exist; using private/fleet.env" >&2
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

FAIL=0
if [ "${FLEET_CONFIGURED:-0}" != "1" ]; then
  echo "ERROR: Fleet inventory not configured (${FLEET_ENV}). Copy scripts/fleet.env.example to private/fleet.env and chmod 0600 (or set KEEL_FLEET_ENV)." >&2
  exit 2
fi

req_var_value() {
  case "$1" in
    HS_DOMAIN) printf '%s' "${HS_DOMAIN:-}" ;;
    HS_PRIMARY_HOST) printf '%s' "${HS_PRIMARY_HOST:-}" ;;
    HS_PRIMARY_IP) printf '%s' "${HS_PRIMARY_IP:-}" ;;
    HS_STANDBY_CN_HOST) printf '%s' "${HS_STANDBY_CN_HOST:-}" ;;
    HS_STANDBY_CN_IP) printf '%s' "${HS_STANDBY_CN_IP:-}" ;;
    HS_STANDBY_INTL_HOST) printf '%s' "${HS_STANDBY_INTL_HOST:-}" ;;
    HS_STANDBY_INTL_IP) printf '%s' "${HS_STANDBY_INTL_IP:-}" ;;
    DERP_PORT) printf '%s' "${DERP_PORT:-}" ;;
    DERP_HK_NAME) printf '%s' "${DERP_HK_NAME:-}" ;;
    DERP_HK_ID) printf '%s' "${DERP_HK_ID:-}" ;;
    DERP_HK_HOST) printf '%s' "${DERP_HK_HOST:-}" ;;
    DERP_HK_PROBE_HOST) printf '%s' "${DERP_HK_PROBE_HOST:-}" ;;
    DERP_JP_NAME) printf '%s' "${DERP_JP_NAME:-}" ;;
    DERP_JP_ID) printf '%s' "${DERP_JP_ID:-}" ;;
    DERP_JP_HOST) printf '%s' "${DERP_JP_HOST:-}" ;;
    DERP_SG_NAME) printf '%s' "${DERP_SG_NAME:-}" ;;
    DERP_SG_ID) printf '%s' "${DERP_SG_ID:-}" ;;
    DERP_SG_HOST) printf '%s' "${DERP_SG_HOST:-}" ;;
    SMOKE_CN_PROBE_HOST) printf '%s' "${SMOKE_CN_PROBE_HOST:-}" ;;
    SMOKE_PING_FROM) printf '%s' "${SMOKE_PING_FROM:-}" ;;
    SMOKE_PING_TARGET) printf '%s' "${SMOKE_PING_TARGET:-}" ;;
    SMOKE_PING_LABEL) printf '%s' "${SMOKE_PING_LABEL:-}" ;;
    FLEET_MIN_NODES_ONLINE) printf '%s' "${FLEET_MIN_NODES_ONLINE:-}" ;;
    *) printf '' ;;
  esac
}

for _req_var in \
  HS_DOMAIN HS_PRIMARY_HOST HS_PRIMARY_IP HS_STANDBY_CN_HOST HS_STANDBY_CN_IP \
  HS_STANDBY_INTL_HOST HS_STANDBY_INTL_IP \
  DERP_PORT DERP_HK_NAME DERP_HK_ID DERP_HK_HOST DERP_HK_PROBE_HOST \
  DERP_JP_NAME DERP_JP_ID DERP_JP_HOST DERP_SG_NAME DERP_SG_ID DERP_SG_HOST \
  SMOKE_CN_PROBE_HOST SMOKE_PING_FROM SMOKE_PING_TARGET SMOKE_PING_LABEL FLEET_MIN_NODES_ONLINE; do
  _req_val=$(req_var_value "$_req_var")
  if [ -z "$_req_val" ]; then
    echo "ERROR: Required fleet.env variable $_req_var is unset or empty" >&2
    exit 2
  fi
done

HS_STANDBY_CN_REGION="${HS_STANDBY_CN_REGION:-standby-1}"
HS_STANDBY_INTL_REGION="${HS_STANDBY_INTL_REGION:-standby-2}"
DERP_HK_LABEL="${DERP_HK_LABEL:-$DERP_HK_NAME}"
DERP_JP_LABEL="${DERP_JP_LABEL:-$DERP_JP_NAME}"
DERP_SG_LABEL="${DERP_SG_LABEL:-$DERP_SG_NAME}"

SSH_BASE="-o ConnectTimeout=8 -o ServerAliveInterval=5 -o ServerAliveCountMax=3 -o BatchMode=yes -o ControlMaster=no -o ControlPath=none -o StrictHostKeyChecking=accept-new"
if [ -n "${FLEET_SSH_KNOWN_HOSTS:-}" ]; then
  case "$FLEET_SSH_KNOWN_HOSTS" in
    /*) ;;
    *) echo "ERROR: FLEET_SSH_KNOWN_HOSTS must be an absolute path: $FLEET_SSH_KNOWN_HOSTS" >&2; exit 2 ;;
  esac
  case "${FLEET_SSH_KNOWN_HOSTS}/" in
    */../*|*/./*|*//*) echo "ERROR: Invalid FLEET_SSH_KNOWN_HOSTS path: $FLEET_SSH_KNOWN_HOSTS" >&2; exit 2 ;;
  esac
  case "$FLEET_SSH_KNOWN_HOSTS" in
    *[!A-Za-z0-9./_-]*) echo "ERROR: Invalid characters in FLEET_SSH_KNOWN_HOSTS: $FLEET_SSH_KNOWN_HOSTS" >&2; exit 2 ;;
  esac
  [ ! -L "$FLEET_SSH_KNOWN_HOSTS" ] && [ -f "$FLEET_SSH_KNOWN_HOSTS" ] && [ -r "$FLEET_SSH_KNOWN_HOSTS" ] || {
    echo "ERROR: Unreadable FLEET_SSH_KNOWN_HOSTS file: $FLEET_SSH_KNOWN_HOSTS" >&2
    exit 2
  }
  [ "$(stat -c %u "$FLEET_SSH_KNOWN_HOSTS" 2>/dev/null || stat -f %u "$FLEET_SSH_KNOWN_HOSTS" 2>/dev/null || true)" = "$(id -u)" ] || {
    echo "ERROR: FLEET_SSH_KNOWN_HOSTS must be owned by uid $(id -u): $FLEET_SSH_KNOWN_HOSTS" >&2
    exit 2
  }
  _kh_fmode=$(ls -ld "$FLEET_SSH_KNOWN_HOSTS" 2>/dev/null | awk '{print $1}' || true)
  case "$_kh_fmode" in
    ""|?????w*|????????w*|*+*) echo "ERROR: FLEET_SSH_KNOWN_HOSTS must not be group/world writable or carry extended ACLs: $FLEET_SSH_KNOWN_HOSTS" >&2; exit 2 ;;
    -*) ;;
    *) echo "ERROR: FLEET_SSH_KNOWN_HOSTS must be a regular file: $FLEET_SSH_KNOWN_HOSTS" >&2; exit 2 ;;
  esac
  check_local_path_ancestors "$FLEET_SSH_KNOWN_HOSTS" "FLEET_SSH_KNOWN_HOSTS"
  SSH_BASE="-o ConnectTimeout=8 -o ServerAliveInterval=5 -o ServerAliveCountMax=3 -o BatchMode=yes -o ControlMaster=no -o ControlPath=none -o StrictHostKeyChecking=yes -o UserKnownHostsFile=${FLEET_SSH_KNOWN_HOSTS}"
elif [ "${KEEL_ALLOW_SSH_TOFU:-0}" = "1" ]; then
  echo "WARN: KEEL_ALLOW_SSH_TOFU=1: SSH host-key checking is using TOFU (accept-new)" >&2
else
  echo "ERROR: FLEET_SSH_KNOWN_HOSTS is required for fail-closed SSH host-key checking (or set KEEL_ALLOW_SSH_TOFU=1 to explicitly opt in to TOFU)" >&2
  exit 2
fi
in_word_list() {
  _iw_want="$1"
  _iw_glob=0
  case "$-" in *f*) _iw_glob=1 ;; esac
  set -f
  for _item in $2; do
    if [ "$_item" = "$_iw_want" ]; then
      [ "$_iw_glob" = "1" ] || set +f
      return 0
    fi
  done
  [ "$_iw_glob" = "1" ] || set +f
  return 1
}

for _dom in "$HS_DOMAIN" "$DERP_HK_HOST" "$DERP_JP_HOST" "$DERP_SG_HOST"; do
  case "$_dom" in
    -*|.*|*.|*..*|*[!A-Za-z0-9.-]*|"")
      echo "ERROR: Invalid domain/host '$_dom' in fleet.env" >&2
      exit 2
      ;;
  esac
done
for _ip in "$HS_PRIMARY_IP" "$HS_STANDBY_CN_IP" "$HS_STANDBY_INTL_IP"; do
  case "$_ip" in
    *[!0-9A-Fa-f:.]*|"")
      echo "ERROR: Invalid control IP '$_ip' in fleet.env" >&2
      exit 2
      ;;
  esac
done
for _num in "$DERP_PORT" "$DERP_HK_ID" "$DERP_JP_ID" "$DERP_SG_ID" "$FLEET_MIN_NODES_ONLINE"; do
  case "$_num" in
    ""|0*|*[!0-9]*)
      echo "ERROR: Invalid numeric variable '$_num' in fleet.env" >&2
      exit 2
      ;;
  esac
done
[ "${#DERP_PORT}" -le 5 ] && [ "$DERP_PORT" -le 65535 ] || {
  echo "ERROR: Out-of-range DERP_PORT '$DERP_PORT'" >&2
  exit 2
}
STUN_PORT="${DERP_STUN_PORT:-3478}"
case "$STUN_PORT" in
  ""|*[!0-9]*|0*)
    echo "ERROR: Invalid DERP_STUN_PORT '$STUN_PORT'" >&2
    exit 2
    ;;
esac
if [ "$STUN_PORT" -lt 1 ] || [ "$STUN_PORT" -gt 65535 ]; then
  echo "ERROR: Out-of-range DERP_STUN_PORT '$STUN_PORT'" >&2
  exit 2
fi
DERP_ENDPOINTS=""
DERP_SEEN_DOMAINS=""
DERP_EXTRA_PROBES=""
add_derp_endpoint() {
  _ad_name="$1"
  _ad_lbl="$2"
  _ad_id="$3"
  _ad_host="$4"
  _ad_probe="${5:-}"
  _ad_stun="${6:-$STUN_PORT}"
  case "$_ad_name" in
    ""|-*|*[!A-Za-z0-9._-]*) echo "ERROR: Invalid DERP endpoint name '$_ad_name'" >&2; exit 2 ;;
  esac
  case "$_ad_lbl" in
    ""|-*|*[!A-Za-z0-9._-]*) echo "ERROR: Invalid DERP endpoint label '$_ad_lbl'" >&2; exit 2 ;;
  esac
  case "$_ad_id" in
    ""|0*|*[!0-9]*)
      if [ "$_ad_id" != "relay" ]; then
        echo "ERROR: Invalid DERP region id '$_ad_id' for '$_ad_name'" >&2
        exit 2
      fi
      ;;
  esac
  case "$_ad_host" in
    -*|.*|*.|*..*|*[!A-Za-z0-9.-]*|"")
      echo "ERROR: Invalid DERP host '$_ad_host'" >&2
      exit 2
      ;;
  esac
  case "$_ad_probe" in
    "") ;;
    -*|*@*@*|*@|*:*|@*|*[!A-Za-z0-9.@_:-]*)
      echo "ERROR: Invalid DERP probe host '$_ad_probe' for '$_ad_name'" >&2
      exit 2
      ;;
  esac
  case "$_ad_stun" in
    ""|0*|*[!0-9]*) echo "ERROR: Invalid DERP STUN port '$_ad_stun' for '$_ad_name'" >&2; exit 2 ;;
  esac
  [ "${#_ad_stun}" -le 5 ] && [ "$_ad_stun" -ge 1 ] && [ "$_ad_stun" -le 65535 ] || {
    echo "ERROR: Out-of-range DERP STUN port '$_ad_stun' for '$_ad_name'" >&2
    exit 2
  }
  if in_word_list "$_ad_host" "$DERP_SEEN_DOMAINS"; then
    return 0
  fi
  DERP_SEEN_DOMAINS="${DERP_SEEN_DOMAINS:+$DERP_SEEN_DOMAINS }$_ad_host"
  if [ -n "$_ad_probe" ]; then
    DERP_EXTRA_PROBES="${DERP_EXTRA_PROBES:+$DERP_EXTRA_PROBES }$_ad_probe"
  fi
  _ad_rec="${_ad_name}:${_ad_lbl}:${_ad_id}:${_ad_host}:${_ad_probe}:${_ad_stun}"
  if [ -n "$DERP_ENDPOINTS" ]; then
    DERP_ENDPOINTS="${DERP_ENDPOINTS}
${_ad_rec}"
  else
    DERP_ENDPOINTS="${_ad_rec}"
  fi
}

add_derp_endpoint "$DERP_HK_NAME" "$DERP_HK_LABEL" "$DERP_HK_ID" "$DERP_HK_HOST" "$DERP_HK_PROBE_HOST" "$STUN_PORT"
add_derp_endpoint "$DERP_JP_NAME" "$DERP_JP_LABEL" "$DERP_JP_ID" "$DERP_JP_HOST" "" "$STUN_PORT"
add_derp_endpoint "$DERP_SG_NAME" "$DERP_SG_LABEL" "$DERP_SG_ID" "$DERP_SG_HOST" "" "$STUN_PORT"

set -f
for _ex_ep in ${FLEET_EXTRA_DERP_ENDPOINTS:-}; do
  _ex_old_ifs="$IFS"
  IFS=":"
  set -- $_ex_ep
  IFS="$_ex_old_ifs"
  set +f
  [ "$#" -ge 4 ] && [ "$#" -le 5 ] || {
    echo "ERROR: Invalid FLEET_EXTRA_DERP_ENDPOINTS entry '$_ex_ep' (expected name:label:id:domain[:probe_host])" >&2
    exit 2
  }
  add_derp_endpoint "$1" "$2" "$3" "$4" "${5:-}" "$STUN_PORT"
  set -f
done
for _dr_entry in ${FLEET_DERP_RELAYS:-}; do
  _dr_old_ifs="$IFS"
  IFS=":"
  set -- $_dr_entry
  IFS="$_dr_old_ifs"
  set +f
  _dr_svc="${5:-}"
  _dr_dom="${6:-}"
  _dr_stun="${7:-$STUN_PORT}"
  if [ -n "$_dr_dom" ] && ! in_word_list "$_dr_dom" "$DERP_SEEN_DOMAINS"; then
    _dr_name="${_dr_dom%%.*}"
    case "$_dr_svc" in
      derper-?*) _dr_lbl="${_dr_svc#derper-}" ;;
      *)
        case "$_dr_name" in
          derp-?*) _dr_lbl="${_dr_name#derp-}" ;;
          *)       _dr_lbl="$_dr_name" ;;
        esac
        ;;
    esac
    add_derp_endpoint "$_dr_name" "$_dr_lbl" "relay" "$_dr_dom" "" "$_dr_stun"
  fi
  set -f
done
set +f
case "$SMOKE_PING_TARGET" in
  ""|-*|*[!a-zA-Z0-9.:_-]*)
    echo "ERROR: Invalid SMOKE_PING_TARGET '$SMOKE_PING_TARGET'" >&2
    exit 2
    ;;
esac
if [ -n "${SMOKE_PING_FALLBACK_TARGET:-}" ]; then
  case "$SMOKE_PING_FALLBACK_TARGET" in
    -*|*[!a-zA-Z0-9.:_-]*)
      echo "ERROR: Invalid SMOKE_PING_FALLBACK_TARGET '$SMOKE_PING_FALLBACK_TARGET'" >&2
      exit 2
      ;;
  esac
fi
if [ -n "${SMOKE_OFFSITE_BACKUP_HOST:-}" ]; then
  case "$SMOKE_OFFSITE_BACKUP_HOST" in
    -*|*@*@*|*@|*:*|@*|*[!A-Za-z0-9.@_:-]*)
      echo "ERROR: Invalid SMOKE_OFFSITE_BACKUP_HOST '$SMOKE_OFFSITE_BACKUP_HOST'" >&2
      exit 2
      ;;
  esac
fi

DERP_RELAY_HOSTS=""
set -f
for _dr_entry in ${FLEET_DERP_RELAYS:-}; do
  _dr_host="${_dr_entry%%:*}"
  [ -n "$_dr_host" ] && DERP_RELAY_HOSTS="${DERP_RELAY_HOSTS:+$DERP_RELAY_HOSTS }$_dr_host"
done
set +f
ALL_KNOWN="${FLEET_SMOKE_NODES:-} ${FLEET_CANARY_NODES:-} ${FLEET_VPS_NODES:-} ${FLEET_ROUTER_NODES:-} ${DERP_RELAY_HOSTS} ${DERP_EXTRA_PROBES} ${HS_PRIMARY_HOST:-} ${HS_STANDBY_CN_HOST:-} ${HS_STANDBY_INTL_HOST:-}"

EXCLUDE_NODES=""
EXCLUDE_COUNT=0
NODE_INVENTORY="${FLEET_SMOKE_NODES:-} ${FLEET_CANARY_NODES:-} ${FLEET_VPS_NODES:-} ${FLEET_ROUTER_NODES:-}"
if [ -n "$EXCLUDE_CSV" ]; then
  case "$EXCLUDE_CSV" in
    ,*|*,|*,,*)
      echo "ERROR: Empty node name in --exclude '$EXCLUDE_CSV'" >&2
      exit 2
      ;;
  esac
  _ex_old_ifs="$IFS"
  set -f
  IFS=","
  # shellcheck disable=SC2086
  set -- $EXCLUDE_CSV
  IFS="$_ex_old_ifs"
  set +f
  for _ex_n in "$@"; do
    [ -n "$_ex_n" ] || { echo "ERROR: Empty node name in --exclude '$EXCLUDE_CSV'" >&2; exit 2; }
    if ! in_word_list "$_ex_n" "$ALL_KNOWN"; then
      echo "ERROR: Unknown node '$_ex_n' in --exclude (known: $ALL_KNOWN)" >&2
      exit 2
    fi
    in_word_list "$_ex_n" "$EXCLUDE_NODES" && continue
    EXCLUDE_NODES="${EXCLUDE_NODES:+$EXCLUDE_NODES }$_ex_n"
    if in_word_list "$_ex_n" "$NODE_INVENTORY"; then
      EXCLUDE_COUNT=$((EXCLUDE_COUNT + 1))
    fi
  done
fi

match_node_in_list() {
  _mn_base="${1%%.*}"
  _mn_list="$2"
  _mn_glob=0
  case "$-" in *f*) _mn_glob=1 ;; esac
  if in_word_list "$_mn_base" "$_mn_list"; then
    printf '%s' "$_mn_base"
    return 0
  fi
  # Only match hostnames with a role suffix (e.g., router-b-office -> router-b) when `_mn_base`
  # is not itself a distinct known inventory node (so `edge-1-backup` never matches `edge-1`).
  if ! in_word_list "$_mn_base" "$ALL_KNOWN"; then
    set -f
    for _mn_item in $_mn_list; do
      if [ "${_mn_base#"${_mn_item}-"}" != "$_mn_base" ]; then
        [ "$_mn_glob" = "1" ] || set +f
        printf '%s' "$_mn_item"
        return 0
      fi
    done
    [ "$_mn_glob" = "1" ] || set +f
  fi
  return 1
}
ssh_spec_for() {
  _ss_node="$1"
  _ss_raw=""
  while IFS= read -r _ss_line || [ -n "$_ss_line" ]; do
    _ss_line="${_ss_line#"${_ss_line%%[![:space:]]*}"}"
    case "$_ss_line" in
      ""|\#*) continue ;;
      "${_ss_node}":*)
        _ss_raw="${_ss_line#*:}"
        _ss_raw="${_ss_raw#"${_ss_raw%%[![:space:]]*}"}"
        break
        ;;
    esac
  done <<EOF
${FLEET_SSH_OVERRIDES:-}
EOF
  printf '%s\n' "${_ss_raw:-$_ss_node}"
}
validate_ssh_target() {
  _vs_raw="$1"
  _vs_want=""
  _vs_host_seen=0
  _vs_glob=0
  case "$_vs_raw" in
    *[\'\"\\\;\|\&\$\`\<\>\(\)\*\?\[]*|*"]"*)
      echo "ERROR: Unsafe characters in SSH target: '$_vs_raw'" >&2
      exit 2
      ;;
  esac
  case "$-" in *f*) _vs_glob=1 ;; esac
  set -f
  for _vs_tok in $_vs_raw; do
    if [ -n "$_vs_want" ]; then
      case "$_vs_want" in
        port)
          case "$_vs_tok" in
            ""|0*|*[!0-9]*) [ "$_vs_glob" = "1" ] || set +f; echo "ERROR: Invalid SSH port '$_vs_tok' in '$_vs_raw'" >&2; exit 2 ;;
          esac
          [ "${#_vs_tok}" -le 5 ] && [ "$_vs_tok" -le 65535 ] || { [ "$_vs_glob" = "1" ] || set +f; echo "ERROR: Out-of-range SSH port '$_vs_tok'" >&2; exit 2; }
          ;;
        user)
          case "$_vs_tok" in
            ""|-*|*[!a-zA-Z0-9._-]*) [ "$_vs_glob" = "1" ] || set +f; echo "ERROR: Invalid SSH user '$_vs_tok' in '$_vs_raw'" >&2; exit 2 ;;
          esac
          ;;
      esac
      _vs_want=""
      continue
    fi
    case "$_vs_tok" in
      -p|-l|-4|-6)
        [ "$_vs_host_seen" = "0" ] || { [ "$_vs_glob" = "1" ] || set +f; echo "ERROR: SSH options must precede the hostname in '$_vs_raw'" >&2; exit 2; }
        case "$_vs_tok" in -p) _vs_want="port" ;; -l) _vs_want="user" ;; esac
        ;;
      -*) [ "$_vs_glob" = "1" ] || set +f; echo "ERROR: Disallowed SSH option '$_vs_tok' in '$_vs_raw'" >&2; exit 2 ;;
      *)
        [ "$_vs_host_seen" = "0" ] || { [ "$_vs_glob" = "1" ] || set +f; echo "ERROR: Unexpected extra SSH target token '$_vs_tok'" >&2; exit 2; }
        case "$_vs_tok" in
          *@*@*|*@|*:*|@*|*[!a-zA-Z0-9.@_:-]*)
            [ "$_vs_glob" = "1" ] || set +f
            echo "ERROR: Invalid SSH host specification '$_vs_tok'" >&2
            exit 2
            ;;
        esac
        _vs_host_seen=1
        ;;
    esac
  done
  [ "$_vs_glob" = "1" ] || set +f
  [ -z "$_vs_want" ] || { echo "ERROR: Missing value after SSH flag in '$_vs_raw'" >&2; exit 2; }
  [ "$_vs_host_seen" = "1" ] || { echo "ERROR: Missing SSH hostname in '$_vs_raw'" >&2; exit 2; }
}
set -f
for _chk_h in $ALL_KNOWN "$HS_PRIMARY_HOST" "$HS_STANDBY_CN_HOST" "$HS_STANDBY_INTL_HOST" "$SMOKE_CN_PROBE_HOST" "$SMOKE_PING_FROM" "${SMOKE_OFFSITE_BACKUP_HOST:-}" $DERP_EXTRA_PROBES; do
  set +f
  [ -n "$_chk_h" ] || { set -f; continue; }
  in_word_list "$_chk_h" "$EXCLUDE_NODES" && { set -f; continue; }
  validate_ssh_target "$(ssh_spec_for "$_chk_h")"
  set -f
done
set +f
ssh_n() {
  _sn_host="$1"; shift
  _sn_spec=$(ssh_spec_for "$_sn_host")
  validate_ssh_target "$_sn_spec"
  set -f
  # shellcheck disable=SC2086
  set -- $SSH_BASE $_sn_spec "$@"
  set +f
  ssh -n "$@"
}
ssh_stdin_exec() {
  _ss_host="$1"; shift
  _ss_spec=$(ssh_spec_for "$_ss_host")
  validate_ssh_target "$_ss_spec"
  set -f
  # shellcheck disable=SC2086
  set -- $SSH_BASE $_ss_spec "$@"
  set +f
  exec ssh "$@"
}
is_control_sudo_host() {
  in_word_list "$1" "${KEEL_HA_SUDO_HOSTS:-${HS_SUDO_HOSTS:-}}" || in_word_list "$1" "${FLEET_SMOKE_SUDO_NODES:-}"
}
control_root_prefix() {
  if is_control_sudo_host "$1"; then
    printf 'sudo -n '
  fi
}
control_host_ip() {
  case "$1" in
    "$HS_PRIMARY_HOST") printf '%s' "${HS_PRIMARY_IP:-}" ;;
    "$HS_STANDBY_CN_HOST") printf '%s' "$HS_STANDBY_CN_IP" ;;
    "$HS_STANDBY_INTL_HOST") printf '%s' "$HS_STANDBY_INTL_IP" ;;
  esac
}
TMPD=""
BG_PIDS=""
cleanup() {
  if [ -n "${BG_PIDS:-}" ]; then
    # shellcheck disable=SC2086
    kill $BG_PIDS 2>/dev/null || true
    # shellcheck disable=SC2086
    wait $BG_PIDS 2>/dev/null || true
  fi
  if [ -n "${TMPD:-}" ] && [ -d "$TMPD" ]; then
    rm -rf -- "$TMPD"
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 141' PIPE
trap 'exit 143' HUP TERM

say()  { printf '%-34s %s\n' "$1" "$2"; }
ok()   { say "$1" "PASS  $2"; }
skip() { say "$1" "SKIP  $2"; }
bad()  { say "$1" "FAIL  $2"; FAIL=1; }

check_code() { # name url expected
  c=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 10 "$2" 2>/dev/null || echo 000)
  [ "$c" = "$3" ] && ok "$1" "$c" || bad "$1" "$c"
}

exp_to_days() { # "Mon DD HH:MM:SS YYYY GMT" -> remaining integer days (or empty on error)
  exp="$1"
  [ -n "$exp" ] || return 1
  end=$(LC_ALL=C date -jf '%b %d %H:%M:%S %Y %Z' "$exp" +%s 2>/dev/null || date -d "$exp" +%s 2>/dev/null || echo 0)
  case "$end" in
    ""|*[!0-9]*|0) return 1 ;;
  esac
  echo $(( (end - $(date +%s)) / 86400 ))
}

cert_exp_local() { # host:port servername
  target="$1"
  sni="$2"
  if command -v timeout >/dev/null 2>&1; then
    timeout 8 openssl s_client -servername "$sni" -verify_hostname "$sni" -verify_return_error -connect "$target" </dev/null 2>/dev/null | openssl x509 -noout -enddate 2>/dev/null | cut -d= -f2 || true
  elif command -v perl >/dev/null 2>&1; then
    perl -e 'alarm 8; exec @ARGV' openssl s_client -servername "$sni" -verify_hostname "$sni" -verify_return_error -connect "$target" </dev/null 2>/dev/null | openssl x509 -noout -enddate 2>/dev/null | cut -d= -f2 || true
  else
    echo | openssl s_client -servername "$sni" -verify_hostname "$sni" -verify_return_error -connect "$target" 2>/dev/null | openssl x509 -noout -enddate 2>/dev/null | cut -d= -f2 || true
  fi
}

smoke_ctrl_root_snippet() {
  if [ "${KEEL_DEPLOY_CONTROL_TEST_ROOTS:-0}" = "1" ]; then
    cat <<'EOF_SR'
R="${KEEL_DEPLOY_CONTROL_NODE_ROOT:?}"
R="${R%/}"
case "$R" in /*/*) ;; *) exit 1 ;; esac
case "$R" in */../*|*/..|*/./*|*/.|*//*|*[!A-Za-z0-9._/-]*) exit 1 ;; esac
EOF_SR
  else
    printf '%s\n' 'R=""'
  fi
}

run_remote_kc_subcmd() {
  # $1 = host, $2 = mode ("health" | "nodes_json")
  _rkc_host="$1"
  _rkc_mode="$2"
  _rkc_pfx=$(control_root_prefix "$_rkc_host")
  _rkc_rsnip=$(smoke_ctrl_root_snippet)
  ssh_n "$_rkc_host" "${_rkc_pfx}sh -eu -c '
    $_rkc_rsnip
    if [ -z \"\$R\" ]; then
      PATH=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\"
      export PATH
    fi
    MODE=\"\$1\"
    KC_BIN=\"\$R/usr/local/bin/keel-control\"
    if [ ! -x \"\$KC_BIN\" ] && [ -z \"\$R\" ]; then
      KC_BIN=\$(command -v keel-control 2>/dev/null || true)
    fi
    [ -n \"\$KC_BIN\" ] && [ -x \"\$KC_BIN\" ] && [ ! -L \"\$KC_BIN\" ] || exit 1
    HA_ENV_P=\"\"
    for _hec in \"\$R/etc/keelscale/ha.env\" \"\$R/usr/local/etc/keelscale/ha.env\"; do
      [ ! -L \"\$_hec\" ] || exit 1
      if [ -e \"\$_hec\" ]; then
        [ -f \"\$_hec\" ] || exit 1
        [ -n \"\$HA_ENV_P\" ] || HA_ENV_P=\"\$_hec\"
      fi
    done
    file_uid() { stat -c \"%u\" \"\$1\" 2>/dev/null || stat -f \"%u\" \"\$1\" 2>/dev/null || true; }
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
    MAN_P=\"\"; NK_P=\"\"; ST_P=\"\"; ST_LEGACY_P=\"\"
    if [ -n \"\$HA_ENV_P\" ]; then
      [ -r \"\$HA_ENV_P\" ] || exit 1
      _hd=\$(dirname \"\$HA_ENV_P\")
      [ -d \"\$_hd\" ] && [ ! -L \"\$_hd\" ] || exit 1
      _my_uid=\$(id -u)
      [ \"\$(file_uid \"\$HA_ENV_P\")\" = \"\$_my_uid\" ] || exit 1
      [ \"\$(file_uid \"\$_hd\")\" = \"\$_my_uid\" ] || exit 1
      _dm=\$(ls -ld \"\$_hd\" 2>/dev/null | awk \"{print \\\$1}\" || true)
      case \"\$_dm\" in \"\"|?????w*|????????w*|*+*) exit 1 ;; d*) ;; *) exit 1 ;; esac
      _hm=\$(ls -ld \"\$HA_ENV_P\" 2>/dev/null | awk \"{print \\\$1}\" || true)
      case \"\$_hm\" in -[r-][w-][x-]------|-[r-][w-][x-]------.|-[r-][w-][x-]------@) ;; *) exit 1 ;; esac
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
        *-noise.key) _pfx=\"\${_nkb%-noise.key}\"; [ -n \"\$_pfx\" ] && ST_P=\"\$_nkd/\${_pfx}-state.json\" ;;
        *.key) _pfx=\"\${_nkb%.key}\"; [ -n \"\$_pfx\" ] && ST_P=\"\$_nkd/\${_pfx}.state.json\" ;;
      esac
      [ -n \"\$ST_P\" ] || ST_P=\"\$_nkd/\${_nkb}.state.json\"
    fi
    for _cp in \"\$MAN_P\" \"\$NK_P\" \"\$ST_P\"; do
      case \"\$_cp\" in /*/*) ;; *) exit 1 ;; esac
      case \"\$_cp\" in */../*|*/..|*/./*|*/.|*//*|*[!A-Za-z0-9._/-]*) exit 1 ;; esac
    done
    [ -f \"\$MAN_P\" ] && [ ! -L \"\$MAN_P\" ]
    [ -f \"\$NK_P\" ] && [ ! -L \"\$NK_P\" ]
    [ ! -L \"\$ST_P\" ]
    if [ \"\$MODE\" = \"health\" ]; then
      if [ -e \"\$ST_P\" ]; then
        [ -f \"\$ST_P\" ]
        printf \"STATE_PRESENT=1\\n\"
      else
        printf \"STATE_PRESENT=0\\n\"
      fi
      \"\$KC_BIN\" health --manifest \"\$MAN_P\" --noise-key-path \"\$NK_P\" --state-file \"\$ST_P\"
    else
      \"\$KC_BIN\" nodes list --json --manifest \"\$MAN_P\" --noise-key-path \"\$NK_P\" --state-file \"\$ST_P\"
    fi
  ' _ \"$_rkc_mode\"" 2>/dev/null
}

ha_raw=""
ha_seen=0
ha_cluster_hosts="$HS_PRIMARY_HOST $HS_STANDBY_CN_HOST $HS_STANDBY_INTL_HOST"
if [ "$HS_PRIMARY_HOST" = "$HS_STANDBY_CN_HOST" ] || [ "$HS_PRIMARY_HOST" = "$HS_STANDBY_INTL_HOST" ] || [ "$HS_STANDBY_CN_HOST" = "$HS_STANDBY_INTL_HOST" ]; then
  ha_verdict="FAIL duplicate_control_hosts_in_fleet_env"
else
  for _ha_h in "$HS_PRIMARY_HOST" "$HS_STANDBY_CN_HOST" "$HS_STANDBY_INTL_HOST"; do
    [ -n "$_ha_h" ] || continue
    if ! in_word_list "$_ha_h" "$EXCLUDE_NODES"; then
      ha_seen=$((ha_seen + 1))
    fi
    _ha_pfx=$(control_root_prefix "$_ha_h")
    _ha_rsnip=$(smoke_ctrl_root_snippet)
    _ha_rc=0
    _ha_out=$(ssh_n "$_ha_h" "${_ha_pfx}sh -eu -c '
      $_ha_rsnip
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
        echo \"__ha_unavailable__\"
        exit 0
      fi
      if [ -n \"\$R\" ] && [ -n \"\$HA_ENV_P\" ]; then
        \"\$ha\" --env \"\$HA_ENV_P\" status
      else
        \"\$ha\" status
      fi
    '" 2>/dev/null) || _ha_rc=$?
    if [ "$_ha_rc" -eq 0 ]; then
      _ha_line=$(printf '%s' "$_ha_out" | tr '\n' ' ' | sed 's/[[:space:]]*$//')
      [ -n "$_ha_line" ] || _ha_line="__probe_error__"
    elif [ "$_ha_rc" -eq 255 ]; then
      _ha_line="__ssh_fail__"
    else
      _ha_line="__probe_error__"
    fi
    ha_raw="${ha_raw}${_ha_h}|${_ha_line}
"
  done
  ha_verdict=$(printf '%s' "$ha_raw" | python3 -c '
import sys
lines = [line.rstrip("\n") for line in sys.stdin if line.strip()]
want = [h for h in sys.argv[1].split() if h]
excluded = set(sys.argv[2].split())
want_set = set(want)
nodes = {}
ssh_failed = []
probe_errors = []
ha_unavail = []
for line in lines:
    host, _, rest = line.partition("|")
    s = rest.strip()
    if s == "__ssh_fail__":
        if host in want_set and host not in excluded:
            ssh_failed.append(host)
        nodes[host] = {}
        continue
    if s == "__probe_error__":
        if host in want_set:
            probe_errors.append(host)
        nodes[host] = {}
        continue
    if s == "__ha_unavailable__":
        if host in want_set and host not in excluded:
            ha_unavail.append(host)
        nodes[host] = {}
        continue
    kv = {}
    for tok in s.split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            kv[k] = v
    nodes[host] = kv

leaders = [h for h, kv in nodes.items() if kv.get("role") == "leader"]
active_svcs = [h for h, kv in nodes.items() if kv.get("service") == "active"]
non_leader_active = [h for h, kv in nodes.items() if kv.get("service") == "active" and kv.get("role") != "leader"]
if len(leaders) > 1:
    print("FAIL SPLIT_BRAIN:multiple_leaders=" + ",".join(sorted(leaders)))
    sys.exit(0)
if len(active_svcs) > 1:
    print("FAIL SPLIT_BRAIN:multiple_active_services=" + ",".join(sorted(active_svcs)))
    sys.exit(0)
if len(leaders) == 1 and len(active_svcs) == 1 and leaders[0] != active_svcs[0]:
    print("FAIL SPLIT_BRAIN:leader=%s_but_active_service=%s" % (leaders[0], active_svcs[0]))
    sys.exit(0)
if non_leader_active:
    print("FAIL SPLIT_BRAIN:non_leader_active_service=" + ",".join(sorted(non_leader_active)))
    sys.exit(0)
if excluded & want_set:
    print("FAIL excluded_control_host (all 3 control hosts required for quorum check)")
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
    if kv.get("role") not in ("leader", "follower"):
        errs.append(h + ":role=" + kv.get("role", "?"))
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
' "$ha_cluster_hosts" "$EXCLUDE_NODES" 2>/dev/null || echo "FAIL parse")
fi
kc_leader=""
case "$ha_verdict" in
  OK\ *)
    kc_leader=$(printf '%s' "$ha_verdict" | sed -n 's/.*leader=\([^ ]*\).*/\1/p')
    ok "control HA quorum" "${ha_verdict#OK }"
    ;;
  *)
    bad "control HA quorum" "${ha_verdict#FAIL }"
    ;;
esac

_kc_ip=""
if [ -n "$kc_leader" ]; then
  _kc_ip=$(control_host_ip "$kc_leader")
  if [ -n "$_kc_ip" ]; then
    case "$_kc_ip" in
      *:*) _kc_res_ip="[${_kc_ip}]" ;;
      *)   _kc_res_ip="$_kc_ip" ;;
    esac
    _kc_hc=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 10 --resolve "${HS_DOMAIN}:443:${_kc_res_ip}" "https://${HS_DOMAIN}/health" 2>/dev/null || echo 000)
    [ "$_kc_hc" = "200" ] && ok "keel-control /health (${kc_leader})" "$_kc_hc" || bad "keel-control /health (${kc_leader})" "${_kc_hc:-000}"
    _kc_kc=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 10 --resolve "${HS_DOMAIN}:443:${_kc_res_ip}" "https://${HS_DOMAIN}/key" 2>/dev/null || echo 000)
    [ "$_kc_kc" = "200" ] && ok "keel-control /key (${kc_leader})" "$_kc_kc" || bad "keel-control /key (${kc_leader})" "${_kc_kc:-000}"
    if [ "${KEEL_DEPLOY_CONTROL_TEST_ROOTS:-0}" = "1" ] && [ -n "${KEEL_SMOKE_FAKE_DNS_A:-}" ]; then
      _kc_dns="$KEEL_SMOKE_FAKE_DNS_A"
    else
      _kc_dns=$(python3 - "$HS_DOMAIN" <<'PY' 2>/dev/null || true
import json, sys, urllib.request
name = sys.argv[1]
url = "https://cloudflare-dns.com/dns-query?name=" + name + "&type=A"
req = urllib.request.Request(url, headers={"accept": "application/dns-json"})
with urllib.request.urlopen(req, timeout=8) as resp:
    data = json.load(resp)
answers = sorted(a.get("data", "") for a in data.get("Answer", []) if a.get("type") == 1)
if answers:
    print(answers[0])
PY
)
    fi
    [ "$_kc_dns" = "$_kc_ip" ] && ok "control DNS A matches leader" "${_kc_dns}" || bad "control DNS A matches leader" "dns=${_kc_dns:-none} leader=${_kc_ip}"
  else
    skip "keel-control /health (${kc_leader})" "no ip for ${kc_leader}"
    skip "control DNS A matches leader" "no ip for ${kc_leader}"
  fi
  _kc_h_rc=0
  _kc_health_raw=$(run_remote_kc_subcmd "$kc_leader" "health") || _kc_h_rc=$?
  if [ "$_kc_h_rc" -ne 0 ]; then
    kc_health_state="FAIL probe_error"
  else
    _kc_st_present=$(printf '%s\n' "$_kc_health_raw" | sed -n '1s/^STATE_PRESENT=//p')
    _kc_health=$(printf '%s\n' "$_kc_health_raw" | sed '1d')
    kc_health_state=$(printf '%s' "$_kc_health" | python3 -c '
import json, sys
st_pres = sys.argv[1]
if st_pres not in ("0", "1"):
    print("FAIL probe_error")
    sys.exit(0)
req_state = st_pres == "1"
try:
    d = json.load(sys.stdin)
except Exception:
    print("FAIL no_json")
    sys.exit(0)
sr = d.get("stateReadable")
ok = (
    isinstance(d, dict)
    and d.get("status") == "ok"
    and d.get("manifestValid") is True
    and isinstance(sr, bool)
    and (not req_state or sr is True)
)
print(("OK" if ok else "FAIL") + " status=%s manifestValid=%s stateReadable=%s dynamic=%s" % (d.get("status"), str(d.get("manifestValid")).lower(), str(sr).lower(), d.get("dynamicNodes")))
' "${_kc_st_present:-}" 2>/dev/null || echo "FAIL parse")
  fi
  case "$kc_health_state" in
    OK\ *) ok "keel-control manifest" "${kc_health_state#OK }" ;;
    *)      bad "keel-control manifest" "${kc_health_state#FAIL }" ;;
  esac
else
  skip "keel-control manifest" "no HA leader"
fi

if [ -z "$kc_leader" ]; then
  skip "control CN probe" "no HA leader"
elif in_word_list "$SMOKE_CN_PROBE_HOST" "$EXCLUDE_NODES"; then
  skip "control CN probe" "${SMOKE_CN_PROBE_HOST} excluded"
else
  if [ -z "$_kc_ip" ]; then
    skip "control CN probe" "no ip for ${kc_leader}"
  else
    case "$_kc_ip" in
      *:*) _kc_cn_res_ip="[${_kc_ip}]" ;;
      *)   _kc_cn_res_ip="$_kc_ip" ;;
    esac
    c_cn=$(ssh_n "$SMOKE_CN_PROBE_HOST" "curl -sS -m 8 -o /dev/null -w '%{http_code}' --resolve '${HS_DOMAIN}:443:${_kc_cn_res_ip}' 'https://${HS_DOMAIN}/health'" 2>/dev/null || echo 000)
    [ "$c_cn" = "200" ] && ok "control CN probe (${kc_leader})" "$c_cn" || bad "control CN probe (${kc_leader})" "${c_cn:-000}"
  fi
fi

if [ "$CONTROL_ONLY" = "1" ]; then
  if [ "$FAIL" -ne 0 ]; then
    exit 1
  fi
  exit 0
fi

MAX_BK_AGE="${SMOKE_MAX_BACKUP_AGE_SEC:-129600}"
case "$MAX_BK_AGE" in
  ""|0*|*[!0-9]*)
    echo "ERROR: Invalid SMOKE_MAX_BACKUP_AGE_SEC '$MAX_BK_AGE'" >&2
    exit 2
    ;;
esac
OFFSITE_BK_HOST="${SMOKE_OFFSITE_BACKUP_HOST:-$HS_STANDBY_INTL_HOST}"
if [ -n "$kc_leader" ] && [ "$OFFSITE_BK_HOST" = "$kc_leader" ] && [ -z "${SMOKE_OFFSITE_BACKUP_HOST:-}" ]; then
  # Always verify a true off-host backup peer distinct from the active HA leader.
  if [ "$HS_PRIMARY_HOST" != "$kc_leader" ]; then
    OFFSITE_BK_HOST="$HS_PRIMARY_HOST"
  else
    OFFSITE_BK_HOST="$HS_STANDBY_CN_HOST"
  fi
fi
if [ -n "${HS_BACKUP_OFFSITE_DIR:-}" ]; then
  OFFSITE_BK_DIR="$HS_BACKUP_OFFSITE_DIR"
elif [ -n "$kc_leader" ]; then
  OFFSITE_BK_DIR="/var/backups/keel-control"
else
  OFFSITE_BK_DIR="/var/backups/headscale"
fi
case "$OFFSITE_BK_DIR" in
  /*) ;;
  *) echo "ERROR: Invalid HS_BACKUP_OFFSITE_DIR '$OFFSITE_BK_DIR'" >&2; exit 2 ;;
esac
case "$OFFSITE_BK_DIR" in
  /|""|*..*|*[!A-Za-z0-9._/-]*) echo "ERROR: Unsafe HS_BACKUP_OFFSITE_DIR '$OFFSITE_BK_DIR'" >&2; exit 2 ;;
esac
offsite_bk_pfx=$(control_root_prefix "$OFFSITE_BK_HOST")
if in_word_list "$OFFSITE_BK_HOST" "$EXCLUDE_NODES"; then
  skip "hs offsite backup" "${OFFSITE_BK_HOST} excluded"
else
  bk_state=$(ssh_n "$OFFSITE_BK_HOST" "${offsite_bk_pfx}sh -eu -c '
    cd \"\$1\" 2>/dev/null || { echo NO_DIR; exit 0; }
    count=0
    for f in sha256-*.txt; do
      [ -f \"\$f\" ] || continue
      count=\$((count + 1))
    done
    newest=\$(find . -maxdepth 1 -type f -name '\''sha256-[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]-[0-9][0-9][0-9][0-9][0-9][0-9].txt'\'' | LC_ALL=C sort | tail -n 1 || true)
    newest=\${newest#./}
    [ -n \"\$newest\" ] && [ \"\$count\" -gt 0 ] || { echo EMPTY; exit 0; }
    mtime=\$(stat -c %Y \"\$newest\" 2>/dev/null || date -r \"\$newest\" +%s 2>/dev/null || true)
    now=\$(date +%s)
    case \"\$mtime\" in
      \"\"|0*|*[!0-9]*) echo BAD_MTIME; exit 0 ;;
    esac
    age=\$((now - mtime))
    if sha256sum -c \"\$newest\" >/dev/null 2>&1 || shasum -a 256 -c \"\$newest\" >/dev/null 2>&1 || sha256 -c \"\$newest\" >/dev/null 2>&1; then
      echo \"OK \$age \$count\"
    else
      echo \"BAD_SHA \$age \$count\"
    fi
  ' _ '$OFFSITE_BK_DIR'" 2>/dev/null || echo "SSH_FAIL")
  case "$bk_state" in
    OK\ *)
      set -f
      set -- $bk_state
      set +f
      bk_age="${2:-999999}"; bk_cnt="${3:-0}"
      if [ "$bk_age" -ge -5 ] && [ "$bk_age" -le "$MAX_BK_AGE" ]; then
        ok "hs offsite backup" "${OFFSITE_BK_HOST} age=${bk_age}s sets=${bk_cnt} sha256=ok"
      else
        bad "hs offsite backup" "${OFFSITE_BK_HOST} stale age=${bk_age}s (>${MAX_BK_AGE}s) sets=${bk_cnt}"
      fi
      ;;
    *)
      bad "hs offsite backup" "${OFFSITE_BK_HOST} ${bk_state:-fail}"
      ;;
  esac
fi

MIN_DISK_MB="${SMOKE_MIN_ROOT_FREE_MB:-150}"
case "$MIN_DISK_MB" in
  ""|0*|*[!0-9]*)
    echo "ERROR: Invalid SMOKE_MIN_ROOT_FREE_MB '$MIN_DISK_MB'" >&2
    exit 2
    ;;
esac
DISK_HOSTS=""
for _dk_h in "$HS_PRIMARY_HOST" "$HS_STANDBY_CN_HOST" "$HS_STANDBY_INTL_HOST"; do
  in_word_list "$_dk_h" "$EXCLUDE_NODES" && continue
  in_word_list "$_dk_h" "$DISK_HOSTS" || DISK_HOSTS="${DISK_HOSTS:+$DISK_HOSTS }$_dk_h"
done
set -f
for _dr_entry in ${FLEET_DERP_RELAYS:-}; do
  _dk_h="${_dr_entry%%:*}"
  set +f
  case "$_dk_h" in
    ""|-*|*[!a-zA-Z0-9._-]*)
      echo "ERROR: Invalid host in FLEET_DERP_RELAYS: $_dk_h" >&2
      exit 2
      ;;
  esac
  in_word_list "$_dk_h" "$EXCLUDE_NODES" || in_word_list "$_dk_h" "$DISK_HOSTS" || DISK_HOSTS="${DISK_HOSTS:+$DISK_HOSTS }$_dk_h"
  set -f
done
set +f
disk_bad=0
min_disk_mb=""
disk_detail=""
set -f
for _dk_h in $DISK_HOSTS; do
  set +f
  _dk_mb=""
  _dk_try=0
  while [ "$_dk_try" -lt 2 ]; do
    _df_line=$(ssh_n "$_dk_h" 'df -Pm / 2>/dev/null | tail -n 1' 2>/dev/null || true)
    set -f
    # shellcheck disable=SC2086
    set -- $_df_line
    set +f
    _dk_mb="${4:-}"
    case "$_dk_mb" in
      ""|*[!0-9]*)
        _dk_mb=""
        _dk_try=$((_dk_try + 1))
        [ "$_dk_try" -lt 2 ] && sleep 1
        ;;
      *)
        break
        ;;
    esac
  done
  if [ -z "$_dk_mb" ]; then
    disk_bad=1
    disk_detail="${disk_detail:+$disk_detail }${_dk_h}=fail"
  else
    if [ -z "$min_disk_mb" ] || [ "$_dk_mb" -lt "$min_disk_mb" ]; then
      min_disk_mb="$_dk_mb"
    fi
    if [ "$_dk_mb" -lt "$MIN_DISK_MB" ]; then
      disk_bad=1
      disk_detail="${disk_detail:+$disk_detail }${_dk_h}=${_dk_mb}MB(<${MIN_DISK_MB}MB)"
    else
      disk_detail="${disk_detail:+$disk_detail }${_dk_h}=${_dk_mb}MB"
    fi
  fi
  set -f
done
set +f
if [ "$disk_bad" = "0" ] && [ -n "$min_disk_mb" ]; then
  ok "control/derp disk free" "min=${min_disk_mb}MB (${disk_detail})"
elif [ "$disk_bad" = "0" ]; then
  ok "control/derp disk free" "${disk_detail:-none}"
else
  bad "control/derp disk free" "${disk_detail:-unknown}"
fi

is_derp_relay_excluded() {
  _dr_chk_dom="$1"
  _dr_chk_lbl="$2"
  [ -n "$EXCLUDE_NODES" ] || return 1
  if in_word_list "$_dr_chk_dom" "$EXCLUDE_NODES" || in_word_list "$_dr_chk_lbl" "$EXCLUDE_NODES"; then
    return 0
  fi
  set -f
  for _dr_entry in ${FLEET_DERP_RELAYS:-}; do
    _dr_old_ifs="$IFS"
    IFS=":"
    set -- $_dr_entry
    IFS="$_dr_old_ifs"
    _dr_h="${1:-}"
    _dr_svc="${5:-}"
    _dr_dom="${6:-}"
    in_word_list "$_dr_h" "$EXCLUDE_NODES" || continue
    if [ "$_dr_h" = "$_dr_chk_dom" ] || [ "$_dr_dom" = "$_dr_chk_dom" ] || [ "$_dr_h" = "$_dr_chk_lbl" ] || [ "$_dr_svc" = "derper-${_dr_chk_lbl}" ]; then
      set +f
      return 0
    fi
  done
  set +f
  return 1
}

ACTIVE_DERP_ENDPOINTS=""
while IFS=: read -r _ep_name _ep_lbl _ep_id _ep_host _ep_probe _ep_stun <&3; do
  [ -n "$_ep_host" ] || continue
  if { [ -n "$_ep_probe" ] && in_word_list "$_ep_probe" "$EXCLUDE_NODES"; } || is_derp_relay_excluded "$_ep_host" "$_ep_lbl"; then
    skip "${_ep_name} ${DERP_PORT} (${_ep_id})" "excluded"
    continue
  fi
  _ep_line="${_ep_name}:${_ep_lbl}:${_ep_id}:${_ep_host}:${_ep_probe}:${_ep_stun}"
  if [ -n "$ACTIVE_DERP_ENDPOINTS" ]; then
    ACTIVE_DERP_ENDPOINTS="${ACTIVE_DERP_ENDPOINTS}
${_ep_line}"
  else
    ACTIVE_DERP_ENDPOINTS="${_ep_line}"
  fi
  if [ -n "$_ep_probe" ]; then
    _derp_code=$(ssh_n "$_ep_probe" "curl -sS -m 8 -o /dev/null -w '%{http_code}' https://${_ep_host}:${DERP_PORT}/" 3<&- 2>/dev/null || echo 000)
    [ "$_derp_code" = "200" ] && ok "${_ep_name} ${DERP_PORT} (${_ep_id})" "$_derp_code" || bad "${_ep_name} ${DERP_PORT} (${_ep_id})" "${_derp_code:-fail}"
  else
    check_code "${_ep_name} ${DERP_PORT} (${_ep_id})" "https://${_ep_host}:${DERP_PORT}/" 200 3<&-
  fi
done 3<<EOF
$DERP_ENDPOINTS
EOF

_hs_cert_target="${HS_DOMAIN}:443"
if [ -n "$_kc_ip" ]; then
  case "$_kc_ip" in
    *:*) _hs_cert_target="[${_kc_ip}]:443" ;;
    *)   _hs_cert_target="${_kc_ip}:443" ;;
  esac
fi
hs_exp=$(cert_exp_local "$_hs_cert_target" "$HS_DOMAIN")
hs_days=$(exp_to_days "$hs_exp" 2>/dev/null || true)
if [ -n "$hs_days" ]; then
  [ "$hs_days" -ge 14 ] && ok "hs cert remaining" "${hs_days}d" || bad "hs cert remaining" "${hs_days}d"
else
  bad "hs cert remaining" "no cert"
fi

cert_bad=0
min_derp=""
cert_detail=""
while IFS=: read -r _ep_name _ep_lbl _ep_id _ep_host _ep_probe _ep_stun <&3; do
  [ -n "$_ep_host" ] || continue
  if [ -n "$_ep_probe" ]; then
    _ep_exp=$(ssh_n "$_ep_probe" "timeout 8 openssl s_client -servername ${_ep_host} -verify_hostname ${_ep_host} -verify_return_error -connect ${_ep_host}:${DERP_PORT} </dev/null 2>/dev/null | openssl x509 -noout -enddate 2>/dev/null | cut -d= -f2" 3<&- 2>/dev/null || true)
  else
    _ep_exp=$(cert_exp_local "${_ep_host}:${DERP_PORT}" "$_ep_host" 3<&-)
  fi
  _ep_days=$(exp_to_days "$_ep_exp" 2>/dev/null || true)
  cert_detail="${cert_detail:+$cert_detail }${_ep_lbl}=${_ep_days:-?}d"
  if [ -n "$_ep_days" ]; then
    if [ -z "$min_derp" ] || [ "$_ep_days" -lt "$min_derp" ]; then
      min_derp="$_ep_days"
    fi
  else
    cert_bad=1
  fi
done 3<<EOF
$ACTIVE_DERP_ENDPOINTS
EOF
if [ -z "$cert_detail" ]; then
  skip "derp certs remaining" "all excluded"
elif [ "$cert_bad" = "0" ] && [ -n "$min_derp" ]; then
  [ "$min_derp" -ge 14 ] && ok "derp certs remaining" "min=${min_derp}d ($cert_detail)" || bad "derp certs remaining" "min=${min_derp}d ($cert_detail)"
else
  bad "derp certs remaining" "$cert_detail"
fi

STUN_PY='
import os,socket,struct,sys,time
h,p=sys.argv[1],int(sys.argv[2])
tx=os.urandom(12)
req=struct.pack("!HHI",1,0,0x2112A442)+tx
try:
 infos=socket.getaddrinfo(h,p,0,socket.SOCK_DGRAM)
except Exception:
 sys.exit(1)
for _ in range(2):
 for fam,st,pr,_,sa in infos:
  s=socket.socket(fam,st,pr)
  s.settimeout(2.5)
  try:
   t0=time.monotonic()
   s.sendto(req,sa)
   d,_=s.recvfrom(512)
   ms=int((time.monotonic()-t0)*1000)
  except Exception:
   continue
  finally:
   s.close()
  if len(d)<20: continue
  mt,ml,ck=struct.unpack("!HHI",d[:8])
  if mt!=0x0101 or ck!=0x2112A442 or d[8:20]!=tx or 20+ml>len(d): continue
  i,end,ok=20,20+ml,False
  while i+4<=end:
   at,al=struct.unpack("!HH",d[i:i+4])
   if i+4+al>end: break
   if at==0x0020 and al>=8: ok=True; break
   i+=4+((al+3)&~3)
  if ok: print(f"{ms}ms"); sys.exit(0)
sys.exit(1)
'
stun_bad=0
stun_detail=""
stun_cnt=0
while IFS=: read -r _ep_name _ep_lbl _ep_id _ep_host _ep_probe _ep_stun <&3; do
  [ -n "$_ep_host" ] || continue
  if [ -n "$_ep_probe" ]; then
    _ep_stun_ms=$(ssh_n "$_ep_probe" "python3 -c '$STUN_PY' '${_ep_host}' '${_ep_stun}'" 3<&- 2>/dev/null || echo fail)
  else
    _ep_stun_ms=$(python3 -c "$STUN_PY" "$_ep_host" "$_ep_stun" 3<&- 2>/dev/null || echo fail)
  fi
  [ -n "$_ep_stun_ms" ] || _ep_stun_ms="fail"
  [ "$_ep_stun_ms" != "fail" ] || stun_bad=1
  stun_detail="${stun_detail:+$stun_detail }${_ep_lbl}=${_ep_stun_ms}"
  stun_cnt=$((stun_cnt + 1))
done 3<<EOF
$ACTIVE_DERP_ENDPOINTS
EOF
if [ "$stun_cnt" -eq 0 ]; then
  skip "derp stun (0)" "all excluded"
elif [ "$stun_bad" = "0" ]; then
  ok "derp stun (${stun_cnt})" "$stun_detail"
else
  bad "derp stun (${stun_cnt})" "$stun_detail"
fi

keel_control_nodes_json() {
  run_remote_kc_subcmd "$1" "nodes_json" || true
}

nodes_json=""
for _hs_q in "${kc_leader:-$HS_PRIMARY_HOST}" "$HS_PRIMARY_HOST" "$HS_STANDBY_CN_HOST" "$HS_STANDBY_INTL_HOST"; do
  [ -n "$_hs_q" ] || continue
  in_word_list "$_hs_q" "$EXCLUDE_NODES" && continue
  nodes_json=$(keel_control_nodes_json "$_hs_q")
  [ -n "$nodes_json" ] && break
done
total=0
if [ -n "$nodes_json" ]; then
  total=$(printf '%s' "$nodes_json" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(len(d) if isinstance(d, list) else 0)' 2>/dev/null || echo 0)
fi
nodes_probe="$SMOKE_PING_FROM"
if in_word_list "$nodes_probe" "$EXCLUDE_NODES"; then
  nodes_probe="$SMOKE_CN_PROBE_HOST"
fi
online=0
if in_word_list "$nodes_probe" "$EXCLUDE_NODES"; then
  online=0
else
  online=$(ssh_n "$nodes_probe" 'keel status --json 2>/dev/null' 2>/dev/null | python3 -c '
import json, sys
d = json.load(sys.stdin)
peers = d.get("peers") or []
self_ok = 1 if d.get("backend_state") == "Running" else 0
print(sum(1 for p in peers if p.get("online") is True) + self_ok)
' 2>/dev/null || echo 0)
fi
EFFECTIVE_MIN_ONLINE=$((FLEET_MIN_NODES_ONLINE - EXCLUDE_COUNT))
[ "$EFFECTIVE_MIN_ONLINE" -ge 1 ] || EFFECTIVE_MIN_ONLINE=1
[ "$total" -ge 1 ] && [ "$total" -ge "$EFFECTIVE_MIN_ONLINE" ] && [ "$online" -ge "$EFFECTIVE_MIN_ONLINE" ] && ok "nodes online" "${online}/${total}" || bad "nodes online" "${online}/${total}"

_ping_target="$SMOKE_PING_TARGET"
_ping_label="$SMOKE_PING_LABEL"
_matched_ex=$(match_node_in_list "$_ping_target" "$EXCLUDE_NODES" || true)
if [ -n "$_matched_ex" ]; then
  _fb_target=""
  set -f
  for _fb_cand in ${SMOKE_PING_FALLBACK_TARGET:-} ${FLEET_VPS_NODES:-} ${FLEET_ROUTER_NODES:-} ${FLEET_CANARY_NODES:-}; do
    set +f
    if match_node_in_list "$_fb_cand" "$SMOKE_PING_FROM" >/dev/null 2>&1 || match_node_in_list "$_fb_cand" "$EXCLUDE_NODES" >/dev/null 2>&1; then
      set -f
      continue
    fi
    _fb_target="$_fb_cand"
    break
  done
  set +f
  if [ -n "$_fb_target" ]; then
    _ping_target="$_fb_target"
    _ping_label="${SMOKE_PING_FROM}->${_fb_target%%.*} ping (excl ${_matched_ex})"
  else
    _ping_target=""
    _ping_label="${SMOKE_PING_FROM}->${SMOKE_PING_TARGET} ping (excl ${_matched_ex})"
  fi
fi

if in_word_list "$SMOKE_PING_FROM" "$EXCLUDE_NODES"; then
  skip "$_ping_label" "${SMOKE_PING_FROM} excluded"
elif [ -z "$_ping_target" ]; then
  bad "$_ping_label" "no_ping_target"
else
  case "$_ping_target" in
    ""|-*|*[!a-zA-Z0-9.:_-]*)
      bad "$_ping_label" "invalid target"
      ;;
    *)
      ping_raw=$(ssh_n "$SMOKE_PING_FROM" "if [ -x /usr/local/bin/keel ]; then /usr/local/bin/keel ping -c 2 -- '${_ping_target}' 2>&1; else tailscale ping -c 2 -- '${_ping_target}' 2>&1; fi" 2>/dev/null || true)
      ping_ok=$(printf '%s\n' "$ping_raw" | grep '^pong from ' | tail -1 || true)
      if [ -n "$ping_ok" ]; then
        ok "$_ping_label" "$(printf '%s\n' "$ping_ok" | sed 's/.*\(via .*\)/\1/')"
      else
        ping_err=$(printf '%s\n' "$ping_raw" | tail -1)
        bad "$_ping_label" "${ping_err:-fail}"
      fi
      ;;
  esac
fi

EXCLUDED_NODE_IPS=""
if [ -n "$EXCLUDE_NODES" ] && [ -n "$nodes_json" ]; then
  EXCLUDED_NODE_IPS=$(printf '%s' "$nodes_json" | python3 -c '
import json, sys
ex = set(sys.argv[1].split())
known = set(sys.argv[2].split())
try:
    nodes = json.load(sys.stdin)
except Exception:
    nodes = []
out = []
for n in nodes:
    name = ((n.get("name") or n.get("given_name") or "").split(".")[0]).strip()
    if name in ex or (name not in known and any(name.startswith(e + "-") for e in ex)):
        ips = n.get("addresses") or n.get("ipAddresses") or n.get("ip_addresses") or []
        for ip in ips:
            out.append(str(ip).split("/")[0])
print(" ".join(out))
' "$EXCLUDE_NODES" "$ALL_KNOWN" 2>/dev/null || true)
fi

set -f
for t in ${SMOKE_TCP_TARGETS:-}; do
  set +f
  if in_word_list "$SMOKE_PING_FROM" "$EXCLUDE_NODES"; then
    skip "${SMOKE_PING_FROM}->${t}" "${SMOKE_PING_FROM} excluded"
    set -f
    continue
  fi
  case "$t" in
    \[*\]:*)
      _t_port="${t##*:}"
      _t_ip="${t%:*}"
      _t_ip="${_t_ip#\[}"
      _t_ip="${_t_ip%\]}"
      ;;
    *:*:*)
      bad "${SMOKE_PING_FROM}->${t}" "invalid target"
      set -f
      continue
      ;;
    *:*)
      _t_port="${t##*:}"
      _t_ip="${t%:*}"
      ;;
    *)
      bad "${SMOKE_PING_FROM}->${t}" "invalid target"
      set -f
      continue
      ;;
  esac
  case "$_t_port" in
    ""|*[!0-9]*)
      bad "${SMOKE_PING_FROM}->${t}" "invalid port"
      set -f
      continue
      ;;
  esac
  case "$_t_ip" in
    ""|-*|*[!0-9a-fA-F.:]*)
      bad "${SMOKE_PING_FROM}->${t}" "invalid target"
      set -f
      continue
      ;;
  esac
  if [ -n "$EXCLUDED_NODE_IPS" ] && in_word_list "$_t_ip" "$EXCLUDED_NODE_IPS"; then
    skip "${SMOKE_PING_FROM}->${_t_ip}:${_t_port}" "excluded"
    set -f
    continue
  fi
  rc=1
  for _i in 1 2 3; do
    rc=$(ssh_n "$SMOKE_PING_FROM" "timeout 5 nc '${_t_ip}' '${_t_port}' </dev/null >/dev/null 2>&1; echo \$?" 2>/dev/null || echo 1)
    [ "$rc" = 0 ] && break
    sleep 1
  done
  [ "$rc" = 0 ] && ok "${SMOKE_PING_FROM}->${_t_ip}:${_t_port}" "open" || bad "${SMOKE_PING_FROM}->${_t_ip}:${_t_port}" "closed"
  set -f
done
set +f

if [ "$QUICK" = "0" ]; then
  TMPD=$(mktemp -d 2>/dev/null || true)
  if [ -z "$TMPD" ] || [ ! -d "$TMPD" ]; then
    echo "Failed to create temporary directory" >&2
    exit 1
  fi
  cat > "$TMPD/node-check.sh" <<'EOF'
    PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    fail_node() {
      echo "$1"
      exit 0
    }
    PID=""
    INIT_MNT=$(readlink /proc/1/ns/mnt 2>/dev/null || true)
    for p in $(pidof keelscaled 2>/dev/null || true); do
      if [ -n "$INIT_MNT" ] && [ -L "/proc/$p/ns/mnt" ]; then
        _pmnt=$(readlink "/proc/$p/ns/mnt" 2>/dev/null || true)
        [ -z "$_pmnt" ] || [ "$_pmnt" = "$INIT_MNT" ] || continue
      fi
      awk 'BEGIN{rc=1} /^Uid:/{rc=($2=="0"?0:1); exit} END{exit rc}' "/proc/$p/status" 2>/dev/null || continue
      cmdline=$(tr "\0" " " 2>/dev/null < "/proc/$p/cmdline" || true)
      case "$cmdline" in
        (/usr/local/bin/keelscaled\ --*|/usr/local/bin/keelscaled\ |/usr/local/bin/keelscaled)
          PID="$p"
          break
          ;;
      esac
    done
    [ -n "$PID" ] || fail_node "nopid"
    STATUS_JSON=$(/usr/local/bin/keel status --json 2>/dev/null || true)
    printf "%s\n" "$STATUS_JSON" | grep -q '"backend_state": "Running"' || fail_node "not_running"
    TUN_IF=$(printf "%s\n" "$STATUS_JSON" | awk -F\" '/^[ \t]*"tun_name"[ \t]*:/ { print $4; exit }')
    if [ -z "$TUN_IF" ]; then
      TUN_IF=$(tr "\0" "\n" 2>/dev/null < "/proc/$PID/cmdline" | awk '
        want_tun { tun = $0; want_tun = 0; next }
        $0 == "--tun" { want_tun = 1; next }
        /^--tun=/ { tun = substr($0, 7); next }
        $0 == "--userspace-networking" || $0 == "--userspace-networking=true" { userspace = 1; next }
        $0 == "--userspace-networking=false" { userspace = 0; next }
        END { if (!userspace && tun != "") print tun }
      ')
    fi
    [ -n "$TUN_IF" ] || TUN_IF="keel0"
    case "$TUN_IF" in
      (""|"."|".."|-*|*[!A-Za-z0-9._-]*) fail_node "bad_tun_if" ;;
    esac
    [ "${#TUN_IF}" -le 15 ] || fail_node "bad_tun_if"
    [ -r "/sys/class/net/$TUN_IF/flags" ] || fail_node "no_tun_if:$TUN_IF"
    TFLAGS=$(cat "/sys/class/net/$TUN_IF/flags" 2>/dev/null || echo 0)
    THEX="${TFLAGS#0x}"
    case "$THEX" in
      (""|"$TFLAGS"|*[!0-9a-fA-F]*) fail_node "bad_tun_flags:$TUN_IF" ;;
    esac
    [ $((TFLAGS & 1)) -eq 1 ] || fail_node "tun_down:$TUN_IF"

    SELF_V4=$(printf "%s\n" "$STATUS_JSON" | awk -F\" '
      /^[ \t]*"self_node"[ \t]*:[ \t]*\{/ { in_self = 1; next }
      in_self && /^[ \t]*"peers"[ \t]*:/ { exit }
      in_self && /^[ \t]*"tailscale_ips"[ \t]*:/ {
        if ($0 ~ /\]/) exit
        in_ips = 1
        next
      }
      in_ips && NF >= 3 && $2 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ { print $2; exit }
      in_ips && /\]/ { exit }
      in_self && /^[ \t]*\}/ { exit }
    ')
    case "$SELF_V4" in
      (""|*[!0-9.]*) fail_node "no_status_v4" ;;
    esac
    ip -4 addr show dev "$TUN_IF" 2>/dev/null | awk -v cidr="${SELF_V4}/32" '
      $1 == "inet" && $2 == cidr { ok = 1; exit }
      END { exit !ok }
    ' || fail_node "no_tun_v4:${TUN_IF}:${SELF_V4}"
    ip -4 route show table 5280 2>/dev/null | awk -v dev="$TUN_IF" '
      $1 == "throw" || $1 == "blackhole" || $1 == "unreachable" || $1 == "prohibit" { next }
      $1 == "100.100.100.100" || $1 == "100.100.100.100/32" { next }
      {
        for (i = 1; i < NF; i++) {
          if ($i == "dev" && $(i + 1) == dev) { ok = 1; exit }
        }
      }
      END { exit !ok }
    ' || fail_node "empty_tbl5280:$TUN_IF"
    ip -4 rule show 2>/dev/null | awk '
      $1 == "5265:" && $2 == "from" && $3 == "all" && $4 == "lookup" && $5 == "5280" && (NF == 5 || $6 == "proto") { ok = 1; exit }
      END { exit !ok }
    ' || fail_node "no_rule5265"

    RSS=$(awk '/^VmRSS:/ {print $2}' "/proc/$PID/status" 2>/dev/null || echo 0)
    [ -n "$RSS" ] || RSS=0
    FDS=$(ls -1 "/proc/$PID/fd" 2>/dev/null | wc -l | tr -d " ")
    [ -n "$FDS" ] || FDS=0
    VER_LINE=$(/usr/local/bin/keel version 2>/dev/null | grep "^keelscaled " | head -n 1 || true)
    set -f
    set -- $VER_LINE
    set +f
    VER="${2:-unknown}"
    UPTIME=$(printf "%s" "$VER_LINE" | sed -n 's/.*uptime=\([^,)]*\).*/\1/p')
    [ -n "$UPTIME" ] || UPTIME="-"
    INODES=$(ls -l "/proc/$PID/fd" 2>/dev/null | sed -n 's/.*socket:\[\([0-9]*\)\].*/\1/p' | tr "\n" " ")
    DROPS=$(awk -v list="$INODES" '
      BEGIN { n=split(list, a, " "); for (i=1; i<=n; i++) if (a[i] != "") seen[a[i]]=1 }
      FNR>1 && ($10 in seen) { s += $13 }
      END { print s+0 }
    ' /proc/net/udp /proc/net/udp6 2>/dev/null || echo 0)
    [ -n "$DROPS" ] || DROPS=0
    APK_PKG="-"
    if [ -f /etc/openwrt_release ] && command -v apk >/dev/null 2>&1; then
      if apk info -e keelscale >/dev/null 2>&1; then
        set -f
        set -- $(apk list -I keelscale 2>/dev/null || true)
        set +f
        APK_PKG="${1:-installed}"
      else
        APK_PKG="missing"
      fi
    fi
    SSHD_AUTH="-"
    if [ ! -f /etc/openwrt_release ]; then
      SSHD_T=$(/usr/sbin/sshd -T 2>/dev/null || true)
      if [ -z "$SSHD_T" ]; then
        SSHD_AUTH="no_sshd_t"
      else
        SSHD_AUTH=$(printf "%s\n" "$SSHD_T" | awk '
          /^pubkeyauthentication / { pub = $2 }
          /^passwordauthentication / { pw = $2 }
          /^kbdinteractiveauthentication / { kbd = $2 }
          /^permitrootlogin / { pr = $2 }
          END {
            if (pub == "yes" && pw == "no" && kbd == "no" && (pr == "without-password" || pr == "prohibit-password" || pr == "no"))
              print "pubkey_only"
            else
              print "weak_sshd"
          }
        ')
      fi
    fi
    SPLIT_DNS="-"
    if [ -f /etc/openwrt_release ]; then
      if [ ! -L /usr/bin/keel ] || [ ! -f /usr/bin/keel ] || [ ! -x /usr/bin/keel ] || ! PATH="/usr/sbin:/usr/bin:/sbin:/bin" command -v keel >/dev/null 2>&1; then
        SPLIT_DNS="no_usr_bin_keel"
      elif ! printf "%s\n" "$STATUS_JSON" | awk '/^[ \t]*"accept_dns":[ \t]*true/ { ok = 1; exit } END { exit !ok }'; then
        SPLIT_DNS="accept_dns_off"
      else
        MAGIC_SFX=$(printf "%s\n" "$STATUS_JSON" | awk -F\" '/^[ \t]*"magic_dns_suffix"[ \t]*:/ { print $4; exit }')
        MAGIC_SFX="${MAGIC_SFX%.}"
        SELF_FQDN=$(printf "%s\n" "$STATUS_JSON" | awk -F\" '
          /^[ \t]*"self_node"[ \t]*:[ \t]*\{/ { in_self = 1; next }
          in_self && /^[ \t]*"peers"[ \t]*:/ { exit }
          in_self && /^[ \t]*"dns_name"[ \t]*:/ { print $4; exit }
          in_self && /^[ \t]*\}/ { exit }
        ')
        SELF_FQDN="${SELF_FQDN%.}"
        meta_ok=1
        for _dns_tok in "$MAGIC_SFX" "$SELF_FQDN"; do
          case "$_dns_tok" in
            ""|-*|*[!A-Za-z0-9._-]*) meta_ok=0 ;;
          esac
        done
        if [ "$meta_ok" != "1" ]; then
          SPLIT_DNS="bad_dns_meta"
        else
          CONF_OK=0
          for cf in /tmp/dnsmasq*.d/"keelscale-${TUN_IF}.conf" /var/etc/dnsmasq*.d/"keelscale-${TUN_IF}.conf"; do
            [ -f "$cf" ] && [ ! -L "$cf" ] || continue
            if grep -Fq "server=/${MAGIC_SFX}/100.100.100.100" "$cf" && grep -Fq "rebind-domain-ok=/${MAGIC_SFX}/" "$cf"; then
              CONF_OK=1
              break
            fi
          done
          if [ "$CONF_OK" != "1" ]; then
            SPLIT_DNS="no_dnsmasq_conf"
          else
            NS_OUT=$(nslookup "$SELF_FQDN" 127.0.0.1 2>/dev/null || true)
            if printf "%s\n" "$NS_OUT" | awk -v want="$SELF_V4" '
              /^Name:/ { in_ans = 1; next }
              in_ans && /^Address[ \t0-9]*:/ {
                sub(/^Address[ \t0-9]*:[ \t]*/, "")
                ip = $1
                if (ip ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) {
                  if (ip == want) {
                    saw_want = 1
                  } else {
                    saw_other = 1
                  }
                }
              }
              END { exit !(saw_want && !saw_other) }
            '; then
              SPLIT_DNS="ok"
            else
              SPLIT_DNS="nslookup_mismatch"
            fi
          fi
        fi
      fi
    fi
    echo "OK $RSS $FDS $VER $UPTIME $DROPS $APK_PKG $SSHD_AUTH $SPLIT_DNS"
EOF
  RAW_FLEET_NODES="${FLEET_SMOKE_NODES:-${FLEET_CANARY_NODES:-} ${FLEET_VPS_NODES:-} ${FLEET_ROUTER_NODES:-}}"
  ROUTER_NODES="${FLEET_ROUTER_NODES:-}"
  FLEET_NODES=""
  FLEET_EXPECTED=0
  ROUTER_EXPECTED=0
  set -f
  for _fn in $RAW_FLEET_NODES; do
    case "$_fn" in
      -*|*[!a-zA-Z0-9._-]*)
        set +f
        echo "ERROR: Invalid node name in FLEET_SMOKE_NODES: $_fn" >&2
        exit 2
        ;;
    esac
    in_word_list "$_fn" "$EXCLUDE_NODES" && continue
    in_word_list "$_fn" "$FLEET_NODES" && continue
    FLEET_NODES="${FLEET_NODES:+$FLEET_NODES }$_fn"
    FLEET_EXPECTED=$((FLEET_EXPECTED + 1))
    if in_word_list "$_fn" "$ROUTER_NODES"; then
      ROUTER_EXPECTED=$((ROUTER_EXPECTED + 1))
    fi
  done
  for n in $FLEET_NODES; do
    set +f
    (
      ssh_pid=""
      trap '[ -n "$ssh_pid" ] && kill "$ssh_pid" 2>/dev/null || true; exit 143' HUP TERM
      attempt=0
      while [ "$attempt" -lt 2 ]; do
        : > "$TMPD/$n.out"
        if in_word_list "$n" "${FLEET_SMOKE_SUDO_NODES:-}"; then
          ssh_stdin_exec "$n" 'sudo -n sh' < "$TMPD/node-check.sh" > "$TMPD/$n.out" 2>/dev/null &
        else
          ssh_stdin_exec "$n" 'sh' < "$TMPD/node-check.sh" > "$TMPD/$n.out" 2>/dev/null &
        fi
        ssh_pid=$!
        wait "$ssh_pid" || true
        ssh_pid=""
        if [ -s "$TMPD/$n.out" ]; then
          break
        fi
        attempt=$((attempt + 1))
        [ "$attempt" -lt 2 ] && sleep 1
      done
      [ -s "$TMPD/$n.out" ] || echo "ssh_fail" > "$TMPD/$n.out"
    ) 2>/dev/null &
    BG_PIDS="${BG_PIDS:+$BG_PIDS }$!"
    set -f
  done
  set +f
  if [ -n "$BG_PIDS" ]; then
    # shellcheck disable=SC2086
    wait $BG_PIDS 2>/dev/null || true
    BG_PIDS=""
  fi

  ok_count=0
  max_rss=0
  max_fd=0
  total_drops=0
  first_ver=""
  ver_drift=""
  bad_nodes=""
  router_apk_ok=0
  router_apk_info=""
  router_dns_ok=0
  router_dns_info=""
  sshd_expected=0
  sshd_ok=0
  sshd_bad=""
  set -f
  for n in $FLEET_NODES; do
    set +f
    if ! in_word_list "$n" "$ROUTER_NODES"; then
      sshd_expected=$((sshd_expected + 1))
    fi
    line=$(cat "$TMPD/$n.out" 2>/dev/null || echo "no_output")
    case "$line" in
      OK\ *)
        set -f
        set -- $line
        set +f
        rss="${2:-0}"
        fds="${3:-0}"
        ver="${4:-unknown}"
        drops="${6:-0}"
        apk_pkg="${7:--}"
        sshd_auth="${8:-missing}"
        split_dns="${9:-missing}"
        if ! in_word_list "$n" "$ROUTER_NODES"; then
          if [ "$sshd_auth" = "pubkey_only" ]; then
            sshd_ok=$((sshd_ok + 1))
          else
            sshd_bad="${sshd_bad:+$sshd_bad, }${n}(${sshd_auth})"
          fi
        else
          if [ "$split_dns" = "ok" ]; then
            router_dns_info="${router_dns_info:+$router_dns_info }${n}=ok"
            router_dns_ok=$((router_dns_ok + 1))
          else
            router_dns_info="${router_dns_info:+$router_dns_info }${n}=${split_dns}"
          fi
          if [ -n "$ver" ] && [ "$ver" != "unknown" ]; then
            apk_want_ver=$(printf '%s' "$ver" | sed 's/-\([a-z][a-z]*\)\.\{0,1\}\([0-9]*\)/_\1\2/')
            apk_want_pfx="keelscale-${apk_want_ver}-r"
            case "$apk_pkg" in
              "${apk_want_pfx}"[0-9]*)
                apk_rel="${apk_pkg#"$apk_want_pfx"}"
                case "$apk_rel" in
                  ""|*[!0-9]*)
                    router_apk_info="${router_apk_info:+$router_apk_info }${n}=${apk_pkg}(!=ver:${ver})"
                    ;;
                  *)
                    router_apk_info="${router_apk_info:+$router_apk_info }${n}=${apk_pkg}"
                    router_apk_ok=$((router_apk_ok + 1))
                    ;;
                esac
                ;;
              keelscale-*)
                router_apk_info="${router_apk_info:+$router_apk_info }${n}=${apk_pkg}(!=ver:${ver})"
                ;;
              *)
                router_apk_info="${router_apk_info:+$router_apk_info }${n}=${apk_pkg}"
                ;;
            esac
          else
            case "$apk_pkg" in
              keelscale-*)
                router_apk_info="${router_apk_info:+$router_apk_info }${n}=${apk_pkg}(!=ver:${ver})"
                ;;
              *)
                router_apk_info="${router_apk_info:+$router_apk_info }${n}=${apk_pkg}"
                ;;
            esac
          fi
        fi
        case "$rss$fds$drops" in
          *[!0-9]*|"")
            bad_nodes="${bad_nodes:+$bad_nodes, }${n}(bad_stats)"
            set -f
            continue
            ;;
        esac
        if [ -z "$first_ver" ]; then
          first_ver="$ver"
        elif [ "$ver" != "$first_ver" ]; then
          ver_drift="${ver_drift:+$ver_drift, }${n}=${ver}"
        fi
        if [ "$rss" -gt 22528 ] || [ "$fds" -gt 64 ]; then
          bad_nodes="${bad_nodes:+$bad_nodes, }${n}(rss=${rss}kB,fd=${fds})"
        else
          ok_count=$((ok_count + 1))
          [ "$rss" -gt "$max_rss" ] && max_rss="$rss"
          [ "$fds" -gt "$max_fd" ] && max_fd="$fds"
          total_drops=$((total_drops + drops))
        fi
        ;;
      *)
        bad_nodes="${bad_nodes:+$bad_nodes, }${n}(${line:-fail})"
        if ! in_word_list "$n" "$ROUTER_NODES"; then
          sshd_bad="${sshd_bad:+$sshd_bad, }${n}(${line:-fail})"
        fi
        if in_word_list "$n" "$ROUTER_NODES"; then
          case "$line" in
            ""|ssh_fail|no_output)
              router_apk_info="${router_apk_info:+$router_apk_info }${n}=unreachable"
              router_dns_info="${router_dns_info:+$router_dns_info }${n}=unreachable"
              ;;
            *)
              router_apk_info="${router_apk_info:+$router_apk_info }${n}=err:${line}"
              router_dns_info="${router_dns_info:+$router_dns_info }${n}=err:${line}"
              ;;
          esac
        fi
        ;;
    esac
    set -f
  done
  set +f

  if [ "$FLEET_EXPECTED" -eq 0 ]; then
    bad "fleet keelscaled (0)" "no nodes configured"
  elif [ "$ok_count" = "$FLEET_EXPECTED" ] && [ -z "$bad_nodes" ] && [ -z "$ver_drift" ]; then
    ok "fleet keelscaled (${FLEET_EXPECTED})" "${FLEET_EXPECTED}/${FLEET_EXPECTED} ver=${first_ver:-?} max_rss=${max_rss}kB max_fd=${max_fd} udp_drops=${total_drops}"
  elif [ "$ok_count" = "$FLEET_EXPECTED" ] && [ -z "$bad_nodes" ]; then
    bad "fleet keelscaled (${FLEET_EXPECTED})" "${FLEET_EXPECTED}/${FLEET_EXPECTED} version_drift (${first_ver} vs ${ver_drift}) max_rss=${max_rss}kB max_fd=${max_fd}"
  else
    bad "fleet keelscaled (${FLEET_EXPECTED})" "${ok_count}/${FLEET_EXPECTED} bad: ${bad_nodes:-unknown}"
  fi

  if [ "$ROUTER_EXPECTED" -gt 0 ]; then
    if [ "$router_apk_ok" = "$ROUTER_EXPECTED" ]; then
      ok "routers apk (${ROUTER_EXPECTED})" "${ROUTER_EXPECTED}/${ROUTER_EXPECTED} ${router_apk_info}"
    else
      bad "routers apk (${ROUTER_EXPECTED})" "${router_apk_ok}/${ROUTER_EXPECTED} ${router_apk_info:-unknown}"
    fi
    if [ "$router_dns_ok" = "$ROUTER_EXPECTED" ]; then
      ok "routers split-dns (${ROUTER_EXPECTED})" "${ROUTER_EXPECTED}/${ROUTER_EXPECTED} ${router_dns_info}"
    else
      bad "routers split-dns (${ROUTER_EXPECTED})" "${router_dns_ok}/${ROUTER_EXPECTED} ${router_dns_info:-unknown}"
    fi
  fi

  if ! in_word_list "$HS_PRIMARY_HOST" "$FLEET_NODES" && ! in_word_list "$HS_PRIMARY_HOST" "$EXCLUDE_NODES"; then
    sshd_expected=$((sshd_expected + 1))
    hs_sshd_pfx=$(control_root_prefix "$HS_PRIMARY_HOST")
    hs_sshd_auth=$(ssh_n "$HS_PRIMARY_HOST" "${hs_sshd_pfx}sh -eu -c '
      t=\$(/usr/sbin/sshd -T 2>/dev/null || true)
      [ -n \"\$t\" ] || { echo no_sshd_t; exit 0; }
      printf \"%s\n\" \"\$t\" | awk \"
        /^pubkeyauthentication / { pub = \\\$2 }
        /^passwordauthentication / { pw = \\\$2 }
        /^kbdinteractiveauthentication / { kbd = \\\$2 }
        /^permitrootlogin / { pr = \\\$2 }
        END {
          if (pub == \\\"yes\\\" && pw == \\\"no\\\" && kbd == \\\"no\\\" && (pr == \\\"without-password\\\" || pr == \\\"prohibit-password\\\" || pr == \\\"no\\\"))
            print \\\"pubkey_only\\\"
          else
            print \\\"weak_sshd\\\"
        }
      \"
    '" 2>/dev/null || echo "ssh_fail")
    if [ "$hs_sshd_auth" = "pubkey_only" ]; then
      sshd_ok=$((sshd_ok + 1))
    else
      sshd_bad="${sshd_bad:+$sshd_bad, }${HS_PRIMARY_HOST}(${hs_sshd_auth:-fail})"
    fi
  fi
  if [ "$sshd_expected" -gt 0 ]; then
    if [ "$sshd_ok" = "$sshd_expected" ] && [ -z "$sshd_bad" ]; then
      ok "vps sshd auth (${sshd_expected})" "${sshd_ok}/${sshd_expected} pubkey_only pw=no"
    else
      bad "vps sshd auth (${sshd_expected})" "${sshd_ok}/${sshd_expected} bad: ${sshd_bad:-unknown}"
    fi
  fi

  DERP_RELAYS_CFG="${FLEET_DERP_RELAYS:-}"
  if [ -n "$DERP_RELAYS_CFG" ]; then
    cat > "$TMPD/derp-check.sh" <<'EOF'
      PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
      INIT_SYS="$1"
      SERVICE="$2"
      MIN_KEYS="$3"
      REQ_AUTH="$4"
      fail_derp() {
        echo "$1"
        exit 0
      }
      INIT_MNT=$(readlink /proc/1/ns/mnt 2>/dev/null || true)
      for p in $(pidof derper 2>/dev/null || true); do
        if [ -n "$INIT_MNT" ] && [ -L "/proc/$p/ns/mnt" ]; then
          _pmnt=$(readlink "/proc/$p/ns/mnt" 2>/dev/null || true)
          [ -z "$_pmnt" ] || [ "$_pmnt" = "$INIT_MNT" ] || continue
        fi
        awk 'BEGIN{rc=1} /^Uid:/{rc=($2=="0"?0:1); exit} END{exit rc}' "/proc/$p/status" 2>/dev/null && fail_derp "legacy_go_derper"
      done
      case "$INIT_SYS" in
        systemd) systemctl is-active --quiet "$SERVICE" 2>/dev/null || fail_derp "svc_inactive" ;;
        openrc)  rc-service "$SERVICE" status >/dev/null 2>&1 || fail_derp "svc_inactive" ;;
        *)       fail_derp "bad_init:$INIT_SYS" ;;
      esac
      DPID=""
      DCOUNT=0
      for p in $(pidof keel-derper 2>/dev/null || true); do
        if [ -n "$INIT_MNT" ] && [ -L "/proc/$p/ns/mnt" ]; then
          _pmnt=$(readlink "/proc/$p/ns/mnt" 2>/dev/null || true)
          [ -z "$_pmnt" ] || [ "$_pmnt" = "$INIT_MNT" ] || continue
        fi
        awk 'BEGIN{rc=1} /^Uid:/{rc=($2=="0"?0:1); exit} END{exit rc}' "/proc/$p/status" 2>/dev/null || continue
        cmdline=$(tr "\0" " " 2>/dev/null < "/proc/$p/cmdline" || true)
        case "$cmdline" in
          (/usr/local/bin/keel-derper\ *|keel-derper\ *)
            DPID="$p"
            DCOUNT=$((DCOUNT + 1))
            ;;
        esac
      done
      [ "$DCOUNT" -eq 1 ] && [ -n "$DPID" ] || fail_derp "pid_count:$DCOUNT"
      VER_OUT=$(/usr/local/bin/keel-derper --version 2>/dev/null || /usr/local/bin/keel-derper derper --version 2>/dev/null || true)
      VER=$(printf '%s\n' "$VER_OUT" | head -n 1 | awk '{print $NF}')
      [ -n "$VER" ] || VER="unknown"
      RSS=$(awk '/^VmRSS:/ {print $2}' "/proc/$DPID/status" 2>/dev/null || echo 0)
      [ -n "$RSS" ] || RSS=0
      FDS=$(ls -1 "/proc/$DPID/fd" 2>/dev/null | wc -l | tr -d " ")
      [ -n "$FDS" ] || FDS=0
      AK_PATH=$(tr "\0" "\n" 2>/dev/null < "/proc/$DPID/cmdline" | awk '
        want_ak { ak = $0; want_ak = 0; next }
        $0 == "--authorized-keys-file" { want_ak = 1; next }
        /^--authorized-keys-file=/ { ak = substr($0, 24); next }
        END { print ak }
      ')
      AK_COUNT="-"
      if [ "$REQ_AUTH" = "1" ]; then
        [ -n "$AK_PATH" ] || fail_derp "no_auth_keys_flag"
        case "$AK_PATH" in
          /*/*) ;;
          *) fail_derp "bad_auth_keys_path" ;;
        esac
        case "$AK_PATH" in
          */../*|*/..|*/./*|*/.|*//*) fail_derp "bad_auth_keys_path" ;;
        esac
        [ -f "$AK_PATH" ] && [ ! -L "$AK_PATH" ] || fail_derp "missing_auth_keys_file"
        AK_UID=$(stat -c "%u" "$AK_PATH" 2>/dev/null || stat -f "%u" "$AK_PATH" 2>/dev/null || true)
        [ "$AK_UID" = "0" ] || fail_derp "bad_auth_keys_owner"
        MODE_TOK=$(ls -ld "$AK_PATH" 2>/dev/null | awk '{print $1}' || true)
        case "$MODE_TOK" in
          -rw-------|-rw-------.|-rw-------@|-r--------|-r--------.|-r--------@) ;;
          *) fail_derp "bad_auth_keys_mode" ;;
        esac
        AK_DIR=$(dirname "$AK_PATH")
        [ -d "$AK_DIR" ] && [ ! -L "$AK_DIR" ] || fail_derp "bad_auth_keys_dir"
        AK_DUID=$(stat -c "%u" "$AK_DIR" 2>/dev/null || stat -f "%u" "$AK_DIR" 2>/dev/null || true)
        [ "$AK_DUID" = "0" ] || fail_derp "bad_auth_keys_dir_owner"
        DMODE_TOK=$(ls -ld "$AK_DIR" 2>/dev/null | awk '{print $1}' || true)
        case "$DMODE_TOK" in
          ""|?????w*|????????w*|*+*) fail_derp "bad_auth_keys_dir_mode" ;;
          d*) ;;
          *) fail_derp "bad_auth_keys_dir_mode" ;;
        esac
        AK_COUNT=$(LC_ALL=C awk '
          NR == 1 { sub(/^\357\273\277/, "") }
          {
            sub(/\r$/, "")
            sub(/#.*/, "")
            gsub(/^[ \t]+|[ \t]+$/, "")
            if ($0 == "") next
            if ($0 !~ /^nodekey:[0-9a-fA-F]+$/ || length($0) != 72 || tolower($0) == "nodekey:0000000000000000000000000000000000000000000000000000000000000000") {
              bad = 1
              exit
            }
            c++
          }
          END { if (bad) print "INVALID"; else print c + 0 }
        ' "$AK_PATH")
        case "$AK_COUNT" in
          ""|*[!0-9]*) fail_derp "invalid_auth_keys_syntax" ;;
        esac
        [ "$AK_COUNT" -ge "$MIN_KEYS" ] || fail_derp "low_auth_keys:$AK_COUNT"
      fi
      echo "OK $RSS $FDS $VER $AK_COUNT"
EOF
    DERP_REQ_AUTH="${FLEET_DERP_REQUIRE_AUTHKEYS:-1}"
    case "$DERP_REQ_AUTH" in
      0|1) ;;
      *) echo "ERROR: Invalid FLEET_DERP_REQUIRE_AUTHKEYS '$DERP_REQ_AUTH'" >&2; exit 2 ;;
    esac
    case "$FLEET_MIN_NODES_ONLINE" in
      ""|*[!0-9]*) echo "ERROR: Invalid FLEET_MIN_NODES_ONLINE '$FLEET_MIN_NODES_ONLINE'" >&2; exit 2 ;;
    esac
    BG_PIDS=""
    DERP_LIST=""
    DERP_EXPECTED=0
    _dr_idx=0
    set -f
    for _dr_entry in $DERP_RELAYS_CFG; do
      _dr_old_ifs="$IFS"
      IFS=":"
      set -- $_dr_entry
      IFS="$_dr_old_ifs"
      set +f
      _dh="${1:-}"
      _di="${3:-}"
      _dsudo="${4:-0}"
      _dsvc="${5:-}"
      case "$_dh" in
        ""|-*|*[!a-zA-Z0-9._-]*) echo "ERROR: Invalid host in FLEET_DERP_RELAYS: $_dh" >&2; exit 2 ;;
      esac
      case "$_di" in
        systemd|openrc) ;;
        *) echo "ERROR: Invalid init system '$_di' in FLEET_DERP_RELAYS" >&2; exit 2 ;;
      esac
      case "$_dsvc" in
        ""|-*|*[!a-zA-Z0-9._@-]*) echo "ERROR: Invalid service in FLEET_DERP_RELAYS: $_dsvc" >&2; exit 2 ;;
      esac
      if in_word_list "$_dh" "$EXCLUDE_NODES"; then
        set -f
        continue
      fi
      DERP_EXPECTED=$((DERP_EXPECTED + 1))
      _dr_idx=$((_dr_idx + 1))
      DERP_LIST="${DERP_LIST:+$DERP_LIST }${_dr_idx}:${_dh}:${_dsvc}"
      (
        ssh_pid=""
        trap '[ -n "$ssh_pid" ] && kill "$ssh_pid" 2>/dev/null || true; exit 143' HUP TERM
        attempt=0
        while [ "$attempt" -lt 2 ]; do
          : > "$TMPD/derp-${_dr_idx}.out"
          if [ "$_dsudo" = "1" ]; then
            ssh_stdin_exec "$_dh" "sudo -n sh -s '$_di' '$_dsvc' '$FLEET_MIN_NODES_ONLINE' '$DERP_REQ_AUTH'" < "$TMPD/derp-check.sh" > "$TMPD/derp-${_dr_idx}.out" 2>/dev/null &
          else
            ssh_stdin_exec "$_dh" "sh -s '$_di' '$_dsvc' '$FLEET_MIN_NODES_ONLINE' '$DERP_REQ_AUTH'" < "$TMPD/derp-check.sh" > "$TMPD/derp-${_dr_idx}.out" 2>/dev/null &
          fi
          ssh_pid=$!
          wait "$ssh_pid" || true
          ssh_pid=""
          if [ -s "$TMPD/derp-${_dr_idx}.out" ]; then
            break
          fi
          attempt=$((attempt + 1))
          [ "$attempt" -lt 2 ] && sleep 1
        done
        [ -s "$TMPD/derp-${_dr_idx}.out" ] || echo "ssh_fail" > "$TMPD/derp-${_dr_idx}.out"
      ) 2>/dev/null &
      BG_PIDS="${BG_PIDS:+$BG_PIDS }$!"
      set -f
    done
    set +f
    if [ -n "$BG_PIDS" ]; then
      # shellcheck disable=SC2086
      wait $BG_PIDS 2>/dev/null || true
      BG_PIDS=""
    fi

    derp_ok=0
    derp_max_rss=0
    derp_max_fd=0
    derp_ver="$first_ver"
    derp_ver_drift=""
    derp_bad=""
    derp_min_ak=""
    set -f
    for _di_item in $DERP_LIST; do
      _dr_idx="${_di_item%%:*}"
      _rest="${_di_item#*:}"
      _dh="${_rest%%:*}"
      set +f
      line=$(cat "$TMPD/derp-${_dr_idx}.out" 2>/dev/null || echo "no_output")
      case "$line" in
        OK\ *)
          set -f
          set -- $line
          set +f
          d_rss="${2:-0}"; d_fd="${3:-0}"; d_ver="${4:-unknown}"; d_ak="${5:--}"
          case "$d_rss$d_fd" in
            *[!0-9]*|"")
              derp_bad="${derp_bad:+$derp_bad, }${_dh}(bad_stats)"
              set -f
              continue
              ;;
          esac
          if [ -z "$derp_ver" ]; then
            derp_ver="$d_ver"
          elif [ "$d_ver" != "$derp_ver" ]; then
            derp_ver_drift="${derp_ver_drift:+$derp_ver_drift, }${_dh}=${d_ver}"
          fi
          if [ "$d_rss" -gt 22528 ] || [ "$d_fd" -gt 128 ]; then
            derp_bad="${derp_bad:+$derp_bad, }${_dh}(rss=${d_rss}kB,fd=${d_fd})"
          else
            derp_ok=$((derp_ok + 1))
            [ "$d_rss" -gt "$derp_max_rss" ] && derp_max_rss="$d_rss"
            [ "$d_fd" -gt "$derp_max_fd" ] && derp_max_fd="$d_fd"
            case "$d_ak" in
              ""|*[!0-9]*) ;;
              *)
                if [ -z "$derp_min_ak" ] || [ "$d_ak" -lt "$derp_min_ak" ]; then
                  derp_min_ak="$d_ak"
                fi
                ;;
            esac
          fi
          ;;
        *)
          derp_bad="${derp_bad:+$derp_bad, }${_dh}(${line:-fail})"
          ;;
      esac
      set -f
    done
    set +f

    if [ "$DERP_EXPECTED" -eq 0 ]; then
      :
    elif [ "$derp_ok" = "$DERP_EXPECTED" ] && [ -z "$derp_bad" ] && [ -z "$derp_ver_drift" ]; then
      ok "derp keel-derper (${DERP_EXPECTED})" "${DERP_EXPECTED}/${DERP_EXPECTED} ver=${derp_ver:-?} max_rss=${derp_max_rss}kB max_fd=${derp_max_fd} auth_keys=${derp_min_ak:--}"
    elif [ "$derp_ok" = "$DERP_EXPECTED" ] && [ -z "$derp_bad" ]; then
      bad "derp keel-derper (${DERP_EXPECTED})" "${DERP_EXPECTED}/${DERP_EXPECTED} version_drift (${derp_ver} vs ${derp_ver_drift}) max_rss=${derp_max_rss}kB max_fd=${derp_max_fd}"
    else
      bad "derp keel-derper (${DERP_EXPECTED})" "${derp_ok}/${DERP_EXPECTED} bad: ${derp_bad:-unknown}"
    fi
  fi

  if [ "$VERBOSE" = "1" ]; then
    printf '\n%-8s %-7s %-10s %9s %4s %9s %-19s %-10s %s\n' "NODE" "VER" "UPTIME" "RSS_KB" "FD" "UDP_DROPS" "APK" "SPLIT_DNS" "SSHD"
    set -f
    for n in $FLEET_NODES; do
      set +f
      line=$(cat "$TMPD/$n.out" 2>/dev/null || echo "no_output")
      case "$line" in
        OK\ *)
          set -f
          set -- $line
          set +f
          printf '%-8s %-7s %-10s %9s %4s %9s %-19s %-10s %s\n' "$n" "${4:-?}" "${5:--}" "${2:-?}" "${3:-?}" "${6:-?}" "${7:--}" "${9:--}" "${8:--}"
          ;;
        *)
          printf '%-8s %-7s %-10s %9s %4s %9s %-19s %-10s %s\n' "$n" "ERR" "-" "-" "-" "-" "-" "-" "$line"
          ;;
      esac
      set -f
    done
    set +f
    if [ -n "$DERP_RELAYS_CFG" ] && [ "$DERP_EXPECTED" -gt 0 ]; then
      printf '\n%-8s %-15s %-7s %9s %4s %s\n' "DERP" "SERVICE" "VER" "RSS_KB" "FD" "AUTH_KEYS"
      set -f
      for _di_item in $DERP_LIST; do
        _dr_idx="${_di_item%%:*}"
        _rest="${_di_item#*:}"
        _dh="${_rest%%:*}"
        _dsvc="${_rest#*:}"
        set +f
        line=$(cat "$TMPD/derp-${_dr_idx}.out" 2>/dev/null || echo "no_output")
        case "$line" in
          OK\ *)
            set -f
            set -- $line
            set +f
            printf '%-8s %-15s %-7s %9s %4s %s\n' "$_dh" "$_dsvc" "${4:-?}" "${2:-?}" "${3:-?}" "${5:--}"
            ;;
          *)
            printf '%-8s %-15s %-7s %9s %4s %s\n' "$_dh" "$_dsvc" "ERR" "-" "-" "$line"
            ;;
        esac
        set -f
      done
      set +f
    fi
  fi
fi

exit "$FAIL"
