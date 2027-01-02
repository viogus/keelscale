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
MIN_CERT_DAYS="${SMOKE_MIN_CERT_DAYS:-14}"
case "$MIN_CERT_DAYS" in
  ""|0*|*[!0-9]*)
    echo "ERROR: Invalid SMOKE_MIN_CERT_DAYS '$MIN_CERT_DAYS'" >&2
    exit 2
    ;;
esac
if [ "$MIN_CERT_DAYS" -gt 3650 ]; then
  echo "ERROR: SMOKE_MIN_CERT_DAYS '$MIN_CERT_DAYS' exceeds 3650" >&2
  exit 2
fi
REQ_CTRL_METRICS="${SMOKE_REQUIRE_CONTROL_METRICS:-0}"
case "$REQ_CTRL_METRICS" in
  0|1) ;;
  *)
    echo "ERROR: Invalid SMOKE_REQUIRE_CONTROL_METRICS '$REQ_CTRL_METRICS' (expected 0 or 1)" >&2
    exit 2
    ;;
esac
CTRL_METRICS_URL_OVR="${SMOKE_CONTROL_METRICS_URL:-}"
if [ -n "$CTRL_METRICS_URL_OVR" ]; then
  case "$CTRL_METRICS_URL_OVR" in
    http://*|https://*) ;;
    *)
      echo "ERROR: SMOKE_CONTROL_METRICS_URL must start with http:// or https://: '$CTRL_METRICS_URL_OVR'" >&2
      exit 2
      ;;
  esac
  case "$CTRL_METRICS_URL_OVR" in
    *@*|*\?*|*\#*|*..*|*[!A-Za-z0-9.:/_\[\]-]*)
      echo "ERROR: Unsafe characters in SMOKE_CONTROL_METRICS_URL '$CTRL_METRICS_URL_OVR'" >&2
      exit 2
      ;;
  esac
fi
CTRL_METRICS_TOK_OVR="${SMOKE_CONTROL_METRICS_TOKEN_FILE:-}"
if [ -n "$CTRL_METRICS_TOK_OVR" ]; then
  case "$CTRL_METRICS_TOK_OVR" in
    /*/*) ;;
    *)
      echo "ERROR: Invalid SMOKE_CONTROL_METRICS_TOKEN_FILE '$CTRL_METRICS_TOK_OVR'" >&2
      exit 2
      ;;
  esac
  case "$CTRL_METRICS_TOK_OVR" in
    */../*|*/..|*/./*|*/.|*//*|*[!A-Za-z0-9._/-]*)
      echo "ERROR: Unsafe SMOKE_CONTROL_METRICS_TOKEN_FILE '$CTRL_METRICS_TOK_OVR'" >&2
      exit 2
      ;;
  esac
fi
CTRL_METRICS_CA_OVR="${SMOKE_CONTROL_METRICS_CA_CERT:-}"
if [ -n "$CTRL_METRICS_CA_OVR" ]; then
  case "$CTRL_METRICS_CA_OVR" in
    /*/*) ;;
    *)
      echo "ERROR: Invalid SMOKE_CONTROL_METRICS_CA_CERT '$CTRL_METRICS_CA_OVR'" >&2
      exit 2
      ;;
  esac
  case "$CTRL_METRICS_CA_OVR" in
    */../*|*/..|*/./*|*/.|*//*|*[!A-Za-z0-9._/-]*)
      echo "ERROR: Unsafe SMOKE_CONTROL_METRICS_CA_CERT '$CTRL_METRICS_CA_OVR'" >&2
      exit 2
      ;;
  esac
fi

REQ_DERP_METRICS="${SMOKE_REQUIRE_DERP_METRICS:-0}"
case "$REQ_DERP_METRICS" in
  0|1) ;;
  *)
    echo "ERROR: Invalid SMOKE_REQUIRE_DERP_METRICS '$REQ_DERP_METRICS' (expected 0 or 1)" >&2
    exit 2
    ;;
esac
DERP_METRICS_PORT_OVR="${SMOKE_DERP_METRICS_PORT:-}"
if [ -n "$DERP_METRICS_PORT_OVR" ]; then
  case "$DERP_METRICS_PORT_OVR" in
    0*|*[!0-9]*)
      echo "ERROR: Invalid SMOKE_DERP_METRICS_PORT '$DERP_METRICS_PORT_OVR'" >&2
      exit 2
      ;;
  esac
  [ "${#DERP_METRICS_PORT_OVR}" -le 5 ] && [ "$DERP_METRICS_PORT_OVR" -ge 1 ] && [ "$DERP_METRICS_PORT_OVR" -le 65535 ] || {
    echo "ERROR: Out-of-range SMOKE_DERP_METRICS_PORT '$DERP_METRICS_PORT_OVR'" >&2
    exit 2
  }
fi
DERP_METRICS_TOK_OVR="${SMOKE_DERP_METRICS_TOKEN_FILE:-}"
if [ -n "$DERP_METRICS_TOK_OVR" ]; then
  case "$DERP_METRICS_TOK_OVR" in
    /*/*) ;;
    *)
      echo "ERROR: Invalid SMOKE_DERP_METRICS_TOKEN_FILE '$DERP_METRICS_TOK_OVR'" >&2
      exit 2
      ;;
  esac
  case "$DERP_METRICS_TOK_OVR" in
    */../*|*/..|*/./*|*/.|*//*|*[!A-Za-z0-9._/-]*)
      echo "ERROR: Unsafe SMOKE_DERP_METRICS_TOKEN_FILE '$DERP_METRICS_TOK_OVR'" >&2
      exit 2
      ;;
  esac
fi
DERP_METRICS_CA_OVR="${SMOKE_DERP_METRICS_CA_CERT:-}"
if [ -n "$DERP_METRICS_CA_OVR" ]; then
  case "$DERP_METRICS_CA_OVR" in
    /*/*) ;;
    *)
      echo "ERROR: Invalid SMOKE_DERP_METRICS_CA_CERT '$DERP_METRICS_CA_OVR'" >&2
      exit 2
      ;;
  esac
  case "$DERP_METRICS_CA_OVR" in
    */../*|*/..|*/./*|*/.|*//*|*[!A-Za-z0-9._/-]*)
      echo "ERROR: Unsafe SMOKE_DERP_METRICS_CA_CERT '$DERP_METRICS_CA_OVR'" >&2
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
ssh_stdin_script() {
  # $1 = host, $2 = root prefix ("sudo -n " or ""), $3 = sh script, $4.. = single-quote-safe positional args
  # Streams $3 over stdin with an atomic EOF sentinel trailer and redirects child fd 0 to /dev/null
  # so SSH exec strings stay <300B (well below OpenWrt Dropbear's 9000B MAX_CMD_LEN).
  _sss_host="$1"; _sss_pfx="$2"; _sss_cmd="$3"; shift 3
  case "$_sss_pfx" in
    ""|"sudo -n ") ;;
    *) echo "ERROR: invalid root prefix in ssh_stdin_script: '$_sss_pfx'" >&2; return 1 ;;
  esac
  _sss_eof="#__KEEL_SMOKE_EOF_$$__"
  case "$_sss_cmd" in
    *"$_sss_eof"*) echo "ERROR: internal smoke script contains reserved EOF sentinel" >&2; return 1 ;;
  esac
  _sss_args=""
  for _sss_a in "$@"; do
    case "$_sss_a" in *"'"*) echo "ERROR: unsafe single quote in ssh_stdin_script arg" >&2; return 1 ;; esac
    _sss_args="${_sss_args} '$_sss_a'"
  done
  _sss_runner="_ks_s=\$(cat) && exec </dev/null && case \"\$_ks_s\" in *\"
${_sss_eof}\") eval \"unset _ks_s
\$_ks_s\" ;; *) exit 255 ;; esac"
  _sss_spec=$(ssh_spec_for "$_sss_host")
  validate_ssh_target "$_sss_spec"
  set -f
  # shellcheck disable=SC2086
  set -- $SSH_BASE $_sss_spec "${_sss_pfx}sh -eu -c '$_sss_runner' _${_sss_args}"
  set +f
  (trap - PIPE; printf '%s\n%s\n' "$_sss_cmd" "$_sss_eof") | ssh "$@"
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
  _rkc_script="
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
  "
  ssh_stdin_script "$_rkc_host" "$_rkc_pfx" "$_rkc_script" "$_rkc_mode" 2>/dev/null
}

run_remote_kc_metrics_scrape() {
  # $1 = host
  _rms_host="$1"
  _rms_pfx=$(control_root_prefix "$_rms_host")
  _rms_rsnip=$(smoke_ctrl_root_snippet)
  _rms_script="
    $_rms_rsnip
    if [ -z \"\$R\" ]; then
      PATH=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\"
      export PATH
    fi
    URL_OVR=\"\$1\"
    TOK_OVR=\"\$2\"
    CA_OVR=\"\$3\"
    CTRL_DOM=\"\$4\"
    _my_uid=\$(id -u)
    _tab=\$(printf \"\\t\")
    _cr=\$(printf \"\\r\")
    _sq=\$(printf \"\\\\047\")
    emit_err() {
      printf \"DECLARED=1 INSEC=0\\n__ERR__:%s\\n\" \"\$1\"
      exit 0
    }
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
      _pdir=\$(dirname \"\$_pf\")
      check_real_dir_and_ancestors \"\$_pdir\" || return 1
      _fm=\$(ls -ld \"\$_pf\" 2>/dev/null | awk \"{print \\\$1}\" || true)
      case \"\$_fm\" in -[r-][w-][x-]------|-[r-][w-][x-]------.|-[r-][w-][x-]------@) return 0 ;; *) return 1 ;; esac
    }
    check_trusted_ro_file() {
      _tf=\"\$1\"
      case \"\$_tf\" in /*/*) ;; *) return 1 ;; esac
      case \"\$_tf\" in */../*|*/..|*/./*|*/.|*//*|*[!A-Za-z0-9._@/-]*) return 1 ;; esac
      [ -f \"\$_tf\" ] && [ ! -L \"\$_tf\" ] && [ -r \"\$_tf\" ] || return 1
      _fuid=\$(file_uid \"\$_tf\")
      { [ \"\$_fuid\" = \"0\" ] || [ \"\$_fuid\" = \"\$_my_uid\" ]; } || return 1
      _pdir=\$(dirname \"\$_tf\")
      check_real_dir_and_ancestors \"\$_pdir\" || return 1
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

    CFG_PARSED=\"\"
    set --
    for _cd in \"\$R/etc/conf.d\" \"\$R/etc/rc.conf.d\" \"\$R/usr/local/etc/rc.conf.d\"; do
      [ ! -L \"\$_cd\" ] || emit_err \"symlink_config_dir\"
    done
    for _cf in \"\$R/etc/conf.d/keel-control\" \"\$R/etc/rc.conf\" \"\$R/etc/rc.conf.local\"; do
      [ ! -L \"\$_cf\" ] || emit_err \"symlink_config\"
      if [ -e \"\$_cf\" ]; then
        check_trusted_ro_file \"\$_cf\" || emit_err \"untrusted_service_config\"
        set -- \"\$@\" \"shell:\$_cf\"
      fi
    done
    for _rcp in \"\$R/etc/rc.conf.d/keel_control\" \"\$R/usr/local/etc/rc.conf.d/keel_control\"; do
      [ ! -L \"\$_rcp\" ] || emit_err \"symlink_config\"
      if [ -d \"\$_rcp\" ]; then
        check_real_dir_and_ancestors \"\$_rcp\" || emit_err \"untrusted_service_config\"
        for _rcsub in \"\$_rcp\"/*; do
          [ -e \"\$_rcsub\" ] || [ -L \"\$_rcsub\" ] || continue
          [ ! -L \"\$_rcsub\" ] || emit_err \"symlink_config\"
          check_trusted_ro_file \"\$_rcsub\" || emit_err \"untrusted_service_config\"
          set -- \"\$@\" \"shell:\$_rcsub\"
        done
      elif [ -e \"\$_rcp\" ]; then
        check_trusted_ro_file \"\$_rcp\" || emit_err \"untrusted_service_config\"
        set -- \"\$@\" \"shell:\$_rcp\"
      fi
    done

    _unit_masked=0
    for _ud in \"\$R/etc/systemd/system\" \"\$R/run/systemd/system\" \"\$R/usr/lib/systemd/system\" \"\$R/lib/systemd/system\"; do
      [ ! -L \"\$_ud\" ] || emit_err \"symlink_unit_dir\"
      _bu=\"\$_ud/keel-control.service\"
      if [ -L \"\$_bu\" ]; then
        _rl=\$(readlink \"\$_bu\" 2>/dev/null || true)
        if [ \"\$_rl\" = \"/dev/null\" ]; then
          _unit_masked=1
          break
        fi
        emit_err \"symlink_unit\"
      elif [ -e \"\$_bu\" ]; then
        check_trusted_ro_file \"\$_bu\" || emit_err \"untrusted_service_unit\"
        set -- \"\$@\" \"unit:\$_bu\"
        break
      fi
    done
    if [ \"\$_unit_masked\" = \"0\" ]; then
      _seen_ddirs=\"|\"
      _seen_dbases=\"|\"
      _drop_specs=\"\"
      for _ud in \"\$R/etc/systemd/system\" \"\$R/run/systemd/system\" \"\$R/usr/lib/systemd/system\" \"\$R/lib/systemd/system\"; do
        _dd=\"\$_ud/keel-control.service.d\"
        [ ! -L \"\$_dd\" ] || emit_err \"symlink_unit_dir\"
        [ -d \"\$_dd\" ] || continue
        check_real_dir_and_ancestors \"\$_dd\" || emit_err \"untrusted_service_unit\"
        _pdd=\$(cd \"\$_dd\" 2>/dev/null && pwd -P || true)
        [ -n \"\$_pdd\" ] || emit_err \"untrusted_service_unit\"
        case \"\$_seen_ddirs\" in *\"|\$_pdd|\"*) continue ;; esac
        _seen_ddirs=\"\${_seen_ddirs}\${_pdd}|\"
        for _df in \"\$_dd\"/*.conf; do
          [ -e \"\$_df\" ] || [ -L \"\$_df\" ] || continue
          _dbn=\$(basename \"\$_df\")
          case \"\$_seen_dbases\" in *\"|\$_dbn|\"*) continue ;; esac
          _seen_dbases=\"\${_seen_dbases}\${_dbn}|\"
          if [ -L \"\$_df\" ]; then
            _rl=\$(readlink \"\$_df\" 2>/dev/null || true)
            if [ \"\$_rl\" = \"/dev/null\" ]; then continue; fi
            emit_err \"symlink_unit\"
          fi
          check_trusted_ro_file \"\$_df\" || emit_err \"untrusted_service_unit\"
          _drop_specs=\"\${_drop_specs}\${_drop_specs:+
}\${_dbn}:\${_df}\"
        done
      done
      if [ -n \"\$_drop_specs\" ]; then
        _sorted_drops=\$(printf \"%s\\n\" \"\$_drop_specs\" | LC_ALL=C sort)
        _oifs=\"\$IFS\"
        IFS=\$(printf \"\\n.\"); IFS=\"\${IFS%.}\"
        for _dsp in \$_sorted_drops; do
          IFS=\"\$_oifs\"
          set -- \"\$@\" \"unit:\${_dsp#*:}\"
        done
        IFS=\"\$_oifs\"
      fi
    fi

    if [ \"\$#\" -gt 0 ]; then
      CFG_PARSED=\$(awk -v sq=\"\$_sq\" \"
        function is_ws(c) { return (c == \\\" \\\" || c == tab || c == cr || c == lf) }
        function trim_s(s,   a, b) {
          a = 1; b = length(s)
          while (a <= b && is_ws(substr(s, a, 1))) a++
          while (b >= a && is_ws(substr(s, b, 1))) b--
          return (a > b) ? \\\"\\\" : substr(s, a, b - a + 1)
        }
        function unquote(s,   c1) {
          s = trim_s(s)
          c1 = substr(s, 1, 1)
          if ((c1 == dq || c1 == sq) && substr(s, length(s), 1) == c1 && length(s) >= 2) {
            s = substr(s, 2, length(s) - 2)
          }
          return s
        }
        function has_unit_cont(s,   k, nbs) {
          s = trim_s(s)
          k = length(s); nbs = 0
          while (k >= 1 && substr(s, k, 1) == bs) { nbs++; k-- }
          return (nbs % 2 == 1)
        }
        function strip_last_bs(s,   p) {
          p = length(s)
          while (p >= 1 && is_ws(substr(s, p, 1))) p--
          if (p >= 1 && substr(s, p, 1) == bs) return substr(s, 1, p - 1) \\\" \\\"
          return s
        }
        function set_listen(v,   lv) {
          v = unquote(v)
          lv = tolower(v)
          if (lv == \\\"\\\" || lv == \\\"none\\\" || lv == \\\"off\\\") listen = \\\"\\\"
          else listen = v
        }
        function scan_cli_tokens(str,   n, i, a, t, bv) {
          n = split(str, a, /[[:space:]]+/)
          for (i = 1; i <= n; i++) {
            if (a[i] == \\\"\\\") continue
            t = unquote(a[i])
            if (t == \\\"--metrics-listen\\\") {
              if (i < n) set_listen(a[++i]); else bad_syntax = 1
            } else if (index(t, \\\"--metrics-listen=\\\") == 1) {
              set_listen(substr(t, 18))
            } else if (t == \\\"--metrics-token-file\\\") {
              if (i < n) tok = unquote(a[++i]); else bad_syntax = 1
            } else if (index(t, \\\"--metrics-token-file=\\\") == 1) {
              tok = unquote(substr(t, 22))
            } else if (t == \\\"--allow-insecure-http\\\") {
              insec = 1
            } else if (index(t, \\\"--allow-insecure-http=\\\") == 1) {
              bv = tolower(unquote(substr(t, 23)))
              if (bv == \\\"true\\\" || bv == \\\"1\\\") insec = 1
              else if (bv == \\\"false\\\" || bv == \\\"0\\\") insec = 0
              else bad_syntax = 1
            }
          }
        }
        function process_unit_line(full,   ts, inner, rhs) {
          ts = trim_s(full)
          if (substr(ts, 1, 1) == lb && substr(ts, length(ts), 1) == rb) {
            inner = substr(ts, 2, length(ts) - 2)
            if (index(inner, rb) == 0) {
              in_service = (inner == \\\"Service\\\")
              return
            }
          }
          if (in_service && ts ~ /^ExecStart[[:space:]]*=/) {
            rhs = ts
            sub(/^ExecStart[[:space:]]*=[[:space:]]*/, \\\"\\\", rhs)
            if (rhs == \\\"\\\") {
              listen = \\\"\\\"; tok = \\\"\\\"; insec = 0
            } else {
              scan_cli_tokens(rhs)
            }
          }
        }
        function is_kc_shell_var(s) {
          return (s ~ /^[[:space:]]*(export[[:space:]]+)?keel_control_(metrics_listen|metrics_token_file|extra_args|flags)=/)
        }
        function process_shell_stmt(full,   rhs) {
          if (full ~ /^[[:space:]]*(export[[:space:]]+)?keel_control_metrics_listen=/) {
            rhs = full; sub(/^[[:space:]]*(export[[:space:]]+)?keel_control_metrics_listen=/, \\\"\\\", rhs)
            set_listen(rhs)
          } else if (full ~ /^[[:space:]]*(export[[:space:]]+)?keel_control_metrics_token_file=/) {
            rhs = full; sub(/^[[:space:]]*(export[[:space:]]+)?keel_control_metrics_token_file=/, \\\"\\\", rhs)
            tok = unquote(rhs)
          } else if (full ~ /^[[:space:]]*(export[[:space:]]+)?(keel_control_extra_args|keel_control_flags)=/) {
            rhs = full; sub(/^[[:space:]]*(export[[:space:]]+)?(keel_control_extra_args|keel_control_flags)=/, \\\"\\\", rhs)
            scan_cli_tokens(unquote(rhs))
          }
        }
        function feed_shell_line(line,   i, n, ch, prev, ts) {
          if (sh_q == \\\"\\\" && sh_buf == \\\"\\\") {
            ts = trim_s(line)
            if (ts == \\\"\\\" || substr(ts, 1, 1) == \\\"#\\\") return
          }
          n = length(line); prev = \\\"\\\"
          for (i = 1; i <= n; i++) {
            ch = substr(line, i, 1)
            if (sh_q == \\\"\\\") {
              if (ch == dq || ch == sq) {
                sh_q = ch
                sh_buf = sh_buf ch
                prev = ch
              } else if (ch == \\\"#\\\" && (i == 1 || prev == \\\" \\\" || prev == tab)) {
                break
              } else if (ch == bs && i == n) {
                return
              } else if (ch == bs && i < n) {
                i++
                sh_buf = sh_buf substr(line, i, 1)
                prev = \\\"\\\"
              } else {
                sh_buf = sh_buf ch
                prev = ch
              }
            } else if (sh_q == dq) {
              if (sh_esc) {
                sh_buf = sh_buf ch
                sh_esc = 0
              } else if (ch == bs && i == n) {
                return
              } else if (ch == bs) {
                sh_buf = sh_buf ch
                sh_esc = 1
              } else if (ch == dq) {
                sh_buf = sh_buf ch
                sh_q = \\\"\\\"
              } else {
                sh_buf = sh_buf ch
              }
            } else {
              if (ch == sq) {
                sh_buf = sh_buf ch
                sh_q = \\\"\\\"
              } else {
                sh_buf = sh_buf ch
              }
            }
          }
          if (sh_q != \\\"\\\") {
            sh_buf = sh_buf \\\" \\\"
          } else {
            process_shell_stmt(sh_buf)
            sh_buf = \\\"\\\"
          }
        }
        BEGIN {
          dq = sprintf(\\\"%c\\\", 34); bs = sprintf(\\\"%c\\\", 92)
          tab = sprintf(\\\"%c\\\", 9); lf = sprintf(\\\"%c\\\", 10); cr = sprintf(\\\"%c\\\", 13)
          lb = sprintf(\\\"%c\\\", 91); rb = sprintf(\\\"%c\\\", 93)
          listen = \\\"\\\"; tok = \\\"\\\"; insec = 0; bad_syntax = 0
          for (fi = 1; fi < ARGC; fi++) {
            spec = ARGV[fi]
            sep = index(spec, \\\":\\\")
            mode = substr(spec, 1, sep - 1)
            path = substr(spec, sep + 1)
            cont = \\\"\\\"
            in_service = 0
            sh_buf = \\\"\\\"; sh_q = \\\"\\\"; sh_esc = 0
            while ((rc = (getline line < path)) > 0) {
              if (length(line) >= 1 && substr(line, length(line), 1) == cr) {
                line = substr(line, 1, length(line) - 1)
              }
              if (mode == \\\"unit\\\") {
                ut = trim_s(line)
                if (substr(ut, 1, 1) == \\\"#\\\" || substr(ut, 1, 1) == \\\";\\\") continue
                if (has_unit_cont(line)) {
                  cont = cont strip_last_bs(line)
                  continue
                }
                full = cont line
                cont = \\\"\\\"
                process_unit_line(full)
              } else {
                feed_shell_line(line)
              }
            }
            if (rc < 0) {
              printf \\\"ERR:config_read_error\\\\n\\\"
              exit 0
            }
            if (mode == \\\"unit\\\" && cont != \\\"\\\") {
              process_unit_line(cont)
              cont = \\\"\\\"
            }
            if (mode != \\\"unit\\\" && sh_buf != \\\"\\\") {
              if (sh_q != \\\"\\\" && is_kc_shell_var(sh_buf)) bad_syntax = 1
              else if (sh_q == \\\"\\\") process_shell_stmt(sh_buf)
              sh_buf = \\\"\\\"; sh_q = \\\"\\\"; sh_esc = 0
            }
            close(path)
          }
          if (bad_syntax) {
            printf \\\"ERR:bad_config_syntax\\\\n\\\"
            exit 0
          }
          printf \\\"OK\\\\n%s\\\\n%s\\\\n%d\\\\n\\\", listen, tok, insec
          exit 0
        }
      \" \"\$@\")
      _cfg_st=\$(printf \"%s\\n\" \"\$CFG_PARSED\" | sed -n \"1p\")
      case \"\$_cfg_st\" in
        OK) ;;
        ERR:*) emit_err \"\${_cfg_st#ERR:}\" ;;
        *) emit_err \"config_parse_failed\" ;;
      esac
      CFG_LISTEN=\$(printf \"%s\\n\" \"\$CFG_PARSED\" | sed -n \"2p\")
      CFG_TOK=\$(printf \"%s\\n\" \"\$CFG_PARSED\" | sed -n \"3p\")
      CFG_INSEC=\$(printf \"%s\\n\" \"\$CFG_PARSED\" | sed -n \"4p\")
    else
      CFG_LISTEN=\"\"
      CFG_TOK=\"\"
      CFG_INSEC=0
    fi
    [ -n \"\$CFG_INSEC\" ] || CFG_INSEC=0

    # Live host-namespace root keel-control process argv fallback (handles systemd Environment=/EnvironmentFile= or custom unit paths).
    _proc_root=\"/proc\"
    [ -n \"\$R\" ] && _proc_root=\"\$R/proc\"
    if { [ -z \"\$R\" ] || [ \"\${KEEL_SMOKE_TEST_PROC:-0}\" = \"1\" ]; } && [ -d \"\$_proc_root\" ]; then
      _p1_pidns=\"\"; _p1_netns=\"\"
      [ -L \"\$_proc_root/1/ns/pid\" ] && _p1_pidns=\$(readlink \"\$_proc_root/1/ns/pid\" 2>/dev/null || true)
      [ -L \"\$_proc_root/1/ns/net\" ] && _p1_netns=\$(readlink \"\$_proc_root/1/ns/net\" 2>/dev/null || true)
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
        _pargs=\$(LC_ALL=C tr \"\\000\" \"\\n\" < \"\$_pdir/cmdline\" 2>/dev/null || true)
        [ -n \"\$_pargs\" ] || continue
        _p0=\$(printf \"%s\\n\" \"\$_pargs\" | sed -n \"1p\")
        case \"\$_p0\" in keel-control|*/keel-control) ;; *) continue ;; esac
        _p1=\$(printf \"%s\\n\" \"\$_pargs\" | sed -n \"2p\")
        case \"\$_p1\" in
          serve) _start_idx=3 ;;
          --help|-h|--version|-V) continue ;;
          --*) _start_idx=2 ;;
          *) continue ;;
        esac
        _live_parsed=\$(printf \"%s\\n\" \"\$_pargs\" | awk -v si=\"\$_start_idx\" -v init_l=\"\$CFG_LISTEN\" -v init_t=\"\$CFG_TOK\" -v init_i=\"\$CFG_INSEC\" \"
          function set_l(v, lv) { lv = tolower(v); if (lv == \\\"\\\" || lv == \\\"none\\\" || lv == \\\"off\\\") l = \\\"\\\"; else l = v }
          BEGIN { l = init_l; t = init_t; ins = init_i + 0 }
          { a[++n] = \\\$0 }
          END {
            for (i = si + 0; i <= n; i++) {
              v = a[i]
              if (v == \\\"--metrics-listen\\\" && i < n) set_l(a[++i])
              else if (index(v, \\\"--metrics-listen=\\\") == 1) set_l(substr(v, 18))
              else if (v == \\\"--metrics-token-file\\\" && i < n) t = a[++i]
              else if (index(v, \\\"--metrics-token-file=\\\") == 1) t = substr(v, 22)
              else if (v == \\\"--allow-insecure-http\\\") ins = 1
              else if (index(v, \\\"--allow-insecure-http=\\\") == 1) {
                bv = tolower(substr(v, 23))
                if (bv == \\\"true\\\" || bv == \\\"1\\\") ins = 1
                else if (bv == \\\"false\\\" || bv == \\\"0\\\") ins = 0
              }
            }
            printf \\\"%s\\\\n%s\\\\n%d\\\\n\\\", l, t, ins
          }
        \")
        CFG_LISTEN=\$(printf \"%s\\n\" \"\$_live_parsed\" | sed -n \"1p\")
        CFG_TOK=\$(printf \"%s\\n\" \"\$_live_parsed\" | sed -n \"2p\")
        CFG_INSEC=\$(printf \"%s\\n\" \"\$_live_parsed\" | sed -n \"3p\")
        [ -n \"\$CFG_INSEC\" ] || CFG_INSEC=0
        break
      done
    fi

    DECLARED=0
    RESOLVE_OPT=\"\"
    _url_is_loop=1
    if [ -n \"\$URL_OVR\" ] || [ -n \"\$CFG_LISTEN\" ]; then
      DECLARED=1
      _chk_loc=0
      _if_dump=\"\"
      if [ -z \"\$URL_OVR\" ] && { [ -z \"\$R\" ] || [ \"\${KEEL_SMOKE_CHECK_LOCAL_IP:-0}\" = \"1\" ]; }; then
        _chk_loc=1
        case \"\$CFG_LISTEN\" in
          127.*|0.0.0.0:*|\"[::1]:\"*|\"[::]:\"*) ;;
          *)
            if command -v ip >/dev/null 2>&1; then
              _if_dump=\$(ip -o addr show 2>/dev/null || true)
            fi
            if [ -z \"\$_if_dump\" ] && command -v ifconfig >/dev/null 2>&1; then
              _if_dump=\$(ifconfig -a 2>/dev/null || true)
            fi
            ;;
        esac
      fi
      _addr_info=\$(printf \"%s\\n\" \"\$_if_dump\" | awk -v u=\"\$URL_OVR\" -v raw=\"\$CFG_LISTEN\" -v chk_loc=\"\$_chk_loc\" \"
        function hex_val(s,   i, c, p, v) {
          v = 0; s = tolower(s)
          for (i = 1; i <= length(s); i++) {
            c = substr(s, i, 1)
            p = index(\\\"0123456789abcdef\\\", c)
            if (p == 0) return -1
            v = v * 16 + (p - 1)
          }
          return v
        }
        function parse_ipv4(ip, oct,   n, k) {
          n = split(ip, oct, \\\".\\\")
          if (n != 4) return 0
          for (k = 1; k <= 4; k++) {
            if (oct[k] !~ /^(0|[1-9][0-9]*)\\\$/ || length(oct[k]) > 3) return 0
            oct[k] = oct[k] + 0
            if (oct[k] > 255) return 0
          }
          return 1
        }
        function parse_ipv6(ip, seg,    tmp, dc, lpart, rpart, nl, nr, la, ra, i, k, z, n, ga, o4, tail, ppos) {
          if (ip == \\\"\\\" || index(ip, \\\":::\\\") > 0) return 0
          if (substr(ip, 1, 1) == \\\":\\\" && substr(ip, 1, 2) != \\\"::\\\") return 0
          if (substr(ip, length(ip), 1) == \\\":\\\" && substr(ip, length(ip) - 1, 2) != \\\"::\\\") return 0
          tmp = ip; dc = 0
          while ((ppos = index(tmp, \\\"::\\\")) > 0) {
            dc++
            tmp = substr(tmp, ppos + 2)
          }
          if (dc > 1) return 0
          if (index(ip, \\\".\\\") > 0) {
            n = split(ip, ga, \\\":\\\")
            tail = ga[n]
            if (!parse_ipv4(tail, o4)) return 0
            ip = substr(ip, 1, length(ip) - length(tail)) sprintf(\\\"%x:%x\\\", o4[1] * 256 + o4[2], o4[3] * 256 + o4[4])
          }
          if ((ppos = index(ip, \\\"::\\\")) > 0) {
            lpart = substr(ip, 1, ppos - 1)
            rpart = substr(ip, ppos + 2)
            nl = (lpart == \\\"\\\") ? 0 : split(lpart, la, \\\":\\\")
            nr = (rpart == \\\"\\\") ? 0 : split(rpart, ra, \\\":\\\")
            if (nl + nr > 7) return 0
            k = 0
            for (i = 1; i <= nl; i++) {
              if (la[i] !~ /^[0-9a-fA-F]+\\\$/ || length(la[i]) > 4) return 0
              seg[++k] = hex_val(la[i])
            }
            z = 8 - nl - nr
            for (i = 1; i <= z; i++) seg[++k] = 0
            for (i = 1; i <= nr; i++) {
              if (ra[i] !~ /^[0-9a-fA-F]+\\\$/ || length(ra[i]) > 4) return 0
              seg[++k] = hex_val(ra[i])
            }
          } else {
            n = split(ip, ga, \\\":\\\")
            if (n != 8) return 0
            for (i = 1; i <= 8; i++) {
              if (ga[i] !~ /^[0-9a-fA-F]+\\\$/ || length(ga[i]) > 4) return 0
              seg[i] = hex_val(ga[i])
            }
          }
          return 1
        }
        function norm_v6_key(seg) {
          return sprintf(\\\"v6:%04x:%04x:%04x:%04x:%04x:%04x:%04x:%04x\\\", seg[1], seg[2], seg[3], seg[4], seg[5], seg[6], seg[7], seg[8])
        }
        function norm_v4_key(oct) {
          return sprintf(\\\"v4:%d.%d.%d.%d\\\", oct[1], oct[2], oct[3], oct[4])
        }
        function is_v4_mapped(seg) {
          return (seg[1]==0 && seg[2]==0 && seg[3]==0 && seg[4]==0 && seg[5]==0 && seg[6]==65535)
        }
        function mapped_v4_key(seg) {
          return sprintf(\\\"v4:%d.%d.%d.%d\\\", int(seg[7] / 256), seg[7] % 256, int(seg[8] / 256), seg[8] % 256)
        }
        {
          if (chk_loc + 0 == 1) {
            for (i = 1; i <= NF; i++) {
              kw = \\\$i
              if (kw != \\\"inet\\\" && kw != \\\"inet6\\\") continue
              if (i > 1) {
                prev_kw = tolower(\\\$(i - 1))
                if (prev_kw == \\\"peer\\\" || prev_kw == \\\"-->\\\" || prev_kw == \\\"destination\\\" || prev_kw == \\\"brd\\\" || prev_kw == \\\"broadcast\\\" || prev_kw == \\\"bcast:\\\" || prev_kw == \\\"netmask\\\") continue
              }
              if (i >= NF) continue
              tok = \\\$(i + 1)
              if (tolower(tok) == \\\"addr:\\\" && i + 2 <= NF) {
                tok = \\\$(i + 2)
                i += 2
              } else {
                i += 1
              }
              sub(/^[aA][dD][dD][rR]:/, \\\"\\\", tok)
              sub(/\\/.*\\\$/, \\\"\\\", tok)
              sub(/%.*\\\$/, \\\"\\\", tok)
              if (tok == \\\"\\\") continue
              if (kw == \\\"inet6\\\") {
                if (parse_ipv6(tok, lseg)) {
                  v6_zero = (lseg[1]==0 && lseg[2]==0 && lseg[3]==0 && lseg[4]==0 && lseg[5]==0 && lseg[6]==0 && lseg[7]==0 && lseg[8]==0)
                  v4m_zero = (is_v4_mapped(lseg) && lseg[7]==0 && lseg[8]==0)
                  if (!v6_zero && !v4m_zero) {
                    local_ips[norm_v6_key(lseg)] = 1
                    if (is_v4_mapped(lseg)) local_ips[mapped_v4_key(lseg)] = 1
                  }
                }
              } else if (kw == \\\"inet\\\") {
                if (parse_ipv4(tok, loct) && !(loct[1]==0 && loct[2]==0 && loct[3]==0 && loct[4]==0)) {
                  local_ips[norm_v4_key(loct)] = 1
                }
              }
            }
          }
        }
        END {
          lb = sprintf(\\\"%c\\\", 91); rb = sprintf(\\\"%c\\\", 93)
          if (u != \\\"\\\") {
            ul = 0
            if (index(u, \\\"http://\\\") == 1) {
              rest = substr(u, 8)
              sl = index(rest, \\\"/\\\")
              auth = (sl > 0) ? substr(rest, 1, sl - 1) : rest
              if (auth != \\\"\\\") {
                if (substr(auth, 1, 1) == lb) {
                  rpos = index(auth, rb)
                  if (rpos > 2) {
                    tail = substr(auth, rpos + 1)
                    if (tail == \\\"\\\" || (tail ~ /^:[1-9][0-9]*\\\$/ && length(tail) <= 6 && (substr(tail, 2) + 0) <= 65535)) {
                      h6 = substr(auth, 2, rpos - 2)
                      if (parse_ipv6(h6, seg) && seg[1]==0 && seg[2]==0 && seg[3]==0 && seg[4]==0 && seg[5]==0 && seg[6]==0 && seg[7]==0 && seg[8]==1) ul = 1
                    }
                  }
                } else {
                  cpos = index(auth, \\\":\\\")
                  valid_p = 1
                  if (cpos > 0) {
                    ps = substr(auth, cpos + 1)
                    if (ps !~ /^[1-9][0-9]*\\\$/ || length(ps) > 5 || (ps + 0) > 65535) valid_p = 0
                    host = substr(auth, 1, cpos - 1)
                  } else {
                    host = auth
                  }
                  if (valid_p) {
                    if (tolower(host) == \\\"localhost\\\") ul = 1
                    else if (parse_ipv4(host, oct) && oct[1] == 127) ul = 1
                  }
                }
              }
            }
            printf \\\"OK\\\\noverride\\\\n\\\\n0\\\\n%d\\\\n\\\", ul
            exit 0
          }
          allowed = \\\"0123456789abcdefABCDEF.:\\\" lb rb
          if (raw == \\\"\\\") { print \\\"ERR:unsafe_metrics_listen\\\"; exit 0 }
          for (ci = 1; ci <= length(raw); ci++) {
            if (index(allowed, substr(raw, ci, 1)) == 0) {
              print \\\"ERR:unsafe_metrics_listen\\\"; exit 0
            }
          }
          if (substr(raw, 1, 1) == lb) {
            rpos = index(raw, rb)
            if (rpos <= 2 || substr(raw, rpos + 1, 1) != \\\":\\\") { print \\\"ERR:malformed_metrics_listen\\\"; exit 0 }
            ip = substr(raw, 2, rpos - 2)
            port_s = substr(raw, rpos + 2)
            if (index(ip, lb) > 0 || index(port_s, lb) > 0 || index(port_s, rb) > 0) {
              print \\\"ERR:malformed_metrics_listen\\\"; exit 0
            }
            fam = 6
          } else {
            cpos = index(raw, \\\":\\\")
            if (cpos <= 1 || index(substr(raw, cpos + 1), \\\":\\\") > 0) {
              print \\\"ERR:malformed_metrics_listen\\\"; exit 0
            }
            ip = substr(raw, 1, cpos - 1)
            port_s = substr(raw, cpos + 1)
            if (index(raw, lb) > 0 || index(raw, rb) > 0) {
              print \\\"ERR:malformed_metrics_listen\\\"; exit 0
            }
            fam = 4
          }
          if (port_s !~ /^[1-9][0-9]*\\\$/ || length(port_s) > 5 || (port_s + 0) > 65535) {
            print \\\"ERR:bad_metrics_port\\\"; exit 0
          }
          if (fam == 4) {
            if (!parse_ipv4(ip, oct)) { print \\\"ERR:malformed_metrics_listen\\\"; exit 0 }
            nkey = norm_v4_key(oct)
            if (oct[1] == 127) {
              printf \\\"OK\\\\nloopback\\\\n%s\\\\n%s\\\\n1\\\\n\\\", ip, port_s
            } else if (oct[1] == 0 && oct[2] == 0 && oct[3] == 0 && oct[4] == 0) {
              printf \\\"OK\\\\nunspec\\\\n127.0.0.1\\\\n%s\\\\n1\\\\n\\\", port_s
            } else {
              if (chk_loc + 0 == 1 && !(nkey in local_ips)) { print \\\"ERR:nonlocal_metrics_listen_ip\\\"; exit 0 }
              printf \\\"OK\\\\nunicast\\\\n%s\\\\n%s\\\\n0\\\\n\\\", ip, port_s
            }
          } else {
            if (!parse_ipv6(ip, seg)) { print \\\"ERR:malformed_metrics_listen\\\"; exit 0 }
            nkey = norm_v6_key(seg)
            z17 = (seg[1]==0 && seg[2]==0 && seg[3]==0 && seg[4]==0 && seg[5]==0 && seg[6]==0 && seg[7]==0)
            v4loop = (seg[1]==0 && seg[2]==0 && seg[3]==0 && seg[4]==0 && seg[5]==0 && seg[6]==65535 && int(seg[7]/256)==127)
            if (z17 && seg[8] == 1) {
              printf \\\"OK\\\\nloopback\\\\n[::1]\\\\n%s\\\\n1\\\\n\\\", port_s
            } else if (z17 && seg[8] == 0) {
              printf \\\"OK\\\\nunspec\\\\n[::1]\\\\n%s\\\\n1\\\\n\\\", port_s
            } else {
              loc_ok = (nkey in local_ips) || (is_v4_mapped(seg) && (mapped_v4_key(seg) in local_ips))
              if (!v4loop && chk_loc + 0 == 1 && !loc_ok) { print \\\"ERR:nonlocal_metrics_listen_ip\\\"; exit 0 }
              cip = tolower(ip)
              printf \\\"OK\\\\nunicast\\\\n[%s]\\\\n%s\\\\n0\\\\n\\\", cip, port_s
            }
          }
          exit 0
        }
      \")
      _ast=\$(printf \"%s\\n\" \"\$_addr_info\" | sed -n \"1p\")
      case \"\$_ast\" in
        OK) ;;
        ERR:*) emit_err \"\${_ast#ERR:}\" ;;
        *) emit_err \"malformed_metrics_listen\" ;;
      esac
      _akind=\$(printf \"%s\\n\" \"\$_addr_info\" | sed -n \"2p\")
      _conn_h=\$(printf \"%s\\n\" \"\$_addr_info\" | sed -n \"3p\")
      _mp=\$(printf \"%s\\n\" \"\$_addr_info\" | sed -n \"4p\")
      _url_is_loop=\$(printf \"%s\\n\" \"\$_addr_info\" | sed -n \"5p\")
      if [ \"\$_akind\" = \"override\" ]; then
        M_URL=\"\$URL_OVR\"
      elif [ \"\$_akind\" = \"loopback\" ]; then
        _url_is_loop=1
        M_URL=\"http://\${_conn_h}:\${_mp}/metrics\"
      elif [ \"\$CFG_INSEC\" = \"1\" ]; then
        [ \"\$_akind\" = \"unspec\" ] && _url_is_loop=1
        M_URL=\"http://\${_conn_h}:\${_mp}/metrics\"
      else
        _url_is_loop=0
        M_URL=\"https://\${CTRL_DOM}:\${_mp}/metrics\"
        RESOLVE_OPT=\"\${CTRL_DOM}:\${_mp}:\${_conn_h}\"
      fi
    else
      DECLARED=0
      _url_is_loop=1
      M_URL=\"http://127.0.0.1:9091/metrics\"
    fi

    TOK_F=\"\${TOK_OVR:-\$CFG_TOK}\"
    if [ -n \"\$TOK_F\" ] && [ -n \"\$R\" ]; then
      case \"\$TOK_F\" in \"\$R\"/*) ;; /*) TOK_F=\"\${R}\${TOK_F}\" ;; esac
    fi
    TOK_VAL=\"\"
    if [ -n \"\$TOK_F\" ]; then
      check_priv_regular_file \"\$TOK_F\" || emit_err \"untrusted_token_file\"
      _tsz=\$(wc -c < \"\$TOK_F\" 2>/dev/null | tr -d \" \\t\\r\\n\" || true)
      case \"\$_tsz\" in \"\"|*[!0-9]*) emit_err \"unreadable_token_file\" ;; esac
      if [ \"\$_tsz\" -gt 4096 ]; then
        emit_err \"oversized_token_file\"
      fi
      _tnz=\$(LC_ALL=C tr -d \"\\000\" < \"\$TOK_F\" 2>/dev/null | wc -c | tr -d \" \\t\\r\\n\" || true)
      [ \"\$_tnz\" = \"\$_tsz\" ] || emit_err \"invalid_token_chars\"
      _tok_parsed=\$(LC_ALL=C awk \"
        BEGIN {
          dq = sprintf(\\\"%c\\\", 34); bs = sprintf(\\\"%c\\\", 92); lf = sprintf(\\\"%c\\\", 10)
          ws = \\\" \\\" sprintf(\\\"%c%c%c%c\\\", 9, 10, 12, 13)
        }
        { buf = (NR == 1) ? \\\$0 : buf lf \\\$0 }
        END {
          a = 1; b = length(buf)
          while (a <= b && index(ws, substr(buf, a, 1)) > 0) a++
          while (b >= a && index(ws, substr(buf, b, 1)) > 0) b--
          buf = (a > b) ? \\\"\\\" : substr(buf, a, b - a + 1)
          n = length(buf)
          if (n < 16 || n > 512) { print \\\"ERR:invalid_token_length\\\"; exit 0 }
          if (buf ~ /[^!-~]/) { print \\\"ERR:invalid_token_chars\\\"; exit 0 }
          if (index(buf, dq) > 0 || index(buf, bs) > 0) { print \\\"ERR:quote_in_token\\\"; exit 0 }
          printf \\\"OK:%s\\\\n\\\", buf
        }
      \" \"\$TOK_F\")
      case \"\$_tok_parsed\" in
        OK:*) TOK_VAL=\"\${_tok_parsed#OK:}\" ;;
        ERR:*) emit_err \"\${_tok_parsed#ERR:}\" ;;
        *) emit_err \"invalid_token_chars\" ;;
      esac
      case \"\$M_URL\" in
        http://*)
          [ \"\$_url_is_loop\" = \"1\" ] || emit_err \"refusing_cleartext_bearer_token\"
          ;;
      esac
    fi

    CA_F=\"\$CA_OVR\"
    if [ -z \"\$CA_F\" ]; then
      HA_ENV_P=\"\"
      for _hec in \"\$R/etc/keelscale/ha.env\" \"\$R/usr/local/etc/keelscale/ha.env\"; do
        [ ! -L \"\$_hec\" ] || emit_err \"untrusted_ha_env\"
        if [ -e \"\$_hec\" ]; then
          check_priv_regular_file \"\$_hec\" || emit_err \"untrusted_ha_env\"
          [ -n \"\$HA_ENV_P\" ] || HA_ENV_P=\"\$_hec\"
        fi
      done
      if [ -n \"\$HA_ENV_P\" ]; then
        while IFS=\"=\" read -r _hk _hv || [ -n \"\$_hk\" ]; do
          _hk=\$(trim_ws \"\$_hk\")
          case \"\$_hk\" in
            \"\"|\\#*) continue ;;
            export\" \"*|export\"\$_tab\"*) _hk=\$(trim_ws \"\${_hk#export}\") ;;
          esac
          if [ \"\$_hk\" = \"KEEL_HA_CA_CERT\" ]; then
            CA_F=\$(parse_env_val \"\$_hv\") || emit_err \"malformed_ha_env\"
          fi
        done < \"\$HA_ENV_P\"
      fi
    fi
    if [ -n \"\$CA_F\" ] && [ -n \"\$R\" ]; then
      case \"\$CA_F\" in \"\$R\"/*) ;; /*) CA_F=\"\${R}\${CA_F}\" ;; esac
    fi
    case \"\$M_URL\" in
      http://*) _m_proto=\"=http\" ;;
      *)        _m_proto=\"=https\" ;;
    esac
    set -- -q -gfsS --noproxy \"*\" --proto \"\$_m_proto\" --max-redirs 0 --max-time 8 --max-filesize 262144
    if [ -n \"\$RESOLVE_OPT\" ]; then
      set -- \"\$@\" --resolve \"\$RESOLVE_OPT\"
    fi
    if [ -n \"\$CA_F\" ]; then
      check_trusted_ro_file \"\$CA_F\" || emit_err \"untrusted_ca_cert\"
      set -- \"\$@\" --cacert \"\$CA_F\"
    fi

    _c_rc=0
    if [ -n \"\$TOK_VAL\" ]; then
      _body=\$(printf \"header = \\\"Authorization: Bearer %s\\\"\\n\" \"\$TOK_VAL\" | curl \"\$@\" -K - -- \"\$M_URL\" 2>/dev/null) || _c_rc=\$?
    else
      _body=\$(curl \"\$@\" -- \"\$M_URL\" 2>/dev/null) || _c_rc=\$?
    fi
    if [ \"\$_c_rc\" -ne 0 ]; then
      printf \"DECLARED=%s INSEC=%s\\n__CURL_ERR__:%s\\n\" \"\$DECLARED\" \"\$CFG_INSEC\" \"\$_c_rc\"
      exit 0
    fi
    printf \"DECLARED=%s INSEC=%s\\n__BODY__\\n%s\\n\" \"\$DECLARED\" \"\$CFG_INSEC\" \"\$_body\"
  "
  ssh_stdin_script "$_rms_host" "$_rms_pfx" "$_rms_script" "$CTRL_METRICS_URL_OVR" "$CTRL_METRICS_TOK_OVR" "$CTRL_METRICS_CA_OVR" "$HS_DOMAIN" 2>/dev/null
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
    _kc_hc=$(curl -q -gsS -o /dev/null -w '%{http_code}' --max-time 10 --resolve "${HS_DOMAIN}:443:${_kc_res_ip}" "https://${HS_DOMAIN}/health" 2>/dev/null || true)
    [ -n "$_kc_hc" ] || _kc_hc="000"
    [ "$_kc_hc" = "200" ] && ok "keel-control /health (${kc_leader})" "$_kc_hc" || bad "keel-control /health (${kc_leader})" "$_kc_hc"
    _kc_kc=$(curl -q -gsS -o /dev/null -w '%{http_code}' --max-time 10 --resolve "${HS_DOMAIN}:443:${_kc_res_ip}" "https://${HS_DOMAIN}/key" 2>/dev/null || true)
    [ -n "$_kc_kc" ] || _kc_kc="000"
    [ "$_kc_kc" = "200" ] && ok "keel-control /key (${kc_leader})" "$_kc_kc" || bad "keel-control /key (${kc_leader})" "$_kc_kc"
    _kc_pub_mc=$(curl -q -gsS -o /dev/null -w '%{http_code}' --max-time 10 --resolve "${HS_DOMAIN}:443:${_kc_res_ip}" "https://${HS_DOMAIN}/metrics" 2>/dev/null || true)
    [ -n "$_kc_pub_mc" ] || _kc_pub_mc="000"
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
    skip "keel-control /key (${kc_leader})" "no ip for ${kc_leader}"
    skip "control DNS A matches leader" "no ip for ${kc_leader}"
    _kc_pub_mc="n/a"
  fi
  if [ -n "$_kc_ip" ] && [ "${_kc_pub_mc:-000}" != "404" ]; then
    bad "keel-control /metrics (${kc_leader})" "public_443_status=${_kc_pub_mc:-000} (expected 404)"
  else
    _kc_m_rc=0
    _kc_m_raw=$(run_remote_kc_metrics_scrape "$kc_leader") || _kc_m_rc=$?
    if [ "$_kc_m_rc" -ne 0 ] || [ -z "$_kc_m_raw" ]; then
      bad "keel-control /metrics (${kc_leader})" "ssh_or_probe_error"
    else
      _kc_m_verdict=$(printf '%s' "$_kc_m_raw" | python3 -c '
import math, re, sys

req = sys.argv[1] == "1"
min_cert_days = int(sys.argv[2])
pub443 = sys.argv[3]
raw = sys.stdin.read()
lines = raw.splitlines()
if not lines or not lines[0].startswith("DECLARED="):
    print("FAIL malformed_probe_output")
    sys.exit(0)
hdr = dict(tok.split("=", 1) for tok in lines[0].split() if "=" in tok)
declared = hdr.get("DECLARED") == "1"
cfg_insec = hdr.get("INSEC") == "1"
if len(lines) >= 2 and lines[1].startswith("__ERR__:"):
    print("FAIL " + lines[1][len("__ERR__:"):])
    sys.exit(0)
if len(lines) >= 2 and lines[1].startswith("__CURL_ERR__:"):
    code = lines[1].split(":", 1)[1].strip()
    if code == "7" and not declared and not req:
        print(f"SKIP unconfigured (pub443={pub443})")
    else:
        print(f"FAIL scrape_failed(curl={code})")
    sys.exit(0)
if len(lines) < 2 or lines[1] != "__BODY__":
    print("FAIL missing_body_marker")
    sys.exit(0)

gauges = {}
build_ver = None
label_pair_re = re.compile(r"\s*([a-zA-Z_][a-zA-Z0-9_]*)=\"((?:\\.|[^\"\\])*)\"\s*(?:,|$)")
sample_re = re.compile(
    r"^([a-zA-Z_:][a-zA-Z0-9_:]*)(\{(?:\\.|[^\"\\}]|\"(?:\\.|[^\"\\])*\")*\})?"
    r"[ \t]+([+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?|NaN|[+-]?Inf)"
    r"(?:[ \t]+-?[0-9]+)?$"
)
ver_safe_re = re.compile(r"^[A-Za-z0-9._+-]{1,64}$")

for line in lines[2:]:
    s = line.strip()
    if not s or s.startswith("#"):
        continue
    m_s = sample_re.match(s)
    if not m_s:
        print("FAIL malformed_metric_line")
        sys.exit(0)
    name, labels_raw, val_raw = m_s.group(1), m_s.group(2), m_s.group(3)
    try:
        val = float(val_raw)
    except ValueError:
        print("FAIL invalid_metric_float")
        sys.exit(0)
    if name == "keel_control_build_info":
        if build_ver is not None:
            print("FAIL duplicate_build_info")
            sys.exit(0)
        if not labels_raw or not math.isfinite(val) or val != 1.0:
            print("FAIL invalid_build_info")
            sys.exit(0)
        inner = labels_raw[1:-1].strip()
        pos = 0
        lmap = {}
        while pos < len(inner):
            ml = label_pair_re.match(inner, pos)
            if not ml:
                print("FAIL malformed_build_info_labels")
                sys.exit(0)
            lk, lv = ml.group(1), ml.group(2).replace("\\\"", "\"").replace("\\\\", "\\")
            lmap[lk] = lv
            pos = ml.end()
            if inner[:pos].endswith(",") and pos == len(inner):
                break
        ver = lmap.get("version", "")
        if not ver_safe_re.match(ver):
            print("FAIL unsafe_build_version")
            sys.exit(0)
        build_ver = ver
        continue
    if not labels_raw:
        if name in gauges:
            print(f"FAIL duplicate_metric_{name}")
            sys.exit(0)
        gauges[name] = val

if not build_ver:
    print("FAIL missing_build_info")
    sys.exit(0)

required_exact = [
    ("keel_control_state_persistence_healthy", 1.0),
    ("keel_control_authorized_keys_sync_healthy", 1.0),
    ("keel_control_ha_unhealthy_routers", 0.0),
]
for k, want in required_exact:
    if k not in gauges:
        print(f"FAIL missing_{k}")
        sys.exit(0)
    if not math.isfinite(gauges[k]) or gauges[k] != want:
        v_disp = str(int(gauges[k])) if math.isfinite(gauges[k]) and gauges[k].is_integer() else str(gauges[k])
        print(f"FAIL {k}={v_disp}")
        sys.exit(0)

if "keel_control_tls_enabled" not in gauges:
    print("FAIL missing_keel_control_tls_enabled")
    sys.exit(0)
tls_val = gauges["keel_control_tls_enabled"]
if not math.isfinite(tls_val) or tls_val not in (0.0, 1.0):
    print("FAIL invalid_keel_control_tls_enabled")
    sys.exit(0)
tls_en = int(tls_val)
if not cfg_insec and tls_en != 1:
    print(f"FAIL keel_control_tls_enabled={tls_en}")
    sys.exit(0)
if tls_en == 1:
    rem = gauges.get("keel_control_tls_cert_remaining_seconds")
    if rem is None or not math.isfinite(rem):
        print("FAIL missing_keel_control_tls_cert_remaining_seconds")
        sys.exit(0)
    if rem < min_cert_days * 86400:
        print(f"FAIL cert_remaining={int(rem // 86400)}d(<{min_cert_days}d)")
        sys.exit(0)

online_v = gauges.get("keel_control_nodes_online", 0.0)
streams_v = gauges.get("keel_control_map_streams_active", 0.0)
if not math.isfinite(online_v) or not math.isfinite(streams_v):
    print("FAIL nonfinite_gauge")
    sys.exit(0)
online = int(online_v)
streams = int(streams_v)
print(f"OK ver={build_ver} online={online} streams={streams} persist=ok sync=ok ha_unhealthy=0 pub443={pub443}")
' "$REQ_CTRL_METRICS" "$MIN_CERT_DAYS" "${_kc_pub_mc:-n/a}" 2>/dev/null || echo "FAIL parse_error")
      case "$_kc_m_verdict" in
        OK\ *)   ok "keel-control /metrics (${kc_leader})" "${_kc_m_verdict#OK }" ;;
        SKIP\ *) skip "keel-control /metrics (${kc_leader})" "${_kc_m_verdict#SKIP }" ;;
        *)       bad "keel-control /metrics (${kc_leader})" "${_kc_m_verdict#FAIL }" ;;
      esac
    fi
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
  skip "keel-control /metrics" "no HA leader"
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
    c_cn=$(ssh_n "$SMOKE_CN_PROBE_HOST" "curl -q -gsS -m 8 -o /dev/null -w '%{http_code}' --resolve '${HS_DOMAIN}:443:${_kc_cn_res_ip}' 'https://${HS_DOMAIN}/health'" 2>/dev/null || true)
    [ -n "$c_cn" ] || c_cn="000"
    [ "$c_cn" = "200" ] && ok "control CN probe (${kc_leader})" "$c_cn" || bad "control CN probe (${kc_leader})" "$c_cn"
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
  skip "control offsite backup" "${OFFSITE_BK_HOST} excluded"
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
        ok "control offsite backup" "${OFFSITE_BK_HOST} age=${bk_age}s sets=${bk_cnt} sha256=ok"
      else
        bad "control offsite backup" "${OFFSITE_BK_HOST} stale age=${bk_age}s (>${MAX_BK_AGE}s) sets=${bk_cnt}"
      fi
      ;;
    *)
      bad "control offsite backup" "${OFFSITE_BK_HOST} ${bk_state:-fail}"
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
    _derp_ssh_rc=0
    _derp_probe_out=$(ssh_n "$_ep_probe" "
      _c1=\$(curl -sS -m 8 -o /dev/null -w '%{http_code}' 'https://${_ep_host}:${DERP_PORT}/' 2>/dev/null) || true
      _mrc=0
      _c2=\$(curl -q -gsS --noproxy '*' --proto =https --max-redirs 0 -m 8 -o /dev/null -w '%{http_code}' 'https://${_ep_host}:${DERP_PORT}/metrics' 2>/dev/null) || _mrc=\$?
      printf '%s %s %s\n' \"\${_c1:-000}\" \"\${_c2:-000}\" \"\$_mrc\"
    " 3<&- 2>/dev/null) || _derp_ssh_rc=$?
    _derp_code="000"
    _derp_mcode="000"
    _derp_mrc="$_derp_ssh_rc"
    if [ "$_derp_ssh_rc" -eq 0 ]; then
      set -f
      # shellcheck disable=SC2086
      set -- $_derp_probe_out
      set +f
      if [ "$#" -eq 3 ]; then
        _derp_code="$1"
        _derp_mcode="$2"
        _derp_mrc="$3"
      else
        _derp_mrc=1
      fi
    fi
    case "$_derp_mrc" in ""|*[!0-9]*) _derp_mrc=1 ;; esac
    [ "$_derp_code" = "200" ] && ok "${_ep_name} ${DERP_PORT} (${_ep_id})" "$_derp_code" || bad "${_ep_name} ${DERP_PORT} (${_ep_id})" "${_derp_code:-fail}"
    if [ "$_derp_mrc" -eq 0 ] && [ "$_derp_mcode" = "404" ]; then
      ok "${_ep_name} ${DERP_PORT}/metrics" "$_derp_mcode"
    else
      bad "${_ep_name} ${DERP_PORT}/metrics" "public_status=${_derp_mcode} (rc=${_derp_mrc}, expected 404)"
    fi
  else
    check_code "${_ep_name} ${DERP_PORT} (${_ep_id})" "https://${_ep_host}:${DERP_PORT}/" 200 3<&-
    _derp_mrc=0
    _derp_mcode=$(curl -q -gsS --noproxy '*' --proto =https --max-redirs 0 -o /dev/null -w '%{http_code}' --max-time 10 "https://${_ep_host}:${DERP_PORT}/metrics" 3<&- 2>/dev/null) || _derp_mrc=$?
    [ -n "$_derp_mcode" ] || _derp_mcode="000"
    if [ "$_derp_mrc" -eq 0 ] && [ "$_derp_mcode" = "404" ]; then
      ok "${_ep_name} ${DERP_PORT}/metrics" "$_derp_mcode"
    else
      bad "${_ep_name} ${DERP_PORT}/metrics" "public_status=${_derp_mcode} (rc=${_derp_mrc}, expected 404)"
    fi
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
  [ "$hs_days" -ge "$MIN_CERT_DAYS" ] && ok "control cert remaining" "${hs_days}d" || bad "control cert remaining" "${hs_days}d (<${MIN_CERT_DAYS}d)"
else
  bad "control cert remaining" "no cert"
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
  [ "$min_derp" -ge "$MIN_CERT_DAYS" ] && ok "derp certs remaining" "min=${min_derp}d ($cert_detail)" || bad "derp certs remaining" "min=${min_derp}d (<${MIN_CERT_DAYS}d; $cert_detail)"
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
  smoke_ctrl_root_snippet > "$TMPD/node-check.sh"
  cat >> "$TMPD/node-check.sh" <<'EOF'
    if [ -z "$R" ]; then
      PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
      export PATH
    fi
    fail_node() {
      echo "$1"
      exit 0
    }
    PID=""
    INIT_MNT=$(readlink "$R/proc/1/ns/mnt" 2>/dev/null || true)
    for p in $(pidof keelscaled 2>/dev/null || true); do
      if [ -n "$INIT_MNT" ] && [ -L "$R/proc/$p/ns/mnt" ]; then
        _pmnt=$(readlink "$R/proc/$p/ns/mnt" 2>/dev/null || true)
        [ -z "$_pmnt" ] || [ "$_pmnt" = "$INIT_MNT" ] || continue
      fi
      awk 'BEGIN{rc=1} /^Uid:/{rc=($2=="0"?0:1); exit} END{exit rc}' "$R/proc/$p/status" 2>/dev/null || continue
      cmdline=$(tr "\0" " " 2>/dev/null < "$R/proc/$p/cmdline" || true)
      case "$cmdline" in
        (/usr/local/bin/keelscaled\ --*|/usr/local/bin/keelscaled\ |/usr/local/bin/keelscaled)
          PID="$p"
          break
          ;;
      esac
    done
    [ -n "$PID" ] || fail_node "nopid"
    STATUS_JSON=$("$R/usr/local/bin/keel" status --json 2>/dev/null || true)
    printf "%s\n" "$STATUS_JSON" | grep -q '"backend_state": "Running"' || fail_node "not_running"
    TUN_IF=$(printf "%s\n" "$STATUS_JSON" | awk -F\" '/^[ \t]*"tun_name"[ \t]*:/ { print $4; exit }')
    if [ -z "$TUN_IF" ]; then
      TUN_IF=$(tr "\0" "\n" 2>/dev/null < "$R/proc/$PID/cmdline" | awk '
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
    [ -r "$R/sys/class/net/$TUN_IF/flags" ] || fail_node "no_tun_if:$TUN_IF"
    TFLAGS=$(cat "$R/sys/class/net/$TUN_IF/flags" 2>/dev/null || echo 0)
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

    RSS=$(awk '/^VmRSS:/ {print $2}' "$R/proc/$PID/status" 2>/dev/null || echo 0)
    [ -n "$RSS" ] || RSS=0
    FDS=$(ls -1 "$R/proc/$PID/fd" 2>/dev/null | wc -l | tr -d " ")
    [ -n "$FDS" ] || FDS=0
    VER_LINE=$("$R/usr/local/bin/keel" version 2>/dev/null | grep "^keelscaled " | head -n 1 || true)
    set -f
    set -- $VER_LINE
    set +f
    VER="${2:-unknown}"
    UPTIME=$(printf "%s" "$VER_LINE" | sed -n 's/.*uptime=\([^,)]*\).*/\1/p')
    [ -n "$UPTIME" ] || UPTIME="-"
    INODES=$(ls -l "$R/proc/$PID/fd" 2>/dev/null | sed -n 's/.*socket:\[\([0-9]*\)\].*/\1/p' | tr "\n" " ")
    DROPS=$(awk -v list="$INODES" '
      BEGIN { n=split(list, a, " "); for (i=1; i<=n; i++) if (a[i] != "") seen[a[i]]=1 }
      FNR>1 && ($10 in seen) { s += $13 }
      END { print s+0 }
    ' "$R/proc/net/udp" "$R/proc/net/udp6" 2>/dev/null || echo 0)
    [ -n "$DROPS" ] || DROPS=0
    APK_PKG="-"
    if [ -f "$R/etc/openwrt_release" ] && command -v apk >/dev/null 2>&1; then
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
    if [ ! -f "$R/etc/openwrt_release" ]; then
      SSHD_T=$("$R/usr/sbin/sshd" -T 2>/dev/null || true)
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
    if [ -f "$R/etc/openwrt_release" ]; then
      if [ ! -L "$R/usr/bin/keel" ] || [ ! -f "$R/usr/bin/keel" ] || [ ! -x "$R/usr/bin/keel" ] || ! { [ -n "$R" ] || PATH="/usr/sbin:/usr/bin:/sbin:/bin" command -v keel >/dev/null 2>&1; }; then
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
          for cf in "$R"/tmp/dnsmasq*.d/"keelscale-${TUN_IF}.conf" "$R"/var/etc/dnsmasq*.d/"keelscale-${TUN_IF}.conf"; do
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

    M_SKIP=$(printf '%s\n' "$VER" | LC_ALL=C awk '
      {
        if ($0 ~ /^[0-9]+\.[0-9]+\.[0-9]+/) {
          split($0, a, /[^0-9]+/)
          maj = a[1] + 0; min = a[2] + 0; pat = a[3] + 0
          if (maj == 0 && (min < 9 || (min == 9 && pat < 8))) {
            print "1"
            exit
          }
        }
        print "0"
      }
    ')
    M_STATE="skip"; TUN_Q="-"; ACL_DROPS="-"; MTU_BH_DET="-"; MTU_BH_CLR="-"; WARM_WAKE="-"
    if [ "$M_SKIP" != "1" ]; then
      _m_rc=0
      M_RAW=$("$R/usr/local/bin/keel" debug metrics 2>/dev/null) || _m_rc=$?
      if [ "$_m_rc" -ne 0 ] || [ -z "$M_RAW" ]; then
        fail_node "metrics_ipc_fail"
      fi
      M_PARSED=$(printf '%s\n' "$M_RAW" | LC_ALL=C awk -v want_ver="$VER" '
        function fail_m(msg) { print "ERR:" msg; failed = 1; exit 0 }
        function parse_labels(lstr, want_key,   rem, eq, key, val, ch, esc, out, rest, i, found, saw_want, ret) {
          rem = lstr; saw_want = 0; ret = ""
          gsub(/^[ \t]+|[ \t]+$/, "", rem)
          while (rem != "") {
            eq = index(rem, "=")
            if (eq <= 1) return "\001BAD"
            key = substr(rem, 1, eq - 1)
            gsub(/^[ \t]+|[ \t]+$/, "", key)
            if (key !~ /^[a-zA-Z_][a-zA-Z0-9_]*$/) return "\001BAD"
            rem = substr(rem, eq + 1)
            sub(/^[ \t]+/, "", rem)
            if (substr(rem, 1, 1) != "\"") return "\001BAD"
            rem = substr(rem, 2)
            out = ""; esc = 0; val = ""; rest = ""; found = 0
            for (i = 1; i <= length(rem); i++) {
              ch = substr(rem, i, 1)
              if (esc) {
                if (ch == "\\" || ch == "\"") out = out ch
                else if (ch == "n") out = out "\n"
                else return "\001BAD"
                esc = 0
              } else if (ch == "\\") {
                esc = 1
              } else if (ch == "\"") {
                val = out; rest = substr(rem, i + 1); found = 1; break
              } else {
                out = out ch
              }
            }
            if (!found) return "\001BAD"
            if (key == want_key) {
              if (saw_want) return "\001BAD"
              saw_want = 1; ret = val
            }
            sub(/^[ \t]+/, "", rest)
            if (rest == "") { rem = ""; break }
            if (substr(rest, 1, 1) != ",") return "\001BAD"
            rem = substr(rest, 2)
            gsub(/^[ \t]+/, "", rem)
          }
          if (!saw_want) return "\001MISSING"
          return ret
        }
        function is_uint(s) { return (length(s) >= 1 && length(s) <= 18 && s ~ /^(0|[1-9][0-9]*)$/) }
        function is_fin_num(s) { return (s ~ /^[+-]?([0-9]+([.][0-9]*)?|[.][0-9]+)([eE][+-]?[0-9]+)?$/) }
        {
          line = $0
          if (line ~ /^[ \t]*$/ || line ~ /^[ \t]*#/) next
          sub(/^[ \t]+/, "", line)
          sub(/[ \t]+$/, "", line)
          if (!match(line, /^[a-zA-Z_:][a-zA-Z0-9_:]*/)) fail_m("metrics_corrupt")
          name = substr(line, RSTART, RLENGTH)
          rest = substr(line, RLENGTH + 1)
          has_lbl = 0; lstr = ""; after = rest
          if (substr(rest, 1, 1) == "{") {
            has_lbl = 1
            in_q = 0; esc = 0; cpos = 0
            for (i = 2; i <= length(rest); i++) {
              ch = substr(rest, i, 1)
              if (in_q) {
                if (esc) esc = 0
                else if (ch == "\\") esc = 1
                else if (ch == "\"") in_q = 0
              } else {
                if (ch == "\"") in_q = 1
                else if (ch == "}") { cpos = i; break }
              }
            }
            if (cpos == 0) fail_m("metrics_corrupt")
            lstr = substr(rest, 2, cpos - 2)
            after = substr(rest, cpos + 1)
          }
          if (after !~ /^[ \t]+/) fail_m("metrics_corrupt")
          sub(/^[ \t]+/, "", after)
          nt = split(after, toks, /[ \t]+/)
          if (nt < 1 || nt > 2) fail_m("metrics_corrupt")
          if (nt == 2 && toks[2] !~ /^-?[0-9]+$/) fail_m("metrics_corrupt")
          vr = toks[1]
          if (!is_fin_num(vr)) fail_m("metrics_corrupt")

          if (name == "keelscaled_build_info") {
            if (saw_bi || !has_lbl || vr + 0 != 1) fail_m("metrics_ver_mismatch")
            bv = parse_labels(lstr, "version")
            if (bv == "\001BAD" || bv == "\001MISSING" || length(bv) < 1 || length(bv) > 64 || bv !~ /^[A-Za-z0-9._+-]+$/) fail_m("metrics_ver_mismatch")
            saw_bi = 1; bi_ver = bv
            next
          }
          if (!has_lbl) {
            if (name == "keelscaled_up" || name == "keelscaled_tun_queues" || name == "keelscaled_acl_drops_total" || name == "magicsock_mtu_blackhole_detected" || name == "magicsock_mtu_blackhole_cleared" || name == "magicsock_peer_relay_warm_wake_sent") {
              if (name in vals) fail_m("metrics_corrupt")
              if (!is_uint(vr)) fail_m("metrics_corrupt")
              vals[name] = vr
            }
          }
        }
        END {
          if (failed) exit 0
          if (!saw_bi || want_ver == "unknown" || bi_ver != want_ver) { print "ERR:metrics_ver_mismatch"; exit 0 }
          if (!("keelscaled_up" in vals) || vals["keelscaled_up"] + 0 != 1) { print "ERR:metrics_up_zero"; exit 0 }
          req[1] = "keelscaled_tun_queues"
          req[2] = "keelscaled_acl_drops_total"
          req[3] = "magicsock_mtu_blackhole_detected"
          req[4] = "magicsock_mtu_blackhole_cleared"
          req[5] = "magicsock_peer_relay_warm_wake_sent"
          for (ri = 1; ri <= 5; ri++) {
            rk = req[ri]
            if (!(rk in vals)) { print "ERR:metrics_missing_" rk; exit 0 }
          }
          printf "OK %s %s %s %s %s\n", vals["keelscaled_tun_queues"], vals["keelscaled_acl_drops_total"], vals["magicsock_mtu_blackhole_detected"], vals["magicsock_mtu_blackhole_cleared"], vals["magicsock_peer_relay_warm_wake_sent"]
        }
      ')
      case "$M_PARSED" in
        OK\ *)
          set -f
          set -- $M_PARSED
          set +f
          M_STATE="ok"
          TUN_Q="${2:-0}"
          ACL_DROPS="${3:-0}"
          MTU_BH_DET="${4:-0}"
          MTU_BH_CLR="${5:-0}"
          WARM_WAKE="${6:-0}"
          ;;
        ERR:*)
          fail_node "${M_PARSED#ERR:}"
          ;;
        *)
          fail_node "metrics_corrupt"
          ;;
      esac
    fi
    echo "OK $RSS $FDS $VER $UPTIME $DROPS $APK_PKG $SSHD_AUTH $SPLIT_DNS $M_STATE $TUN_Q $ACL_DROPS $MTU_BH_DET $MTU_BH_CLR $WARM_WAKE"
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
  metrics_checked=0
  total_acl_drops=0
  total_mtu_bh_active=0
  total_mtu_bh_det=0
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
        m_state="${10:-missing}"
        m_tun_q="${11:--}"
        m_acl="${12:--}"
        m_bh_det="${13:--}"
        m_bh_clr="${14:--}"
        m_warm="${15:--}"
        case "$m_state" in
          ok)
            _m_bad=0
            for _m_v in "$m_tun_q" "$m_acl" "$m_bh_det" "$m_bh_clr" "$m_warm"; do
              case "$_m_v" in
                ""|*[!0-9]*|0[0-9]*) _m_bad=1 ;;
              esac
              [ "${#_m_v}" -le 18 ] || _m_bad=1
            done
            if [ "$_m_bad" -ne 0 ]; then
              bad_nodes="${bad_nodes:+$bad_nodes, }${n}(bad_metrics)"
              set -f
              continue
            fi
            ;;
          skip) ;;
          *)
            bad_nodes="${bad_nodes:+$bad_nodes, }${n}(bad_metrics)"
            set -f
            continue
            ;;
        esac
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
          if [ "$m_state" = "ok" ]; then
            metrics_checked=$((metrics_checked + 1))
            total_acl_drops=$((total_acl_drops + m_acl))
            total_mtu_bh_det=$((total_mtu_bh_det + m_bh_det))
            if [ "$m_bh_det" -gt "$m_bh_clr" ]; then
              total_mtu_bh_active=$((total_mtu_bh_active + m_bh_det - m_bh_clr))
            fi
          fi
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

  if [ "$metrics_checked" -gt 0 ]; then
    fleet_metrics_summary="acl_drops=${total_acl_drops} mtu_bh=${total_mtu_bh_active}/${total_mtu_bh_det}"
  else
    fleet_metrics_summary="mtu_bh=skip"
  fi
  if [ "$FLEET_EXPECTED" -eq 0 ]; then
    bad "fleet keelscaled (0)" "no nodes configured"
  elif [ "$ok_count" = "$FLEET_EXPECTED" ] && [ -z "$bad_nodes" ] && [ -z "$ver_drift" ]; then
    ok "fleet keelscaled (${FLEET_EXPECTED})" "${FLEET_EXPECTED}/${FLEET_EXPECTED} ver=${first_ver:-?} max_rss=${max_rss}kB max_fd=${max_fd} udp_drops=${total_drops} ${fleet_metrics_summary}"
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
    hs_sshd_rsnip=$(smoke_ctrl_root_snippet)
    hs_sshd_auth=$(ssh_n "$HS_PRIMARY_HOST" "${hs_sshd_pfx}sh -eu -c '
      $hs_sshd_rsnip
      t=\$(\"\$R/usr/sbin/sshd\" -T 2>/dev/null || true)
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
    smoke_ctrl_root_snippet > "$TMPD/derp-check.sh"
    cat >> "$TMPD/derp-check.sh" <<'EOF'
      if [ -z "$R" ]; then
        PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
        export PATH
      fi
      INIT_SYS="$1"
      SERVICE="$2"
      MIN_KEYS="$3"
      REQ_AUTH="$4"
      DERP_DOM="$5"
      REQ_METRICS="$6"
      PORT_OVR="$7"
      TOK_OVR="$8"
      CA_OVR="$9"
      MIN_CERT_DAYS="${10}"
      _my_uid=$(id -u)
      _tab=$(printf '\t')
      _cr=$(printf '\r')
      _sq=$(printf '\047')
      fail_derp() {
        echo "$1"
        exit 0
      }
      file_uid() { stat -c "%u" "$1" 2>/dev/null || stat -f "%u" "$1" 2>/dev/null || true; }
      file_uid_deref() { stat -Lc "%u" "$1" 2>/dev/null || stat -Lf "%u" "$1" 2>/dev/null || true; }
      check_anc_entry() {
        _cae="$1"
        if [ -L "$_cae" ]; then
          _cluid=$(file_uid "$_cae")
          [ "$_cluid" = "0" ] || [ "$_cluid" = "$_my_uid" ] || return 1
        fi
        _cauid=$(file_uid_deref "$_cae")
        [ "$_cauid" = "0" ] || [ "$_cauid" = "$_my_uid" ] || return 1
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
      walk_namei_ancestors() {
        _wn_in="$1"
        case "$_wn_in" in /*) ;; *) return 1 ;; esac
        check_anc_entry "/" || return 1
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
            "..") _wn_cur=$(dirname "$_wn_cur"); continue ;;
          esac
          if [ "$_wn_cur" = "/" ]; then _wn_next="/$_wn_seg"; else _wn_next="$_wn_cur/$_wn_seg"; fi
          check_anc_entry "$_wn_next" || return 1
          if [ -L "$_wn_next" ]; then
            _wn_hops=$((_wn_hops + 1))
            [ "$_wn_hops" -le 40 ] || return 1
            _wn_rl=$(readlink "$_wn_next" 2>/dev/null || true)
            [ -n "$_wn_rl" ] || return 1
            case "$_wn_rl" in
              /*) _wn_cur="/"; _wn_rem="${_wn_rl#/}${_wn_rem:+/$_wn_rem}" ;;
              *)  _wn_rem="${_wn_rl}${_wn_rem:+/$_wn_rem}" ;;
            esac
          else
            _wn_cur="$_wn_next"
          fi
        done
        return 0
      }
      check_real_dir_and_ancestors() {
        _crd="$1"
        case "$_crd" in /*) ;; *) return 1 ;; esac
        case "${_crd}/" in */../*|*/./*|*//*) return 1 ;; esac
        [ -d "$_crd" ] && [ ! -L "$_crd" ] || return 1
        _duid=$(file_uid "$_crd")
        { [ "$_duid" = "0" ] || [ "$_duid" = "$_my_uid" ]; } || return 1
        _dm=$(ls -ld "$_crd" 2>/dev/null | awk '{print $1}' || true)
        case "$_dm" in ""|?????w*|????????w*|*+*) return 1 ;; d*) ;; *) return 1 ;; esac
        walk_namei_ancestors "$_crd"
      }
      check_priv_token_file() {
        _pf="$1"
        case "$_pf" in /*/*) ;; *) return 1 ;; esac
        case "$_pf" in */../*|*/..|*/./*|*/.|*//*|*[!A-Za-z0-9._/-]*) return 1 ;; esac
        [ -f "$_pf" ] && [ ! -L "$_pf" ] && [ -r "$_pf" ] || return 1
        _fuid=$(file_uid "$_pf")
        { [ "$_fuid" = "0" ] || [ "$_fuid" = "$_my_uid" ]; } || return 1
        _pdir=$(dirname "$_pf")
        check_real_dir_and_ancestors "$_pdir" || return 1
        _fm=$(ls -ld "$_pf" 2>/dev/null | awk '{print $1}' || true)
        case "$_fm" in -[r-][w-]-------|-[r-][w-]-------.|-[r-][w-]-------@) return 0 ;; *) return 1 ;; esac
      }
      check_trusted_ro_file() {
        _tf="$1"
        case "$_tf" in /*/*) ;; *) return 1 ;; esac
        case "$_tf" in */../*|*/..|*/./*|*/.|*//*|*[!A-Za-z0-9._@/-]*) return 1 ;; esac
        [ -f "$_tf" ] && [ ! -L "$_tf" ] && [ -r "$_tf" ] || return 1
        _fuid=$(file_uid "$_tf")
        { [ "$_fuid" = "0" ] || [ "$_fuid" = "$_my_uid" ]; } || return 1
        _pdir=$(dirname "$_tf")
        check_real_dir_and_ancestors "$_pdir" || return 1
        _fm=$(ls -ld "$_tf" 2>/dev/null | awk '{print $1}' || true)
        case "$_fm" in ""|?????w*|????????w*|*+*) return 1 ;; -*) return 0 ;; *) return 1 ;; esac
      }

      INIT_MNT=$(readlink "$R/proc/1/ns/mnt" 2>/dev/null || true)
      for p in $(pidof derper 2>/dev/null || true); do
        if [ -n "$INIT_MNT" ] && [ -L "$R/proc/$p/ns/mnt" ]; then
          _pmnt=$(readlink "$R/proc/$p/ns/mnt" 2>/dev/null || true)
          [ -z "$_pmnt" ] || [ "$_pmnt" = "$INIT_MNT" ] || continue
        fi
        awk 'BEGIN{rc=1} /^Uid:/{rc=($2=="0"?0:1); exit} END{exit rc}' "$R/proc/$p/status" 2>/dev/null && fail_derp "legacy_go_derper"
      done
      case "$INIT_SYS" in
        systemd) systemctl is-active --quiet "$SERVICE" 2>/dev/null || fail_derp "svc_inactive" ;;
        openrc)  rc-service "$SERVICE" status >/dev/null 2>&1 || fail_derp "svc_inactive" ;;
        freebsd) service "$SERVICE" status >/dev/null 2>&1 || fail_derp "svc_inactive" ;;
        dinit)   dinitctl is-started "$SERVICE" >/dev/null 2>&1 || fail_derp "svc_inactive" ;;
        *)       fail_derp "bad_init:$INIT_SYS" ;;
      esac
      DPID=""
      DCOUNT=0
      if [ "$INIT_SYS" = "freebsd" ] && [ -z "$R" ]; then
        _fb_matches=$(ps -axww -o pid,uid,args 2>/dev/null | awk '
          NR > 1 && $2 == 0 {
            pid = $1; $1 = ""; $2 = ""; sub(/^[ \t]+/, "")
            if ($0 ~ /^(\/usr\/local\/bin\/keel-derper|keel-derper)[ \t]/) print pid
          }
        ')
        for p in $_fb_matches; do
          DPID="$p"
          DCOUNT=$((DCOUNT + 1))
        done
      else
        for p in $(pidof keel-derper 2>/dev/null || true); do
          if [ -n "$INIT_MNT" ] && [ -L "$R/proc/$p/ns/mnt" ]; then
            _pmnt=$(readlink "$R/proc/$p/ns/mnt" 2>/dev/null || true)
            [ -z "$_pmnt" ] || [ "$_pmnt" = "$INIT_MNT" ] || continue
          fi
          awk 'BEGIN{rc=1} /^Uid:/{rc=($2=="0"?0:1); exit} END{exit rc}' "$R/proc/$p/status" 2>/dev/null || continue
          cmdline=$(tr "\0" " " 2>/dev/null < "$R/proc/$p/cmdline" || true)
          case "$cmdline" in
            (/usr/local/bin/keel-derper\ *|keel-derper\ *)
              DPID="$p"
              DCOUNT=$((DCOUNT + 1))
              ;;
          esac
        done
      fi
      [ "$DCOUNT" -eq 1 ] && [ -n "$DPID" ] || fail_derp "pid_count:$DCOUNT"
      VER_OUT=$("$R/usr/local/bin/keel-derper" --version 2>/dev/null || "$R/usr/local/bin/keel-derper" derper --version 2>/dev/null || true)
      VER=$(printf '%s\n' "$VER_OUT" | head -n 1 | awk '{print $NF}')
      [ -n "$VER" ] || VER="unknown"
      if [ "$INIT_SYS" = "freebsd" ] && [ -z "$R" ]; then
        RSS=$(ps -o rss= -p "$DPID" 2>/dev/null | tr -d " " || echo 0)
        FDS=$(procstat -f "$DPID" 2>/dev/null | awk 'NR>1' | wc -l | tr -d " ")
        _dp_argv=$(ps -ww -o args= -p "$DPID" 2>/dev/null | sed 's/ (keelscaled)$//' | tr ' ' '\n')
      else
        RSS=$(awk '/^VmRSS:/ {print $2}' "$R/proc/$DPID/status" 2>/dev/null || echo 0)
        FDS=$(ls -1 "$R/proc/$DPID/fd" 2>/dev/null | wc -l | tr -d " ")
        _dp_argv=$(tr "\0" "\n" 2>/dev/null < "$R/proc/$DPID/cmdline" || true)
      fi
      [ -n "$RSS" ] || RSS=0
      [ -n "$FDS" ] || FDS=0
      AK_PATH=$(printf '%s\n' "$_dp_argv" | awk '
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
        if [ -n "$R" ]; then
          case "$AK_PATH" in "$R"/*) ;; /*) AK_PATH="${R}${AK_PATH}" ;; esac
        fi
        [ -f "$AK_PATH" ] && [ ! -L "$AK_PATH" ] || fail_derp "missing_auth_keys_file"
        AK_UID=$(file_uid "$AK_PATH")
        if [ -n "$R" ]; then
          { [ "$AK_UID" = "0" ] || [ "$AK_UID" = "$_my_uid" ]; } || fail_derp "bad_auth_keys_owner"
        else
          [ "$AK_UID" = "0" ] || fail_derp "bad_auth_keys_owner"
        fi
        MODE_TOK=$(ls -ld "$AK_PATH" 2>/dev/null | awk '{print $1}' || true)
        case "$MODE_TOK" in
          -rw-------|-rw-------.|-rw-------@|-r--------|-r--------.|-r--------@) ;;
          *) fail_derp "bad_auth_keys_mode" ;;
        esac
        AK_DIR=$(dirname "$AK_PATH")
        [ -d "$AK_DIR" ] && [ ! -L "$AK_DIR" ] || fail_derp "bad_auth_keys_dir"
        AK_DUID=$(file_uid "$AK_DIR")
        if [ -n "$R" ]; then
          { [ "$AK_DUID" = "0" ] || [ "$AK_DUID" = "$_my_uid" ]; } || fail_derp "bad_auth_keys_dir_owner"
        else
          [ "$AK_DUID" = "0" ] || fail_derp "bad_auth_keys_dir_owner"
        fi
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

      # Discover --metrics-listen / --metrics-token-file / --allow-insecure-metrics-http from unit/conf + live /proc/$DPID/cmdline.
      set --
      if [ "$INIT_SYS" = "openrc" ]; then
        _cd="$R/etc/conf.d"
        [ ! -L "$_cd" ] || fail_derp "metrics_symlink_config_dir"
        _cf="$_cd/$SERVICE"
        [ ! -L "$_cf" ] || fail_derp "metrics_symlink_config"
        if [ -e "$_cf" ]; then
          check_trusted_ro_file "$_cf" || fail_derp "metrics_untrusted_service_config"
          set -- "$@" "shell:$_cf"
        fi
      elif [ "$INIT_SYS" = "systemd" ]; then
        _unit_masked=0
        for _ud in "$R/etc/systemd/system" "$R/run/systemd/system" "$R/usr/lib/systemd/system" "$R/lib/systemd/system"; do
          [ ! -L "$_ud" ] || fail_derp "metrics_symlink_unit_dir"
          _bu="$_ud/${SERVICE}.service"
          if [ -L "$_bu" ]; then
            _rl=$(readlink "$_bu" 2>/dev/null || true)
            if [ "$_rl" = "/dev/null" ]; then
              _unit_masked=1
              break
            fi
            fail_derp "metrics_symlink_unit"
          elif [ -e "$_bu" ]; then
            check_trusted_ro_file "$_bu" || fail_derp "metrics_untrusted_service_unit"
            set -- "$@" "unit:$_bu"
            break
          fi
        done
        if [ "$_unit_masked" = "0" ]; then
          _seen_ddirs="|"
          _seen_dbases="|"
          _drop_specs=""
          for _ud in "$R/etc/systemd/system" "$R/run/systemd/system" "$R/usr/lib/systemd/system" "$R/lib/systemd/system"; do
            _dd="$_ud/${SERVICE}.service.d"
            [ ! -L "$_dd" ] || fail_derp "metrics_symlink_unit_dir"
            [ -d "$_dd" ] || continue
            check_real_dir_and_ancestors "$_dd" || fail_derp "metrics_untrusted_service_unit"
            _pdd=$(cd "$_dd" 2>/dev/null && pwd -P || true)
            [ -n "$_pdd" ] || fail_derp "metrics_untrusted_service_unit"
            case "$_seen_ddirs" in *"|$_pdd|"*) continue ;; esac
            _seen_ddirs="${_seen_ddirs}${_pdd}|"
            for _df in "$_dd"/*.conf; do
              [ -e "$_df" ] || [ -L "$_df" ] || continue
              _dbn=$(basename "$_df")
              case "$_seen_dbases" in *"|$_dbn|"*) continue ;; esac
              _seen_dbases="${_seen_dbases}${_dbn}|"
              if [ -L "$_df" ]; then
                _rl=$(readlink "$_df" 2>/dev/null || true)
                if [ "$_rl" = "/dev/null" ]; then continue; fi
                fail_derp "metrics_symlink_unit"
              fi
              check_trusted_ro_file "$_df" || fail_derp "metrics_untrusted_service_unit"
              _drop_specs="${_drop_specs}${_drop_specs:+
}${_dbn}:${_df}"
            done
          done
          if [ -n "$_drop_specs" ]; then
            _sorted_drops=$(printf '%s\n' "$_drop_specs" | LC_ALL=C sort)
            _oifs="$IFS"
            set -f
            IFS=$(printf '\n.'); IFS="${IFS%.}"
            for _dsp in $_sorted_drops; do
              IFS="$_oifs"
              set -- "$@" "unit:${_dsp#*:}"
            done
            IFS="$_oifs"
            set +f
          fi
        fi
      fi

      CFG_LISTEN=""
      CFG_TOK=""
      CFG_INSEC=0
      if [ "$#" -gt 0 ]; then
        CFG_PARSED=$(LC_ALL=C awk -v sq="$_sq" '
          function is_ws(c) { return (c == " " || c == tab || c == cr || c == lf) }
          function trim_s(s,   a, b) {
            a = 1; b = length(s)
            while (a <= b && is_ws(substr(s, a, 1))) a++
            while (b >= a && is_ws(substr(s, b, 1))) b--
            return (a > b) ? "" : substr(s, a, b - a + 1)
          }
          function unquote(s,   c1) {
            s = trim_s(s)
            c1 = substr(s, 1, 1)
            if ((c1 == dq || c1 == sq) && substr(s, length(s), 1) == c1 && length(s) >= 2) {
              s = substr(s, 2, length(s) - 2)
            }
            return s
          }
          function has_unit_cont(s,   k, nbs) {
            s = trim_s(s)
            k = length(s); nbs = 0
            while (k >= 1 && substr(s, k, 1) == bs) { nbs++; k-- }
            return (nbs % 2 == 1)
          }
          function strip_last_bs(s,   p) {
            p = length(s)
            while (p >= 1 && is_ws(substr(s, p, 1))) p--
            if (p >= 1 && substr(s, p, 1) == bs) return substr(s, 1, p - 1) " "
            return s
          }
          function set_listen(v,   lv) {
            v = unquote(v)
            lv = tolower(v)
            if (lv == "" || lv == "none" || lv == "off" || lv == "disabled") listen = ""
            else listen = v
          }
          function set_tok(v,   lv) {
            v = unquote(v)
            lv = tolower(v)
            if (lv == "" || lv == "none" || lv == "off") tok = ""
            else tok = v
          }
          function scan_cli_tokens(str,   n, i, a, t, bv) {
            n = split(str, a, /[ \t]+/)
            for (i = 1; i <= n; i++) {
              if (a[i] == "") continue
              t = unquote(a[i])
              if (t == "--metrics-listen") {
                if (i < n) set_listen(a[++i]); else bad_syntax = 1
              } else if (index(t, "--metrics-listen=") == 1) {
                set_listen(substr(t, 18))
              } else if (t == "--metrics-token-file") {
                if (i < n) set_tok(a[++i]); else bad_syntax = 1
              } else if (index(t, "--metrics-token-file=") == 1) {
                set_tok(substr(t, 22))
              } else if (t == "--allow-insecure-metrics-http") {
                insec = 1
              } else if (index(t, "--allow-insecure-metrics-http=") == 1) {
                bv = tolower(unquote(substr(t, 31)))
                if (bv == "true" || bv == "1") insec = 1
                else if (bv == "false" || bv == "0") insec = 0
                else bad_syntax = 1
              }
            }
          }
          function process_unit_line(full,   ts, inner, rhs) {
            ts = trim_s(full)
            if (substr(ts, 1, 1) == lb && substr(ts, length(ts), 1) == rb) {
              inner = substr(ts, 2, length(ts) - 2)
              if (index(inner, rb) == 0) {
                in_service = (inner == "Service")
                return
              }
            }
            if (in_service && ts ~ /^ExecStart[ \t]*=/) {
              rhs = ts
              sub(/^ExecStart[ \t]*=[ \t]*/, "", rhs)
              if (rhs == "") {
                listen = ""; tok = ""; insec = 0
              } else {
                scan_cli_tokens(rhs)
              }
            }
          }
          function is_derp_shell_var(s) {
            return (s ~ /^[ \t]*(export[ \t]+)?((keel_derper|derper)_(metrics_listen|metrics_token_file|metrics_args|extra_args|flags|args)|command_args)=/)
          }
          function process_shell_stmt(full,   rhs, uv) {
            if (full ~ /^[ \t]*(export[ \t]+)?(keel_derper|derper)_metrics_listen=/) {
              rhs = full; sub(/^[ \t]*(export[ \t]+)?(keel_derper|derper)_metrics_listen=/, "", rhs)
              set_listen(rhs)
            } else if (full ~ /^[ \t]*(export[ \t]+)?(keel_derper|derper)_metrics_token_file=/) {
              rhs = full; sub(/^[ \t]*(export[ \t]+)?(keel_derper|derper)_metrics_token_file=/, "", rhs)
              set_tok(rhs)
            } else if (full ~ /^[ \t]*(export[ \t]+)?(keel_derper|derper)_metrics_args=/) {
              rhs = full; sub(/^[ \t]*(export[ \t]+)?(keel_derper|derper)_metrics_args=/, "", rhs)
              uv = unquote(rhs)
              listen = ""; tok = ""; insec = 0
              if (uv != "") scan_cli_tokens(uv)
            } else if (full ~ /^[ \t]*(export[ \t]+)?((keel_derper|derper)_(extra_args|flags|args)|command_args)=/) {
              rhs = full; sub(/^[ \t]*(export[ \t]+)?((keel_derper|derper)_(extra_args|flags|args)|command_args)=/, "", rhs)
              scan_cli_tokens(unquote(rhs))
            }
          }
          function feed_shell_line(line,   i, n, ch, prev, ts) {
            if (sh_q == "" && sh_buf == "") {
              ts = trim_s(line)
              if (ts == "" || substr(ts, 1, 1) == "#") return
            }
            n = length(line); prev = ""
            for (i = 1; i <= n; i++) {
              ch = substr(line, i, 1)
              if (sh_q == "") {
                if (ch == dq || ch == sq) {
                  sh_q = ch; sh_buf = sh_buf ch; prev = ch
                } else if (ch == "#" && (i == 1 || prev == " " || prev == tab)) {
                  break
                } else if (ch == bs && i == n) {
                  return
                } else if (ch == bs && i < n) {
                  i++; sh_buf = sh_buf substr(line, i, 1); prev = ""
                } else {
                  sh_buf = sh_buf ch; prev = ch
                }
              } else if (sh_q == dq) {
                if (sh_esc) {
                  sh_buf = sh_buf ch; sh_esc = 0
                } else if (ch == bs && i == n) {
                  return
                } else if (ch == bs) {
                  sh_buf = sh_buf ch; sh_esc = 1
                } else if (ch == dq) {
                  sh_buf = sh_buf ch; sh_q = ""
                } else {
                  sh_buf = sh_buf ch
                }
              } else {
                if (ch == sq) {
                  sh_buf = sh_buf ch; sh_q = ""
                } else {
                  sh_buf = sh_buf ch
                }
              }
            }
            if (sh_q != "") {
              sh_buf = sh_buf " "
            } else {
              process_shell_stmt(sh_buf)
              sh_buf = ""
            }
          }
          BEGIN {
            dq = sprintf("%c", 34); bs = sprintf("%c", 92)
            tab = sprintf("%c", 9); lf = sprintf("%c", 10); cr = sprintf("%c", 13)
            lb = sprintf("%c", 91); rb = sprintf("%c", 93)
            listen = ""; tok = ""; insec = 0; bad_syntax = 0
            for (fi = 1; fi < ARGC; fi++) {
              spec = ARGV[fi]
              sep = index(spec, ":")
              mode = substr(spec, 1, sep - 1)
              path = substr(spec, sep + 1)
              cont = ""; in_service = 0; sh_buf = ""; sh_q = ""; sh_esc = 0
              while ((rc = (getline line < path)) > 0) {
                if (length(line) >= 1 && substr(line, length(line), 1) == cr) {
                  line = substr(line, 1, length(line) - 1)
                }
                if (mode == "unit") {
                  ut = trim_s(line)
                  if (substr(ut, 1, 1) == "#" || substr(ut, 1, 1) == ";") continue
                  if (has_unit_cont(line)) {
                    cont = cont strip_last_bs(line)
                    continue
                  }
                  full = cont line; cont = ""
                  process_unit_line(full)
                } else {
                  feed_shell_line(line)
                }
              }
              if (rc < 0) { print "ERR:metrics_config_read_error"; exit 0 }
              if (mode == "unit" && cont != "") { process_unit_line(cont); cont = "" }
              if (mode != "unit" && sh_buf != "") {
                if (sh_q != "" && is_derp_shell_var(sh_buf)) bad_syntax = 1
                else if (sh_q == "") process_shell_stmt(sh_buf)
                sh_buf = ""; sh_q = ""; sh_esc = 0
              }
              close(path)
            }
            if (bad_syntax) { print "ERR:metrics_bad_config_syntax"; exit 0 }
            printf "OK\n%s\n%s\n%d\n", listen, tok, insec
            exit 0
          }
        ' "$@")
        _cfg_st=$(printf '%s\n' "$CFG_PARSED" | sed -n '1p')
        case "$_cfg_st" in
          OK) ;;
          ERR:*) fail_derp "${_cfg_st#ERR:}" ;;
          *) fail_derp "metrics_config_parse_failed" ;;
        esac
        CFG_LISTEN=$(printf '%s\n' "$CFG_PARSED" | sed -n '2p')
        CFG_TOK=$(printf '%s\n' "$CFG_PARSED" | sed -n '3p')
        CFG_INSEC=$(printf '%s\n' "$CFG_PARSED" | sed -n '4p')
      fi
      [ -n "$CFG_INSEC" ] || CFG_INSEC=0

      # Overlay live process argv flags.
      _live_parsed=$(printf '%s\n' "$_dp_argv" | LC_ALL=C awk -v init_l="$CFG_LISTEN" -v init_t="$CFG_TOK" -v init_i="$CFG_INSEC" '
        function set_l(v,   lv) { lv = tolower(v); if (lv == "" || lv == "none" || lv == "off" || lv == "disabled") l = ""; else l = v }
        function set_t(v,   lv) { lv = tolower(v); if (lv == "" || lv == "none" || lv == "off") t = ""; else t = v }
        BEGIN { l = init_l; t = init_t; ins = init_i + 0 }
        { a[++n] = $0 }
        END {
          for (i = 2; i <= n; i++) {
            v = a[i]
            if (v == "--metrics-listen" && i < n) set_l(a[++i])
            else if (index(v, "--metrics-listen=") == 1) set_l(substr(v, 18))
            else if (v == "--metrics-token-file" && i < n) set_t(a[++i])
            else if (index(v, "--metrics-token-file=") == 1) set_t(substr(v, 22))
            else if (v == "--allow-insecure-metrics-http") ins = 1
            else if (index(v, "--allow-insecure-metrics-http=") == 1) {
              bv = tolower(substr(v, 31))
              if (bv == "true" || bv == "1") ins = 1
              else if (bv == "false" || bv == "0") ins = 0
            }
          }
          printf "%s\n%s\n%d\n", l, t, ins
        }
      ')
      CFG_LISTEN=$(printf '%s\n' "$_live_parsed" | sed -n '1p')
      CFG_TOK=$(printf '%s\n' "$_live_parsed" | sed -n '2p')
      CFG_INSEC=$(printf '%s\n' "$_live_parsed" | sed -n '3p')
      [ -n "$CFG_INSEC" ] || CFG_INSEC=0

      DECLARED=0
      RESOLVE_OPT=""
      _url_is_loop=1
      if [ -n "$CFG_LISTEN" ]; then
        DECLARED=1
        _chk_loc=0
        _if_dump=""
        if [ -z "$R" ] || [ "${KEEL_SMOKE_CHECK_LOCAL_IP:-0}" = "1" ]; then
          _chk_loc=1
          case "$CFG_LISTEN" in
            127.*|0.0.0.0:*|"[::1]:"*|"[::]:"*) ;;
            *)
              if command -v ip >/dev/null 2>&1; then
                _if_dump=$(ip -o addr show 2>/dev/null || true)
              fi
              if [ -z "$_if_dump" ] && command -v ifconfig >/dev/null 2>&1; then
                _if_dump=$(ifconfig -a 2>/dev/null || true)
              fi
              ;;
          esac
        fi
        _addr_info=$(printf '%s\n' "$_if_dump" | LC_ALL=C awk -v raw="$CFG_LISTEN" -v chk_loc="$_chk_loc" '
          function hex_val(s,   i, c, p, v) {
            v = 0; s = tolower(s)
            for (i = 1; i <= length(s); i++) {
              c = substr(s, i, 1)
              p = index("0123456789abcdef", c)
              if (p == 0) return -1
              v = v * 16 + (p - 1)
            }
            return v
          }
          function parse_ipv4(ip, oct,   n, k) {
            n = split(ip, oct, ".")
            if (n != 4) return 0
            for (k = 1; k <= 4; k++) {
              if (oct[k] !~ /^(0|[1-9][0-9]*)$/ || length(oct[k]) > 3) return 0
              oct[k] = oct[k] + 0
              if (oct[k] > 255) return 0
            }
            return 1
          }
          function parse_ipv6(ip, seg,   tmp, dc, lpart, rpart, nl, nr, la, ra, i, k, z, n, ga, o4, tail, ppos) {
            if (ip == "" || index(ip, ":::") > 0) return 0
            if (substr(ip, 1, 1) == ":" && substr(ip, 1, 2) != "::") return 0
            if (substr(ip, length(ip), 1) == ":" && substr(ip, length(ip) - 1, 2) != "::") return 0
            tmp = ip; dc = 0
            while ((ppos = index(tmp, "::")) > 0) { dc++; tmp = substr(tmp, ppos + 2) }
            if (dc > 1) return 0
            if (index(ip, ".") > 0) {
              n = split(ip, ga, ":")
              tail = ga[n]
              if (!parse_ipv4(tail, o4)) return 0
              ip = substr(ip, 1, length(ip) - length(tail)) sprintf("%x:%x", o4[1] * 256 + o4[2], o4[3] * 256 + o4[4])
            }
            if ((ppos = index(ip, "::")) > 0) {
              lpart = substr(ip, 1, ppos - 1); rpart = substr(ip, ppos + 2)
              nl = (lpart == "") ? 0 : split(lpart, la, ":")
              nr = (rpart == "") ? 0 : split(rpart, ra, ":")
              if (nl + nr > 7) return 0
              k = 0
              for (i = 1; i <= nl; i++) {
                if (la[i] !~ /^[0-9a-fA-F]+$/ || length(la[i]) > 4) return 0
                seg[++k] = hex_val(la[i])
              }
              z = 8 - nl - nr
              for (i = 1; i <= z; i++) seg[++k] = 0
              for (i = 1; i <= nr; i++) {
                if (ra[i] !~ /^[0-9a-fA-F]+$/ || length(ra[i]) > 4) return 0
                seg[++k] = hex_val(ra[i])
              }
            } else {
              n = split(ip, ga, ":")
              if (n != 8) return 0
              for (i = 1; i <= 8; i++) {
                if (ga[i] !~ /^[0-9a-fA-F]+$/ || length(ga[i]) > 4) return 0
                seg[i] = hex_val(ga[i])
              }
            }
            return 1
          }
          function norm_v6_key(seg) {
            return sprintf("v6:%04x:%04x:%04x:%04x:%04x:%04x:%04x:%04x", seg[1], seg[2], seg[3], seg[4], seg[5], seg[6], seg[7], seg[8])
          }
          function norm_v4_key(oct) {
            return sprintf("v4:%d.%d.%d.%d", oct[1], oct[2], oct[3], oct[4])
          }
          function is_v4_mapped(seg) {
            return (seg[1]==0 && seg[2]==0 && seg[3]==0 && seg[4]==0 && seg[5]==0 && seg[6]==65535)
          }
          function mapped_v4_key(seg) {
            return sprintf("v4:%d.%d.%d.%d", int(seg[7] / 256), seg[7] % 256, int(seg[8] / 256), seg[8] % 256)
          }
          {
            if (chk_loc + 0 == 1) {
              for (i = 1; i <= NF; i++) {
                kw = $i
                if (kw != "inet" && kw != "inet6") continue
                if (i > 1) {
                  prev_kw = tolower($(i - 1))
                  if (prev_kw == "peer" || prev_kw == "-->" || prev_kw == "destination" || prev_kw == "brd" || prev_kw == "broadcast" || prev_kw == "bcast:" || prev_kw == "netmask") continue
                }
                if (i >= NF) continue
                tok = $(i + 1)
                if (tolower(tok) == "addr:" && i + 2 <= NF) {
                  tok = $(i + 2)
                  i += 2
                } else {
                  i += 1
                }
                sub(/^[aA][dD][dD][rR]:/, "", tok)
                sub(/\/.*$/, "", tok)
                sub(/%.*$/, "", tok)
                if (tok == "") continue
                if (kw == "inet6") {
                  if (parse_ipv6(tok, lseg)) {
                    v6_zero = (lseg[1]==0 && lseg[2]==0 && lseg[3]==0 && lseg[4]==0 && lseg[5]==0 && lseg[6]==0 && lseg[7]==0 && lseg[8]==0)
                    v4m_zero = (is_v4_mapped(lseg) && lseg[7]==0 && lseg[8]==0)
                    if (!v6_zero && !v4m_zero) {
                      local_ips[norm_v6_key(lseg)] = 1
                      if (is_v4_mapped(lseg)) local_ips[mapped_v4_key(lseg)] = 1
                    }
                  }
                } else if (kw == "inet") {
                  if (parse_ipv4(tok, loct) && !(loct[1]==0 && loct[2]==0 && loct[3]==0 && loct[4]==0)) {
                    local_ips[norm_v4_key(loct)] = 1
                  }
                }
              }
            }
          }
          END {
            lb = sprintf("%c", 91); rb = sprintf("%c", 93)
            allowed = "0123456789abcdefABCDEF.:" lb rb
            if (raw == "") { print "ERR:metrics_unsafe_listen"; exit 0 }
            for (ci = 1; ci <= length(raw); ci++) {
              if (index(allowed, substr(raw, ci, 1)) == 0) { print "ERR:metrics_unsafe_listen"; exit 0 }
            }
            if (substr(raw, 1, 1) == lb) {
              rpos = index(raw, rb)
              if (rpos <= 2 || substr(raw, rpos + 1, 1) != ":") { print "ERR:metrics_malformed_listen"; exit 0 }
              ip = substr(raw, 2, rpos - 2)
              port_s = substr(raw, rpos + 2)
              if (index(ip, lb) > 0 || index(port_s, lb) > 0 || index(port_s, rb) > 0) { print "ERR:metrics_malformed_listen"; exit 0 }
              fam = 6
            } else {
              cpos = index(raw, ":")
              if (cpos <= 1 || index(substr(raw, cpos + 1), ":") > 0) { print "ERR:metrics_malformed_listen"; exit 0 }
              ip = substr(raw, 1, cpos - 1)
              port_s = substr(raw, cpos + 1)
              if (index(raw, lb) > 0 || index(raw, rb) > 0) { print "ERR:metrics_malformed_listen"; exit 0 }
              fam = 4
            }
            if (port_s !~ /^[1-9][0-9]*$/ || length(port_s) > 5 || (port_s + 0) > 65535) { print "ERR:metrics_bad_port"; exit 0 }
            if (fam == 4) {
              if (!parse_ipv4(ip, oct)) { print "ERR:metrics_malformed_listen"; exit 0 }
              nkey = norm_v4_key(oct)
              if (oct[1] == 127) {
                printf "OK\nloopback\n%s\n%s\n1\n", ip, port_s
              } else if (oct[1] == 0 && oct[2] == 0 && oct[3] == 0 && oct[4] == 0) {
                printf "OK\nunspec\n127.0.0.1\n%s\n1\n", port_s
              } else {
                if (chk_loc + 0 == 1 && !(nkey in local_ips)) { print "ERR:metrics_nonlocal_ip"; exit 0 }
                printf "OK\nunicast\n%s\n%s\n0\n", ip, port_s
              }
            } else {
              if (!parse_ipv6(ip, seg)) { print "ERR:metrics_malformed_listen"; exit 0 }
              nkey = norm_v6_key(seg)
              z17 = (seg[1]==0 && seg[2]==0 && seg[3]==0 && seg[4]==0 && seg[5]==0 && seg[6]==0 && seg[7]==0)
              v4loop = (seg[1]==0 && seg[2]==0 && seg[3]==0 && seg[4]==0 && seg[5]==0 && seg[6]==65535 && int(seg[7]/256)==127)
              if ((z17 && seg[8] == 1) || v4loop) {
                cip = v4loop ? ("[" tolower(ip) "]") : "[::1]"
                printf "OK\nloopback\n%s\n%s\n1\n", cip, port_s
              } else if (z17 && seg[8] == 0) {
                printf "OK\nunspec\n[::1]\n%s\n1\n", port_s
              } else {
                loc_ok = (nkey in local_ips) || (is_v4_mapped(seg) && (mapped_v4_key(seg) in local_ips))
                if (chk_loc + 0 == 1 && !loc_ok) { print "ERR:metrics_nonlocal_ip"; exit 0 }
                printf "OK\nunicast\n[%s]\n%s\n0\n", tolower(ip), port_s
              }
            }
            exit 0
          }
        ')
        _ast=$(printf '%s\n' "$_addr_info" | sed -n '1p')
        case "$_ast" in
          OK) ;;
          ERR:*) fail_derp "${_ast#ERR:}" ;;
          *) fail_derp "metrics_malformed_listen" ;;
        esac
        _akind=$(printf '%s\n' "$_addr_info" | sed -n '2p')
        _conn_h=$(printf '%s\n' "$_addr_info" | sed -n '3p')
        _mp=$(printf '%s\n' "$_addr_info" | sed -n '4p')
        _url_is_loop=$(printf '%s\n' "$_addr_info" | sed -n '5p')
        [ -n "$PORT_OVR" ] && _mp="$PORT_OVR"
        if [ "$_akind" = "loopback" ]; then
          _url_is_loop=1
          M_URL="http://${_conn_h}:${_mp}/metrics"
        elif [ "$CFG_INSEC" = "1" ]; then
          [ "$_akind" = "unspec" ] && _url_is_loop=1
          M_URL="http://${_conn_h}:${_mp}/metrics"
        else
          [ -n "$DERP_DOM" ] || fail_derp "metrics_missing_derp_domain"
          _url_is_loop=0
          M_URL="https://${DERP_DOM}:${_mp}/metrics"
          RESOLVE_OPT="${DERP_DOM}:${_mp}:${_conn_h}"
        fi
      elif [ -n "$PORT_OVR" ]; then
        DECLARED=1
        _url_is_loop=1
        M_URL="http://127.0.0.1:${PORT_OVR}/metrics"
      else
        DECLARED=0
        _url_is_loop=1
        M_URL="http://127.0.0.1:9093/metrics"
      fi

      TOK_F="${TOK_OVR:-$CFG_TOK}"
      if [ -n "$TOK_F" ]; then
        case "$TOK_F" in
          /*/*) ;;
          *) fail_derp "metrics_untrusted_token_file" ;;
        esac
        case "$TOK_F" in
          */../*|*/..|*/./*|*/.|*//*|*[!A-Za-z0-9._/-]*) fail_derp "metrics_untrusted_token_file" ;;
        esac
        if [ -n "$R" ]; then
          case "$TOK_F" in "$R"/*) ;; /*) TOK_F="${R}${TOK_F}" ;; esac
        fi
      fi
      TOK_VAL=""
      if [ -n "$TOK_F" ]; then
        check_priv_token_file "$TOK_F" || fail_derp "metrics_untrusted_token_file"
        _tsz=$(wc -c < "$TOK_F" 2>/dev/null | tr -d " \t\r\n" || true)
        case "$_tsz" in ""|*[!0-9]*) fail_derp "metrics_unreadable_token_file" ;; esac
        [ "$_tsz" -le 4096 ] || fail_derp "metrics_oversized_token_file"
        _tnz=$(LC_ALL=C tr -d '\000' < "$TOK_F" 2>/dev/null | wc -c | tr -d " \t\r\n" || true)
        [ "$_tnz" = "$_tsz" ] || fail_derp "metrics_invalid_token_chars"
        _tok_parsed=$(LC_ALL=C awk '
          BEGIN {
            dq = sprintf("%c", 34); bs = sprintf("%c", 92); lf = sprintf("%c", 10)
            ws = " " sprintf("%c%c%c%c", 9, 10, 12, 13)
          }
          { buf = (NR == 1) ? $0 : buf lf $0 }
          END {
            a = 1; b = length(buf)
            while (a <= b && index(ws, substr(buf, a, 1)) > 0) a++
            while (b >= a && index(ws, substr(buf, b, 1)) > 0) b--
            buf = (a > b) ? "" : substr(buf, a, b - a + 1)
            n = length(buf)
            if (n < 16 || n > 512) { print "ERR:metrics_invalid_token_length"; exit 0 }
            if (buf ~ /[^!-~]/) { print "ERR:metrics_invalid_token_chars"; exit 0 }
            if (index(buf, dq) > 0 || index(buf, bs) > 0) { print "ERR:metrics_quote_in_token"; exit 0 }
            printf "OK:%s\n", buf
          }
        ' "$TOK_F")
        case "$_tok_parsed" in
          OK:*) TOK_VAL="${_tok_parsed#OK:}" ;;
          ERR:*) fail_derp "${_tok_parsed#ERR:}" ;;
          *) fail_derp "metrics_invalid_token_chars" ;;
        esac
        case "$M_URL" in
          http://*)
            [ "$_url_is_loop" = "1" ] || fail_derp "metrics_refusing_cleartext_token"
            ;;
        esac
      fi

      CA_F="$CA_OVR"
      if [ -n "$CA_F" ] && [ -n "$R" ]; then
        case "$CA_F" in "$R"/*) ;; /*) CA_F="${R}${CA_F}" ;; esac
      fi
      case "$M_URL" in
        http://*) _m_proto="=http" ;;
        *)        _m_proto="=https" ;;
      esac
      set -- -q -gfsS --noproxy '*' --proto "$_m_proto" --max-redirs 0 --max-time 8 --max-filesize 262144 -w '\n%{http_code}'
      if [ -n "$RESOLVE_OPT" ]; then
        set -- "$@" --resolve "$RESOLVE_OPT"
      fi
      if [ -n "$CA_F" ]; then
        check_trusted_ro_file "$CA_F" || fail_derp "metrics_untrusted_ca_cert"
        set -- "$@" --cacert "$CA_F"
      fi

      M_STATE="skip"; M_CLIENTS="-"; M_AK="-"; M_CERT_D="-"
      _c_rc=0
      if [ -n "$TOK_VAL" ]; then
        _m_raw=$(printf 'header = "Authorization: Bearer %s"\n' "$TOK_VAL" | curl "$@" -K - -- "$M_URL" 2>/dev/null) || _c_rc=$?
      else
        _m_raw=$(curl "$@" -- "$M_URL" 2>/dev/null) || _c_rc=$?
      fi
      if [ "$_c_rc" -ne 0 ]; then
        if [ "$_c_rc" -eq 7 ] && [ "$DECLARED" = "0" ] && [ "$REQ_METRICS" = "0" ]; then
          M_STATE="skip"
        else
          fail_derp "metrics_scrape_failed_curl_${_c_rc}"
        fi
      else
        _m_http=$(printf '%s\n' "$_m_raw" | tail -n 1)
        case "$_m_http" in
          200) ;;
          ""|*[!0-9]*) fail_derp "metrics_unexpected_http_bad" ;;
          *) fail_derp "metrics_unexpected_http_${_m_http}" ;;
        esac
        _m_body=$(printf '%s\n' "$_m_raw" | sed '$d')
        [ -n "$_m_body" ] || fail_derp "metrics_empty_body"
        _dm_parsed=$(printf '%s\n' "$_m_body" | LC_ALL=C awk -v want_ver="$VER" -v req_auth="$REQ_AUTH" -v min_keys="$MIN_KEYS" -v min_cert_days="$MIN_CERT_DAYS" '
          function fail_m(msg) { print "ERR:" msg; failed = 1; exit 0 }
          function parse_all_labels(lstr, out_map,   rem, eq, key, val, ch, esc, out, rest, i, found) {
            rem = lstr
            gsub(/^[ \t]+|[ \t]+$/, "", rem)
            while (rem != "") {
              eq = index(rem, "=")
              if (eq <= 1) return 0
              key = substr(rem, 1, eq - 1)
              gsub(/^[ \t]+|[ \t]+$/, "", key)
              if (key !~ /^[a-zA-Z_][a-zA-Z0-9_]*$/) return 0
              rem = substr(rem, eq + 1)
              sub(/^[ \t]+/, "", rem)
              if (substr(rem, 1, 1) != "\"") return 0
              rem = substr(rem, 2)
              out = ""; esc = 0; val = ""; rest = ""; found = 0
              for (i = 1; i <= length(rem); i++) {
                ch = substr(rem, i, 1)
                if (esc) {
                  if (ch == "\\" || ch == "\"") out = out ch
                  else if (ch == "n") out = out "\n"
                  else return 0
                  esc = 0
                } else if (ch == "\\") {
                  esc = 1
                } else if (ch == "\"") {
                  val = out; rest = substr(rem, i + 1); found = 1; break
                } else {
                  out = out ch
                }
              }
              if (!found) return 0
              if (key in out_map) return 0
              out_map[key] = val
              sub(/^[ \t]+/, "", rest)
              if (rest == "") { rem = ""; break }
              if (substr(rest, 1, 1) != ",") return 0
              rem = substr(rest, 2)
              gsub(/^[ \t]+/, "", rem)
            }
            return 1
          }
          function is_uint(s) { return (length(s) >= 1 && length(s) <= 18 && s ~ /^(0|[1-9][0-9]*)$/) }
          function is_fin_num(s) { return (s ~ /^[+-]?([0-9]+([.][0-9]*)?|[.][0-9]+)([eE][+-]?[0-9]+)?$/) }
          function clear_map(m,   k) { for (k in m) delete m[k] }
          {
            line = $0
            if (line ~ /^[ \t]*$/ || line ~ /^[ \t]*#/) next
            sub(/^[ \t]+/, "", line)
            sub(/[ \t]+$/, "", line)
            if (!match(line, /^[a-zA-Z_:][a-zA-Z0-9_:]*/)) fail_m("metrics_corrupt")
            name = substr(line, RSTART, RLENGTH)
            rest = substr(line, RLENGTH + 1)
            has_lbl = 0; lstr = ""; after = rest
            if (substr(rest, 1, 1) == "{") {
              has_lbl = 1
              in_q = 0; esc = 0; cpos = 0
              for (i = 2; i <= length(rest); i++) {
                ch = substr(rest, i, 1)
                if (in_q) {
                  if (esc) esc = 0
                  else if (ch == "\\") esc = 1
                  else if (ch == "\"") in_q = 0
                } else {
                  if (ch == "\"") in_q = 1
                  else if (ch == "}") { cpos = i; break }
                }
              }
              if (cpos == 0) fail_m("metrics_corrupt")
              lstr = substr(rest, 2, cpos - 2)
              after = substr(rest, cpos + 1)
            }
            if (after !~ /^[ \t]+/) fail_m("metrics_corrupt")
            sub(/^[ \t]+/, "", after)
            nt = split(after, toks, /[ \t]+/)
            if (nt < 1 || nt > 2) fail_m("metrics_corrupt")
            if (nt == 2 && toks[2] !~ /^-?[0-9]+$/) fail_m("metrics_corrupt")
            vr = toks[1]
            if (!is_fin_num(vr)) fail_m("metrics_corrupt")

            if (name == "keel_derper_build_info") {
              if (saw_bi || !has_lbl || vr + 0 != 1) fail_m("metrics_ver_mismatch")
              clear_map(lm)
              if (!parse_all_labels(lstr, lm) || !("version" in lm)) fail_m("metrics_ver_mismatch")
              bv = lm["version"]
              if (length(bv) < 1 || length(bv) > 64 || bv !~ /^[A-Za-z0-9._+-]+$/) fail_m("metrics_ver_mismatch")
              saw_bi = 1; bi_ver = bv
              next
            }
            if (name == "keel_derper_reloads_total") {
              if (!has_lbl) fail_m("metrics_corrupt")
              clear_map(lm)
              if (!parse_all_labels(lstr, lm) || !("target" in lm) || !("result" in lm)) fail_m("metrics_corrupt")
              if (!is_uint(vr)) fail_m("metrics_corrupt")
              rk = lm["target"] ":" lm["result"]
              if (rk in reloads) fail_m("metrics_corrupt")
              reloads[rk] = vr + 0
              next
            }
            if (!has_lbl) {
              if (name == "keel_derper_authorized_keys" || name == "keel_derper_clients_active") {
                if (name in vals) fail_m("metrics_corrupt")
                if (!is_uint(vr)) fail_m("metrics_corrupt")
                vals[name] = vr + 0
              } else if (name == "keel_derper_tls_cert_remaining_seconds") {
                if (name in vals) fail_m("metrics_corrupt")
                cert_num = vr + 0
                if (cert_num != cert_num || cert_num - cert_num != 0 || cert_num > 365000 * 86400) fail_m("metrics_corrupt")
                vals[name] = cert_num
              }
            }
          }
          END {
            if (failed) exit 0
            if (!saw_bi || want_ver == "unknown" || bi_ver != want_ver) { print "ERR:metrics_ver_mismatch"; exit 0 }
            if (req_auth == "1") {
              if (!("keel_derper_authorized_keys" in vals)) { print "ERR:metrics_missing_auth_keys"; exit 0 }
              if (vals["keel_derper_authorized_keys"] < min_keys + 0) { print "ERR:metrics_low_auth_keys"; exit 0 }
            }
            if (!("keel_derper_tls_cert_remaining_seconds" in vals)) { print "ERR:metrics_missing_cert_remaining"; exit 0 }
            cert_rem = vals["keel_derper_tls_cert_remaining_seconds"]
            if (cert_rem < (min_cert_days + 0) * 86400) { print "ERR:metrics_cert_expiring"; exit 0 }
            if (!("tls:err" in reloads) || !("authorized_keys:err" in reloads)) { print "ERR:metrics_missing_reload_err"; exit 0 }
            if (reloads["tls:err"] != 0) { print "ERR:metrics_reload_err_tls"; exit 0 }
            if (reloads["authorized_keys:err"] != 0) { print "ERR:metrics_reload_err_authkeys"; exit 0 }
            clients_out = ("keel_derper_clients_active" in vals) ? vals["keel_derper_clients_active"] : "-"
            ak_out = ("keel_derper_authorized_keys" in vals) ? vals["keel_derper_authorized_keys"] : "-"
            cert_days = int(cert_rem / 86400)
            printf "OK %s %s %d\n", clients_out, ak_out, cert_days
          }
        ')
        case "$_dm_parsed" in
          OK\ *)
            set -f
            set -- $_dm_parsed
            set +f
            M_STATE="ok"
            M_CLIENTS="${2:--}"
            M_AK="${3:--}"
            M_CERT_D="${4:--}"
            ;;
          ERR:*)
            fail_derp "${_dm_parsed#ERR:}"
            ;;
          *)
            fail_derp "metrics_corrupt"
            ;;
        esac
      fi
      echo "OK $RSS $FDS $VER $AK_COUNT $M_STATE $M_CLIENTS $M_AK $M_CERT_D"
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
      _ddom="${6:-}"
      case "$_dh" in
        ""|-*|*[!a-zA-Z0-9._-]*) echo "ERROR: Invalid host in FLEET_DERP_RELAYS: $_dh" >&2; exit 2 ;;
      esac
      case "$_di" in
        systemd|openrc|freebsd|dinit) ;;
        *) echo "ERROR: Invalid init system '$_di' in FLEET_DERP_RELAYS" >&2; exit 2 ;;
      esac
      case "$_dsvc" in
        ""|-*|*[!a-zA-Z0-9._@-]*) echo "ERROR: Invalid service in FLEET_DERP_RELAYS: $_dsvc" >&2; exit 2 ;;
      esac
      if [ -n "$_ddom" ]; then
        case "$_ddom" in
          -*|.*|*.|*..*|*[!A-Za-z0-9.-]*) echo "ERROR: Invalid domain '$_ddom' in FLEET_DERP_RELAYS" >&2; exit 2 ;;
        esac
      fi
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
            ssh_stdin_exec "$_dh" "sudo -n sh -s '$_di' '$_dsvc' '$FLEET_MIN_NODES_ONLINE' '$DERP_REQ_AUTH' '$_ddom' '$REQ_DERP_METRICS' '$DERP_METRICS_PORT_OVR' '$DERP_METRICS_TOK_OVR' '$DERP_METRICS_CA_OVR' '$MIN_CERT_DAYS'" < "$TMPD/derp-check.sh" > "$TMPD/derp-${_dr_idx}.out" 2>/dev/null &
          else
            ssh_stdin_exec "$_dh" "sh -s '$_di' '$_dsvc' '$FLEET_MIN_NODES_ONLINE' '$DERP_REQ_AUTH' '$_ddom' '$REQ_DERP_METRICS' '$DERP_METRICS_PORT_OVR' '$DERP_METRICS_TOK_OVR' '$DERP_METRICS_CA_OVR' '$MIN_CERT_DAYS'" < "$TMPD/derp-check.sh" > "$TMPD/derp-${_dr_idx}.out" 2>/dev/null &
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
    derp_metrics_ok=0
    derp_metrics_skip=0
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
          d_rss="${2:-0}"; d_fd="${3:-0}"; d_ver="${4:-unknown}"; d_ak="${5:--}"; d_m_state="${6:-missing}"
          case "$d_rss$d_fd" in
            *[!0-9]*|"")
              derp_bad="${derp_bad:+$derp_bad, }${_dh}(bad_stats)"
              set -f
              continue
              ;;
          esac
          case "$d_m_state" in
            ok|skip) ;;
            *)
              derp_bad="${derp_bad:+$derp_bad, }${_dh}(bad_metrics)"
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
            if [ "$d_m_state" = "ok" ]; then
              derp_metrics_ok=$((derp_metrics_ok + 1))
            else
              derp_metrics_skip=$((derp_metrics_skip + 1))
            fi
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

    if [ "$derp_metrics_ok" -eq "$DERP_EXPECTED" ]; then
      derp_metrics_lbl="metrics=ok"
    elif [ "$derp_metrics_skip" -eq "$DERP_EXPECTED" ]; then
      derp_metrics_lbl="metrics=skip"
    else
      derp_metrics_lbl="metrics=ok(${derp_metrics_ok}/${DERP_EXPECTED},skip=${derp_metrics_skip})"
    fi

    if [ "$DERP_EXPECTED" -eq 0 ]; then
      :
    elif [ "$derp_ok" = "$DERP_EXPECTED" ] && [ -z "$derp_bad" ] && [ -z "$derp_ver_drift" ]; then
      ok "derp keel-derper (${DERP_EXPECTED})" "${DERP_EXPECTED}/${DERP_EXPECTED} ver=${derp_ver:-?} max_rss=${derp_max_rss}kB max_fd=${derp_max_fd} auth_keys=${derp_min_ak:--} ${derp_metrics_lbl}"
    elif [ "$derp_ok" = "$DERP_EXPECTED" ] && [ -z "$derp_bad" ]; then
      bad "derp keel-derper (${DERP_EXPECTED})" "${DERP_EXPECTED}/${DERP_EXPECTED} version_drift (${derp_ver} vs ${derp_ver_drift}) max_rss=${derp_max_rss}kB max_fd=${derp_max_fd} ${derp_metrics_lbl}"
    else
      bad "derp keel-derper (${DERP_EXPECTED})" "${derp_ok}/${DERP_EXPECTED} bad: ${derp_bad:-unknown}"
    fi
  fi

  if [ "$VERBOSE" = "1" ]; then
    printf '\n%-8s %-7s %-10s %9s %4s %9s %5s %-7s %-19s %-10s %s\n' "NODE" "VER" "UPTIME" "RSS_KB" "FD" "UDP_DROPS" "TUN_Q" "MTU_BH" "APK" "SPLIT_DNS" "SSHD"
    set -f
    for n in $FLEET_NODES; do
      set +f
      line=$(cat "$TMPD/$n.out" 2>/dev/null || echo "no_output")
      case "$line" in
        OK\ *)
          set -f
          set -- $line
          set +f
          v_tun_q="-"
          v_mtu_bh="-"
          if [ "${10:-}" = "ok" ]; then
            v_tun_q="${11:--}"
            _v_det="${13:-0}"
            _v_clr="${14:-0}"
            case "$_v_det" in ""|*[!0-9]*) _v_det=0 ;; esac
            case "$_v_clr" in ""|*[!0-9]*) _v_clr=0 ;; esac
            _v_act=0
            if [ "$_v_det" -gt "$_v_clr" ]; then
              _v_act=$((_v_det - _v_clr))
            fi
            v_mtu_bh="${_v_act}/${_v_det}"
          fi
          printf '%-8s %-7s %-10s %9s %4s %9s %5s %-7s %-19s %-10s %s\n' "$n" "${4:-?}" "${5:--}" "${2:-?}" "${3:-?}" "${6:-?}" "$v_tun_q" "$v_mtu_bh" "${7:--}" "${9:--}" "${8:--}"
          ;;
        *)
          printf '%-8s %-7s %-10s %9s %4s %9s %5s %-7s %-19s %-10s %s\n' "$n" "ERR" "-" "-" "-" "-" "-" "-" "-" "-" "$line"
          ;;
      esac
      set -f
    done
    set +f
    if [ -n "$DERP_RELAYS_CFG" ] && [ "$DERP_EXPECTED" -gt 0 ]; then
      printf '\n%-8s %-15s %-7s %9s %4s %-9s %-7s %s\n' "DERP" "SERVICE" "VER" "RSS_KB" "FD" "AUTH_KEYS" "CERT_D" "METRICS"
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
            printf '%-8s %-15s %-7s %9s %4s %-9s %-7s %s\n' "$_dh" "$_dsvc" "${4:-?}" "${2:-?}" "${3:-?}" "${5:--}" "${9:--}" "${6:--}"
            ;;
          *)
            printf '%-8s %-15s %-7s %9s %4s %-9s %-7s %s\n' "$_dh" "$_dsvc" "ERR" "-" "-" "-" "-" "$line"
            ;;
        esac
        set -f
      done
      set +f
    fi
  fi
fi

exit "$FAIL"
