#!/bin/sh
# Control-plane status, failover, and failback automation.
# Requires a populated private/fleet.env or scripts/fleet.env (copy from scripts/fleet.env.example) or KEEL_FLEET_ENV.
# Usage:
#   hs-failover.sh status
#   hs-failover.sh failover [--to <standby-host>] [--dry-run] [--yes]
#   hs-failover.sh failback [--from <standby-host>] [--dry-run] [--yes]
#   hs-failover.sh sync-derp-keys [--from <control-host>] [--dry-run]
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
DOMAIN=""
ZONE_NAME=""
PRIMARY_HOST=""
PRIMARY_IP=""
STANDBY_CN_HOST=""
STANDBY_CN_IP=""
STANDBY_INTL_HOST=""
STANDBY_INTL_IP=""
FAILBACK_TMPD=""
FAILBACK_STOPPED_SRC=""
FAILBACK_STARTED_PRIMARY=""
FAILBACK_PAUSED_PRIMARY=""
FAILBACK_DNS_ATTEMPTED=0
FAILOVER_PAUSED_PRIMARY=""
FAILOVER_PROMOTED_TARGET=""
FAILOVER_OTHER_STANDBY=""
FAILOVER_RESTART_PRIMARY=""
FAILOVER_DNS_ATTEMPTED=0
DERP_SYNC_TMPD=""

load_fleet_env() {
  local fe_path fe_mode
  if [ "$FLEET_ENV_DUAL_WARN" = "1" ]; then
    warn "both private/fleet.env and scripts/fleet.env exist; using private/fleet.env"
  fi
  case "$FLEET_ENV" in
    */*) fe_path="$FLEET_ENV" ;;
    *)   fe_path="./$FLEET_ENV" ;;
  esac
  if [ "$FLEET_ENV_EXPLICIT" = "1" ] || [ -e "$fe_path" ] || [ -L "$fe_path" ]; then
    if [ -L "$fe_path" ]; then
      echo "ERROR: Fleet inventory must not be a symlink: ${FLEET_ENV}" >&2
      exit 2
    fi
    if [ ! -f "$fe_path" ]; then
      echo "ERROR: Fleet inventory is not a regular file: ${FLEET_ENV}" >&2
      exit 2
    fi
    if [ ! -r "$fe_path" ]; then
      echo "ERROR: Fleet inventory exists but is not readable: ${FLEET_ENV}" >&2
      exit 2
    fi
    fe_mode=$(ls -ldL "$fe_path" 2>/dev/null | awk '{print $1}' || true)
    case "$fe_mode" in
      ""|????------*) ;;
      *)
        echo "ERROR: Fleet inventory '${FLEET_ENV}' has permissive mode (${fe_mode}); run: chmod 0600 '${FLEET_ENV}'" >&2
        exit 2
        ;;
    esac
    # shellcheck disable=SC1090
    . "$fe_path"
  fi
  DOMAIN="${HS_DOMAIN:-}"
  ZONE_NAME="${HS_ZONE_NAME:-}"
  PRIMARY_HOST="${HS_PRIMARY_HOST:-}"
  PRIMARY_IP="${HS_PRIMARY_IP:-}"
  STANDBY_CN_HOST="${HS_STANDBY_CN_HOST:-}"
  STANDBY_CN_IP="${HS_STANDBY_CN_IP:-}"
  STANDBY_INTL_HOST="${HS_STANDBY_INTL_HOST:-}"
  STANDBY_INTL_IP="${HS_STANDBY_INTL_IP:-}"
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
    SSH_OPTS="-o ConnectTimeout=8 -o BatchMode=yes -o ControlMaster=no -o ControlPath=none -o StrictHostKeyChecking=yes -o UserKnownHostsFile=${FLEET_SSH_KNOWN_HOSTS}"
  elif [ "${KEEL_ALLOW_SSH_TOFU:-0}" = "1" ]; then
    warn "KEEL_ALLOW_SSH_TOFU=1: SSH host-key checking is using TOFU (accept-new)"
    SSH_OPTS="-o ConnectTimeout=8 -o BatchMode=yes -o ControlMaster=no -o ControlPath=none -o StrictHostKeyChecking=accept-new"
  else
    die "FLEET_SSH_KNOWN_HOSTS is required for fail-closed SSH host-key checking (or set KEEL_ALLOW_SSH_TOFU=1 to explicitly opt in to TOFU)"
  fi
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

ssh_run_n() {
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

ssh_run_io() {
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

is_systemd_host() {
  in_word_list "$1" "${HS_SYSTEMD_HOSTS:-}"
}

is_sudo_host() {
  in_word_list "$1" "${HS_SUDO_HOSTS:-}"
}

require_fleet_env() {
  load_fleet_env
  [ "${FLEET_CONFIGURED:-0}" = "1" ] || die "Fleet inventory not configured (${FLEET_ENV}). Copy scripts/fleet.env.example to private/fleet.env and chmod 0600 (or set KEEL_FLEET_ENV)."
  [ -n "$DOMAIN" ] && [ -n "$ZONE_NAME" ] && [ -n "$PRIMARY_HOST" ] && [ -n "$PRIMARY_IP" ] \
    && [ -n "$STANDBY_CN_HOST" ] && [ -n "$STANDBY_CN_IP" ] \
    && [ -n "$STANDBY_INTL_HOST" ] && [ -n "$STANDBY_INTL_IP" ] \
    && [ -n "${FLEET_MIN_NODES_ONLINE:-}" ] \
    || die "fleet.env is missing required control-plane variables"
  for _hf_dom in "$DOMAIN" "$ZONE_NAME"; do
    case "$_hf_dom" in
      -*|.*|*.|*..*|*[!A-Za-z0-9.-]*|"")
        die "Invalid domain/zone name '$_hf_dom' in fleet.env"
        ;;
    esac
  done
  for _hf_ip in "$PRIMARY_IP" "$STANDBY_CN_IP" "$STANDBY_INTL_IP"; do
    case "$_hf_ip" in
      *[!0-9A-Fa-f:.]*|"")
        die "Invalid control IP '$_hf_ip' in fleet.env"
        ;;
    esac
  done
  for _hf_host in "$PRIMARY_HOST" "$STANDBY_CN_HOST" "$STANDBY_INTL_HOST"; do
    case "$_hf_host" in
      -*|*@*@*|*@|*:*|@*|*[!A-Za-z0-9.@_:-]*|"")
        die "Invalid control host '$_hf_host' in fleet.env"
        ;;
    esac
    validate_ssh_target "$(ssh_target_for "$_hf_host")"
  done
}

if [ -n "${HS_FAILOVER_LOCK_DIR:-}" ]; then
  FAILOVER_LOCK_DIR="$HS_FAILOVER_LOCK_DIR"
elif [ "$(id -u)" = "0" ]; then
  FAILOVER_LOCK_DIR="/var/run/keelscale-hs-failover.lock"
else
  _lock_base="${XDG_RUNTIME_DIR:-${HOME:-}/.cache}"
  [ -n "$_lock_base" ] || { printf '[hs-failover] ERROR: cannot determine a private runtime directory for the failover lock\n' >&2; exit 1; }
  mkdir -p -m 0700 "$_lock_base" 2>/dev/null || true
  FAILOVER_LOCK_DIR="$_lock_base/keelscale-hs-failover.lock"
fi
FAILOVER_LOCK_HELD=0

acquire_failover_lock() {
  local pid attempts=0 owner=""
  while [ "$attempts" -lt 2 ]; do
    if mkdir -m 0700 "$FAILOVER_LOCK_DIR" 2>/dev/null; then
      printf '%s\n' "$$" > "$FAILOVER_LOCK_DIR/pid"
      FAILOVER_LOCK_HELD=1
      return 0
    fi
    [ -L "$FAILOVER_LOCK_DIR" ] && die "Refusing symlinked failover lock: $FAILOVER_LOCK_DIR"
    [ -d "$FAILOVER_LOCK_DIR" ] || die "Failover lock path is not a directory: $FAILOVER_LOCK_DIR"
    owner=$(ls -nd "$FAILOVER_LOCK_DIR" 2>/dev/null | awk '{print $3}' || true)
    [ "$owner" = "$(id -u)" ] || die "Refusing failover lock not owned by current user (owner=$owner): $FAILOVER_LOCK_DIR"
    if [ -f "$FAILOVER_LOCK_DIR/pid" ] && [ ! -L "$FAILOVER_LOCK_DIR/pid" ]; then
      pid=$(cat "$FAILOVER_LOCK_DIR/pid" 2>/dev/null || true)
      case "$pid" in
        ''|*[!0-9]*)
          # A writer may have truncated/created the file and not yet written its PID.
          sleep 0.5
          pid=$(cat "$FAILOVER_LOCK_DIR/pid" 2>/dev/null || true)
          case "$pid" in
            ''|*[!0-9]*) die "Failover lock has an empty or invalid pid file; refusing to preempt: $FAILOVER_LOCK_DIR" ;;
          esac
          ;;
      esac
      if kill -0 "$pid" 2>/dev/null; then
        die "Another hs-failover operation is running (pid $pid, lock $FAILOVER_LOCK_DIR)"
      fi
      rm -f "$FAILOVER_LOCK_DIR/pid" 2>/dev/null || true
      rmdir "$FAILOVER_LOCK_DIR" 2>/dev/null || true
      attempts=$((attempts + 1))
      continue
    fi
    # Empty directory may be a winner between mkdir and pid write; wait and re-read once.
    sleep 0.5
    if [ -f "$FAILOVER_LOCK_DIR/pid" ] && [ ! -L "$FAILOVER_LOCK_DIR/pid" ]; then
      pid=$(cat "$FAILOVER_LOCK_DIR/pid" 2>/dev/null || true)
      case "$pid" in
        ''|*[!0-9]*) die "Failover lock has an empty or invalid pid file; refusing to preempt: $FAILOVER_LOCK_DIR" ;;
        *)
          if kill -0 "$pid" 2>/dev/null; then
            die "Another hs-failover operation is running (pid $pid, lock $FAILOVER_LOCK_DIR)"
          fi
          ;;
      esac
      rm -f "$FAILOVER_LOCK_DIR/pid" 2>/dev/null || true
      rmdir "$FAILOVER_LOCK_DIR" 2>/dev/null || true
      attempts=$((attempts + 1))
      continue
    fi
    die "Failover lock directory has no pid file; refusing to preempt: $FAILOVER_LOCK_DIR"
  done
  die "Another hs-failover operation holds the lock: $FAILOVER_LOCK_DIR"
}

stop_headscale_verified() {
  local host="$1" i=0 state=""
  if is_systemd_host "$host"; then
    run_root "$host" 'systemctl stop headscale' >/dev/null 2>&1 || true
    while [ "$i" -lt 15 ]; do
      state=$(run_root "$host" 'systemctl is-active headscale 2>/dev/null || true' 2>/dev/null || echo err)
      case "$state" in
        active|activating|deactivating|reloading) ;;
        *) return 0 ;;
      esac
      sleep 1
      i=$((i + 1))
    done
    return 1
  fi
  run_root "$host" 'rc-service headscale stop >/dev/null 2>&1 || true' >/dev/null 2>&1 || true
  while [ "$i" -lt 15 ]; do
    state=$(run_root "$host" 'if pgrep -x headscale >/dev/null 2>&1 || pidof headscale >/dev/null 2>&1; then echo running; else echo stopped; fi' 2>/dev/null || echo err)
    [ "$state" = "stopped" ] && return 0
    sleep 1
    i=$((i + 1))
  done
  return 1
}

headscale_active_on_host() {
  local host="$1" out=""
  if is_systemd_host "$host"; then
    out=$(run_root "$host" 'systemctl is-active headscale 2>/dev/null || true') || die "cannot probe headscale state on $host"
    case "$out" in
      active|activating|deactivating|reloading) return 0 ;;
      inactive|failed|unknown|"") : ;;
      *) die "unexpected headscale state on $host: $out" ;;
    esac
  fi
  out=$(run_root "$host" '
    hs_uid=$(id -u headscale 2>/dev/null || true)
    hs_active=0
    for p in $(pgrep -x headscale 2>/dev/null || pidof headscale 2>/dev/null || true); do
      _uid=""
      _zombie=0
      if [ -r "/proc/$p/status" ]; then
        while read -r _k _v _rest; do
          case "$_k" in
            Uid:) _uid="$_v" ;;
            State:) case "$_v" in Z*) _zombie=1 ;; esac ;;
          esac
        done < "/proc/$p/status" 2>/dev/null || true
      elif [ -r "/proc/$p/stat" ]; then
        _st=$(awk "{print \$3}" "/proc/$p/stat" 2>/dev/null || true)
        if [ "$_st" = "Z" ]; then _zombie=1; fi
      fi
      if [ -z "$_uid" ]; then
        _uid=$(ps -o uid= -p "$p" 2>/dev/null | tr -d " " || true)
      fi
      if [ "$_zombie" = "0" ]; then
        _zst=$(ps -o stat= -p "$p" 2>/dev/null | tr -d " " || true)
        case "$_zst" in Z*) _zombie=1 ;; esac
      fi
      if [ "$_zombie" = "0" ]; then
        if [ "$_uid" = "0" ] || { [ -n "$hs_uid" ] && [ "$_uid" = "$hs_uid" ]; }; then
          hs_active=1
          break
        fi
      fi
    done
    [ "$hs_active" = "1" ] && echo active || echo inactive
  ') || die "cannot probe headscale process on $host"
  case "$out" in
    active) return 0 ;;
    inactive) return 1 ;;
    *) die "unexpected headscale process state on $host: $out" ;;
  esac
}

restore_primary_pre_failback_db() {
  local host="$1"
  run_root "$host" '
    restored=absent
    if [ -f /var/lib/headscale/db.sqlite.pre-failback ] && [ ! -L /var/lib/headscale/db.sqlite.pre-failback ]; then
      rm -f /var/lib/headscale/db.sqlite-wal /var/lib/headscale/db.sqlite-shm
      mv -f /var/lib/headscale/db.sqlite.pre-failback /var/lib/headscale/db.sqlite
      chmod 600 /var/lib/headscale/db.sqlite
      restored=restored
    fi
    if [ -f /var/lib/headscale/noise_private.key.pre-failback ] && [ ! -L /var/lib/headscale/noise_private.key.pre-failback ]; then
      mv -f /var/lib/headscale/noise_private.key.pre-failback /var/lib/headscale/noise_private.key
      chmod 600 /var/lib/headscale/noise_private.key
      restored=restored
    fi
    if [ -d /var/lib/headscale/pre-failback-config ] && [ ! -L /var/lib/headscale/pre-failback-config ]; then
      rm -rf /etc/headscale/config.yaml /etc/headscale/acl.hujson /etc/headscale/derp.yaml /etc/headscale/policies
      for item in config.yaml acl.hujson derp.yaml policies; do
        if [ -e "/var/lib/headscale/pre-failback-config/$item" ]; then
          cp -Rp "/var/lib/headscale/pre-failback-config/$item" /etc/headscale/
        fi
      done
      rm -rf /var/lib/headscale/pre-failback-config
      restored=restored
    fi
    echo "$restored"
  ' 2>/dev/null
}

cleanup_failover() {
  local tmpd="$FAILBACK_TMPD" stopped="$FAILBACK_STOPPED_SRC" started="$FAILBACK_STARTED_PRIMARY" derp_tmpd="$DERP_SYNC_TMPD"
  local fb_paused="$FAILBACK_PAUSED_PRIMARY" fb_dns_attempted="$FAILBACK_DNS_ATTEMPTED"
  local fo_paused="$FAILOVER_PAUSED_PRIMARY" fo_target="$FAILOVER_PROMOTED_TARGET" fo_other="$FAILOVER_OTHER_STANDBY" fo_restart="$FAILOVER_RESTART_PRIMARY" fo_dns_attempted="$FAILOVER_DNS_ATTEMPTED"
  local abort_unsafe=0 restored=""
  FAILBACK_TMPD=""
  FAILBACK_STOPPED_SRC=""
  FAILBACK_STARTED_PRIMARY=""
  FAILBACK_PAUSED_PRIMARY=""
  FAILBACK_DNS_ATTEMPTED=0
  FAILOVER_PAUSED_PRIMARY=""
  FAILOVER_PROMOTED_TARGET=""
  FAILOVER_OTHER_STANDBY=""
  FAILOVER_RESTART_PRIMARY=""
  FAILOVER_DNS_ATTEMPTED=0
  DERP_SYNC_TMPD=""
  if [ -n "$tmpd" ]; then
    rm -rf "$tmpd"
  fi
  if [ -n "$derp_tmpd" ]; then
    rm -rf "$derp_tmpd"
  fi
  if [ -n "$started" ]; then
    # Failback aborted after replacing/starting the primary DB. If a DNS update
    # was attempted, a timed-out or transport-dropped request may still land
    # asynchronously after any single immediate read. Never preserve or restart
    # both sides automatically on that ambiguity: leave the primary running and
    # source stopped for manual reconciliation instead of risking split-brain.
    local fb_rollback_ok=1
    if [ "$fb_dns_attempted" = "1" ]; then
      warn "CRITICAL: failback interrupted after DNS update attempt; leaving primary $started running and source $stopped stopped; an in-flight DNS PUT may still land after a single read, so manual intervention is required"
      fb_rollback_ok=0
      abort_unsafe=1
    fi
    if [ "$fb_rollback_ok" = "1" ]; then
      warn "failback aborted before DNS switch; stopping headscale on $started..."
      if stop_headscale_verified "$started"; then
        restored=$(restore_primary_pre_failback_db "$started" || echo error)
        warn "primary $started stopped; pre-failback DB restore=$restored"
        if [ "$restored" != "restored" ] && [ "$restored" != "absent" ]; then
          warn "CRITICAL: failed to restore pre-failback DB on $started"
          abort_unsafe=1
        fi
      else
        warn "CRITICAL: failed to stop headscale on $started; leaving source $stopped stopped to avoid split-brain"
        abort_unsafe=1
      fi
    fi
  fi
  if [ -n "$stopped" ]; then
    if [ "$abort_unsafe" = "1" ]; then
      warn "not restarting headscale on $stopped because primary stop/restore was unsafe; manual intervention required"
    else
      warn "failback interrupted before DNS switch; restarting headscale on $stopped..."
      if is_systemd_host "$stopped"; then
        if is_sudo_host "$stopped"; then
          ssh_run_n "$stopped" 'sudo -n sh -c "rm -rf /var/run/hs-failback-stage; systemctl start headscale"' 2>/dev/null || true
        else
          ssh_run_n "$stopped" 'rm -rf /var/run/hs-failback-stage; systemctl start headscale' 2>/dev/null || true
        fi
      elif is_sudo_host "$stopped"; then
        ssh_run_n "$stopped" 'sudo -n sh -c "rm -rf /var/run/hs-failback-stage; rc-service headscale start"' 2>/dev/null || true
      else
        ssh_run_n "$stopped" 'rm -rf /var/run/hs-failback-stage; rc-service headscale start' 2>/dev/null || true
      fi
    fi
  fi
  local fo_rollback_ok=1
  if [ "$fo_dns_attempted" = "1" ] && { [ -n "$fo_restart" ] || [ -n "$fo_paused" ] || [ -n "$fo_target" ]; }; then
    # A failed update call may still have an in-flight remote PUT (urllib timeout
    # is 15s). A single authoritative read, or even several, cannot prove no
    # delayed write is pending, so never unfence/unpause automatically after a
    # DNS update was attempted; keep the primary fenced for manual intervention.
    warn "CRITICAL: failover interrupted during/after DNS update attempt; leaving $PRIMARY_HOST fenced and promotion markers intact to avoid split-brain; an in-flight DNS PUT may still land, so manual intervention is required"
    fo_rollback_ok=0
  fi
  if [ "$fo_rollback_ok" = "1" ] && { [ -n "$fo_target" ] || [ -n "$fo_other" ]; }; then
    warn "failover aborted before DNS cutover; clearing promotion markers..."
    if [ -n "$fo_target" ]; then
      run_root "$fo_target" 'rm -f /etc/headscale/PROMOTED_PRIMARY' 2>/dev/null \
        || warn "failed to clear PROMOTED_PRIMARY on $fo_target"
    fi
    if [ -n "$fo_other" ]; then
      run_root "$fo_other" 'rm -f /etc/headscale/PROMOTED_PRIMARY' 2>/dev/null \
        || warn "failed to clear stale PROMOTED_PRIMARY on $fo_other"
    fi
  fi
  if [ "$fo_rollback_ok" = "1" ] && [ -n "$fo_restart" ]; then
    warn "failover aborted before DNS cutover; restarting headscale on $fo_restart..."
    if is_systemd_host "$fo_restart"; then
      run_root "$fo_restart" 'systemctl start headscale' 2>/dev/null \
        || warn "failed to restart headscale on $fo_restart"
    else
      run_root "$fo_restart" 'rc-service headscale start' 2>/dev/null \
        || warn "failed to restart headscale on $fo_restart"
    fi
  fi
  if [ "$fo_rollback_ok" = "1" ] && [ -n "$fo_paused" ]; then
    warn "failover aborted before DNS cutover; restoring standby sync guard on $fo_paused..."
    run_root "$fo_paused" 'rm -f /etc/headscale/SYNC_PAUSED; if [ -f /etc/crontabs/root ]; then sed -i "s/^# PAUSED_BY_FAILOVER # //" /etc/crontabs/root; fi' 2>/dev/null \
      || warn "failed to restore standby sync guard on $fo_paused"
  fi
  if [ -n "$fb_paused" ] && [ "$abort_unsafe" = "0" ]; then
    warn "failback aborted before DNS cutover; restoring standby sync guard on $fb_paused..."
    run_root "$fb_paused" 'rm -f /etc/headscale/SYNC_PAUSED; if [ -f /etc/crontabs/root ]; then sed -i "s/^# PAUSED_BY_FAILOVER # //" /etc/crontabs/root; fi' 2>/dev/null \
      || warn "failed to restore standby sync guard on $fb_paused"
  fi
  if [ "$FAILOVER_LOCK_HELD" = "1" ]; then
    rm -f "$FAILOVER_LOCK_DIR/pid" 2>/dev/null || true
    rmdir "$FAILOVER_LOCK_DIR" 2>/dev/null || true
    FAILOVER_LOCK_HELD=0
  fi
}
trap cleanup_failover EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 141' PIPE
trap 'exit 143' TERM

local_sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

log()  { printf '[hs-failover] %s\n' "$*"; }
warn() { printf '[hs-failover] WARN: %s\n' "$*" >&2; }
die()  { printf '[hs-failover] ERROR: %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<EOF
Usage:
  $0 status
  $0 failover [--to ${STANDBY_CN_HOST:-<standby-cn>}|${STANDBY_INTL_HOST:-<standby-intl>}] [--dry-run] [--yes]
  $0 failback [--from ${STANDBY_CN_HOST:-<standby-cn>}|${STANDBY_INTL_HOST:-<standby-intl>}] [--dry-run] [--yes]
  $0 sync-derp-keys [--from <control-host>] [--dry-run]
EOF
  exit "${1:-2}"
}

host_ip() {
  if [ "$1" = "$PRIMARY_HOST" ]; then
    echo "$PRIMARY_IP"
  elif [ "$1" = "$STANDBY_CN_HOST" ]; then
    echo "$STANDBY_CN_IP"
  elif [ "$1" = "$STANDBY_INTL_HOST" ]; then
    echo "$STANDBY_INTL_IP"
  else
    die "Unknown control host: $1"
  fi
}

run_root() {
  # $1 = control host, $2 = sh -eu script string (no stdin needed)
  local h="$1" cmd="$2"
  case "$cmd" in
    *"'"*) die "Internal error: remote command contains literal single quote" ;;
  esac
  if is_sudo_host "$h"; then
    ssh_run_n "$h" "sudo -n sh -eu -c '$cmd'"
  else
    ssh_run_n "$h" "sh -eu -c '$cmd'"
  fi
}

resolve_ha_script() {
  local h="$1" p
  p=$(run_root "$h" "ha=\"\"; for cand in /usr/local/bin/keel-control-ha.sh /usr/local/sbin/keel-control-ha.sh; do if [ -x \"\$cand\" ]; then ha=\"\$cand\"; break; fi; done; printf '%s' \"\$ha\"" 2>/dev/null || true)
  case "$p" in
    /usr/local/bin/keel-control-ha.sh|/usr/local/sbin/keel-control-ha.sh) printf '%s' "$p" ;;
    *) return 1 ;;
  esac
}

cf_api_op() {
  # Execute Cloudflare DNS read/update inside remote python3 reading /root/.secrets/cf.ini.
  # Never emits API token. Outputs key=value lines on stdout.
  # $1 = control host, $2 = read|update, $3 = new_ip (for update)
  local h="$1" op="$2" new_ip="${3:-}"
  case "$op$ZONE_NAME$DOMAIN$new_ip" in
    *"'"*) die "Cloudflare API argument contains forbidden single quote" ;;
  esac
  local py_cmd="python3 - '$op' '$ZONE_NAME' '$DOMAIN' '$new_ip'"
  if is_sudo_host "$h"; then
    py_cmd="sudo -n $py_cmd"
  fi
  ssh_run_io "$h" "$py_cmd" <<'PY'
import json
import os
import stat
import sys
import urllib.error
import urllib.parse
import urllib.request

op, zone_name, domain, new_ip = sys.argv[1:5]
tok = ""
cf_ini = "/root/.secrets/cf.ini"
try:
    st = os.lstat(cf_ini)
except OSError as exc:
    sys.stderr.write(f"Cannot stat {cf_ini}: {exc}\n")
    sys.exit(2)
if not stat.S_ISREG(st.st_mode):
    sys.stderr.write(f"Refusing non-regular or symlink secret file: {cf_ini}\n")
    sys.exit(2)
if os.geteuid() == 0 and st.st_uid != 0:
    sys.stderr.write(f"Secret file must be owned by root: {cf_ini}\n")
    sys.exit(2)
if st.st_mode & 0o077:
    sys.stderr.write(f"Secret file permissions are too open (require 0600): {cf_ini}\n")
    sys.exit(2)
fd = os.open(cf_ini, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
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
        headers={
            "Authorization": "Bearer " + tok,
            "Content-Type": "application/json",
        },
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
        "cannot be managed by this failover script; set proxied=false first\n"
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
        {"type": "A", "name": domain, "content": new_ip, "ttl": r.get("ttl", 300), "proxied": False},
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
PY
}

cf_api_with_fallback() {
  # Try preferred host first, then remaining control hosts.
  local preferred="$1" op="$2" new_ip="${3:-}"
  local h err_log=""
  for h in "$preferred" "$PRIMARY_HOST" "$STANDBY_CN_HOST" "$STANDBY_INTL_HOST"; do
    if ! ssh_run_n "$h" 'true' 2>/dev/null; then
      err_log="${err_log}${h}:ssh_unreachable; "
      continue
    fi
    if out=$(cf_api_op "$h" "$op" "$new_ip" 2>&1); then
      printf '%s\n' "$out"
      return 0
    fi
    err_log="${err_log}${h}:$(printf '%s' "$out" | tr '\n' ' '); "
    # A failed update may have applied partially or raced another leader; never
    # replay the mutation against a second host/control plane.
    if [ "$op" = "update" ]; then break; fi
  done
  [ -n "$err_log" ] && printf '%s\n' "$err_log" >&2
  return 1
}

probe_host() {
  local h="$1" ip svc_cmd
  ip=$(host_ip "$h")
  if ! ssh_run_n "$h" 'true' 2>/dev/null; then
    printf '  %-7s (%-15s) ssh=DOWN\n' "$h" "$ip"
    return 1
  fi
  if is_systemd_host "$h"; then
    svc_cmd="systemctl is-active keel-control 2>/dev/null || echo inactive"
  else
    svc_cmd="rc-service keel-control status 2>/dev/null | head -n1 || echo unknown"
  fi
  local svc health health_ok nodes_cnt cn_health ha_status ha_role ha_leader
  svc=$(run_root "$h" "$svc_cmd" 2>/dev/null | tr '\n' ' ' | sed 's/[[:space:]]*$//' || echo "err")
  health=$(run_root "$h" "curl -fsS -m 6 --resolve $DOMAIN:443:$ip https://$DOMAIN/health 2>/dev/null || echo fail" 2>/dev/null || echo "fail")
  _ha_script=$(resolve_ha_script "$h" || true)
  if [ -n "$_ha_script" ]; then
    ha_status=$(run_root "$h" "$_ha_script status" 2>/dev/null | tr '\n' ' ' | sed 's/[[:space:]]*$//' || echo "ha_status_unavailable")
  else
    ha_status="ha_status_unavailable"
  fi
  ha_role=$(printf '%s\n' "$ha_status" | tr ' ' '\n' | sed -n 's/^role=//p' | head -n1)
  ha_leader=$(printf '%s\n' "$ha_status" | tr ' ' '\n' | sed -n 's/^leader=//p' | head -n1)
  health_ok=$(run_root "$h" "keel-control health" 2>/dev/null | python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
except Exception:
    print("err"); sys.exit(0)
print("ok" if d.get("status") == "ok" and d.get("manifestValid") is True else "fail")
' 2>/dev/null || echo "err")
  nodes_cnt=$(run_root "$h" "keel-control nodes list --json" 2>/dev/null | python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
except Exception:
    print(0); sys.exit(0)
print(len(d) if isinstance(d, list) else 0)
' 2>/dev/null || echo 0)
  if [ "$h" = "$STANDBY_INTL_HOST" ] && [ "$ha_role" != "leader" ]; then
    cn_health="blocked_expected"
  elif [ "$ha_role" != "leader" ]; then
    cn_health="standby"
  elif [ -n "${SMOKE_CN_PROBE_HOST:-}" ]; then
    cn_health=$(ssh_run_n "$SMOKE_CN_PROBE_HOST" "curl -fsS -m 6 --resolve $DOMAIN:443:$ip https://$DOMAIN/health 2>/dev/null || echo fail" 2>/dev/null || echo "${SMOKE_CN_PROBE_HOST}_ssh_err")
  else
    cn_health="skipped"
  fi
  printf '  %-7s (%-15s) svc=[%s] role=%s leader=%s health=[%s] cn=[%s] manifest=%s nodes=%s\n' \
    "$h" "$ip" "$svc" "${ha_role:-unknown}" "${ha_leader:-unknown}" "$health" "$cn_health" "$health_ok" "$nodes_cnt"
  if [ "$health_ok" != "ok" ] || [ -z "$ha_role" ]; then
    return 1
  fi
  if [ "$ha_role" = "leader" ]; then
    [ "$health" = '{"status":"pass"}' ]
  else
    [ "$ha_role" = "follower" ] && [ "$health" != '{"status":"pass"}' ]
  fi
}

flush_router_dnsmasq() {
  log "Flushing OpenWrt dnsmasq caches (best-effort)..."
  local rh
  set -f
  for rh in ${ROUTER_DNSMASQ_HOSTS:-}; do
    set +f
    run_root "$rh" '/etc/init.d/dnsmasq restart' 2>/dev/null \
      && log "  $rh dnsmasq restarted" \
      || warn "$rh dnsmasq restart failed/unreachable"
    set -f
  done
  set +f
}

poll_dns_1111() {
  local want="$1" i=0 answers="" uniq=""
  while [ "$i" -lt 15 ]; do
    answers=$(dig +short "$DOMAIN" @1.1.1.1 2>/dev/null | sed '/^$/d' || true)
    uniq=$(printf '%s\n' "$answers" | sort -u)
    if [ -n "$answers" ] && [ "$uniq" = "$want" ]; then
      log "DNS @1.1.1.1 converged: $DOMAIN -> $want"
      return 0
    fi
    i=$((i + 1))
    sleep 1
  done
  warn "DNS @1.1.1.1 returned '${answers:-empty}' after 15s (expected exactly $want; TTL=300 may still be expiring in upstream caches)"
  return 1
}

cmd_status() {
  while [ "$#" -gt 0 ]; do
    case "$1" in
      -h|--help) usage 0 ;;
      *)         die "Unknown option for status: $1" ;;
    esac
  done
  require_fleet_env
  log "DNS ($DOMAIN):"
  local cf_out dig_ip status_rc=0
  if cf_out=$(cf_api_with_fallback "$PRIMARY_HOST" read ""); then
    printf '  cloudflare: %s\n' "$(printf '%s' "$cf_out" | tr '\n' ' ')"
  else
    printf '  cloudflare: ERROR querying Cloudflare API\n'
    status_rc=1
  fi
  dig_ip=$(dig +short "$DOMAIN" @1.1.1.1 2>/dev/null | tr '\n' ' ' | sed 's/[[:space:]]*$//' || true)
  printf '  dig @1.1.1.1: %s\n' "${dig_ip:-timeout/empty}"
  [ -n "$dig_ip" ] || status_rc=1

  log "Control Hosts:"
  probe_host "$PRIMARY_HOST" || status_rc=1
  probe_host "$STANDBY_CN_HOST" || status_rc=1
  probe_host "$STANDBY_INTL_HOST" || status_rc=1

  log "Control HA State:"
  local _ha_h _ha_line
  for _ha_h in "$PRIMARY_HOST" "$STANDBY_CN_HOST" "$STANDBY_INTL_HOST"; do
    if ssh_run_n "$_ha_h" 'true' 2>/dev/null; then
      _ha_script=$(resolve_ha_script "$_ha_h" || true)
      if [ -n "$_ha_script" ]; then
        _ha_line=$(run_root "$_ha_h" "$_ha_script status" 2>/dev/null | tr '\n' ' ' | sed 's/[[:space:]]*$//' || echo "ha_status_unavailable")
      else
        _ha_line="ha_status_unavailable"
      fi
      printf '  %-7s %s\n' "$_ha_h" "${_ha_line:-ha_status_unavailable}"
    else
      printf '  %-7s ssh=DOWN\n' "$_ha_h"
      status_rc=1
    fi
  done
  return "$status_rc"
}

cmd_failover() {
  local target="" dry_run=0 yes=0
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --to)      [ "$#" -ge 2 ] || die "missing value for --to"; target="$2"; shift 2 ;;
      --dry-run) dry_run=1; shift ;;
      --yes)     yes=1; shift ;;
      -h|--help) usage 0 ;;
      *)         die "Unknown option for failover: $1" ;;
    esac
  done
  require_fleet_env
  : "${target:=$STANDBY_CN_HOST}"
  if [ "$target" != "$STANDBY_CN_HOST" ] && [ "$target" != "$STANDBY_INTL_HOST" ]; then
    die "Unsupported --to target '$target' (expected $STANDBY_CN_HOST or $STANDBY_INTL_HOST)"
  fi
  if [ "$dry_run" = "0" ] && [ "$yes" != "1" ]; then
    die "Live failover mutates Cloudflare DNS; pass --yes or use --dry-run"
  fi
  [ "$dry_run" = "1" ] || acquire_failover_lock

  local target_ip
  target_ip=$(host_ip "$target")
  log "Pre-flight checks for failover -> $target ($target_ip)..."

  ssh_run_n "$target" 'true' 2>/dev/null || die "Target $target is unreachable via SSH"
  local svc health db_ok nodes_cnt
  if is_systemd_host "$target"; then
    svc=$(run_root "$target" 'systemctl is-active headscale' 2>/dev/null || echo "inactive")
    [ "$svc" = "active" ] || die "$target headscale systemd service is '$svc'"
  else
    svc=$(run_root "$target" 'rc-service headscale status 2>/dev/null | head -n1' 2>/dev/null || echo "inactive")
    case "$svc" in
      *started*) ;;
      *) die "$target headscale OpenRC service not started ('$svc')" ;;
    esac
  fi

  health=$(run_root "$target" "curl -fsS -m 6 --resolve $DOMAIN:443:$target_ip https://$DOMAIN/health" 2>/dev/null || echo "")
  [ "$health" = '{"status":"pass"}' ] || die "Target $target /health failed: '$health'"

  db_ok=$(run_root "$target" 'sqlite3 /var/lib/headscale/db.sqlite "PRAGMA quick_check;"' 2>/dev/null || echo "err")
  [ "$db_ok" = "ok" ] || die "Target $target SQLite PRAGMA quick_check failed: '$db_ok'"

  nodes_cnt=$(run_root "$target" 'sqlite3 /var/lib/headscale/db.sqlite "SELECT COUNT(*) FROM nodes;"' 2>/dev/null || echo 0)
  [ "$nodes_cnt" -ge "$FLEET_MIN_NODES_ONLINE" ] 2>/dev/null || die "Target $target node count too low: $nodes_cnt"

  if [ "$target" = "$STANDBY_CN_HOST" ] && [ -n "${SMOKE_CN_PROBE_HOST:-}" ]; then
    if ssh_run_n "$SMOKE_CN_PROBE_HOST" 'true' 2>/dev/null; then
      local cn_health
      cn_health=$(ssh_run_n "$SMOKE_CN_PROBE_HOST" "curl -fsS -m 6 --resolve $DOMAIN:443:$STANDBY_CN_IP https://$DOMAIN/health" 2>/dev/null || echo "")
      [ "$cn_health" = '{"status":"pass"}' ] || die "Mainland $SMOKE_CN_PROBE_HOST -> $STANDBY_CN_HOST /health check failed: '$cn_health'"
      log "  mainland $SMOKE_CN_PROBE_HOST -> $STANDBY_CN_HOST /health OK"
    else
      warn "$SMOKE_CN_PROBE_HOST SSH unreachable; skipping mainland reachability probe"
    fi
  fi

  local cf_now cf_active_ip="" _cf_line
  cf_now=$(cf_api_with_fallback "$target" read "") || die "Cloudflare API read check failed"
  while IFS= read -r _cf_line; do
    case "$_cf_line" in
      content=*) cf_active_ip="${_cf_line#content=}" ;;
    esac
  done <<EOF
$cf_now
EOF
  [ "$cf_active_ip" = "$PRIMARY_IP" ] \
    || die "Refusing failover: Cloudflare active A record is '${cf_active_ip:-unknown}', not $PRIMARY_HOST ($PRIMARY_IP); this would split-brain the control plane"
  log "  pre-flight OK ($target svc=$svc nodes=$nodes_cnt, cf active=$cf_active_ip)"

  if [ "$dry_run" = "1" ]; then
    log "[DRY-RUN] Planned failover actions:"
    log "  1. On $PRIMARY_HOST: create /etc/headscale/SYNC_PAUSED & comment headscale-sync-standby in /etc/crontabs/root"
    log "  2. Mark only $target with /etc/headscale/PROMOTED_PRIMARY (clear stale marker on other standby)"
    log "  3. Sync DERP authorized node keys from $target to relays (if configured)"
    log "  4. Stop headscale on $PRIMARY_HOST (single-writer fence) and verify it is inactive"
    log "  5. Cloudflare PUT $DOMAIN A -> $target_ip (ttl=300, proxied=false)"
    log "  6. Restart dnsmasq on routers (${ROUTER_DNSMASQ_HOSTS:-none})"
    log "  7. Poll dig +short $DOMAIN @1.1.1.1 for $target_ip"
    return 0
  fi

  log "Pausing $PRIMARY_HOST standby sync (fail-closed: require SYNC_PAUSED to be created)..."
  if ssh_run_n "$PRIMARY_HOST" 'true' 2>/dev/null; then
    FAILOVER_PAUSED_PRIMARY="$PRIMARY_HOST"
    run_root "$PRIMARY_HOST" 'touch /etc/headscale/SYNC_PAUSED && chmod 644 /etc/headscale/SYNC_PAUSED && if [ -f /etc/crontabs/root ]; then sed -i "/^[[:space:]]*[^#].*headscale-sync-standby/s/^/# PAUSED_BY_FAILOVER # /" /etc/crontabs/root; fi' \
      || die "Failed to create /etc/headscale/SYNC_PAUSED on $PRIMARY_HOST; refusing failover"
    log "  $PRIMARY_HOST SYNC_PAUSED + cron guard enabled"
  else
    die "$PRIMARY_HOST unreachable; cannot confirm SYNC_PAUSED. Pause standby sync manually and retry failover."
  fi

  local other_standby="$STANDBY_INTL_HOST"
  [ "$target" = "$STANDBY_INTL_HOST" ] && other_standby="$STANDBY_CN_HOST"
  log "Marking only $target as promoted primary (/etc/headscale/PROMOTED_PRIMARY)..."
  FAILOVER_PROMOTED_TARGET="$target"
  FAILOVER_OTHER_STANDBY="$other_standby"
  run_root "$target" 'touch /etc/headscale/PROMOTED_PRIMARY && chmod 644 /etc/headscale/PROMOTED_PRIMARY' \
    || die "Failed to mark $target as promoted primary; refusing failover"
  run_root "$other_standby" 'rm -f /etc/headscale/PROMOTED_PRIMARY' 2>/dev/null || true

  if [ -n "${FLEET_DERP_RELAYS:-}" ]; then
    log "Syncing DERP authorized node keys from $target before DNS cutover..."
    sync_derp_keys_impl "$target" 0 \
      || die "DERP key sync from $target failed; refusing failover (DNS unchanged)"
  fi

  local primary_was_active=0
  if is_systemd_host "$PRIMARY_HOST"; then
    if run_root "$PRIMARY_HOST" 'systemctl is-active --quiet headscale' 2>/dev/null; then primary_was_active=1; fi
  else
    if run_root "$PRIMARY_HOST" 'rc-service headscale status >/dev/null 2>&1' 2>/dev/null; then primary_was_active=1; fi
  fi
  if [ "$primary_was_active" = "1" ]; then FAILOVER_RESTART_PRIMARY="$PRIMARY_HOST"; fi
  log "Stopping headscale on $PRIMARY_HOST before DNS cutover (single-writer fence)..."
  if is_systemd_host "$PRIMARY_HOST"; then
    run_root "$PRIMARY_HOST" 'systemctl stop headscale' \
      || die "Failed to stop headscale on $PRIMARY_HOST; refusing failover (DNS unchanged)"
    run_root "$PRIMARY_HOST" '! systemctl is-active --quiet headscale' \
      || die "headscale still active on $PRIMARY_HOST after stop; refusing failover (DNS unchanged)"
  else
    run_root "$PRIMARY_HOST" 'rc-service headscale stop >/dev/null 2>&1 || true' \
      || die "Failed to stop headscale on $PRIMARY_HOST; refusing failover (DNS unchanged)"
    run_root "$PRIMARY_HOST" '! rc-service headscale status >/dev/null 2>&1' \
      || die "headscale still active on $PRIMARY_HOST after stop; refusing failover (DNS unchanged)"
  fi
  log "  $PRIMARY_HOST headscale fenced (inactive)"

  log "Updating Cloudflare A record $DOMAIN -> $target_ip..."
  FAILOVER_DNS_ATTEMPTED=1
  local cf_upd
  if ! cf_upd=$(cf_api_with_fallback "$target" update "$target_ip"); then
    warn "Cloudflare DNS update call failed; re-reading authoritative A record before deciding rollback..."
    local cf_recheck cf_recheck_ip="" _cf_recheck_line
    if ! cf_recheck=$(cf_api_with_fallback "$target" read ""); then
      FAILOVER_PAUSED_PRIMARY=""
      FAILOVER_PROMOTED_TARGET=""
      FAILOVER_OTHER_STANDBY=""
      FAILOVER_RESTART_PRIMARY=""
      die "Cloudflare DNS update failed and authoritative re-read failed; $PRIMARY_HOST remains fenced; manual intervention required"
    fi
    while IFS= read -r _cf_recheck_line; do
      case "$_cf_recheck_line" in
        content=*) cf_recheck_ip="${_cf_recheck_line#content=}" ;;
      esac
    done <<EOF
$cf_recheck
EOF
    if [ "$cf_recheck_ip" = "$target_ip" ]; then
      warn "Cloudflare re-read shows $DOMAIN -> $target_ip; treating DNS update as applied"
      cf_upd="content=$cf_recheck_ip"
    elif [ "$cf_recheck_ip" = "$PRIMARY_IP" ]; then
      warn "Cloudflare re-read shows $DOMAIN -> $PRIMARY_IP, but the failed update may still be in flight; leaving $PRIMARY_HOST fenced for manual reconciliation"
      die "Cloudflare DNS update transport failed ambiguously; failover left fenced for manual intervention"
    else
      FAILOVER_PAUSED_PRIMARY=""
      FAILOVER_PROMOTED_TARGET=""
      FAILOVER_OTHER_STANDBY=""
      FAILOVER_RESTART_PRIMARY=""
      die "Cloudflare DNS update failed and authoritative A record is ambiguous ('${cf_recheck_ip:-unknown}'); $PRIMARY_HOST remains fenced"
    fi
  fi
  log "  Cloudflare updated: $(printf '%s' "$cf_upd" | tr '\n' ' ')"
  FAILOVER_PAUSED_PRIMARY=""
  FAILOVER_PROMOTED_TARGET=""
  FAILOVER_OTHER_STANDBY=""
  FAILOVER_RESTART_PRIMARY=""

  flush_router_dnsmasq
  if ! poll_dns_1111 "$target_ip"; then
    die "Failover DNS change to $target ($target_ip) not confirmed via @1.1.1.1; $PRIMARY_HOST remains fenced; investigate propagation/status"
  fi
  log "Failover to $target ($target_ip) complete."
}

cmd_failback() {
  local src="" dry_run=0 yes=0
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --from)    [ "$#" -ge 2 ] || die "missing value for --from"; src="$2"; shift 2 ;;
      --dry-run) dry_run=1; shift ;;
      --yes)     yes=1; shift ;;
      -h|--help) usage 0 ;;
      *)         die "Unknown option for failback: $1" ;;
    esac
  done
  require_fleet_env
  : "${src:=$STANDBY_CN_HOST}"
  if [ "$src" != "$STANDBY_CN_HOST" ] && [ "$src" != "$STANDBY_INTL_HOST" ]; then
    die "Unsupported --from source '$src' (expected $STANDBY_CN_HOST or $STANDBY_INTL_HOST)"
  fi
  if [ "$dry_run" = "0" ] && [ "$yes" != "1" ]; then
    die "Live failback replaces $PRIMARY_HOST DB and mutates Cloudflare DNS; pass --yes or use --dry-run"
  fi
  [ "$dry_run" = "1" ] || acquire_failover_lock

  log "Pre-flight checks for failback: $src -> $PRIMARY_HOST ($PRIMARY_IP)..."
  ssh_run_n "$src" 'true' 2>/dev/null || die "Source standby $src is unreachable"
  ssh_run_n "$PRIMARY_HOST" 'true' 2>/dev/null || die "Primary $PRIMARY_HOST is unreachable"

  local tls_cert tls_key
  tls_cert="${HS_TLS_CERT_PATH:-/etc/letsencrypt/live/${DOMAIN}/fullchain.pem}"
  tls_key="${HS_TLS_KEY_PATH:-/etc/letsencrypt/live/${DOMAIN}/privkey.pem}"
  for _p in "$tls_cert" "$tls_key"; do
    case "$_p" in
      /*) ;;
      *) die "Invalid TLS path (must be absolute): $_p" ;;
    esac
    case "${_p}/" in
      */../*|*/./*|*//*) die "Invalid TLS path traversal: $_p" ;;
    esac
    case "$_p" in
      *[!A-Za-z0-9./_-]*) die "Invalid characters in TLS path: $_p" ;;
    esac
  done

  run_root "$src" 'command -v sqlite3 >/dev/null' || die "sqlite3 missing on $src"
  run_root "$PRIMARY_HOST" "command -v sqlite3 >/dev/null && test -x /usr/bin/headscale && test -r \"${tls_cert}\" && test -r \"${tls_key}\"" || die "headscale binary/certs check failed on $PRIMARY_HOST"

  local db_ok nodes_cnt cf_now
  db_ok=$(run_root "$src" 'sqlite3 /var/lib/headscale/db.sqlite "PRAGMA quick_check;"' 2>/dev/null || echo "err")
  [ "$db_ok" = "ok" ] || die "Source $src SQLite PRAGMA quick_check failed: '$db_ok'"
  nodes_cnt=$(run_root "$src" 'sqlite3 /var/lib/headscale/db.sqlite "SELECT COUNT(*) FROM nodes;"' 2>/dev/null || echo 0)
  [ "$nodes_cnt" -ge "$FLEET_MIN_NODES_ONLINE" ] 2>/dev/null || die "Source $src node count too low: $nodes_cnt"

  cf_now=$(cf_api_with_fallback "$PRIMARY_HOST" read "") || die "Cloudflare API read check failed"
  local cf_active_ip="" _cf_line
  while IFS= read -r _cf_line; do
    case "$_cf_line" in
      content=*) cf_active_ip="${_cf_line#content=}" ;;
    esac
  done <<EOF
$cf_now
EOF
  local src_ip
  src_ip=$(host_ip "$src")
  [ "$cf_active_ip" = "$src_ip" ] \
    || die "Refusing failback: Cloudflare active A record is '${cf_active_ip:-unknown}', not $src ($src_ip); this would split-brain the control plane"
  log "  pre-flight OK ($src nodes=$nodes_cnt db=$db_ok, $PRIMARY_HOST certs/key OK, cf=[$(printf '%s' "$cf_now" | tr '\n' ' ')])"

  if [ "$dry_run" = "1" ]; then
    log "[DRY-RUN] Planned failback actions:"
    log "  1. Ensure /etc/headscale/SYNC_PAUSED exists on $PRIMARY_HOST"
    log "  2. Quiesce (stop) headscale on $src before authoritative .backup snapshot & SHA-256 capture"
    log "  3. Verify SHA-256 + SQLite PRAGMA quick_check on staged bundle, then restore $PRIMARY_HOST DB & start headscale"
    log "  4. Verify https://$DOMAIN/health on $PRIMARY_HOST and from ${SMOKE_CN_PROBE_HOST:-none}"
    log "  5. Cloudflare PUT $DOMAIN A -> $PRIMARY_IP (ttl=300, proxied=false) & restart router dnsmasq (${ROUTER_DNSMASQ_HOSTS:-none})"
    log "  6. Remove PROMOTED_PRIMARY on standbys, remove SYNC_PAUSED, restore cron, and run headscale-sync-standby (restarts $src as warm standby)"
    return 0
  fi

  FAILBACK_TMPD=$(mktemp -d)
  chmod 0700 "$FAILBACK_TMPD"

  log "Ensuring $PRIMARY_HOST standby sync stays paused..."
  run_root "$PRIMARY_HOST" 'touch /etc/headscale/SYNC_PAUSED && chmod 644 /etc/headscale/SYNC_PAUSED'
  FAILBACK_PAUSED_PRIMARY="$PRIMARY_HOST"

  log "Quiescing headscale on $src before authoritative SQLite snapshot..."
  FAILBACK_STOPPED_SRC="$src"
  if is_systemd_host "$src"; then
    run_root "$src" 'systemctl stop headscale' || die "failed to stop headscale on $src before snapshot"
  else
    run_root "$src" '
      rc-service headscale stop >/dev/null 2>&1 || true
      n=0
      hs_uid=$(id -u headscale 2>/dev/null || true)
      while :; do
        hs_alive=0
        for p in $(pgrep -x headscale 2>/dev/null || pidof headscale 2>/dev/null || true); do
          _uid=""
          if [ ! -r "/proc/$p/status" ]; then
            [ -d "/proc/$p" ] && _uid="0" || true
            [ -n "$_uid" ] || continue
          else
            while read -r _k _v _rest; do
              if [ "$_k" = "Uid:" ]; then
                _uid="$_v"
                break
              fi
            done < "/proc/$p/status" 2>/dev/null || true
            if [ -z "$_uid" ]; then
              [ -d "/proc/$p" ] && _uid="0" || true
              [ -n "$_uid" ] || continue
            fi
          fi
          if [ "$_uid" = "0" ] || { [ -n "$hs_uid" ] && [ "$_uid" = "$hs_uid" ]; }; then
            hs_alive=1
            break
          fi
        done
        [ "$hs_alive" = "1" ] || break
        n=$((n + 1))
        if [ "$n" -gt 15 ]; then
          echo headscale still running after stop >&2
          exit 1
        fi
        sleep 1
      done
    ' || die "failed to quiesce headscale on $src before snapshot"
  fi

  log "Creating consistent SQLite .backup and config tarball on $src..."
  local want_sums want_db_sha want_cfg_sha want_noise_sha got_db_sha got_cfg_sha got_noise_sha
  want_sums=$(run_root "$src" '
    umask 077
    KEEP_STAGE=0
    cleanup_src() { [ "$KEEP_STAGE" = "1" ] || rm -rf /var/run/hs-failback-stage; }
    trap cleanup_src EXIT
    rm -rf /var/run/hs-failback-stage
    mkdir -p /var/run/hs-failback-stage && chmod 0700 /var/run/hs-failback-stage
    sqlite3 /var/lib/headscale/db.sqlite ".backup /var/run/hs-failback-stage/hs-failback.sqlite"
    set --
    for f in config.yaml acl.hujson derp.yaml policies; do
      if [ -e "/etc/headscale/$f" ] && [ ! -L "/etc/headscale/$f" ]; then
        set -- "$@" "$f"
      fi
    done
    if [ "$#" -gt 0 ]; then
      tar -C /etc/headscale -czf /var/run/hs-failback-stage/hs-failback-cfg.tgz "$@"
    else
      tar -C /etc/headscale -czf /var/run/hs-failback-stage/hs-failback-cfg.tgz -T /dev/null
    fi
    chmod 600 /var/run/hs-failback-stage/hs-failback.sqlite /var/run/hs-failback-stage/hs-failback-cfg.tgz
    set -- $(sha256sum /var/run/hs-failback-stage/hs-failback.sqlite)
    db_sha=$1
    set -- $(sha256sum /var/run/hs-failback-stage/hs-failback-cfg.tgz)
    cfg_sha=$1
    noise_sha="none"
    if [ -f /var/lib/headscale/noise_private.key ] && [ ! -L /var/lib/headscale/noise_private.key ] && [ -s /var/lib/headscale/noise_private.key ]; then
      cp -f /var/lib/headscale/noise_private.key /var/run/hs-failback-stage/hs-failback-noise.key
      chmod 600 /var/run/hs-failback-stage/hs-failback-noise.key
      set -- $(sha256sum /var/run/hs-failback-stage/hs-failback-noise.key)
      noise_sha=$1
    fi
    KEEP_STAGE=1
    printf "%s %s %s\n" "$db_sha" "$cfg_sha" "$noise_sha"
  ') || die "Failed to create failback snapshot on $src"
  set -f
  set -- $want_sums
  set +f
  want_db_sha="${1:-}"
  want_cfg_sha="${2:-}"
  want_noise_sha="${3:-none}"
  [ -n "$want_db_sha" ] && [ -n "$want_cfg_sha" ] || die "Missing snapshot hashes from $src"

  if is_sudo_host "$src"; then
    ssh_run_n "$src" 'sudo -n cat /var/run/hs-failback-stage/hs-failback.sqlite' > "$FAILBACK_TMPD/hs-failback.sqlite"
    ssh_run_n "$src" 'sudo -n cat /var/run/hs-failback-stage/hs-failback-cfg.tgz' > "$FAILBACK_TMPD/hs-failback-cfg.tgz"
    if [ "$want_noise_sha" != "none" ]; then
      ssh_run_n "$src" 'sudo -n cat /var/run/hs-failback-stage/hs-failback-noise.key' > "$FAILBACK_TMPD/hs-failback-noise.key"
    fi
  else
    ssh_run_n "$src" 'cat /var/run/hs-failback-stage/hs-failback.sqlite' > "$FAILBACK_TMPD/hs-failback.sqlite"
    ssh_run_n "$src" 'cat /var/run/hs-failback-stage/hs-failback-cfg.tgz' > "$FAILBACK_TMPD/hs-failback-cfg.tgz"
    if [ "$want_noise_sha" != "none" ]; then
      ssh_run_n "$src" 'cat /var/run/hs-failback-stage/hs-failback-noise.key' > "$FAILBACK_TMPD/hs-failback-noise.key"
    fi
  fi
  run_root "$src" 'rm -rf /var/run/hs-failback-stage' || true

  got_db_sha=$(local_sha256 "$FAILBACK_TMPD/hs-failback.sqlite")
  got_cfg_sha=$(local_sha256 "$FAILBACK_TMPD/hs-failback-cfg.tgz")
  [ "$got_db_sha" = "$want_db_sha" ] || die "Downloaded SQLite SHA mismatch ($got_db_sha != $want_db_sha)"
  [ "$got_cfg_sha" = "$want_cfg_sha" ] || die "Downloaded config SHA mismatch ($got_cfg_sha != $want_cfg_sha)"
  if [ "$want_noise_sha" != "none" ]; then
    got_noise_sha=$(local_sha256 "$FAILBACK_TMPD/hs-failback-noise.key")
    [ "$got_noise_sha" = "$want_noise_sha" ] || die "Downloaded noise key SHA mismatch ($got_noise_sha != $want_noise_sha)"
  fi

  log "Transferring failback bundle to $PRIMARY_HOST, verifying integrity, and restarting headscale..."
  local stage_prefix="" primary_stop_cmd primary_start_cmd
  is_sudo_host "$PRIMARY_HOST" && stage_prefix="sudo -n "
  if is_systemd_host "$PRIMARY_HOST"; then
    primary_stop_cmd="systemctl stop headscale >/dev/null 2>&1 || true"
    primary_start_cmd="systemctl start headscale"
  else
    primary_stop_cmd="rc-service headscale stop >/dev/null 2>&1 || true"
    primary_start_cmd="rc-service headscale start"
  fi
  ssh_run_io "$PRIMARY_HOST" "${stage_prefix}sh -eu -c \"umask 077 && rm -rf /var/run/hs-failback-stage && mkdir -p /var/run/hs-failback-stage && chmod 0700 /var/run/hs-failback-stage && cat > /var/run/hs-failback-stage/hs-failback.sqlite\"" < "$FAILBACK_TMPD/hs-failback.sqlite"
  ssh_run_io "$PRIMARY_HOST" "${stage_prefix}sh -eu -c \"umask 077 && cat > /var/run/hs-failback-stage/hs-failback-cfg.tgz\"" < "$FAILBACK_TMPD/hs-failback-cfg.tgz"
  if [ "$want_noise_sha" != "none" ]; then
    ssh_run_io "$PRIMARY_HOST" "${stage_prefix}sh -eu -c \"umask 077 && cat > /var/run/hs-failback-stage/hs-failback-noise.key\"" < "$FAILBACK_TMPD/hs-failback-noise.key"
  fi
  rm -rf "$FAILBACK_TMPD"
  FAILBACK_TMPD=""
  FAILBACK_STARTED_PRIMARY="$PRIMARY_HOST"
  run_root "$PRIMARY_HOST" "
    TMP_DB=\"\"
    TMP_NOISE=\"\"
    cleanup_primary_stage() { rm -rf /var/run/hs-failback-stage; [ -z \"\$TMP_DB\" ] || rm -f \"\$TMP_DB\"; [ -z \"\$TMP_NOISE\" ] || rm -f \"\$TMP_NOISE\"; }
    trap cleanup_primary_stage EXIT
    umask 077
    set -- \$(sha256sum /var/run/hs-failback-stage/hs-failback.sqlite)
    [ \"\$1\" = \"$want_db_sha\" ]
    set -- \$(sha256sum /var/run/hs-failback-stage/hs-failback-cfg.tgz)
    [ \"\$1\" = \"$want_cfg_sha\" ]
    if [ \"$want_noise_sha\" != \"none\" ]; then
      set -- \$(sha256sum /var/run/hs-failback-stage/hs-failback-noise.key)
      [ \"\$1\" = \"$want_noise_sha\" ]
    fi
    quick=\$(sqlite3 /var/run/hs-failback-stage/hs-failback.sqlite \"PRAGMA quick_check;\")
    [ \"\$quick\" = \"ok\" ]
    [ -d /etc/headscale ] && [ ! -L /etc/headscale ]
    tar -tzf /var/run/hs-failback-stage/hs-failback-cfg.tgz > /var/run/hs-failback-stage/cfg.list
    tar -tvzf /var/run/hs-failback-stage/hs-failback-cfg.tgz > /var/run/hs-failback-stage/cfg.vlist
    [ -f /var/run/hs-failback-stage/cfg.list ] && [ -f /var/run/hs-failback-stage/cfg.vlist ]
    _rc=0; grep -Eqv \"^(config\\\\.yaml|acl\\\\.hujson|derp\\\\.yaml|policies(/([A-Za-z0-9._-]+)?)?)\\\$\" /var/run/hs-failback-stage/cfg.list || _rc=\$?; [ \"\$_rc\" -eq 1 ]
    _rc=0; grep -Eq \"(^/|(^|/)\\\\.\\\\.(/|\\\$))\" /var/run/hs-failback-stage/cfg.list || _rc=\$?; [ \"\$_rc\" -eq 1 ]
    _rc=0; grep -Eqv \"^[-d]\" /var/run/hs-failback-stage/cfg.vlist || _rc=\$?; [ \"\$_rc\" -eq 1 ]
    _rc=0; grep -Eq \" (->|link to) \" /var/run/hs-failback-stage/cfg.vlist || _rc=\$?; [ \"\$_rc\" -eq 1 ]
    mkdir -m 0700 /var/run/hs-failback-stage/unpack
    tar -o -C /var/run/hs-failback-stage/unpack -xzf /var/run/hs-failback-stage/hs-failback-cfg.tgz
    [ -z \"\$(find /var/run/hs-failback-stage/unpack -type l)\" ]
    [ -z \"\$(find /var/run/hs-failback-stage/unpack ! -type d -links +1)\" ]
    [ -z \"\$(find /var/run/hs-failback-stage/unpack ! -type f ! -type d)\" ]
    HS_DB_OWNER=\"root:root\"
    HS_CFG_OWNER=\"root:root\"
    HS_CFG_FMODE=\"0600\"
    HS_CFG_DMODE=\"0700\"
    HS_DIR_MODE=\"0755\"
    if command -v systemctl >/dev/null 2>&1 && id -u headscale >/dev/null 2>&1; then
      HS_DB_OWNER=\"headscale:headscale\"
      HS_CFG_OWNER=\"root:headscale\"
      HS_CFG_FMODE=\"0640\"
      HS_CFG_DMODE=\"0750\"
      HS_DIR_MODE=\"0750\"
    fi
    [ -d /var/lib/headscale ] && [ ! -L /var/lib/headscale ]
    $primary_stop_cmd
    n=0
    hs_uid=\$(id -u headscale 2>/dev/null || true)
    while :; do
      hs_alive=0
      for p in \$(pgrep -x headscale 2>/dev/null || pidof headscale 2>/dev/null || true); do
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
        if [ \"\$_uid\" = \"0\" ] || { [ -n \"\$hs_uid\" ] && [ \"\$_uid\" = \"\$hs_uid\" ]; }; then
          hs_alive=1
          break
        fi
      done
      [ \"\$hs_alive\" = \"1\" ] || break
      n=\$((n + 1))
      if [ \"\$n\" -gt 15 ]; then
        echo headscale still running after stop, refusing to replace live DB >&2
        exit 1
      fi
      sleep 1
    done
    rm -rf /var/lib/headscale/pre-failback-config /var/lib/headscale/db.sqlite.pre-failback /var/lib/headscale/noise_private.key.pre-failback
    mkdir -m 0700 /var/lib/headscale/pre-failback-config
    for item in config.yaml acl.hujson derp.yaml policies; do
      if [ -e "/etc/headscale/\$item" ] && [ ! -L "/etc/headscale/\$item" ]; then
        cp -Rp "/etc/headscale/\$item" /var/lib/headscale/pre-failback-config/
      fi
    done
    if [ -f /var/lib/headscale/db.sqlite ] && [ ! -L /var/lib/headscale/db.sqlite ]; then
      sqlite3 /var/lib/headscale/db.sqlite \".backup /var/lib/headscale/db.sqlite.pre-failback\"
      chown -h \"\$HS_DB_OWNER\" /var/lib/headscale/db.sqlite.pre-failback
      chmod 600 /var/lib/headscale/db.sqlite.pre-failback
    fi
    if [ -f /var/lib/headscale/noise_private.key ] && [ ! -L /var/lib/headscale/noise_private.key ]; then
      cp -fp /var/lib/headscale/noise_private.key /var/lib/headscale/noise_private.key.pre-failback
      chown -h \"\$HS_DB_OWNER\" /var/lib/headscale/noise_private.key.pre-failback
      chmod 600 /var/lib/headscale/noise_private.key.pre-failback
    fi
    if [ -d /etc/headscale/policies ] && [ ! -L /etc/headscale/policies ]; then
      if [ -d /var/run/hs-failback-stage/unpack/policies ]; then
        for existing in /etc/headscale/policies/* /etc/headscale/policies/.*; do
          [ -e \"\$existing\" ] || [ -L \"\$existing\" ] || continue
          base=\${existing##*/}
          case \"\$base\" in .|..) continue ;; esac
          if [ ! -e \"/var/run/hs-failback-stage/unpack/policies/\$base\" ]; then
            rm -rf \"\$existing\"
          fi
        done
      elif grep -Eq \"^policies(/)?\\$\" /var/run/hs-failback-stage/cfg.list 2>/dev/null; then
        rm -rf /etc/headscale/policies
      fi
    fi
    for item in config.yaml acl.hujson derp.yaml policies; do
      if [ -e \"/var/run/hs-failback-stage/unpack/\$item\" ]; then
        cp -Rp \"/var/run/hs-failback-stage/unpack/\$item\" /etc/headscale/
      fi
    done
    chown \"\$HS_CFG_OWNER\" /etc/headscale
    chmod \"\$HS_DIR_MODE\" /etc/headscale
    for p in /etc/headscale/config.yaml /etc/headscale/acl.hujson /etc/headscale/derp.yaml /etc/headscale/policies; do
      if [ -e \"\$p\" ] && [ ! -L \"\$p\" ]; then
        chown -Rh \"\$HS_CFG_OWNER\" \"\$p\"
        if [ -d \"\$p\" ]; then
          find \"\$p\" ! -type l -type d -exec chmod \"\$HS_CFG_DMODE\" {} +
          find \"\$p\" ! -type l -type f -exec chmod \"\$HS_CFG_FMODE\" {} +
        else
          chmod \"\$HS_CFG_FMODE\" \"\$p\"
        fi
      fi
    done
    [ ! -L /var/lib/headscale/db.sqlite ] && [ ! -d /var/lib/headscale/db.sqlite ]
    TMP_DB=\$(mktemp /var/lib/headscale/.db.sqlite.tmp.XXXXXX)
    cp -f /var/run/hs-failback-stage/hs-failback.sqlite \"\$TMP_DB\"
    chown -h \"\$HS_DB_OWNER\" \"\$TMP_DB\"
    chmod 600 \"\$TMP_DB\"
    if [ \"$want_noise_sha\" != \"none\" ]; then
      [ ! -L /var/lib/headscale/noise_private.key ] && [ ! -d /var/lib/headscale/noise_private.key ]
      TMP_NOISE=\$(mktemp /var/lib/headscale/.noise_private.key.tmp.XXXXXX)
      cp -f /var/run/hs-failback-stage/hs-failback-noise.key \"\$TMP_NOISE\"
      chown -h \"\$HS_DB_OWNER\" \"\$TMP_NOISE\"
      chmod 600 \"\$TMP_NOISE\"
    fi
    rm -rf /var/run/hs-failback-stage
    mv -f \"\$TMP_DB\" /var/lib/headscale/db.sqlite
    TMP_DB=\"\"
    if [ -n \"\$TMP_NOISE\" ]; then
      mv -f \"\$TMP_NOISE\" /var/lib/headscale/noise_private.key
      TMP_NOISE=\"\"
    fi
    rm -f /var/lib/headscale/db.sqlite-wal /var/lib/headscale/db.sqlite-shm
    $primary_start_cmd
  " || die "Failed to install failback bundle or start headscale on $PRIMARY_HOST"

  local health_primary health_cn _hi=0
  health_primary=""
  while [ "$_hi" -lt 15 ]; do
    health_primary=$(run_root "$PRIMARY_HOST" "curl -fsS -m 6 --resolve $DOMAIN:443:$PRIMARY_IP https://$DOMAIN/health" 2>/dev/null || echo "")
    if [ "$health_primary" = '{"status":"pass"}' ]; then
      break
    fi
    sleep 1
    _hi=$((_hi + 1))
  done
  [ "$health_primary" = '{"status":"pass"}' ] || die "$PRIMARY_HOST /health failed after restore: '$health_primary'"
  if [ -n "${SMOKE_CN_PROBE_HOST:-}" ] && ssh_run_n "$SMOKE_CN_PROBE_HOST" 'true' 2>/dev/null; then
    _hi=0
    health_cn=""
    while [ "$_hi" -lt 15 ]; do
      health_cn=$(ssh_run_n "$SMOKE_CN_PROBE_HOST" "curl -fsS -m 6 --resolve $DOMAIN:443:$PRIMARY_IP https://$DOMAIN/health" 2>/dev/null || echo "")
      if [ "$health_cn" = '{"status":"pass"}' ]; then
        break
      fi
      sleep 1
      _hi=$((_hi + 1))
    done
    [ "$health_cn" = '{"status":"pass"}' ] || die "$SMOKE_CN_PROBE_HOST -> $PRIMARY_HOST /health failed after restore: '$health_cn'"
  fi

  log "Switching Cloudflare A record $DOMAIN -> $PRIMARY_IP..."
  local cf_upd
  FAILBACK_DNS_ATTEMPTED=1
  if ! cf_upd=$(cf_api_with_fallback "$PRIMARY_HOST" update "$PRIMARY_IP"); then
    warn "Cloudflare DNS failback update call failed; re-reading authoritative A record before deciding rollback..."
    local cf_recheck cf_recheck_ip="" _cf_recheck_line
    if ! cf_recheck=$(cf_api_with_fallback "$PRIMARY_HOST" read ""); then
      die "Cloudflare DNS failback update failed and authoritative re-read failed; $PRIMARY_HOST left running, $src stopped; manual intervention required"
    fi
    while IFS= read -r _cf_recheck_line; do
      case "$_cf_recheck_line" in
        content=*) cf_recheck_ip="${_cf_recheck_line#content=}" ;;
      esac
    done <<EOF
$cf_recheck
EOF
    if [ "$cf_recheck_ip" = "$PRIMARY_IP" ]; then
      warn "Cloudflare re-read shows $DOMAIN -> $PRIMARY_IP; treating failback DNS update as applied"
      cf_upd="content=$cf_recheck_ip"
    elif [ "$cf_recheck_ip" = "$src_ip" ]; then
      warn "Cloudflare re-read shows $DOMAIN -> $src_ip, but the failed update may still be in flight; leaving $PRIMARY_HOST running and $src stopped for manual reconciliation"
      die "Cloudflare DNS failback update transport failed ambiguously; failback left for manual intervention"
    else
      die "Cloudflare DNS failback update failed and authoritative A record is ambiguous ('${cf_recheck_ip:-unknown}'); $PRIMARY_HOST left running, $src stopped; manual intervention required"
    fi
  fi
  FAILBACK_STOPPED_SRC=""
  FAILBACK_STARTED_PRIMARY=""
  FAILBACK_PAUSED_PRIMARY=""
  FAILBACK_DNS_ATTEMPTED=0
  log "  Cloudflare updated: $(printf '%s' "$cf_upd" | tr '\n' ' ')"

  flush_router_dnsmasq
  if ! poll_dns_1111 "$PRIMARY_IP"; then
    die "Failback DNS change to $PRIMARY_HOST ($PRIMARY_IP) not confirmed via @1.1.1.1; primary left running, $src stopped, SYNC_PAUSED retained to avoid split-brain"
  fi

  log "Clearing PROMOTED_PRIMARY flags on standbys, restarting $src headscale, and re-enabling $PRIMARY_HOST standby sync..."
  local post_rc=0
  run_root "$STANDBY_CN_HOST" 'rm -f /etc/headscale/PROMOTED_PRIMARY' || { warn "failed to clear PROMOTED_PRIMARY on $STANDBY_CN_HOST"; post_rc=1; }
  run_root "$STANDBY_INTL_HOST" 'rm -f /etc/headscale/PROMOTED_PRIMARY' || { warn "failed to clear PROMOTED_PRIMARY on $STANDBY_INTL_HOST"; post_rc=1; }
  if is_systemd_host "$src"; then
    run_root "$src" 'systemctl start headscale' || { warn "failed to restart $src headscale"; post_rc=1; }
  else
    run_root "$src" 'rc-service headscale start' || { warn "failed to restart $src headscale"; post_rc=1; }
  fi
  run_root "$PRIMARY_HOST" '
    rc=0
    if [ -f /etc/crontabs/root ]; then
      sed -i "s/^# PAUSED_BY_FAILOVER # //" /etc/crontabs/root || { echo "WARN: failed to unpause sync cron" >&2; rc=1; }
    fi
    rm -f /etc/headscale/SYNC_PAUSED || { echo "WARN: failed to clear SYNC_PAUSED" >&2; rc=1; }
    rm -rf /var/lib/headscale/pre-failback-config /var/lib/headscale/db.sqlite.pre-failback /var/lib/headscale/noise_private.key.pre-failback
    # External standby/DERP sync helper on the control host (optional if sync-derp-keys is invoked directly).
    if [ -x /usr/local/bin/headscale-sync-standby ]; then
      HS_SYNC_ASSUME_PRIMARY=1 /usr/local/bin/headscale-sync-standby || { echo "WARN: immediate standby sync failed; cron will retry" >&2; rc=1; }
    fi
    exit $rc
  ' || post_rc=1
  if [ "$post_rc" -ne 0 ]; then
    die "Failback cutover to $PRIMARY_HOST succeeded, but post-cutover cleanup failed; inspect standbys/source and SYNC_PAUSED flags"
  fi
  log "Failback to $PRIMARY_HOST ($PRIMARY_IP) complete."
}

resolve_active_control_host() {
  local cf_out="" cf_ip="" line=""
  if cf_out=$(cf_api_with_fallback "$PRIMARY_HOST" read "" 2>/dev/null); then
    while IFS= read -r line; do
      case "$line" in
        content=*)
          cf_ip="${line#content=}"
          break
          ;;
      esac
    done <<EOF
$cf_out
EOF
    if [ "$cf_ip" = "$PRIMARY_IP" ]; then
      printf '%s\n' "$PRIMARY_HOST"
      return 0
    elif [ "$cf_ip" = "$STANDBY_CN_IP" ]; then
      printf '%s\n' "$STANDBY_CN_HOST"
      return 0
    elif [ "$cf_ip" = "$STANDBY_INTL_IP" ]; then
      printf '%s\n' "$STANDBY_INTL_HOST"
      return 0
    fi
  fi

  local promoted_list="" h="" count=0
  for h in "$STANDBY_CN_HOST" "$STANDBY_INTL_HOST"; do
    if ssh_run_n "$h" 'true' 2>/dev/null && run_root "$h" 'test -f /etc/headscale/PROMOTED_PRIMARY' 2>/dev/null; then
      if headscale_active_on_host "$h"; then
        promoted_list="$h"
        count=$((count + 1))
      else
        warn "Ignoring stale PROMOTED_PRIMARY on $h: headscale is not active"
      fi
    fi
  done
  if [ "$count" -eq 1 ]; then
    if headscale_active_on_host "$PRIMARY_HOST"; then
      die "Both $promoted_list and $PRIMARY_HOST appear active (or Cloudflare is ambiguous); pass --from <control-host>"
    fi
    printf '%s\n' "$promoted_list"
    return 0
  fi
  die "Cannot auto-detect active control host; pass --from <control-host>"
}

probe_derp_auth_keys_path() {
  local r_host="$1" r_sudo="$2" sudo_prefix=""
  [ "$r_sudo" = "1" ] && sudo_prefix="sudo -n "
  ssh_run_n "$r_host" "${sudo_prefix}sh -eu -c '
    found=\"\"
    for p in \$(pidof keel-derper 2>/dev/null || true); do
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
      exe=\$(readlink \"/proc/\$p/exe\" 2>/dev/null || true)
      case \"\$exe\" in
        /usr/local/bin/keel-derper) ;;
        \"/usr/local/bin/keel-derper (deleted)\") ;;
        *) continue ;;
      esac
      cmdline=\$(tr \"\\0\" \" \" 2>/dev/null < \"/proc/\$p/cmdline\" || true)
      case \"\$cmdline\" in
        /usr/local/bin/keel-derper\\ *|/usr/local/bin/keel-derper) ;;
        keel-derper\\ *|keel-derper) ;;
        *) continue ;;
      esac
      cand=\$(tr \"\\0\" \"\\n\" 2>/dev/null < \"/proc/\$p/cmdline\" | (
        _next=0
        _cand=\"\"
        while IFS= read -r _arg || [ -n \"\$_arg\" ]; do
          if [ \"\$_arg\" = \"--\" ]; then
            break
          fi
          if [ \"\$_next\" = \"1\" ]; then
            _cand=\"\$_arg\"
            _next=0
            continue
          fi
          case \"\$_arg\" in
            --authorized-keys-file)
              _cand=\"\"
              _next=1
              ;;
            --authorized-keys-file=*) _cand=\${_arg#--authorized-keys-file=} ;;
          esac
        done
        case \"\$_cand\" in
          [Nn][Oo][Nn][Ee]|[Oo][Ff][Ff]) _cand=\"\" ;;
        esac
        printf \"%s\\n\" \"\$_cand\"
      ))
      if [ -n \"\$cand\" ]; then
        if [ -n \"\$found\" ] && [ \"\$found\" != \"\$cand\" ]; then
          echo \"Conflicting --authorized-keys-file values across keel-derper processes\" >&2
          exit 1
        fi
        found=\"\$cand\"
      fi
    done
    if [ -n \"\$found\" ]; then
      printf \"%s\\n\" \"\$found\"
    fi
    exit 0
  '"
}

sync_derp_keys_impl() {
  local src="${1:-}" dry_run="${2:-0}"
  [ -n "${FLEET_DERP_RELAYS:-}" ] || die "FLEET_DERP_RELAYS is empty in fleet.env"
  case "$FLEET_MIN_NODES_ONLINE" in
    ""|*[!0-9]*) die "Invalid FLEET_MIN_NODES_ONLINE '$FLEET_MIN_NODES_ONLINE'" ;;
  esac

  if [ -z "$src" ]; then
    src=$(resolve_active_control_host)
  fi
  if [ "$src" != "$PRIMARY_HOST" ] && [ "$src" != "$STANDBY_CN_HOST" ] && [ "$src" != "$STANDBY_INTL_HOST" ]; then
    die "Unsupported control host '$src' (expected $PRIMARY_HOST, $STANDBY_CN_HOST, or $STANDBY_INTL_HOST)"
  fi

  ssh_run_n "$src" 'true' 2>/dev/null || die "Control host $src is unreachable via SSH"
  local src_mode
  src_mode=$(run_root "$src" 'if command -v keel-control >/dev/null 2>&1 && { [ -f /etc/keelscale/tailnet.hujson ] || [ -f /usr/local/etc/keelscale/tailnet.hujson ]; }; then echo keel; else echo headscale; fi') \
    || die "Failed to detect control plane mode on $src"

  local tmpd raw_keys valid_keys key_count keys_sha short_sha
  tmpd=$(mktemp -d)
  chmod 0700 "$tmpd"
  DERP_SYNC_TMPD="$tmpd"
  raw_keys="$tmpd/raw.keys"
  valid_keys="$tmpd/authorized_keys"

  if [ "$src_mode" = "keel" ]; then
    run_root "$src" '
      command -v python3 >/dev/null
      keel-control nodes list --json | python3 -c "import sys,json; d=json.load(sys.stdin); [print(n[\"nodeKey\"]) for n in d if n.get(\"nodeKey\")]"
    ' > "$raw_keys" || die "Failed to export node keys from keel-control on $src"
  else
    if [ "$src" = "$PRIMARY_HOST" ]; then
      local paused_state
      paused_state=$(run_root "$PRIMARY_HOST" '[ -f /etc/headscale/SYNC_PAUSED ] && echo paused || echo active') \
        || die "Failed to check /etc/headscale/SYNC_PAUSED on $PRIMARY_HOST"
      [ "$paused_state" != "paused" ] || die "$PRIMARY_HOST has /etc/headscale/SYNC_PAUSED (failover active); pass --from <promoted-standby>"
    fi
    run_root "$src" '
      umask 077
      STAGE=$(mktemp -d /run/hs-derp-export.XXXXXX 2>/dev/null || mktemp -d /tmp/hs-derp-export.XXXXXX)
      cleanup_exp() { rm -rf "$STAGE"; }
      trap cleanup_exp EXIT
      chmod 0700 "$STAGE"
      command -v sqlite3 >/dev/null
      sqlite3 /var/lib/headscale/db.sqlite ".backup $STAGE/db.sqlite"
      test "$(sqlite3 "$STAGE/db.sqlite" "PRAGMA quick_check;")" = "ok"
      sqlite3 "$STAGE/db.sqlite" "SELECT DISTINCT node_key FROM nodes WHERE node_key IS NOT NULL AND LENGTH(node_key) > 0 ORDER BY node_key;"
    ' > "$raw_keys" || die "Failed to export node keys from $src"
  fi

  LC_ALL=C awk '
    NR == 1 { sub(/^\357\273\277/, "") }
    {
      sub(/\r$/, "")
      gsub(/^[ \t]+|[ \t]+$/, "")
      if ($0 == "") next
      if ($0 !~ /^nodekey:[0-9a-fA-F]+$/ || length($0) != 72 || tolower($0) == "nodekey:0000000000000000000000000000000000000000000000000000000000000000") {
        bad = 1
        exit
      }
      k = tolower($0)
      if (!seen[k]++) {
        print k
        c++
      }
    }
    END {
      if (bad || c == 0) exit 1
    }
  ' "$raw_keys" > "$valid_keys" || die "Exported node keys from $src failed validation"
  chmod 0600 "$valid_keys"

  key_count=$(wc -l < "$valid_keys" | tr -d ' ')
  [ "$key_count" -ge "$FLEET_MIN_NODES_ONLINE" ] 2>/dev/null || die "Exported key count $key_count < FLEET_MIN_NODES_ONLINE ($FLEET_MIN_NODES_ONLINE) from $src"
  keys_sha=$(local_sha256 "$valid_keys")
  short_sha=$(printf '%s' "$keys_sha" | cut -c1-8)
  log "Exported $key_count valid node keys from $src (sha256=${short_sha}...)..."

  local ok_count=0 fail_count=0 entry old_ifs r_host r_init r_sudo r_svc r_ak_path sudo_prefix sync_out
  set -f
  for entry in $FLEET_DERP_RELAYS; do
    old_ifs="$IFS"
    IFS=":"
    # shellcheck disable=SC2086
    set -- $entry
    IFS="$old_ifs"
    set +f
    [ "$#" -ge 5 ] || die "Invalid FLEET_DERP_RELAYS entry '$entry'"
    r_host="${1:-}"
    r_init="${3:-}"
    r_sudo="${4:-0}"
    r_svc="${5:-}"
    r_ak_path="${8:-}"

    case "$r_host" in
      ""|-*|*[!a-zA-Z0-9._-]*) die "Invalid DERP relay host '$r_host'" ;;
    esac
    case "$r_init" in
      systemd|openrc) ;;
      *) die "$r_host: invalid init system '$r_init'" ;;
    esac
    case "$r_sudo" in
      0|1) ;;
      *) die "$r_host: invalid sudo flag '$r_sudo'" ;;
    esac
    case "$r_svc" in
      ""|-*|*[!A-Za-z0-9._@-]*) die "$r_host: invalid service name '$r_svc'" ;;
    esac

    sudo_prefix=""
    [ "$r_sudo" = "1" ] && sudo_prefix="sudo -n "

    if ! ssh_run_n "$r_host" 'true' 2>/dev/null; then
      if [ "$r_host" = "$PRIMARY_HOST" ] && [ "$src" != "$PRIMARY_HOST" ]; then
        warn "$r_host unreachable during failover from $PRIMARY_HOST; skipping co-located relay"
      else
        warn "$r_host ($r_init/$r_svc): SSH unreachable"
        fail_count=$((fail_count + 1))
      fi
      set -f
      continue
    fi

    if [ -z "$r_ak_path" ]; then
      if ! r_ak_path=$(probe_derp_auth_keys_path "$r_host" "$r_sudo"); then
        warn "$r_host ($r_init/$r_svc): probe for authorized_keys path failed (refusing sync)"
        fail_count=$((fail_count + 1))
        set -f
        continue
      fi
    fi
    if [ -z "$r_ak_path" ]; then
      warn "$r_host ($r_init/$r_svc): missing authorized_keys path (set 8th field in FLEET_DERP_RELAYS or pass --authorized-keys-file)"
      fail_count=$((fail_count + 1))
      set -f
      continue
    fi
    case "$r_ak_path" in
      /*) ;;
      *) warn "$r_host: invalid authorized_keys path '$r_ak_path'"; fail_count=$((fail_count + 1)); set -f; continue ;;
    esac
    case "$r_ak_path" in
      */|*[!A-Za-z0-9._/-]*)
        warn "$r_host: unsafe authorized_keys path '$r_ak_path'"
        fail_count=$((fail_count + 1))
        set -f
        continue
        ;;
    esac
    case "${r_ak_path}/" in
      */../*|*/./*|*//*)
        warn "$r_host: path traversal in authorized_keys path '$r_ak_path'"
        fail_count=$((fail_count + 1))
        set -f
        continue
        ;;
    esac

    if [ "$dry_run" = "1" ]; then
      printf '  [DRY-RUN] %-7s (%s/%s -> %s): WOULD-SYNC (%s keys, sha256=%s)\n' \
        "$r_host" "$r_init" "$r_svc" "$r_ak_path" "$key_count" "$short_sha"
      ok_count=$((ok_count + 1))
    else
      if sync_out=$(ssh_run_io "$r_host" "${sudo_prefix}/usr/local/sbin/derp-recv-authorized-keys '$r_ak_path' '$r_init' '$r_svc'" < "$valid_keys"); then
        printf '  %-7s (%s/%s -> %s): %s\n' "$r_host" "$r_init" "$r_svc" "$r_ak_path" "${sync_out:-OK}"
        ok_count=$((ok_count + 1))
      else
        warn "$r_host ($r_init/$r_svc -> $r_ak_path): derp-recv-authorized-keys failed"
        fail_count=$((fail_count + 1))
      fi
    fi
    set -f
  done
  set +f

  rm -rf "$tmpd"
  DERP_SYNC_TMPD=""
  log "DERP key sync finished (ok=$ok_count fail=$fail_count)."
  [ "$fail_count" -eq 0 ]
}

cmd_sync_derp_keys() {
  local src="" dry_run=0
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --from)    [ "$#" -ge 2 ] || die "missing value for --from"; src="$2"; shift 2 ;;
      --dry-run) dry_run=1; shift ;;
      -h|--help) usage 0 ;;
      *)         die "Unknown option for sync-derp-keys: $1" ;;
    esac
  done
  require_fleet_env
  [ "$dry_run" = "1" ] || acquire_failover_lock
  sync_derp_keys_impl "$src" "$dry_run"
}

SUB="${1:-}"
[ -n "$SUB" ] || usage 2
shift
case "$SUB" in
  status)         cmd_status "$@" ;;
  failover)       cmd_failover "$@" ;;
  failback)       cmd_failback "$@" ;;
  sync-derp-keys) cmd_sync_derp_keys "$@" ;;
  -h|--help)      usage 0 ;;
  *)              usage 2 ;;
esac
