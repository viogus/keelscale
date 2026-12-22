#!/bin/sh
# Lossless switch helper between keelscaled (Rust) and tailscaled (Go) on systemd, OpenRC, and OpenWrt procd.
# Usage:
#   keelscale-switch.sh to-keel  [--tun IFACE] [--hostname NAME] [--timeout SECS]
#   keelscale-switch.sh rollback [--tun IFACE] [--timeout SECS]

set -eu
umask 077
LC_ALL=C
export LC_ALL

KEEL_BIN="${KEEL_BIN:-/usr/local/bin/keel}"
ACTION="${1:-}"
[ -n "$ACTION" ] || { echo "Usage: $0 {to-keel|rollback} [--tun IFACE] [--hostname NAME] [--timeout SECS]" >&2; exit 2; }
shift

TUN_IF=""
HOSTNAME_ARG=""
TIMEOUT=30

validate_tun() {
  case "$1" in
    ''|*[!0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._-]*)
      echo "Invalid --tun '$1': disallowed characters" >&2
      exit 2
      ;;
  esac
  case "$1" in
    keel*|tailscale*) ;;
    *) echo "Invalid --tun '$1': must begin with keel or tailscale" >&2; exit 2 ;;
  esac
  [ "${#1}" -le 15 ] || {
    echo "Invalid --tun '$1': exceeds 15 bytes (IFNAMSIZ - 1)" >&2
    exit 2
  }
}

validate_hostname() {
  printf '%s' "$1" | grep -Eq '^[A-Za-z0-9]([A-Za-z0-9._-]{0,251}[A-Za-z0-9])?$' || {
    echo "Invalid --hostname '$1': must match [A-Za-z0-9._-] without whitespace or quotes" >&2
    exit 2
  }
}

validate_timeout() {
  printf '%s' "$1" | grep -Eq '^[1-9][0-9]*$' || {
    echo "Invalid --timeout '$1': must be a positive integer" >&2
    exit 2
  }
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --tun)
      [ "$#" -ge 2 ] || { echo "missing value for --tun" >&2; exit 2; }
      validate_tun "$2"
      TUN_IF="$2"
      shift 2
      ;;
    --hostname)
      [ "$#" -ge 2 ] || { echo "missing value for --hostname" >&2; exit 2; }
      validate_hostname "$2"
      HOSTNAME_ARG="$2"
      shift 2
      ;;
    --timeout)
      [ "$#" -ge 2 ] || { echo "missing value for --timeout" >&2; exit 2; }
      validate_timeout "$2"
      TIMEOUT="$2"
      shift 2
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

detect_platform() {
  if [ -f /etc/rc.common ] && [ -x /sbin/procd ]; then
    echo "procd"
  elif command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    echo "systemd"
  elif command -v rc-service >/dev/null 2>&1; then
    echo "openrc"
  else
    echo "Unsupported init system" >&2
    exit 1
  fi
}

clean_abs_dir() {
  local d="$1"
  case "$d" in
    /*) ;;
    *) return 1 ;;
  esac
  case "$d" in
    *[!A-Za-z0-9._/-]*|*//*) return 1 ;;
  esac
  while [ "$d" != "/" ] && [ "${d%/}" != "$d" ]; do
    d="${d%/}"
  done
  case "/$d/" in
    */./*|*/../*) return 1 ;;
  esac
  case "$d" in
    /|/bin|/boot|/dev|/etc|/home|/lib|/lib64|/opt|/proc|/root|/run|/sbin|/srv|/sys|/tmp|/usr|/usr/bin|/usr/lib|/usr/local|/usr/local/bin|/usr/local/sbin|/usr/sbin|/var|/var/cache|/var/lib|/var/log|/var/run|/var/tmp) return 1 ;;
  esac
  printf '%s' "$d"
}

check_no_symlink_path() {
  local p="$1"
  local cur=""
  local old_ifs="$IFS"
  local glob_off=0
  case "$-" in
    *f*) glob_off=1 ;;
  esac
  set -f
  IFS='/'
  # shellcheck disable=SC2086
  set -- $p
  IFS="$old_ifs"
  for comp in "$@"; do
    [ -n "$comp" ] || continue
    cur="${cur}/${comp}"
    if [ -L "$cur" ]; then
      [ "$glob_off" = "1" ] || set +f
      return 1
    fi
  done
  [ "$glob_off" = "1" ] || set +f
  return 0
}

keelscaled_daemon_running() {
  local pdir p exe uid_line is_daemon cmdsz
  [ -d "/proc/$$" ] && [ -r "/proc/$$/status" ] && [ -r "/proc/$$/cmdline" ] || return 0
  for pdir in /proc/[0-9]*; do
    [ -d "$pdir" ] || continue
    p="${pdir##*/}"
    [ "$p" = "$$" ] && continue
    if [ ! -r "$pdir/status" ]; then
      [ -d "$pdir" ] && return 0
      continue
    fi
    # Fail closed: unreadable status (EACCES/TOCTOU) for a live pid means
    # "assume a root keelscaled" so cleanup never runs under a live daemon.
    if ! uid_line=$(awk '/^Uid:/{print $2; exit}' "$pdir/status" 2>/dev/null); then
      [ -d "$pdir" ] && return 0
      continue
    fi
    [ "$uid_line" = "0" ] || continue
    exe=$(readlink "$pdir/exe" 2>/dev/null || true)
    if [ -z "$exe" ]; then
      [ -d "$pdir" ] || continue
      cmdsz=$(wc -c < "$pdir/cmdline" 2>/dev/null || true)
      cmdsz=$(printf '%s' "$cmdsz" | tr -d ' ' 2>/dev/null || true)
      if [ -L "$pdir/exe" ] && [ -r "$pdir/status" ] \
          && awk '/^Name:/{ok=1} /^VmSize:/{vm=1} END{exit (ok && !vm)?0:1}' "$pdir/status" 2>/dev/null \
          && [ -r "$pdir/cmdline" ] && [ "$cmdsz" = "0" ]; then
        continue
      fi
      return 0
    fi
    case "$exe" in
      */keelscaled|*/keelscaled\ \(deleted\)) ;;
      *) continue ;;
    esac
    if [ ! -r "$pdir/cmdline" ]; then
      [ -d "$pdir" ] && return 0
      continue
    fi
    is_daemon=$(tr '\0' '\n' < "$pdir/cmdline" 2>/dev/null | awk '
      NR==1 {
        seen=1
        sub(/^.*\//, "", $0)
        if ($0 == "keel" || $0 == "keel-derper") { skip=1; exit }
        next
      }
      {
        if (expect_val) { expect_val=0; next }
        if (!endopts && $0 == "--") { endopts=1; next }
        if (!endopts && ($0 == "--help" || $0 == "-h" || $0 == "--version" || $0 == "-V")) { skip=1; exit }
        if (!endopts && ($0 == "--state-dir" || $0 == "--socket" || $0 == "--tun" || $0 == "--mtu" || $0 == "--port" || $0 == "--preferred-derp" || $0 == "--log-level")) { expect_val=1; next }
        if (!endopts && $0 ~ /^--/) { next }
        if ($0 ~ /^(derper|cli|up|down|set|status|path|ip|whois|debug|netcheck|ping|migrate-state|cleanup-net|version|help)$/) { skip=1; exit }
        exit
      }
      END { if (!seen) exit 3; print (skip ? "0" : "1") }
    ') || {
      # Fail closed when cmdline cannot be read (EACCES/TOCTOU).
      [ -d "$pdir" ] && return 0
      continue
    }
    [ "$is_daemon" = "0" ] || return 0
  done
  return 1
}

has_openwrt_standby_dropin() {
  local f cfg
  for f in /tmp/dnsmasq.d/keelscale-*.conf \
    /tmp/dnsmasq.*.d/keelscale-*.conf \
    /var/dnsmasq.d/keelscale-*.conf \
    /var/dnsmasq.*.d/keelscale-*.conf \
    /etc/dnsmasq.d/keelscale-*.conf; do
    if [ -e "$f" ] || [ -L "$f" ]; then
      return 0
    fi
  done
  for cfg in /tmp/etc/dnsmasq.conf.* /var/etc/dnsmasq.conf.*; do
    [ -f "$cfg" ] || continue
    if sed -n 's/^[[:space:]]*conf-dir=\([^,[:space:]]*\).*/\1/p' "$cfg" 2>/dev/null | {
      while IFS= read -r cd; do
        case "$cd" in
          /*)
            for f in "$cd"/keelscale-*.conf; do
              if [ -e "$f" ] || [ -L "$f" ]; then
                exit 0
              fi
            done
            ;;
        esac
      done
      exit 1
    }; then
      return 0
    fi
  done
  return 1
}

cleanup_keel_net() {
  local iface="$1"
  local strict="${2:-0}"
  local allow_exit_node="${3:-0}"
  local default_state="/var/lib/keelscale"
  if [ -f /etc/rc.common ] && [ -x /sbin/procd ]; then
    default_state="/etc/keelscale"
  fi
  local state_dir
  state_dir=$(clean_abs_dir "${KEEL_STATE_DIR:-$default_state}") || {
    echo "Refusing cleanup with invalid KEEL_STATE_DIR" >&2
    [ "$strict" = "1" ] && return 1 || return 0
  }
  local sock_path="${KEEL_SOCKET:-/var/run/keelscale/keelscaled.sock}"
  if keelscaled_daemon_running; then
    echo "Refusing cleanup while keelscaled is still running" >&2
    [ "$strict" = "1" ] && return 1 || return 0
  fi
  if ! check_no_symlink_path "$state_dir" || [ -L "$state_dir/state.json" ]; then
    echo "Refusing cleanup with symlinked state path in $state_dir" >&2
    [ "$strict" = "1" ] && return 1 || return 0
  fi
  if [ -e "$state_dir/state.json" ] && [ ! -f "$state_dir/state.json" ]; then
    echo "Refusing cleanup with non-regular state.json in $state_dir" >&2
    [ "$strict" = "1" ] && return 1 || return 0
  fi
  if [ -f "$state_dir/state.json" ]; then
    if [ ! -r "$state_dir/state.json" ]; then
      echo "Refusing cleanup with unreadable state.json in $state_dir" >&2
      [ "$strict" = "1" ] && return 1 || return 0
    fi
    if command -v python3 >/dev/null 2>&1; then
      local py_rc=0
      python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); p=d.get("prefs") if isinstance(d, dict) else None; sys.exit(2 if not isinstance(p, dict) else (3 if p.get("want_running") is True and not p.get("advertise_exit_node") and isinstance(p.get("exit_node"), str) and bool(p.get("exit_node")) else 0))' "$state_dir/state.json" >/dev/null 2>&1 || py_rc=$?
      if [ "$py_rc" -eq 3 ]; then
        if [ "$allow_exit_node" != "1" ]; then
          echo "Refusing cleanup with standby exit-node state active in $state_dir/state.json" >&2
          [ "$strict" = "1" ] && return 1 || return 0
        fi
      elif [ "$py_rc" -ne 0 ]; then
        echo "Refusing cleanup with corrupt/incomplete state.json in $state_dir" >&2
        [ "$strict" = "1" ] && return 1 || return 0
      fi
    else
      if ! grep -Eq '(^|[{,])[[:space:]]*"prefs"[[:space:]]*:' "$state_dir/state.json" 2>/dev/null \
        || ! grep -Eq '(^|[{,])[[:space:]]*"wg_port"[[:space:]]*:' "$state_dir/state.json" 2>/dev/null \
        || ! awk 'NF{last=$0} END{exit(last ~ /}[[:space:]]*$/ ? 0 : 1)}' "$state_dir/state.json" 2>/dev/null; then
        echo "Refusing cleanup with corrupt/incomplete state.json in $state_dir" >&2
        [ "$strict" = "1" ] && return 1 || return 0
      fi
      if [ "$allow_exit_node" != "1" ] && grep -Eq '(^|[{,])[[:space:]]*"want_running"[[:space:]]*:[[:space:]]*true' "$state_dir/state.json" 2>/dev/null \
        && ! grep -Eq '(^|[{,])[[:space:]]*"advertise_exit_node"[[:space:]]*:[[:space:]]*true' "$state_dir/state.json" 2>/dev/null \
        && grep -Eq '(^|[{,])[[:space:]]*"exit_node"[[:space:]]*:[[:space:]]*"[A-Za-z0-9:._-]' "$state_dir/state.json" 2>/dev/null; then
        echo "Refusing cleanup with standby exit-node state active in $state_dir/state.json" >&2
        [ "$strict" = "1" ] && return 1 || return 0
      fi
    fi
  fi
  local kbin="${KEELSCALED_BIN:-/usr/local/bin/keelscaled}"
  if [ ! -x "$kbin" ] && [ -x "${KEEL_BIN:-}" ]; then
    kbin="$KEEL_BIN"
  fi
  if [ -x "$kbin" ] && "$kbin" cleanup-net --help 2>/dev/null | grep -q 'cleanup-net'; then
    # Never fall through to raw `ip rule del` when `cleanup-net` refuses fail-closed.
    # Pre-start to-keel allows an active exit-node state because keelscaled re-arms its own
    # kill-switch on startup; rollback keeps the strict guard.
    local kforce=""
    [ "$allow_exit_node" = "1" ] && kforce="--force"
    if ! "$kbin" cleanup-net --socket "$sock_path" --tun "$iface" --state-dir "$state_dir" $kforce; then
      if [ "$strict" = "1" ]; then
        return 1
      fi
      return 0
    fi
  elif command -v ip >/dev/null 2>&1; then
    # Fail closed in raw fallback: verify daemon dead, DNS backup/marker/drop-in absent, delete 5267/5265 first.
    if keelscaled_daemon_running; then
      [ "$strict" = "1" ] && return 1 || return 0
    fi
    if [ -e "$state_dir/resolv.conf.keel-backup" ] \
      || [ -L "$state_dir/resolv.conf.keel-backup" ] \
      || grep -q '^# Generated by keelscaled' /etc/resolv.conf 2>/dev/null \
      || has_openwrt_standby_dropin; then
      echo "Refusing raw cleanup while keelscaled DNS backup/marker/drop-in still requires restore" >&2
      [ "$strict" = "1" ] && return 1 || return 0
    fi
    local has_v6=0
    [ -e /proc/net/if_inet6 ] && has_v6=1
    for p in 5267 5265; do
      while ip -4 rule del pref "$p" 2>/dev/null; do :; done
      if [ "$has_v6" = "1" ]; then
        while ip -6 rule del pref "$p" 2>/dev/null; do :; done
      fi
    done
    local r4 r6=""
    if ! r4=$(ip -4 rule show 2>/dev/null); then
      echo "Refusing raw cleanup: unable to verify ip -4 rules" >&2
      [ "$strict" = "1" ] && return 1 || return 0
    fi
    if [ "$has_v6" = "1" ] && ! r6=$(ip -6 rule show 2>/dev/null); then
      echo "Refusing raw cleanup: unable to verify ip -6 rules" >&2
      [ "$strict" = "1" ] && return 1 || return 0
    fi
    if printf '%s\n%s\n' "$r4" "$r6" | grep -Eq '^(5267|5265):'; then
      echo "Refusing raw cleanup: pref 5267/5265 still active" >&2
      [ "$strict" = "1" ] && return 1 || return 0
    fi
    for p in 5266 5260 5245 5240; do
      while ip -4 rule del pref "$p" 2>/dev/null; do :; done
      if [ "$has_v6" = "1" ]; then
        while ip -6 rule del pref "$p" 2>/dev/null; do :; done
      fi
    done
    ip -4 route flush table 5280 2>/dev/null || true
    if [ "$has_v6" = "1" ]; then
      ip -6 route flush table 5280 2>/dev/null || true
    fi
    ip link del "$iface" 2>/dev/null || true
  fi
}

wait_proc_gone() {
  local proc="$1"
  local iface="$2"
  local go_iface="${3:-tailscale0}"
  local i=0 proc_alive=0 _p _uid _pdir _cmdline
  while [ "$i" -lt 12 ]; do
    proc_alive=0
    if [ "$proc" = "keelscaled" ]; then
      if keelscaled_daemon_running; then
        proc_alive=1
      fi
    elif command -v pidof >/dev/null 2>&1; then
      for _p in $(pidof "$proc" 2>/dev/null || true); do
        if [ ! -r "/proc/$_p/status" ]; then
          [ -d "/proc/$_p" ] && proc_alive=1
          [ "$proc_alive" = "0" ] || break
          continue
        fi
        if ! _uid=$(awk '/^Uid:/{print $2; exit}' "/proc/$_p/status" 2>/dev/null); then
          [ -d "/proc/$_p" ] && proc_alive=1
          [ "$proc_alive" = "0" ] || break
          continue
        fi
        [ "$_uid" = "0" ] && proc_alive=1
        [ "$proc_alive" = "0" ] || break
      done
    else
      # pidof unavailable (minimal systemd/openrc): scan /proc for a matching
      # root-owned cmdline instead of failing open.
      for _pdir in /proc/[0-9]*; do
        [ -d "$_pdir" ] || continue
        _p="${_pdir##*/}"
        _cmdline=$(tr '\0' ' ' < "$_pdir/cmdline" 2>/dev/null || true)
        case "$_cmdline" in
          *"/$proc"|*"/$proc "*|"$proc"|"$proc "*) ;;
          *) continue ;;
        esac
        if [ ! -r "$_pdir/status" ]; then
          [ -d "$_pdir" ] && proc_alive=1
          [ "$proc_alive" = "0" ] || break
          continue
        fi
        if ! _uid=$(awk '/^Uid:/{print $2; exit}' "$_pdir/status" 2>/dev/null); then
          [ -d "$_pdir" ] && proc_alive=1
          [ "$proc_alive" = "0" ] || break
          continue
        fi
        [ "$_uid" = "0" ] && proc_alive=1
        [ "$proc_alive" = "0" ] || break
      done
    fi
    if [ "$proc_alive" = "0" ] && [ ! -e "/sys/class/net/$iface" ] && [ ! -e "/sys/class/net/$go_iface" ]; then
      return 0
    fi
    i=$((i + 1))
    sleep 1
  done
  echo "Warning: $proc / $iface / $go_iface did not finish stopping within 12s" >&2
  return 1
}

wait_keel_running() {
  local i=0
  while [ "$i" -lt "$TIMEOUT" ]; do
    if "$KEEL_BIN" --socket "$KEEL_SOCKET" status --json 2>/dev/null | grep -Eq '"backend_state"[[:space:]]*:[[:space:]]*"Running"'; then
      echo "keelscaled Running after ${i}s"
      return 0
    fi
    i=$((i + 1))
    sleep 1
  done
  echo "Timed out waiting for keelscaled Running after ${TIMEOUT}s" >&2
  return 1
}

standby_exit_guard_active() {
  local state_file="$1/state.json"
  [ -f "$state_file" ] && [ -r "$state_file" ] || return 1
  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); p=d.get("prefs") if isinstance(d,dict) else None; sys.exit(0 if isinstance(p,dict) and p.get("want_running") is True and not p.get("advertise_exit_node") and isinstance(p.get("exit_node"),str) and bool(p.get("exit_node").strip()) else 1)' "$state_file" >/dev/null 2>&1
    return $?
  fi
  grep -Eq '(^|[{,])[[:space:]]*"want_running"[[:space:]]*:[[:space:]]*true' "$state_file" 2>/dev/null \
    && grep -Eq '(^|[{,])[[:space:]]*"exit_node"[[:space:]]*:[[:space:]]*"[A-Za-z0-9:._-]' "$state_file" 2>/dev/null \
    && ! grep -Eq '(^|[{,])[[:space:]]*"advertise_exit_node"[[:space:]]*:[[:space:]]*true' "$state_file" 2>/dev/null
}

wait_killswitch_armed() {
  command -v ip >/dev/null 2>&1 || return 1
  local i=0 rules4 routes4
  while [ "$i" -lt "$TIMEOUT" ]; do
    rules4=$(ip -4 rule show 2>/dev/null) || rules4=""
    routes4=$(ip -4 route show table 5280 2>/dev/null) || routes4=""
    if printf '%s\n' "$rules4" | grep -Eq '^5267:' \
      || printf '%s\n' "$routes4" | grep -Eq '^(0\.0\.0\.0/1|128\.0\.0\.0/1)[[:space:]]'; then
      echo "exit-node kill-switch armed after ${i}s"
      return 0
    fi
    i=$((i + 1))
    sleep 1
  done
  echo "Timed out waiting for exit-node kill-switch re-arm after ${TIMEOUT}s" >&2
  return 1
}

wait_keel_ready() {
  wait_keel_running || return 1
  if standby_exit_guard_active "$KEEL_STATE_DIR"; then
    wait_killswitch_armed || return 1
  fi
}

start_go_ready() {
  start_go_service || return 1
  wait_go_running || return 1
  if standby_exit_guard_active "$KEEL_STATE_DIR"; then
    wait_killswitch_armed || return 1
  fi
}

wait_go_running() {
  local i=0
  while [ "$i" -lt "$TIMEOUT" ]; do
    if tailscale status --json 2>/dev/null | grep -Eq '"BackendState"[[:space:]]*:[[:space:]]*"Running"'; then
      echo "tailscaled Running after ${i}s"
      return 0
    fi
    i=$((i + 1))
    sleep 1
  done
  echo "Timed out waiting for tailscaled Running after ${TIMEOUT}s" >&2
  return 1
}

start_go_service() {
  case "$PLATFORM" in
    systemd) systemctl enable --now tailscaled.service ;;
    openrc)
      rc-update add tailscaled default
      rc-service tailscaled start
      ;;
    procd)
      /etc/init.d/"$GO_SERVICE" enable
      /etc/init.d/"$GO_SERVICE" start
      ;;
  esac
}

stop_keel_service() {
  case "$PLATFORM" in
    systemd)
      systemctl disable --now keelscaled.service 2>/dev/null || true
      ;;
    openrc)
      rc-service keelscaled stop 2>/dev/null || true
      rc-update del keelscaled default 2>/dev/null || true
      ;;
    procd)
      /etc/init.d/keelscaled stop 2>/dev/null || true
      /etc/init.d/keelscaled disable 2>/dev/null || true
      ;;
  esac
  # `set -e` is active: propagate failure explicitly so callers can run rollback instead of
  # aborting the script mid-way (previously wait_proc_gone exited before cleanup/start_go).
  wait_proc_gone keelscaled "$IFACE" || return 1
}

PLATFORM=$(detect_platform)
case "$PLATFORM" in
  procd)
    GO_STATE="/etc/tailscale/tailscaled.state"
    KEEL_STATE_DIR="${KEEL_STATE_DIR:-/etc/keelscale}"
    KEEL_SOCKET="${KEEL_SOCKET:-/var/run/keelscale/keelscaled.sock}"
    DEFAULT_TUN="tailscale0"
    GO_SERVICE="tailscale"
    ;;
  systemd|openrc)
    GO_STATE="/var/lib/tailscale/tailscaled.state"
    KEEL_STATE_DIR="${KEEL_STATE_DIR:-/var/lib/keelscale}"
    KEEL_SOCKET="${KEEL_SOCKET:-/var/run/keelscale/keelscaled.sock}"
    DEFAULT_TUN="keel0"
    GO_SERVICE="tailscaled"
    ;;
esac

IFACE="${TUN_IF:-$DEFAULT_TUN}"

case "$ACTION" in
  to-keel)
    [ -x "$KEEL_BIN" ] || { echo "Missing $KEEL_BIN" >&2; exit 1; }
    KEEL_STATE_DIR=$(clean_abs_dir "$KEEL_STATE_DIR") || { echo "Invalid KEEL_STATE_DIR" >&2; exit 1; }
    check_no_symlink_path "$KEEL_STATE_DIR" || { echo "Refusing symlinked KEEL_STATE_DIR: $KEEL_STATE_DIR" >&2; exit 1; }
    [ ! -L "$KEEL_STATE_DIR/state.json" ] || { echo "Refusing symlinked state.json" >&2; exit 1; }
    mkdir -p "$KEEL_STATE_DIR"
    chmod 0700 "$KEEL_STATE_DIR"
    if [ -f "$GO_STATE" ] && [ ! -f "$KEEL_STATE_DIR/state.json" ]; then
      if [ -n "$HOSTNAME_ARG" ]; then
        "$KEEL_BIN" migrate-state --from "$GO_STATE" --to "$KEEL_STATE_DIR/state.json" --hostname "$HOSTNAME_ARG"
      else
        "$KEEL_BIN" migrate-state --from "$GO_STATE" --to "$KEEL_STATE_DIR/state.json"
      fi
      chmod 0600 "$KEEL_STATE_DIR/state.json"
    fi

    case "$PLATFORM" in
      systemd)
        systemctl disable --now tailscaled.service 2>/dev/null || true
        if ! wait_proc_gone tailscaled "$IFACE"; then
          echo "tailscaled did not stop; restarting it and aborting switch" >&2
          start_go_ready || { echo "Failed to restore tailscaled and exit-node kill-switch" >&2; exit 1; }
          exit 1
        fi
        if ! cleanup_keel_net "$IFACE" 1 1; then
          echo "Refusing to start keelscaled because cleanup-net failed closed" >&2
          start_go_ready || { echo "Failed to restore tailscaled and exit-node kill-switch" >&2; exit 1; }
          exit 1
        fi
        if ! systemctl enable --now keelscaled.service || ! wait_keel_ready; then
          echo "to-keel failed; automatically rolling back to tailscaled" >&2
          if ! stop_keel_service; then
            echo "Refusing auto-rollback start of $GO_SERVICE because keelscaled did not stop" >&2
            exit 1
          fi
          if cleanup_keel_net "$IFACE" 1 1; then
            start_go_ready || { echo "Failed to restore tailscaled and exit-node kill-switch" >&2; exit 1; }
          else
            echo "Refusing auto-rollback start of $GO_SERVICE because cleanup-net failed closed" >&2
          fi
          exit 1
        fi
        ;;
      openrc)
        rc-service tailscaled stop 2>/dev/null || true
        rc-update del tailscaled default 2>/dev/null || true
        if ! wait_proc_gone tailscaled "$IFACE"; then
          echo "tailscaled did not stop; restarting it and aborting switch" >&2
          start_go_ready || { echo "Failed to restore tailscaled and exit-node kill-switch" >&2; exit 1; }
          exit 1
        fi
        if ! cleanup_keel_net "$IFACE" 1 1; then
          echo "Refusing to start keelscaled because cleanup-net failed closed" >&2
          start_go_ready || { echo "Failed to restore tailscaled and exit-node kill-switch" >&2; exit 1; }
          exit 1
        fi
        if ! rc-update add keelscaled default || ! rc-service keelscaled start || ! wait_keel_ready; then
          echo "to-keel failed; automatically rolling back to tailscaled" >&2
          if ! stop_keel_service; then
            echo "Refusing auto-rollback start of $GO_SERVICE because keelscaled did not stop" >&2
            exit 1
          fi
          if cleanup_keel_net "$IFACE" 1 1; then
            start_go_ready || { echo "Failed to restore tailscaled and exit-node kill-switch" >&2; exit 1; }
          else
            echo "Refusing auto-rollback start of $GO_SERVICE because cleanup-net failed closed" >&2
          fi
          exit 1
        fi
        ;;
      procd)
        /etc/init.d/"$GO_SERVICE" stop 2>/dev/null || true
        /etc/init.d/"$GO_SERVICE" disable 2>/dev/null || true
        if ! wait_proc_gone tailscaled "$IFACE"; then
          echo "tailscaled did not stop; restarting it and aborting switch" >&2
          start_go_ready || { echo "Failed to restore tailscaled and exit-node kill-switch" >&2; exit 1; }
          exit 1
        fi
        if ! cleanup_keel_net "$IFACE" 1 1; then
          echo "Refusing to start keelscaled because cleanup-net failed closed" >&2
          start_go_ready || { echo "Failed to restore tailscaled and exit-node kill-switch" >&2; exit 1; }
          exit 1
        fi
        if ! /etc/init.d/keelscaled enable || ! /etc/init.d/keelscaled start || ! wait_keel_ready; then
          echo "to-keel failed; automatically rolling back to $GO_SERVICE" >&2
          if ! stop_keel_service; then
            echo "Refusing auto-rollback start of $GO_SERVICE because keelscaled did not stop" >&2
            exit 1
          fi
          if cleanup_keel_net "$IFACE" 1 1; then
            start_go_ready || { echo "Failed to restore tailscaled and exit-node kill-switch" >&2; exit 1; }
          else
            echo "Refusing auto-rollback start of $GO_SERVICE because cleanup-net failed closed" >&2
          fi
          exit 1
        fi
        ;;
    esac
    ;;

  rollback)
    if ! stop_keel_service; then
      echo "Refusing rollback start of $GO_SERVICE because keelscaled did not stop" >&2
      exit 1
    fi
    if ! cleanup_keel_net "$IFACE" 1; then
      echo "Refusing rollback start of $GO_SERVICE because cleanup-net failed closed" >&2
      exit 1
    fi
    if ! start_go_ready; then
      echo "Rollback failed to start $GO_SERVICE" >&2
      exit 1
    fi
    ;;

  *)
    echo "Unknown action: $ACTION (expected to-keel or rollback)" >&2
    exit 2
    ;;
esac
