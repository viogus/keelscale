#!/bin/sh
# Point-in-time validated snapshot & off-host mirror backup for keel-control.
#
# Creates immutable timestamped snapshots (`tailnet-<STAMP>.hujson`, `noise-<STAMP>.key`,
# `state-<STAMP>.json`, `sha256-<STAMP>.txt`) in `/var/backups/keel-control` (mode 0700/0600)
# after validating manifest compilation/policy tests, Noise key format, and state JSON, then
# mirrors and verifies the snapshot across off-host HA control peers so accidental deletions or
# corruptions replicated by live 10s HA sync still have 14 days of immutable recovery points.
#
# Usage:
#   keel-control-backup.sh [--if-leader] [--no-offsite] [--backup-dir DIR] [--retention-days N]
#   keel-control-backup.sh --verify [--backup-dir DIR] [--stamp YYYYMMDD-HHMMSS]
set -eu
umask 077

REPO_ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
IF_LEADER=0
NO_OFFSITE=0
VERIFY_ONLY=0
WANT_STAMP=""
BACKUP_DIR="${KEEL_CONTROL_BACKUP_DIR:-/var/backups/keel-control}"
RETENTION_DAYS="${KEEL_CONTROL_BACKUP_RETENTION_DAYS:-14}"

log()  { printf '[keel-control-backup] %s\n' "$*"; }
warn() { printf '[keel-control-backup] WARN: %s\n' "$*" >&2; }
die()  { printf '[keel-control-backup] ERROR: %s\n' "$*" >&2; exit 1; }

while [ "$#" -gt 0 ]; do
  case "$1" in
    --if-leader) IF_LEADER=1; shift ;;
    --no-offsite) NO_OFFSITE=1; shift ;;
    --verify) VERIFY_ONLY=1; shift ;;
    --stamp)
      [ "$#" -ge 2 ] && [ -n "$2" ] || die "missing value for --stamp"
      WANT_STAMP="$2"
      shift 2
      ;;
    --backup-dir)
      [ "$#" -ge 2 ] && [ -n "$2" ] || die "missing value for --backup-dir"
      BACKUP_DIR="$2"
      shift 2
      ;;
    --retention-days)
      [ "$#" -ge 2 ] && [ -n "$2" ] || die "missing value for --retention-days"
      RETENTION_DAYS="$2"
      shift 2
      ;;
    -h|--help)
      cat <<'EOF'
Usage:
  keel-control-backup.sh [--if-leader] [--no-offsite] [--backup-dir DIR] [--retention-days N]
  keel-control-backup.sh --verify [--backup-dir DIR] [--stamp YYYYMMDD-HHMMSS]
EOF
      exit 0
      ;;
    *) die "unknown option: $1" ;;
  esac
done

case "$BACKUP_DIR" in
  /*/*) ;;
  *) die "backup dir must be a non-root absolute path: $BACKUP_DIR" ;;
esac
case "$BACKUP_DIR" in
  *..*|*/./*|*//*|*[!A-Za-z0-9._/-]*) die "unsafe backup dir path: $BACKUP_DIR" ;;
esac
case "$RETENTION_DAYS" in
  ""|0*|*[!0-9]*) die "invalid retention days: $RETENTION_DAYS" ;;
esac
if [ -n "$WANT_STAMP" ]; then
  case "$WANT_STAMP" in
    [0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]-[0-9][0-9][0-9][0-9][0-9][0-9]) ;;
    *) die "invalid --stamp '$WANT_STAMP' (expected YYYYMMDD-HHMMSS)" ;;
  esac
fi

file_uid() {
  stat -c '%u' "$1" 2>/dev/null || stat -f '%u' "$1" 2>/dev/null || true
}

file_mode_is_private() {
  _m=$(ls -ldL "$1" 2>/dev/null | awk '{print $1}' || true)
  case "$_m" in
    ????------|????------.|????------+|????------@) return 0 ;;
    *) return 1 ;;
  esac
}

load_private_env() {
  _ef="$1"
  [ -f "$_ef" ] && [ ! -L "$_ef" ] && [ -r "$_ef" ] || die "unreadable or symlinked env file: $_ef"
  [ "$(file_uid "$_ef")" = "$(id -u)" ] || die "env file not owned by uid $(id -u): $_ef"
  file_mode_is_private "$_ef" || die "env file must be mode 0600: $_ef"
  # shellcheck disable=SC1090
  . "$_ef"
}

if [ -n "${KEEL_HA_ENV_FILE:-}" ]; then
  load_private_env "$KEEL_HA_ENV_FILE"
elif [ -e /etc/keelscale/ha.env ] || [ -L /etc/keelscale/ha.env ]; then
  load_private_env /etc/keelscale/ha.env
elif [ -e /usr/local/etc/keelscale/ha.env ] || [ -L /usr/local/etc/keelscale/ha.env ]; then
  load_private_env /usr/local/etc/keelscale/ha.env
fi

if [ -n "${KEEL_FLEET_ENV:-}" ]; then
  load_private_env "$KEEL_FLEET_ENV"
elif [ -e /etc/keelscale/fleet.env ] || [ -L /etc/keelscale/fleet.env ]; then
  load_private_env /etc/keelscale/fleet.env
elif [ -e /usr/local/etc/keelscale/fleet.env ] || [ -L /usr/local/etc/keelscale/fleet.env ]; then
  load_private_env /usr/local/etc/keelscale/fleet.env
elif [ -e "$REPO_ROOT/private/fleet.env" ] || [ -L "$REPO_ROOT/private/fleet.env" ]; then
  load_private_env "$REPO_ROOT/private/fleet.env"
fi

KC_BIN="${KEEL_CONTROL_BIN:-}"
if [ -z "$KC_BIN" ]; then
  for _c in /usr/local/bin/keel-control /usr/local/sbin/keel-control /usr/bin/keel-control; do
    if [ -x "$_c" ]; then KC_BIN="$_c"; break; fi
  done
fi
[ -n "$KC_BIN" ] && [ -x "$KC_BIN" ] || die "keel-control binary not found"

HA_SCRIPT="${KEEL_HA_REMOTE_SCRIPT:-/usr/local/bin/keel-control-ha.sh}"

validate_noise_key_file() {
  _nk="$1"
  [ -f "$_nk" ] && [ ! -L "$_nk" ] && [ -s "$_nk" ] || return 1
  _norm=$(tr -d '\r\n' < "$_nk")
  case "$_norm" in
    privkey:*)
      _hex="${_norm#privkey:}"
      case "$_hex" in ""|*[!0-9a-fA-F]*) return 1 ;; esac
      [ "${#_hex}" -eq 64 ]
      ;;
    *) return 1 ;;
  esac
}

validate_state_json_file() {
  _sf="$1"
  [ -f "$_sf" ] && [ ! -L "$_sf" ] && [ -s "$_sf" ] || return 1
  python3 - "$_sf" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], "r", encoding="utf-8"))
assert isinstance(d, dict) and d.get("version") == 1, f"unexpected state schema: {d!r}"
PY
}

sha256_verify_manifest() {
  _dir="$1"
  _sum="$2"
  (
    cd "$_dir"
    if command -v sha256sum >/dev/null 2>&1; then
      sha256sum -c "$_sum" >/dev/null
    else
      shasum -a 256 -c "$_sum" >/dev/null
    fi
  )
}

sha256_create_manifest() {
  _dir="$1"
  shift
  (
    cd "$_dir"
    if command -v sha256sum >/dev/null 2>&1; then
      sha256sum "$@"
    else
      shasum -a 256 "$@"
    fi
  )
}

verify_snapshot_dir() {
  [ -d "$BACKUP_DIR" ] && [ ! -L "$BACKUP_DIR" ] || die "backup directory missing or symlinked: $BACKUP_DIR"
  _stamp="$WANT_STAMP"
  if [ -z "$_stamp" ]; then
    _newest=$(find "$BACKUP_DIR" -maxdepth 1 -type f -name 'sha256-[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]-[0-9][0-9][0-9][0-9][0-9][0-9].txt' | LC_ALL=C sort | tail -n 1 || true)
    [ -n "$_newest" ] || die "no sha256-<STAMP>.txt snapshot found in $BACKUP_DIR"
    _base=$(basename "$_newest")
    _stamp="${_base#sha256-}"
    _stamp="${_stamp%.txt}"
  fi
  _sum_f="$BACKUP_DIR/sha256-${_stamp}.txt"
  _man_f="$BACKUP_DIR/tailnet-${_stamp}.hujson"
  _key_f="$BACKUP_DIR/noise-${_stamp}.key"
  _st_f="$BACKUP_DIR/state-${_stamp}.json"
  for _rf in "$_sum_f" "$_man_f" "$_key_f" "$_st_f"; do
    [ -f "$_rf" ] && [ ! -L "$_rf" ] || die "missing snapshot file: $_rf"
    file_mode_is_private "$_rf" || die "snapshot file is not mode 0600: $_rf"
  done
  sha256_verify_manifest "$BACKUP_DIR" "sha256-${_stamp}.txt" || die "SHA-256 verification failed for sha256-${_stamp}.txt"
  validate_noise_key_file "$_key_f" || die "invalid Noise private key in $_key_f"
  validate_state_json_file "$_st_f" || die "invalid state JSON in $_st_f"

  _vtmp=$(mktemp -d "${TMPDIR:-/tmp}/kc-verify.${_stamp}.XXXXXX")
  chmod 0700 "$_vtmp"
  cp -f "$_man_f" "$_vtmp/tailnet.hujson"
  cp -f "$_key_f" "$_vtmp/control-noise.key"
  cp -f "$_st_f" "$_vtmp/control-state.json"
  chmod 0600 "$_vtmp/tailnet.hujson" "$_vtmp/control-noise.key" "$_vtmp/control-state.json"
  if ! "$KC_BIN" check --manifest "$_vtmp/tailnet.hujson" >/dev/null; then
    rm -rf "$_vtmp"
    die "keel-control check failed on restored manifest $_man_f"
  fi
  _hout=$("$KC_BIN" health --manifest "$_vtmp/tailnet.hujson" --noise-key-path "$_vtmp/control-noise.key" --state-file "$_vtmp/control-state.json" 2>/dev/null || true)
  rm -rf "$_vtmp"
  printf '%s' "$_hout" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d.get("status") == "ok" and d.get("manifestValid") is True and d.get("stateReadable") is True, d
' || die "keel-control health failed on restored snapshot $_stamp: $_hout"
  log "VERIFIED OK: stamp=${_stamp} dir=${BACKUP_DIR}"
}

if [ "$VERIFY_ONLY" = "1" ]; then
  verify_snapshot_dir
  exit 0
fi

if [ "$IF_LEADER" = "1" ]; then
  [ -x "$HA_SCRIPT" ] || exit 0
  "$HA_SCRIPT" assert-leader >/dev/null 2>&1 || exit 0
fi

if command -v flock >/dev/null 2>&1; then
  _lock_dir="/run"
  [ -d "$_lock_dir" ] || _lock_dir="/tmp"
  exec 9>"$_lock_dir/keel-control-backup.lock"
  flock -n 9 || exit 0
fi

MANIFEST="${KEEL_HA_MANIFEST:-/etc/keelscale/tailnet.hujson}"
NOISE_KEY="${KEEL_HA_NOISE_KEY:-/var/lib/keelscale/control-noise.key}"
STATE_FILE="${KEEL_HA_CONTROL_STATE_FILE:-/var/lib/keelscale/control-state.json}"

[ -f "$MANIFEST" ] && [ ! -L "$MANIFEST" ] && [ -s "$MANIFEST" ] || die "missing or invalid manifest: $MANIFEST"
validate_noise_key_file "$NOISE_KEY" || die "missing or invalid Noise key: $NOISE_KEY"
if [ ! -e "$STATE_FILE" ]; then
  (umask 077 && printf '{"version":1}\n' > "$STATE_FILE")
  chmod 0600 "$STATE_FILE"
fi
validate_state_json_file "$STATE_FILE" || die "missing or invalid state file: $STATE_FILE"
"$KC_BIN" check --manifest "$MANIFEST" >/dev/null || die "keel-control check failed on live manifest: $MANIFEST"

[ ! -L "$BACKUP_DIR" ] || die "refusing symlinked backup directory: $BACKUP_DIR"
mkdir -p "$BACKUP_DIR"
chmod 0700 "$BACKUP_DIR"

STAMP=$(date -u +%Y%m%d-%H%M%S)
case "$STAMP" in
  [0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]-[0-9][0-9][0-9][0-9][0-9][0-9]) ;;
  *) die "invalid generated timestamp: $STAMP" ;;
esac

STAGE=""
cleanup() {
  [ -z "${STAGE:-}" ] || rm -rf "$STAGE"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 141' PIPE
trap 'exit 143' HUP TERM

STAGE=$(mktemp -d "$BACKUP_DIR/.stage.${STAMP}.XXXXXX")
chmod 0700 "$STAGE"

MAN_NAME="tailnet-${STAMP}.hujson"
KEY_NAME="noise-${STAMP}.key"
ST_NAME="state-${STAMP}.json"
SUM_NAME="sha256-${STAMP}.txt"

cp -f "$MANIFEST" "$STAGE/$MAN_NAME"
cp -f "$NOISE_KEY" "$STAGE/$KEY_NAME"
cp -f "$STATE_FILE" "$STAGE/$ST_NAME"
chmod 0600 "$STAGE/$MAN_NAME" "$STAGE/$KEY_NAME" "$STAGE/$ST_NAME"
validate_noise_key_file "$STAGE/$KEY_NAME" || die "staged Noise key validation failed"
validate_state_json_file "$STAGE/$ST_NAME" || die "staged state JSON validation failed"
"$KC_BIN" check --manifest "$STAGE/$MAN_NAME" >/dev/null || die "staged manifest check failed"

sha256_create_manifest "$STAGE" "$MAN_NAME" "$KEY_NAME" "$ST_NAME" > "$STAGE/$SUM_NAME"
chmod 0600 "$STAGE/$SUM_NAME"
sha256_verify_manifest "$STAGE" "$SUM_NAME" || die "staged SHA-256 self-check failed"

mv -f "$STAGE/$MAN_NAME" "$BACKUP_DIR/$MAN_NAME"
mv -f "$STAGE/$KEY_NAME" "$BACKUP_DIR/$KEY_NAME"
mv -f "$STAGE/$ST_NAME" "$BACKUP_DIR/$ST_NAME"
mv -f "$STAGE/$SUM_NAME" "$BACKUP_DIR/$SUM_NAME"
rm -rf "$STAGE"
STAGE=""

find "$BACKUP_DIR" -maxdepth 1 -type f \( -name 'tailnet-*.hujson' -o -name 'noise-*.key' -o -name 'state-*.json' -o -name 'sha256-*.txt' \) -mtime +"$RETENTION_DAYS" -delete

in_word_list() {
  _w="$1"; _g=0
  case "$-" in *f*) _g=1 ;; esac
  set -f
  for _i in $2; do
    if [ "$_i" = "$_w" ]; then [ "$_g" = "1" ] || set +f; return 0; fi
  done
  [ "$_g" = "1" ] || set +f
  return 1
}

ssh_target_for() {
  _node="$1"
  _raw=""
  while IFS= read -r _line || [ -n "$_line" ]; do
    _line="${_line#"${_line%%[![:space:]]*}"}"
    case "$_line" in
      ""|\#*) continue ;;
      "${_node}":*)
        _raw="${_line#*:}"
        _raw="${_raw#"${_raw%%[![:space:]]*}"}"
        break
        ;;
    esac
  done <<EOF
${FLEET_SSH_OVERRIDES:-}
EOF
  printf '%s\n' "${_raw:-$_node}"
}

MIRRORED=""
if [ "$NO_OFFSITE" = "0" ]; then
  SELF_NODE="${KEEL_HA_NODE:-$(hostname 2>/dev/null || true)}"
  PEERS="${KEEL_HA_PRIMARY_HOST:-${HS_PRIMARY_HOST:-}} ${KEEL_HA_STANDBY_CN_HOST:-${HS_STANDBY_CN_HOST:-}} ${KEEL_HA_STANDBY_INTL_HOST:-${HS_STANDBY_INTL_HOST:-}}"
  if [ -n "$(printf '%s' "$PEERS" | tr -d ' ')" ]; then
    [ -n "${FLEET_SSH_KNOWN_HOSTS:-}" ] && [ -f "$FLEET_SSH_KNOWN_HOSTS" ] && [ ! -L "$FLEET_SSH_KNOWN_HOSTS" ] \
      || die "FLEET_SSH_KNOWN_HOSTS is required for fail-closed off-host backup mirroring"
    SSH_OPTS="-o ConnectTimeout=10 -o BatchMode=yes -o ControlMaster=no -o ControlPath=none -o StrictHostKeyChecking=yes -o UserKnownHostsFile=$FLEET_SSH_KNOWN_HOSTS"
    SUDO_LIST="${KEEL_HA_SUDO_HOSTS:-${HS_SUDO_HOSTS:-}}"
    set -f
    for _peer in $PEERS; do
      set +f
      [ -n "$_peer" ] || { set -f; continue; }
      [ "$_peer" = "$SELF_NODE" ] && { set -f; continue; }
      _target=$(ssh_target_for "$_peer")
      _pfx=""
      if in_word_list "$_peer" "$SUDO_LIST"; then
        _pfx="sudo -n "
      fi
      # shellcheck disable=SC2086
      tar -C "$BACKUP_DIR" -cf - "$MAN_NAME" "$KEY_NAME" "$ST_NAME" "$SUM_NAME" \
        | ssh $SSH_OPTS $_target "${_pfx}sh -eu -c '
            umask 077
            R_DIR=\"\$1\"
            R_STAMP=\"\$2\"
            R_DAYS=\"\$3\"
            [ ! -L \"\$R_DIR\" ] && [ ! -f \"\$R_DIR\" ]
            mkdir -p \"\$R_DIR\"
            chmod 0700 \"\$R_DIR\"
            R_STAGE=\"\"
            cleanup_r() { [ -z \"\${R_STAGE:-}\" ] || rm -rf \"\$R_STAGE\"; }
            trap cleanup_r EXIT
            trap \"exit 130\" INT
            trap \"exit 141\" PIPE
            trap \"exit 143\" HUP TERM
            R_STAGE=\$(mktemp -d \"\${R_DIR}/.stage.\${R_STAMP}.XXXXXX\")
            chmod 0700 \"\$R_STAGE\"
            tar -o -C \"\$R_STAGE\" -xf -
            for rf in \"tailnet-\${R_STAMP}.hujson\" \"noise-\${R_STAMP}.key\" \"state-\${R_STAMP}.json\" \"sha256-\${R_STAMP}.txt\"; do
              [ -f \"\$R_STAGE/\$rf\" ] && [ ! -L \"\$R_STAGE/\$rf\" ]
              chmod 0600 \"\$R_STAGE/\$rf\"
            done
            (cd \"\$R_STAGE\" && (sha256sum -c \"sha256-\${R_STAMP}.txt\" >/dev/null 2>&1 || shasum -a 256 -c \"sha256-\${R_STAMP}.txt\" >/dev/null))
            /usr/local/bin/keel-control check --manifest \"\$R_STAGE/tailnet-\${R_STAMP}.hujson\" >/dev/null
            mv -f \"\$R_STAGE/tailnet-\${R_STAMP}.hujson\" \"\$R_DIR/tailnet-\${R_STAMP}.hujson\"
            mv -f \"\$R_STAGE/noise-\${R_STAMP}.key\" \"\$R_DIR/noise-\${R_STAMP}.key\"
            mv -f \"\$R_STAGE/state-\${R_STAMP}.json\" \"\$R_DIR/state-\${R_STAMP}.json\"
            mv -f \"\$R_STAGE/sha256-\${R_STAMP}.txt\" \"\$R_DIR/sha256-\${R_STAMP}.txt\"
            rm -rf \"\$R_STAGE\"
            R_STAGE=\"\"
            find \"\$R_DIR\" -maxdepth 1 -type f \\( -name \"tailnet-*.hujson\" -o -name \"noise-*.key\" -o -name \"state-*.json\" -o -name \"sha256-*.txt\" \\) -mtime +\"\$R_DAYS\" -delete
          ' _ '$BACKUP_DIR' '$STAMP' '$RETENTION_DAYS'" 9>&-
      MIRRORED="${MIRRORED:+$MIRRORED,}$_peer"
      set -f
    done
    set +f
  fi
fi

log "OK: ${BACKUP_DIR}/sha256-${STAMP}.txt (mirrored=${MIRRORED:-local-only})"
