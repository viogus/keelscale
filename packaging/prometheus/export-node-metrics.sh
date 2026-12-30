#!/bin/sh
# Atomic zero-port Prometheus `node_exporter` textfile exporter for `keelscaled`.
#
# Reads zero-PII Prometheus `0.0.4` telemetry from the local `keelscaled` daemon over its `0600`
# `SO_PEERCRED`-verified Unix socket via `keel debug metrics`, validates completeness (`keelscaled_up`
# TYPE + sample + trailing newline + strict exposition syntax), and atomically publishes `0644`
# `keelscale.prom` inside the target directory via `mktemp` + `mv -f`.
#
# If `keelscaled` is offline or validation fails, any previous `.prom` file is preserved untouched
# and the script exits non-zero (1 = runtime/validation failure, 2 = invalid/unsafe path or CLI flag).
set -eu
CDPATH=''
unset CDPATH
LC_ALL=C
export LC_ALL

OUT="/var/lib/node_exporter/textfile_collector/keelscale.prom"
KEEL_BIN="/usr/local/bin/keel"

usage() {
  cat <<'EOF'
Usage: export-node-metrics.sh [--out FILE] [--keel-bin PATH]

Options:
  --out FILE        Destination .prom file (default: /var/lib/node_exporter/textfile_collector/keelscale.prom)
  --keel-bin PATH   Path to keel CLI binary or BusyBox keel->keelscaled symlink (default: /usr/local/bin/keel)
  -h, --help        Show this help message
EOF
}

die_usage() {
  echo "[export-node-metrics] ERROR: $*" >&2
  exit 2
}

die_runtime() {
  echo "[export-node-metrics] ERROR: $*" >&2
  exit 1
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --out)
      [ "$#" -ge 2 ] || die_usage "--out requires a file path argument"
      OUT="$2"
      shift 2
      ;;
    --out=*)
      OUT="${1#--out=}"
      shift
      ;;
    --keel-bin)
      [ "$#" -ge 2 ] || die_usage "--keel-bin requires a binary path argument"
      KEEL_BIN="$2"
      shift 2
      ;;
    --keel-bin=*)
      KEEL_BIN="${1#--keel-bin=}"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die_usage "unknown argument '$1'"
      ;;
  esac
done

NL=$(printf '\nX')
NL=${NL%X}

validate_clean_abs_path() {
  _v_path="$1"
  _v_label="$2"
  case "$_v_path" in
    ''|*[!\ -~]*|*"$NL"*)
      die_usage "$_v_label must be a non-empty printable ASCII absolute path"
      ;;
  esac
  case "$_v_path" in
    /*/*) ;;
    /*)
      if [ "$_v_path" = "/" ]; then
        die_usage "$_v_label cannot be '/'"
      fi
      ;;
    *)
      die_usage "$_v_label must be an absolute path (got '$_v_path')"
      ;;
  esac
  case "$_v_path" in
    */|*"//"*|*"/./"*|*"/../"*|*"/."|*"/..")
      die_usage "$_v_label must not contain '..', '.', '//', or a trailing slash (got '$_v_path')"
      ;;
  esac
}

# Verify that a directory exists, is not a symlink itself, and has no non-FHS-root symlink ancestors.
# Standard OS-level root aliases (`/var`, `/tmp`, `/etc`, `/bin`, `/sbin`, `/var/run`) are permitted
# strictly as intermediate ancestors (never as the leaf target directory itself) for OpenWrt/macOS/Linux
# usrmerge compatibility.
validate_dir_chain() {
  _d_path="$1"
  _d_label="$2"
  if [ "$_d_path" != "/" ]; then
    validate_clean_abs_path "$_d_path" "$_d_label"
  fi
  if [ -L "$_d_path" ]; then
    die_usage "$_d_label '$_d_path' must not be a symlink"
  fi
  if [ ! -d "$_d_path" ]; then
    die_usage "$_d_label '$_d_path' does not exist or is not a directory"
  fi

  _cur=""
  _rem="${_d_path#/}"
  while [ -n "$_rem" ]; do
    case "$_rem" in
      */*)
        _seg="${_rem%%/*}"
        _rem="${_rem#*/}"
        ;;
      *)
        _seg="$_rem"
        _rem=""
        ;;
    esac
    _cur="${_cur}/${_seg}"
    if [ -L "$_cur" ]; then
      if [ "$_cur" = "$_d_path" ]; then
        die_usage "$_d_label '$_d_path' must not be a symlink"
      fi
      case "$_cur" in
        /var|/tmp|/etc|/bin|/sbin|/var/run) ;;
        *)
          die_usage "$_d_label '$_d_path' traverses symlinked ancestor '$_cur'"
          ;;
      esac
    fi
    if [ ! -d "$_cur" ]; then
      die_usage "$_d_label '$_d_path' component '$_cur' is not a directory"
    fi
  done
}

validate_clean_abs_path "$OUT" "--out"
validate_clean_abs_path "$KEEL_BIN" "--keel-bin"

OUT_DIR=$(dirname "$OUT")
OUT_BASE=$(basename "$OUT")
[ -n "$OUT_BASE" ] || die_usage "invalid --out filename '$OUT'"
if [ "${#OUT_BASE}" -gt 200 ]; then
  die_usage "--out filename '$OUT_BASE' exceeds 200-byte staging limit"
fi

validate_dir_chain "$OUT_DIR" "--out directory"
if [ -L "$OUT" ]; then
  die_usage "--out '$OUT' must not be a symlink"
fi
if [ -e "$OUT" ] && [ ! -f "$OUT" ]; then
  die_usage "--out '$OUT' exists and is not a regular file"
fi

KEEL_DIR=$(dirname "$KEEL_BIN")
KEEL_BASE=$(basename "$KEEL_BIN")
validate_dir_chain "$KEEL_DIR" "--keel-bin directory"

if [ -L "$KEEL_BIN" ]; then
  # Allow strictly Keelscale's standard BusyBox argv[0] applet symlink (`keel -> keelscaled` in the
  # same directory, or `/usr/bin/keel -> ../local/bin/keelscaled`), verifying the target binary is a
  # regular non-symlink executable in a validated non-symlink directory. Refuse all other symlinks.
  if [ "$KEEL_BASE" != "keel" ]; then
    die_usage "--keel-bin '$KEEL_BIN' must not be a symlink"
  fi
  KEEL_LINK=$(readlink "$KEEL_BIN" 2>/dev/null || true)
  case "$KEEL_LINK" in
    keelscaled|./keelscaled)
      KEEL_RESOLVED="$KEEL_DIR/keelscaled"
      ;;
    ../local/bin/keelscaled|/usr/local/bin/keelscaled)
      if [ "$KEEL_BIN" != "/usr/bin/keel" ] && [ "$KEEL_BIN" != "/usr/local/bin/keel" ]; then
        die_usage "--keel-bin '$KEEL_BIN' points to untrusted symlink target '$KEEL_LINK'"
      fi
      validate_dir_chain "/usr/local/bin" "/usr/local/bin"
      KEEL_RESOLVED="/usr/local/bin/keelscaled"
      ;;
    *)
      die_usage "--keel-bin '$KEEL_BIN' points to untrusted symlink target '$KEEL_LINK'"
      ;;
  esac
  if [ -L "$KEEL_RESOLVED" ] || [ ! -f "$KEEL_RESOLVED" ] || [ ! -x "$KEEL_RESOLVED" ]; then
    die_usage "resolved binary '$KEEL_RESOLVED' for '$KEEL_BIN' is missing, symlinked, or not executable"
  fi
else
  if [ ! -f "$KEEL_BIN" ] || [ ! -x "$KEEL_BIN" ]; then
    die_usage "--keel-bin '$KEEL_BIN' does not exist or is not an executable regular file"
  fi
fi

TMP_FILE=""
cleanup() {
  if [ -n "$TMP_FILE" ]; then
    rm -f "$TMP_FILE"
    TMP_FILE=""
  fi
}
trap cleanup EXIT
trap 'cleanup; exit 129' HUP
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

umask 077
# Prefix with `.` and end with `.XXXXXX` (not `.prom`) so `node_exporter` never scrapes the
# staging file before validation and `chmod 0644` + `mv -f` complete.
TMP_FILE=$(mktemp "$OUT_DIR/.${OUT_BASE}.tmp.XXXXXX") || die_runtime "mktemp failed in '$OUT_DIR'"

if ! "$KEEL_BIN" debug metrics >"$TMP_FILE"; then
  die_runtime "'$KEEL_BIN debug metrics' failed; preserving any existing '$OUT'"
fi

if [ ! -s "$TMP_FILE" ]; then
  die_runtime "'$KEEL_BIN debug metrics' returned empty output"
fi

LAST_NL=$(tail -c 1 "$TMP_FILE" | wc -l)
if [ "$((LAST_NL + 0))" -ne 1 ]; then
  die_runtime "metrics payload does not end with a newline (truncated output)"
fi

ORIG_BYTES=$(wc -c < "$TMP_FILE")
NONUL_BYTES=$(tr -d '\000' < "$TMP_FILE" | wc -c)
if [ "$((ORIG_BYTES + 0))" -ne "$((NONUL_BYTES + 0))" ]; then
  die_runtime "metrics payload contains unexpected NUL byte(s)"
fi

if ! LC_ALL=C awk '
  BEGIN {
    saw_type = 0
    saw_sample = 0
    bad = 0
  }
  {
    if ($0 ~ /[\001-\010\013-\037\177]/) {
      bad = 1
      exit 1
    }
    if ($0 == "# TYPE keelscaled_up gauge") {
      saw_type = 1
      next
    }
    if ($0 ~ /^#/) {
      next
    }
    if ($0 ~ /^keelscaled_up (0|1)$/) {
      saw_sample = 1
      next
    }
    if ($0 !~ /^[a-zA-Z_:][a-zA-Z0-9_:]*(\{("([^"\\]|\\.)*"|[^"}])*\})? -?[0-9]+(\.[0-9]+)?([eE][+-]?[0-9]+)?$/) {
      bad = 1
      exit 1
    }
  }
  END {
    if (bad != 0 || saw_type != 1 || saw_sample != 1) {
      exit 1
    }
  }
' "$TMP_FILE"; then
  die_runtime "metrics payload failed Prometheus 0.0.4 / keelscaled_up completeness check"
fi

# Re-verify directory and target non-symlink invariants immediately prior to atomic rename.
validate_dir_chain "$OUT_DIR" "--out directory"
if [ -L "$OUT" ]; then
  die_usage "--out '$OUT' became a symlink during export; aborting"
fi
if [ -e "$OUT" ] && [ ! -f "$OUT" ]; then
  die_usage "--out '$OUT' is not a regular file; aborting"
fi

chmod 0644 "$TMP_FILE" || die_runtime "chmod 0644 failed on staged metrics file"
mv -f "$TMP_FILE" "$OUT" || die_runtime "atomic mv to '$OUT' failed"
TMP_FILE=""
