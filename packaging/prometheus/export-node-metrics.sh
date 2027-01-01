#!/bin/sh
# Atomic zero-port Prometheus `node_exporter` textfile exporter for `keelscaled`.
#
# Reads zero-PII Prometheus `0.0.4` telemetry from the local `keelscaled` daemon over its `0600`
# `SO_PEERCRED`-verified Unix socket via `keel debug metrics`, validates completeness (`keelscaled_up`
# TYPE + sample ordering/uniqueness + trailing newline + strict exposition grammar), and atomically
# publishes `0644` `keelscale.prom` inside a trusted non-writable target directory via `mktemp` + `mv -f --`.
#
# If `keelscaled` is offline or validation fails, any previous `.prom` file is preserved untouched
# and the script exits non-zero (1 = runtime/validation failure, 2 = invalid/unsafe path, ownership,
# permissions, or CLI flag).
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

MY_UID=$(id -u 2>/dev/null || true)
case "$MY_UID" in
  ''|*[!0-9]*)
    die_usage "unable to determine caller numeric UID"
    ;;
esac

NL=$(printf '\nX')
NL=${NL%X}

file_uid() {
  _fu_out=$(stat -c '%u' "$1" 2>/dev/null || true)
  case "$_fu_out" in
    ''|*[!0-9]*)
      _fu_out=$(stat -f '%u' "$1" 2>/dev/null || true)
      ;;
  esac
  case "$_fu_out" in
    ''|*[!0-9]*)
      _fu_out=$(ls -ldn "$1" 2>/dev/null | awk 'NR==1 {print $3}' || true)
      ;;
  esac
  case "$_fu_out" in
    ''|*[!0-9]*)
      return 1
      ;;
  esac
  printf '%s\n' "$_fu_out"
}

file_uid_deref() {
  _fud_out=$(stat -Lc '%u' "$1" 2>/dev/null || true)
  case "$_fud_out" in
    ''|*[!0-9]*)
      _fud_out=$(stat -Lf '%u' "$1" 2>/dev/null || true)
      ;;
  esac
  case "$_fud_out" in
    ''|*[!0-9]*)
      _fud_out=$(ls -ldnL "$1" 2>/dev/null | awk 'NR==1 {print $3}' || true)
      ;;
  esac
  case "$_fud_out" in
    ''|*[!0-9]*)
      return 1
      ;;
  esac
  printf '%s\n' "$_fud_out"
}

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

check_ancestor_entry() {
  _cae="$1"
  _cae_label="$2"
  if [ -L "$_cae" ]; then
    _cluid=$(file_uid "$_cae" || true)
    if [ "$_cluid" != "0" ] && [ "$_cluid" != "$MY_UID" ]; then
      die_usage "$_cae_label ancestor symlink '$_cae' is owned by untrusted uid '$_cluid'"
    fi
  fi
  _cauid=$(file_uid_deref "$_cae" || true)
  if [ "$_cauid" != "0" ] && [ "$_cauid" != "$MY_UID" ]; then
    die_usage "$_cae_label ancestor '$_cae' is owned by untrusted uid '$_cauid'"
  fi
  _camode=$(ls -ldnL "$_cae" 2>/dev/null | awk 'NR==1 {print $1}' || true)
  case "$_camode" in
    ''|*+*)
      die_usage "$_cae_label ancestor '$_cae' carries extended ACLs or unreadable mode ($_camode)"
      ;;
    d????w*|d???????w*)
      case "$_camode" in
        d????????[tT]*)
          if [ "$_cauid" != "0" ]; then
            die_usage "$_cae_label sticky ancestor '$_cae' must be owned by root (got uid '$_cauid')"
          fi
          ;;
        *)
          die_usage "$_cae_label ancestor '$_cae' must not be un-sticky group/world writable ($_camode)"
          ;;
      esac
      ;;
    d*) ;;
    *)
      die_usage "$_cae_label ancestor '$_cae' is not a directory ($_camode)"
      ;;
  esac
}

# Walk logical + symlink-resolved (`namei`) ancestors from `/`, permitting only standard FHS root
# directory aliases (`/var`, `/tmp`, `/etc`, `/bin`, `/sbin`, `/var/run`) as intermediate symlinks
# while following their `readlink` targets (up to 16 hops) to verify every resolved directory's
# UID ownership, sticky/writability bits, and absence of extended ACLs.
walk_namei_ancestors() {
  _wn_in="$1"
  _wn_label="$2"
  case "$_wn_in" in
    /*) ;;
    *) die_usage "$_wn_label internal non-absolute path '$_wn_in'" ;;
  esac
  check_ancestor_entry "/" "$_wn_label"
  _wn_cur="/"
  _wn_rem="${_wn_in#/}"
  _wn_hops=0
  while [ -n "$_wn_rem" ]; do
    case "$_wn_rem" in
      */*)
        _wn_seg="${_wn_rem%%/*}"
        _wn_rem="${_wn_rem#*/}"
        ;;
      *)
        _wn_seg="$_wn_rem"
        _wn_rem=""
        ;;
    esac
    case "$_wn_seg" in
      ''|'.') continue ;;
      '..')
        _wn_cur=$(dirname "$_wn_cur")
        continue
        ;;
    esac
    if [ "$_wn_cur" = "/" ]; then
      _wn_nxt="/$_wn_seg"
    else
      _wn_nxt="$_wn_cur/$_wn_seg"
    fi
    if [ -L "$_wn_nxt" ]; then
      case "$_wn_nxt" in
        /var|/tmp|/etc|/bin|/sbin|/var/run) ;;
        *)
          die_usage "$_wn_label '$_wn_in' traverses symlinked ancestor '$_wn_nxt'"
          ;;
      esac
      check_ancestor_entry "$_wn_nxt" "$_wn_label"
      _wn_hops=$((_wn_hops + 1))
      if [ "$_wn_hops" -gt 16 ]; then
        die_usage "$_wn_label '$_wn_in' symlink chain exceeds 16 hops"
      fi
      _wn_rl=$(readlink "$_wn_nxt" 2>/dev/null || true)
      if [ -z "$_wn_rl" ]; then
        die_usage "$_wn_label unreadable symlink ancestor '$_wn_nxt'"
      fi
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
      check_ancestor_entry "$_wn_nxt" "$_wn_label"
      _wn_cur="$_wn_nxt"
    fi
  done
}

# Validate a leaf directory (`OUT_DIR`, `KEEL_DIR`, `/usr/local/bin`): must be a real non-symlink
# directory owned by `0` or `MY_UID`, with ZERO group/world-write bits (even if sticky `1777`!),
# no extended ACLs (`+`), and a clean `namei` ancestor chain.
validate_strict_leaf_dir() {
  _ld_path="$1"
  _ld_label="$2"
  if [ "$_ld_path" != "/" ]; then
    validate_clean_abs_path "$_ld_path" "$_ld_label"
  fi
  if [ -L "$_ld_path" ]; then
    die_usage "$_ld_label '$_ld_path' must not be a symlink"
  fi
  if [ ! -d "$_ld_path" ]; then
    die_usage "$_ld_label '$_ld_path' does not exist or is not a directory"
  fi
  _ld_uid=$(file_uid "$_ld_path" || true)
  if [ "$_ld_uid" != "0" ] && [ "$_ld_uid" != "$MY_UID" ]; then
    die_usage "$_ld_label '$_ld_path' must be owned by root or uid $MY_UID (got uid '$_ld_uid')"
  fi
  _ld_mode=$(ls -ldn "$_ld_path" 2>/dev/null | awk 'NR==1 {print $1}' || true)
  case "$_ld_mode" in
    ''|*+*)
      die_usage "$_ld_label '$_ld_path' carries extended ACLs or unreadable mode ($_ld_mode)"
      ;;
    d????w*|d???????w*)
      die_usage "$_ld_label '$_ld_path' must not be group- or world-writable ($_ld_mode)"
      ;;
    d*) ;;
    *)
      die_usage "$_ld_label '$_ld_path' is not a directory ($_ld_mode)"
      ;;
  esac
  walk_namei_ancestors "$_ld_path" "$_ld_label"
}

validate_trusted_exec_file() {
  _ef_path="$1"
  _ef_label="$2"
  if [ -L "$_ef_path" ] || [ ! -f "$_ef_path" ] || [ ! -x "$_ef_path" ]; then
    die_usage "$_ef_label '$_ef_path' is missing, symlinked, or not an executable regular file"
  fi
  _ef_uid=$(file_uid "$_ef_path" || true)
  if [ "$_ef_uid" != "0" ] && [ "$_ef_uid" != "$MY_UID" ]; then
    die_usage "$_ef_label '$_ef_path' must be owned by root or uid $MY_UID (got uid '$_ef_uid')"
  fi
  _ef_mode=$(ls -ldn "$_ef_path" 2>/dev/null | awk 'NR==1 {print $1}' || true)
  case "$_ef_mode" in
    ''|*+*)
      die_usage "$_ef_label '$_ef_path' carries extended ACLs or unreadable mode ($_ef_mode)"
      ;;
    -????w*|-???????w*)
      die_usage "$_ef_label '$_ef_path' must not be group- or world-writable ($_ef_mode)"
      ;;
    -*) ;;
    *)
      die_usage "$_ef_label '$_ef_path' is not a regular file ($_ef_mode)"
      ;;
  esac
}

validate_existing_out_target() {
  _eo_path="$1"
  if [ -L "$_eo_path" ]; then
    die_usage "--out '$_eo_path' must not be a symlink"
  fi
  if [ -e "$_eo_path" ]; then
    if [ ! -f "$_eo_path" ]; then
      die_usage "--out '$_eo_path' exists and is not a regular file"
    fi
    _eo_uid=$(file_uid "$_eo_path" || true)
    if [ "$_eo_uid" != "0" ] && [ "$_eo_uid" != "$MY_UID" ]; then
      die_usage "--out '$_eo_path' is owned by untrusted uid '$_eo_uid'"
    fi
    _eo_mode=$(ls -ldn "$_eo_path" 2>/dev/null | awk 'NR==1 {print $1}' || true)
    case "$_eo_mode" in
      ''|*+*)
        die_usage "--out '$_eo_path' carries extended ACLs or unreadable mode ($_eo_mode)"
        ;;
      -*) ;;
      *)
        die_usage "--out '$_eo_path' is not a regular file ($_eo_mode)"
        ;;
    esac
  fi
}

validate_clean_abs_path "$OUT" "--out"
validate_clean_abs_path "$KEEL_BIN" "--keel-bin"

OUT_DIR=$(dirname "$OUT")
OUT_BASE=$(basename "$OUT")
[ -n "$OUT_BASE" ] || die_usage "invalid --out filename '$OUT'"
if [ "${#OUT_BASE}" -gt 200 ]; then
  die_usage "--out filename '$OUT_BASE' exceeds 200-byte staging limit"
fi

validate_strict_leaf_dir "$OUT_DIR" "--out directory"
validate_existing_out_target "$OUT"

KEEL_DIR=$(dirname "$KEEL_BIN")
KEEL_BASE=$(basename "$KEEL_BIN")
validate_strict_leaf_dir "$KEEL_DIR" "--keel-bin directory"

if [ -L "$KEEL_BIN" ]; then
  # Allow strictly Keelscale's standard BusyBox argv[0] applet symlink (`keel -> keelscaled` in the
  # same directory, or `/usr/bin/keel -> ../local/bin/keelscaled`), verifying both the symlink UID
  # and the resolved binary's directory/ownership/mode. Refuse all other symlinks.
  if [ "$KEEL_BASE" != "keel" ]; then
    die_usage "--keel-bin '$KEEL_BIN' must not be a symlink"
  fi
  _kl_uid=$(file_uid "$KEEL_BIN" || true)
  if [ "$_kl_uid" != "0" ] && [ "$_kl_uid" != "$MY_UID" ]; then
    die_usage "--keel-bin symlink '$KEEL_BIN' must be owned by root or uid $MY_UID (got uid '$_kl_uid')"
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
      validate_strict_leaf_dir "/usr/local/bin" "/usr/local/bin"
      KEEL_RESOLVED="/usr/local/bin/keelscaled"
      ;;
    *)
      die_usage "--keel-bin '$KEEL_BIN' points to untrusted symlink target '$KEEL_LINK'"
      ;;
  esac
  validate_trusted_exec_file "$KEEL_RESOLVED" "resolved --keel-bin target"
else
  validate_trusted_exec_file "$KEEL_BIN" "--keel-bin"
fi

TMP_FILE=""
cleanup() {
  if [ -n "$TMP_FILE" ]; then
    rm -f -- "$TMP_FILE"
    TMP_FILE=""
  fi
}
trap cleanup EXIT
trap 'cleanup; exit 129' HUP
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

umask 077
# Prefix with `.` and end with `.XXXXXX` (not `.prom`) so `node_exporter` never scrapes the
# staging file before validation and `chmod -- 0644` + `mv -f --` complete.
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
    if ($0 == "") {
      next
    }
    if ($0 ~ /^#/) {
      if ($0 ~ /^#[ \t]*TYPE([ \t]|$)/) {
        if ($0 !~ /^# TYPE [a-zA-Z_:][a-zA-Z0-9_:]* (counter|gauge|histogram|summary|untyped)$/) {
          bad = 1
          exit 1
        }
        if ($3 == "keelscaled_up") {
          if ($4 != "gauge" || saw_type != 0 || saw_sample != 0) {
            bad = 1
            exit 1
          }
          saw_type = 1
        }
        next
      }
      if ($0 ~ /^#[ \t]*HELP([ \t]|$)/) {
        if ($0 !~ /^# HELP [a-zA-Z_:][a-zA-Z0-9_:]* .+$/) {
          bad = 1
          exit 1
        }
        next
      }
      next
    }
    if ($0 ~ /^keelscaled_up([ \t{]|$)/) {
      if (saw_type != 1 || saw_sample != 0 || $0 !~ /^keelscaled_up (0|1)$/) {
        bad = 1
        exit 1
      }
      saw_sample = 1
      next
    }
    if ($0 !~ /^[a-zA-Z_:][a-zA-Z0-9_:]*(\{([a-zA-Z_][a-zA-Z0-9_]*="([^"\\]|\\\\|\\n|\\")*"(,[a-zA-Z_][a-zA-Z0-9_]*="([^"\\]|\\\\|\\n|\\")*")*,?)?\})? -?[0-9]+(\.[0-9]+)?([eE][+-]?[0-9]+)?$/) {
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

# Re-verify directory, staged file, and target invariants immediately prior to chmod + atomic rename.
validate_strict_leaf_dir "$OUT_DIR" "--out directory"
validate_existing_out_target "$OUT"
if [ -L "$TMP_FILE" ] || [ ! -f "$TMP_FILE" ] || [ "$(file_uid "$TMP_FILE" || true)" != "$MY_UID" ]; then
  die_runtime "staged metrics temp file '$TMP_FILE' failed integrity check; aborting"
fi

chmod -- 0644 "$TMP_FILE" || die_runtime "chmod 0644 failed on staged metrics file"
mv -f -- "$TMP_FILE" "$OUT" || die_runtime "atomic mv to '$OUT' failed"
TMP_FILE=""
