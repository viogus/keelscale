#!/bin/sh
# Enforce the physical total line-count ceiling on non-test Rust source files
# under `src/`, `crates/`, and optional root `build.rs`.
#
# Usage:
#   scripts/check-rs-line-limit.sh [--max N] [--root DIR]
#
# Excluded paths:
#   crates/<crate>/target/*, */tests/*, */benches/*, */fuzz/*,
#   */tests.rs, *_tests.rs, */test.rs
#
# Exit codes:
#   0  All scanned files have <= N physical total lines
#   1  One or more scanned files exceed N physical total lines
#   2  Invalid CLI flags, missing directories, symlinks, or newline-containing paths
set -eu
CDPATH=''
unset CDPATH

SCRIPT_DIR=$(dirname -- "$0")
case "$SCRIPT_DIR" in
  -*) SCRIPT_DIR="./$SCRIPT_DIR" ;;
esac
DEFAULT_ROOT=$(cd -- "$SCRIPT_DIR/.." 2>/dev/null && pwd) || {
  printf '%s\n' "[check-rs-line-limit] ERROR: unable to resolve default repository root" >&2
  exit 2
}

MAX_LINES="2500"
ROOT_DIR="$DEFAULT_ROOT"

usage() {
  cat <<'EOF'
Usage: scripts/check-rs-line-limit.sh [--max N] [--root DIR]

Options:
  --max N      Maximum allowed physical lines per non-test .rs file (default: 2500)
  --root DIR   Workspace root containing src/ and crates/ (default: repository root)
  -h, --help   Show this help message
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --max)
      if [ "$#" -lt 2 ]; then
        printf '%s\n' "[check-rs-line-limit] ERROR: --max requires a positive integer argument" >&2
        usage >&2
        exit 2
      fi
      MAX_LINES="$2"
      shift 2
      ;;
    --max=*)
      MAX_LINES="${1#--max=}"
      shift
      ;;
    --root)
      if [ "$#" -lt 2 ]; then
        printf '%s\n' "[check-rs-line-limit] ERROR: --root requires a directory argument" >&2
        usage >&2
        exit 2
      fi
      ROOT_DIR="$2"
      shift 2
      ;;
    --root=*)
      ROOT_DIR="${1#--root=}"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      printf "[check-rs-line-limit] ERROR: unknown argument '%s'\n" "$1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

case "$MAX_LINES" in
  ''|*[!0-9]*)
    printf "[check-rs-line-limit] ERROR: --max must be a positive integer (got '%s')\n" "$MAX_LINES" >&2
    exit 2
    ;;
esac

MAX_TRIM=$(printf '%s' "$MAX_LINES" | sed 's/^0*//')
if [ -z "$MAX_TRIM" ] || [ "${#MAX_TRIM}" -gt 9 ]; then
  printf "[check-rs-line-limit] ERROR: --max must be between 1 and 999999999 (got '%s')\n" "$MAX_LINES" >&2
  exit 2
fi
MAX_LINES="$MAX_TRIM"

NL=$(printf '\nX')
NL=${NL%X}

if [ -z "$ROOT_DIR" ]; then
  printf "[check-rs-line-limit] ERROR: root directory does not exist: '%s'\n" "$ROOT_DIR" >&2
  exit 2
fi

case "$ROOT_DIR" in
  *"$NL"*)
    printf '%s\n' "[check-rs-line-limit] ERROR: --root must not contain newline characters" >&2
    exit 2
    ;;
esac

ROOT_LOOKUP="$ROOT_DIR"
case "$ROOT_LOOKUP" in
  -*) ROOT_LOOKUP="./$ROOT_LOOKUP" ;;
esac

if [ ! -d "$ROOT_LOOKUP" ]; then
  printf "[check-rs-line-limit] ERROR: root directory does not exist: '%s'\n" "$ROOT_DIR" >&2
  exit 2
fi

ROOT_ABS=$(cd -- "$ROOT_LOOKUP" 2>/dev/null && pwd -P) || {
  printf "[check-rs-line-limit] ERROR: cannot enter root directory: '%s'\n" "$ROOT_DIR" >&2
  exit 2
}

if [ -L "$ROOT_ABS/src" ] || [ -L "$ROOT_ABS/crates" ]; then
  printf "[check-rs-line-limit] ERROR: 'src/' and 'crates/' must not be symlinks under '%s'\n" "$ROOT_ABS" >&2
  exit 2
fi

if [ -L "$ROOT_ABS/build.rs" ]; then
  printf "[check-rs-line-limit] ERROR: 'build.rs' must not be a symlink under '%s'\n" "$ROOT_ABS" >&2
  exit 2
fi

if [ ! -d "$ROOT_ABS/src" ] || [ ! -d "$ROOT_ABS/crates" ]; then
  printf "[check-rs-line-limit] ERROR: missing required workspace directories ('src/' and 'crates/') under '%s'\n" "$ROOT_ABS" >&2
  exit 2
fi

BAD_LIST=$(mktemp "${TMPDIR:-/tmp}/keel-rs-line-limit-bad.XXXXXX")
RAW_LIST=$(mktemp "${TMPDIR:-/tmp}/keel-rs-line-limit-raw.XXXXXX")
SORTED_LIST=$(mktemp "${TMPDIR:-/tmp}/keel-rs-line-limit-sorted.XXXXXX")
cleanup() {
  rm -f "$BAD_LIST" "$RAW_LIST" "$SORTED_LIST"
}
trap cleanup EXIT INT TERM

if ! (
  cd -- "$ROOT_ABS" &&
  find src crates \
    \( \( -path 'crates/*/target' ! -path 'crates/*/*/*' \) -o -name tests -o -name benches -o -name fuzz \) \
    -type d ! -name "*${NL}*" ! -path "*${NL}*" -prune \
    -o \( -type l -o -name "*${NL}*" \) -print
) >"$BAD_LIST"; then
  printf "[check-rs-line-limit] ERROR: failed validating '%s/src' and '%s/crates'\n" "$ROOT_ABS" "$ROOT_ABS" >&2
  exit 2
fi

if [ -s "$BAD_LIST" ]; then
  printf '%s\n' "[check-rs-line-limit] ERROR: symlinks and newline-containing paths are forbidden under 'src/' and 'crates/':" >&2
  LC_ALL=C tr -c '[:print:]\n' '?' <"$BAD_LIST" | sed 's/^/  /' >&2
  exit 2
fi

if ! (
  cd -- "$ROOT_ABS" &&
  find src crates \
    \( \( -path 'crates/*/target' ! -path 'crates/*/*/*' \) -o -name tests -o -name benches -o -name fuzz \) \
    -type d -prune \
    -o -type f -name '*.rs' \
    ! -path '*/tests/*' \
    ! -path '*/benches/*' \
    ! -path '*/fuzz/*' \
    ! -name 'tests.rs' \
    ! -name '*_tests.rs' \
    ! -name 'test.rs' \
    -print
) >"$RAW_LIST"; then
  printf "[check-rs-line-limit] ERROR: failed scanning '%s/src' and '%s/crates'\n" "$ROOT_ABS" "$ROOT_ABS" >&2
  exit 2
fi

if [ -L "$ROOT_ABS/build.rs" ] || [ -e "$ROOT_ABS/build.rs" ]; then
  printf '%s\n' "build.rs" >>"$RAW_LIST"
fi

LC_ALL=C sort "$RAW_LIST" >"$SORTED_LIST"

checked=0
offending=0
highest_lines=0
highest_file=""

while IFS= read -r rel_path; do
  case "$rel_path" in
    build.rs|src/*.rs|crates/*.rs) ;;
    *)
      printf "[check-rs-line-limit] ERROR: unexpected scanned path '%s'\n" "$rel_path" >&2
      exit 2
      ;;
  esac
  full_path="$ROOT_ABS/$rel_path"
  if [ -L "$full_path" ] || [ ! -f "$full_path" ] || [ ! -r "$full_path" ]; then
    printf "[check-rs-line-limit] ERROR: unreadable, symlinked, or broken Rust source path '%s'\n" "$rel_path" >&2
    exit 2
  fi
  raw_wc=$(wc -l < "$full_path") || {
    printf "[check-rs-line-limit] ERROR: failed counting lines in '%s'\n" "$rel_path" >&2
    exit 2
  }
  lines=$((raw_wc + 0))
  # Adjust for a missing final trailing newline (`wc -l` counts newline bytes) whenever `+1`
  # could update `highest_lines` (`lines >= highest_lines`) or trip `MAX_LINES` (`lines + 1 > MAX_LINES`).
  if { [ "$lines" -ge "$highest_lines" ] || [ "$((lines + 1))" -gt "$MAX_LINES" ]; } && [ -s "$full_path" ]; then
    last_nl=$(tail -c 1 "$full_path" | wc -l) || {
      printf "[check-rs-line-limit] ERROR: failed inspecting trailing newline in '%s'\n" "$rel_path" >&2
      exit 2
    }
    if [ "$((last_nl + 0))" -eq 0 ]; then
      lines=$((lines + 1))
    fi
  fi

  checked=$((checked + 1))
  if [ -z "$highest_file" ] || [ "$lines" -gt "$highest_lines" ]; then
    highest_lines="$lines"
    highest_file="$rel_path"
  fi
  if [ "$lines" -gt "$MAX_LINES" ]; then
    printf '[check-rs-line-limit] FAIL: %s has %s physical lines (max %s)\n' \
      "$rel_path" "$lines" "$MAX_LINES" >&2
    offending=$((offending + 1))
  fi
done <"$SORTED_LIST"

if [ "$offending" -gt 0 ]; then
  printf '[check-rs-line-limit] FAILED: %s of %s scanned non-test .rs file(s) exceed %s physical lines\n' \
    "$offending" "$checked" "$MAX_LINES" >&2
  exit 1
fi

if [ -n "$highest_file" ]; then
  printf '[check-rs-line-limit] OK: %s non-test .rs file(s) <= %s physical lines (highest: %s lines in %s)\n' \
    "$checked" "$MAX_LINES" "$highest_lines" "$highest_file"
else
  printf '[check-rs-line-limit] OK: 0 non-test .rs files scanned (max %s physical lines)\n' \
    "$MAX_LINES"
fi
