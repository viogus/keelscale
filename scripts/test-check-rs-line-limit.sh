#!/bin/sh
# Offline POSIX regression tests for `scripts/check-rs-line-limit.sh`.
set -eu
CDPATH=''
unset CDPATH

REPO_ROOT=$(cd -- "$(dirname -- "$0")/.." && pwd)
CHECK_SCRIPT="$REPO_ROOT/scripts/check-rs-line-limit.sh"

fail() {
  echo "[test-check-rs-line-limit] FAIL: $*" >&2
  exit 1
}

[ -x "$CHECK_SCRIPT" ] || fail "$CHECK_SCRIPT does not exist or is not executable"

if command -v shellcheck >/dev/null 2>&1; then
  shellcheck -S warning "$CHECK_SCRIPT" "$0" || fail "shellcheck reported warnings"
fi

TMP_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/keel-test-rs-line-limit.XXXXXX")
cleanup() {
  rm -rf "$TMP_ROOT"
}
trap cleanup EXIT INT TERM

mk_workspace() {
  _ws="$1"
  rm -rf "$_ws"
  mkdir -p "$_ws/src" "$_ws/crates"
}

write_n_lines() {
  _dst="$1"
  _count="$2"
  mkdir -p "$(dirname -- "$_dst")"
  awk -v n="$_count" 'BEGIN { for (i = 1; i <= n; i++) printf "// line %d\n", i }' >"$_dst"
}

write_inline_cfg_test_file() {
  _dst="$1"
  _count="$2"
  mkdir -p "$(dirname -- "$_dst")"
  awk -v n="$_count" 'BEGIN {
    for (i = 1; i <= n; i++) {
      if (i == 10) {
        print "#[cfg(test)]"
      } else if (i == 11) {
        print "mod tests {"
      } else if (i == n) {
        print "}"
      } else {
        printf "pub fn item_%d() {}\n", i
      }
    }
  }' >"$_dst"
}

run_expect_rc() {
  _expected_rc="$1"
  _out_file="$2"
  shift 2
  _rc=0
  "${KEEL_TEST_SHELL:-sh}" "$CHECK_SCRIPT" "$@" >"$_out_file" 2>&1 || _rc=$?
  if [ "$_rc" -ne "$_expected_rc" ]; then
    echo "--- command output ---" >&2
    cat "$_out_file" >&2
    echo "----------------------" >&2
    fail "expected rc=$_expected_rc for args ($*), got rc=$_rc"
  fi
}

# --- Case 1: Exact 2500-line production file passes; excluded test/bench/fuzz/target files >2500 ignored ---
WS1="$TMP_ROOT/ws1"
mk_workspace "$WS1"
write_n_lines "$WS1/src/exact_limit.rs" 2500
write_n_lines "$WS1/crates/alpha/src/lib.rs" 400
write_n_lines "$WS1/src/foo/tests.rs" 3200
write_n_lines "$WS1/src/foo_tests.rs" 3100
write_n_lines "$WS1/crates/x/src/sub/test.rs" 2900
write_n_lines "$WS1/crates/x/tests/integration.rs" 4000
write_n_lines "$WS1/crates/x/benches/b.rs" 3500
write_n_lines "$WS1/crates/x/fuzz/fuzz_targets/f.rs" 2800
write_n_lines "$WS1/crates/x/target/generated.rs" 3000
write_n_lines "$WS1/crates/x/target/debug/build/out/generated.rs" 5000

run_expect_rc 0 "$TMP_ROOT/c1.out" --root "$WS1"
grep -q 'OK: 2 non-test .rs file(s) <= 2500 physical lines' "$TMP_ROOT/c1.out" \
  || fail "Case 1 missing expected OK summary: $(cat "$TMP_ROOT/c1.out")"
echo "ok: Case 1 clean 2500-line boundary passes and test/bench/fuzz/target paths are excluded"

# --- Case 2: 2501-line production file fails rc=1 even when line 10 has #[cfg(test)] ---
WS2="$TMP_ROOT/ws2"
mk_workspace "$WS2"
write_n_lines "$WS2/src/ok.rs" 2500
write_inline_cfg_test_file "$WS2/src/state.rs" 2501
write_n_lines "$WS2/crates/beta/src/too_big.rs" 2610
write_n_lines "$WS2/crates/beta/src/relay/tests.rs" 5000

run_expect_rc 1 "$TMP_ROOT/c2.out" --root "$WS2"
grep -q 'src/state.rs has 2501 physical lines (max 2500)' "$TMP_ROOT/c2.out" \
  || fail "Case 2 did not report src/state.rs (2501): $(cat "$TMP_ROOT/c2.out")"
grep -q 'crates/beta/src/too_big.rs has 2610 physical lines (max 2500)' "$TMP_ROOT/c2.out" \
  || fail "Case 2 did not report crates/beta/src/too_big.rs (2610): $(cat "$TMP_ROOT/c2.out")"
if grep -q 'relay/tests.rs' "$TMP_ROOT/c2.out"; then
  fail "Case 2 unexpectedly flagged excluded relay/tests.rs"
fi
echo "ok: Case 2 2501-line file with early #[cfg(test)] fails rc=1 and lists all offenders"

# --- Case 3: Custom --max N and --max=N / --root=DIR flags ---
WS3="$TMP_ROOT/ws3"
mk_workspace "$WS3"
write_n_lines "$WS3/crates/gamma/src/lib.rs" 100

run_expect_rc 0 "$TMP_ROOT/c3a.out" --max 100 --root "$WS3"
run_expect_rc 1 "$TMP_ROOT/c3b.out" --max=99 --root="$WS3"
grep -q 'crates/gamma/src/lib.rs has 100 physical lines (max 99)' "$TMP_ROOT/c3b.out" \
  || fail "Case 3 custom --max=99 output mismatch: $(cat "$TMP_ROOT/c3b.out")"
echo "ok: Case 3 custom --max and --root flag forms work"

# --- Case 4: Missing trailing newline on line 2501 cannot bypass --max 2500 ---
WS4="$TMP_ROOT/ws4"
mk_workspace "$WS4"
write_n_lines "$WS4/src/no_eof_nl.rs" 2499
printf '// line 2500 without trailing newline' >>"$WS4/src/no_eof_nl.rs"
run_expect_rc 0 "$TMP_ROOT/c4a.out" --root "$WS4"

write_n_lines "$WS4/src/no_eof_nl.rs" 2500
printf '// line 2501 without trailing newline' >>"$WS4/src/no_eof_nl.rs"
run_expect_rc 1 "$TMP_ROOT/c4b.out" --root "$WS4"
grep -q 'src/no_eof_nl.rs has 2501 physical lines (max 2500)' "$TMP_ROOT/c4b.out" \
  || fail "Case 4 missing-EOF-newline 2501-line file was not caught: $(cat "$TMP_ROOT/c4b.out")"
echo "ok: Case 4 missing trailing newline on line 2501 still fails rc=1"

# --- Case 5: Production helper named test_util.rs is NOT over-excluded ---
WS5="$TMP_ROOT/ws5"
mk_workspace "$WS5"
write_n_lines "$WS5/crates/delta/src/test_util.rs" 2501
run_expect_rc 1 "$TMP_ROOT/c5.out" --root "$WS5"
grep -q 'crates/delta/src/test_util.rs has 2501 physical lines' "$TMP_ROOT/c5.out" \
  || fail "Case 5 test_util.rs should be checked as non-test source"
echo "ok: Case 5 non-excluded test_util.rs is enforced"

# --- Case 6: Invalid flags and missing directories fail rc=2 ---
run_expect_rc 2 "$TMP_ROOT/c6_zero.out" --root "$WS1" --max 0
run_expect_rc 2 "$TMP_ROOT/c6_zeros.out" --root "$WS1" --max 000
run_expect_rc 2 "$TMP_ROOT/c6_neg.out" --root "$WS1" --max -5
run_expect_rc 2 "$TMP_ROOT/c6_abc.out" --root "$WS1" --max abc
run_expect_rc 2 "$TMP_ROOT/c6_empty.out" --root "$WS1" --max ""
run_expect_rc 2 "$TMP_ROOT/c6_noarg.out" --root "$WS1" --max
run_expect_rc 2 "$TMP_ROOT/c6_noroot.out" --root
run_expect_rc 2 "$TMP_ROOT/c6_badflag.out" --bogus
run_expect_rc 2 "$TMP_ROOT/c6_missing_root.out" --root "$TMP_ROOT/does_not_exist"

mkdir -p "$TMP_ROOT/only_src/src"
run_expect_rc 2 "$TMP_ROOT/c6_missing_crates.out" --root "$TMP_ROOT/only_src"

mkdir -p "$TMP_ROOT/only_crates/crates"
run_expect_rc 2 "$TMP_ROOT/c6_missing_src.out" --root "$TMP_ROOT/only_crates"
echo "ok: Case 6 invalid flags and missing directories fail rc=2"

# --- Case 7: --help exits 0 ---
run_expect_rc 0 "$TMP_ROOT/c7.out" --help
grep -q '^Usage:' "$TMP_ROOT/c7.out" || fail "Case 7 --help output missing Usage:"
echo "ok: Case 7 --help exits 0"

# --- Case 8: Production modules named target/ under src/ or crates/*/src/ are enforced (rc=1) ---
WS8A="$TMP_ROOT/ws8a"
mk_workspace "$WS8A"
write_n_lines "$WS8A/crates/delta/src/target/mod.rs" 2501
run_expect_rc 1 "$TMP_ROOT/c8a.out" --root "$WS8A"
grep -q 'crates/delta/src/target/mod.rs has 2501 physical lines' "$TMP_ROOT/c8a.out" \
  || fail "Case 8a crates/delta/src/target/mod.rs was not enforced: $(cat "$TMP_ROOT/c8a.out")"

WS8B="$TMP_ROOT/ws8b"
mk_workspace "$WS8B"
write_n_lines "$WS8B/src/target/mod.rs" 2501
run_expect_rc 1 "$TMP_ROOT/c8b.out" --root "$WS8B"
grep -q 'src/target/mod.rs has 2501 physical lines' "$TMP_ROOT/c8b.out" \
  || fail "Case 8b src/target/mod.rs was not enforced: $(cat "$TMP_ROOT/c8b.out")"
echo "ok: Case 8 production target/ module directories under src/ and crates/*/src/ are enforced"

# --- Case 9: Any symlink (src/, crates/, module dir, .rs file, or dangling) fails closed rc=2 ---
HIDDEN_MOD="$TMP_ROOT/hidden_mod"
write_n_lines "$HIDDEN_MOD/mod.rs" 5000

WS9_SRC="$TMP_ROOT/ws9_src"
mkdir -p "$WS9_SRC/crates"
ln -s "$HIDDEN_MOD" "$WS9_SRC/src"
run_expect_rc 2 "$TMP_ROOT/c9_src.out" --root "$WS9_SRC"

WS9_CRATES="$TMP_ROOT/ws9_crates"
mkdir -p "$WS9_CRATES/src"
ln -s "$HIDDEN_MOD" "$WS9_CRATES/crates"
run_expect_rc 2 "$TMP_ROOT/c9_crates.out" --root "$WS9_CRATES"

WS9_DIR="$TMP_ROOT/ws9_dir"
mk_workspace "$WS9_DIR"
write_n_lines "$WS9_DIR/src/lib.rs" 10
ln -s "$HIDDEN_MOD" "$WS9_DIR/src/bigmod"
run_expect_rc 2 "$TMP_ROOT/c9_dir.out" --root "$WS9_DIR"

WS9_FILE="$TMP_ROOT/ws9_file"
mk_workspace "$WS9_FILE"
ln -s "$HIDDEN_MOD/mod.rs" "$WS9_FILE/src/linked.rs"
run_expect_rc 2 "$TMP_ROOT/c9_file.out" --root "$WS9_FILE"

WS9_DANGLING="$TMP_ROOT/ws9_dangling"
mk_workspace "$WS9_DANGLING"
mkdir -p "$WS9_DANGLING/crates/alpha/src"
ln -s "$TMP_ROOT/no_such_target" "$WS9_DANGLING/crates/alpha/src/dangling"
run_expect_rc 2 "$TMP_ROOT/c9_dangling.out" --root "$WS9_DANGLING"
echo "ok: Case 9 symlinks (src/, crates/, module dir, .rs file, dangling) fail closed rc=2"

# --- Case 10: Embedded-newline filenames/directories fail closed rc=2 ---
NL=$(printf '\nX')
NL=${NL%X}

WS10_FILE="$TMP_ROOT/ws10_file"
mk_workspace "$WS10_FILE"
write_n_lines "$WS10_FILE/src/state.rs" 10
write_n_lines "$WS10_FILE/build.rs" 10
write_n_lines "$WS10_FILE/src/state.rs${NL}build.rs" 5000
run_expect_rc 2 "$TMP_ROOT/c10_file.out" --root "$WS10_FILE"

WS10_DIR="$TMP_ROOT/ws10_dir"
mk_workspace "$WS10_DIR"
write_n_lines "$WS10_DIR/crates/alpha/src/bad${NL}dir/mod.rs" 5000
run_expect_rc 2 "$TMP_ROOT/c10_dir.out" --root "$WS10_DIR"
echo "ok: Case 10 embedded-newline filenames and directories fail closed rc=2"

# --- Case 11: no-EOF-newline max_seen, root build.rs scan + symlink rc=2, leading-dash --root, printf diagnostics ---
WS11A="$TMP_ROOT/ws11a"
mk_workspace "$WS11A"
write_n_lines "$WS11A/src/a_119.rs" 119
write_n_lines "$WS11A/src/z_no_eof_120.rs" 119
printf '// line 120 without trailing newline' >>"$WS11A/src/z_no_eof_120.rs"
run_expect_rc 0 "$TMP_ROOT/c11a.out" --max 2500 --root "$WS11A"
grep -q 'highest: 120 lines in src/z_no_eof_120.rs' "$TMP_ROOT/c11a.out" \
  || fail "Case 11a expected highest: 120 lines on no-EOF-newline file: $(cat "$TMP_ROOT/c11a.out")"

WS11B="$TMP_ROOT/ws11b"
mk_workspace "$WS11B"
write_n_lines "$WS11B/src/lib.rs" 20
write_n_lines "$WS11B/build.rs" 2500
run_expect_rc 0 "$TMP_ROOT/c11b_ok.out" --root "$WS11B"
grep -q 'OK: 2 non-test .rs file(s) <= 2500 physical lines (highest: 2500 lines in build.rs)' \
  "$TMP_ROOT/c11b_ok.out" \
  || fail "Case 11b 2500-line root build.rs summary mismatch: $(cat "$TMP_ROOT/c11b_ok.out")"

write_n_lines "$WS11B/build.rs" 2501
run_expect_rc 1 "$TMP_ROOT/c11b_fail.out" --root "$WS11B"
grep -q 'build.rs has 2501 physical lines (max 2500)' "$TMP_ROOT/c11b_fail.out" \
  || fail "Case 11b 2501-line root build.rs was not flagged: $(cat "$TMP_ROOT/c11b_fail.out")"

WS11C="$TMP_ROOT/ws11c"
mk_workspace "$WS11C"
write_n_lines "$WS11C/src/lib.rs" 10
ln -s "$HIDDEN_MOD/mod.rs" "$WS11C/build.rs"
run_expect_rc 2 "$TMP_ROOT/c11c.out" --root "$WS11C"

rm -f "$WS11C/build.rs"
ln -s "$TMP_ROOT/no_such_build_rs" "$WS11C/build.rs"
run_expect_rc 2 "$TMP_ROOT/c11c_dangling.out" --root "$WS11C"

mk_workspace "$TMP_ROOT/-fixture"
write_n_lines "$TMP_ROOT/-fixture/src/lib.rs" 42
(
  cd -- "$TMP_ROOT" &&
  "${KEEL_TEST_SHELL:-sh}" "$CHECK_SCRIPT" --root -fixture >"$TMP_ROOT/c11d.out" 2>&1
) || fail "Case 11d relative --root -fixture failed: $(cat "$TMP_ROOT/c11d.out")"
grep -q 'OK: 1 non-test .rs file(s) <= 2500 physical lines (highest: 42 lines in src/lib.rs)' \
  "$TMP_ROOT/c11d.out" \
  || fail "Case 11d relative --root -fixture output mismatch: $(cat "$TMP_ROOT/c11d.out")"

(
  cd -- "$TMP_ROOT" &&
  "${KEEL_TEST_SHELL:-sh}" "$CHECK_SCRIPT" --root=-fixture >"$TMP_ROOT/c11d_eq.out" 2>&1
) || fail "Case 11d relative --root=-fixture failed: $(cat "$TMP_ROOT/c11d_eq.out")"

mk_workspace "$TMP_ROOT/dash_parent/-"
write_n_lines "$TMP_ROOT/dash_parent/-/src/lib.rs" 15
(
  cd -- "$TMP_ROOT" &&
  cd -- "$TMP_ROOT/dash_parent" &&
  "${KEEL_TEST_SHELL:-sh}" "$CHECK_SCRIPT" --root - >"$TMP_ROOT/c11d_single.out" 2>&1
) || fail "Case 11d relative --root - failed: $(cat "$TMP_ROOT/c11d_single.out")"
grep -q 'highest: 15 lines in src/lib.rs' "$TMP_ROOT/c11d_single.out" \
  || fail "Case 11d relative --root - resolved wrong directory: $(cat "$TMP_ROOT/c11d_single.out")"

run_expect_rc 2 "$TMP_ROOT/c11e_printf.out" '--bad\tflag'
grep -Fq -- '--bad\tflag' "$TMP_ROOT/c11e_printf.out" \
  || fail "Case 11e printf diagnostic corrupted backslash sequence: $(cat "$TMP_ROOT/c11e_printf.out")"
echo "ok: Case 11 no-EOF-newline max_seen, root build.rs, leading-dash --root, and printf diagnostics work"

# --- Case 12: --root containing trailing or embedded newline fails closed rc=2 even when stripped decoy exists ---
WS12_DECOY="$TMP_ROOT/ws12_decoy"
mk_workspace "$WS12_DECOY"
write_n_lines "$WS12_DECOY/src/clean.rs" 10

WS12_TRAIL="${WS12_DECOY}${NL}"
mk_workspace "$WS12_TRAIL"
write_n_lines "$WS12_TRAIL/src/over_limit.rs" 3000

run_expect_rc 2 "$TMP_ROOT/c12_trail.out" --root "$WS12_TRAIL"
run_expect_rc 2 "$TMP_ROOT/c12_trail_eq.out" "--root=$WS12_TRAIL"

WS12_EMBED="$TMP_ROOT/ws12${NL}embed"
mk_workspace "$WS12_EMBED"
write_n_lines "$WS12_EMBED/src/clean.rs" 10
run_expect_rc 2 "$TMP_ROOT/c12_embed.out" --root "$WS12_EMBED"
echo "ok: Case 12 --root containing trailing or embedded newlines fails closed rc=2 (decoy bypass prevented)"

echo "[test-check-rs-line-limit] PASS (all 12 test cases succeeded)"
