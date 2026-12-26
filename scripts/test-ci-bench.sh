#!/bin/sh
# Offline deterministic unit tests for `scripts/ci-bench.sh` regression-gate logic:
#   1. Clean interleaved A/B pass
#   2. Hard failure on zero-allocation regression (`allocs > max_allocs`) even when faster
#   3. Transient timing spike (>15% on pass 1) recovered on 2x confirmation pass -> PASS
#   4. Persistent timing regression (>15% on both passes) -> FAIL
#   5. New benchmark target absent in BASE -> `NEW (smoke-checked)` while still enforcing HEAD `max_allocs`
set -eu

REPO_ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
CI_BENCH="$REPO_ROOT/scripts/ci-bench.sh"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

[ -x "$CI_BENCH" ] || {
  echo "FAIL: $CI_BENCH does not exist or is not executable" >&2
  exit 1
}

HOOK="$TMP/fake-hook.sh"

# --- Case 1: Clean pass ---
cat >"$HOOK" <<'EOF'
#!/bin/sh
side=$1; suite=$2
case "$suite" in
  packetfilter)
    if [ "$side" = "base" ]; then
      echo "BENCH_METRIC case=pf_exact_hit ns_per_op=100.00 ops=1000 allocs=0 alloc_bytes=0 max_allocs=0"
    else
      echo "BENCH_METRIC case=pf_exact_hit ns_per_op=92.00 ops=1000 allocs=0 alloc_bytes=0 max_allocs=0"
    fi
    ;;
  *)
    echo "BENCH_METRIC case=${suite}_case ns_per_op=50.00 ops=500 allocs=0 alloc_bytes=0 max_allocs=0"
    ;;
esac
EOF
chmod +x "$HOOK"

KEEL_BENCH_SKIP_COMPILE=1 KEEL_BENCH_FAKE_BASE=1 KEEL_BENCH_RUNNER_HOOK="$HOOK" \
  sh "$CI_BENCH" --base FAKE_BASE --rounds 5 --summary-out "$TMP/c1.md" >/dev/null
grep -q 'pf_exact_hit' "$TMP/c1.md"
grep -q 'PASS' "$TMP/c1.md"
echo "ok: Case 1 clean interleaved A/B pass"

# --- Case 2: Zero-alloc violation fails even if 30% faster ---
cat >"$HOOK" <<'EOF'
#!/bin/sh
side=$1; suite=$2
if [ "$suite" = "tunnel" ] && [ "$side" = "head" ]; then
  echo "BENCH_METRIC case=tunnel_batch64_1280 ns_per_op=70.00 ops=1000 allocs=2 alloc_bytes=128 max_allocs=0"
elif [ "$suite" = "tunnel" ]; then
  echo "BENCH_METRIC case=tunnel_batch64_1280 ns_per_op=100.00 ops=1000 allocs=0 alloc_bytes=0 max_allocs=0"
else
  echo "BENCH_METRIC case=${suite}_case ns_per_op=50.00 ops=500 allocs=0 alloc_bytes=0 max_allocs=0"
fi
EOF
chmod +x "$HOOK"

if KEEL_BENCH_SKIP_COMPILE=1 KEEL_BENCH_FAKE_BASE=1 KEEL_BENCH_RUNNER_HOOK="$HOOK" \
  sh "$CI_BENCH" --base FAKE_BASE --rounds 3 --summary-out "$TMP/c2.md" >/dev/null 2>&1; then
  echo "FAIL: Case 2 zero-alloc violation unexpectedly exited 0" >&2
  exit 1
fi
grep -q 'ALLOC_FAIL' "$TMP/c2.md"
echo "ok: Case 2 zero-alloc violation hard-fails"

# --- Case 3: Transient pass-1 timing spike (>15%) recovers on 2x confirmation pass ---
cat >"$HOOK" <<'EOF'
#!/bin/sh
side=$1; suite=$2; round=$3; pass=$4
if [ "$suite" = "dataplane" ]; then
  if [ "$side" = "base" ]; then
    echo "BENCH_METRIC case=dp_outbound_batch64 ns_per_op=100.00 ops=1000 allocs=0 alloc_bytes=0 max_allocs=0"
  elif [ "$pass" = "initial" ]; then
    echo "BENCH_METRIC case=dp_outbound_batch64 ns_per_op=125.00 ops=1000 allocs=0 alloc_bytes=0 max_allocs=0"
  else
    # Verify confirmation pass doubled KEEL_BENCH_SCALE.
    case "${KEEL_BENCH_SCALE:-}" in
      2|2.0|2.00) ;;
      *) echo "unexpected KEEL_BENCH_SCALE='${KEEL_BENCH_SCALE:-}' on confirm pass" >&2; exit 9 ;;
    esac
    echo "BENCH_METRIC case=dp_outbound_batch64 ns_per_op=103.00 ops=2000 allocs=0 alloc_bytes=0 max_allocs=0"
  fi
else
  echo "BENCH_METRIC case=${suite}_case ns_per_op=50.00 ops=500 allocs=0 alloc_bytes=0 max_allocs=0"
fi
EOF
chmod +x "$HOOK"

KEEL_BENCH_SKIP_COMPILE=1 KEEL_BENCH_FAKE_BASE=1 KEEL_BENCH_RUNNER_HOOK="$HOOK" \
  sh "$CI_BENCH" --base FAKE_BASE --rounds 5 --summary-out "$TMP/c3.md" >/dev/null
grep -q 'PASS' "$TMP/c3.md"
echo "ok: Case 3 transient timing spike recovers on 2x confirmation pass"

# --- Case 4: Persistent timing regression (>15% on both initial and confirmation passes) fails ---
cat >"$HOOK" <<'EOF'
#!/bin/sh
side=$1; suite=$2
if [ "$suite" = "packetfilter" ] && [ "$side" = "head" ]; then
  echo "BENCH_METRIC case=pf_exact_hit ns_per_op=124.00 ops=1000 allocs=0 alloc_bytes=0 max_allocs=0"
elif [ "$suite" = "packetfilter" ]; then
  echo "BENCH_METRIC case=pf_exact_hit ns_per_op=100.00 ops=1000 allocs=0 alloc_bytes=0 max_allocs=0"
else
  echo "BENCH_METRIC case=${suite}_case ns_per_op=50.00 ops=500 allocs=0 alloc_bytes=0 max_allocs=0"
fi
EOF
chmod +x "$HOOK"

if KEEL_BENCH_SKIP_COMPILE=1 KEEL_BENCH_FAKE_BASE=1 KEEL_BENCH_RUNNER_HOOK="$HOOK" \
  sh "$CI_BENCH" --base FAKE_BASE --rounds 5 --summary-out "$TMP/c4.md" >/dev/null 2>&1; then
  echo "FAIL: Case 4 persistent timing regression unexpectedly exited 0" >&2
  exit 1
fi
grep -q 'REGRESSED' "$TMP/c4.md"
echo "ok: Case 4 persistent >15% slowdown fails CI"

# --- Case 5: Suite missing in BASE marks NEW (smoke-checked) while enforcing HEAD max_allocs ---
cat >"$HOOK" <<'EOF'
#!/bin/sh
side=$1; suite=$2
if [ "$suite" = "transport" ] && [ "$side" = "base" ]; then
  exit 42
fi
echo "BENCH_METRIC case=${suite}_case ns_per_op=50.00 ops=500 allocs=0 alloc_bytes=0 max_allocs=0"
EOF
chmod +x "$HOOK"

KEEL_BENCH_SKIP_COMPILE=1 KEEL_BENCH_FAKE_BASE=1 KEEL_BENCH_RUNNER_HOOK="$HOOK" \
  sh "$CI_BENCH" --base FAKE_BASE --rounds 3 --summary-out "$TMP/c5.md" >/dev/null
grep -q 'NEW' "$TMP/c5.md"

cat >"$HOOK" <<'EOF'
#!/bin/sh
side=$1; suite=$2
if [ "$suite" = "transport" ] && [ "$side" = "base" ]; then
  exit 42
fi
if [ "$suite" = "transport" ] && [ "$side" = "head" ]; then
  echo "BENCH_METRIC case=transport_case ns_per_op=50.00 ops=500 allocs=3 alloc_bytes=96 max_allocs=0"
  exit 0
fi
echo "BENCH_METRIC case=${suite}_case ns_per_op=50.00 ops=500 allocs=0 alloc_bytes=0 max_allocs=0"
EOF
chmod +x "$HOOK"

if KEEL_BENCH_SKIP_COMPILE=1 KEEL_BENCH_FAKE_BASE=1 KEEL_BENCH_RUNNER_HOOK="$HOOK" \
  sh "$CI_BENCH" --base FAKE_BASE --rounds 3 --summary-out "$TMP/c5b.md" >/dev/null 2>&1; then
  echo "FAIL: Case 5b NEW suite violating max_allocs unexpectedly exited 0" >&2
  exit 1
fi
grep -q 'ALLOC_FAIL' "$TMP/c5b.md"
echo "ok: Case 5 missing BASE suite marks NEW while enforcing HEAD max_allocs"

# --- Case 6: Non-zero-alloc (max_allocs=-1) >10%+2 regression fails even when latency is flat ---
cat >"$HOOK" <<'EOF'
#!/bin/sh
side=$1; suite=$2
if [ "$suite" = "control" ] && [ "$side" = "base" ]; then
  echo "BENCH_METRIC case=control_netmap_100_peers ns_per_op=200.00 ops=250 allocs=1000 alloc_bytes=64000 max_allocs=-1"
elif [ "$suite" = "control" ]; then
  echo "BENCH_METRIC case=control_netmap_100_peers ns_per_op=198.00 ops=250 allocs=1250 alloc_bytes=80000 max_allocs=-1"
else
  echo "BENCH_METRIC case=${suite}_case ns_per_op=50.00 ops=500 allocs=0 alloc_bytes=0 max_allocs=0"
fi
EOF
chmod +x "$HOOK"

if KEEL_BENCH_SKIP_COMPILE=1 KEEL_BENCH_FAKE_BASE=1 KEEL_BENCH_RUNNER_HOOK="$HOOK" \
  sh "$CI_BENCH" --base FAKE_BASE --rounds 5 --summary-out "$TMP/c6.md" >/dev/null 2>&1; then
  echo "FAIL: Case 6 max_allocs=-1 allocation regression unexpectedly exited 0" >&2
  exit 1
fi
grep -q 'ALLOC_FAIL' "$TMP/c6.md"
if grep -q 'netstack_udp_roundtrip.*max_allocs=-1' "$REPO_ROOT/crates/ts_netstack_smoltcp/benches/ci_gate.rs"; then
  echo "FAIL: Case 6b netstack_udp_roundtrip still uses unbounded max_allocs=-1" >&2
  exit 1
fi
echo "ok: Case 6 max_allocs=-1 relative allocation regression and netstack_udp_roundtrip ceiling enforced"

# --- Case 7: Staged real HEAD binary with in-binary assert still produces ALLOC_FAIL summary ---
STAGE_DIR="$TMP/staged-bins"
mkdir -p "$STAGE_DIR/head" "$STAGE_DIR/base"
for s in packetfilter tunnel dataplane transport netstack control keel_control; do
  cat >"$STAGE_DIR/base/$s" <<EOF
#!/bin/sh
[ "\${KEEL_BENCH_SKIP_ALLOC_ASSERT:-}" = "1" ] || exit 101
echo "BENCH_METRIC case=${s}_case ns_per_op=50.00 ops=500 allocs=0 alloc_bytes=0 max_allocs=0"
EOF
  if [ "$s" = "tunnel" ]; then
    cat >"$STAGE_DIR/head/$s" <<EOF
#!/bin/sh
# Simulate real compiled ci_gate binary panicking (exit 101) unless KEEL_BENCH_SKIP_ALLOC_ASSERT=1.
[ "\${KEEL_BENCH_SKIP_ALLOC_ASSERT:-}" = "1" ] || { echo "thread 'main' panicked: allocs > 0" >&2; exit 101; }
echo "BENCH_METRIC case=tunnel_case ns_per_op=45.00 ops=500 allocs=4 alloc_bytes=256 max_allocs=0"
EOF
  else
    cp "$STAGE_DIR/base/$s" "$STAGE_DIR/head/$s"
  fi
  chmod +x "$STAGE_DIR/base/$s" "$STAGE_DIR/head/$s"
done

rc=0
KEEL_BENCH_SKIP_COMPILE=1 KEEL_BENCH_FAKE_BASE=1 KEEL_BENCH_PREBUILT_BIN_DIR="$STAGE_DIR" \
  sh "$CI_BENCH" --smoke --summary-out "$TMP/c7.md" >/dev/null 2>&1 || rc=$?
if [ "$rc" -ne 1 ] || [ ! -s "$TMP/c7.md" ] || ! grep -q 'ALLOC_FAIL' "$TMP/c7.md"; then
  echo "FAIL: Case 7 real HEAD alloc violation did not produce ALLOC_FAIL summary (rc=$rc)" >&2
  exit 1
fi
echo "ok: Case 7 staged HEAD binary alloc violation writes complete ALLOC_FAIL summary"

# --- Case 8: CI workflow does not shallow fetch-depth:0 checkout with --depth=50 ---
if grep -q -- '--depth=50' "$REPO_ROOT/.github/workflows/ci.yml"; then
  echo "FAIL: Case 8 ci.yml still uses --depth=50 after fetch-depth: 0" >&2
  exit 1
fi
echo "ok: Case 8 ci.yml preserves unshallow checkout history on PR benchmark runs"

# --- Case 9: Explicit positive max_allocs tolerance (e.g. timer ceiling max_allocs=4) allows 0->2 but rejects 5 ---
cat >"$HOOK" <<'EOF'
#!/bin/sh
side=$1; suite=$2
if [ "$suite" = "dataplane" ]; then
  if [ "$side" = "base" ]; then
    echo "BENCH_METRIC case=dp_outbound_batch64 ns_per_op=100.00 ops=1000 allocs=0 alloc_bytes=0 max_allocs=4"
  else
    echo "BENCH_METRIC case=dp_outbound_batch64 ns_per_op=99.00 ops=1000 allocs=2 alloc_bytes=112 max_allocs=4"
  fi
else
  echo "BENCH_METRIC case=${suite}_case ns_per_op=50.00 ops=500 allocs=0 alloc_bytes=0 max_allocs=0"
fi
EOF
chmod +x "$HOOK"

KEEL_BENCH_SKIP_COMPILE=1 KEEL_BENCH_FAKE_BASE=1 KEEL_BENCH_RUNNER_HOOK="$HOOK" \
  sh "$CI_BENCH" --base FAKE_BASE --rounds 3 --summary-out "$TMP/c9a.md" >/dev/null
grep -q 'PASS' "$TMP/c9a.md"

cat >"$HOOK" <<'EOF'
#!/bin/sh
side=$1; suite=$2
if [ "$suite" = "dataplane" ] && [ "$side" = "head" ]; then
  echo "BENCH_METRIC case=dp_outbound_batch64 ns_per_op=99.00 ops=1000 allocs=5 alloc_bytes=280 max_allocs=4"
elif [ "$suite" = "dataplane" ]; then
  echo "BENCH_METRIC case=dp_outbound_batch64 ns_per_op=100.00 ops=1000 allocs=0 alloc_bytes=0 max_allocs=4"
else
  echo "BENCH_METRIC case=${suite}_case ns_per_op=50.00 ops=500 allocs=0 alloc_bytes=0 max_allocs=0"
fi
EOF
chmod +x "$HOOK"

if KEEL_BENCH_SKIP_COMPILE=1 KEEL_BENCH_FAKE_BASE=1 KEEL_BENCH_RUNNER_HOOK="$HOOK" \
  sh "$CI_BENCH" --base FAKE_BASE --rounds 3 --summary-out "$TMP/c9b.md" >/dev/null 2>&1; then
  echo "FAIL: Case 9b exceeding positive max_allocs=4 unexpectedly exited 0" >&2
  exit 1
fi
grep -q 'ALLOC_FAIL' "$TMP/c9b.md"
echo "ok: Case 9 positive max_allocs ceiling tolerates bounded timer jitter (<= max_allocs) and fails above ceiling"

# --- Case 10: Unmeasured allocs=-1 (max_allocs=-1, e.g. #![forbid(unsafe_code)] bench) renders n/a ---
cat >"$HOOK" <<'EOF'
#!/bin/sh
side=$1; suite=$2
if [ "$suite" = "keel_control" ]; then
  echo "BENCH_METRIC case=control_netmap_delta_100_peers ns_per_op=6400.00 ops=300 allocs=-1 alloc_bytes=0 wire_bytes=374 max_allocs=-1"
else
  echo "BENCH_METRIC case=${suite}_case ns_per_op=50.00 ops=500 allocs=0 alloc_bytes=0 max_allocs=0"
fi
EOF
chmod +x "$HOOK"

KEEL_BENCH_SKIP_COMPILE=1 KEEL_BENCH_FAKE_BASE=1 KEEL_BENCH_RUNNER_HOOK="$HOOK" \
  sh "$CI_BENCH" --base FAKE_BASE --rounds 3 --summary-out "$TMP/c10.md" >/dev/null
grep -q '`control_netmap_delta_100_peers` | .* | n/a | n/a | PASS |' "$TMP/c10.md"
echo "ok: Case 10 unmeasured allocs=-1 renders as n/a without bogus -1/0 counts"

echo "PASS: ci-bench regression gate tests"
