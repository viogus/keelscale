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

echo "PASS: ci-bench regression gate tests"
