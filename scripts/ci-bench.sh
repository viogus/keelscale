#!/bin/sh
# CI & local hot-path performance and zero-allocation regression gate for Keelscale.
#
# Modes:
#   sh scripts/ci-bench.sh --smoke
#     1. Compiles every `[[bench]]` target across the workspace (`--benches --no-run`) so
#        benchmarks never bit-rot.
#     2. Runs the 7 `ci_gate` hot-path suites on HEAD (6 `CountingAllocator` zero-alloc suites
#        plus 1 `#![forbid(unsafe_code)]` `keel-control` pointer-identity/wire-size suite) and
#        enforces `allocs <= max_allocs` on steady-state packet/crypto/ACL/GSO/GRO/keepalive loops.
#
#   sh scripts/ci-bench.sh --base <git-ref> [--rounds 7] [--max-regression-pct 15] [--overlay-missing]
#     1. Compiles all `--benches --no-run` on HEAD and stages prebuilt `ci_gate` binaries for
#        both `<git-ref>` (via an ephemeral detached `git worktree`) and HEAD.
#     2. Runs N interleaved A/B rounds on the same machine (alternating BASE->HEAD and HEAD->BASE
#        across odd/even rounds to cancel thermal/boost drift) and evaluates:
#        - Hard Gate 1 (Zero-Alloc): `head_allocs <= max_allocs` (and never regresses a 0-alloc
#          baseline case to >0 allocations).
#        - Hard Gate 2 (Median Timing + Confirmation): if median(head_ns / base_ns) exceeds
#          `+max_regression_pct%`, re-runs only the flagged suite(s) for N interleaved rounds at
#          `2x` workload scale (`KEEL_BENCH_SCALE`); fails exit 1 if the confirmation pass still
#          exceeds `+max_regression_pct%`.
#     3. Suites that do not exist yet in `<git-ref>` are marked `NEW (smoke-checked)` (still
#        enforcing HEAD's `max_allocs` hard gate) unless `--overlay-missing` is passed for
#        historical pre-v0.9.5 comparisons.
set -eu

REPO_ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)

MODE="smoke"
BASE_REF=""
ROUNDS="${ROUNDS:-7}"
MAX_REGRESSION_PCT="${BENCH_MAX_REGRESSION_PCT:-15}"
OVERLAY_MISSING=0
SUMMARY_OUT=""

while [ $# -gt 0 ]; do
  case "$1" in
    --smoke)
      MODE="smoke"
      shift
      ;;
    --base)
      [ $# -ge 2 ] || { echo "ERROR: --base requires a git ref" >&2; exit 2; }
      MODE="ab"
      BASE_REF="$2"
      shift 2
      ;;
    --rounds)
      [ $# -ge 2 ] || { echo "ERROR: --rounds requires an integer" >&2; exit 2; }
      ROUNDS="$2"
      shift 2
      ;;
    --max-regression-pct)
      [ $# -ge 2 ] || { echo "ERROR: --max-regression-pct requires a number" >&2; exit 2; }
      MAX_REGRESSION_PCT="$2"
      shift 2
      ;;
    --overlay-missing)
      OVERLAY_MISSING=1
      shift
      ;;
    --summary-out)
      [ $# -ge 2 ] || { echo "ERROR: --summary-out requires a file path" >&2; exit 2; }
      SUMMARY_OUT="$2"
      shift 2
      ;;
    -h|--help)
      sed -n '2,25p' "$0"
      exit 0
      ;;
    *)
      echo "ERROR: unknown argument '$1'" >&2
      exit 2
      ;;
  esac
done

case "$ROUNDS" in
  ''|*[!0-9]*|0)
    echo "ERROR: --rounds must be a positive integer (got '$ROUNDS')" >&2
    exit 2
    ;;
esac

TMP_DIR=$(mktemp -d)
BASE_WT=""
cleanup() {
  if [ -n "$BASE_WT" ] && [ -d "$BASE_WT" ]; then
    git -C "$REPO_ROOT" worktree remove --force "$BASE_WT" >/dev/null 2>&1 || rm -rf "$BASE_WT"
  fi
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT INT TERM

mkdir -p "$TMP_DIR/bin/head" "$TMP_DIR/bin/base" "$TMP_DIR/logs"

SUITES="packetfilter tunnel dataplane transport netstack control keel_control"

suite_pkg() {
  case "$1" in
    packetfilter) echo "keelscale_packetfilter" ;;
    tunnel)       echo "keelscale_tunnel" ;;
    dataplane)    echo "keelscale_dataplane" ;;
    transport)    echo "keelscale_transport" ;;
    netstack)     echo "keelscale_netstack_smoltcp" ;;
    control)      echo "keelscale_control" ;;
    keel_control) echo "keel-control" ;;
  esac
}

suite_dir() {
  case "$1" in
    packetfilter) echo "crates/ts_packetfilter" ;;
    tunnel)       echo "crates/ts_tunnel" ;;
    dataplane)    echo "crates/ts_dataplane" ;;
    transport)    echo "crates/ts_transport" ;;
    netstack)     echo "crates/ts_netstack_smoltcp" ;;
    control)      echo "crates/ts_control" ;;
    keel_control) echo "crates/keel-control" ;;
  esac
}

suite_bench_name() {
  case "$1" in
    tunnel)    echo "transport_data" ;;
    transport) echo "offload" ;;
    *)         echo "ci_gate" ;;
  esac
}

suite_features() {
  case "$1" in
    packetfilter) echo "bart,serde-state,std" ;;
    tunnel)       echo "ring-aead" ;;
    dataplane)    echo "" ;;
    transport)    echo "tun" ;;
    netstack)     echo "tokio" ;;
    control)      echo "" ;;
    keel_control) echo "" ;;
  esac
}

suite_exists_in_tree() {
  tree=$1; s=$2
  cdir=$(suite_dir "$s")
  bname=$(suite_bench_name "$s")
  [ -f "$tree/$cdir/benches/${bname}.rs" ] || return 1
  grep -q "name = \"${bname}\"" "$tree/$cdir/Cargo.toml" || return 1
  if [ "$s" = "tunnel" ]; then
    grep -q -- '--ci-gate' "$tree/$cdir/benches/${bname}.rs" || return 1
  fi
  return 0
}

overlay_suite_into_tree() {
  tree=$1; s=$2
  cdir=$(suite_dir "$s")
  bname=$(suite_bench_name "$s")
  feats=$(suite_features "$s")
  mkdir -p "$tree/$cdir/benches"
  cp -f "$REPO_ROOT/$cdir/benches/${bname}.rs" "$tree/$cdir/benches/${bname}.rs"
  if ! grep -q "name = \"${bname}\"" "$tree/$cdir/Cargo.toml"; then
    {
      printf '\n[[bench]]\nname = "%s"\nharness = false\n' "$bname"
      if [ -n "$feats" ]; then
        reqs=$(printf '%s' "$feats" | sed 's/,/", "/g')
        printf 'required-features = ["%s"]\n' "$reqs"
      fi
    } >> "$tree/$cdir/Cargo.toml"
  fi
}

build_suite_binary() {
  tree=$1; target_dir=$2; s=$3; out_bin=$4
  pkg=$(suite_pkg "$s")
  bname=$(suite_bench_name "$s")
  feats=$(suite_features "$s")
  json_out="$TMP_DIR/build-${s}.jsonl"
  if [ -n "$feats" ]; then
    CARGO_TARGET_DIR="$target_dir" cargo bench --locked --manifest-path "$tree/Cargo.toml" \
      -p "$pkg" --features "$feats" --bench "$bname" --no-run --message-format=json >"$json_out" || return 1
  else
    CARGO_TARGET_DIR="$target_dir" cargo bench --locked --manifest-path "$tree/Cargo.toml" \
      -p "$pkg" --bench "$bname" --no-run --message-format=json >"$json_out" || return 1
  fi
  exe=$(python3 - "$bname" "$json_out" <<'PY'
import json, sys
bname, path = sys.argv[1], sys.argv[2]
found = ""
with open(path, encoding="utf-8") as fh:
    for line in fh:
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            msg = json.loads(line)
        except Exception:
            continue
        if msg.get("reason") == "compiler-artifact" and msg.get("executable"):
            tgt = msg.get("target") or {}
            if "bench" in (tgt.get("kind") or []) and tgt.get("name") == bname:
                found = msg["executable"]
if not found:
    sys.exit(1)
print(found)
PY
  ) || return 1
  cp -f "$exe" "$out_bin" || return 1
  chmod +x "$out_bin" || return 1
}

if [ "${KEEL_BENCH_SKIP_COMPILE:-0}" != "1" ]; then
  echo "::group::ci-bench compile all workspace benchmarks (--no-run)"
  (
    cd "$REPO_ROOT"
    cargo bench --locked --no-run -p keelscale_bart -p keelscale_bitset -p keelscale_dataplane -p keelscale_control -p keel-control
    cargo bench --locked --no-run -p keelscale_packetfilter --all-features
    cargo bench --locked --no-run -p keelscale_tunnel --features ring-aead
    cargo bench --locked --no-run -p keelscale_transport --features tun
    cargo bench --locked --no-run -p keelscale_netstack_smoltcp --all-features
  )
  echo "::endgroup::"

  HEAD_TARGET_DIR="${CARGO_TARGET_DIR:-$REPO_ROOT/target}"
  echo "::group::ci-bench stage HEAD ci_gate binaries"
  for s in $SUITES; do
    build_suite_binary "$REPO_ROOT" "$HEAD_TARGET_DIR" "$s" "$TMP_DIR/bin/head/$s"
  done
  echo "::endgroup::"

  if [ "$MODE" = "ab" ]; then
    echo "::group::ci-bench stage BASE ($BASE_REF) ci_gate binaries"
    BASE_WT="$TMP_DIR/base-wt"
    BASE_TARGET_DIR="$TMP_DIR/base-target"
    git -C "$REPO_ROOT" worktree add --detach "$BASE_WT" "$BASE_REF"
    for s in $SUITES; do
      if suite_exists_in_tree "$BASE_WT" "$s"; then
        build_suite_binary "$BASE_WT" "$BASE_TARGET_DIR" "$s" "$TMP_DIR/bin/base/$s"
      elif [ "$OVERLAY_MISSING" -eq 1 ]; then
        overlay_suite_into_tree "$BASE_WT" "$s"
        if build_suite_binary "$BASE_WT" "$BASE_TARGET_DIR" "$s" "$TMP_DIR/bin/base/$s"; then
          echo "[ci-bench] overlaid public-API bench '$s' onto historical base '$BASE_REF'"
        else
          echo "[ci-bench] info: overlaid bench '$s' incompatible with historical '$BASE_REF'; marking NEW" >&2
        fi
      else
        echo "[ci-bench] info: suite '$s' not present in '$BASE_REF'; marking NEW (smoke-checked)"
      fi
    done
    # Reclaim temporary BASE build artifacts and worktree before timing rounds begin.
    rm -rf "$BASE_TARGET_DIR"
    git -C "$REPO_ROOT" worktree remove --force "$BASE_WT" >/dev/null 2>&1 || rm -rf "$BASE_WT"
    BASE_WT=""
    echo "::endgroup::"
  fi
fi

run_one_side() {
  side=$1; suite=$2; round=$3; pass=$4; log_file=$5
  if [ -n "${KEEL_BENCH_RUNNER_HOOK:-}" ]; then
    rc=0
    "$KEEL_BENCH_RUNNER_HOOK" "$side" "$suite" "$round" "$pass" >"$TMP_DIR/one.out" || rc=$?
    if [ "$rc" -eq 42 ] && [ "$side" = "base" ]; then
      return 42
    fi
    [ "$rc" -eq 0 ] || return "$rc"
  else
    bin_root="${KEEL_BENCH_PREBUILT_BIN_DIR:-$TMP_DIR/bin}"
    bin_path="$bin_root/$side/$suite"
    if [ ! -x "$bin_path" ]; then
      if [ "$side" = "base" ]; then
        return 42
      fi
      echo "ERROR: missing staged HEAD benchmark binary $bin_path" >&2
      return 1
    fi
    # Defer hard allocation failure exit to `analyze_metrics` so all suites finish and the
    # complete `ALLOC_FAIL` Markdown table is written to `--summary-out` / `$GITHUB_STEP_SUMMARY`.
    KEEL_BENCH_SKIP_ALLOC_ASSERT=1 "$bin_path" --ci-gate >"$TMP_DIR/one.out"
  fi
  awk -v side="$side" -v suite="$suite" -v round="$round" -v pass="$pass" \
    '/^BENCH_METRIC / { print "SIDE=" side " SUITE=" suite " ROUND=" round " PASS=" pass " " $0 }' \
    "$TMP_DIR/one.out" >>"$log_file"
}

run_pass() {
  pass_name=$1
  active_suites=$2
  total_rounds=$3
  log_file=$4

  r=1
  while [ "$r" -le "$total_rounds" ]; do
    for s in $active_suites; do
      if [ "$MODE" = "smoke" ]; then
        run_one_side head "$s" "$r" "$pass_name" "$log_file"
      else
        rem=$((r % 2))
        if [ "$rem" -eq 1 ]; then
          rc=0
          run_one_side base "$s" "$r" "$pass_name" "$log_file" || rc=$?
          if [ "$rc" -ne 0 ] && [ "$rc" -ne 42 ]; then
            return "$rc"
          fi
          run_one_side head "$s" "$r" "$pass_name" "$log_file"
        else
          run_one_side head "$s" "$r" "$pass_name" "$log_file"
          rc=0
          run_one_side base "$s" "$r" "$pass_name" "$log_file" || rc=$?
          if [ "$rc" -ne 0 ] && [ "$rc" -ne 42 ]; then
            return "$rc"
          fi
        fi
      fi
    done
    r=$((r + 1))
  done
}

METRICS_LOG="$TMP_DIR/logs/metrics.log"
: >"$METRICS_LOG"

if [ "$MODE" = "smoke" ]; then
  echo "[ci-bench] running HEAD smoke & zero-allocation gate..."
  run_pass initial "$SUITES" 1 "$METRICS_LOG"
else
  echo "[ci-bench] running ${ROUNDS} interleaved A/B rounds (BASE=$BASE_REF vs HEAD, max_regression=${MAX_REGRESSION_PCT}%)..."
  run_pass initial "$SUITES" "$ROUNDS" "$METRICS_LOG"
fi

analyze_metrics() {
  stage=$1
  python3 - "$MODE" "$BASE_REF" "$ROUNDS" "$MAX_REGRESSION_PCT" "$stage" "$METRICS_LOG" "$TMP_DIR/summary.md" <<'PY'
import collections, statistics, sys

mode, base_ref, rounds_s, max_reg_s, stage, log_path, summary_path = sys.argv[1:8]
max_reg_pct = float(max_reg_s)
threshold_ratio = 1.0 + (max_reg_pct / 100.0)

# records[pass_name][case][side] -> list of dicts ordered by round
records = {"initial": collections.defaultdict(lambda: {"base": [], "head": []}),
           "confirm": collections.defaultdict(lambda: {"base": [], "head": []})}
case_suite = {}
case_order = []

with open(log_path, encoding="utf-8") as fh:
    for raw in fh:
        parts = raw.strip().split()
        if not parts:
            continue
        kv = {}
        for tok in parts:
            if "=" in tok:
                k, v = tok.split("=", 1)
                kv[k] = v
        if "case" not in kv or "SIDE" not in kv or "PASS" not in kv:
            continue
        c = kv["case"]
        side = kv["SIDE"]
        p = kv["PASS"]
        if c not in case_suite:
            case_suite[c] = kv.get("SUITE", "")
            case_order.append(c)
        records[p][c][side].append({
            "round": int(kv["ROUND"]),
            "ns": float(kv["ns_per_op"]),
            "ops": int(kv["ops"]),
            "allocs": int(kv["allocs"]),
            "bytes": int(kv["alloc_bytes"]),
            "max_allocs": int(kv["max_allocs"]),
        })

if not case_order:
    print("ERROR: no BENCH_METRIC records collected", file=sys.stderr)
    sys.exit(2)

confirm_suites = []
failed = False
rows = []

for c in case_order:
    suite = case_suite[c]
    use_pass = "confirm" if (c in records["confirm"] and records["confirm"][c]["head"]) else "initial"
    head_list = sorted(records[use_pass][c]["head"], key=lambda x: x["round"])
    base_list = sorted(records[use_pass][c]["base"], key=lambda x: x["round"])
    # Evaluate each pass's records against that pass's own `max_allocs` so scale-dependent ceilings
    # (and initial-pass zero-alloc spikes) are checked accurately across initial + confirm passes.
    all_head = records["initial"][c]["head"] + records["confirm"][c]["head"]
    max_allocs_cfg = head_list[0]["max_allocs"]
    head_allocs_max = max(x["allocs"] for x in head_list)
    head_med_allocs = int(round(statistics.median(x["allocs"] for x in head_list)))
    head_med_ns = statistics.median(x["ns"] for x in head_list)

    unmeasured_allocs = max_allocs_cfg < 0 and all(x["allocs"] < 0 for x in all_head)
    violating = [x for x in all_head if x["max_allocs"] >= 0 and x["allocs"] > x["max_allocs"]]
    hard_alloc_bad = bool(violating)
    disp_head_allocs = violating[0]["allocs"] if violating else (head_allocs_max if max_allocs_cfg == 0 else head_med_allocs)
    disp_max_allocs = violating[0]["max_allocs"] if violating else max_allocs_cfg
    head_alloc_str = "n/a" if unmeasured_allocs else str(disp_head_allocs)

    if mode == "smoke" or not base_list:
        base_ns_str = "—"
        delta_str = "—"
        base_alloc_str = "—"
        if hard_alloc_bad:
            status = f"ALLOC_FAIL ({disp_head_allocs} > {disp_max_allocs})"
            failed = True
        elif mode == "smoke":
            status = "PASS (smoke)"
        else:
            status = "NEW (smoke-checked)"
    else:
        base_unmeasured = all(x["allocs"] < 0 for x in base_list)
        base_allocs_min = min(x["allocs"] for x in base_list)
        base_med_allocs = int(round(statistics.median(x["allocs"] for x in base_list)))
        base_med_ns = statistics.median(x["ns"] for x in base_list)
        if not unmeasured_allocs and not base_unmeasured:
            if max_allocs_cfg <= 0 and base_allocs_min == 0 and head_allocs_max > 0:
                hard_alloc_bad = True
                disp_head_allocs = head_allocs_max
                head_alloc_str = str(disp_head_allocs)
            alloc_limit = int(base_med_allocs * 1.10) + (max_allocs_cfg if 0 < max_allocs_cfg <= 16 else 2)
            rel_alloc_bad = (base_med_allocs > 0 or max_allocs_cfg > 0) and head_med_allocs > alloc_limit
        else:
            rel_alloc_bad = False

        # Pair by round index for interleaved cancellation of drift.
        base_by_r = {x["round"]: x["ns"] for x in base_list}
        ratios = [x["ns"] / base_by_r[x["round"]] for x in head_list if x["round"] in base_by_r and base_by_r[x["round"]] > 0.0]
        med_ratio = statistics.median(ratios) if ratios else (head_med_ns / base_med_ns if base_med_ns > 0 else 1.0)
        delta_pct = (med_ratio - 1.0) * 100.0
        base_ns_str = f"{base_med_ns:.2f}"
        delta_str = f"{delta_pct:+.1f}%"
        base_alloc_str = "n/a" if base_unmeasured else str(base_med_allocs)

        if hard_alloc_bad:
            status = f"ALLOC_FAIL (base={base_alloc_str}, head={disp_head_allocs}, max={disp_max_allocs})"
            failed = True
        elif rel_alloc_bad or med_ratio > threshold_ratio:
            if stage == "initial":
                if suite and suite not in confirm_suites:
                    confirm_suites.append(suite)
                status = "RETRY (allocs)" if rel_alloc_bad else f"RETRY (>{max_reg_pct:.0f}%)"
            elif rel_alloc_bad:
                status = f"ALLOC_FAIL (base={base_med_allocs}, head={head_med_allocs}, limit={alloc_limit})"
                failed = True
            else:
                status = f"REGRESSED ({delta_pct:+.1f}% > +{max_reg_pct:.0f}%)"
                failed = True
        else:
            status = "PASS (confirmed)" if use_pass == "confirm" else "PASS"

    rows.append((c, base_ns_str, f"{head_med_ns:.2f}", delta_str, base_alloc_str, head_alloc_str, status))

if stage == "initial" and confirm_suites and not failed:
    print("CONFIRM_SUITES=" + " ".join(confirm_suites))
    sys.exit(10)

title = (
    "### Keelscale Benchmark Smoke & Zero-Alloc Gate (`HEAD`)"
    if mode == "smoke"
    else f"### Keelscale Interleaved A/B Benchmark Gate (`{base_ref}` vs `HEAD`, {rounds_s} rounds, max `+{max_reg_pct:.0f}%`)"
)
lines = [
    title,
    "",
    "| Benchmark Case | Base (ns/op) | HEAD (ns/op) | Median Delta | Base Allocs | HEAD Allocs | Status |",
    "|---|---:|---:|---:|---:|---:|---|",
]
for r in rows:
    lines.append(f"| `{r[0]}` | {r[1]} | {r[2]} | {r[3]} | {r[4]} | {r[5]} | {r[6]} |")
lines.append("")

text = "\n".join(lines)
with open(summary_path, "w", encoding="utf-8") as out:
    out.write(text)

if failed:
    sys.exit(1)
sys.exit(0)
PY
}

ANALYZE_RC=0
ANALYZE_OUT=$(analyze_metrics initial) || ANALYZE_RC=$?

if [ "$ANALYZE_RC" -eq 10 ]; then
  RETRY_SUITES=${ANALYZE_OUT#CONFIRM_SUITES=}
  BASE_SCALE="${KEEL_BENCH_SCALE:-1.0}"
  CONFIRM_SCALE=$(python3 -c "print(f'{float(\"$BASE_SCALE\") * 2.0:.2f}')")
  echo "[ci-bench] threshold exceeded on initial pass for [$RETRY_SUITES]; running 2x confirmation pass (KEEL_BENCH_SCALE=$CONFIRM_SCALE)..."
  KEEL_BENCH_SCALE="$CONFIRM_SCALE" run_pass confirm "$RETRY_SUITES" "$ROUNDS" "$METRICS_LOG"
  ANALYZE_RC=0
  analyze_metrics final || ANALYZE_RC=$?
fi

cat "$TMP_DIR/summary.md"
if [ -n "$SUMMARY_OUT" ]; then
  cp -f "$TMP_DIR/summary.md" "$SUMMARY_OUT"
fi
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  cat "$TMP_DIR/summary.md" >>"$GITHUB_STEP_SUMMARY"
fi

if [ "$ANALYZE_RC" -ne 0 ]; then
  echo "[ci-bench] FAIL: benchmark or zero-allocation regression detected" >&2
  exit "$ANALYZE_RC"
fi
echo "[ci-bench] PASS"
