#!/bin/sh
# Build all standalone `cargo-fuzz` targets under `crates/*/fuzz`, replay their committed seed
# corpora deterministically (`-runs=0`), and run a bounded libFuzzer + AddressSanitizer pass.
#
# Uses the same pinned `KEEL_NIGHTLY` toolchain as `ci-miri.sh` and `ci-asan.sh`. All scratch
# corpora and crash artifacts are written into an ephemeral temp directory so the checkout stays
# clean.
set -eu

NIGHTLY="${KEEL_NIGHTLY:-nightly}"
TARGET="${FUZZ_TARGET_TRIPLE:-$(rustc "+$NIGHTLY" -vV | sed -n 's/^host: //p')}"
FUZZ_RUNS="${FUZZ_RUNS:-1000}"
MAX_LEN="${FUZZ_MAX_LEN:-8192}"

REPO_ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$REPO_ROOT/target/fuzz}"
export RUSTFLAGS="${RUSTFLAGS:-} --cfg fuzzing -C passes=sancov-module -C llvm-args=-sanitizer-coverage-level=4 -C llvm-args=-sanitizer-coverage-inline-8bit-counters -C llvm-args=-sanitizer-coverage-pc-table -C llvm-args=-sanitizer-coverage-trace-compares -Zsanitizer=address"
export ASAN_OPTIONS="${ASAN_OPTIONS:-detect_leaks=0:abort_on_error=1:detect_stack_use_after_return=1:strict_string_checks=1}"

ACTIVE_TMP=""
cleanup() {
  if [ -n "$ACTIVE_TMP" ] && [ -d "$ACTIVE_TMP" ]; then
    rm -rf "$ACTIVE_TMP"
  fi
}
trap cleanup EXIT

run_crate() {
  crate=$1; shift
  fuzz_dir="$REPO_ROOT/crates/$crate/fuzz"
  manifest="$fuzz_dir/Cargo.toml"

  echo "::group::fuzz build $crate ($*)"
  cargo "+$NIGHTLY" build --locked --manifest-path "$manifest" --target "$TARGET" --bins
  echo "::endgroup::"

  for bin in "$@"; do
    bin_path="$CARGO_TARGET_DIR/$TARGET/debug/$bin"
    corpus_dir="$fuzz_dir/corpus/$bin"

    [ -x "$bin_path" ] || { echo "ERROR: missing compiled fuzz binary $bin_path" >&2; exit 1; }
    [ -d "$corpus_dir" ] || { echo "ERROR: missing seed corpus directory $corpus_dir" >&2; exit 1; }
    if ! find "$corpus_dir" -maxdepth 1 -type f | grep -q .; then
      echo "ERROR: seed corpus directory $corpus_dir contains no seed files" >&2
      exit 1
    fi

    echo "::group::fuzz $crate/$bin (seed replay + ${FUZZ_RUNS} runs)"
    ACTIVE_TMP=$(mktemp -d)
    "$bin_path" -runs=0 -artifact_prefix="$ACTIVE_TMP/" "$corpus_dir"
    if [ "$FUZZ_RUNS" -gt 0 ]; then
      "$bin_path" \
        -seed=1 \
        -runs="$FUZZ_RUNS" \
        -max_len="$MAX_LEN" \
        -artifact_prefix="$ACTIVE_TMP/" \
        "$ACTIVE_TMP" "$corpus_dir"
    fi
    rm -rf "$ACTIVE_TMP"
    ACTIVE_TMP=""
    echo "::endgroup::"
  done
}

run_crate ts_portmapper parse_pmp parse_pcp parse_pcp_map parse_rt_dump parse_proc_net_route
run_crate ts_control_serde parse_map_response parse_node
run_crate ts_disco_protocol parse_disco parse_tsmp_and_geneve
run_crate ts_derp parse_derp_frames
run_crate ts_packetfilter parse_filter_rules diff_filter_match
run_crate ts_tunnel wireguard_handshake
run_crate ts_host_net parse_netlink
run_crate keel-control parse_hujson_manifest parse_outer_http1 parse_control_wire_rpc parse_persisted_state

echo "[ci-fuzz] PASS: all 18 fuzz targets built, replayed seeds, and completed ${FUZZ_RUNS} runs each"
