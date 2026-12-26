#!/bin/sh
# Run Miri over the pure-Rust crates that contain `unsafe`, and fail on any real finding.
#
# Why a wrapper instead of a bare `cargo miri test`:
#   * Miri isolates the host by default; proptest reads the current directory, so isolation is
#     disabled and proptest is kept small (Miri is 10-100x slower than native).
#   * `ts_tunnel`'s CryptoPool is a process-wide singleton whose worker threads are intentionally
#     never joined (they are reclaimed at process exit). After the tests finish, Miri reports
#     "the main thread terminated without waiting for all remaining threads". That is a
#     known property of the design, not a defect, so exactly that one message is tolerated --
#     but ONLY when every test passed and no UB / data race was reported. Anything else fails.
#
# Crates with FFI (magicsock, transport, host_net, netmon) cannot run under Miri; they are
# covered by the AddressSanitizer job instead.
set -eu

# Toolchain is overridable so CI can pin a dated nightly (Miri/ASan need nightly, which drifts).
NIGHTLY="${KEEL_NIGHTLY:-nightly}"
export MIRIFLAGS="${MIRIFLAGS:--Zmiri-disable-isolation}"
export PROPTEST_CASES="${PROPTEST_CASES:-4}"

OUT=$(mktemp)
trap 'rm -f "$OUT"' EXIT
FAIL=0

run() {
  label=$1; shift
  echo "::group::miri $label"
  if cargo "+$NIGHTLY" miri test --locked "$@" >"$OUT" 2>&1; then
    rc=0
  else
    rc=$?
  fi
  cat "$OUT"
  echo "::endgroup::"

  if grep -qE 'Undefined Behavior|Data race|data race|FAILED|panicked at' "$OUT"; then
    echo "ERROR: miri reported a real finding for $label" >&2
    FAIL=1
    return
  fi
  if [ "$rc" -eq 0 ]; then
    if grep -q 'test result: ok' "$OUT" && ! grep -q 'test result: FAILED' "$OUT"; then
      return
    fi
    echo "ERROR: miri exited 0 without 'test result: ok' summary for $label" >&2
    FAIL=1
    return
  fi
  # Non-zero exit: tolerate only the documented singleton-thread message, and only if every test
  # that ran passed (a "test result: ok" line is present and no "test result: FAILED") and no
  # `^error` lines appear other than Miri's singleton-thread message and Cargo's abort/rerun lines.
  if grep -q 'test result: ok' "$OUT" \
     && ! grep -q 'test result: FAILED' "$OUT" \
     && grep -q 'the main thread terminated without waiting for all remaining threads' "$OUT" \
     && ! grep '^error' "$OUT" | grep -vE '^error: (the main thread terminated without waiting for all remaining threads|aborting due to 1 previous error|test failed, to rerun pass )' >/dev/null; then
    echo "NOTE: $label: tolerated Miri's known singleton-thread exit message (all tests passed)." >&2
    return
  fi
  echo "ERROR: miri failed for $label (exit $rc)" >&2
  FAIL=1
}

run keelscale_packet -p keelscale_packet --all-features --lib
run keelscale_bart   -p keelscale_bart   --all-features --lib
# CryptoPool data-race / lost-wakeup tests (default features: pure-Rust AEAD, not `ring`).
run keelscale_tunnel_parallel -p keelscale_tunnel --lib parallel
# Lock-free ReplyState / ReplyPool / InFlightRequest data-race & cancellation tests.
run keelscale_netstack_request -p keelscale_netstack_smoltcp --lib netcore::command::request

exit "$FAIL"
