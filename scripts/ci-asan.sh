#!/bin/sh
# Run the unit tests of all Unix FFI/syscall crates under AddressSanitizer (nightly, glibc/Darwin host).
#
# Covers every crate Miri cannot run (real syscalls: socket/ioctl/netlink/cmsg/fs/sysctl/prctl):
# ts_magicsock, ts_transport, ts_host_net, ts_netmon, ts_tunnel (`ring` AEAD assembly),
# ts_control, ts_portmapper, keelscale-engine, keel-control, and the root `keelscale` CLI/daemon.
#
# Notes:
#   * The static musl release target is not ASan-compatible, so this runs against the host glibc
#     target. The `unsafe` code under test is the same source either way.
#   * `--target` is passed explicitly so build scripts and proc-macros are NOT instrumented.
#   * Leak detection is off: the CryptoPool and the tokio runtimes are intentionally process-lived
#     singletons, which LeakSanitizer would report as leaks on every run. This job is for memory
#     errors (use-after-free, out-of-bounds, double free, stack misuse), not leaks.
#   * Tests needing /dev/net/tun (tun_integration) are skipped: they need privileges the CI
#     runner does not grant to an unprivileged job; they still run in the normal test jobs.
set -eu

# Toolchain is overridable so CI can pin a dated nightly (ASan needs nightly, which drifts).
NIGHTLY="${KEEL_NIGHTLY:-nightly}"
TARGET="${ASAN_TARGET:-$(rustc "+$NIGHTLY" -vV | sed -n 's/^host: //p')}"
export RUSTFLAGS="${RUSTFLAGS:-} -Zsanitizer=address"
export RUSTDOCFLAGS="${RUSTDOCFLAGS:-} -Zsanitizer=address"
export ASAN_OPTIONS="${ASAN_OPTIONS:-detect_leaks=0:abort_on_error=0:detect_stack_use_after_return=1:strict_string_checks=1}"

FAIL=0
run() {
  label=$1; shift
  echo "::group::asan $label"
  if cargo "+$NIGHTLY" test --locked --target "$TARGET" "$@"; then
    echo "::endgroup::"
  else
    echo "::endgroup::"
    echo "ERROR: AddressSanitizer job failed for $label" >&2
    FAIL=1
  fi
}

run magicsock -p keelscale_magicsock --lib -- --test-threads=1
run transport -p keelscale_transport --all-features --lib
run host_net  -p keelscale_host_net --lib
run netmon    -p keelscale_netmon --lib
run tunnel     -p keelscale_tunnel --features ring-aead
run control    -p keelscale_control --lib --test noise_ik_transcript_kat
run portmapper -p keelscale_portmapper --lib --tests
run engine     -p keelscale-engine --features tun,portmapper,ring-aead,network-monitor --lib
run cli_daemon   -p keelscale --features portmapper --bins --tests
run keel_control -p keel-control --bins --tests

exit "$FAIL"
