# Contributing to Keelscale

Thank you for contributing to Keelscale!

## Development Prerequisites

- Rust `1.100` or newer (edition `2024`; MSRV tracks latest stable Rust — see `Cargo.toml`)
- `musl-tools` / cross compiler (`x86_64-linux-musl-gcc`, `aarch64-linux-musl-gcc`) when building static Linux musl binaries
- Docker (with `NET_ADMIN` and `/dev/net/tun` support) for running the 18-step offline E2E suite

## Code Style & Checks

1. **Formatting**: Run `rustfmt --edition 2024` only on the `.rs` files you modified. Avoid reformatting unrelated crates in the same PR.
2. **Clippy, Rustdoc & Supply-Chain Policy**: Zero warnings and `deny.toml` compliance are enforced in CI:
   ```sh
   cargo deny --locked --workspace --all-features check advisories licenses bans sources
   cargo clippy --no-deps --workspace --locked --all-targets -- -D warnings
   cargo clippy --no-deps --locked -p keelscale --features portmapper --bins --tests -- -D warnings
   RUSTDOCFLAGS="-D warnings -D rustdoc::broken-intra-doc-links" cargo doc --no-deps --locked --workspace
   RUSTDOCFLAGS="-D warnings -D rustdoc::broken-intra-doc-links" cargo doc --no-deps --locked -p keelscale_capability -p keelscale_bitset -p keelscale_packetfilter -p keelscale_bart -p keelscale_transport -p keelscale_http_util -p keelscale_netstack_smoltcp --all-features
   RUSTDOCFLAGS="-D warnings -D rustdoc::broken-intra-doc-links" cargo doc --no-deps --locked -p keelscale-engine -p keelscale_runtime --features tun,portmapper,ring-aead,network-monitor
   ```
3. **Tests**: Run workspace unit/integration tests cleanly (see `.github/workflows/ci.yml` for the full core/runtime crate feature matrix):
   ```sh
   cargo test --locked -p keelscale --bins --tests --features portmapper
   cargo test --locked -p keel-control --bins --tests
   cargo test --locked -p keelscale_magicsock --lib -- --test-threads=1
   cargo test --locked -p keelscale_runtime --features tun,portmapper,ring-aead,network-monitor --lib
   ```
4. **Fuzzing & Sanitizers**: Parser, protocol, and FFI changes should pass (CI pins `KEEL_NIGHTLY=nightly-2026-12-03`):
   ```sh
   KEEL_NIGHTLY=nightly-2026-12-03 FUZZ_RUNS=100 sh scripts/ci-fuzz.sh
   KEEL_NIGHTLY=nightly-2026-12-03 sh scripts/ci-asan.sh
   KEEL_NIGHTLY=nightly-2026-12-03 sh scripts/ci-miri.sh
   ```
5. **End-to-End Verification**: Before sending changes affecting routing, DNS, DERP, or control negotiation, run the Docker E2E suite:
   ```sh
   KEELSCALE_ALLOW_INSECURE_BUILD=1 cargo build --release --locked --target x86_64-unknown-linux-musl -p keelscale --bin keelscaled --no-default-features --features derper,e2e-insecure
   cargo build --release --locked --target x86_64-unknown-linux-musl -p keel-control --bin keel-control
   KEELSCALED_BIN=target/x86_64-unknown-linux-musl/release/keelscaled \
     KEEL_CONTROL_BIN=target/x86_64-unknown-linux-musl/release/keel-control \
     sh scripts/e2e/run.sh
   ```
   Never enable `e2e-insecure` or set `KEELSCALE_ALLOW_INSECURE_BUILD=1` on release or production builds.
6. **Zero-Allocation & Interleaved A/B Performance Gate**: Hot-path changes across `ts_packet`, `ts_packetfilter`, `ts_bart`, `ts_router`, `ts_tunnel`, `ts_dataplane`, `ts_transport`, `ts_magicsock`, `ts_netstack_smoltcp`, `ts_forwarder`, `ts_runtime`, or `keel-control` must pass the zero-allocation smoke gate and interleaved A/B latency regression suite:
   ```sh
   sh scripts/ci-bench.sh --smoke
   sh scripts/ci-bench.sh --base main --rounds 7 --max-regression-pct 15
   ```

## Pull Request Expectations

- Keep changes aligned with [Scope, Non-Goals, and Control-Plane Direction](README.md#scope-non-goals-and-control-plane-direction); please open an Issue to align on design before submitting large feature PRs.
- Keep changes focused and include unit/integration tests covering both normal paths and failure/edge cases.
- Use RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), RFC 3849 (`2001:db8::/32`), or RFC 2606 (`example.com`, `example.net`) values in tests, fixtures, and docs—never personal hostnames, emails, keys, or live IPs.
- Install the pre-commit, pre-merge-commit, and commit-msg secret/privacy hooks before committing (`sh scripts/pre-commit-privacy.sh --install-hook`; optionally point `KEEL_PRIVACY_PATTERNS` or `git config keel.privacyPatterns` at an external regex deny-list and pass `--require-patterns` / `KEEL_REQUIRE_PRIVACY_PATTERNS=1` for fail-closed checks).
- Preserve copyright notices and BSD-3-Clause terms (see [LICENSE](LICENSE) and [NOTICE](NOTICE)).
