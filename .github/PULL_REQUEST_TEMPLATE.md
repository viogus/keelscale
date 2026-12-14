## Summary

Briefly describe what this PR changes and why.

## Verification

- [ ] `rustfmt --edition 2024` run on modified Rust files
- [ ] `cargo clippy --no-deps --workspace --locked --all-targets -- -D warnings`
- [ ] Relevant `cargo test --locked ...` suites pass
- [ ] `RUSTDOCFLAGS="-D warnings -D rustdoc::broken-intra-doc-links"` doc checks pass
- [ ] E2E / fuzz / OpenWrt packaging tested (note scope below)
- [ ] Tests and examples use only placeholder RFC domains/IPs (no secrets or private infra details)
