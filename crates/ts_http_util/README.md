# ts_http_util

Hardened HTTP/1.1, HTTP/2, TLS, and RFC 8484 DNS-over-HTTPS (DoH) transport utilities for Keelscale (Cargo package `keelscale_http_util`, `#![deny(unsafe_code)]`).

## Architecture

- **TLS & Custom CA Anchors (`src/lib.rs`)**: Uses `rustls` (`ring` backend) with `webpki-roots` and optional additive `KEEL_EXTRA_CA_PEM` bundles validated via `openat(O_NOFOLLOW | O_NONBLOCK)` + regular-file `<= 1 MiB` caps.
- **RFC 8484 Encrypted DoH (`src/doh.rs`)**: Implements HTTP/2 and HTTP/1.1 DNS-over-HTTPS resolution with `SO_MARK = 0x90000` (Linux) / `SO_SETFIB` (FreeBSD) bootstrap lookups to prevent recursive `100.100.100.100` tunnel loops, and blocks private/metadata SSRF targets (`169.254.169.254`, `168.63.129.16`, RFC1918).

## Verification

```sh
cargo test --locked -p keelscale_http_util --all-features --lib --test pinned_handshake
```
