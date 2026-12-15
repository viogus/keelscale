# ts_packet

Network packet views, checksum helpers, and buffer pooling for Keelscale (Cargo package `keelscale_packet`).

- Implements zero-copy IPv4, IPv6, TCP, UDP, ICMP, and TSMP parsing/serialization (`no_std`-compatible core parsers under `#[forbid(unsafe_code)]`, excluding only the `BufMut` forwarding `unsafe impl` in `lib.rs`).
- Provides `ts_packet::pool` LIFO buffer reuse with idle reclamation to minimize `VmRSS` growth after throughput bursts, verified under Miri and `proptest`.
