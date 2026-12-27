# ts_packet

Network packet views, checksum helpers, and zeroizing buffer pooling for Keelscale (Cargo package `keelscale_packet`).

- Implements zero-copy IPv4, IPv6, TCP, UDP, ICMP, Geneve, and TSMP parsing/serialization (`no_std`-compatible core parsers under `#[forbid(unsafe_code)]`, excluding only the `BufMut` forwarding `unsafe impl` in `lib.rs`).
- Provides `ts_packet::pool` (`#[forbid(unsafe_code)]`) two-tier LIFO packet buffer pools (`2,048 B` MTU tier and `320 B` ACK/control tier) plus `Vec<PacketMut>` batch-container pooling, timed idle reclamation (`maybe_trim_idle`), and DSE-immune plaintext wiping (`zeroize_and_recycle_packet`, `zeroize_and_recycle_tail`, `zeroize_and_recycle_packet_vec`, and `zeroize_slice`), verified under Miri and `proptest`.
