# ts_packetfilter

Inbound Tailscale ACL and capability packet filter for Keelscale (Cargo package `keelscale_packetfilter`, `#![forbid(unsafe_code)]`).

- Evaluates Headscale `PacketFilter` rules and capability grants using balanced routing tables (`BartFilter`), reference `BTreeFilter`, and the fail-closed startup `LockdownFilter`.
- Every `nom` range parser and `BartFilter` rule mutation is differential-fuzzed against `BTreeFilter` (`parse_filter_rules` and `diff_filter_match`) across IPv4/IPv6 and L4 port ranges.
