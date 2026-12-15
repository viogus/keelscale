# ts_control_serde

JSON and zstd-framed control-plane wire types shared with Headscale/Tailscale control servers (Cargo package `keelscale_control_serde`).

- Defines `MapRequest`, `MapResponse`, `RegisterRequest`, `Node`, `DerpMap`, `DNSConfig` (including RFC 8484 encrypted DoH resolvers), and ACL `FilterRule` wire types.
- Size-bounded streaming netmap framing and parser edge cases are exercised by two `libFuzzer` targets (`parse_map_response` and `parse_node`).
