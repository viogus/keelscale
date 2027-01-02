# ts_magicsock

Direct UDP underlay transport, NAT traversal (Disco/STUN), built-in Geneve UDP Peer Relay, negotiated UDP header masking, TCP-TLS `:443` fast fallback, and optional micro-window FEC for Keelscale (Cargo package `keelscale_magicsock`).

## Architecture

- **Multi-Queue `SO_REUSEPORT` UDP (`src/sock.rs`, `src/sock/bind.rs`, `src/sock/io.rs`, `src/sock/io_tx.rs`, `src/batch.rs`)**:
  - Binds `1..=8` same-port UDP sockets on Linux serialized by a netns + `euid`-scoped abstract `AF_UNIX` `PortLockGuard`, with lazy 0-byte `MSG_PEEK` `UDP_GRO` allocation, a `1.0 MiB` shared `GroSlotBudget`, sticky `IP_PKTINFO`/`IP_RECVDSTADDR` replies, `recvmmsg`/`sendmmsg`, and scatter-gather `UDP_SEGMENT` (GSO) batching.
  - **Adaptive GSO (`src/path/gso.rs`)**: Dynamically caps GSO burst size (`64 KiB` healthy -> `12 KiB` degraded) with shallow token-bucket pacing and closed-loop peer-RX-progress blackhole fallback to `sendmmsg`.
- **Built-In Multi-Port Geneve UDP Peer Relay (`src/relay_server.rs`, `src/relay_server/alloc.rs`, `src/relay.rs`, `src/relay/failover.rs`)**:
  - Supports `--relay-server-ports` pools up to `8` ports with 3-way Disco `0x04 -> 0x05 -> 0x06` bind handshakes, per-`addr_port` ECMP scoring (`12 ms` hysteresis), batch-local RX mask-key caching, scatter-gather masked `sendmmsg` TX, and `200–450 ms` dead-hub / dead-port fast failover.
- **Carrier-UDP-QoS Defenses**:
  - **Make-Before-Break Port Hopping (`src/sock/port_hop.rs`)**: Rotates ephemeral UDP ports while retaining up to 2 retiring socket groups in a `5s` data-only drain window (zero in-flight packet loss), paired with `±20%` keepalive/discovery jitter.
  - **Full-Payload Outer PMTU Probing (`src/path/mtu.rs`)**: Scales padded Disco probes to `(tun_mtu + 40).clamp(1200, 1452)` to catch carrier/PPPoE MTU blackholes and fail over cleanly.
  - **Negotiated UDP Header Masking (`src/header_mask.rs`)**: Advertises `keelscale.io/cap/udp-header-mask-v2` (X25519 DH-keyed directional `(tx, rx)` HKDF-SHA256 keys, `!Copy`, `ZeroizeOnDrop`, offloaded outside mutexes) alongside `v1` with hitless `v2 -> v1 -> cleartext` RX fallback across WireGuard, Geneve, Disco, and FEC headers.
  - **TCP-TLS `:443` Fast Fallback (`src/path/tcp_fallback.rs`)**: Detects all-UDP blackholes in `1.5–2.5s` during active TX (zero false triggers on idle peers), rotates stalled DERP regions, and runs bounded `15s -> 30s -> 60s` UDP recovery probes.
  - **Congestion-Safe GF(256) Micro-Window FEC & `<= 12 ms` Jitter Reorder (`src/fec.rs`, `src/reorder.rs`)**: Defaults to `--udp-fec auto` (dormant with zero memory/overhead when `RTT < 60 ms` or `loss < 2%`, and automatically reclaims ~175 KiB/peer buffers after `60s` idle). When negotiated via `keelscale.io/cap/udp-fec`, wraps shards in a DH-keyed directional HMAC-SHA256 envelope with `block_id` sliding anti-replay and two-packet far-jump resync protection.

## Anti-Leak Posture

The bound UDP port group is the sole permitted egress path for direct and `PeerRelay` traffic. When neither a direct path nor a confirmed relay path is trusted, `MagicSock` returns `Error::NoPath` rather than dialing the host network directly, keeping traffic safely on DERP.

## Verification

```sh
cargo test --locked -p keelscale_magicsock --lib -- --test-threads=1
```
