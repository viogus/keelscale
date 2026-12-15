# ts_dataplane

Synchronous, non-blocking packet-processing data plane for Keelscale (Cargo package `keelscale_dataplane`).

- Bridges overlay TUN/netstack transports, WireGuard encryption (`ts_tunnel`), peer/route lookup (`ts_router`), inbound `ts_packetfilter` ACL enforcement, and UDP/DERP underlay transports in 128-packet coalesced batches.
- Captures cold-start passive WireGuard `HandshakeResponse` peers before underlay routing drops so `ts_runtime` (`probe_after_handshake_response`) can initiate direct discovery even without a reachable DERP relay.
