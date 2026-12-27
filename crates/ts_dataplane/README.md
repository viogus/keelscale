# ts_dataplane

Synchronous Sans-I/O and asynchronous lock-split full-duplex packet-processing data plane for Keelscale (Cargo package `keelscale_dataplane`).

- Bridges overlay TUN/netstack transports, WireGuard encryption (`ts_tunnel`), zero-`HashMap` peer/route lookup and `Weak<dyn Filter>` generation-fenced slab `FlowCache` (`ts_router`), inbound `ts_packetfilter` ACL enforcement, and UDP/DERP underlay transports in 128-packet coalesced batches with zero steady-state heap allocations.
- Splits asynchronous `async_tokio::DataPlane` outbound (`tx_lock`) and inbound (`rx_lock`) critical sections with atomic `timer_cache_gen` timer-tag caching and exposes inline zero-hop batch processors (`process_outbound_inline` / `process_inbound_inline`) for multi-queue TUN/UDP worker lanes.
- Captures cold-start passive WireGuard `HandshakeResponse` peers before underlay routing drops so `ts_runtime` (`probe_after_handshake_response`) can initiate direct discovery even without a reachable DERP relay.
