# ts_runtime

Core asynchronous actor runtime for Keelscale (Cargo package `keelscale_runtime`).

- Orchestrates `ControlRunner`, `PeerTracker`, `DirectManager`, `Multiderp`, `DataplaneActor`, `TunActor`, `MagicDnsActor`, `ForwarderActor`, and the namespace-isolated PeerAPI DoH listener (`:53880`).
- Supports Headscale `v0.29.6` streaming netmap deltas, bounded Tier-1 private DERP failover, cold-start passive WireGuard handshake probing, TUN/overlay split-DNS & encrypted RFC 8484 DoH upstreams, and fail-closed `ExitNode` / `NoSNAT` subnet forwarding.
