# ts_runtime

Core asynchronous actor runtime for Keelscale (`#![forbid(unsafe_code)]` except one explicitly scoped `AsyncFd` call on Linux tamper monitoring; Cargo package `keelscale_runtime`).

- Orchestrates `ControlRunner`, `PeerTracker`, `DirectManager`, `Multiderp`, `DataplaneActor`, `TunActor`, `MagicDnsActor`, `ForwarderActor` (with `WeakActorRef`-backed `SupervisedTasks` fail-closed multi-shard supervision), and the namespace-isolated PeerAPI DoH listener (`:53880`).
- Bridges `TunActor`, lock-split `DataPlane`, and `MagicSock` exclusively through `Weak` pointers (`DirectDatapathBridge`), driving Linux `IFF_MULTI_QUEUE` TUN (`KEEL_TUN_QUEUES`) and `SO_REUSEPORT` UDP (`KEEL_UDP_QUEUES`) 3-stage TX (`up_pump_queue -> tx_lane_worker -> udp_tx_worker`) and flow-hashed RX (`down_dispatcher -> down_queue_worker`) pipelines with RAII cancellation-safe plaintext zeroization (`LaneWorkerGuard`, `PlaintextVecGuard`, `DownDispatcherGuard`, `ZeroizingIter`) and shared `100.100.100.100:53` `SharedDnsTcpService` recovery.
- Supports TS2021 / Headscale streaming netmap deltas, Geneve `PeerRelay` allocation & quality/cost path racing (`--exit-node=auto`), bounded Tier-1 private DERP failover, cold-start passive WireGuard handshake probing, TUN/overlay split-DNS & encrypted RFC 8484 DoH upstreams, and fail-closed `ExitNode` / `NoSNAT` subnet forwarding.
