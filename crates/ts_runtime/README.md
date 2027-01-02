# ts_runtime

Core asynchronous actor runtime for Keelscale (Cargo package `keelscale_runtime`, `#![forbid(unsafe_code)]` except one scoped `AsyncFd` call for Linux tamper monitoring).

## Architecture

- **Actor Supervision**: Coordinates `ControlRunner`, `PeerTracker`, `DirectManager` (`src/direct.rs`, `src/direct/{loops,peer_sync,path_diag}.rs`), `Multiderp` (`src/multiderp.rs`), `DataplaneActor`, `TunActor` (`src/tun_actor.rs`, `src/tun_actor/intercept/`), `MagicDnsActor`, `ForwarderActor` (`WeakActorRef`-backed `SupervisedTasks`), and the namespace-isolated PeerAPI DoH listener (`:53880`, `src/peerapi_doh.rs`).
- **Multi-Queue `DirectDatapathBridge`**: Bridges `TunActor`, lock-split `DataPlane`, and `MagicSock` strictly via `Weak` pointers, driving Linux `IFF_MULTI_QUEUE` TUN (`KEEL_TUN_QUEUES`) and `SO_REUSEPORT` UDP (`KEEL_UDP_QUEUES`) pipelines with RAII cancellation-safe plaintext zeroization and zero-alloc TCP `SYN`/`SYN+ACK` MSS clamping.
- **TCP-443 DERP Rotation & Anti-Storm Recovery**: Routes WireGuard data and Disco frames to `MagicSock::peer_tcp443_derp_region` when TCP-TLS `:443` fallback rotates away from a stalled home DERP region (including total UDP blackholes without reflexive endpoints), drives starvation-free UDP recovery probing, honors DERP `FrameType::Restarting` staggered reconnect delays (`[100 ms, 60 s]`), applies `±20%` jitter to control retries, and periodically calls `ts_netstack_smoltcp::netcore::buf_pool::maybe_trim_idle` on idle.
- **Split-DNS, DoH & Exit Nodes**: Supports Headscale / `keel-control` streaming netmap deltas, quality/cost `--exit-node=auto` election, TUN/overlay split-DNS, RFC 8484 encrypted DoH upstreams, and `ts_split_route` live peer health updates (`src/route_updater.rs`).

## Verification

```sh
cargo test --locked -p keelscale_runtime --features tun,portmapper,ring-aead,network-monitor --lib
```
