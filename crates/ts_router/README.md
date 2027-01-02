# ts_router

Overlay and underlay packet routing tables for Keelscale (Cargo package `keelscale_router`, `#![forbid(unsafe_code)]`).

## Architecture

- **Zero-`HashMap` Overlay Outbound Routing (`src/overlay/outbound.rs`)**: Fast-paths single-peer configurations and routes multi-peer overlay packets into recycled scratch vectors (`route_vec_into` / `route_into_vec`) via `ts_bart` LPM tries with zero steady-state heap allocations.
- **Optional Split-Routing Hook**: Holds an optional `Arc<ts_split_route::SplitRouteRuntime>` (zero overhead when disabled). Only applies to default routes (`prefix_len == 0`) — never hijacks loopback, drop, mesh `/32`, or explicit subnet routes — and fails closed (`Drop`) when `parse_flow_key` returns `None` or a rule evaluates to `SplitDecision::Block`.
- **Underlay Routing (`src/underlay/`)**: Routes encrypted WireGuard datagrams to `MagicSock` direct/relay legs or `Multiderp` fallback regions.

## Verification

```sh
cargo test --locked -p keelscale_router --lib
```
