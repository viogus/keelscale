# ts_router

Overlay and underlay packet routers and flow caching for the Keelscale data plane (Cargo package `keelscale_router`).

- Provides zero-`HashMap` single-peer and multi-peer batch routing (`route_vec_into` / `route_into_vec`) backed by recycled scratch containers and inline 16-peer storage with zero steady-state heap allocations.
- Implements an intrusive fixed-capacity slab LRU `FlowCache` fenced by `Weak<dyn Filter>` pointer identity and policy generation numbers to eliminate ABA stale-ACL hits across concurrent TX/RX dataplane execution.
