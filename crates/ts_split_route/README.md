# ts_split_route

Clean-room pure-Rust Multi-Exit Split-Routing Engine for Keelscale (Cargo package `keelscale_split_route`, zero external dependencies beyond workspace crates, `#![forbid(unsafe_code)]`).

**Experimental / Off by Default**: Inactive unless `--route-policy <PATH>` is configured on `keel up` / `keel set`, incurring zero memory and zero hot-path overhead when disabled.

## Architecture

- **JSONC Policy & Bounded Expression Evaluator (`src/policy.rs`, `src/expr.rs`)**: Parses JSONC routing policies with `groups`, ordered `rules`, `default`, optional `ecs_client_prefix` / `cn_cidrs`, and inline `@assert` test cases. Enforces strict DoS bounds: `MAX_EXPR_DEPTH = 16`, `MAX_EXPR_NODES = 128`, linear-time two-pointer `glob_match`, `MAX_POLICY_RULES = 2048`, `MAX_POLICY_GROUPS = 256`, and `MAX_POLICY_ASSERTS = 512`. Every `@assert` is pre-evaluated before activation with atomic rollback on failure.
- **Exit-Node Groups & Fail-Closed Chains (`src/group.rs`)**: Supports `lowest-rtt` and `failover` exit-node groups with `>= 12 ms` anti-flap hysteresis and fail-closed `[exit, block]` chains (`SplitDecision::Block` drops packets without pinning rather than leaking onto default routes or `Direct`).
- **Sharded 5-Tuple Sticky Flow Slab (`src/flow_table.rs`)**: 16-shard zero-allocation sticky flow table (`8,192` slots total) pinning established TCP/UDP flows to their initial exit node across group switches and non-blocking reloads, while immediately evicting flows if a policy reload transitions their rule to `Block`.
- **O(1) Intrusive LRU Domain Cache & RFC 7871 Tunnel-ECS (`src/lib.rs`, `src/ecs.rs`, `src/cn_cidr.rs`)**: Injects RFC 7871 EDNS Client Subnet (Option 8) into tunnel DoH queries, validates QNAME/CNAME chains (capped at `MAX_DNS_ANSWER_IPS = 32` per response), classifies answers against a compact `ts_bart` CN CIDR LPM table, and caches IP-to-domain (`16,384` entries) and ECS (`4,096` entries) mappings in O(1) intrusive doubly-linked slabs with zero-alloc flow hostname evaluation and Unix `O_NOFOLLOW | O_NONBLOCK` / atomic `0600` persistence.

## Verification

```sh
cargo test --locked -p keelscale_split_route --lib
```
