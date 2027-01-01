//! Daemon-side multi-exit split-routing policy loading, atomic `@assert` reload,
//! dry-run simulation (`keel route test`), and live status reporting (`keel route status`).

use std::{
    collections::BTreeMap,
    io::Read as _,
    net::{IpAddr, Ipv4Addr},
    path::Path,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use ts_split_route::{
    ExitHealthView, GroupMember, PeerHealthSnapshot, SplitDecision, SplitPolicy, SplitRouteRuntime,
};

use super::DaemonCtx;
use crate::ipc::{
    RoutePolicyUpdate, RouteStatusGroupPayload, RouteStatusPayload, RouteStatusPeerPayload,
    RouteTestParams, RouteTestPayload,
};

/// Hard size cap (`1 MiB`) on route-policy JSONC files to prevent OOM on accidental huge files.
pub(crate) const MAX_ROUTE_POLICY_BYTES: u64 = 1024 * 1024;

/// Active route policy state held by `DaemonCtx`.
pub(super) struct ActiveRoutePolicy {
    pub(super) path: String,
    pub(super) runtime: Arc<SplitRouteRuntime>,
    pub(super) policy: Arc<SplitPolicy>,
}

/// Validated route-policy mutation prepared before touching live state or `state.json`.
pub(super) enum PreparedRoutePolicy {
    Keep,
    Clear,
    Load {
        path: String,
        policy: SplitPolicy,
    },
}

struct SnapshotExitHealth(BTreeMap<String, PeerHealthSnapshot>);

impl ExitHealthView for SnapshotExitHealth {
    fn is_up(&self, name: &str) -> bool {
        self.0.get(name).is_some_and(|e| e.up)
    }

    fn rtt_ms(&self, name: &str) -> Option<u32> {
        self.0.get(name).and_then(|e| e.rtt_ms)
    }
}

struct EmptyExitHealth;

impl ExitHealthView for EmptyExitHealth {
    fn is_up(&self, _name: &str) -> bool {
        false
    }

    fn rtt_ms(&self, _name: &str) -> Option<u32> {
        None
    }
}

/// Read a route-policy file with an explicit `<= 1 MiB` size cap (checked via metadata AND a
/// bounded `Read::take` guard to prevent TOCTOU or unbounded reads on special files).
pub(crate) fn read_policy_file_bounded(path: &Path) -> Result<String, String> {
    let meta = std::fs::metadata(path)
        .map_err(|e| format!("read route policy '{}': {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "route policy '{}' is not a regular file",
            path.display()
        ));
    }
    if meta.len() > MAX_ROUTE_POLICY_BYTES {
        return Err(format!(
            "route policy '{}' exceeds maximum allowed size of {} bytes (got {} bytes)",
            path.display(),
            MAX_ROUTE_POLICY_BYTES,
            meta.len()
        ));
    }

    let file = std::fs::File::open(path)
        .map_err(|e| format!("open route policy '{}': {e}", path.display()))?;
    let mut buf = Vec::with_capacity(meta.len().min(MAX_ROUTE_POLICY_BYTES) as usize);
    file.take(MAX_ROUTE_POLICY_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read route policy '{}': {e}", path.display()))?;
    if buf.len() as u64 > MAX_ROUTE_POLICY_BYTES {
        return Err(format!(
            "route policy '{}' exceeds maximum allowed size of {} bytes",
            path.display(),
            MAX_ROUTE_POLICY_BYTES
        ));
    }
    String::from_utf8(buf)
        .map_err(|e| format!("route policy '{}' is not valid UTF-8: {e}", path.display()))
}

/// Read, parse, and validate JSONC syntax + group references for a route policy file.
pub(crate) fn load_and_parse_policy(path: &Path) -> Result<SplitPolicy, String> {
    let raw = read_policy_file_bounded(path)?;
    SplitPolicy::from_jsonc(&raw)
        .map_err(|e| format!("invalid route policy '{}': {e}", path.display()))
}

/// Pre-flight validate a `--route-policy` update (bounded read + JSONC + group refs + inline
/// `@assert` verification against live peer health) without mutating any active state.
pub(super) fn prepare_route_policy_update(
    ctx: &DaemonCtx,
    update: &RoutePolicyUpdate,
) -> Result<PreparedRoutePolicy, String> {
    match update {
        RoutePolicyUpdate::Keep => Ok(PreparedRoutePolicy::Keep),
        RoutePolicyUpdate::Clear => Ok(PreparedRoutePolicy::Clear),
        RoutePolicyUpdate::Set(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Ok(PreparedRoutePolicy::Clear);
            }
            let path = Path::new(trimmed);
            let policy = load_and_parse_policy(path)?;

            let health_snap = {
                let guard = ctx
                    .split_route
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard
                    .as_ref()
                    .map(|active| SnapshotExitHealth(active.runtime.status_snapshot().peers))
            };
            let verify_res = match &health_snap {
                Some(h) => policy.verify_asserts(h),
                None => policy.verify_asserts(&EmptyExitHealth),
            };
            verify_res.map_err(|e| {
                format!(
                    "route policy '{}' failed pre-flight verification: {e}",
                    path.display()
                )
            })?;

            Ok(PreparedRoutePolicy::Load {
                path: trimmed.to_string(),
                policy,
            })
        }
    }
}

/// Atomically activate or clear the prepared route policy in `DaemonCtx` and on the live `Device`
/// (if running). Existing sticky flows stay pinned across hot-reload.
pub(super) async fn apply_prepared_route_policy(
    ctx: &DaemonCtx,
    prepared: PreparedRoutePolicy,
) -> Result<(), String> {
    match prepared {
        PreparedRoutePolicy::Keep => Ok(()),
        PreparedRoutePolicy::Clear => {
            {
                let guard = ctx.device.read().await;
                if let Some(ref running) = *guard {
                    running
                        .device
                        .set_split_route(None)
                        .await
                        .map_err(|e| format!("clear live split-route policy: {e}"))?;
                }
            }
            let mut slot = ctx
                .split_route
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *slot = None;
            Ok(())
        }
        PreparedRoutePolicy::Load { path, policy } => {
            let policy_arc = Arc::new(policy.clone());
            let runtime_to_attach = {
                let mut slot = ctx
                    .split_route
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(ref mut active) = *slot {
                    // Atomic hot-reload in place: verifies @assert against live peer health under
                    // the runtime lock and bumps policy_generation while keeping sticky flows.
                    active.runtime.reload_policy(policy).map_err(|e| {
                        format!("route policy '{path}' failed atomic @assert reload: {e}")
                    })?;
                    active.path = path;
                    active.policy = policy_arc;
                    None
                } else {
                    let rt = Arc::new(SplitRouteRuntime::new(policy));
                    *slot = Some(ActiveRoutePolicy {
                        path,
                        runtime: Arc::clone(&rt),
                        policy: policy_arc,
                    });
                    Some(rt)
                }
            };

            if let Some(rt) = runtime_to_attach {
                let guard = ctx.device.read().await;
                if let Some(ref running) = *guard
                    && let Err(e) = running.device.set_split_route(Some(rt)).await
                {
                    let mut slot = ctx
                        .split_route
                        .write()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    *slot = None;
                    return Err(format!("attach split-route runtime to live device: {e}"));
                }
            }
            Ok(())
        }
    }
}

/// Load a persisted route policy at daemon boot (best-effort: logs a warning and leaves policy
/// inactive if the file was deleted or became invalid on disk).
pub(super) fn load_persisted_route_policy_on_boot(path_str: &str) -> Option<ActiveRoutePolicy> {
    let trimmed = path_str.trim();
    if trimmed.is_empty() {
        return None;
    }
    let path = Path::new(trimmed);
    let policy = match load_and_parse_policy(path) {
        Ok(p) => p,
        Err(err) => {
            tracing::warn!(path = %trimmed, error = %err, "failed to load persisted route policy on boot");
            return None;
        }
    };
    if let Err(err) = policy.verify_asserts(&EmptyExitHealth) {
        tracing::warn!(path = %trimmed, error = %err, "persisted route policy failed @assert check on boot");
        return None;
    }
    let policy_arc = Arc::new(policy.clone());
    let runtime = Arc::new(SplitRouteRuntime::new(policy));
    Some(ActiveRoutePolicy {
        path: trimmed.to_string(),
        runtime,
        policy: policy_arc,
    })
}

/// Return the currently active `Arc<SplitRouteRuntime>` (if any) for attaching to a freshly
/// started/rebuilt `Device`.
pub(super) fn current_split_route_runtime(ctx: &DaemonCtx) -> Option<Arc<SplitRouteRuntime>> {
    let guard = ctx
        .split_route
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.as_ref().map(|a| Arc::clone(&a.runtime))
}

struct ParsedTestInputs {
    dst: IpAddr,
    device: IpAddr,
    port: u16,
    proto: u8,
    hour: u8,
}

fn parse_test_inputs(params: &RouteTestParams) -> Result<ParsedTestInputs, String> {
    let dst = match params.dst.as_deref() {
        Some(raw) => raw
            .trim()
            .parse::<IpAddr>()
            .map_err(|e| format!("invalid --dst IP '{raw}': {e}"))?,
        None => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
    };
    let device = match params.device.as_deref() {
        Some(raw) => raw
            .trim()
            .parse::<IpAddr>()
            .map_err(|e| format!("invalid --device IP '{raw}': {e}"))?,
        None => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
    };
    let port = params.port.unwrap_or(443);
    let proto = match params.proto.as_deref().map(|s| s.trim().to_ascii_lowercase()) {
        None => 6,
        Some(ref s) if s == "tcp" || s == "6" => 6,
        Some(ref s) if s == "udp" || s == "17" => 17,
        Some(other) => {
            return Err(format!(
                "invalid --proto '{other}': expected tcp or udp"
            ));
        }
    };
    let hour = match params.hour {
        Some(h) if h <= 23 => h,
        Some(h) => return Err(format!("invalid --hour {h}: expected 0..=23")),
        None => {
            let secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            ((secs / 3600) % 24) as u8
        }
    };
    Ok(ParsedTestInputs {
        dst,
        device,
        port,
        proto,
        hour,
    })
}

fn format_simulation_payload(
    policy: &SplitPolicy,
    peers: &BTreeMap<String, PeerHealthSnapshot>,
    sim: ts_split_route::SimulationResult,
    policy_source: String,
) -> RouteTestPayload {
    let matched_rule_name = sim
        .outcome
        .rule_index
        .and_then(|idx| policy.rules().get(idx))
        .and_then(|r| r.name.clone());

    let (decision, resolved_exit) = match sim.decision {
        SplitDecision::Direct => ("direct".to_string(), None),
        SplitDecision::Block => ("block".to_string(), None),
        SplitDecision::DefaultRoute => ("default-route".to_string(), None),
        SplitDecision::Exit(pid) => {
            let name = peers
                .iter()
                .find(|(_, snap)| snap.peer_id == pid)
                .map(|(name, _)| name.clone())
                .unwrap_or_else(|| format!("peer:{}", pid.0));
            ("exit".to_string(), Some(name))
        }
    };

    RouteTestPayload {
        matched_rule_index: sim.outcome.rule_index,
        matched_rule_name,
        action: sim.outcome.action.to_string(),
        decision,
        resolved_exit,
        reason: sim.outcome.reason.to_string(),
        is_cn: sim.is_cn,
        policy_source,
    }
}

/// Offline standalone dry-run (`keel route test --policy <PATH>`) requiring no running daemon.
pub(crate) fn simulate_policy_offline(
    path: &Path,
    params: &RouteTestParams,
) -> Result<RouteTestPayload, String> {
    let policy = load_and_parse_policy(path)?;
    let parsed = parse_test_inputs(params)?;
    let rt = SplitRouteRuntime::new(policy.clone());
    let sim = rt.simulate(
        params.host.as_deref(),
        parsed.device,
        parsed.dst,
        parsed.port,
        parsed.proto,
        parsed.hour,
        params.cn,
    );
    Ok(format_simulation_payload(
        &policy,
        &BTreeMap::new(),
        sim,
        path.display().to_string(),
    ))
}

/// IPC handler for `IpcRequest::RouteTest`.
pub(super) fn handle_route_test(
    ctx: &DaemonCtx,
    params: &RouteTestParams,
) -> Result<RouteTestPayload, String> {
    let parsed = parse_test_inputs(params)?;
    let (runtime, policy, path) = {
        let guard = ctx
            .split_route
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(ref active) = *guard else {
            return Err(
                "no active route policy configured (run `keel set --route-policy <PATH>` or pass `--policy <PATH>` for offline dry-run)"
                    .to_string(),
            );
        };
        (
            Arc::clone(&active.runtime),
            Arc::clone(&active.policy),
            active.path.clone(),
        )
    };

    let sim = runtime.simulate(
        params.host.as_deref(),
        parsed.device,
        parsed.dst,
        parsed.port,
        parsed.proto,
        parsed.hour,
        params.cn,
    );
    let snap = runtime.status_snapshot();
    Ok(format_simulation_payload(&policy, &snap.peers, sim, path))
}

/// IPC handler for `IpcRequest::RouteStatus`.
pub(super) fn handle_route_status(ctx: &DaemonCtx) -> RouteStatusPayload {
    let active = {
        let guard = ctx
            .split_route
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.as_ref().map(|a| {
            (
                a.path.clone(),
                Arc::clone(&a.runtime),
                Arc::clone(&a.policy),
            )
        })
    };

    let Some((policy_path, runtime, policy)) = active else {
        return RouteStatusPayload {
            active: false,
            policy_path: None,
            policy_generation: 0,
            rule_count: 0,
            group_count: 0,
            active_flows: 0,
            max_flows: 0,
            fail_closed_drops_total: ts_split_route::split_route_fail_closed_drops_total(),
            domain_cache_entries: 0,
            ecs_cache_entries: 0,
            groups: Vec::new(),
            peers: Vec::new(),
        };
    };

    let snap = runtime.status_snapshot();
    let ecs_cache_entries = runtime.ecs_cache_len();

    let groups = policy
        .groups()
        .iter()
        .map(|(name, cfg)| {
            let winner = snap.group_selections.get(name).cloned().flatten();
            let winner_rtt_ms = winner
                .as_deref()
                .and_then(|w| snap.peers.get(w))
                .and_then(|p| p.rtt_ms);
            let members = cfg
                .members
                .iter()
                .map(|m| match m {
                    GroupMember::Exit(e) => e.clone(),
                    GroupMember::Block => "block".to_string(),
                    GroupMember::Direct => "direct".to_string(),
                })
                .collect();
            let fail_closed = cfg.members.iter().any(|m| matches!(m, GroupMember::Block));
            RouteStatusGroupPayload {
                name: name.clone(),
                winner,
                winner_rtt_ms,
                members,
                fail_closed,
            }
        })
        .collect();

    let peers = snap
        .peers
        .into_iter()
        .map(|(name, p)| RouteStatusPeerPayload {
            name,
            peer_id: p.peer_id.0,
            up: p.up,
            rtt_ms: p.rtt_ms,
        })
        .collect();

    RouteStatusPayload {
        active: true,
        policy_path: Some(policy_path),
        policy_generation: snap.policy_generation,
        rule_count: snap.rule_count,
        group_count: snap.group_count,
        active_flows: snap.active_flows,
        max_flows: snap.max_flows,
        fail_closed_drops_total: snap.fail_closed_drops_total,
        domain_cache_entries: snap.domain_cache_entries,
        ecs_cache_entries,
        groups,
        peers,
    }
}
