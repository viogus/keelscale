//! Thread-safe in-memory TS2021 control-plane state, zero-reauth static + `bootstrap_keys`
//! registration, `SIGHUP` manifest reconciliation, HA router `PrimaryRoutes` failover, and
//! per-recipient `WireMapResponse` synthesis.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    net::IpAddr,
    path::PathBuf,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};

use chrono::Utc;
use ring::rand::SystemRandom;
use tokio::sync::{Notify, mpsc, watch};
use ts_keys::{MachinePublicKey, NodePublicKey};

use super::{
    manifest::ValidatedManifest,
    persist::{
        PersistedControlState, format_sha256_hex, load_persisted_state, save_persisted_state,
    },
    policy::CompiledTailnetPolicy,
    state_helpers::{
        FastMapOutcome, FastRegisterOutcome, InnerState, MAX_REGISTER_AUTH_KEY_BYTES, NodeRecord,
        allocate_dynamic_ipv4, allocate_next_node_id, allocate_dynamic_ipv6,
        apply_hostinfo_to_record, assert_invariants_inner, bootstrap_key_allows_node_key,
        bootstrap_principal_matches_record, build_map_response_checked_inner,
        build_map_stream_update_inner, build_persisted_state, build_persisted_state_with_override,
        bump_revision, bump_revision_for_node, check_dyn_active_quotas,
        check_dyn_active_quotas_excluding_stale, check_or_select_bk_retained_eviction,
        clear_ha_probe_state, commit_cand_onto_live, commit_map_fields_onto_live,
        disco_key_cofactor_conflicts, evict_stream_signal, filter_advertised_routes_for_record,
        handle_node_online_transition, has_active_authorized_machine_for_tier_inner,
        has_active_authorized_machine_inner, match_bootstrap_key_digest,
        node_key_cofactor_conflicts, reap_and_sync_unstreamed_ephemerals,
        recompute_and_bump_isolated, recompute_derived, record_ha_pong_inner,
        remaining_dyn_route_budget, remaining_dyn_route_budget_excl2, resolve_wire_user,
        restore_persisted_dynamic_nodes, select_expired_dyn_eviction, sha256_auth_secret,
        tick_ha_probes_inner, try_apply_map_update_fast, try_open_map_session_fast,
        try_register_existing_fast, unique_node_name, update_record_from_map_req,
        validate_bootstrap_key_usable, validate_static_tofu_bootstrap, verify_machine_key,
    },
    wire::{
        WireHostInfo, WireMapRequest, WireMapResponse, WireRegisterRequest, WireRegisterResponse,
    },
};

pub(super) const DEFAULT_NODE_CAP: u16 = 109;
pub(super) const MAX_DYNAMIC_NODES: usize = 4096;
const MAX_PENDING_HA_PROBES: usize = 512;
const MAX_QUEUED_HA_PINGS_PER_STREAM: usize = 8;
/// Max concurrent active `/machine/map` (`Stream: true`) sessions per node (oldest evicted).
pub const MAX_MAP_STREAMS_PER_NODE: usize = 2;
/// Hard ceiling on in-flight `/machine/map` (`Stream: true`) guards per node before async drop.
const HARD_MAX_INFLIGHT_STREAMS_PER_NODE: usize = 6;

pub(crate) const REG_ERR_PERSIST_FAILED: &str = "control plane state persistence failed";
pub(crate) const REG_ERR_WORKER_FAILED: &str = "control plane register worker failed";
pub(crate) const REG_ERR_RATE_LIMITED: &str = "per-machine register rate limit exceeded";
pub(crate) const REG_ERR_DURABLE_RATE_LIMITED: &str =
    "per-machine durable register rate limit exceeded";

pub(crate) fn classify_register_error(err: &str) -> crate::metrics::RpcResult {
    match err {
        REG_ERR_PERSIST_FAILED | REG_ERR_WORKER_FAILED => crate::metrics::RpcResult::Error,
        REG_ERR_RATE_LIMITED | REG_ERR_DURABLE_RATE_LIMITED => {
            crate::metrics::RpcResult::RateLimited
        }
        _ => crate::metrics::RpcResult::Rejected,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreflightAuth {
    Static,
    Dynamic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MapReject {
    Unauthorized,
    BadRequest,
    TooManyStreams,
    RateLimited,
    PersistFailed,
}

/// Allocation-free point-in-time aggregate telemetry snapshot of [`ControlState`] containing only
/// low-cardinality counts and monotonic revisions (never hostnames, user logins, IPs, or keys).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ControlStateMetricsSnapshot {
    pub nodes_static: usize,
    pub nodes_dynamic: usize,
    pub nodes_ephemeral: usize,
    pub nodes_expired: usize,
    pub nodes_online: usize,
    pub map_streams_active: usize,
    pub netmap_revision: u64,
    pub policy_revision: u64,
    pub ha_primary_routes: usize,
    pub ha_unhealthy_routers: usize,
    pub ha_pending_probes: usize,
    pub state_persistence_healthy: bool,
    pub authorized_keys_sync_healthy: bool,
}

pub struct ControlState {
    /// Fair async queue serializing Tokio writers before `spawn_blocking` `fsync`.
    pub(super) async_write_lock: tokio::sync::Mutex<()>,
    /// Serializes mutators so persistence never races while `inner` stays unlocked on `fsync`.
    write_lock: Mutex<()>,
    inner: Mutex<InnerState>,
    pub(super) rev_tx: watch::Sender<u64>,
    pub(super) auth_keys_notify: Notify,
    external_base_url: Option<String>,
    pub(super) state_path: Option<PathBuf>,
    persist_healthy: AtomicBool,
    auth_keys_healthy: AtomicBool,
    pub(super) reload_in_flight: AtomicBool,
    pub(super) durable_persists_in_flight: std::sync::atomic::AtomicUsize,
    pub(super) pending_reloads: std::sync::atomic::AtomicUsize,
    pub(super) reload_done: Notify,
    rng: SystemRandom,
}

/// Per-stream revision and peer-visibility cursor enabling incremental `PeersChanged` /
/// `PeersRemoved` delta streaming when `policy_rev` is unchanged.
#[derive(Debug, Clone, Default)]
pub struct MapStreamCursor {
    pub(crate) sent_initial: bool,
    pub(crate) last_observed_rev: u64,
    pub(crate) last_policy_rev: u64,
    pub(crate) prev_peers: BTreeSet<i64>,
}

impl MapStreamCursor {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn last_observed_rev(&self) -> u64 {
        self.last_observed_rev
    }

    pub fn visible_peers(&self) -> &BTreeSet<i64> {
        &self.prev_peers
    }

    /// Rewind `last_observed_rev` without cloning `prev_peers` (used by `benches/ci_gate.rs` to
    /// measure steady-state delta synthesis deterministically).
    #[doc(hidden)]
    pub fn rewind_observed_rev_for_bench(&mut self, rev: u64) {
        self.last_observed_rev = rev;
    }
}

/// RAII guard for an active `/machine/map` (`Stream: true`) session; decrements `active_streams`
/// and broadcasts `Online: false` (or purges ephemeral nodes) when dropped.
pub struct MapSessionGuard {
    state: Arc<ControlState>,
    node_id: i64,
    node_key: NodePublicKey,
    client_machine_key: MachinePublicKey,
    stream_id: u64,
    cancel_rx: watch::Receiver<bool>,
    dropped_flag: Arc<AtomicBool>,
}

impl MapSessionGuard {
    pub fn node_id(&self) -> i64 {
        self.node_id
    }
    pub fn node_key(&self) -> NodePublicKey {
        self.node_key
    }
    pub fn client_machine_key(&self) -> MachinePublicKey {
        self.client_machine_key
    }
    pub fn cancelled_rx(&self) -> watch::Receiver<bool> {
        self.cancel_rx.clone()
    }
    pub fn dropped_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.dropped_flag)
    }
}

impl Drop for MapSessionGuard {
    fn drop(&mut self) {
        self.dropped_flag.store(true, Ordering::Release);
        self.state
            .close_map_session(self.node_id, self.node_key, self.stream_id);
    }
}

impl ControlState {
    pub fn new(
        manifest: ValidatedManifest,
        external_base_url: Option<String>,
    ) -> Result<Arc<Self>, String> {
        Self::new_with_state_file(manifest, external_base_url, None)
    }
    pub fn new_with_state_file(
        manifest: ValidatedManifest,
        external_base_url: Option<String>,
        state_path: Option<PathBuf>,
    ) -> Result<Arc<Self>, String> {
        let loaded_state = match state_path.as_deref() {
            Some(path) => load_persisted_state(path)?,
            None => None,
        };
        Self::build_from_loaded_state(manifest, external_base_url, state_path, loaded_state)
    }

    /// Construct a `ControlState` reconciling an in-memory [`PersistedControlState`] against
    /// `manifest` without touching disk (used by startup loading and fuzz targets).
    pub fn new_with_loaded_state(
        manifest: ValidatedManifest,
        external_base_url: Option<String>,
        loaded_state: Option<PersistedControlState>,
    ) -> Result<Arc<Self>, String> {
        Self::build_from_loaded_state(manifest, external_base_url, None, loaded_state)
    }
    fn build_from_loaded_state(
        manifest: ValidatedManifest,
        external_base_url: Option<String>,
        state_path: Option<PathBuf>,
        loaded_state: Option<PersistedControlState>,
    ) -> Result<Arc<Self>, String> {
        let now = Utc::now();
        let mut manifest_arc = Arc::new(manifest);
        let mut nodes = BTreeMap::new();
        let mut key_to_id = HashMap::new();
        let mut used_v4 = HashSet::new();
        let mut used_v6 = HashSet::new();
        let mut used_names = HashSet::new();

        if state_path.is_none()
            && manifest_arc
                .nodes
                .iter()
                .any(|sn| sn.machine_key.is_none() && sn.allow_tofu)
        {
            tracing::warn!(
                "manifest contains static node(s) without pinned machine_key while --state-file is disabled; TOFU machine bindings will not persist across restarts"
            );
        }

        for sn in &manifest_arc.nodes {
            let restored_bound_mk = sn.machine_key.or_else(|| {
                loaded_state
                    .as_ref()
                    .and_then(|ps| ps.static_machine_bindings.get(&sn.node_key).copied())
                    .filter(|mk| ts_keys::is_contributory_x25519_public(&mk.to_bytes()))
            });
            let rec = NodeRecord {
                id: sn.id,
                is_static: true,
                allow_tofu: sn.allow_tofu,
                ephemeral: false,
                bootstrap_key_digest: None,
                name: sn.name.clone(),
                user_id: sn.user_id,
                node_key: sn.node_key,
                pinned_machine_key: sn.machine_key,
                bound_machine_key: restored_bound_mk,
                disco_key: None,
                ipv4: sn.ipv4,
                ipv6: sn.ipv6,
                tags: sn.tags.clone(),
                static_approved_routes: sn.approved_routes.clone(),
                advertised_routes: Vec::new(),
                has_reported_hostinfo: false,
                hostinfo: WireHostInfo::default(),
                endpoints: Vec::new(),
                home_derp: None,
                cap: DEFAULT_NODE_CAP,
                created: now,
                last_seen: None,
                active_stream_ids: BTreeSet::new(),
                persist_in_flight: false,
                expired: false,
                node_rev: 1,
            };
            used_v4.insert(rec.ipv4);
            if let Some(v6) = rec.ipv6 {
                used_v6.insert(v6);
            }
            used_names.insert(rec.name.clone());
            key_to_id.insert(rec.node_key, rec.id);
            nodes.insert(rec.id, rec);
        }

        if let Some(ref ps) = loaded_state {
            restore_persisted_dynamic_nodes(
                ps,
                &manifest_arc,
                &mut nodes,
                &mut key_to_id,
                &mut used_v4,
                &mut used_v6,
                &mut used_names,
                MAX_DYNAMIC_NODES,
                DEFAULT_NODE_CAP,
            );
            let mut updated = (*manifest_arc).clone();
            if updated.raw.remap_route_approvals_by_owner(&key_to_id) {
                manifest_arc = Arc::new(updated);
            }
        }

        let mut inner = InnerState {
            manifest: manifest_arc,
            nodes,
            key_to_id,
            compiled_policy: CompiledTailnetPolicy::default(),
            primary_owners: BTreeMap::new(),
            unhealthy_routers: HashSet::new(),
            pending_ha_probes: HashMap::new(),
            last_ha_probe_sent: HashMap::new(),
            ha_probe_cursor: 0,
            stream_ping_senders: BTreeMap::new(),
            stream_cancels: BTreeMap::new(),
            map_update_buckets: HashMap::new(),
            durable_map_persist_bucket: None,
            machine_durable_persist_buckets: HashMap::new(),
            durable_bk_buckets: HashMap::new(),
            register_machine_buckets: HashMap::new(),
            register_bk_buckets: HashMap::new(),
            recent_single_node_revs: [(0, 0); 32],
            consumed_bootstrap_digests: loaded_state
                .as_ref()
                .map(|ps| ps.consumed_bootstrap_digests.clone())
                .unwrap_or_default(),
            next_stream_id: 1,
            policy_dirty: false,
            policy_rev: 1,
            revision: 1,
        };
        recompute_derived(&mut inner)?;
        inner.policy_dirty = false;

        if let (Some(path), Some(old_ps)) = (state_path.as_deref(), loaded_state.as_ref()) {
            let reconciled = build_persisted_state(&inner);
            if &reconciled != old_ps {
                save_persisted_state(path, &reconciled)?;
            }
        }

        let (rev_tx, _) = watch::channel(inner.revision);
        Ok(Arc::new(Self {
            async_write_lock: tokio::sync::Mutex::new(()),
            write_lock: Mutex::new(()),
            inner: Mutex::new(inner),
            rev_tx,
            auth_keys_notify: Notify::new(),
            external_base_url,
            state_path,
            persist_healthy: AtomicBool::new(true),
            auth_keys_healthy: AtomicBool::new(true),
            reload_in_flight: AtomicBool::new(false),
            durable_persists_in_flight: std::sync::atomic::AtomicUsize::new(0),
            pending_reloads: std::sync::atomic::AtomicUsize::new(0),
            reload_done: Notify::new(),
            rng: SystemRandom::new(),
        }))
    }

    /// Whether the most recent `control-state.json` write succeeded (always `true` when
    /// `--state-file none` is configured). Exposed via `/health`.
    pub fn is_persist_healthy(&self) -> bool {
        self.persist_healthy.load(Ordering::Acquire)
    }

    /// Whether the most recent `--authorized-keys-out` sync succeeded (always `true` when
    /// `--authorized-keys-out` is not configured). Exposed via `/health`.
    pub fn is_auth_keys_healthy(&self) -> bool {
        self.auth_keys_healthy.load(Ordering::Acquire)
    }
    pub(crate) fn set_auth_keys_healthy(&self, healthy: bool) {
        self.auth_keys_healthy.store(healthy, Ordering::Release);
    }

    pub(super) fn lock_write(&self) -> MutexGuard<'_, ()> {
        self.write_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Write a candidate `PersistedControlState` to disk while the caller holds `write_lock` (and
    /// NOT `inner`), flipping `persist_healthy` to `true` on success or `false` on error.
    pub(super) fn persist_candidate_state(
        &self,
        doc: &PersistedControlState,
    ) -> Result<(), String> {
        let Some(path) = self.state_path.as_deref() else {
            return Ok(());
        };
        match save_persisted_state(path, doc) {
            Ok(()) => {
                self.persist_healthy.store(true, Ordering::Release);
                Ok(())
            }
            Err(err) => {
                self.persist_healthy.store(false, Ordering::Release);
                tracing::error!(
                    path = %path.display(),
                    error = %err,
                    "failed to persist control-plane dynamic node state"
                );
                Err(err)
            }
        }
    }

    /// Persist a candidate snapshot with `inner` unlocked while holding `write_lock`, automatically
    /// clearing `persist_in_flight` and purging any disconnected `ephemeral` record on rollback.
    fn persist_override_with_rollback<'a>(
        &'a self,
        mut guard: MutexGuard<'a, InnerState>,
        existing_id: Option<i64>,
        cand: Option<&NodeRecord>,
        delete_id: Option<i64>,
        consumed_digest: Option<&str>,
    ) -> Result<MutexGuard<'a, InnerState>, String> {
        // Record the consumed digest before releasing the lock so concurrent/re-entrant
        // registration paths cannot observe the pre-consumption state during the fsync window.
        // Roll back this insertion if persistence fails.
        let mut newly_inserted_digest = None;
        if let Some(digest) = consumed_digest {
            let digest = digest.to_string();
            if guard.consumed_bootstrap_digests.insert(digest.clone()) {
                newly_inserted_digest = Some(digest);
            }
        }
        let mut snap = build_persisted_state_with_override(&guard, cand, delete_id);
        if let Some(digest) = consumed_digest {
            snap.consumed_bootstrap_digests.insert(digest.to_string());
        }
        if let Some(id) = existing_id
            && let Some(r) = guard.nodes.get_mut(&id)
        {
            r.persist_in_flight = true;
        }
        struct DurablePersistGuard<'a>(&'a std::sync::atomic::AtomicUsize);
        impl Drop for DurablePersistGuard<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::AcqRel);
            }
        }
        self.durable_persists_in_flight
            .fetch_add(1, Ordering::AcqRel);
        let _persist_inflight = DurablePersistGuard(&self.durable_persists_in_flight);
        drop(guard);
        if let Err(err) = self.persist_candidate_state(&snap) {
            let mut notify_auth_keys = false;
            if let Some(id) = existing_id {
                let mut rb = self.lock_inner();
                if let Some(digest) = newly_inserted_digest.as_deref() {
                    rb.consumed_bootstrap_digests.remove(digest);
                }
                let mut purge_key = None;
                if let Some(r) = rb.nodes.get_mut(&id) {
                    r.persist_in_flight = false;
                    if r.ephemeral && !r.is_static && r.active_stream_ids.is_empty() {
                        purge_key = Some(r.node_key);
                    }
                }
                if let Some(nk) = purge_key {
                    rb.key_to_id.remove(&nk);
                    rb.nodes.remove(&id);
                    clear_ha_probe_state(&mut rb, id, true);
                    drop(recompute_derived(&mut rb));
                    bump_revision(&mut rb, &self.rev_tx);
                    notify_auth_keys = true;
                }
            } else {
                let mut rb = self.lock_inner();
                if let Some(digest) = newly_inserted_digest.as_deref() {
                    rb.consumed_bootstrap_digests.remove(digest);
                }
            }
            if notify_auth_keys {
                self.auth_keys_notify.notify_one();
            }
            return Err(err);
        }
        let guard = self.lock_inner();
        Ok(guard)
    }
    fn best_effort_restore_persisted_state(&self, guard: MutexGuard<'_, InnerState>) {
        if self.state_path.is_none() {
            return;
        }
        let snap = build_persisted_state(&guard);
        drop(guard);
        drop(self.persist_candidate_state(&snap));
    }

    pub(crate) fn lock_inner(&self) -> MutexGuard<'_, InnerState> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn manifest(&self) -> Arc<ValidatedManifest> {
        Arc::clone(&self.lock_inner().manifest)
    }

    pub fn external_base_url(&self) -> Option<&str> {
        self.external_base_url.as_deref()
    }

    pub fn auth_keys_notifier(&self) -> &Notify {
        &self.auth_keys_notify
    }

    /// Sorted, deduplicated list of currently authorized `NodePublicKey`s for `--authorized-keys-out`.
    pub fn authorized_node_keys(&self) -> Vec<NodePublicKey> {
        let guard = self.lock_inner();
        let mut keys: Vec<NodePublicKey> = guard
            .nodes
            .values()
            .filter(|n| !n.expired)
            .map(|n| n.node_key)
            .collect();
        keys.sort();
        keys.dedup();
        keys
    }

    /// Capture an allocation-free low-cardinality metrics snapshot in one brief read pass.
    pub fn metrics_snapshot(&self) -> ControlStateMetricsSnapshot {
        let state_persistence_healthy = self.is_persist_healthy();
        let authorized_keys_sync_healthy = self.is_auth_keys_healthy();
        let guard = self.lock_inner();
        let mut nodes_static = 0usize;
        let mut nodes_dynamic = 0usize;
        let mut nodes_ephemeral = 0usize;
        let mut nodes_expired = 0usize;
        let mut nodes_online = 0usize;
        let mut map_streams_active = 0usize;
        for rec in guard.nodes.values() {
            if rec.expired {
                nodes_expired += 1;
                continue;
            }
            if rec.is_static {
                nodes_static += 1;
            } else if rec.ephemeral {
                nodes_ephemeral += 1;
            } else {
                nodes_dynamic += 1;
            }
            let streams = rec.active_stream_ids.len();
            if streams > 0 {
                nodes_online += 1;
                map_streams_active += streams;
            }
        }
        ControlStateMetricsSnapshot {
            nodes_static,
            nodes_dynamic,
            nodes_ephemeral,
            nodes_expired,
            nodes_online,
            map_streams_active,
            netmap_revision: guard.revision,
            policy_revision: guard.policy_rev,
            ha_primary_routes: guard.primary_owners.len(),
            ha_unhealthy_routers: guard.unhealthy_routers.len(),
            ha_pending_probes: guard.pending_ha_probes.len(),
            state_persistence_healthy,
            authorized_keys_sync_healthy,
        }
    }

    async fn yield_for_pending_reload(&self) {
        while self.pending_reloads.load(Ordering::Acquire) > 0 {
            let notified = self.reload_done.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.pending_reloads.load(Ordering::Acquire) == 0 {
                break;
            }
            notified.await;
        }
    }

    /// Fast read-only preflight check for `/machine/register` executed *before* reserving
    /// `session_sem` / `machine_limiter` or acquiring `async_write_lock`, rejecting unauthenticated
    /// or malformed probes in microseconds without consuming session slots or queuing on `fsync`.
    #[allow(clippy::result_large_err)]
    pub fn preflight_register(
        &self,
        client_machine_key: MachinePublicKey,
        req: &WireRegisterRequest,
    ) -> Result<PreflightAuth, WireRegisterResponse> {
        let Some(node_key) = req.node_key else {
            return Err(WireRegisterResponse::rejected(
                "RegisterRequest missing NodeKey",
            ));
        };
        if node_key.to_bytes().iter().all(|&b| b == 0) {
            return Err(WireRegisterResponse::rejected(
                "RegisterRequest NodeKey cannot be all zeros",
            ));
        }
        if !ts_keys::is_contributory_x25519_public(&node_key.to_bytes()) {
            return Err(WireRegisterResponse::rejected(
                "RegisterRequest NodeKey cannot be a low-order Curve25519 point",
            ));
        }
        let now = Utc::now();
        let is_past_expiry = req.expiry.is_some_and(|exp| exp <= now);
        let supplied_auth = match req
            .auth
            .as_ref()
            .map(|a| a.auth_key.trim())
            .filter(|s| !s.is_empty())
        {
            Some(s) if s.len() > MAX_REGISTER_AUTH_KEY_BYTES => {
                return Err(WireRegisterResponse::rejected(
                    "RegisterRequest auth key exceeds maximum length",
                ));
            }
            other => other,
        };
        let supplied_digest = supplied_auth.map(sha256_auth_secret);

        let guard = self.lock_inner();
        let matched_bk = supplied_digest
            .as_ref()
            .and_then(|d| match_bootstrap_key_digest(&guard.manifest, d))
            .cloned();
        if let Some(ref bk) = matched_bk {
            let existing_id = guard.key_to_id.get(&node_key).copied().or_else(|| {
                req.old_node_key
                    .and_then(|k| guard.key_to_id.get(&k).copied())
            });
            validate_bootstrap_key_usable(
                &guard.nodes,
                &guard.consumed_bootstrap_digests,
                bk,
                now,
                existing_id,
            )
            .map_err(WireRegisterResponse::rejected)?;
        }

        if let Some(old_key) = req.old_node_key
            && old_key != node_key
            && guard.key_to_id.contains_key(&old_key)
            && (guard.key_to_id.contains_key(&node_key)
                || node_key_cofactor_conflicts(&guard.nodes, node_key, None, None))
        {
            return Err(WireRegisterResponse::rejected(
                "target NodeKey for OldNodeKey rotation is already registered to another node",
            ));
        }

        if let Some(&existing_id) = guard.key_to_id.get(&node_key) {
            let Some(orig_rec) = guard.nodes.get(&existing_id) else {
                return Err(WireRegisterResponse::rejected(
                    "internal node index mismatch",
                ));
            };
            let mut needs_tofu_write = false;
            if let Some(pinned) = orig_rec.pinned_machine_key {
                if pinned != client_machine_key {
                    return Err(WireRegisterResponse::rejected(
                        "Noise machine_key does not match manifest pinned machine_key",
                    ));
                }
            } else if let Some(bound) = orig_rec.bound_machine_key {
                if bound != client_machine_key {
                    return Err(WireRegisterResponse::rejected(
                        "Noise machine_key mismatch for registered node_key",
                    ));
                }
            } else {
                let Some(ref bk) = matched_bk else {
                    return Err(WireRegisterResponse::rejected(
                        "static node without pinned machine_key requires a bootstrap auth key for initial machine binding",
                    ));
                };
                validate_static_tofu_bootstrap(&guard.manifest, orig_rec, bk)
                    .map_err(WireRegisterResponse::rejected)?;
                needs_tofu_write = true;
            }
            if is_past_expiry && orig_rec.is_static {
                return Err(WireRegisterResponse::rejected(
                    "declarative static manifest node cannot self-expire; remove it from tailnet.hujson",
                ));
            }
            if is_past_expiry && orig_rec.expired {
                let (uid, login, _) =
                    resolve_wire_user(&guard.manifest, orig_rec.user_id, &orig_rec.tags);
                return Err(WireRegisterResponse::expired(uid, &login));
            }
            if !is_past_expiry && orig_rec.expired {
                if let Some(ref bk) = matched_bk {
                    if !orig_rec.is_static {
                        if !bootstrap_principal_matches_record(orig_rec, bk)
                            || !bootstrap_key_allows_node_key(bk, node_key)
                        {
                            return Err(WireRegisterResponse::rejected(
                                "bootstrap auth key tags/user/allowed_node_keys do not match existing dynamic node principal",
                            ));
                        }
                        check_dyn_active_quotas_excluding_stale(
                            &guard,
                            MAX_DYNAMIC_NODES,
                            bk.digest,
                            client_machine_key,
                            Some(existing_id),
                            now,
                        )
                        .map_err(WireRegisterResponse::rejected)?;
                        if orig_rec.bootstrap_key_digest != Some(bk.digest) {
                            check_or_select_bk_retained_eviction(&guard, bk.digest, existing_id)
                                .map_err(WireRegisterResponse::rejected)?;
                        }
                    }
                } else if !needs_tofu_write {
                    let (uid, login, _) =
                        resolve_wire_user(&guard.manifest, orig_rec.user_id, &orig_rec.tags);
                    return Err(WireRegisterResponse::expired(uid, &login));
                }
            }
            return Ok(if orig_rec.is_static {
                PreflightAuth::Static
            } else {
                PreflightAuth::Dynamic
            });
        }

        if is_past_expiry {
            return Err(WireRegisterResponse::expired(1, "logged-out"));
        }

        if let Some(old_key) = req.old_node_key
            && let Some(&existing_id) = guard.key_to_id.get(&old_key)
        {
            let Some(ref bk) = matched_bk else {
                return Err(WireRegisterResponse::rejected(
                    "key rotation requires a valid bootstrap auth key",
                ));
            };
            let Some(orig_rec) = guard.nodes.get(&existing_id) else {
                return Err(WireRegisterResponse::rejected(
                    "internal node index mismatch",
                ));
            };
            if orig_rec.is_static {
                return Err(WireRegisterResponse::rejected(
                    "static manifest node_key cannot be rotated via OldNodeKey; update tailnet.hujson",
                ));
            }
            if orig_rec.effective_machine_key() != Some(client_machine_key) {
                return Err(WireRegisterResponse::rejected(
                    "Noise machine_key does not match existing node machine_key for OldNodeKey rotation",
                ));
            }
            if !bootstrap_principal_matches_record(orig_rec, bk)
                || !bootstrap_key_allows_node_key(bk, node_key)
            {
                return Err(WireRegisterResponse::rejected(
                    "bootstrap auth key tags/user/allowed_node_keys do not match existing dynamic node principal",
                ));
            }
            if orig_rec.expired || orig_rec.bootstrap_key_digest != Some(bk.digest) {
                check_dyn_active_quotas_excluding_stale(
                    &guard,
                    MAX_DYNAMIC_NODES,
                    bk.digest,
                    client_machine_key,
                    Some(existing_id),
                    now,
                )
                .map_err(WireRegisterResponse::rejected)?;
            }
            if orig_rec.bootstrap_key_digest != Some(bk.digest) {
                check_or_select_bk_retained_eviction(&guard, bk.digest, existing_id)
                    .map_err(WireRegisterResponse::rejected)?;
            }
            return Ok(PreflightAuth::Dynamic);
        }

        let Some(ref bk) = matched_bk else {
            return Err(WireRegisterResponse::rejected(
                "node_key is not declared in tailnet manifest and no valid bootstrap auth key was provided",
            ));
        };
        if !bootstrap_key_allows_node_key(bk, node_key) {
            return Err(WireRegisterResponse::rejected(
                "bootstrap auth key allowed_node_keys does not permit this node_key",
            ));
        }
        if node_key_cofactor_conflicts(&guard.nodes, node_key, None, None) {
            return Err(WireRegisterResponse::rejected(
                "NodeKey shares a Curve25519 cofactor with an already registered node",
            ));
        }
        check_dyn_active_quotas_excluding_stale(
            &guard,
            MAX_DYNAMIC_NODES,
            bk.digest,
            client_machine_key,
            None,
            now,
        )
        .map_err(WireRegisterResponse::rejected)?;
        Ok(PreflightAuth::Dynamic)
    }

    /// Acquire one `/machine/register` rate-limit token for `client_machine_key` (and for the
    /// enrolling `bootstrap_keys` entry on fresh dynamic enrollments) before acquiring
    /// `async_write_lock` or `spawn_blocking` (`[H-14]`, `[H-05]`).
    pub fn try_acquire_register_quota(
        &self,
        client_machine_key: MachinePublicKey,
        req: &WireRegisterRequest,
    ) -> bool {
        let supplied_auth = req
            .auth
            .as_ref()
            .map(|a| a.auth_key.trim())
            .filter(|s| !s.is_empty());
        if supplied_auth.is_some_and(|s| s.len() > MAX_REGISTER_AUTH_KEY_BYTES) {
            return false;
        }
        let supplied_digest = supplied_auth.map(sha256_auth_secret);
        let mut guard = self.lock_inner();
        let target_bk = req
            .node_key
            .and_then(|k| guard.key_to_id.get(&k))
            .or_else(|| req.old_node_key.and_then(|k| guard.key_to_id.get(&k)))
            .and_then(|id| guard.nodes.get(id))
            .filter(|n| verify_machine_key(n, client_machine_key))
            .and_then(|n| n.bootstrap_key_digest);
        let matched_supplied_bk = supplied_digest
            .as_ref()
            .and_then(|d| match_bootstrap_key_digest(&guard.manifest, d))
            .map(|bk| bk.digest);
        let bk_digest = matched_supplied_bk.or(target_bk);
        let known_mk = bk_digest.is_some()
            || guard
                .nodes
                .values()
                .any(|n| n.effective_machine_key() == Some(client_machine_key));
        guard.allow_register_rpc(client_machine_key, bk_digest, known_mk, Instant::now())
    }

    /// Async wrapper for [`Self::handle_register`] serialized via `async_write_lock` +
    /// `spawn_blocking` when disk persistence is enabled.
    pub async fn handle_register_async(
        self: &Arc<Self>,
        client_machine_key: MachinePublicKey,
        req: WireRegisterRequest,
    ) -> (WireRegisterResponse, bool) {
        if !self.try_acquire_register_quota(client_machine_key, &req) {
            return (
                WireRegisterResponse::rejected(REG_ERR_RATE_LIMITED),
                false,
            );
        }
        self.handle_register_prechecked_async(client_machine_key, req)
            .await
    }

    pub(crate) async fn handle_register_prechecked_async(
        self: &Arc<Self>,
        client_machine_key: MachinePublicKey,
        req: WireRegisterRequest,
    ) -> (WireRegisterResponse, bool) {
        let durable_prechecked = {
            let mut guard = self.lock_inner();
            match try_register_existing_fast(
                &mut guard,
                &self.rev_tx,
                self.state_path.is_some(),
                self.reload_in_flight.load(Ordering::Acquire),
                self.durable_persists_in_flight.load(Ordering::Acquire) > 0,
                client_machine_key,
                &req,
            ) {
                FastRegisterOutcome::Done(fast) => return fast,
                FastRegisterOutcome::NeedsSlowPath { durable_prechecked } => durable_prechecked,
            }
        };
        self.yield_for_pending_reload().await;
        let _async_tx = self.async_write_lock.lock().await;
        if self.state_path.is_some() {
            let st = Arc::clone(self);
            match tokio::task::spawn_blocking(move || {
                st.handle_register_inner(client_machine_key, req, true, durable_prechecked)
            })
            .await
            {
                Ok(res) => res,
                Err(_) => (
                    WireRegisterResponse::rejected(REG_ERR_WORKER_FAILED),
                    false,
                ),
            }
        } else {
            self.handle_register_inner(client_machine_key, req, true, durable_prechecked)
        }
    }

    pub fn handle_register(
        &self,
        client_machine_key: MachinePublicKey,
        req: WireRegisterRequest,
    ) -> (WireRegisterResponse, bool) {
        self.handle_register_inner(client_machine_key, req, false, false)
    }

    fn handle_register_inner(
        &self,
        client_machine_key: MachinePublicKey,
        req: WireRegisterRequest,
        quota_prechecked: bool,
        durable_prechecked: bool,
    ) -> (WireRegisterResponse, bool) {
        if !quota_prechecked && !self.try_acquire_register_quota(client_machine_key, &req) {
            return (
                WireRegisterResponse::rejected(REG_ERR_RATE_LIMITED),
                false,
            );
        }
        let Some(node_key) = req.node_key else {
            return (
                WireRegisterResponse::rejected("RegisterRequest missing NodeKey"),
                false,
            );
        };
        if node_key.to_bytes().iter().all(|&b| b == 0) {
            return (
                WireRegisterResponse::rejected("RegisterRequest NodeKey cannot be all zeros"),
                false,
            );
        }
        if !ts_keys::is_contributory_x25519_public(&node_key.to_bytes()) {
            return (
                WireRegisterResponse::rejected(
                    "RegisterRequest NodeKey cannot be a low-order Curve25519 point",
                ),
                false,
            );
        }

        let supplied_auth = match req
            .auth
            .as_ref()
            .map(|a| a.auth_key.trim())
            .filter(|s| !s.is_empty())
        {
            Some(s) if s.len() > MAX_REGISTER_AUTH_KEY_BYTES => {
                return (
                    WireRegisterResponse::rejected(
                        "RegisterRequest auth key exceeds maximum length",
                    ),
                    false,
                );
            }
            other => other,
        };
        let supplied_digest = supplied_auth.map(sha256_auth_secret);

        let _tx = self.lock_write();
        let now = Utc::now();
        let is_past_expiry = req.expiry.is_some_and(|exp| exp <= now);

        let mut guard = self.lock_inner();
        let matched_bk = supplied_digest
            .as_ref()
            .and_then(|d| match_bootstrap_key_digest(&guard.manifest, d))
            .cloned();
        if let Some(ref bk) = matched_bk {
            let existing_id = guard.key_to_id.get(&node_key).copied().or_else(|| {
                req.old_node_key
                    .and_then(|k| guard.key_to_id.get(&k).copied())
            });
            if let Err(msg) = validate_bootstrap_key_usable(
                &guard.nodes,
                &guard.consumed_bootstrap_digests,
                bk,
                now,
                existing_id,
            ) {
                return (WireRegisterResponse::rejected(msg), false);
            }
        }

        // Reject `OldNodeKey` -> `NodeKey` collisions up-front whenever `old_key` is still active
        // and `node_key` already belongs to another node (`P0-1`), preventing silent takeover or
        // duplicate `node_key` records in `guard.nodes`.
        if let Some(old_key) = req.old_node_key
            && old_key != node_key
            && guard.key_to_id.contains_key(&old_key)
            && (guard.key_to_id.contains_key(&node_key)
                || node_key_cofactor_conflicts(&guard.nodes, node_key, None, None))
        {
            return (
                WireRegisterResponse::rejected(
                    "target NodeKey for OldNodeKey rotation is already registered to another node",
                ),
                false,
            );
        }

        // 1. Existing `node_key` lookup (zero-reauth static node or returning dynamic node).
        if let Some(&existing_id) = guard.key_to_id.get(&node_key) {
            let manifest = Arc::clone(&guard.manifest);
            let route_budget = remaining_dyn_route_budget(&guard, Some(existing_id));
            let Some(orig_rec) = guard.nodes.get(&existing_id) else {
                return (
                    WireRegisterResponse::rejected("internal node index mismatch"),
                    false,
                );
            };

            let mut bound_new_static_mk = false;
            let next_bound_mk = if let Some(pinned) = orig_rec.pinned_machine_key {
                if pinned != client_machine_key {
                    return (
                        WireRegisterResponse::rejected(
                            "Noise machine_key does not match manifest pinned machine_key",
                        ),
                        false,
                    );
                }
                Some(client_machine_key)
            } else if let Some(bound) = orig_rec.bound_machine_key {
                if bound != client_machine_key {
                    return (
                        WireRegisterResponse::rejected(
                            "Noise machine_key mismatch for registered node_key",
                        ),
                        false,
                    );
                }
                Some(bound)
            } else {
                // Static node declared without `machine_key`: require a matching `bootstrap_keys`
                // secret before initial hardware `MachinePublicKey` binding so knowing a public
                // `nodekey:` cannot hijack an unpinned static node prior to first boot.
                let Some(ref bk) = matched_bk else {
                    return (
                        WireRegisterResponse::rejected(
                            "static node without pinned machine_key requires a bootstrap auth key for initial machine binding",
                        ),
                        false,
                    );
                };
                if let Err(msg) = validate_static_tofu_bootstrap(&manifest, orig_rec, bk) {
                    return (WireRegisterResponse::rejected(msg), false);
                }
                bound_new_static_mk = true;
                Some(client_machine_key)
            };

            // Reject static node self-expiry strictly BEFORE mutating `bound_machine_key` in memory.
            if is_past_expiry && orig_rec.is_static {
                return (
                    WireRegisterResponse::rejected(
                        "declarative static manifest node cannot self-expire; remove it from tailnet.hujson",
                    ),
                    false,
                );
            }

            let orig_had_approved_routes =
                !orig_rec.candidate_approved_routes(&manifest).is_empty();
            let orig_bk_digest = orig_rec.bootstrap_key_digest;
            let mut cand = orig_rec.clone();
            cand.bound_machine_key = next_bound_mk;
            if bound_new_static_mk {
                cand.bootstrap_key_digest = matched_bk.as_ref().map(|bk| bk.digest);
            }

            if is_past_expiry {
                let was_expired = cand.expired;
                let had_approved_routes = !cand.candidate_approved_routes(&manifest).is_empty();
                let bk_digest = cand.bootstrap_key_digest;
                let (uid, login, _display) = resolve_wire_user(&manifest, cand.user_id, &cand.tags);
                if was_expired && !bound_new_static_mk {
                    return (WireRegisterResponse::expired(uid, &login), false);
                }
                let durable_dyn = !cand.ephemeral;
                cand.expired = true;
                cand.disco_key = None;
                if !cand.is_static {
                    cand.advertised_routes.clear();
                    cand.hostinfo.routable_ips.clear();
                    cand.has_reported_hostinfo = false;
                }
                cand.last_seen = Some(now);
                let consumed_digest = matched_bk
                    .as_ref()
                    .filter(|bk| !bk.reusable && bound_new_static_mk)
                    .map(|bk| format_sha256_hex(&bk.digest));
                let need_persist = self.state_path.is_some()
                    && (bound_new_static_mk || (!was_expired && durable_dyn));
                if need_persist {
                    if !cand.is_static
                        && !guard.allow_durable_persist_with_bk(
                            client_machine_key,
                            bk_digest,
                            Instant::now(),
                        )
                    {
                        return (
                            WireRegisterResponse::rejected(REG_ERR_DURABLE_RATE_LIMITED),
                            false,
                        );
                    }
                    let Ok(reacquired) = self.persist_override_with_rollback(
                        guard,
                        Some(existing_id),
                        Some(&cand),
                        None,
                        consumed_digest.as_deref(),
                    ) else {
                        return (
                            WireRegisterResponse::rejected(REG_ERR_PERSIST_FAILED),
                            false,
                        );
                    };
                    guard = reacquired;
                }
                if let Some(live) = guard.nodes.get_mut(&existing_id) {
                    commit_cand_onto_live(live, cand);
                }
                clear_ha_probe_state(&mut guard, existing_id, true);
                recompute_and_bump_isolated(
                    &mut guard,
                    &self.rev_tx,
                    existing_id,
                    had_approved_routes,
                    None,
                );
                if let Some(digest) = consumed_digest.as_deref() {
                    guard.consumed_bootstrap_digests.insert(digest.to_string());
                }
                drop(guard);
                if !was_expired {
                    self.auth_keys_notify.notify_one();
                }
                return (WireRegisterResponse::expired(uid, &login), !was_expired);
            }

            let mut unexpired = false;
            let mut cross_key_evict: Option<(i64, NodePublicKey, bool)> = None;
            let was_durable_dyn = !cand.is_static && !cand.ephemeral;
            if cand.expired {
                if let Some(ref bk) = matched_bk {
                    if !cand.is_static {
                        if !bootstrap_principal_matches_record(&cand, bk)
                            || !bootstrap_key_allows_node_key(bk, node_key)
                        {
                            return (
                                WireRegisterResponse::rejected(
                                    "bootstrap auth key tags/user/allowed_node_keys do not match existing dynamic node principal",
                                ),
                                false,
                            );
                        }
                        reap_and_sync_unstreamed_ephemerals(
                            &mut guard,
                            &self.rev_tx,
                            &self.auth_keys_notify,
                            now,
                            Some(existing_id),
                        );
                        if let Err(msg) = check_dyn_active_quotas(
                            &guard,
                            MAX_DYNAMIC_NODES,
                            bk.digest,
                            client_machine_key,
                            Some(existing_id),
                        ) {
                            return (WireRegisterResponse::rejected(msg), false);
                        }
                        if cand.bootstrap_key_digest != Some(bk.digest) {
                            match check_or_select_bk_retained_eviction(
                                &guard,
                                bk.digest,
                                existing_id,
                            ) {
                                Ok(ev) => cross_key_evict = ev,
                                Err(msg) => return (WireRegisterResponse::rejected(msg), false),
                            }
                        }
                    }
                    cand.expired = false;
                    cand.disco_key = None;
                    cand.last_seen = Some(now);
                    unexpired = true;
                    if !cand.is_static {
                        cand.bootstrap_key_digest = Some(bk.digest);
                        cand.static_approved_routes = bk.auto_approve_routes.clone();
                        cand.ephemeral = bk.ephemeral || req.ephemeral;
                    }
                } else {
                    let (uid, login, _display) =
                        resolve_wire_user(&manifest, cand.user_id, &cand.tags);
                    if self.state_path.is_some() && bound_new_static_mk {
                        let Ok(reacquired) = self.persist_override_with_rollback(
                            guard,
                            Some(existing_id),
                            Some(&cand),
                            None,
                            None,
                        ) else {
                            return (
                                WireRegisterResponse::rejected(
                                    "control plane state persistence failed",
                                ),
                                false,
                            );
                        };
                        guard = reacquired;
                    }
                    if let Some(live) = guard.nodes.get_mut(&existing_id) {
                        commit_cand_onto_live(live, cand);
                    }
                    return (WireRegisterResponse::expired(uid, &login), false);
                }
            }

            let (uid, login, display) = resolve_wire_user(&manifest, cand.user_id, &cand.tags);
            let mut changed = unexpired;
            let mut effective_routes_changed = false;
            let mut durable_changed = bound_new_static_mk
                || (unexpired && (was_durable_dyn || (!cand.is_static && !cand.ephemeral)));
            if req.version > 0 && cand.cap != req.version {
                cand.cap = req.version;
                changed = true;
                if !cand.is_static && !cand.ephemeral {
                    durable_changed = true;
                }
            }
            if let Some(hi) = req.hostinfo {
                let prev_routes = cand.advertised_routes.clone();
                let prev_effective = cand.candidate_approved_routes(&manifest);
                let prev_derp = cand.home_derp;
                let hi_changed = apply_hostinfo_to_record(&mut cand, hi, &manifest, route_budget);
                changed |= hi_changed;
                effective_routes_changed =
                    cand.candidate_approved_routes(&manifest) != prev_effective;
                if !cand.is_static
                    && !cand.ephemeral
                    && (cand.advertised_routes != prev_routes || cand.home_derp != prev_derp)
                {
                    durable_changed = true;
                }
            } else if !cand.is_static {
                let prev_effective = cand.candidate_approved_routes(&manifest);
                let filtered = filter_advertised_routes_for_record(
                    &cand,
                    cand.advertised_routes.clone(),
                    &manifest,
                    route_budget,
                );
                if cand.advertised_routes != filtered {
                    cand.advertised_routes = filtered.clone();
                    cand.hostinfo.routable_ips = filtered;
                    effective_routes_changed =
                        cand.candidate_approved_routes(&manifest) != prev_effective;
                    changed = true;
                    if !cand.ephemeral {
                        durable_changed = true;
                    }
                }
            }
            let had_approved_routes = orig_had_approved_routes;
            let consumed_digest = matched_bk
                .as_ref()
                .filter(|bk| !bk.reusable && (bound_new_static_mk || unexpired))
                .map(|bk| format_sha256_hex(&bk.digest));
            let did_persist = self.state_path.is_some()
                && (durable_changed || cross_key_evict.is_some() || consumed_digest.is_some());
            if did_persist {
                if (!durable_prechecked || unexpired || cross_key_evict.is_some())
                    && !cand.is_static
                    && !guard.allow_durable_persist_with_bk(
                        client_machine_key,
                        cand.bootstrap_key_digest.or(orig_bk_digest),
                        Instant::now(),
                    )
                {
                    return (
                        WireRegisterResponse::rejected(REG_ERR_DURABLE_RATE_LIMITED),
                        false,
                    );
                }
                let Ok(reacquired) = self.persist_override_with_rollback(
                    guard,
                    Some(existing_id),
                    Some(&cand),
                    cross_key_evict.map(|(id, _, _)| id),
                    consumed_digest.as_deref(),
                ) else {
                    return (
                        WireRegisterResponse::rejected(REG_ERR_PERSIST_FAILED),
                        false,
                    );
                };
                guard = reacquired;
                let mut post_mutated = false;
                let post_manifest = Arc::clone(&guard.manifest);
                if cand
                    .disco_key
                    .is_some_and(|dk| disco_key_cofactor_conflicts(&guard.nodes, dk, existing_id))
                {
                    cand.disco_key = None;
                    post_mutated = true;
                }
                if !cand.is_static {
                    let post_budget = remaining_dyn_route_budget_excl2(
                        &guard,
                        Some(existing_id),
                        cross_key_evict.map(|(id, _, _)| id),
                    );
                    let post_filtered = filter_advertised_routes_for_record(
                        &cand,
                        cand.advertised_routes.iter().copied(),
                        &post_manifest,
                        post_budget,
                    );
                    if cand.advertised_routes != post_filtered {
                        let prev_eff = guard
                            .nodes
                            .get(&existing_id)
                            .map(|live| live.candidate_approved_routes(&post_manifest));
                        cand.advertised_routes = post_filtered.clone();
                        cand.hostinfo.routable_ips = post_filtered;
                        effective_routes_changed |= prev_eff
                            .is_some_and(|p| cand.candidate_approved_routes(&post_manifest) != p);
                        post_mutated = true;
                    }
                }
                if post_mutated && !cand.is_static && !cand.ephemeral {
                    let Ok(reacquired2) = self.persist_override_with_rollback(
                        guard,
                        Some(existing_id),
                        Some(&cand),
                        cross_key_evict.map(|(id, _, _)| id),
                        consumed_digest.as_deref(),
                    ) else {
                        let rb = self.lock_inner();
                        self.best_effort_restore_persisted_state(rb);
                        return (
                            WireRegisterResponse::rejected(REG_ERR_PERSIST_FAILED),
                            false,
                        );
                    };
                    guard = reacquired2;
                }
            }
            let extra_evict_info = cross_key_evict.map(|(eid, _, _)| {
                let had = guard
                    .nodes
                    .get(&eid)
                    .is_some_and(|n| !n.candidate_approved_routes(&guard.manifest).is_empty());
                (eid, had)
            });
            if let Some((eid, enk, _)) = cross_key_evict {
                guard.key_to_id.remove(&enk);
                guard.nodes.remove(&eid);
                clear_ha_probe_state(&mut guard, eid, true);
                guard.map_update_buckets.remove(&eid);
            }
            if let Some(live) = guard.nodes.get_mut(&existing_id) {
                commit_cand_onto_live(live, cand);
            }
            if let Some(digest) = consumed_digest.as_deref() {
                guard.consumed_bootstrap_digests.insert(digest.to_string());
            }
            if changed {
                if unexpired || effective_routes_changed {
                    recompute_and_bump_isolated(
                        &mut guard,
                        &self.rev_tx,
                        existing_id,
                        had_approved_routes,
                        extra_evict_info,
                    );
                } else {
                    bump_revision_for_node(&mut guard, &self.rev_tx, Some(existing_id));
                }
            }
            drop(guard);
            if unexpired {
                self.auth_keys_notify.notify_one();
            }
            return (
                WireRegisterResponse::authorized(uid, &login, display.as_deref()),
                unexpired,
            );
        }

        if is_past_expiry {
            return (WireRegisterResponse::expired(1, "logged-out"), false);
        }

        // 2. Dynamic key rotation (`OldNodeKey` -> `NodeKey`) gated on BOTH a valid `bootstrap_keys`
        //    secret AND cryptographic proof that the caller holds the node's bound `MachinePrivateKey`.
        if let Some(old_key) = req.old_node_key
            && let Some(&existing_id) = guard.key_to_id.get(&old_key)
        {
            let Some(bk) = matched_bk else {
                return (
                    WireRegisterResponse::rejected(
                        "key rotation requires a valid bootstrap auth key",
                    ),
                    false,
                );
            };
            let manifest = Arc::clone(&guard.manifest);
            let route_budget = remaining_dyn_route_budget(&guard, Some(existing_id));
            let Some(orig_rec) = guard.nodes.get(&existing_id) else {
                return (
                    WireRegisterResponse::rejected("internal node index mismatch"),
                    false,
                );
            };
            if orig_rec.is_static {
                return (
                    WireRegisterResponse::rejected(
                        "static manifest node_key cannot be rotated via OldNodeKey; update tailnet.hujson",
                    ),
                    false,
                );
            }
            if orig_rec.effective_machine_key() != Some(client_machine_key) {
                return (
                    WireRegisterResponse::rejected(
                        "Noise machine_key does not match existing node machine_key for OldNodeKey rotation",
                    ),
                    false,
                );
            }
            if !bootstrap_principal_matches_record(orig_rec, &bk)
                || !bootstrap_key_allows_node_key(&bk, node_key)
            {
                return (
                    WireRegisterResponse::rejected(
                        "bootstrap auth key tags/user/allowed_node_keys do not match existing dynamic node principal",
                    ),
                    false,
                );
            }
            if guard.key_to_id.contains_key(&node_key)
                || node_key_cofactor_conflicts(&guard.nodes, node_key, None, None)
            {
                return (
                    WireRegisterResponse::rejected(
                        "target NodeKey for OldNodeKey rotation is already registered to another node",
                    ),
                    false,
                );
            }

            let orig_was_expired = orig_rec.expired;
            let had_approved_routes = !orig_rec.candidate_approved_routes(&manifest).is_empty();
            let orig_bk_digest = orig_rec.bootstrap_key_digest;
            let was_durable_dyn = !orig_rec.ephemeral;
            let mut cand = orig_rec.clone();
            let mut cross_key_evict: Option<(i64, NodePublicKey, bool)> = None;
            if orig_was_expired || orig_bk_digest != Some(bk.digest) {
                reap_and_sync_unstreamed_ephemerals(
                    &mut guard,
                    &self.rev_tx,
                    &self.auth_keys_notify,
                    now,
                    Some(existing_id),
                );
                if let Err(msg) = check_dyn_active_quotas(
                    &guard,
                    MAX_DYNAMIC_NODES,
                    bk.digest,
                    client_machine_key,
                    Some(existing_id),
                ) {
                    return (WireRegisterResponse::rejected(msg), false);
                }
                if orig_bk_digest != Some(bk.digest) {
                    match check_or_select_bk_retained_eviction(&guard, bk.digest, existing_id) {
                        Ok(ev) => cross_key_evict = ev,
                        Err(msg) => return (WireRegisterResponse::rejected(msg), false),
                    }
                }
            }
            cand.node_key = node_key;
            cand.bound_machine_key = Some(client_machine_key);
            cand.bootstrap_key_digest = Some(bk.digest);
            cand.expired = false;
            if orig_was_expired
                || cand
                    .disco_key
                    .is_some_and(|dk| disco_key_cofactor_conflicts(&guard.nodes, dk, existing_id))
            {
                cand.disco_key = None;
            }
            cand.static_approved_routes = bk.auto_approve_routes;
            cand.ephemeral = bk.ephemeral || req.ephemeral;
            // Detach all pre-rotation stream IDs so dropping an old-key `/machine/map` stream
            // after rotation can never auto-remove the newly rotated ephemeral node (`H-2`), and
            // refresh `last_seen` so the 60s unstreamed-ephemeral reaper gives the new key a fresh
            // grace window to establish its `/machine/map` stream (`H-10`).
            cand.active_stream_ids.clear();
            cand.last_seen = Some(now);
            if req.version > 0 {
                cand.cap = req.version;
            }
            if let Some(hi) = req.hostinfo {
                let _ = apply_hostinfo_to_record(&mut cand, hi, &manifest, route_budget);
            } else {
                let filtered = filter_advertised_routes_for_record(
                    &cand,
                    cand.advertised_routes.clone(),
                    &manifest,
                    route_budget,
                );
                cand.advertised_routes = filtered.clone();
                cand.hostinfo.routable_ips = filtered;
            }
            let now_durable_dyn = !cand.ephemeral;
            let (uid, login, display) = resolve_wire_user(&manifest, cand.user_id, &cand.tags);
            let consumed_digest = (!bk.reusable).then(|| format_sha256_hex(&bk.digest));
            let did_persist = self.state_path.is_some()
                && (was_durable_dyn
                    || now_durable_dyn
                    || cross_key_evict.is_some()
                    || consumed_digest.is_some());
            if did_persist {
                if !guard.allow_durable_persist_with_bk(
                    client_machine_key,
                    Some(bk.digest),
                    Instant::now(),
                ) {
                    return (
                        WireRegisterResponse::rejected(REG_ERR_DURABLE_RATE_LIMITED),
                        false,
                    );
                }
                let Ok(reacquired) = self.persist_override_with_rollback(
                    guard,
                    Some(existing_id),
                    Some(&cand),
                    cross_key_evict.map(|(id, _, _)| id),
                    consumed_digest.as_deref(),
                ) else {
                    return (
                        WireRegisterResponse::rejected(REG_ERR_PERSIST_FAILED),
                        false,
                    );
                };
                guard = reacquired;
            }
            let collision_after_persist = guard.key_to_id.get(&old_key) != Some(&existing_id)
                || guard.key_to_id.contains_key(&node_key)
                || node_key_cofactor_conflicts(&guard.nodes, node_key, None, None)
                || guard
                    .nodes
                    .get(&existing_id)
                    .is_none_or(|n| n.is_static || n.node_key != old_key);
            if collision_after_persist {
                if let Some(live) = guard.nodes.get_mut(&existing_id) {
                    live.persist_in_flight = false;
                }
                if did_persist {
                    self.best_effort_restore_persisted_state(guard);
                }
                return (
                    WireRegisterResponse::rejected(
                        "concurrent node state mutation conflicted with OldNodeKey rotation",
                    ),
                    false,
                );
            }
            if did_persist {
                let mut post_mutated = false;
                let post_manifest = Arc::clone(&guard.manifest);
                if cand
                    .disco_key
                    .is_some_and(|dk| disco_key_cofactor_conflicts(&guard.nodes, dk, existing_id))
                {
                    cand.disco_key = None;
                    post_mutated = true;
                }
                let post_budget = remaining_dyn_route_budget_excl2(
                    &guard,
                    Some(existing_id),
                    cross_key_evict.map(|(id, _, _)| id),
                );
                let post_filtered = filter_advertised_routes_for_record(
                    &cand,
                    cand.advertised_routes.iter().copied(),
                    &post_manifest,
                    post_budget,
                );
                if cand.advertised_routes != post_filtered {
                    cand.advertised_routes = post_filtered.clone();
                    cand.hostinfo.routable_ips = post_filtered;
                    post_mutated = true;
                }
                if post_mutated && now_durable_dyn {
                    let Ok(reacquired2) = self.persist_override_with_rollback(
                        guard,
                        Some(existing_id),
                        Some(&cand),
                        cross_key_evict.map(|(id, _, _)| id),
                        consumed_digest.as_deref(),
                    ) else {
                        let rb = self.lock_inner();
                        self.best_effort_restore_persisted_state(rb);
                        return (
                            WireRegisterResponse::rejected(REG_ERR_PERSIST_FAILED),
                            false,
                        );
                    };
                    guard = reacquired2;
                }
            }
            let extra_evict_info = cross_key_evict.map(|(eid, _, _)| {
                let had = guard
                    .nodes
                    .get(&eid)
                    .is_some_and(|n| !n.candidate_approved_routes(&guard.manifest).is_empty());
                (eid, had)
            });
            if let Some((eid, enk, _)) = cross_key_evict {
                guard.key_to_id.remove(&enk);
                guard.nodes.remove(&eid);
                clear_ha_probe_state(&mut guard, eid, true);
                guard.map_update_buckets.remove(&eid);
            }

            guard.key_to_id.remove(&old_key);
            guard.key_to_id.insert(node_key, existing_id);
            clear_ha_probe_state(&mut guard, existing_id, true);
            if let Some(live) = guard.nodes.get_mut(&existing_id) {
                live.active_stream_ids.clear();
                commit_cand_onto_live(live, cand);
            }
            recompute_and_bump_isolated(
                &mut guard,
                &self.rev_tx,
                existing_id,
                had_approved_routes,
                extra_evict_info,
            );
            if let Some(digest) = consumed_digest.as_deref() {
                guard.consumed_bootstrap_digests.insert(digest.to_string());
            }
            drop(guard);
            self.auth_keys_notify.notify_one();
            return (
                WireRegisterResponse::authorized(uid, &login, display.as_deref()),
                true,
            );
        }

        // 3. New dynamic node onboarding via `bootstrap_keys` SHA-256 digest.
        let Some(bk) = matched_bk else {
            return (
                WireRegisterResponse::rejected(
                    "node_key is not declared in tailnet manifest and no valid bootstrap auth key was provided",
                ),
                false,
            );
        };
        if !bootstrap_key_allows_node_key(&bk, node_key) {
            return (
                WireRegisterResponse::rejected(
                    "bootstrap auth key allowed_node_keys does not permit this node_key",
                ),
                false,
            );
        }

        // Reap any unstreamed `ephemeral: true` dynamic registrations older than 60s before
        // enforcing dynamic node capacity or IPv4 pool limits (`H-4b`).
        reap_and_sync_unstreamed_ephemerals(
            &mut guard,
            &self.rev_tx,
            &self.auth_keys_notify,
            now,
            None,
        );

        if let Err(msg) = check_dyn_active_quotas(
            &guard,
            MAX_DYNAMIC_NODES,
            bk.digest,
            client_machine_key,
            None,
        ) {
            return (WireRegisterResponse::rejected(msg), false);
        }
        let (mut evict_expired, oldest_expired) = match select_expired_dyn_eviction(
            &guard,
            MAX_DYNAMIC_NODES,
            bk.digest,
            client_machine_key,
        ) {
            Ok(pair) => pair,
            Err(msg) => return (WireRegisterResponse::rejected(msg), false),
        };

        let ipv4 = match allocate_dynamic_ipv4(&guard, evict_expired.map(|(id, _, _)| id)) {
            Some(ip) => ip,
            None => {
                if evict_expired.is_none()
                    && let Some(exp) = oldest_expired
                    && let Some(ip) = allocate_dynamic_ipv4(&guard, Some(exp.0))
                {
                    evict_expired = Some(exp);
                    ip
                } else {
                    return (WireRegisterResponse::rejected("ipv4_pool exhausted"), false);
                }
            }
        };
        let evict_id = evict_expired.map(|(id, _, _)| id);
        if node_key_cofactor_conflicts(&guard.nodes, node_key, None, evict_id) {
            return (
                WireRegisterResponse::rejected(
                    "NodeKey shares a Curve25519 cofactor with an already registered node",
                ),
                false,
            );
        }
        let ipv6 = allocate_dynamic_ipv6(&guard, evict_id);
        let Some(new_id) =
            allocate_next_node_id(&guard.nodes, evict_id, &guard.manifest.raw.revoked_node_ids)
        else {
            return (
                WireRegisterResponse::rejected("dynamic node id space exhausted"),
                false,
            );
        };
        let used_names: HashSet<String> = guard
            .nodes
            .values()
            .filter(|n| Some(n.id) != evict_id)
            .map(|n| n.name.clone())
            .collect();
        let requested_host = req
            .hostinfo
            .as_ref()
            .and_then(|h| h.hostname.as_deref())
            .unwrap_or("");
        let name = unique_node_name(requested_host, &used_names, new_id);
        let route_budget = remaining_dyn_route_budget(&guard, evict_id);

        let mut rec = NodeRecord {
            id: new_id,
            is_static: false,
            allow_tofu: false,
            ephemeral: bk.ephemeral || req.ephemeral,
            bootstrap_key_digest: Some(bk.digest),
            name,
            user_id: bk.user_id,
            node_key,
            pinned_machine_key: None,
            bound_machine_key: Some(client_machine_key),
            disco_key: None,
            ipv4,
            ipv6,
            tags: bk.tags,
            static_approved_routes: bk.auto_approve_routes,
            advertised_routes: Vec::new(),
            has_reported_hostinfo: false,
            hostinfo: WireHostInfo::default(),
            endpoints: Vec::new(),
            home_derp: None,
            cap: if req.version > 0 {
                req.version
            } else {
                DEFAULT_NODE_CAP
            },
            created: now,
            last_seen: Some(now),
            active_stream_ids: BTreeSet::new(),
            persist_in_flight: false,
            expired: false,
            node_rev: 1,
        };
        if let Some(hi) = req.hostinfo {
            let manifest = Arc::clone(&guard.manifest);
            let _ = apply_hostinfo_to_record(&mut rec, hi, &manifest, route_budget);
        }
        let is_durable_dyn = !rec.ephemeral;
        let evicted_was_durable = evict_expired.is_some_and(|(_, _, dur)| dur);
        let consumed_digest = (!bk.reusable).then(|| format_sha256_hex(&bk.digest));
        let (uid, login, display) = resolve_wire_user(&guard.manifest, rec.user_id, &rec.tags);
        if self.state_path.is_some()
            && (is_durable_dyn || evicted_was_durable || consumed_digest.is_some())
        {
            if !guard.allow_durable_persist_with_bk(
                client_machine_key,
                Some(bk.digest),
                Instant::now(),
            ) {
                return (
                    WireRegisterResponse::rejected(REG_ERR_DURABLE_RATE_LIMITED),
                    false,
                );
            }
            let Ok(reacquired) = self.persist_override_with_rollback(
                guard,
                None,
                Some(&rec),
                evict_id,
                consumed_digest.as_deref(),
            ) else {
                return (
                    WireRegisterResponse::rejected(REG_ERR_PERSIST_FAILED),
                    false,
                );
            };
            guard = reacquired;
            if guard.key_to_id.contains_key(&node_key)
                || (evict_id != Some(new_id) && guard.nodes.contains_key(&new_id))
            {
                self.best_effort_restore_persisted_state(guard);
                return (
                    WireRegisterResponse::rejected(
                        "concurrent node registration conflicted during state persistence",
                    ),
                    false,
                );
            }
            let post_manifest = Arc::clone(&guard.manifest);
            let post_budget = remaining_dyn_route_budget(&guard, evict_id);
            let post_filtered = filter_advertised_routes_for_record(
                &rec,
                rec.advertised_routes.iter().copied(),
                &post_manifest,
                post_budget,
            );
            if rec.advertised_routes != post_filtered {
                rec.advertised_routes = post_filtered.clone();
                rec.hostinfo.routable_ips = post_filtered;
                if is_durable_dyn {
                    let Ok(reacquired2) = self.persist_override_with_rollback(
                        guard,
                        None,
                        Some(&rec),
                        evict_id,
                        consumed_digest.as_deref(),
                    ) else {
                        let rb = self.lock_inner();
                        self.best_effort_restore_persisted_state(rb);
                        return (
                            WireRegisterResponse::rejected(REG_ERR_PERSIST_FAILED),
                            false,
                        );
                    };
                    guard = reacquired2;
                }
            }
        }
        let extra_evict_info = evict_expired.map(|(eid, _, _)| {
            let had = guard
                .nodes
                .get(&eid)
                .is_some_and(|n| !n.candidate_approved_routes(&guard.manifest).is_empty());
            (eid, had)
        });
        if let Some((eid, enk, _)) = evict_expired {
            guard.key_to_id.remove(&enk);
            guard.nodes.remove(&eid);
            clear_ha_probe_state(&mut guard, eid, true);
            guard.map_update_buckets.remove(&eid);
        }
        guard.key_to_id.insert(node_key, new_id);
        guard.nodes.insert(new_id, rec);
        recompute_and_bump_isolated(&mut guard, &self.rev_tx, new_id, false, extra_evict_info);
        if let Some(digest) = consumed_digest.as_deref() {
            guard.consumed_bootstrap_digests.insert(digest.to_string());
        }
        drop(guard);
        self.auth_keys_notify.notify_one();
        (
            WireRegisterResponse::authorized(uid, &login, display.as_deref()),
            true,
        )
    }

    /// Fast read-only preflight check for `/machine/map` executed *before* reserving
    /// `session_sem` / `machine_limiter` or acquiring `async_write_lock`.
    pub fn preflight_map(
        &self,
        client_machine_key: MachinePublicKey,
        req: &WireMapRequest,
    ) -> Result<PreflightAuth, MapReject> {
        let Some(node_key) = req.node_key else {
            return Err(MapReject::BadRequest);
        };
        let guard = self.lock_inner();
        let Some(&node_id) = guard.key_to_id.get(&node_key) else {
            return Err(MapReject::Unauthorized);
        };
        let Some(orig_rec) = guard.nodes.get(&node_id) else {
            return Err(MapReject::Unauthorized);
        };
        if orig_rec.expired || !verify_machine_key(orig_rec, client_machine_key) {
            return Err(MapReject::Unauthorized);
        }
        if req.stream && orig_rec.active_stream_ids.len() >= HARD_MAX_INFLIGHT_STREAMS_PER_NODE {
            return Err(MapReject::TooManyStreams);
        }
        Ok(if orig_rec.is_static {
            PreflightAuth::Static
        } else {
            PreflightAuth::Dynamic
        })
    }

    /// Async wrapper for [`Self::apply_map_update`]. Pure `ReadOnly: true` polls enforce the
    /// per-node poll rate limit without acquiring `async_write_lock` or `spawn_blocking` so
    /// read-only pollers cannot starve writers (`[D-H03]`).
    pub async fn apply_map_update_async(
        self: &Arc<Self>,
        client_machine_key: MachinePublicKey,
        req: WireMapRequest,
    ) -> Result<i64, MapReject> {
        if req.read_only == Some(true) {
            return self.authorize_readonly_map_poll(client_machine_key, &req);
        }
        let rate_prechecked = {
            let mut guard = self.lock_inner();
            match try_apply_map_update_fast(
                &mut guard,
                &self.rev_tx,
                self.state_path.is_some(),
                self.reload_in_flight.load(Ordering::Acquire),
                self.durable_persists_in_flight.load(Ordering::Acquire) > 0,
                client_machine_key,
                &req,
            ) {
                FastMapOutcome::Done(res) => return res,
                FastMapOutcome::NeedsPersistPath { rate_prechecked } => rate_prechecked,
            }
        };
        self.yield_for_pending_reload().await;
        let _async_tx = self.async_write_lock.lock().await;
        if self.state_path.is_some() {
            let st = Arc::clone(self);
            tokio::task::spawn_blocking(move || {
                st.apply_map_update_inner(client_machine_key, &req, rate_prechecked)
            })
            .await
            .unwrap_or(Err(MapReject::PersistFailed))
        } else {
            self.apply_map_update_inner(client_machine_key, &req, rate_prechecked)
        }
    }

    fn authorize_readonly_map_poll(
        &self,
        client_machine_key: MachinePublicKey,
        req: &WireMapRequest,
    ) -> Result<i64, MapReject> {
        let Some(node_key) = req.node_key else {
            return Err(MapReject::BadRequest);
        };
        let mut guard = self.lock_inner();
        let Some(&node_id) = guard.key_to_id.get(&node_key) else {
            return Err(MapReject::Unauthorized);
        };
        let Some(orig_rec) = guard.nodes.get(&node_id) else {
            return Err(MapReject::Unauthorized);
        };
        if orig_rec.expired || !verify_machine_key(orig_rec, client_machine_key) {
            return Err(MapReject::Unauthorized);
        }
        if !guard.allow_map_mutation(node_id, Instant::now()) {
            return Err(MapReject::RateLimited);
        }
        Ok(node_id)
    }

    /// Apply a non-streaming `/machine/map` update (`Stream: false`).
    pub fn apply_map_update(
        &self,
        mk: MachinePublicKey,
        req: &WireMapRequest,
    ) -> Result<i64, MapReject> {
        self.apply_map_update_inner(mk, req, false)
    }

    fn apply_map_update_inner(
        &self,
        client_machine_key: MachinePublicKey,
        req: &WireMapRequest,
        rate_prechecked: bool,
    ) -> Result<i64, MapReject> {
        let Some(node_key) = req.node_key else {
            return Err(MapReject::BadRequest);
        };
        let _tx = self.lock_write();
        let mut guard = self.lock_inner();
        let Some(&node_id) = guard.key_to_id.get(&node_key) else {
            return Err(MapReject::Unauthorized);
        };
        let manifest = Arc::clone(&guard.manifest);
        let route_budget = remaining_dyn_route_budget(&guard, Some(node_id));
        let Some(orig_rec) = guard.nodes.get(&node_id) else {
            return Err(MapReject::Unauthorized);
        };
        if orig_rec.expired || !verify_machine_key(orig_rec, client_machine_key) {
            return Err(MapReject::Unauthorized);
        }
        let mut cand = orig_rec.clone();
        if !rate_prechecked && !guard.allow_map_mutation(node_id, Instant::now()) {
            return Err(MapReject::RateLimited);
        }
        let mut changed = false;
        let mut routes_changed = false;
        let mut durable_changed = false;
        if req.read_only != Some(true) {
            let prev_disco = cand.disco_key;
            let prev_derp = cand.home_derp;
            let prev_cap = cand.cap;
            let prev_adv_routes = cand.advertised_routes.clone();
            let disco_allowed = req
                .disco_key
                .is_none_or(|dk| !disco_key_cofactor_conflicts(&guard.nodes, dk, node_id));
            changed |= update_record_from_map_req(
                &mut cand,
                req,
                false,
                &manifest,
                route_budget,
                disco_allowed,
                &mut routes_changed,
            );
            if !cand.is_static
                && !cand.ephemeral
                && (routes_changed
                    || cand.advertised_routes != prev_adv_routes
                    || cand.disco_key != prev_disco
                    || cand.home_derp != prev_derp
                    || cand.cap != prev_cap)
            {
                durable_changed = true;
            }
        }
        let did_persist = self.state_path.is_some() && durable_changed;
        if did_persist {
            if !rate_prechecked
                && !cand.is_static
                && !guard.allow_durable_persist_with_bk(
                    client_machine_key,
                    cand.bootstrap_key_digest,
                    Instant::now(),
                )
            {
                return Err(MapReject::RateLimited);
            }
            let Ok(reacquired) =
                self.persist_override_with_rollback(guard, Some(node_id), Some(&cand), None, None)
            else {
                return Err(MapReject::PersistFailed);
            };
            guard = reacquired;
            if let Some(live) = guard.nodes.get_mut(&node_id) {
                live.persist_in_flight = false;
            }
        }
        if did_persist {
            let mut post_mutated = false;
            let post_manifest = Arc::clone(&guard.manifest);
            let post_route_budget = remaining_dyn_route_budget(&guard, Some(node_id));
            let disco_conflict_after_persist = cand
                .disco_key
                .is_some_and(|dk| disco_key_cofactor_conflicts(&guard.nodes, dk, node_id));
            if disco_conflict_after_persist {
                cand.disco_key = guard
                    .nodes
                    .get(&node_id)
                    .and_then(|live| live.disco_key)
                    .filter(|&dk| !disco_key_cofactor_conflicts(&guard.nodes, dk, node_id));
                post_mutated = true;
            }
            if !cand.is_static {
                let post_filtered = filter_advertised_routes_for_record(
                    &cand,
                    cand.advertised_routes.iter().copied(),
                    &post_manifest,
                    post_route_budget,
                );
                if cand.advertised_routes != post_filtered {
                    cand.advertised_routes = post_filtered.clone();
                    cand.hostinfo.routable_ips = post_filtered;
                    post_mutated = true;
                }
            }
            if post_mutated && !cand.is_static && !cand.ephemeral {
                let Ok(reacquired2) = self.persist_override_with_rollback(
                    guard,
                    Some(node_id),
                    Some(&cand),
                    None,
                    None,
                ) else {
                    let rb = self.lock_inner();
                    self.best_effort_restore_persisted_state(rb);
                    return Err(MapReject::PersistFailed);
                };
                guard = reacquired2;
            }
        }
        let post_manifest = Arc::clone(&guard.manifest);
        if let Some(live) = guard.nodes.get_mut(&node_id)
            && live.node_key == node_key
        {
            if cand.candidate_approved_routes(&post_manifest)
                != live.candidate_approved_routes(&post_manifest)
            {
                routes_changed = true;
            }
            commit_map_fields_onto_live(live, cand);
        }
        if routes_changed {
            drop(recompute_derived(&mut guard));
            bump_revision(&mut guard, &self.rev_tx);
        } else if changed {
            bump_revision_for_node(&mut guard, &self.rev_tx, Some(node_id));
        }
        Ok(node_id)
    }

    /// Async wrapper for [`Self::open_map_session`] serialized via `async_write_lock` +
    /// `spawn_blocking` when disk persistence is enabled.
    pub async fn open_map_session_async(
        self: &Arc<Self>,
        client_machine_key: MachinePublicKey,
        req: WireMapRequest,
    ) -> Result<
        (
            MapSessionGuard,
            mpsc::Receiver<String>,
            watch::Receiver<u64>,
        ),
        MapReject,
    > {
        let rate_prechecked = {
            let mut guard = self.lock_inner();
            match try_open_map_session_fast(
                &mut guard,
                &self.rev_tx,
                self.state_path.is_some(),
                self.reload_in_flight.load(Ordering::Acquire),
                self.durable_persists_in_flight.load(Ordering::Acquire) > 0,
                client_machine_key,
                &req,
                MAX_MAP_STREAMS_PER_NODE,
                HARD_MAX_INFLIGHT_STREAMS_PER_NODE,
                MAX_QUEUED_HA_PINGS_PER_STREAM,
            ) {
                FastMapOutcome::Done(res) => {
                    return res.map(|(node_id, node_key, stream_id, ping_rx, cancel_rx)| {
                        let rev_rx = self.rev_tx.subscribe();
                        (
                            MapSessionGuard {
                                state: Arc::clone(self),
                                node_id,
                                node_key,
                                client_machine_key,
                                stream_id,
                                cancel_rx,
                                dropped_flag: Arc::new(AtomicBool::new(false)),
                            },
                            ping_rx,
                            rev_rx,
                        )
                    });
                }
                FastMapOutcome::NeedsPersistPath { rate_prechecked } => rate_prechecked,
            }
        };
        self.yield_for_pending_reload().await;
        let _async_tx = self.async_write_lock.lock().await;
        if self.state_path.is_some() {
            let st = Arc::clone(self);
            tokio::task::spawn_blocking(move || {
                st.open_map_session_inner(client_machine_key, &req, rate_prechecked)
            })
            .await
            .unwrap_or(Err(MapReject::PersistFailed))
        } else {
            self.open_map_session_inner(client_machine_key, &req, rate_prechecked)
        }
    }

    /// Register a streaming `/machine/map` (`Stream: true`) long-poll session.
    pub fn open_map_session(
        self: &Arc<Self>,
        client_machine_key: MachinePublicKey,
        req: &WireMapRequest,
    ) -> Result<
        (
            MapSessionGuard,
            mpsc::Receiver<String>,
            watch::Receiver<u64>,
        ),
        MapReject,
    > {
        self.open_map_session_inner(client_machine_key, req, false)
    }

    fn open_map_session_inner(
        self: &Arc<Self>,
        client_machine_key: MachinePublicKey,
        req: &WireMapRequest,
        rate_prechecked: bool,
    ) -> Result<
        (
            MapSessionGuard,
            mpsc::Receiver<String>,
            watch::Receiver<u64>,
        ),
        MapReject,
    > {
        let Some(node_key) = req.node_key else {
            return Err(MapReject::BadRequest);
        };
        let _tx = self.lock_write();
        let mut guard = self.lock_inner();
        let Some(&node_id) = guard.key_to_id.get(&node_key) else {
            return Err(MapReject::Unauthorized);
        };
        let manifest = Arc::clone(&guard.manifest);
        let route_budget = remaining_dyn_route_budget(&guard, Some(node_id));
        let Some(orig_rec) = guard.nodes.get(&node_id) else {
            return Err(MapReject::Unauthorized);
        };
        if orig_rec.expired || !verify_machine_key(orig_rec, client_machine_key) {
            return Err(MapReject::Unauthorized);
        }
        if orig_rec.active_stream_ids.len() >= HARD_MAX_INFLIGHT_STREAMS_PER_NODE {
            return Err(MapReject::TooManyStreams);
        }
        let mut cand = orig_rec.clone();
        if !rate_prechecked && !guard.allow_map_stream_open(node_id, Instant::now()) {
            return Err(MapReject::RateLimited);
        }
        cand.last_seen = Some(Utc::now());
        let mut routes_changed = false;
        let mut map_changed = false;
        let mut durable_changed = false;
        if req.read_only != Some(true) {
            let prev_disco = cand.disco_key;
            let prev_derp = cand.home_derp;
            let prev_cap = cand.cap;
            let prev_adv_routes = cand.advertised_routes.clone();
            let disco_allowed = req
                .disco_key
                .is_none_or(|dk| !disco_key_cofactor_conflicts(&guard.nodes, dk, node_id));
            map_changed |= update_record_from_map_req(
                &mut cand,
                req,
                true,
                &manifest,
                route_budget,
                disco_allowed,
                &mut routes_changed,
            );
            if !cand.is_static
                && !cand.ephemeral
                && (routes_changed
                    || cand.advertised_routes != prev_adv_routes
                    || cand.disco_key != prev_disco
                    || cand.home_derp != prev_derp
                    || cand.cap != prev_cap)
            {
                durable_changed = true;
            }
        }

        let did_persist = self.state_path.is_some() && durable_changed;
        if did_persist {
            if !rate_prechecked
                && !cand.is_static
                && !guard.allow_durable_persist_with_bk(
                    client_machine_key,
                    cand.bootstrap_key_digest,
                    Instant::now(),
                )
            {
                return Err(MapReject::RateLimited);
            }
            let Ok(reacquired) =
                self.persist_override_with_rollback(guard, Some(node_id), Some(&cand), None, None)
            else {
                return Err(MapReject::PersistFailed);
            };
            guard = reacquired;
            if let Some(live) = guard.nodes.get_mut(&node_id) {
                live.persist_in_flight = false;
            }
        }
        if did_persist {
            let mut post_mutated = false;
            let post_manifest = Arc::clone(&guard.manifest);
            let post_route_budget = remaining_dyn_route_budget(&guard, Some(node_id));
            let disco_conflict_after_persist = cand
                .disco_key
                .is_some_and(|dk| disco_key_cofactor_conflicts(&guard.nodes, dk, node_id));
            if disco_conflict_after_persist {
                cand.disco_key = guard
                    .nodes
                    .get(&node_id)
                    .and_then(|live| live.disco_key)
                    .filter(|&dk| !disco_key_cofactor_conflicts(&guard.nodes, dk, node_id));
                post_mutated = true;
            }
            if !cand.is_static {
                let post_filtered = filter_advertised_routes_for_record(
                    &cand,
                    cand.advertised_routes.iter().copied(),
                    &post_manifest,
                    post_route_budget,
                );
                if cand.advertised_routes != post_filtered {
                    cand.advertised_routes = post_filtered.clone();
                    cand.hostinfo.routable_ips = post_filtered;
                    post_mutated = true;
                }
            }
            if post_mutated && !cand.is_static && !cand.ephemeral {
                let Ok(reacquired2) = self.persist_override_with_rollback(
                    guard,
                    Some(node_id),
                    Some(&cand),
                    None,
                    None,
                ) else {
                    let rb = self.lock_inner();
                    self.best_effort_restore_persisted_state(rb);
                    return Err(MapReject::PersistFailed);
                };
                guard = reacquired2;
            }
        }
        let post_manifest = Arc::clone(&guard.manifest);
        let stream_id = guard.next_stream_id;
        guard.next_stream_id = guard.next_stream_id.wrapping_add(1);
        let was_online = {
            let Some(live) = guard.nodes.get_mut(&node_id) else {
                return Err(MapReject::Unauthorized);
            };
            live.persist_in_flight = false;
            if live.node_key != node_key
                || live.expired
                || !verify_machine_key(live, client_machine_key)
            {
                return Err(MapReject::Unauthorized);
            }
            if live.active_stream_ids.len() >= HARD_MAX_INFLIGHT_STREAMS_PER_NODE {
                return Err(MapReject::TooManyStreams);
            }
            if cand.candidate_approved_routes(&post_manifest)
                != live.candidate_approved_routes(&post_manifest)
            {
                routes_changed = true;
            }
            let prev_online = live.is_online();
            commit_map_fields_onto_live(live, cand);
            live.last_seen = Some(Utc::now());
            live.active_stream_ids.insert(stream_id);
            prev_online
        };

        let existing_sids: Vec<u64> = guard
            .stream_ping_senders
            .iter()
            .filter_map(|(&sid, &(nid, _))| (nid == node_id).then_some(sid))
            .collect();
        if existing_sids.len() >= MAX_MAP_STREAMS_PER_NODE {
            let evict_n = existing_sids.len() + 1 - MAX_MAP_STREAMS_PER_NODE;
            for sid in existing_sids.into_iter().take(evict_n) {
                evict_stream_signal(&mut guard, sid);
            }
        }

        let (ping_tx, ping_rx) = mpsc::channel(MAX_QUEUED_HA_PINGS_PER_STREAM);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        guard
            .stream_ping_senders
            .insert(stream_id, (node_id, ping_tx));
        guard.stream_cancels.insert(stream_id, (node_id, cancel_tx));

        if !was_online {
            handle_node_online_transition(&mut guard, &self.rev_tx, node_id, routes_changed);
        } else if routes_changed {
            drop(recompute_derived(&mut guard));
            bump_revision(&mut guard, &self.rev_tx);
        } else if map_changed {
            bump_revision_for_node(&mut guard, &self.rev_tx, Some(node_id));
        }
        let rev_rx = self.rev_tx.subscribe();
        Ok((
            MapSessionGuard {
                state: Arc::clone(self),
                node_id,
                node_key,
                client_machine_key,
                stream_id,
                cancel_rx,
                dropped_flag: Arc::new(AtomicBool::new(false)),
            },
            ping_rx,
            rev_rx,
        ))
    }

    fn close_map_session(&self, node_id: i64, expected_node_key: NodePublicKey, stream_id: u64) {
        let mut guard = self.lock_inner();
        guard.stream_ping_senders.remove(&stream_id);
        guard.stream_cancels.remove(&stream_id);
        let mut went_offline = false;
        let mut remove_ephemeral_key = None;
        let mut removed_ephemeral_had_routes = false;
        let manifest = Arc::clone(&guard.manifest);
        if let Some(rec) = guard.nodes.get_mut(&node_id)
            && rec.active_stream_ids.remove(&stream_id)
        {
            rec.last_seen = Some(Utc::now());
            if rec.active_stream_ids.is_empty() {
                went_offline = true;
                if rec.node_key == expected_node_key
                    && rec.ephemeral
                    && !rec.is_static
                    && !rec.persist_in_flight
                {
                    removed_ephemeral_had_routes =
                        !rec.candidate_approved_routes(&manifest).is_empty();
                    remove_ephemeral_key = Some(rec.node_key);
                }
            }
        }
        let removed_ephemeral = remove_ephemeral_key.is_some();
        if let Some(k) = remove_ephemeral_key {
            guard.key_to_id.remove(&k);
            guard.nodes.remove(&node_id);
            guard.map_update_buckets.remove(&node_id);
            clear_ha_probe_state(&mut guard, node_id, false);
        }
        if went_offline {
            clear_ha_probe_state(&mut guard, node_id, false);
            if removed_ephemeral {
                recompute_and_bump_isolated(
                    &mut guard,
                    &self.rev_tx,
                    node_id,
                    removed_ephemeral_had_routes,
                    None,
                );
            } else {
                handle_node_online_transition(&mut guard, &self.rev_tx, node_id, false);
            }
        }
        drop(guard);
        if removed_ephemeral {
            self.auth_keys_notify.notify_one();
        }
    }

    /// Fast visibility check: returns `true` if the transition `prev_rev -> cur_rev` was a single
    /// non-policy node mutation on a node that is neither `session.node_id` nor visible to it,
    /// allowing the session's map stream to skip building/compressing an identical full netmap.
    pub fn can_skip_single_node_rev(
        &self,
        prev_rev: u64,
        cur_rev: u64,
        session: &MapSessionGuard,
        visible_peers: &BTreeSet<i64>,
    ) -> bool {
        crate::state_helpers::can_skip_single_node_rev_inner(
            &self.lock_inner(),
            prev_rev,
            cur_rev,
            session.node_id,
            visible_peers,
        )
    }

    /// Build either a full `WireMapResponse` snapshot (on the initial frame or after a `policy_rev`
    /// change) or a compact incremental `PeersChanged` / `PeersRemoved` delta for a live
    /// `/machine/map` stream.
    ///
    /// Returns `Err(())` when the session's node was removed, re-ID'd, expired, or had its
    /// `MachinePublicKey` rotated; returns `Ok(None)` when no visible peer or self field changed.
    #[allow(clippy::result_unit_err)]
    pub fn build_map_stream_update(
        &self,
        session: &MapSessionGuard,
        cur_rev: u64,
        cursor: &mut MapStreamCursor,
    ) -> Result<Option<WireMapResponse>, ()> {
        let guard = self.lock_inner();
        let _ = cur_rev;
        build_map_stream_update_inner(&guard, session.node_id, (session.node_key, session.client_machine_key), cursor)
    }

    /// Build a `WireMapResponse` for a live `/machine/map` stream, returning `None` immediately if
    /// the node was removed, re-ID'd, expired, or had its `MachinePublicKey` rotated on `SIGHUP`.
    pub fn build_map_response_for_session(
        &self,
        session: &MapSessionGuard,
        prev_visible_peers: &mut BTreeSet<i64>,
    ) -> Option<WireMapResponse> {
        self.build_map_response_checked(
            session.node_id,
            Some((session.node_key, session.client_machine_key)),
            prev_visible_peers,
        )
    }

    /// Build a complete `WireMapResponse` for `recipient_id`, verifying the node still matches
    /// `(expected_node_key, expected_machine_key)` so a non-streaming response cannot return a
    /// map for a node whose key or machine binding changed concurrently.
    pub fn build_map_response_for_identity(
        &self,
        recipient_id: i64,
        expected_node_key: NodePublicKey,
        expected_machine_key: MachinePublicKey,
        prev_visible_peers: &mut BTreeSet<i64>,
    ) -> Option<WireMapResponse> {
        self.build_map_response_checked(
            recipient_id,
            Some((expected_node_key, expected_machine_key)),
            prev_visible_peers,
        )
    }

    /// Build a complete `WireMapResponse` for `recipient_id`, emitting `PeersRemoved` tombstones
    /// whenever previously visible peers are removed (including transitions to zero visible peers).
    pub fn build_map_response_for(
        &self,
        recipient_id: i64,
        prev_visible_peers: &mut BTreeSet<i64>,
    ) -> Option<WireMapResponse> {
        self.build_map_response_checked(recipient_id, None, prev_visible_peers)
    }

    fn build_map_response_checked(
        &self,
        recipient_id: i64,
        expected_identity: Option<(NodePublicKey, MachinePublicKey)>,
        prev_visible_peers: &mut BTreeSet<i64>,
    ) -> Option<WireMapResponse> {
        let guard = self.lock_inner();
        build_map_response_checked_inner(
            &guard,
            recipient_id,
            expected_identity,
            prev_visible_peers,
        )
    }

    /// Expire timed-out HA router probes (triggering immediate `PrimaryRoutes` failover), reap
    /// stale unstreamed `ephemeral` registrations, and dispatch fresh `PingRequest` probe IDs.
    pub fn tick_ha_probes(&self) {
        let reaped = {
            let mut guard = self.lock_inner();
            tick_ha_probes_inner(&mut guard, &self.rev_tx, &self.rng, MAX_PENDING_HA_PROBES)
        };
        if reaped {
            self.auth_keys_notify.notify_one();
        }
    }

    /// Pre-flight check whether `token` matches an active HA probe owned by `caller_machine_key`
    /// without mutating state, returning the router's [`PreflightAuth`] tier (`Static` / `Dynamic`).
    pub fn can_accept_ha_pong(
        &self,
        token: &str,
        caller_machine_key: Option<MachinePublicKey>,
    ) -> Option<PreflightAuth> {
        crate::state_helpers::can_accept_ha_pong_inner(
            &self.lock_inner(),
            token,
            caller_machine_key,
        )
    }

    /// Record a `HEAD /machine/ping-response?id=<token>` callback from an HA router.
    pub fn record_ha_pong(
        &self,
        token: &str,
        caller_machine_key: Option<MachinePublicKey>,
    ) -> bool {
        self.record_ha_pong_from_ip(token, caller_machine_key, None)
    }

    pub fn record_ha_pong_from_ip(
        &self,
        token: &str,
        caller_machine_key: Option<MachinePublicKey>,
        caller_ip: Option<IpAddr>,
    ) -> bool {
        let mut guard = self.lock_inner();
        record_ha_pong_inner(
            &mut guard,
            &self.rev_tx,
            token,
            caller_machine_key,
            caller_ip,
        )
    }

    /// Whether `mk` still backs an authorized static manifest entry or non-expired dynamic node
    /// (`[H-04]`).
    pub fn has_active_authorized_machine(&self, mk: &MachinePublicKey) -> bool {
        has_active_authorized_machine_inner(&self.lock_inner(), mk)
    }

    /// Whether `mk` remains authorized for the specific preflight connection tier (`[M-02]`):
    /// a `Static`-tier session requires an active static node/manifest entry so revoking a static
    /// node immediately evicts its static-reserved connection even if `mk` also owns a dynamic node.
    pub fn has_active_authorized_machine_for_tier(
        &self,
        mk: &MachinePublicKey,
        tier: PreflightAuth,
    ) -> bool {
        has_active_authorized_machine_for_tier_inner(&self.lock_inner(), mk, tier)
    }

    /// Verify internal `nodes <-> key_to_id` bijection and IPv4 uniqueness invariants (used by
    /// unit tests and stateful fuzzing).
    pub fn assert_invariants(&self) {
        let guard = self.lock_inner();
        assert_invariants_inner(&guard);
    }
}
