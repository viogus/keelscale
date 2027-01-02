//! Thread-safe in-memory TS2021 control-plane state, zero-reauth static + `bootstrap_keys`
//! registration, `SIGHUP` manifest reconciliation, HA router `PrimaryRoutes` failover, and
//! per-recipient `WireMapResponse` synthesis.

mod map_session;
mod register;

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    net::IpAddr,
    path::PathBuf,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
};

use chrono::Utc;
use ring::rand::SystemRandom;
use tokio::sync::{Notify, watch};
use ts_keys::{MachinePublicKey, NodePublicKey};

pub use map_session::{MAX_MAP_STREAMS_PER_NODE, MapReject, MapSessionGuard, MapStreamCursor};
pub(crate) use register::{REG_ERR_DURABLE_RATE_LIMITED, classify_register_error};

use super::{
    manifest::ValidatedManifest,
    persist::{PersistedControlState, load_persisted_state, save_persisted_state},
    policy::CompiledTailnetPolicy,
    state_helpers::{
        InnerState, NodeRecord, assert_invariants_inner, build_persisted_state,
        build_persisted_state_with_override, bump_revision, clear_ha_probe_state,
        has_active_authorized_machine_for_tier_inner, has_active_authorized_machine_inner,
        recompute_derived, record_ha_pong_inner, restore_persisted_dynamic_nodes,
        tick_ha_probes_inner,
    },
    wire::WireHostInfo,
};

pub(super) const DEFAULT_NODE_CAP: u16 = 109;
pub(super) const MAX_DYNAMIC_NODES: usize = 4096;
const MAX_PENDING_HA_PROBES: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreflightAuth {
    Static,
    Dynamic,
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
    pub(super) ha_wake: Notify,
    pub(super) revocation_wake: Notify,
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
                node_cache_gen: 1,
                derived_cache: Default::default(),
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
            ha_multi_owner_routers: Vec::new(),
            topology_route_gen: 1,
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
            ha_wake: Notify::new(),
            revocation_wake: Notify::new(),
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
            let wake_ha = if let Some(id) = existing_id {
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
                crate::state_ha::needs_ha_tick_inner(&rb)
            } else {
                let mut rb = self.lock_inner();
                if let Some(digest) = newly_inserted_digest.as_deref() {
                    rb.consumed_bootstrap_digests.remove(digest);
                }
                crate::state_ha::needs_ha_tick_inner(&rb)
            };
            if notify_auth_keys {
                self.auth_keys_notify.notify_one();
                self.revocation_wake.notify_one();
            }
            self.notify_ha_if_needed(wake_ha);
            return Err(err);
        }
        let guard = self.lock_inner();
        Ok(guard)
    }
    fn best_effort_restore_persisted_state(&self, guard: MutexGuard<'_, InnerState>) {
        let wake_ha = crate::state_ha::needs_ha_tick_inner(&guard);
        if self.state_path.is_none() {
            drop(guard);
            self.notify_ha_if_needed(wake_ha);
            return;
        }
        let snap = build_persisted_state(&guard);
        drop(guard);
        self.notify_ha_if_needed(wake_ha);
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

    /// Notifier woken whenever [`Self::needs_ha_tick`] transitions to `true` (`RES-05`).
    pub fn ha_wake_notifier(&self) -> &Notify {
        &self.ha_wake
    }

    /// Notifier woken whenever a node or machine binding is revoked/expired/removed so the parked
    /// HA maintenance task immediately evicts unauthorized `MachineSessionLimiter` slots.
    pub fn revocation_wake_notifier(&self) -> &Notify {
        &self.revocation_wake
    }

    /// Returns `true` iff periodic 500ms HA probing or unstreamed-ephemeral reaping is required.
    pub fn needs_ha_tick(&self) -> bool {
        crate::state_ha::needs_ha_tick_inner(&self.lock_inner())
    }

    pub(crate) fn notify_ha_if_needed(&self, active: bool) {
        if active {
            self.ha_wake.notify_one();
        }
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

    /// Expire timed-out HA router probes (triggering immediate `PrimaryRoutes` failover), reap
    /// stale unstreamed `ephemeral` registrations, and dispatch fresh `PingRequest` probe IDs.
    pub fn tick_ha_probes(&self) {
        self.tick_ha_probes_with_wake(true);
    }

    /// Variant of [`Self::tick_ha_probes`] called from the HA maintenance loop right before
    /// `evict_unauthorized`, skipping a redundant self-notification on `revocation_wake`.
    pub(crate) fn tick_ha_probes_for_ha_loop(&self) {
        self.tick_ha_probes_with_wake(false);
    }

    fn tick_ha_probes_with_wake(&self, notify_revocation: bool) {
        let reaped = {
            let mut guard = self.lock_inner();
            tick_ha_probes_inner(&mut guard, &self.rev_tx, &self.rng, MAX_PENDING_HA_PROBES)
        };
        if reaped {
            self.auth_keys_notify.notify_one();
            if notify_revocation {
                self.revocation_wake.notify_one();
            }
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
