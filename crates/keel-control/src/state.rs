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
    manifest::{
        MAX_SAFE_ENTITY_ID, ValidatedManifest, is_invalid_tailnet_v6, is_reserved_tailnet_v4,
        parse_sha256_hex, validate_non_exit_route,
    },
    persist::{
        PersistedControlState, PersistedDynamicNode, load_persisted_state, save_persisted_state,
    },
    policy::{CompiledTailnetPolicy, PolicyNode, compile_policy},
    state_helpers::{
        FastMapOutcome, FastRegisterOutcome, InnerState, MAX_REGISTER_AUTH_KEY_BYTES,
        MAX_TOTAL_DYNAMIC_ADVERTISED_ROUTES, NodeRecord, UNSTREAMED_EPHEMERAL_TTL_SECS,
        allocate_dynamic_ipv4, allocate_dynamic_ipv6, allocate_next_node_id,
        apply_hostinfo_to_record, assert_invariants_inner, bootstrap_key_allows_node_key,
        bootstrap_principal_matches_record, build_map_response_checked_inner,
        build_persisted_state, build_persisted_state_from_nodes,
        build_persisted_state_with_override, bump_revision, bump_revision_for_node,
        check_dyn_active_quotas, check_dyn_active_quotas_excluding_stale,
        check_or_select_bk_retained_eviction, clear_ha_probe_state, commit_cand_onto_live,
        commit_map_fields_onto_live, elect_primary_routes, evict_stream_signal,
        filter_advertised_routes_for_record, match_bootstrap_key_digest,
        reap_and_sync_unstreamed_ephemerals, recompute_derived, record_ha_pong_inner,
        remaining_dyn_route_budget, resolve_wire_user, select_expired_dyn_eviction,
        sha256_auth_secret, tick_ha_probes_inner, try_apply_map_update_fast,
        try_open_map_session_fast, try_register_existing_fast, unique_node_name,
        update_record_from_map_req, validate_static_tofu_bootstrap, verify_machine_key,
    },
    wire::{
        WireHostInfo, WireMapRequest, WireMapResponse, WireRegisterRequest, WireRegisterResponse,
    },
};

const DEFAULT_NODE_CAP: u16 = 109;
const MAX_DYNAMIC_NODES: usize = 4096;
const MAX_PENDING_HA_PROBES: usize = 512;
const MAX_QUEUED_HA_PINGS_PER_STREAM: usize = 8;
/// Max concurrent active `/machine/map` (`Stream: true`) sessions per node (oldest evicted).
pub const MAX_MAP_STREAMS_PER_NODE: usize = 2;
/// Hard ceiling on in-flight `/machine/map` (`Stream: true`) guards per node before async drop.
const HARD_MAX_INFLIGHT_STREAMS_PER_NODE: usize = 6;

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

pub struct ControlState {
    /// Fair async queue serializing Tokio writers before `spawn_blocking` `fsync`.
    async_write_lock: tokio::sync::Mutex<()>,
    /// Serializes mutators so persistence never races while `inner` stays unlocked on `fsync`.
    write_lock: Mutex<()>,
    inner: Mutex<InnerState>,
    rev_tx: watch::Sender<u64>,
    auth_keys_notify: Notify,
    external_base_url: Option<String>,
    state_path: Option<PathBuf>,
    persist_healthy: AtomicBool,
    auth_keys_healthy: AtomicBool,
    reload_in_flight: AtomicBool,
    pending_reloads: std::sync::atomic::AtomicUsize,
    reload_done: Notify,
    rng: SystemRandom,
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
        let manifest_arc = Arc::new(manifest);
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
                    .filter(|mk| mk.to_bytes().iter().any(|&b| b != 0))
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
            let active_bk_by_digest: HashMap<[u8; 32], &super::manifest::ResolvedBootstrapKey> =
                manifest_arc
                    .bootstrap_keys
                    .iter()
                    .map(|bk| (bk.digest, bk))
                    .collect();
            let mut next_id = nodes
                .keys()
                .next_back()
                .copied()
                .unwrap_or(0)
                .saturating_add(1);
            let mut restored_dynamic = 0usize;
            let mut total_dyn_routes = 0usize;

            // Prioritize active (`!expired`) dynamic nodes ahead of `expired` ones so expired
            // records can never crowd out active nodes if a file approaches `MAX_DYNAMIC_NODES`.
            let mut ordered_pd: Vec<&PersistedDynamicNode> = ps
                .dynamic_nodes
                .iter()
                .filter(|pd| !pd.expired)
                .chain(ps.dynamic_nodes.iter().filter(|pd| pd.expired))
                .collect();
            ordered_pd.sort_by_key(|pd| (pd.expired, pd.id));

            for pd in ordered_pd {
                if restored_dynamic >= MAX_DYNAMIC_NODES {
                    break;
                }
                if pd.node_key.to_bytes().iter().all(|&b| b == 0)
                    || pd.machine_key.to_bytes().iter().all(|&b| b == 0)
                {
                    continue;
                }
                let Ok(digest) = parse_sha256_hex(&pd.bootstrap_key_sha256) else {
                    continue;
                };
                let Some(bk) = active_bk_by_digest.get(&digest) else {
                    continue;
                };
                if bk.ephemeral || !bootstrap_key_allows_node_key(bk, pd.node_key) {
                    continue;
                }
                if key_to_id.contains_key(&pd.node_key)
                    || is_reserved_tailnet_v4(pd.ipv4)
                    || used_v4.contains(&pd.ipv4)
                    || !manifest_arc.raw.ipv4_pool.trunc().contains(&pd.ipv4)
                    || pd.ipv6.is_some_and(|v6| {
                        is_invalid_tailnet_v6(v6)
                            || used_v6.contains(&v6)
                            || manifest_arc
                                .raw
                                .ipv6_pool
                                .is_some_and(|pool6| !pool6.trunc().contains(&v6))
                    })
                {
                    continue;
                }

                let id = if (1..=MAX_SAFE_ENTITY_ID).contains(&pd.id) && !nodes.contains_key(&pd.id)
                {
                    next_id = next_id.max(pd.id.saturating_add(1));
                    pd.id
                } else {
                    while nodes.contains_key(&next_id) {
                        let Some(bumped) =
                            next_id.checked_add(1).filter(|&v| v <= MAX_SAFE_ENTITY_ID)
                        else {
                            break;
                        };
                        next_id = bumped;
                    }
                    if !(1..=MAX_SAFE_ENTITY_ID).contains(&next_id) || nodes.contains_key(&next_id)
                    {
                        continue;
                    }
                    let assigned = next_id;
                    next_id = next_id.saturating_add(1);
                    assigned
                };
                let name = unique_node_name(&pd.name, &used_names, id);
                let disco_key = pd
                    .disco_key
                    .filter(|dk| dk.to_bytes().iter().any(|&b| b != 0));
                let home_derp = pd.home_derp.filter(|&r| r > 0);
                let mut rec = NodeRecord {
                    id,
                    is_static: false,
                    allow_tofu: false,
                    ephemeral: false,
                    bootstrap_key_digest: Some(digest),
                    name: name.clone(),
                    user_id: bk.user_id,
                    node_key: pd.node_key,
                    pinned_machine_key: None,
                    bound_machine_key: Some(pd.machine_key),
                    disco_key,
                    ipv4: pd.ipv4,
                    ipv6: pd.ipv6,
                    tags: bk.tags.clone(),
                    static_approved_routes: bk.auto_approve_routes.clone(),
                    advertised_routes: Vec::new(),
                    has_reported_hostinfo: false,
                    hostinfo: WireHostInfo::default(),
                    endpoints: Vec::new(),
                    home_derp,
                    cap: if pd.cap > 0 { pd.cap } else { DEFAULT_NODE_CAP },
                    created: pd.created,
                    last_seen: pd.last_seen,
                    active_stream_ids: BTreeSet::new(),
                    persist_in_flight: false,
                    expired: pd.expired,
                };
                let rem_approved =
                    MAX_TOTAL_DYNAMIC_ADVERTISED_ROUTES.saturating_sub(total_dyn_routes);
                let clean_routes = filter_advertised_routes_for_record(
                    &rec,
                    pd.advertised_routes.iter().copied(),
                    &manifest_arc,
                    rem_approved,
                );
                rec.has_reported_hostinfo = !clean_routes.is_empty();
                rec.advertised_routes = clean_routes.clone();
                rec.hostinfo.routable_ips = clean_routes;
                total_dyn_routes += rec.candidate_approved_routes(&manifest_arc).len();
                used_v4.insert(rec.ipv4);
                if let Some(v6) = rec.ipv6 {
                    used_v6.insert(v6);
                }
                used_names.insert(name);
                key_to_id.insert(rec.node_key, rec.id);
                nodes.insert(rec.id, rec);
                restored_dynamic += 1;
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
            register_machine_buckets: HashMap::new(),
            register_bk_buckets: HashMap::new(),
            last_single_node_rev: None,
            next_stream_id: 1,
            revision: 1,
        };
        recompute_derived(&mut inner)?;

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

    fn lock_write(&self) -> MutexGuard<'_, ()> {
        self.write_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Write a candidate `PersistedControlState` to disk while the caller holds `write_lock` (and
    /// NOT `inner`), flipping `persist_healthy` to `true` on success or `false` on error.
    fn persist_candidate_state(&self, doc: &PersistedControlState) -> Result<(), String> {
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
    ) -> Result<MutexGuard<'a, InnerState>, String> {
        let snap = build_persisted_state_with_override(&guard, cand, delete_id);
        if let Some(id) = existing_id
            && let Some(r) = guard.nodes.get_mut(&id)
        {
            r.persist_in_flight = true;
        }
        drop(guard);
        if let Err(err) = self.persist_candidate_state(&snap) {
            let mut notify_auth_keys = false;
            if let Some(id) = existing_id {
                let mut rb = self.lock_inner();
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
            }
            if notify_auth_keys {
                self.auth_keys_notify.notify_one();
            }
            return Err(err);
        }
        Ok(self.lock_inner())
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

    /// Atomically reconcile a freshly validated `tailnet.hujson` onto live state without dropping
    /// active Noise/HTTP2 `/machine/map` streams, then push delta/full netmaps to all connected
    /// nodes.
    pub fn reload_manifest(&self, next: ValidatedManifest) -> Result<(), String> {
        struct ReloadFlagGuard<'a>(&'a AtomicBool);
        impl Drop for ReloadFlagGuard<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        let _tx = self.lock_write();
        let now = Utc::now();
        let next_arc = Arc::new(next);
        let mut guard = self.lock_inner();
        self.reload_in_flight.store(true, Ordering::Release);
        let _reload_guard = ReloadFlagGuard(&self.reload_in_flight);

        // Snapshot dynamic nodes (active first, then expired, matching `build_from_loaded_state`)
        // so `bootstrap_keys` enrollments survive `SIGHUP` consistently when their enrolling
        // `bootstrap_keys` entry remains present in the new manifest.
        let mut dynamic_prev: Vec<NodeRecord> = guard
            .nodes
            .values()
            .filter(|n| !n.is_static)
            .cloned()
            .collect();
        dynamic_prev.sort_by_key(|n| (n.expired, n.id));

        // Index ONLY previous static manifest nodes by `node_key` so live static endpoints, disco
        // keys, and TOFU `bound_machine_key` bindings transfer across `SIGHUP` without ever
        // allowing a prior dynamic node to donate its `MachinePublicKey` onto a newly declared
        // unpinned static node.
        let prev_static_by_key: HashMap<NodePublicKey, NodeRecord> = guard
            .nodes
            .values()
            .filter(|n| n.is_static)
            .map(|n| (n.node_key, n.clone()))
            .collect();

        let active_bk_by_digest: HashMap<[u8; 32], &super::manifest::ResolvedBootstrapKey> =
            next_arc
                .bootstrap_keys
                .iter()
                .map(|bk| (bk.digest, bk))
                .collect();

        let mut new_nodes = BTreeMap::new();
        let mut new_key_to_id = HashMap::new();
        let mut id_remap: HashMap<i64, i64> = HashMap::new();
        let mut used_v4 = HashSet::new();
        let mut used_v6 = HashSet::new();
        let mut used_names = HashSet::new();

        for sn in &next_arc.nodes {
            if !(1..=MAX_SAFE_ENTITY_ID).contains(&sn.id) || new_nodes.contains_key(&sn.id) {
                return Err(format!("invalid or duplicate static node id {}", sn.id));
            }
            if new_key_to_id.contains_key(&sn.node_key) {
                return Err(format!("duplicate static node_key on '{}'", sn.name));
            }
            let prev = prev_static_by_key.get(&sn.node_key);
            let next_bound_mk = sn
                .machine_key
                .or_else(|| prev.and_then(|p| p.bound_machine_key));
            let machine_key_preserved =
                prev.is_some_and(|p| p.effective_machine_key() == next_bound_mk);
            if let Some(p) = prev
                && machine_key_preserved
                && p.id == sn.id
            {
                id_remap.insert(p.id, sn.id);
            }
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
                bound_machine_key: next_bound_mk,
                disco_key: prev
                    .filter(|_| machine_key_preserved)
                    .and_then(|p| p.disco_key),
                ipv4: sn.ipv4,
                ipv6: sn.ipv6,
                tags: sn.tags.clone(),
                static_approved_routes: sn.approved_routes.clone(),
                advertised_routes: prev
                    .filter(|_| machine_key_preserved)
                    .map(|p| p.advertised_routes.clone())
                    .unwrap_or_default(),
                has_reported_hostinfo: prev
                    .filter(|_| machine_key_preserved)
                    .is_some_and(|p| p.has_reported_hostinfo),
                hostinfo: prev
                    .filter(|_| machine_key_preserved)
                    .map(|p| p.hostinfo.clone())
                    .unwrap_or_default(),
                endpoints: prev
                    .filter(|_| machine_key_preserved)
                    .map(|p| p.endpoints.clone())
                    .unwrap_or_default(),
                home_derp: prev
                    .filter(|_| machine_key_preserved)
                    .and_then(|p| p.home_derp),
                cap: prev.map(|p| p.cap).unwrap_or(DEFAULT_NODE_CAP),
                created: prev.map(|p| p.created).unwrap_or(now),
                last_seen: prev.and_then(|p| p.last_seen),
                active_stream_ids: prev
                    .filter(|p| machine_key_preserved && p.id == sn.id)
                    .map(|p| p.active_stream_ids.clone())
                    .unwrap_or_default(),
                persist_in_flight: false,
                expired: false,
            };
            used_v4.insert(rec.ipv4);
            if let Some(v6) = rec.ipv6 {
                used_v6.insert(v6);
            }
            used_names.insert(rec.name.clone());
            new_key_to_id.insert(rec.node_key, rec.id);
            new_nodes.insert(rec.id, rec);
        }

        let mut next_id = new_nodes
            .keys()
            .next_back()
            .copied()
            .unwrap_or(0)
            .saturating_add(1);
        let mut kept_dynamic = 0usize;
        for mut dyn_rec in dynamic_prev {
            if kept_dynamic >= MAX_DYNAMIC_NODES {
                break;
            }
            let Some(digest) = dyn_rec.bootstrap_key_digest else {
                continue;
            };
            let Some(bk) = active_bk_by_digest.get(&digest) else {
                continue;
            };
            if !bootstrap_key_allows_node_key(bk, dyn_rec.node_key) {
                continue;
            }
            // If an offline durable node's bootstrap key is switched to `ephemeral: true` on
            // `SIGHUP` while it has zero open streams, purge it immediately rather than stranding
            // an unstreamed ephemeral zombie in memory.
            if bk.ephemeral && !dyn_rec.ephemeral && dyn_rec.active_stream_ids.is_empty() {
                continue;
            }
            if new_key_to_id.contains_key(&dyn_rec.node_key)
                || used_v4.contains(&dyn_rec.ipv4)
                || !next_arc.raw.ipv4_pool.trunc().contains(&dyn_rec.ipv4)
                || dyn_rec.ipv6.is_some_and(|v6| {
                    used_v6.contains(&v6)
                        || next_arc
                            .raw
                            .ipv6_pool
                            .is_some_and(|pool6| !pool6.trunc().contains(&v6))
                })
            {
                continue;
            }
            let prev_id = dyn_rec.id;
            if !(1..=MAX_SAFE_ENTITY_ID).contains(&dyn_rec.id)
                || new_nodes.contains_key(&dyn_rec.id)
            {
                while new_nodes.contains_key(&next_id) {
                    next_id = next_id
                        .checked_add(1)
                        .filter(|&v| v <= MAX_SAFE_ENTITY_ID)
                        .ok_or_else(|| "exhausted dynamic node id space on reload".to_string())?;
                }
                if !(1..=MAX_SAFE_ENTITY_ID).contains(&next_id) {
                    return Err("exhausted dynamic node id space on reload".to_string());
                }
                dyn_rec.id = next_id;
                next_id = next_id.saturating_add(1);
                // Force the displaced dynamic node's old `/machine/map` stream to reconnect cleanly
                // with its updated NodeId instead of cross-wiring streams.
                dyn_rec.active_stream_ids.clear();
                if dyn_rec.ephemeral || bk.ephemeral {
                    // Displaced ephemeral node's old stream will close immediately; purge on reload
                    // so it re-onboards cleanly on reconnect without leaking its IP.
                    continue;
                }
            } else {
                next_id = next_id.max(dyn_rec.id.saturating_add(1));
                id_remap.insert(prev_id, dyn_rec.id);
            }
            dyn_rec.tags = bk.tags.clone();
            dyn_rec.static_approved_routes = bk.auto_approve_routes.clone();
            dyn_rec.user_id = bk.user_id;
            dyn_rec.ephemeral |= bk.ephemeral;
            dyn_rec.persist_in_flight = false;
            dyn_rec.advertised_routes.retain(|r| {
                r.prefix_len() == 0
                    || validate_non_exit_route(*r, next_arc.raw.ipv4_pool, next_arc.raw.ipv6_pool)
                        .is_ok()
            });
            dyn_rec
                .hostinfo
                .routable_ips
                .retain(|r| dyn_rec.advertised_routes.contains(&r.trunc()));
            if used_names.contains(&dyn_rec.name) {
                dyn_rec.name = unique_node_name(&dyn_rec.name, &used_names, dyn_rec.id);
            }
            used_v4.insert(dyn_rec.ipv4);
            if let Some(v6) = dyn_rec.ipv6 {
                used_v6.insert(v6);
            }
            used_names.insert(dyn_rec.name.clone());
            new_key_to_id.insert(dyn_rec.node_key, dyn_rec.id);
            new_nodes.insert(dyn_rec.id, dyn_rec);
            kept_dynamic += 1;
        }

        let mut candidate_policy = {
            let policy_nodes: Vec<PolicyNode> = new_nodes
                .values()
                .filter(|n| !n.expired)
                .map(|n| n.to_policy_node(&next_arc))
                .collect();
            compile_policy(&next_arc, &policy_nodes)?
        };

        let persist_candidate = if self.state_path.is_some() {
            let next_doc = build_persisted_state_from_nodes(&new_nodes);
            let cur_doc = build_persisted_state(&guard);
            (!self.is_persist_healthy() || next_doc != cur_doc).then_some(next_doc)
        } else {
            None
        };
        if let Some(ref doc) = persist_candidate {
            drop(guard);
            self.persist_candidate_state(doc)?;
            guard = self.lock_inner();
            // Reconcile `active_stream_ids` by `node_key` (NOT by new `nid`, which may have been
            // reassigned when a newly added static node took an older dynamic node's ID) and purge
            // any `ephemeral` dynamic node whose streams all closed during the `fsync` window.
            let reload_now = Utc::now();
            let mut gone_ephemeral = Vec::new();
            for (&nid, nrec) in &mut new_nodes {
                let live_opt = guard
                    .key_to_id
                    .get(&nrec.node_key)
                    .and_then(|&lid| guard.nodes.get(&lid));
                match live_opt {
                    Some(live) if id_remap.get(&live.id).copied() == Some(nid) => {
                        let had_streams = !nrec.active_stream_ids.is_empty();
                        nrec.active_stream_ids
                            .retain(|sid| live.active_stream_ids.contains(sid));
                        let stale_unstreamed = reload_now
                            .signed_duration_since(live.last_seen.unwrap_or(live.created))
                            .num_seconds()
                            >= UNSTREAMED_EPHEMERAL_TTL_SECS;
                        if nrec.ephemeral
                            && !nrec.is_static
                            && nrec.active_stream_ids.is_empty()
                            && (had_streams || stale_unstreamed)
                        {
                            gone_ephemeral.push((nid, nrec.node_key));
                        }
                    }
                    None if nrec.ephemeral && !nrec.is_static => {
                        gone_ephemeral.push((nid, nrec.node_key));
                    }
                    _ => {
                        nrec.active_stream_ids.clear();
                        if nrec.ephemeral && !nrec.is_static {
                            gone_ephemeral.push((nid, nrec.node_key));
                        }
                    }
                }
            }
            if !gone_ephemeral.is_empty() {
                for (nid, nk) in gone_ephemeral {
                    new_nodes.remove(&nid);
                    new_key_to_id.remove(&nk);
                    id_remap.retain(|_, &mut mapped| mapped != nid);
                }
                let policy_nodes: Vec<PolicyNode> = new_nodes
                    .values()
                    .filter(|n| !n.expired)
                    .map(|n| n.to_policy_node(&next_arc))
                    .collect();
                candidate_policy = compile_policy(&next_arc, &policy_nodes)?;
            }
        }

        guard
            .stream_ping_senders
            .retain(|_, (nid, _)| id_remap.get(nid).copied() == Some(*nid));
        let stale_cancel_sids: Vec<u64> = guard
            .stream_cancels
            .iter()
            .filter_map(|(&sid, &(nid, _))| {
                let keep = id_remap.get(&nid).copied() == Some(nid)
                    && new_nodes
                        .get(&nid)
                        .is_some_and(|n| !n.expired && n.active_stream_ids.contains(&sid));
                (!keep).then_some(sid)
            })
            .collect();
        for sid in stale_cancel_sids {
            if let Some((_, tx)) = guard.stream_cancels.remove(&sid) {
                tx.send_replace(true);
            }
        }
        guard
            .unhealthy_routers
            .retain(|nid| id_remap.get(nid).copied() == Some(*nid));
        guard
            .last_ha_probe_sent
            .retain(|nid, _| id_remap.get(nid).copied() == Some(*nid));
        guard
            .pending_ha_probes
            .retain(|_, p| id_remap.get(&p.node_id).copied() == Some(p.node_id));
        guard
            .map_update_buckets
            .retain(|nid, _| id_remap.get(nid).copied() == Some(*nid));
        guard
            .register_bk_buckets
            .retain(|d, _| active_bk_by_digest.contains_key(d));

        guard.manifest = next_arc;
        guard.nodes = new_nodes;
        guard.key_to_id = new_key_to_id;
        guard.compiled_policy = candidate_policy;
        if persist_candidate.is_some() {
            drop(recompute_derived(&mut guard));
        } else {
            elect_primary_routes(&mut guard);
        }
        bump_revision(&mut guard, &self.rev_tx);
        drop(guard);
        self.auth_keys_notify.notify_one();
        Ok(())
    }

    /// Async wrapper for [`Self::reload_manifest`] that queues on `async_write_lock` and runs disk
    /// `fsync` inside `spawn_blocking` so Tokio workers never stall.
    pub async fn reload_manifest_async(
        self: &Arc<Self>,
        next: ValidatedManifest,
    ) -> Result<(), String> {
        struct PendingReloadGuard<'a>(&'a std::sync::atomic::AtomicUsize, &'a Notify);
        impl Drop for PendingReloadGuard<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::AcqRel);
                self.1.notify_waiters();
            }
        }
        self.pending_reloads.fetch_add(1, Ordering::AcqRel);
        let _pending = PendingReloadGuard(&self.pending_reloads, &self.reload_done);
        let _async_tx = self.async_write_lock.lock().await;
        if self.state_path.is_some() {
            let st = Arc::clone(self);
            tokio::task::spawn_blocking(move || st.reload_manifest(next))
                .await
                .map_err(|e| format!("reload_manifest blocking task failed: {e}"))?
        } else {
            self.reload_manifest(next)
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

        if let Some(old_key) = req.old_node_key
            && old_key != node_key
            && guard.key_to_id.contains_key(&old_key)
            && (guard.key_to_id.contains_key(&node_key)
                || guard.nodes.values().any(|n| n.node_key == node_key))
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
        let bk_digest = supplied_digest
            .as_ref()
            .and_then(|d| match_bootstrap_key_digest(&guard.manifest, d))
            .map(|bk| bk.digest);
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
                WireRegisterResponse::rejected("per-machine register rate limit exceeded"),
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
                    WireRegisterResponse::rejected("control plane register worker failed"),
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
                WireRegisterResponse::rejected("per-machine register rate limit exceeded"),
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

        // Reject `OldNodeKey` -> `NodeKey` collisions up-front whenever `old_key` is still active
        // and `node_key` already belongs to another node (`P0-1`), preventing silent takeover or
        // duplicate `node_key` records in `guard.nodes`.
        if let Some(old_key) = req.old_node_key
            && old_key != node_key
            && guard.key_to_id.contains_key(&old_key)
            && (guard.key_to_id.contains_key(&node_key)
                || guard.nodes.values().any(|n| n.node_key == node_key))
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

            let mut cand = orig_rec.clone();
            cand.bound_machine_key = next_bound_mk;

            if is_past_expiry {
                let was_expired = cand.expired;
                let (uid, login, _display) = resolve_wire_user(&manifest, cand.user_id, &cand.tags);
                if was_expired && !bound_new_static_mk {
                    return (WireRegisterResponse::expired(uid, &login), false);
                }
                let durable_dyn = !cand.ephemeral;
                cand.expired = true;
                cand.last_seen = Some(now);
                let need_persist = self.state_path.is_some()
                    && (bound_new_static_mk || (!was_expired && durable_dyn));
                if need_persist {
                    let Ok(reacquired) = self.persist_override_with_rollback(
                        guard,
                        Some(existing_id),
                        Some(&cand),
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
                clear_ha_probe_state(&mut guard, existing_id, true);
                drop(recompute_derived(&mut guard));
                bump_revision(&mut guard, &self.rev_tx);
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
            if self.state_path.is_some() && (durable_changed || cross_key_evict.is_some()) {
                if !durable_prechecked
                    && !unexpired
                    && cross_key_evict.is_none()
                    && !cand.is_static
                    && !guard.allow_durable_persist(client_machine_key, Instant::now())
                {
                    return (
                        WireRegisterResponse::rejected(
                            "per-machine durable register rate limit exceeded",
                        ),
                        false,
                    );
                }
                let Ok(reacquired) = self.persist_override_with_rollback(
                    guard,
                    Some(existing_id),
                    Some(&cand),
                    cross_key_evict.map(|(id, _, _)| id),
                ) else {
                    return (
                        WireRegisterResponse::rejected("control plane state persistence failed"),
                        false,
                    );
                };
                guard = reacquired;
            }
            if let Some((eid, enk, _)) = cross_key_evict {
                guard.key_to_id.remove(&enk);
                guard.nodes.remove(&eid);
                clear_ha_probe_state(&mut guard, eid, true);
                guard.map_update_buckets.remove(&eid);
            }
            if let Some(live) = guard.nodes.get_mut(&existing_id) {
                commit_cand_onto_live(live, cand);
            }
            if changed {
                if unexpired || effective_routes_changed {
                    drop(recompute_derived(&mut guard));
                    bump_revision(&mut guard, &self.rev_tx);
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
                || guard
                    .nodes
                    .values()
                    .any(|n| n.id != existing_id && n.node_key == node_key)
            {
                return (
                    WireRegisterResponse::rejected(
                        "target NodeKey for OldNodeKey rotation is already registered to another node",
                    ),
                    false,
                );
            }

            let orig_was_expired = orig_rec.expired;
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
            if self.state_path.is_some()
                && (was_durable_dyn || now_durable_dyn || cross_key_evict.is_some())
            {
                let Ok(reacquired) = self.persist_override_with_rollback(
                    guard,
                    Some(existing_id),
                    Some(&cand),
                    cross_key_evict.map(|(id, _, _)| id),
                ) else {
                    return (
                        WireRegisterResponse::rejected("control plane state persistence failed"),
                        false,
                    );
                };
                guard = reacquired;
            }
            if let Some((eid, enk, _)) = cross_key_evict {
                guard.key_to_id.remove(&enk);
                guard.nodes.remove(&eid);
                clear_ha_probe_state(&mut guard, eid, true);
                guard.map_update_buckets.remove(&eid);
            }

            let collision_after_persist = guard.key_to_id.get(&old_key) != Some(&existing_id)
                || guard.key_to_id.contains_key(&node_key)
                || guard
                    .nodes
                    .values()
                    .any(|n| n.id != existing_id && n.node_key == node_key)
                || guard
                    .nodes
                    .get(&existing_id)
                    .is_none_or(|n| n.is_static || n.node_key != old_key);
            if collision_after_persist {
                return (
                    WireRegisterResponse::rejected(
                        "concurrent node state mutation conflicted with OldNodeKey rotation",
                    ),
                    false,
                );
            }

            guard.key_to_id.remove(&old_key);
            guard.key_to_id.insert(node_key, existing_id);
            clear_ha_probe_state(&mut guard, existing_id, true);
            if let Some(live) = guard.nodes.get_mut(&existing_id) {
                live.active_stream_ids.clear();
                commit_cand_onto_live(live, cand);
            }
            drop(recompute_derived(&mut guard));
            bump_revision(&mut guard, &self.rev_tx);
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
        let ipv6 = allocate_dynamic_ipv6(&guard, evict_id);
        let Some(new_id) = allocate_next_node_id(&guard.nodes, evict_id) else {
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
        };
        if let Some(hi) = req.hostinfo {
            let manifest = Arc::clone(&guard.manifest);
            let _ = apply_hostinfo_to_record(&mut rec, hi, &manifest, route_budget);
        }
        let is_durable_dyn = !rec.ephemeral;
        let evicted_was_durable = evict_expired.is_some_and(|(_, _, dur)| dur);
        let (uid, login, display) = resolve_wire_user(&guard.manifest, rec.user_id, &rec.tags);
        if self.state_path.is_some() && (is_durable_dyn || evicted_was_durable) {
            let Ok(reacquired) =
                self.persist_override_with_rollback(guard, None, Some(&rec), evict_id)
            else {
                return (
                    WireRegisterResponse::rejected("control plane state persistence failed"),
                    false,
                );
            };
            guard = reacquired;
            if guard.key_to_id.contains_key(&node_key)
                || (evict_id != Some(new_id) && guard.nodes.contains_key(&new_id))
            {
                return (
                    WireRegisterResponse::rejected(
                        "concurrent node registration conflicted during state persistence",
                    ),
                    false,
                );
            }
        }
        if let Some((eid, enk, _)) = evict_expired {
            guard.key_to_id.remove(&enk);
            guard.nodes.remove(&eid);
            clear_ha_probe_state(&mut guard, eid, true);
            guard.map_update_buckets.remove(&eid);
        }
        guard.key_to_id.insert(node_key, new_id);
        guard.nodes.insert(new_id, rec);
        drop(recompute_derived(&mut guard));
        bump_revision(&mut guard, &self.rev_tx);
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
            changed |= update_record_from_map_req(
                &mut cand,
                req,
                false,
                &manifest,
                route_budget,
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
        if self.state_path.is_some() && durable_changed {
            if !rate_prechecked
                && !cand.is_static
                && !guard.allow_durable_persist(client_machine_key, Instant::now())
            {
                return Err(MapReject::RateLimited);
            }
            let Ok(reacquired) =
                self.persist_override_with_rollback(guard, Some(node_id), Some(&cand), None)
            else {
                return Err(MapReject::PersistFailed);
            };
            guard = reacquired;
        }
        if let Some(live) = guard.nodes.get_mut(&node_id)
            && live.node_key == node_key
        {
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
            map_changed |= update_record_from_map_req(
                &mut cand,
                req,
                true,
                &manifest,
                route_budget,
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

        if self.state_path.is_some() && durable_changed {
            if !rate_prechecked
                && !cand.is_static
                && !guard.allow_durable_persist(client_machine_key, Instant::now())
            {
                return Err(MapReject::RateLimited);
            }
            let Ok(reacquired) =
                self.persist_override_with_rollback(guard, Some(node_id), Some(&cand), None)
            else {
                return Err(MapReject::PersistFailed);
            };
            guard = reacquired;
        }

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

        if !was_online || routes_changed {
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
            drop(recompute_derived(&mut guard));
            bump_revision(&mut guard, &self.rev_tx);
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

    /// Verify internal `nodes <-> key_to_id` bijection and IPv4 uniqueness invariants (used by
    /// unit tests and stateful fuzzing).
    pub fn assert_invariants(&self) {
        let guard = self.lock_inner();
        assert_invariants_inner(&guard);
    }
}
