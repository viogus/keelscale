//! Thread-safe in-memory TS2021 control-plane state, zero-reauth static + `bootstrap_keys`
//! registration, `SIGHUP` manifest reconciliation, HA router `PrimaryRoutes` failover, and
//! per-recipient `WireMapResponse` synthesis.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use chrono::{DateTime, Utc};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use ring::{
    digest::{SHA256, digest},
    rand::{SecureRandom as _, SystemRandom},
};
use tokio::sync::{Notify, mpsc, watch};
use ts_keys::{DiscoPublicKey, MachinePublicKey, NodePublicKey};

use super::{
    manifest::{
        ValidatedManifest, is_invalid_tailnet_v6, is_reserved_tailnet_v4, parse_sha256_hex,
        validate_dns_label, validate_non_exit_route,
    },
    persist::{
        PERSISTED_STATE_VERSION, PersistedControlState, PersistedDynamicNode, format_sha256_hex,
        load_persisted_state, save_persisted_state,
    },
    policy::{
        CompiledTailnetPolicy, PolicyNode, compile_policy, compute_approved_routes, user_logins_for,
    },
    wire::{
        WireHostInfo, WireMapRequest, WireMapResponse, WireNode, WireRegisterRequest,
        WireRegisterResponse,
    },
};

const DEFAULT_NODE_CAP: u16 = 109;
const MAX_DYNAMIC_NODES: usize = 4096;
const MAX_ENDPOINTS_PER_NODE: usize = 32;
const MAX_ADVERTISED_ROUTES_PER_NODE: usize = 256;
/// Global cap on total persisted advertised routes across all dynamic nodes so serialized
/// `control-state.json` remains strictly bounded well below [`super::persist::MAX_STATE_FILE_BYTES`].
const MAX_TOTAL_DYNAMIC_ADVERTISED_ROUTES: usize = 16_384;
const MAX_REQUEST_TAGS_PER_NODE: usize = 32;
const MAX_SERVICES_PER_NODE: usize = 64;
const MAX_HOSTINFO_STR_BYTES: usize = 128;
const MAX_PENDING_HA_PROBES: usize = 512;
const MAX_QUEUED_HA_PINGS_PER_STREAM: usize = 8;
/// Maximum concurrent active `/machine/map` (`Stream: true`) sessions retained per node; opening
/// an additional stream evicts the oldest stream so half-open TCP sockets after NAT rebinds close
/// promptly without allowing unbounded per-node stream fan-out.
pub const MAX_MAP_STREAMS_PER_NODE: usize = 2;
/// Hard ceiling on in-flight `/machine/map` (`Stream: true`) guards per node before async body drop.
const HARD_MAX_INFLIGHT_STREAMS_PER_NODE: usize = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MapReject {
    Unauthorized,
    BadRequest,
    TooManyStreams,
    PersistFailed,
}

#[derive(Debug, Clone)]
struct NodeRecord {
    id: i64,
    is_static: bool,
    ephemeral: bool,
    bootstrap_key_digest: Option<[u8; 32]>,
    name: String,
    user_id: i64,
    node_key: NodePublicKey,
    pinned_machine_key: Option<MachinePublicKey>,
    bound_machine_key: Option<MachinePublicKey>,
    disco_key: Option<DiscoPublicKey>,
    ipv4: Ipv4Addr,
    ipv6: Option<Ipv6Addr>,
    tags: Vec<String>,
    static_approved_routes: Vec<IpNet>,
    advertised_routes: Vec<IpNet>,
    has_reported_hostinfo: bool,
    hostinfo: WireHostInfo,
    endpoints: Vec<SocketAddr>,
    home_derp: Option<u32>,
    cap: u16,
    created: DateTime<Utc>,
    last_seen: Option<DateTime<Utc>>,
    active_stream_ids: BTreeSet<u64>,
    persist_in_flight: bool,
    expired: bool,
}

impl NodeRecord {
    fn is_online(&self) -> bool {
        !self.active_stream_ids.is_empty() && !self.expired
    }

    fn effective_machine_key(&self) -> Option<MachinePublicKey> {
        self.pinned_machine_key.or(self.bound_machine_key)
    }

    fn candidate_approved_routes(&self, manifest: &ValidatedManifest) -> Vec<IpNet> {
        let base_pn = PolicyNode {
            id: self.id,
            is_static: self.is_static,
            name: self.name.clone(),
            user_id: self.user_id,
            user_logins: user_logins_for(manifest, self.user_id),
            ipv4: self.ipv4,
            ipv6: self.ipv6,
            tags: self.tags.clone(),
            approved_routes: self.static_approved_routes.clone(),
        };
        let approved = compute_approved_routes(
            manifest,
            &base_pn,
            &self.static_approved_routes,
            &self.advertised_routes,
        );
        if self.has_reported_hostinfo {
            approved
                .into_iter()
                .filter(|r| self.advertised_routes.contains(r))
                .collect()
        } else {
            // Before a static router's first Hostinfo arrives, advertise only its non-default
            // static subnet routes so offline exit nodes do not attract default traffic.
            approved
                .into_iter()
                .filter(|r| r.prefix_len() > 0)
                .collect()
        }
    }

    fn to_policy_node(&self, manifest: &ValidatedManifest) -> PolicyNode {
        PolicyNode {
            id: self.id,
            is_static: self.is_static,
            name: self.name.clone(),
            user_id: self.user_id,
            user_logins: user_logins_for(manifest, self.user_id),
            ipv4: self.ipv4,
            ipv6: self.ipv6,
            tags: self.tags.clone(),
            approved_routes: self.candidate_approved_routes(manifest),
        }
    }
}

#[derive(Debug)]
struct PendingHaProbe {
    node_id: i64,
    deadline: Instant,
}

struct InnerState {
    manifest: Arc<ValidatedManifest>,
    nodes: BTreeMap<i64, NodeRecord>,
    key_to_id: HashMap<NodePublicKey, i64>,
    compiled_policy: CompiledTailnetPolicy,
    primary_owners: BTreeMap<IpNet, i64>,
    unhealthy_routers: HashSet<i64>,
    pending_ha_probes: HashMap<String, PendingHaProbe>,
    last_ha_probe_sent: HashMap<i64, Instant>,
    stream_ping_senders: BTreeMap<u64, (i64, mpsc::Sender<String>)>,
    next_stream_id: u64,
    revision: u64,
}

pub struct ControlState {
    /// Serializes all mutators that can alter node registrations, manifest state, or durable
    /// `control-state.json` records (`reload_manifest`, `handle_register`, `apply_map_update`,
    /// `open_map_session`) so write-ahead disk persistence never races, dirty-reads, or clobbers
    /// concurrent updates while keeping `inner` unlocked during `fsync`.
    write_lock: Mutex<()>,
    inner: Mutex<InnerState>,
    rev_tx: watch::Sender<u64>,
    auth_keys_notify: Notify,
    external_base_url: Option<String>,
    state_path: Option<PathBuf>,
    persist_healthy: AtomicBool,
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
}

impl Drop for MapSessionGuard {
    fn drop(&mut self) {
        self.state.close_map_session(self.node_id, self.stream_id);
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
            let mut next_id = nodes.keys().next_back().copied().unwrap_or(0) + 1;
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
                if bk.ephemeral {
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

                let id = if pd.id > 0 && !nodes.contains_key(&pd.id) {
                    next_id = next_id.max(pd.id + 1);
                    pd.id
                } else {
                    let assigned = next_id;
                    next_id += 1;
                    assigned
                };
                let name = unique_node_name(&pd.name, &used_names, id);
                let per_node_cap = MAX_ADVERTISED_ROUTES_PER_NODE
                    .min(MAX_TOTAL_DYNAMIC_ADVERTISED_ROUTES.saturating_sub(total_dyn_routes));
                let mut clean_routes = Vec::new();
                for r in &pd.advertised_routes {
                    if clean_routes.len() >= per_node_cap {
                        break;
                    }
                    let tr = r.trunc();
                    let valid = tr.prefix_len() == 0
                        || validate_non_exit_route(
                            tr,
                            manifest_arc.raw.ipv4_pool,
                            manifest_arc.raw.ipv6_pool,
                        )
                        .is_ok();
                    if valid && !clean_routes.contains(&tr) {
                        clean_routes.push(tr);
                    }
                }
                total_dyn_routes += clean_routes.len();
                let disco_key = pd
                    .disco_key
                    .filter(|dk| dk.to_bytes().iter().any(|&b| b != 0));
                let home_derp = pd.home_derp.filter(|&r| r > 0);
                let has_routes = !clean_routes.is_empty();
                let rec = NodeRecord {
                    id,
                    is_static: false,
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
                    advertised_routes: clean_routes.clone(),
                    has_reported_hostinfo: has_routes,
                    hostinfo: WireHostInfo {
                        routable_ips: clean_routes,
                        ..WireHostInfo::default()
                    },
                    endpoints: Vec::new(),
                    home_derp,
                    cap: if pd.cap > 0 { pd.cap } else { DEFAULT_NODE_CAP },
                    created: pd.created,
                    last_seen: pd.last_seen,
                    active_stream_ids: BTreeSet::new(),
                    persist_in_flight: false,
                    expired: pd.expired,
                };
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
            stream_ping_senders: BTreeMap::new(),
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
            write_lock: Mutex::new(()),
            inner: Mutex::new(inner),
            rev_tx,
            auth_keys_notify: Notify::new(),
            external_base_url,
            state_path,
            persist_healthy: AtomicBool::new(true),
            rng: SystemRandom::new(),
        }))
    }

    /// Whether the most recent `control-state.json` write succeeded (always `true` when
    /// `--state-file none` is configured). Exposed via `/health`.
    pub fn is_persist_healthy(&self) -> bool {
        self.persist_healthy.load(Ordering::Acquire)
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

    fn lock_inner(&self) -> MutexGuard<'_, InnerState> {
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
        let _tx = self.lock_write();
        let now = Utc::now();
        let next_arc = Arc::new(next);
        let mut guard = self.lock_inner();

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

        // Index previous static/dynamic sessions by `node_key` so live endpoints/disco/streams transfer.
        let prev_by_key: HashMap<NodePublicKey, NodeRecord> = guard
            .nodes
            .values()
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
            let prev = prev_by_key.get(&sn.node_key);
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

        let mut next_id = new_nodes.keys().next_back().copied().unwrap_or(0) + 1;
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
            if new_nodes.contains_key(&dyn_rec.id) {
                dyn_rec.id = next_id;
                next_id += 1;
                // Force the displaced dynamic node's old `/machine/map` stream to reconnect cleanly
                // with its updated NodeId instead of cross-wiring streams.
                dyn_rec.active_stream_ids.clear();
            } else {
                next_id = next_id.max(dyn_rec.id + 1);
                id_remap.insert(prev_id, dyn_rec.id);
            }
            dyn_rec.tags = bk.tags.clone();
            dyn_rec.static_approved_routes = bk.auto_approve_routes.clone();
            dyn_rec.user_id = bk.user_id;
            dyn_rec.ephemeral |= bk.ephemeral;
            dyn_rec.persist_in_flight = false;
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

        let policy_nodes: Vec<PolicyNode> = new_nodes
            .values()
            .filter(|n| !n.expired)
            .map(|n| n.to_policy_node(&next_arc))
            .collect();
        let candidate_policy = compile_policy(&next_arc, &policy_nodes)?;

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
            // Intersect `active_stream_ids` with streams still open after `fsync`, and drop any
            // ephemeral dynamic node that went offline and was purged during the `fsync` window.
            let mut gone_ephemeral = Vec::new();
            for (&nid, nrec) in &mut new_nodes {
                match guard.nodes.get(&nid) {
                    Some(live) if live.node_key == nrec.node_key => {
                        nrec.active_stream_ids
                            .retain(|sid| live.active_stream_ids.contains(sid));
                    }
                    None if nrec.ephemeral && !nrec.is_static => {
                        gone_ephemeral.push((nid, nrec.node_key));
                    }
                    _ => {
                        nrec.active_stream_ids.clear();
                    }
                }
            }
            for (nid, nk) in gone_ephemeral {
                new_nodes.remove(&nid);
                new_key_to_id.remove(&nk);
                id_remap.remove(&nid);
            }
        }

        guard
            .stream_ping_senders
            .retain(|_, (nid, _)| id_remap.get(nid).copied() == Some(*nid));
        guard
            .unhealthy_routers
            .retain(|nid| id_remap.get(nid).copied() == Some(*nid));
        guard
            .last_ha_probe_sent
            .retain(|nid, _| id_remap.get(nid).copied() == Some(*nid));
        guard
            .pending_ha_probes
            .retain(|_, p| id_remap.get(&p.node_id).copied() == Some(p.node_id));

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

    pub fn handle_register(
        &self,
        client_machine_key: MachinePublicKey,
        req: WireRegisterRequest,
    ) -> (WireRegisterResponse, bool) {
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

        let _tx = self.lock_write();
        let now = Utc::now();
        let is_past_expiry = req.expiry.is_some_and(|exp| exp <= now);
        let supplied_auth = req
            .auth
            .as_ref()
            .map(|a| a.auth_key.trim())
            .filter(|s| !s.is_empty());

        let mut guard = self.lock_inner();
        let matched_bk = supplied_auth
            .and_then(|secret| match_bootstrap_key(&guard.manifest, secret))
            .cloned();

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
                if bk.tags != orig_rec.tags
                    || (orig_rec.tags.is_empty() && bk.user_id != orig_rec.user_id)
                {
                    return (
                        WireRegisterResponse::rejected(
                            "bootstrap auth key tags/user do not match static manifest node",
                        ),
                        false,
                    );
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
                let durable_dyn = !cand.ephemeral;
                cand.expired = true;
                cand.last_seen = Some(now);
                let (uid, login, _display) = resolve_wire_user(&manifest, cand.user_id, &cand.tags);
                let need_persist =
                    self.state_path.is_some() && (bound_new_static_mk || (!was_expired && durable_dyn));
                if need_persist {
                    let snap = build_persisted_state_with_override(&guard, Some(&cand), None);
                    if let Some(r) = guard.nodes.get_mut(&existing_id) {
                        r.persist_in_flight = true;
                    }
                    drop(guard);
                    if self.persist_candidate_state(&snap).is_err() {
                        let mut rb = self.lock_inner();
                        if let Some(r) = rb.nodes.get_mut(&existing_id) {
                            r.persist_in_flight = false;
                        }
                        return (
                            WireRegisterResponse::rejected(
                                "control plane state persistence failed",
                            ),
                            false,
                        );
                    }
                    guard = self.lock_inner();
                }
                if let Some(live) = guard.nodes.get_mut(&existing_id) {
                    commit_cand_onto_live(live, cand);
                }
                drop(recompute_derived(&mut guard));
                bump_revision(&mut guard, &self.rev_tx);
                drop(guard);
                if !was_expired {
                    self.auth_keys_notify.notify_one();
                }
                return (WireRegisterResponse::expired(uid, &login), !was_expired);
            }

            let mut unexpired = false;
            let was_durable_dyn = !cand.is_static && !cand.ephemeral;
            if cand.expired {
                if let Some(ref bk) = matched_bk {
                    cand.expired = false;
                    unexpired = true;
                    if !cand.is_static {
                        cand.bootstrap_key_digest = Some(bk.digest);
                        cand.tags = bk.tags.clone();
                        cand.static_approved_routes = bk.auto_approve_routes.clone();
                        cand.user_id = bk.user_id;
                        cand.ephemeral = bk.ephemeral || req.ephemeral;
                    }
                } else {
                    let (uid, login, _display) =
                        resolve_wire_user(&manifest, cand.user_id, &cand.tags);
                    if self.state_path.is_some() && bound_new_static_mk {
                        let snap = build_persisted_state_with_override(&guard, Some(&cand), None);
                        if let Some(r) = guard.nodes.get_mut(&existing_id) {
                            r.persist_in_flight = true;
                        }
                        drop(guard);
                        if self.persist_candidate_state(&snap).is_err() {
                            let mut rb = self.lock_inner();
                            if let Some(r) = rb.nodes.get_mut(&existing_id) {
                                r.persist_in_flight = false;
                            }
                            return (
                                WireRegisterResponse::rejected(
                                    "control plane state persistence failed",
                                ),
                                false,
                            );
                        }
                        guard = self.lock_inner();
                    }
                    if let Some(live) = guard.nodes.get_mut(&existing_id) {
                        commit_cand_onto_live(live, cand);
                    }
                    return (WireRegisterResponse::expired(uid, &login), false);
                }
            }

            let (uid, login, display) = resolve_wire_user(&manifest, cand.user_id, &cand.tags);
            let mut changed = unexpired;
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
                let prev_derp = cand.home_derp;
                let hi_changed = apply_hostinfo_to_record(&mut cand, hi, &manifest, route_budget);
                changed |= hi_changed;
                if !cand.is_static
                    && !cand.ephemeral
                    && (cand.advertised_routes != prev_routes || cand.home_derp != prev_derp)
                {
                    durable_changed = true;
                }
            }
            if self.state_path.is_some() && durable_changed {
                let snap = build_persisted_state_with_override(&guard, Some(&cand), None);
                if let Some(r) = guard.nodes.get_mut(&existing_id) {
                    r.persist_in_flight = true;
                }
                drop(guard);
                if self.persist_candidate_state(&snap).is_err() {
                    let mut rb = self.lock_inner();
                    if let Some(r) = rb.nodes.get_mut(&existing_id) {
                        r.persist_in_flight = false;
                    }
                    return (
                        WireRegisterResponse::rejected("control plane state persistence failed"),
                        false,
                    );
                }
                guard = self.lock_inner();
            }
            if let Some(live) = guard.nodes.get_mut(&existing_id) {
                commit_cand_onto_live(live, cand);
            }
            if changed {
                drop(recompute_derived(&mut guard));
                bump_revision(&mut guard, &self.rev_tx);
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

            let was_durable_dyn = !orig_rec.ephemeral;
            let mut cand = orig_rec.clone();
            cand.node_key = node_key;
            cand.bound_machine_key = Some(client_machine_key);
            cand.bootstrap_key_digest = Some(bk.digest);
            cand.expired = false;
            cand.tags = bk.tags;
            cand.static_approved_routes = bk.auto_approve_routes;
            cand.ephemeral = bk.ephemeral || req.ephemeral;
            cand.user_id = bk.user_id;
            if req.version > 0 {
                cand.cap = req.version;
            }
            if let Some(hi) = req.hostinfo {
                let _ = apply_hostinfo_to_record(&mut cand, hi, &manifest, route_budget);
            }
            let now_durable_dyn = !cand.ephemeral;
            let (uid, login, display) = resolve_wire_user(&manifest, cand.user_id, &cand.tags);
            if self.state_path.is_some() && (was_durable_dyn || now_durable_dyn) {
                let snap = build_persisted_state_with_override(&guard, Some(&cand), None);
                if let Some(r) = guard.nodes.get_mut(&existing_id) {
                    r.persist_in_flight = true;
                }
                drop(guard);
                if self.persist_candidate_state(&snap).is_err() {
                    let mut rb = self.lock_inner();
                    if let Some(r) = rb.nodes.get_mut(&existing_id) {
                        r.persist_in_flight = false;
                    }
                    return (
                        WireRegisterResponse::rejected("control plane state persistence failed"),
                        false,
                    );
                }
                guard = self.lock_inner();
            }

            guard.key_to_id.remove(&old_key);
            guard.key_to_id.insert(node_key, existing_id);
            // Signal any open `/machine/map` streams bound to `old_key` to close immediately;
            // their `MapSessionGuard::drop` will remove their `stream_id`s from `active_stream_ids`.
            guard
                .stream_ping_senders
                .retain(|_, (nid, _)| *nid != existing_id);
            if let Some(live) = guard.nodes.get_mut(&existing_id) {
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

        let active_dyn_count = guard
            .nodes
            .values()
            .filter(|n| !n.is_static && !n.expired)
            .count();
        if active_dyn_count >= MAX_DYNAMIC_NODES {
            return (
                WireRegisterResponse::rejected("dynamic bootstrap node limit reached"),
                false,
            );
        }

        let total_dyn_count = guard.nodes.values().filter(|n| !n.is_static).count();
        let oldest_expired = guard
            .nodes
            .values()
            .filter(|n| !n.is_static && n.expired)
            .min_by_key(|n| (n.last_seen, n.created, n.id))
            .map(|n| (n.id, n.node_key, !n.ephemeral));
        let mut evict_expired = (total_dyn_count >= MAX_DYNAMIC_NODES).then_some(oldest_expired).flatten();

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
        let new_id = guard.nodes.keys().next_back().copied().unwrap_or(0) + 1;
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
            let snap = build_persisted_state_with_override(&guard, Some(&rec), evict_id);
            drop(guard);
            if self.persist_candidate_state(&snap).is_err() {
                return (
                    WireRegisterResponse::rejected("control plane state persistence failed"),
                    false,
                );
            }
            guard = self.lock_inner();
        }
        if let Some((eid, enk, _)) = evict_expired {
            guard.key_to_id.remove(&enk);
            guard.nodes.remove(&eid);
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

    /// Apply a non-streaming `/machine/map` update (`Stream: false`).
    pub fn apply_map_update(
        &self,
        client_machine_key: MachinePublicKey,
        req: &WireMapRequest,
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
        let mut changed = false;
        let mut routes_changed = false;
        let mut durable_changed = false;
        if req.read_only != Some(true) {
            let prev_disco = cand.disco_key;
            let prev_derp = cand.home_derp;
            let prev_cap = cand.cap;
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
                    || cand.disco_key != prev_disco
                    || cand.home_derp != prev_derp
                    || cand.cap != prev_cap)
            {
                durable_changed = true;
            }
        }
        if self.state_path.is_some() && durable_changed {
            let snap = build_persisted_state_with_override(&guard, Some(&cand), None);
            if let Some(r) = guard.nodes.get_mut(&node_id) {
                r.persist_in_flight = true;
            }
            drop(guard);
            if self.persist_candidate_state(&snap).is_err() {
                let mut rb = self.lock_inner();
                if let Some(r) = rb.nodes.get_mut(&node_id) {
                    r.persist_in_flight = false;
                }
                return Err(MapReject::PersistFailed);
            }
            guard = self.lock_inner();
        }
        if let Some(live) = guard.nodes.get_mut(&node_id) {
            commit_map_fields_onto_live(live, cand);
        }
        if routes_changed {
            drop(recompute_derived(&mut guard));
        }
        if changed || routes_changed {
            bump_revision(&mut guard, &self.rev_tx);
        }
        Ok(node_id)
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
        cand.last_seen = Some(Utc::now());
        let mut routes_changed = false;
        let mut map_changed = false;
        let mut durable_changed = false;
        if req.read_only != Some(true) {
            let prev_disco = cand.disco_key;
            let prev_derp = cand.home_derp;
            let prev_cap = cand.cap;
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
                    || cand.disco_key != prev_disco
                    || cand.home_derp != prev_derp
                    || cand.cap != prev_cap)
            {
                durable_changed = true;
            }
        }

        if self.state_path.is_some() && durable_changed {
            let snap = build_persisted_state_with_override(&guard, Some(&cand), None);
            if let Some(r) = guard.nodes.get_mut(&node_id) {
                r.persist_in_flight = true;
            }
            drop(guard);
            if self.persist_candidate_state(&snap).is_err() {
                let mut rb = self.lock_inner();
                if let Some(r) = rb.nodes.get_mut(&node_id) {
                    r.persist_in_flight = false;
                }
                return Err(MapReject::PersistFailed);
            }
            guard = self.lock_inner();
        }

        let stream_id = guard.next_stream_id;
        guard.next_stream_id = guard.next_stream_id.wrapping_add(1);
        let was_online = {
            let Some(live) = guard.nodes.get_mut(&node_id) else {
                return Err(MapReject::Unauthorized);
            };
            live.persist_in_flight = false;
            if live.active_stream_ids.len() >= HARD_MAX_INFLIGHT_STREAMS_PER_NODE {
                return Err(MapReject::TooManyStreams);
            }
            let prev_online = live.is_online();
            commit_map_fields_onto_live(live, cand);
            live.last_seen = Some(Utc::now());
            live.active_stream_ids.insert(stream_id);
            prev_online
        };

        // Evict the oldest `/machine/map` stream(s) for `node_id` once `MAX_MAP_STREAMS_PER_NODE`
        // would be exceeded so half-open NAT-rebind sockets close immediately without unbounded
        // per-node stream accumulation.
        let existing_sids: Vec<u64> = guard
            .stream_ping_senders
            .iter()
            .filter_map(|(&sid, &(nid, _))| (nid == node_id).then_some(sid))
            .collect();
        if existing_sids.len() >= MAX_MAP_STREAMS_PER_NODE {
            let evict_n = existing_sids.len() + 1 - MAX_MAP_STREAMS_PER_NODE;
            for sid in existing_sids.into_iter().take(evict_n) {
                guard.stream_ping_senders.remove(&sid);
            }
        }

        let (ping_tx, ping_rx) = mpsc::channel(MAX_QUEUED_HA_PINGS_PER_STREAM);
        guard
            .stream_ping_senders
            .insert(stream_id, (node_id, ping_tx));

        if !was_online || routes_changed {
            drop(recompute_derived(&mut guard));
        }
        if !was_online || map_changed || routes_changed {
            bump_revision(&mut guard, &self.rev_tx);
        }
        let rev_rx = self.rev_tx.subscribe();
        Ok((
            MapSessionGuard {
                state: Arc::clone(self),
                node_id,
                node_key,
                client_machine_key,
                stream_id,
            },
            ping_rx,
            rev_rx,
        ))
    }

    fn close_map_session(&self, node_id: i64, stream_id: u64) {
        let mut guard = self.lock_inner();
        guard.stream_ping_senders.remove(&stream_id);
        let mut went_offline = false;
        let mut remove_ephemeral_key = None;
        if let Some(rec) = guard.nodes.get_mut(&node_id)
            && rec.active_stream_ids.remove(&stream_id)
        {
            rec.last_seen = Some(Utc::now());
            if rec.active_stream_ids.is_empty() {
                went_offline = true;
                if rec.ephemeral && !rec.is_static && !rec.persist_in_flight {
                    remove_ephemeral_key = Some(rec.node_key);
                }
            }
        }
        let removed_ephemeral = remove_ephemeral_key.is_some();
        if let Some(k) = remove_ephemeral_key {
            guard.key_to_id.remove(&k);
            guard.nodes.remove(&node_id);
        }
        if went_offline {
            guard.unhealthy_routers.remove(&node_id);
            guard.last_ha_probe_sent.remove(&node_id);
            drop(recompute_derived(&mut guard));
            bump_revision(&mut guard, &self.rev_tx);
        }
        drop(guard);
        if removed_ephemeral {
            self.auth_keys_notify.notify_one();
        }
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
        let me = guard.nodes.get(&recipient_id)?;
        if me.expired {
            return None;
        }
        if let Some((exp_nk, exp_mk)) = expected_identity
            && (me.node_key != exp_nk || me.effective_machine_key() != Some(exp_mk))
        {
            return None;
        }
        let node_policy = guard
            .compiled_policy
            .per_node
            .get(&recipient_id)
            .cloned()
            .unwrap_or_default();

        let self_wire = build_wire_node(&guard, me, true);
        let mut peers = Vec::with_capacity(node_policy.visible_peer_ids.len());
        let mut current_visible = BTreeSet::new();
        for &pid in &node_policy.visible_peer_ids {
            if pid == recipient_id {
                continue;
            }
            if let Some(peer_rec) = guard.nodes.get(&pid)
                && !peer_rec.expired
            {
                current_visible.insert(pid);
                peers.push(build_wire_node(&guard, peer_rec, false));
            }
        }

        let removed: Vec<i64> = prev_visible_peers
            .difference(&current_visible)
            .copied()
            .collect();
        *prev_visible_peers = current_visible;

        let (peers_field, peers_removed_field) = if !peers.is_empty() {
            (
                Some(peers),
                if removed.is_empty() {
                    None
                } else {
                    Some(removed)
                },
            )
        } else if !removed.is_empty() {
            (None, Some(removed))
        } else {
            (None, None)
        };

        Some(WireMapResponse {
            keep_alive: None,
            ping_request: None,
            node: Some(self_wire),
            derp_map: Some(guard.manifest.wire_derp_map.clone()),
            peers: peers_field,
            peers_changed: None,
            peers_removed: peers_removed_field,
            online_change: BTreeMap::new(),
            peer_seen_change: BTreeMap::new(),
            dns_config: Some(guard.manifest.wire_dns_config.clone()),
            domain: Some(guard.manifest.raw.domain.clone()),
            packet_filter: Some(node_policy.packet_filter),
            user_profiles: guard.manifest.wire_user_profiles.clone(),
            control_time: Some(Utc::now()),
            health: Some(Vec::new()),
        })
    }

    /// Expire timed-out HA router probes (triggering immediate `PrimaryRoutes` failover) and
    /// dispatch fresh `PingRequest` probe IDs to all online HA router candidates.
    pub fn tick_ha_probes(&self) {
        let now = Instant::now();
        let mut guard = self.lock_inner();
        let probe_timeout = Duration::from_secs(guard.manifest.raw.ha_probe_timeout_secs);

        // 1. Expire overdue probes and mark silent/frozen routers unhealthy.
        let mut newly_unhealthy = false;
        let expired_tokens: Vec<(String, i64)> = guard
            .pending_ha_probes
            .iter()
            .filter(|(_, p)| now >= p.deadline)
            .map(|(tok, p)| (tok.clone(), p.node_id))
            .collect();
        for (tok, nid) in expired_tokens {
            guard.pending_ha_probes.remove(&tok);
            if guard.unhealthy_routers.insert(nid) {
                tracing::warn!(
                    node_id = nid,
                    "HA router missed PingRequest deadline; failing over PrimaryRoutes"
                );
                newly_unhealthy = true;
            }
        }
        if newly_unhealthy && elect_primary_routes(&mut guard) {
            bump_revision(&mut guard, &self.rev_tx);
        }

        // 2. Identify online routers participating in any shared subnet route or exit-node pool.
        let mut route_counts: BTreeMap<IpNet, Vec<i64>> = BTreeMap::new();
        for rec in guard.nodes.values().filter(|n| !n.expired) {
            for r in rec.candidate_approved_routes(&guard.manifest) {
                route_counts.entry(r).or_default().push(rec.id);
            }
        }
        let mut ha_router_ids: BTreeSet<i64> = route_counts
            .values()
            .filter(|owners| owners.len() >= 2)
            .flat_map(|owners| owners.iter().copied())
            .filter(|id| guard.nodes.get(id).is_some_and(NodeRecord::is_online))
            .collect();
        // Keep probing any online router currently marked unhealthy even if sibling routers left
        // the pool (`owners.len() == 1`), so a sole remaining exit node can recover immediately.
        for &unhealthy_id in &guard.unhealthy_routers {
            if guard
                .nodes
                .get(&unhealthy_id)
                .is_some_and(NodeRecord::is_online)
            {
                ha_router_ids.insert(unhealthy_id);
            }
        }

        if ha_router_ids.is_empty() || guard.pending_ha_probes.len() >= MAX_PENDING_HA_PROBES {
            return;
        }

        let probe_interval = Duration::from_secs(guard.manifest.raw.ha_probe_interval_secs);
        for nid in ha_router_ids {
            if guard.pending_ha_probes.len() >= MAX_PENDING_HA_PROBES {
                break;
            }
            // Skip issuing a duplicate probe if one is already in flight or within interval.
            if guard.pending_ha_probes.values().any(|p| p.node_id == nid) {
                continue;
            }
            if guard
                .last_ha_probe_sent
                .get(&nid)
                .is_some_and(|last| now.duration_since(*last) < probe_interval)
            {
                continue;
            }
            let mut rand_bytes = [0u8; 16];
            if self.rng.fill(&mut rand_bytes).is_err() {
                continue;
            }
            let mut token = String::with_capacity(32);
            for b in rand_bytes {
                use std::fmt::Write as _;
                let _ = write!(&mut token, "{b:02x}");
            }
            let mut has_live_stream = false;
            for (stream_nid, tx) in guard.stream_ping_senders.values() {
                if *stream_nid == nid {
                    match tx.try_send(token.clone()) {
                        Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => {
                            has_live_stream = true;
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => {}
                    }
                }
            }
            if has_live_stream {
                guard.last_ha_probe_sent.insert(nid, now);
                guard.pending_ha_probes.insert(
                    token,
                    PendingHaProbe {
                        node_id: nid,
                        deadline: now + probe_timeout,
                    },
                );
            }
        }
    }

    /// Pre-flight check whether `token` matches an active HA probe owned by `caller_machine_key`
    /// without mutating state, so invalid probe IDs never consume session reservations.
    pub fn can_accept_ha_pong(
        &self,
        token: &str,
        caller_machine_key: Option<MachinePublicKey>,
    ) -> bool {
        let trimmed = token.trim();
        if trimmed.is_empty() || trimmed.len() > 128 {
            return false;
        }
        let guard = self.lock_inner();
        let Some(probe_nid) = guard.pending_ha_probes.get(trimmed).map(|p| p.node_id) else {
            return false;
        };
        match caller_machine_key {
            Some(caller_mk) => {
                guard
                    .nodes
                    .get(&probe_nid)
                    .and_then(NodeRecord::effective_machine_key)
                    == Some(caller_mk)
            }
            None => true,
        }
    }

    /// Record a `HEAD /machine/ping-response?id=<token>` callback from an HA router.
    /// When `caller_machine_key` is `Some` (Noise HTTP/2 path), verifies the caller owns the
    /// probed router before consuming the token.
    pub fn record_ha_pong(
        &self,
        token: &str,
        caller_machine_key: Option<MachinePublicKey>,
    ) -> bool {
        let trimmed = token.trim();
        if trimmed.is_empty() || trimmed.len() > 128 {
            return false;
        }
        let mut guard = self.lock_inner();
        let Some(probe_nid) = guard.pending_ha_probes.get(trimmed).map(|p| p.node_id) else {
            return false;
        };
        if let Some(caller_mk) = caller_machine_key
            && guard
                .nodes
                .get(&probe_nid)
                .and_then(NodeRecord::effective_machine_key)
                != Some(caller_mk)
        {
            return false;
        }
        let Some(probe) = guard.pending_ha_probes.remove(trimmed) else {
            return false;
        };
        if guard.unhealthy_routers.remove(&probe.node_id) {
            tracing::info!(
                node_id = probe.node_id,
                "HA router recovered PingRequest liveness"
            );
            if elect_primary_routes(&mut guard) {
                bump_revision(&mut guard, &self.rev_tx);
            }
        }
        true
    }
}

fn verify_machine_key(rec: &NodeRecord, client_mk: MachinePublicKey) -> bool {
    rec.effective_machine_key() == Some(client_mk)
}

fn truncate_utf8_in_place(s: &mut String, max_bytes: usize) {
    if s.len() > max_bytes {
        let end = s.floor_char_boundary(max_bytes);
        s.truncate(end);
    }
}

fn remaining_dyn_route_budget(inner: &InnerState, exclude_node_id: Option<i64>) -> usize {
    let used_by_others: usize = inner
        .nodes
        .values()
        .filter(|n| !n.is_static && !n.ephemeral && Some(n.id) != exclude_node_id)
        .map(|n| n.advertised_routes.len())
        .sum();
    MAX_TOTAL_DYNAMIC_ADVERTISED_ROUTES
        .saturating_sub(used_by_others)
        .min(MAX_ADVERTISED_ROUTES_PER_NODE)
}

fn commit_cand_onto_live(live: &mut NodeRecord, cand: NodeRecord) {
    live.node_key = cand.node_key;
    live.bound_machine_key = cand.bound_machine_key;
    live.bootstrap_key_digest = cand.bootstrap_key_digest;
    live.expired = cand.expired;
    live.tags = cand.tags;
    live.static_approved_routes = cand.static_approved_routes;
    live.user_id = cand.user_id;
    live.ephemeral = cand.ephemeral;
    live.cap = cand.cap;
    live.advertised_routes = cand.advertised_routes;
    live.home_derp = cand.home_derp;
    live.hostinfo = cand.hostinfo;
    live.has_reported_hostinfo = cand.has_reported_hostinfo;
    if cand.last_seen.is_some() {
        live.last_seen = cand.last_seen;
    }
    live.persist_in_flight = false;
}

fn commit_map_fields_onto_live(live: &mut NodeRecord, cand: NodeRecord) {
    live.cap = cand.cap;
    live.disco_key = cand.disco_key;
    live.endpoints = cand.endpoints;
    live.advertised_routes = cand.advertised_routes;
    live.home_derp = cand.home_derp;
    live.hostinfo = cand.hostinfo;
    live.has_reported_hostinfo = cand.has_reported_hostinfo;
    live.persist_in_flight = false;
}

fn apply_hostinfo_to_record(
    rec: &mut NodeRecord,
    mut hi: WireHostInfo,
    manifest: &ValidatedManifest,
    dynamic_route_budget: usize,
) -> bool {
    let mut changed = !rec.has_reported_hostinfo;
    rec.has_reported_hostinfo = true;

    truncate_utf8_in_place(&mut hi.ipn_version, MAX_HOSTINFO_STR_BYTES);
    truncate_utf8_in_place(&mut hi.os, MAX_HOSTINFO_STR_BYTES);
    truncate_utf8_in_place(&mut hi.os_version, MAX_HOSTINFO_STR_BYTES);
    if let Some(ref mut hname) = hi.hostname {
        truncate_utf8_in_place(hname, MAX_HOSTINFO_STR_BYTES);
    }

    let max_routes = if !rec.is_static && !rec.ephemeral {
        dynamic_route_budget.min(MAX_ADVERTISED_ROUTES_PER_NODE)
    } else {
        MAX_ADVERTISED_ROUTES_PER_NODE
    };
    let mut clean_routes = Vec::new();
    for r in hi.routable_ips {
        if clean_routes.len() >= max_routes {
            break;
        }
        let tr = r.trunc();
        let valid = tr.prefix_len() == 0
            || validate_non_exit_route(tr, manifest.raw.ipv4_pool, manifest.raw.ipv6_pool).is_ok();
        if valid && !clean_routes.contains(&tr) {
            clean_routes.push(tr);
        }
    }
    hi.routable_ips = clean_routes;

    hi.request_tags.truncate(MAX_REQUEST_TAGS_PER_NODE);
    for t in &mut hi.request_tags {
        truncate_utf8_in_place(t, 64);
    }
    hi.services.truncate(MAX_SERVICES_PER_NODE);
    for svc in &mut hi.services {
        truncate_utf8_in_place(&mut svc.proto, 32);
        truncate_utf8_in_place(&mut svc.description, 64);
    }

    if rec.advertised_routes != hi.routable_ips {
        rec.advertised_routes = hi.routable_ips.clone();
        changed = true;
    }
    if let Some(rid) = hi
        .net_info
        .as_ref()
        .and_then(|ni| ni.preferred_derp)
        .filter(|&r| r > 0)
        && rec.home_derp != Some(rid)
    {
        rec.home_derp = Some(rid);
        changed = true;
    }
    if rec.hostinfo != hi {
        rec.hostinfo = hi;
        changed = true;
    }
    changed
}

fn update_record_from_map_req(
    rec: &mut NodeRecord,
    req: &WireMapRequest,
    is_streaming: bool,
    manifest: &ValidatedManifest,
    dynamic_route_budget: usize,
    routes_changed: &mut bool,
) -> bool {
    let mut changed = false;
    if req.version > 0 && rec.cap != req.version {
        rec.cap = req.version;
        changed = true;
    }
    if let Some(dk) = req.disco_key
        && dk.to_bytes().iter().any(|&b| b != 0)
        && rec.disco_key != Some(dk)
    {
        rec.disco_key = Some(dk);
        changed = true;
    }

    // Per TS2021 cap >= 68, streaming requests (`Stream: true`) do not overwrite live `Hostinfo`
    // or `Endpoints` once a non-streaming update has been received.
    let accept_full_state = !is_streaming || !rec.has_reported_hostinfo;
    if accept_full_state {
        let mut bounded_eps: Vec<SocketAddr> = Vec::new();
        for &ep in req.endpoints.iter().take(MAX_ENDPOINTS_PER_NODE) {
            if !ep.ip().is_unspecified() && ep.port() != 0 && !bounded_eps.contains(&ep) {
                bounded_eps.push(ep);
            }
        }
        if (!is_streaming || rec.endpoints.is_empty()) && rec.endpoints != bounded_eps {
            rec.endpoints = bounded_eps;
            changed = true;
        }
        if let Some(ref hi) = req.hostinfo {
            let prev_adv = rec.advertised_routes.clone();
            if apply_hostinfo_to_record(rec, hi.clone(), manifest, dynamic_route_budget) {
                changed = true;
                if rec.advertised_routes != prev_adv {
                    *routes_changed = true;
                }
            }
        }
    }
    changed
}

fn recompute_derived(inner: &mut InnerState) -> Result<(), String> {
    let policy_nodes: Vec<PolicyNode> = inner
        .nodes
        .values()
        .filter(|n| !n.expired)
        .map(|n| n.to_policy_node(&inner.manifest))
        .collect();
    inner.compiled_policy = compile_policy(&inner.manifest, &policy_nodes)?;
    elect_primary_routes(inner);
    Ok(())
}

/// Elect sticky single-primary owners for every active non-default subnet prefix (`prefix_len > 0`).
/// Returns `true` if `primary_owners` changed.
fn elect_primary_routes(inner: &mut InnerState) -> bool {
    let mut candidates_by_prefix: BTreeMap<IpNet, Vec<i64>> = BTreeMap::new();
    for rec in inner.nodes.values().filter(|n| !n.expired) {
        for route in rec.candidate_approved_routes(&inner.manifest) {
            if route.prefix_len() > 0 {
                candidates_by_prefix.entry(route).or_default().push(rec.id);
            }
        }
    }

    let mut next_owners = BTreeMap::new();
    for (prefix, cands) in candidates_by_prefix {
        let healthy_online: Vec<i64> = cands
            .iter()
            .copied()
            .filter(|id| {
                inner.nodes.get(id).is_some_and(NodeRecord::is_online)
                    && !inner.unhealthy_routers.contains(id)
            })
            .collect();
        let any_online: Vec<i64> = cands
            .iter()
            .copied()
            .filter(|id| inner.nodes.get(id).is_some_and(NodeRecord::is_online))
            .collect();

        let pool = if !healthy_online.is_empty() {
            &healthy_online
        } else if !any_online.is_empty() {
            &any_online
        } else {
            &cands
        };

        let incumbent = inner.primary_owners.get(&prefix).copied();
        let winner = match incumbent {
            Some(inc) if pool.contains(&inc) => inc,
            _ => match pool.first().copied() {
                Some(first) => first,
                None => continue,
            },
        };
        next_owners.insert(prefix, winner);
    }

    let changed = inner.primary_owners != next_owners;
    inner.primary_owners = next_owners;
    changed
}

fn build_wire_node(inner: &InnerState, rec: &NodeRecord, is_self: bool) -> WireNode {
    let mut addresses = vec![IpNet::V4(Ipv4Net::from(rec.ipv4))];
    if let Some(v6) = rec.ipv6 {
        addresses.push(IpNet::V6(Ipv6Net::from(v6)));
    }

    let mut allowed_ips = addresses.clone();
    let mut primary_routes = Vec::new();
    for route in rec.candidate_approved_routes(&inner.manifest) {
        if route.prefix_len() == 0 {
            // Every healthy approved exit node advertises `0.0.0.0/0` / `::/0` in `AllowedIPs`.
            if !inner.unhealthy_routers.contains(&rec.id) && !allowed_ips.contains(&route) {
                allowed_ips.push(route);
            }
        } else if inner.primary_owners.get(&route) == Some(&rec.id) {
            if !allowed_ips.contains(&route) {
                allowed_ips.push(route);
            }
            if !primary_routes.contains(&route) {
                primary_routes.push(route);
            }
        }
    }

    let online = if is_self { None } else { Some(rec.is_online()) };
    let last_seen = if rec.is_online() { None } else { rec.last_seen };

    let mut wire_hostinfo = rec.hostinfo.clone();
    if !is_self {
        wire_hostinfo.request_tags.clear();
        wire_hostinfo
            .routable_ips
            .retain(|r| allowed_ips.contains(r));
    }

    WireNode {
        id: rec.id,
        stable_id: format!("keel-node-{}", rec.id),
        name: format!("{}.{}.", rec.name, inner.manifest.raw.domain),
        user: rec.user_id,
        key: rec.node_key,
        key_expiry: None,
        machine: rec.effective_machine_key(),
        disco_key: rec.disco_key,
        addresses,
        allowed_ips,
        endpoints: rec.endpoints.clone(),
        legacy_derp: rec.home_derp.map(|rid| format!("127.3.3.40:{rid}")),
        home_derp: rec.home_derp,
        hostinfo: wire_hostinfo,
        created: rec.created,
        cap: rec.cap,
        tags: rec.tags.clone(),
        primary_routes,
        last_seen,
        online,
        machine_authorized: !rec.expired,
        cap_map: BTreeMap::new(),
        expired: rec.expired,
    }
}

fn ct_eq_32(a: &[u8], b: &[u8; 32]) -> bool {
    if a.len() != 32 {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn match_bootstrap_key<'a>(
    manifest: &'a ValidatedManifest,
    secret: &str,
) -> Option<&'a super::manifest::ResolvedBootstrapKey> {
    let actual = digest(&SHA256, secret.as_bytes());
    let mut matched = None;
    for bk in &manifest.bootstrap_keys {
        if ct_eq_32(actual.as_ref(), &bk.digest) && matched.is_none() {
            matched = Some(bk);
        }
    }
    matched
}

fn resolve_wire_user(
    manifest: &ValidatedManifest,
    user_id: i64,
    tags: &[String],
) -> (i64, String, Option<String>) {
    if !tags.is_empty() || user_id <= 0 {
        let uid = manifest.users.first().map(|u| u.id).unwrap_or(1);
        return (
            uid,
            format!("tagged-devices@{}", manifest.raw.domain),
            Some("Tagged Devices".to_string()),
        );
    }
    if let Some(u) = manifest.users.iter().find(|u| u.id == user_id) {
        return (u.id, u.login_name.clone(), u.display_name.clone());
    }
    (user_id, format!("admin@{}", manifest.raw.domain), None)
}

fn allocate_dynamic_ipv4(inner: &InnerState, exclude_id: Option<i64>) -> Option<Ipv4Addr> {
    let pool = inner.manifest.raw.ipv4_pool.trunc();
    let net_u32 = u32::from(pool.network());
    let bcast_u32 = u32::from(pool.broadcast());
    let used: HashSet<Ipv4Addr> = inner
        .nodes
        .values()
        .filter(|n| Some(n.id) != exclude_id)
        .map(|n| n.ipv4)
        .collect();
    let max_scan = bcast_u32.saturating_sub(net_u32).min(65_536);
    for offset in 1..max_scan {
        let cand = Ipv4Addr::from(net_u32 + offset);
        if !is_reserved_tailnet_v4(cand) && !used.contains(&cand) {
            return Some(cand);
        }
    }
    None
}

fn allocate_dynamic_ipv6(inner: &InnerState, exclude_id: Option<i64>) -> Option<Ipv6Addr> {
    let pool = inner.manifest.raw.ipv6_pool?.trunc();
    let base = u128::from(pool.network());
    let used: HashSet<Ipv6Addr> = inner
        .nodes
        .values()
        .filter(|n| Some(n.id) != exclude_id)
        .filter_map(|n| n.ipv6)
        .collect();
    for offset in 1..=65_535u128 {
        let cand = Ipv6Addr::from(base.wrapping_add(offset));
        if pool.contains(&cand) && !is_invalid_tailnet_v6(cand) && !used.contains(&cand) {
            return Some(cand);
        }
    }
    None
}

fn unique_node_name(raw_host: &str, used: &HashSet<String>, fallback_id: i64) -> String {
    let mut clean: String = raw_host
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();
    while clean.contains("--") {
        clean = clean.replace("--", "-");
    }
    let base = clean.trim_matches('-');
    let base = if base.is_empty() || validate_dns_label(base).is_err() {
        format!("node-{fallback_id}")
    } else if base.len() > 55 {
        base[..55].trim_end_matches('-').to_string()
    } else {
        base.to_string()
    };

    if !used.contains(&base) {
        return base;
    }
    for idx in 2..10_000 {
        let cand = format!("{base}-{idx}");
        if validate_dns_label(&cand).is_ok() && !used.contains(&cand) {
            return cand;
        }
    }
    format!("node-{fallback_id}")
}

fn bump_revision(inner: &mut InnerState, rev_tx: &watch::Sender<u64>) {
    inner.revision = inner.revision.wrapping_add(1);
    rev_tx.send_replace(inner.revision);
}

fn push_persisted_record(
    rec: &NodeRecord,
    static_machine_bindings: &mut BTreeMap<NodePublicKey, MachinePublicKey>,
    dynamic_nodes: &mut Vec<PersistedDynamicNode>,
) {
    if rec.is_static {
        if rec.pinned_machine_key.is_none()
            && let Some(bound_mk) = rec.bound_machine_key
        {
            static_machine_bindings.insert(rec.node_key, bound_mk);
        }
    } else if !rec.ephemeral
        && let (Some(bound_mk), Some(digest)) = (rec.bound_machine_key, rec.bootstrap_key_digest)
    {
        dynamic_nodes.push(PersistedDynamicNode {
            id: rec.id,
            name: rec.name.clone(),
            node_key: rec.node_key,
            machine_key: bound_mk,
            bootstrap_key_sha256: format_sha256_hex(&digest),
            ipv4: rec.ipv4,
            ipv6: rec.ipv6,
            advertised_routes: rec.advertised_routes.clone(),
            home_derp: rec.home_derp,
            disco_key: rec.disco_key,
            cap: rec.cap,
            created: rec.created,
            last_seen: rec.last_seen,
            expired: rec.expired,
        });
    }
}

fn build_persisted_state(inner: &InnerState) -> PersistedControlState {
    build_persisted_state_with_override(inner, None, None)
}

fn build_persisted_state_from_nodes(nodes: &BTreeMap<i64, NodeRecord>) -> PersistedControlState {
    let mut static_machine_bindings = BTreeMap::new();
    let mut dynamic_nodes = Vec::new();
    for rec in nodes.values() {
        push_persisted_record(rec, &mut static_machine_bindings, &mut dynamic_nodes);
    }
    PersistedControlState {
        version: PERSISTED_STATE_VERSION,
        static_machine_bindings,
        dynamic_nodes,
    }
}

fn build_persisted_state_with_override(
    inner: &InnerState,
    override_rec: Option<&NodeRecord>,
    delete_id: Option<i64>,
) -> PersistedControlState {
    let mut static_machine_bindings = BTreeMap::new();
    let mut dynamic_nodes = Vec::new();
    let mut wrote_override = false;

    for rec in inner.nodes.values() {
        if Some(rec.id) == delete_id {
            continue;
        }
        if let Some(ov) = override_rec
            && ov.id == rec.id
        {
            push_persisted_record(ov, &mut static_machine_bindings, &mut dynamic_nodes);
            wrote_override = true;
        } else {
            push_persisted_record(rec, &mut static_machine_bindings, &mut dynamic_nodes);
        }
    }
    if let Some(ov) = override_rec
        && !wrote_override
    {
        push_persisted_record(ov, &mut static_machine_bindings, &mut dynamic_nodes);
    }

    PersistedControlState {
        version: PERSISTED_STATE_VERSION,
        static_machine_bindings,
        dynamic_nodes,
    }
}
