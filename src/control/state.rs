//! Thread-safe in-memory TS2021 control-plane state, zero-reauth static + `bootstrap_keys`
//! registration, `SIGHUP` manifest reconciliation, HA router `PrimaryRoutes` failover, and
//! per-recipient `WireMapResponse` synthesis.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex, MutexGuard},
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
    manifest::{ValidatedManifest, validate_dns_label},
    policy::{
        CompiledTailnetPolicy, PolicyNode, compile_policy, compute_approved_routes, user_logins_for,
    },
    wire::{
        WireHostInfo, WireMapRequest, WireMapResponse, WireNode, WireRegisterRequest,
        WireRegisterResponse,
    },
};

const MAGIC_DNS_V4: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 100);
const DEFAULT_NODE_CAP: u16 = 109;
const MAX_DYNAMIC_NODES: usize = 4096;
const MAX_ENDPOINTS_PER_NODE: usize = 32;
const MAX_PENDING_HA_PROBES: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MapReject {
    Unauthorized,
    BadRequest,
}

#[derive(Debug, Clone)]
struct NodeRecord {
    id: i64,
    is_static: bool,
    ephemeral: bool,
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
    active_streams: usize,
    expired: bool,
}

impl NodeRecord {
    fn is_online(&self) -> bool {
        self.active_streams > 0 && !self.expired
    }

    fn effective_machine_key(&self) -> Option<MachinePublicKey> {
        self.pinned_machine_key.or(self.bound_machine_key)
    }

    fn candidate_approved_routes(&self, manifest: &ValidatedManifest) -> Vec<IpNet> {
        let base_pn = PolicyNode {
            id: self.id,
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
    stream_ping_senders: BTreeMap<u64, (i64, mpsc::UnboundedSender<String>)>,
    next_stream_id: u64,
    revision: u64,
}

pub struct ControlState {
    inner: Mutex<InnerState>,
    rev_tx: watch::Sender<u64>,
    auth_keys_notify: Notify,
    external_base_url: Option<String>,
    rng: SystemRandom,
}

/// RAII guard for an active `/machine/map` (`Stream: true`) session; decrements `active_streams`
/// and broadcasts `Online: false` (or purges ephemeral nodes) when dropped.
pub struct MapSessionGuard {
    state: Arc<ControlState>,
    node_id: i64,
    stream_id: u64,
}

impl MapSessionGuard {
    pub fn node_id(&self) -> i64 {
        self.node_id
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
        let now = Utc::now();
        let manifest_arc = Arc::new(manifest);
        let mut nodes = BTreeMap::new();
        let mut key_to_id = HashMap::new();

        for sn in &manifest_arc.nodes {
            let rec = NodeRecord {
                id: sn.id,
                is_static: true,
                ephemeral: false,
                name: sn.name.clone(),
                user_id: sn.user_id,
                node_key: sn.node_key,
                pinned_machine_key: sn.machine_key,
                bound_machine_key: sn.machine_key,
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
                active_streams: 0,
                expired: false,
            };
            key_to_id.insert(rec.node_key, rec.id);
            nodes.insert(rec.id, rec);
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

        let (rev_tx, _) = watch::channel(inner.revision);
        Ok(Arc::new(Self {
            inner: Mutex::new(inner),
            rev_tx,
            auth_keys_notify: Notify::new(),
            external_base_url,
            rng: SystemRandom::new(),
        }))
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
        let now = Utc::now();
        let next_arc = Arc::new(next);
        let mut guard = self.lock_inner();

        // Snapshot dynamic nodes so non-conflicting `bootstrap_keys` sessions survive SIGHUP.
        let dynamic_prev: Vec<NodeRecord> = guard
            .nodes
            .values()
            .filter(|n| !n.is_static && !n.expired)
            .cloned()
            .collect();

        // Index previous static/dynamic sessions by `node_key` so live endpoints/disco/streams transfer.
        let prev_by_key: HashMap<NodePublicKey, NodeRecord> = guard
            .nodes
            .values()
            .map(|n| (n.node_key, n.clone()))
            .collect();

        let mut new_nodes = BTreeMap::new();
        let mut new_key_to_id = HashMap::new();
        let mut used_v4 = HashSet::new();
        let mut used_names = HashSet::new();

        for sn in &next_arc.nodes {
            let prev = prev_by_key.get(&sn.node_key);
            let rec = NodeRecord {
                id: sn.id,
                is_static: true,
                ephemeral: false,
                name: sn.name.clone(),
                user_id: sn.user_id,
                node_key: sn.node_key,
                pinned_machine_key: sn.machine_key,
                bound_machine_key: sn
                    .machine_key
                    .or_else(|| prev.and_then(|p| p.bound_machine_key)),
                disco_key: prev.and_then(|p| p.disco_key),
                ipv4: sn.ipv4,
                ipv6: sn.ipv6,
                tags: sn.tags.clone(),
                static_approved_routes: sn.approved_routes.clone(),
                advertised_routes: prev
                    .map(|p| p.advertised_routes.clone())
                    .unwrap_or_default(),
                has_reported_hostinfo: prev.is_some_and(|p| p.has_reported_hostinfo),
                hostinfo: prev.map(|p| p.hostinfo.clone()).unwrap_or_default(),
                endpoints: prev.map(|p| p.endpoints.clone()).unwrap_or_default(),
                home_derp: prev.and_then(|p| p.home_derp),
                cap: prev.map(|p| p.cap).unwrap_or(DEFAULT_NODE_CAP),
                created: prev.map(|p| p.created).unwrap_or(now),
                last_seen: prev.and_then(|p| p.last_seen),
                active_streams: prev.map(|p| p.active_streams).unwrap_or(0),
                expired: false,
            };
            used_v4.insert(rec.ipv4);
            used_names.insert(rec.name.clone());
            new_key_to_id.insert(rec.node_key, rec.id);
            new_nodes.insert(rec.id, rec);
        }

        let mut next_id = new_nodes.keys().next_back().copied().unwrap_or(0) + 1;
        for mut dyn_rec in dynamic_prev {
            if new_key_to_id.contains_key(&dyn_rec.node_key) || used_v4.contains(&dyn_rec.ipv4) {
                continue;
            }
            if new_nodes.contains_key(&dyn_rec.id) {
                dyn_rec.id = next_id;
                next_id += 1;
            } else {
                next_id = next_id.max(dyn_rec.id + 1);
            }
            if used_names.contains(&dyn_rec.name) {
                dyn_rec.name = unique_node_name(&dyn_rec.name, &used_names, dyn_rec.id);
            }
            used_v4.insert(dyn_rec.ipv4);
            used_names.insert(dyn_rec.name.clone());
            new_key_to_id.insert(dyn_rec.node_key, dyn_rec.id);
            new_nodes.insert(dyn_rec.id, dyn_rec);
        }

        let policy_nodes: Vec<PolicyNode> = new_nodes
            .values()
            .filter(|n| !n.expired)
            .map(|n| n.to_policy_node(&next_arc))
            .collect();
        let candidate_policy = compile_policy(&next_arc, &policy_nodes)?;

        guard.manifest = next_arc;
        guard.nodes = new_nodes;
        guard.key_to_id = new_key_to_id;
        guard.compiled_policy = candidate_policy;
        elect_primary_routes(&mut guard);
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
            let Some(rec) = guard.nodes.get_mut(&existing_id) else {
                return (
                    WireRegisterResponse::rejected("internal node index mismatch"),
                    false,
                );
            };
            if let Some(pinned) = rec.pinned_machine_key
                && pinned != client_machine_key
            {
                return (
                    WireRegisterResponse::rejected(
                        "Noise machine_key does not match manifest pinned machine_key",
                    ),
                    false,
                );
            }
            if let Some(bound) = rec.bound_machine_key
                && bound != client_machine_key
                && matched_bk.is_none()
            {
                return (
                    WireRegisterResponse::rejected(
                        "Noise machine_key mismatch for registered node_key",
                    ),
                    false,
                );
            }
            rec.bound_machine_key = Some(client_machine_key);

            let (uid, login, display) = resolve_wire_user(&manifest, rec.user_id, &rec.tags);
            if is_past_expiry {
                let was_expired = rec.expired;
                rec.expired = true;
                rec.last_seen = Some(now);
                drop(recompute_derived(&mut guard));
                bump_revision(&mut guard, &self.rev_tx);
                drop(guard);
                if !was_expired {
                    self.auth_keys_notify.notify_one();
                }
                return (WireRegisterResponse::expired(uid, &login), !was_expired);
            }

            if rec.expired {
                if matched_bk.is_some() {
                    rec.expired = false;
                } else {
                    return (WireRegisterResponse::expired(uid, &login), false);
                }
            }

            let mut changed = false;
            if req.version > 0 && rec.cap != req.version {
                rec.cap = req.version;
                changed = true;
            }
            if let Some(hi) = req.hostinfo {
                changed |= apply_hostinfo_to_record(rec, hi);
            }
            if changed {
                drop(recompute_derived(&mut guard));
                bump_revision(&mut guard, &self.rev_tx);
            }
            return (
                WireRegisterResponse::authorized(uid, &login, display.as_deref()),
                false,
            );
        }

        if is_past_expiry {
            return (WireRegisterResponse::expired(1, "logged-out"), false);
        }

        // 2. Key rotation (`OldNodeKey` -> `NodeKey`) gated on a valid `bootstrap_keys` secret.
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
            let Some(rec) = guard.nodes.get_mut(&existing_id) else {
                return (
                    WireRegisterResponse::rejected("internal node index mismatch"),
                    false,
                );
            };
            if let Some(pinned) = rec.pinned_machine_key
                && pinned != client_machine_key
            {
                return (
                    WireRegisterResponse::rejected(
                        "Noise machine_key does not match manifest pinned machine_key",
                    ),
                    false,
                );
            }
            guard.key_to_id.remove(&old_key);
            let Some(rec) = guard.nodes.get_mut(&existing_id) else {
                return (
                    WireRegisterResponse::rejected("internal node index mismatch"),
                    false,
                );
            };
            rec.node_key = node_key;
            rec.bound_machine_key = Some(client_machine_key);
            rec.expired = false;
            if !rec.is_static {
                rec.tags = bk.tags;
                rec.static_approved_routes = bk.auto_approve_routes;
                rec.ephemeral = bk.ephemeral || req.ephemeral;
                rec.user_id = bk.user_id;
            }
            if req.version > 0 {
                rec.cap = req.version;
            }
            if let Some(hi) = req.hostinfo {
                let _ = apply_hostinfo_to_record(rec, hi);
            }
            let (uid, login, display) = resolve_wire_user(&manifest, rec.user_id, &rec.tags);
            guard.key_to_id.insert(node_key, existing_id);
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

        let dynamic_count = guard.nodes.values().filter(|n| !n.is_static).count();
        if dynamic_count >= MAX_DYNAMIC_NODES {
            return (
                WireRegisterResponse::rejected("dynamic bootstrap node limit reached"),
                false,
            );
        }

        let Some(ipv4) = allocate_dynamic_ipv4(&guard) else {
            return (WireRegisterResponse::rejected("ipv4_pool exhausted"), false);
        };
        let ipv6 = allocate_dynamic_ipv6(&guard);
        let new_id = guard.nodes.keys().next_back().copied().unwrap_or(0) + 1;
        let used_names: HashSet<String> = guard.nodes.values().map(|n| n.name.clone()).collect();
        let requested_host = req
            .hostinfo
            .as_ref()
            .and_then(|h| h.hostname.as_deref())
            .unwrap_or("");
        let name = unique_node_name(requested_host, &used_names, new_id);

        let mut rec = NodeRecord {
            id: new_id,
            is_static: false,
            ephemeral: bk.ephemeral || req.ephemeral,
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
            active_streams: 0,
            expired: false,
        };
        if let Some(hi) = req.hostinfo {
            let _ = apply_hostinfo_to_record(&mut rec, hi);
        }
        let (uid, login, display) = resolve_wire_user(&guard.manifest, rec.user_id, &rec.tags);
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
        let mut guard = self.lock_inner();
        let Some(&node_id) = guard.key_to_id.get(&node_key) else {
            return Err(MapReject::Unauthorized);
        };
        let Some(rec) = guard.nodes.get_mut(&node_id) else {
            return Err(MapReject::Unauthorized);
        };
        if rec.expired {
            return Err(MapReject::Unauthorized);
        }
        if !verify_or_bind_machine_key(rec, client_machine_key) {
            return Err(MapReject::Unauthorized);
        }

        let mut changed = false;
        let mut routes_changed = false;
        if req.read_only != Some(true) {
            changed |= update_record_from_map_req(rec, req, false, &mut routes_changed);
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
            mpsc::UnboundedReceiver<String>,
            watch::Receiver<u64>,
        ),
        MapReject,
    > {
        let Some(node_key) = req.node_key else {
            return Err(MapReject::BadRequest);
        };
        let mut guard = self.lock_inner();
        let Some(&node_id) = guard.key_to_id.get(&node_key) else {
            return Err(MapReject::Unauthorized);
        };
        let Some(rec) = guard.nodes.get_mut(&node_id) else {
            return Err(MapReject::Unauthorized);
        };
        if rec.expired {
            return Err(MapReject::Unauthorized);
        }
        if !verify_or_bind_machine_key(rec, client_machine_key) {
            return Err(MapReject::Unauthorized);
        }

        let was_online = rec.is_online();
        rec.active_streams = rec.active_streams.saturating_add(1);
        rec.last_seen = Some(Utc::now());

        let mut routes_changed = false;
        let mut changed = !was_online;
        if req.read_only != Some(true) {
            changed |= update_record_from_map_req(rec, req, true, &mut routes_changed);
        }

        let stream_id = guard.next_stream_id;
        guard.next_stream_id = guard.next_stream_id.wrapping_add(1);
        let (ping_tx, ping_rx) = mpsc::unbounded_channel();
        guard
            .stream_ping_senders
            .insert(stream_id, (node_id, ping_tx));

        if !was_online || routes_changed {
            drop(recompute_derived(&mut guard));
        }
        if changed || routes_changed {
            bump_revision(&mut guard, &self.rev_tx);
        }
        let rev_rx = self.rev_tx.subscribe();
        Ok((
            MapSessionGuard {
                state: Arc::clone(self),
                node_id,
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
        if let Some(rec) = guard.nodes.get_mut(&node_id) {
            rec.active_streams = rec.active_streams.saturating_sub(1);
            rec.last_seen = Some(Utc::now());
            if rec.active_streams == 0 {
                went_offline = true;
                if rec.ephemeral && !rec.is_static {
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

    /// Build a complete `WireMapResponse` for `recipient_id`, emitting `PeersRemoved` tombstones
    /// whenever previously visible peers are removed (including transitions to zero visible peers).
    pub fn build_map_response_for(
        &self,
        recipient_id: i64,
        prev_visible_peers: &mut BTreeSet<i64>,
    ) -> Option<WireMapResponse> {
        let guard = self.lock_inner();
        let me = guard.nodes.get(&recipient_id)?;
        if me.expired {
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
        let ha_router_ids: BTreeSet<i64> = route_counts
            .values()
            .filter(|owners| owners.len() >= 2)
            .flat_map(|owners| owners.iter().copied())
            .filter(|id| guard.nodes.get(id).is_some_and(NodeRecord::is_online))
            .collect();

        if ha_router_ids.is_empty() || guard.pending_ha_probes.len() >= MAX_PENDING_HA_PROBES {
            return;
        }

        let probe_interval = Duration::from_secs(guard.manifest.raw.ha_probe_interval_secs);
        for nid in ha_router_ids {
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
            let mut delivered = false;
            for (stream_nid, tx) in guard.stream_ping_senders.values() {
                if *stream_nid == nid && tx.send(token.clone()).is_ok() {
                    delivered = true;
                }
            }
            if delivered {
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

    /// Record a `HEAD /machine/ping-response?id=<token>` callback from an HA router.
    pub fn record_ha_pong(&self, token: &str) -> bool {
        let trimmed = token.trim();
        if trimmed.is_empty() || trimmed.len() > 128 {
            return false;
        }
        let mut guard = self.lock_inner();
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

fn verify_or_bind_machine_key(rec: &mut NodeRecord, client_mk: MachinePublicKey) -> bool {
    if let Some(pinned) = rec.pinned_machine_key {
        return pinned == client_mk;
    }
    match rec.bound_machine_key {
        Some(bound) => bound == client_mk,
        None => {
            rec.bound_machine_key = Some(client_mk);
            true
        }
    }
}

fn apply_hostinfo_to_record(rec: &mut NodeRecord, mut hi: WireHostInfo) -> bool {
    let mut changed = !rec.has_reported_hostinfo;
    rec.has_reported_hostinfo = true;
    hi.routable_ips = hi
        .routable_ips
        .into_iter()
        .filter(|r| r.prefix_len() != 1)
        .map(|r| r.trunc())
        .collect();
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
            if apply_hostinfo_to_record(rec, hi.clone()) {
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
        hostinfo: rec.hostinfo.clone(),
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

fn allocate_dynamic_ipv4(inner: &InnerState) -> Option<Ipv4Addr> {
    let pool = inner.manifest.raw.ipv4_pool.trunc();
    let net_u32 = u32::from(pool.network());
    let bcast_u32 = u32::from(pool.broadcast());
    let used: HashSet<Ipv4Addr> = inner.nodes.values().map(|n| n.ipv4).collect();
    let max_scan = bcast_u32.saturating_sub(net_u32).min(65_536);
    for offset in 1..max_scan {
        let cand = Ipv4Addr::from(net_u32 + offset);
        if cand != MAGIC_DNS_V4
            && !cand.is_unspecified()
            && !cand.is_loopback()
            && !used.contains(&cand)
        {
            return Some(cand);
        }
    }
    None
}

fn allocate_dynamic_ipv6(inner: &InnerState) -> Option<Ipv6Addr> {
    let pool = inner.manifest.raw.ipv6_pool?.trunc();
    let base = u128::from(pool.network());
    let used: HashSet<Ipv6Addr> = inner.nodes.values().filter_map(|n| n.ipv6).collect();
    for offset in 1..=65_535u128 {
        let cand = Ipv6Addr::from(base.wrapping_add(offset));
        if pool.contains(&cand) && !used.contains(&cand) {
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
