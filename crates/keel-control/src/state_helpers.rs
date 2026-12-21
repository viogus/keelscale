//! Pure state records, policy/route synthesis, bootstrap authorization validation, unstreamed
//! ephemeral node GC, and atomic persistence snapshot builders for [`super::state::ControlState`].

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Instant,
};

use chrono::{DateTime, Utc};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use ring::digest::{SHA256, digest};
use tokio::sync::{mpsc, watch};
use ts_keys::{DiscoPublicKey, MachinePublicKey, NodePublicKey};

use super::{
    manifest::{
        MAX_SAFE_ENTITY_ID, ResolvedBootstrapKey, ValidatedManifest, is_invalid_tailnet_v6,
        is_reserved_tailnet_v4, validate_dns_label, validate_non_exit_route,
    },
    persist::{
        PERSISTED_STATE_VERSION, PersistedControlState, PersistedDynamicNode, format_sha256_hex,
    },
    policy::{
        CompiledTailnetPolicy, PolicyNode, compile_policy, compute_approved_routes, user_logins_for,
    },
    wire::{WireHostInfo, WireMapRequest, WireNode},
};

pub(crate) const MAX_ENDPOINTS_PER_NODE: usize = 32;
pub(crate) const MAX_ADVERTISED_ROUTES_PER_NODE: usize = 256;
/// Global cap on total persisted *approved* routes across all durable dynamic nodes so serialized
/// `control-state.json` remains strictly bounded well below [`super::persist::MAX_STATE_FILE_BYTES`].
pub(crate) const MAX_TOTAL_DYNAMIC_ADVERTISED_ROUTES: usize = 16_384;
/// Per-node cap on unapproved advertised routes persisted for a durable dynamic node (`[H-13]`),
/// preventing low-privilege dynamic nodes from exhausting the global dynamic route budget or
/// bloating `control-state.json`.
pub(crate) const MAX_UNAPPROVED_DYN_ROUTES_PER_NODE: usize = 8;
/// Per-`bootstrap_keys` entry cap on active dynamic nodes (`[H-13]`).
pub(crate) const MAX_ACTIVE_DYN_NODES_PER_BOOTSTRAP_KEY: usize = 512;
/// Per-`bootstrap_keys` entry cap on total retained (active + expired) dynamic nodes (`[H-08]`).
pub(crate) const MAX_TOTAL_DYN_NODES_PER_BOOTSTRAP_KEY: usize = 1024;
/// Per-`MachinePublicKey` cap on active dynamic nodes (`[H-13]`).
pub(crate) const MAX_ACTIVE_DYN_NODES_PER_MACHINE_KEY: usize = 32;
/// Per-`MachinePublicKey` cap on total retained (active + expired) dynamic nodes (`[H-08]`).
pub(crate) const MAX_TOTAL_DYN_NODES_PER_MACHINE_KEY: usize = 64;
/// Hard byte cap on wire `RegisterRequest.Auth.AuthKey` before SHA-256 hashing (`[M-09]`).
pub(crate) const MAX_REGISTER_AUTH_KEY_BYTES: usize = 256;
const MAX_REQUEST_TAGS_PER_NODE: usize = 32;
const MAX_SERVICES_PER_NODE: usize = 64;
const MAX_HOSTINFO_STR_BYTES: usize = 128;
/// Idle grace window (`60s`) before an `ephemeral: true` dynamic node that registered via
/// `/machine/register` without ever opening `/machine/map` is reaped automatically.
pub(crate) const UNSTREAMED_EPHEMERAL_TTL_SECS: i64 = 60;
const MAP_UPDATE_BURST_MILLITOKENS: u64 = 16_000;
const MAP_UPDATE_REFILL_PER_SEC: u64 = 4;
const MAP_STREAM_OPEN_BURST_MILLITOKENS: u64 = 12_000;
const MAP_STREAM_OPEN_REFILL_PER_SEC: u64 = 2;
const DURABLE_MAP_PERSIST_BURST_MILLITOKENS: u64 = 256_000;
const DURABLE_MAP_PERSIST_REFILL_PER_SEC: u64 = 128;
const MACHINE_DURABLE_PERSIST_BURST_MILLITOKENS: u64 = 16_000;
const MACHINE_DURABLE_PERSIST_REFILL_PER_SEC: u64 = 8;
const DURABLE_BK_PERSIST_BURST_MILLITOKENS: u64 = 64_000;
const DURABLE_BK_PERSIST_REFILL_PER_SEC: u64 = 16;
const MAX_MACHINE_DURABLE_PERSIST_BUCKETS: usize = 4_096;
const REGISTER_MACHINE_BURST_MILLITOKENS: u64 = 24_000;
const REGISTER_MACHINE_REFILL_PER_SEC: u64 = 4;
const REGISTER_BK_BURST_MILLITOKENS: u64 = 128_000;
const REGISTER_BK_REFILL_PER_SEC: u64 = 16;
const MAX_REGISTER_MACHINE_BUCKETS: usize = 8_192;

pub(crate) struct SimpleRateBucket {
    millitokens: u64,
    burst_mt: u64,
    refill_per_sec: u64,
    last_refill: Instant,
}

impl SimpleRateBucket {
    pub(crate) fn new(burst_mt: u64, refill_per_sec: u64, now: Instant) -> Self {
        Self {
            millitokens: burst_mt,
            burst_mt,
            refill_per_sec,
            last_refill: now,
        }
    }

    pub(crate) fn try_acquire(&mut self, now: Instant) -> bool {
        let elapsed_ms = now
            .saturating_duration_since(self.last_refill)
            .as_millis()
            .min(60_000) as u64;
        if elapsed_ms > 0 {
            self.millitokens = self
                .millitokens
                .saturating_add(elapsed_ms.saturating_mul(self.refill_per_sec))
                .min(self.burst_mt);
            self.last_refill = now;
        }
        if self.millitokens < 1_000 {
            return false;
        }
        self.millitokens -= 1_000;
        true
    }
}

pub(crate) struct NodeMapRateBucket {
    millitokens: u64,
    stream_open_mt: u64,
    last_refill: Instant,
}

impl NodeMapRateBucket {
    pub(crate) fn new(now: Instant) -> Self {
        Self {
            millitokens: MAP_UPDATE_BURST_MILLITOKENS,
            stream_open_mt: MAP_STREAM_OPEN_BURST_MILLITOKENS,
            last_refill: now,
        }
    }

    fn refill(&mut self, now: Instant) {
        let elapsed_ms = now
            .saturating_duration_since(self.last_refill)
            .as_millis()
            .min(60_000) as u64;
        if elapsed_ms > 0 {
            self.millitokens = self
                .millitokens
                .saturating_add(elapsed_ms.saturating_mul(MAP_UPDATE_REFILL_PER_SEC))
                .min(MAP_UPDATE_BURST_MILLITOKENS);
            self.stream_open_mt = self
                .stream_open_mt
                .saturating_add(elapsed_ms.saturating_mul(MAP_STREAM_OPEN_REFILL_PER_SEC))
                .min(MAP_STREAM_OPEN_BURST_MILLITOKENS);
            self.last_refill = now;
        }
    }

    pub(crate) fn try_acquire(&mut self, now: Instant) -> bool {
        self.refill(now);
        if self.millitokens < 1000 {
            return false;
        }
        self.millitokens -= 1000;
        true
    }

    pub(crate) fn try_acquire_stream_open(&mut self, now: Instant) -> bool {
        self.refill(now);
        if self.stream_open_mt < 1000 {
            return false;
        }
        self.stream_open_mt -= 1000;
        true
    }
}

#[derive(Debug, Clone)]
pub(crate) struct NodeRecord {
    pub(crate) id: i64,
    pub(crate) is_static: bool,
    pub(crate) allow_tofu: bool,
    pub(crate) ephemeral: bool,
    pub(crate) bootstrap_key_digest: Option<[u8; 32]>,
    pub(crate) name: String,
    pub(crate) user_id: i64,
    pub(crate) node_key: NodePublicKey,
    pub(crate) pinned_machine_key: Option<MachinePublicKey>,
    pub(crate) bound_machine_key: Option<MachinePublicKey>,
    pub(crate) disco_key: Option<DiscoPublicKey>,
    pub(crate) ipv4: Ipv4Addr,
    pub(crate) ipv6: Option<Ipv6Addr>,
    pub(crate) tags: Vec<String>,
    pub(crate) static_approved_routes: Vec<IpNet>,
    pub(crate) advertised_routes: Vec<IpNet>,
    pub(crate) has_reported_hostinfo: bool,
    pub(crate) hostinfo: WireHostInfo,
    pub(crate) endpoints: Vec<SocketAddr>,
    pub(crate) home_derp: Option<u32>,
    pub(crate) cap: u16,
    pub(crate) created: DateTime<Utc>,
    pub(crate) last_seen: Option<DateTime<Utc>>,
    pub(crate) active_stream_ids: BTreeSet<u64>,
    pub(crate) persist_in_flight: bool,
    pub(crate) expired: bool,
}

impl NodeRecord {
    pub(crate) fn is_online(&self) -> bool {
        !self.active_stream_ids.is_empty() && !self.expired
    }

    pub(crate) fn effective_machine_key(&self) -> Option<MachinePublicKey> {
        self.pinned_machine_key.or(self.bound_machine_key)
    }

    pub(crate) fn candidate_approved_routes(&self, manifest: &ValidatedManifest) -> Vec<IpNet> {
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
        if self.has_reported_hostinfo || !self.is_static {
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

    pub(crate) fn to_policy_node(&self, manifest: &ValidatedManifest) -> PolicyNode {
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
pub(crate) struct PendingHaProbe {
    pub(crate) node_id: i64,
    pub(crate) deadline: Instant,
}

pub(crate) struct InnerState {
    pub(crate) manifest: Arc<ValidatedManifest>,
    pub(crate) nodes: BTreeMap<i64, NodeRecord>,
    pub(crate) key_to_id: HashMap<NodePublicKey, i64>,
    pub(crate) compiled_policy: CompiledTailnetPolicy,
    pub(crate) primary_owners: BTreeMap<IpNet, i64>,
    pub(crate) unhealthy_routers: HashSet<i64>,
    pub(crate) pending_ha_probes: HashMap<String, PendingHaProbe>,
    pub(crate) last_ha_probe_sent: HashMap<i64, Instant>,
    pub(crate) ha_probe_cursor: i64,
    pub(crate) stream_ping_senders: BTreeMap<u64, (i64, mpsc::Sender<String>)>,
    pub(crate) stream_cancels: BTreeMap<u64, (i64, watch::Sender<bool>)>,
    pub(crate) map_update_buckets: HashMap<i64, NodeMapRateBucket>,
    pub(crate) durable_map_persist_bucket: Option<SimpleRateBucket>,
    pub(crate) machine_durable_persist_buckets: HashMap<MachinePublicKey, SimpleRateBucket>,
    pub(crate) durable_bk_buckets: HashMap<[u8; 32], SimpleRateBucket>,
    pub(crate) register_machine_buckets: HashMap<MachinePublicKey, SimpleRateBucket>,
    pub(crate) register_bk_buckets: HashMap<[u8; 32], SimpleRateBucket>,
    pub(crate) recent_single_node_revs: [(u64, i64); 32],
    pub(crate) next_stream_id: u64,
    pub(crate) revision: u64,
}

impl InnerState {
    pub(crate) fn allow_map_mutation(&mut self, node_id: i64, now: Instant) -> bool {
        self.map_update_buckets
            .entry(node_id)
            .or_insert_with(|| NodeMapRateBucket::new(now))
            .try_acquire(now)
    }

    pub(crate) fn allow_map_stream_open(&mut self, node_id: i64, now: Instant) -> bool {
        self.map_update_buckets
            .entry(node_id)
            .or_insert_with(|| NodeMapRateBucket::new(now))
            .try_acquire_stream_open(now)
    }

    pub(crate) fn allow_durable_persist_with_bk(
        &mut self,
        client_mk: MachinePublicKey,
        bk_digest: Option<[u8; 32]>,
        now: Instant,
    ) -> bool {
        if let Some(digest) = bk_digest {
            let bk_ok = self
                .durable_bk_buckets
                .entry(digest)
                .or_insert_with(|| {
                    SimpleRateBucket::new(
                        DURABLE_BK_PERSIST_BURST_MILLITOKENS,
                        DURABLE_BK_PERSIST_REFILL_PER_SEC,
                        now,
                    )
                })
                .try_acquire(now);
            if !bk_ok {
                return false;
            }
        }
        self.allow_durable_persist(client_mk, now)
    }

    pub(crate) fn allow_durable_persist(
        &mut self,
        client_mk: MachinePublicKey,
        now: Instant,
    ) -> bool {
        if !self
            .machine_durable_persist_buckets
            .contains_key(&client_mk)
            && self.machine_durable_persist_buckets.len() >= MAX_MACHINE_DURABLE_PERSIST_BUCKETS
        {
            self.machine_durable_persist_buckets
                .retain(|_, b| now.saturating_duration_since(b.last_refill).as_secs() < 60);
            if self.machine_durable_persist_buckets.len() >= MAX_MACHINE_DURABLE_PERSIST_BUCKETS
                && let Some(oldest_k) = self
                    .machine_durable_persist_buckets
                    .iter()
                    .min_by_key(|(_, b)| b.last_refill)
                    .map(|(k, _)| *k)
            {
                self.machine_durable_persist_buckets.remove(&oldest_k);
            }
        }
        let m_ok = self
            .machine_durable_persist_buckets
            .entry(client_mk)
            .or_insert_with(|| {
                SimpleRateBucket::new(
                    MACHINE_DURABLE_PERSIST_BURST_MILLITOKENS,
                    MACHINE_DURABLE_PERSIST_REFILL_PER_SEC,
                    now,
                )
            })
            .try_acquire(now);
        if !m_ok {
            return false;
        }
        self.durable_map_persist_bucket
            .get_or_insert_with(|| {
                SimpleRateBucket::new(
                    DURABLE_MAP_PERSIST_BURST_MILLITOKENS,
                    DURABLE_MAP_PERSIST_REFILL_PER_SEC,
                    now,
                )
            })
            .try_acquire(now)
    }

    pub(crate) fn allow_register_rpc(
        &mut self,
        client_mk: MachinePublicKey,
        bk_digest: Option<[u8; 32]>,
        known_machine_key: bool,
        now: Instant,
    ) -> bool {
        // Check `register_bk_buckets` BEFORE inserting or evicting `register_machine_buckets`
        // (`[M-09]`), so rotating random `MachinePublicKey`s under one bootstrap key gets stopped
        // by the per-key bucket without evicting legitimate machines' rate-limit state.
        if let Some(digest) = bk_digest {
            let bk_ok = self
                .register_bk_buckets
                .entry(digest)
                .or_insert_with(|| {
                    SimpleRateBucket::new(
                        REGISTER_BK_BURST_MILLITOKENS,
                        REGISTER_BK_REFILL_PER_SEC,
                        now,
                    )
                })
                .try_acquire(now);
            if !bk_ok {
                return false;
            }
        } else if !known_machine_key {
            // Do NOT insert unknown unauthenticated `MachinePublicKey`s into
            // `register_machine_buckets` (`[H-05]`): prevents WAN floods from evicting legitimate
            // machines' rate-limit buckets or thrashing `retain()`/`min_by_key()` under the lock.
            return true;
        }
        if !self.register_machine_buckets.contains_key(&client_mk)
            && self.register_machine_buckets.len() >= MAX_REGISTER_MACHINE_BUCKETS
        {
            self.register_machine_buckets
                .retain(|_, b| now.saturating_duration_since(b.last_refill).as_secs() < 60);
            if self.register_machine_buckets.len() >= MAX_REGISTER_MACHINE_BUCKETS
                && let Some(oldest_k) = self
                    .register_machine_buckets
                    .iter()
                    .min_by_key(|(_, b)| b.last_refill)
                    .map(|(k, _)| *k)
            {
                self.register_machine_buckets.remove(&oldest_k);
            }
        }
        self.register_machine_buckets
            .entry(client_mk)
            .or_insert_with(|| {
                SimpleRateBucket::new(
                    REGISTER_MACHINE_BURST_MILLITOKENS,
                    REGISTER_MACHINE_REFILL_PER_SEC,
                    now,
                )
            })
            .try_acquire(now)
    }
}

pub(crate) fn verify_machine_key(rec: &NodeRecord, client_mk: MachinePublicKey) -> bool {
    rec.effective_machine_key() == Some(client_mk)
}

pub(crate) fn bootstrap_principal_matches_record(
    rec: &NodeRecord,
    bk: &ResolvedBootstrapKey,
) -> bool {
    bk.tags == rec.tags && (!rec.tags.is_empty() || bk.user_id == rec.user_id)
}

/// Validate that `bk` is permitted to perform initial TOFU `MachinePublicKey` binding on a
/// declarative static manifest node declared without `machine_key`:
/// - `bk` must not be `ephemeral` (a static node is durable by definition),
/// - `bk.tags` and (when untagged) `bk.user_id` must match the static node,
/// - every route in `orig_rec.static_approved_routes` must be authorized either by
///   `bk.auto_approve_routes` or by `manifest.autoApprovers` for that principal (`P2-9c`).
pub(crate) fn bootstrap_key_allows_node_key(
    bk: &ResolvedBootstrapKey,
    node_key: NodePublicKey,
) -> bool {
    bk.allowed_node_keys.is_empty() || bk.allowed_node_keys.contains(&node_key)
}

pub(crate) fn validate_static_tofu_bootstrap(
    manifest: &ValidatedManifest,
    orig_rec: &NodeRecord,
    bk: &ResolvedBootstrapKey,
) -> Result<(), &'static str> {
    if !orig_rec.allow_tofu {
        return Err(
            "unpinned static node TOFU binding is disabled; pin machine_key in tailnet.hujson",
        );
    }
    if bk.ephemeral {
        return Err("ephemeral bootstrap auth key cannot bind a declarative static manifest node");
    }
    if !bootstrap_key_allows_node_key(bk, orig_rec.node_key) {
        return Err("bootstrap auth key allowed_node_keys does not permit this static node_key");
    }
    if !bootstrap_principal_matches_record(orig_rec, bk) {
        return Err("bootstrap auth key tags/user do not match static manifest node");
    }
    if !orig_rec.static_approved_routes.is_empty() {
        // Evaluate `autoApprovers` strictly against the enrolling `bootstrap_keys` principal
        // (`tags` / `user_logins`), NEVER against the target static node's `name` or Tailscale IP
        // (`[M-02]`), so a low-privilege bootstrap key cannot bind an unpinned static router merely
        // because `autoApprovers` names the static router itself.
        let bk_pn = PolicyNode {
            id: 0,
            is_static: false,
            name: String::new(),
            user_id: bk.user_id,
            user_logins: user_logins_for(manifest, bk.user_id),
            ipv4: Ipv4Addr::UNSPECIFIED,
            ipv6: None,
            tags: bk.tags.clone(),
            approved_routes: Vec::new(),
        };
        let covered = compute_approved_routes(
            manifest,
            &bk_pn,
            &bk.auto_approve_routes,
            &orig_rec.static_approved_routes,
        );
        if !orig_rec
            .static_approved_routes
            .iter()
            .all(|r| covered.contains(r))
        {
            return Err(
                "bootstrap auth key auto_approve_routes do not cover static manifest node approved_routes",
            );
        }
    }
    Ok(())
}

pub(crate) fn allocate_next_node_id(
    nodes: &BTreeMap<i64, NodeRecord>,
    evict_id: Option<i64>,
) -> Option<i64> {
    if let Some(tail) = nodes.keys().next_back().copied()
        && let Some(cand) = tail.checked_add(1)
        && (1..=MAX_SAFE_ENTITY_ID).contains(&cand)
    {
        return Some(cand);
    }
    (1..=MAX_SAFE_ENTITY_ID).find(|&cand| Some(cand) == evict_id || !nodes.contains_key(&cand))
}

/// Signal soft eviction on a `/machine/map` stream (`MAX_MAP_STREAMS_PER_NODE`) by closing its
/// HA ping channel and firing its `stream_cancels` watch (`[M-10]`), while **keeping** `sid` in
/// `rec.active_stream_ids` until `MapSessionGuard` drops (or the zero-window watchdog force-closes
/// the connection / `wedged_streams` detaches it) so `HARD_MAX_INFLIGHT_STREAMS_PER_NODE` enforces
/// the true in-flight stream ceiling.
pub(crate) fn evict_stream_signal(inner: &mut InnerState, sid: u64) {
    inner.stream_ping_senders.remove(&sid);
    if let Some((_, tx)) = inner.stream_cancels.remove(&sid) {
        tx.send_replace(true);
    }
}

/// Cancel and detach a single `/machine/map` stream ID (`sid`), removing it from the owning
/// node's `active_stream_ids` and signaling its `StreamBody` / zero-window watchdog (`[M-10]`).
/// Returns `Some(node_id)` if the owning node transitioned from online to offline.
pub(crate) fn cancel_stream_id(inner: &mut InnerState, sid: u64) -> Option<i64> {
    let mut owner_nid = inner.stream_ping_senders.remove(&sid).map(|(nid, _)| nid);
    if let Some((nid, tx)) = inner.stream_cancels.remove(&sid) {
        owner_nid = Some(nid);
        tx.send_replace(true);
    }
    if let Some(nid) = owner_nid
        && let Some(rec) = inner.nodes.get_mut(&nid)
        && rec.active_stream_ids.remove(&sid)
        && rec.active_stream_ids.is_empty()
    {
        return Some(nid);
    }
    None
}

/// Purge all HA probe state (`unhealthy_routers`, `last_ha_probe_sent`, `pending_ha_probes`) for
/// `node_id` (`[H-09]`), and optionally detach & cancel all open `/machine/map` streams.
pub(crate) fn clear_ha_probe_state(inner: &mut InnerState, node_id: i64, clear_streams: bool) {
    inner.unhealthy_routers.remove(&node_id);
    inner.last_ha_probe_sent.remove(&node_id);
    inner.pending_ha_probes.retain(|_, p| p.node_id != node_id);
    if clear_streams {
        inner
            .stream_ping_senders
            .retain(|_, (nid, _)| *nid != node_id);
        let sids: Vec<u64> = inner
            .stream_cancels
            .iter()
            .filter_map(|(&sid, &(nid, _))| (nid == node_id).then_some(sid))
            .collect();
        for sid in sids {
            if let Some((_, tx)) = inner.stream_cancels.remove(&sid) {
                tx.send_replace(true);
            }
        }
        if let Some(rec) = inner.nodes.get_mut(&node_id) {
            rec.active_stream_ids.clear();
        }
    }
}

/// Enforce global, per-bootstrap-key (`512`), and per-machine (`32`) active dynamic node quotas
/// across new enrollments, unexpiring re-registrations, and `OldNodeKey` rotations (`[H-08]`).
pub(crate) fn check_dyn_active_quotas(
    inner: &InnerState,
    max_dyn_nodes: usize,
    bk_digest: [u8; 32],
    client_mk: MachinePublicKey,
    exclude_id: Option<i64>,
) -> Result<(), &'static str> {
    let active_dyn_count = inner
        .nodes
        .values()
        .filter(|n| !n.is_static && !n.expired && Some(n.id) != exclude_id)
        .count();
    if active_dyn_count >= max_dyn_nodes {
        return Err("dynamic bootstrap node limit reached");
    }
    let active_bk_count = inner
        .nodes
        .values()
        .filter(|n| {
            !n.is_static
                && !n.expired
                && Some(n.id) != exclude_id
                && n.bootstrap_key_digest == Some(bk_digest)
        })
        .count();
    if active_bk_count >= MAX_ACTIVE_DYN_NODES_PER_BOOTSTRAP_KEY {
        return Err("per-bootstrap-key dynamic node limit reached");
    }
    let active_mk_count = inner
        .nodes
        .values()
        .filter(|n| {
            !n.is_static
                && !n.expired
                && Some(n.id) != exclude_id
                && n.effective_machine_key() == Some(client_mk)
        })
        .count();
    if active_mk_count >= MAX_ACTIVE_DYN_NODES_PER_MACHINE_KEY {
        return Err("per-machine dynamic node limit reached");
    }
    Ok(())
}

pub(crate) fn is_reapable_stale_ephemeral(n: &NodeRecord, now: DateTime<Utc>) -> bool {
    !n.is_static
        && n.ephemeral
        && n.active_stream_ids.is_empty()
        && !n.persist_in_flight
        && now
            .signed_duration_since(n.last_seen.unwrap_or(n.created))
            .num_seconds()
            >= UNSTREAMED_EPHEMERAL_TTL_SECS
}

/// Read-only quota check mirroring [`check_dyn_active_quotas`] while ignoring stale unstreamed
/// ephemerals eligible for reaping (`[M-04]`).
pub(crate) fn check_dyn_active_quotas_excluding_stale(
    inner: &InnerState,
    max_dyn_nodes: usize,
    bk_digest: [u8; 32],
    client_mk: MachinePublicKey,
    exclude_id: Option<i64>,
    now: DateTime<Utc>,
) -> Result<(), &'static str> {
    let active_dyn_count = inner
        .nodes
        .values()
        .filter(|n| {
            !n.is_static
                && !n.expired
                && Some(n.id) != exclude_id
                && !is_reapable_stale_ephemeral(n, now)
        })
        .count();
    if active_dyn_count >= max_dyn_nodes {
        return Err("dynamic bootstrap node limit reached");
    }
    let active_bk_count = inner
        .nodes
        .values()
        .filter(|n| {
            !n.is_static
                && !n.expired
                && Some(n.id) != exclude_id
                && n.bootstrap_key_digest == Some(bk_digest)
                && !is_reapable_stale_ephemeral(n, now)
        })
        .count();
    if active_bk_count >= MAX_ACTIVE_DYN_NODES_PER_BOOTSTRAP_KEY {
        return Err("per-bootstrap-key dynamic node limit reached");
    }
    let active_mk_count = inner
        .nodes
        .values()
        .filter(|n| {
            !n.is_static
                && !n.expired
                && Some(n.id) != exclude_id
                && n.effective_machine_key() == Some(client_mk)
                && !is_reapable_stale_ephemeral(n, now)
        })
        .count();
    if active_mk_count >= MAX_ACTIVE_DYN_NODES_PER_MACHINE_KEY {
        return Err("per-machine dynamic node limit reached");
    }
    Ok(())
}

/// Ensure assigning `existing_id` onto `bk_digest` (cross-key unexpiry or `OldNodeKey` rotation)
/// never pushes `bk_digest` past `MAX_TOTAL_DYN_NODES_PER_BOOTSTRAP_KEY` (`[H-05]`).
pub(crate) fn check_or_select_bk_retained_eviction(
    inner: &InnerState,
    bk_digest: [u8; 32],
    exclude_id: i64,
) -> Result<Option<(i64, NodePublicKey, bool)>, &'static str> {
    let total_bk = inner
        .nodes
        .values()
        .filter(|n| !n.is_static && n.id != exclude_id && n.bootstrap_key_digest == Some(bk_digest))
        .count();
    if total_bk < MAX_TOTAL_DYN_NODES_PER_BOOTSTRAP_KEY {
        return Ok(None);
    }
    inner
        .nodes
        .values()
        .filter(|n| {
            !n.is_static
                && n.id != exclude_id
                && n.expired
                && n.bootstrap_key_digest == Some(bk_digest)
        })
        .min_by_key(|n| (n.last_seen, n.created, n.id))
        .map(|n| Some((n.id, n.node_key, !n.ephemeral)))
        .ok_or("per-bootstrap-key dynamic node limit reached")
}

/// Select an expired dynamic node to evict (when total per-machine, per-key, or global dynamic
/// retained capacity is reached) plus a fallback expired dynamic node for IPv4 pool pressure,
/// preferring same-key/same-machine expired records so one key cannot flush other keys (`[H-08]`, `[H-05]`).
#[allow(clippy::type_complexity)]
pub(crate) fn select_expired_dyn_eviction(
    inner: &InnerState,
    max_dyn_nodes: usize,
    bk_digest: [u8; 32],
    client_mk: MachinePublicKey,
) -> Result<
    (
        Option<(i64, NodePublicKey, bool)>,
        Option<(i64, NodePublicKey, bool)>,
    ),
    &'static str,
> {
    let total_mk = inner
        .nodes
        .values()
        .filter(|n| !n.is_static && n.effective_machine_key() == Some(client_mk))
        .count();
    let oldest_mk_expired = inner
        .nodes
        .values()
        .filter(|n| !n.is_static && n.expired && n.effective_machine_key() == Some(client_mk))
        .min_by_key(|n| (n.last_seen, n.created, n.id))
        .map(|n| (n.id, n.node_key, !n.ephemeral));
    if total_mk >= MAX_TOTAL_DYN_NODES_PER_MACHINE_KEY && oldest_mk_expired.is_none() {
        return Err("per-machine dynamic node limit reached");
    }

    let total_bk = inner
        .nodes
        .values()
        .filter(|n| !n.is_static && n.bootstrap_key_digest == Some(bk_digest))
        .count();
    let oldest_bk_expired = inner
        .nodes
        .values()
        .filter(|n| !n.is_static && n.expired && n.bootstrap_key_digest == Some(bk_digest))
        .min_by_key(|n| (n.last_seen, n.created, n.id))
        .map(|n| (n.id, n.node_key, !n.ephemeral));
    if total_bk >= MAX_TOTAL_DYN_NODES_PER_BOOTSTRAP_KEY && oldest_bk_expired.is_none() {
        return Err("per-bootstrap-key dynamic node limit reached");
    }

    let total_dyn = inner.nodes.values().filter(|n| !n.is_static).count();
    let oldest_global_expired = inner
        .nodes
        .values()
        .filter(|n| !n.is_static && n.expired)
        .min_by_key(|n| (n.last_seen, n.created, n.id))
        .map(|n| (n.id, n.node_key, !n.ephemeral));
    let preferred_expired = oldest_mk_expired
        .or(oldest_bk_expired)
        .or(oldest_global_expired);
    let mandatory_evict = if total_mk >= MAX_TOTAL_DYN_NODES_PER_MACHINE_KEY
        && total_bk >= MAX_TOTAL_DYN_NODES_PER_BOOTSTRAP_KEY
    {
        let both = inner
            .nodes
            .values()
            .filter(|n| {
                !n.is_static
                    && n.expired
                    && n.effective_machine_key() == Some(client_mk)
                    && n.bootstrap_key_digest == Some(bk_digest)
            })
            .min_by_key(|n| (n.last_seen, n.created, n.id))
            .map(|n| (n.id, n.node_key, !n.ephemeral));
        Some(both.ok_or("per-bootstrap-key dynamic node limit reached")?)
    } else if total_mk >= MAX_TOTAL_DYN_NODES_PER_MACHINE_KEY {
        oldest_mk_expired
    } else if total_bk >= MAX_TOTAL_DYN_NODES_PER_BOOTSTRAP_KEY {
        oldest_bk_expired
    } else if total_dyn >= max_dyn_nodes {
        preferred_expired
    } else {
        None
    };
    Ok((mandatory_evict, preferred_expired))
}

/// Purge `ephemeral: true` dynamic nodes that registered via `/machine/register` and remained at
/// zero open `/machine/map` streams for at least [`UNSTREAMED_EPHEMERAL_TTL_SECS`] (`60s`),
/// optionally excluding `exclude_id` currently being renewed/rotated (`[H-05]`).
pub(crate) fn reap_stale_unstreamed_ephemerals_info(
    inner: &mut InnerState,
    now: DateTime<Utc>,
    exclude_id: Option<i64>,
) -> Vec<(i64, bool)> {
    let manifest = Arc::clone(&inner.manifest);
    let stale: Vec<(i64, NodePublicKey, bool)> = inner
        .nodes
        .values()
        .filter(|n| {
            Some(n.id) != exclude_id
                && !n.is_static
                && n.ephemeral
                && n.active_stream_ids.is_empty()
                && !n.persist_in_flight
                && now
                    .signed_duration_since(n.last_seen.unwrap_or(n.created))
                    .num_seconds()
                    >= UNSTREAMED_EPHEMERAL_TTL_SECS
        })
        .map(|n| {
            (
                n.id,
                n.node_key,
                !n.candidate_approved_routes(&manifest).is_empty(),
            )
        })
        .collect();
    let mut removed = Vec::with_capacity(stale.len());
    for (nid, nk, had_routes) in stale {
        inner.key_to_id.remove(&nk);
        inner.nodes.remove(&nid);
        clear_ha_probe_state(inner, nid, true);
        inner.map_update_buckets.remove(&nid);
        removed.push((nid, had_routes));
    }
    removed
}

pub(crate) fn reap_stale_unstreamed_ephemerals(
    inner: &mut InnerState,
    now: DateTime<Utc>,
    exclude_id: Option<i64>,
) -> bool {
    !reap_stale_unstreamed_ephemerals_info(inner, now, exclude_id).is_empty()
}

fn truncate_utf8_in_place(s: &mut String, max_bytes: usize) {
    if s.len() > max_bytes {
        let end = s.floor_char_boundary(max_bytes);
        s.truncate(end);
        s.shrink_to_fit();
    }
}

pub(crate) fn remaining_dyn_route_budget(
    inner: &InnerState,
    exclude_node_id: Option<i64>,
) -> usize {
    remaining_dyn_route_budget_excl2(inner, exclude_node_id, None)
}

pub(crate) fn remaining_dyn_route_budget_excl2(
    inner: &InnerState,
    exclude_a: Option<i64>,
    exclude_b: Option<i64>,
) -> usize {
    let used_by_others: usize = inner
        .nodes
        .values()
        .filter(|n| {
            !n.is_static && !n.expired && Some(n.id) != exclude_a && Some(n.id) != exclude_b
        })
        .map(|n| n.candidate_approved_routes(&inner.manifest).len())
        .sum();
    MAX_TOTAL_DYNAMIC_ADVERTISED_ROUTES
        .saturating_sub(used_by_others)
        .min(MAX_ADVERTISED_ROUTES_PER_NODE)
}

pub(crate) fn filter_advertised_routes_for_record(
    rec: &NodeRecord,
    raw_routes: impl IntoIterator<Item = IpNet>,
    manifest: &ValidatedManifest,
    dynamic_approved_budget: usize,
) -> Vec<IpNet> {
    let mut valid_deduped = Vec::new();
    for r in raw_routes {
        if valid_deduped.len() >= MAX_ADVERTISED_ROUTES_PER_NODE {
            break;
        }
        let tr = r.trunc();
        let valid = tr.prefix_len() == 0
            || validate_non_exit_route(tr, manifest.raw.ipv4_pool, manifest.raw.ipv6_pool).is_ok();
        if valid && !valid_deduped.contains(&tr) {
            valid_deduped.push(tr);
        }
    }
    if rec.is_static {
        return valid_deduped;
    }

    let base_pn = PolicyNode {
        id: rec.id,
        is_static: false,
        name: rec.name.clone(),
        user_id: rec.user_id,
        user_logins: user_logins_for(manifest, rec.user_id),
        ipv4: rec.ipv4,
        ipv6: rec.ipv6,
        tags: rec.tags.clone(),
        approved_routes: rec.static_approved_routes.clone(),
    };
    let approved_set = compute_approved_routes(
        manifest,
        &base_pn,
        &rec.static_approved_routes,
        &valid_deduped,
    );
    let max_approved = dynamic_approved_budget.min(MAX_ADVERTISED_ROUTES_PER_NODE);
    let mut out = Vec::new();
    let mut approved_kept = 0usize;
    let mut unapproved_kept = 0usize;
    for tr in valid_deduped {
        if out.len() >= MAX_ADVERTISED_ROUTES_PER_NODE {
            break;
        }
        if approved_set.contains(&tr) {
            if approved_kept < max_approved {
                out.push(tr);
                approved_kept += 1;
            }
        } else if unapproved_kept < MAX_UNAPPROVED_DYN_ROUTES_PER_NODE {
            out.push(tr);
            unapproved_kept += 1;
        }
    }
    out
}

pub(crate) fn router_has_approved_exit_route(inner: &InnerState, nid: i64) -> bool {
    inner.nodes.get(&nid).is_some_and(|rec| {
        !rec.expired
            && rec
                .candidate_approved_routes(&inner.manifest)
                .iter()
                .any(|r| r.prefix_len() == 0)
    })
}

pub(crate) fn matches_external_ping_response_path(
    path: &str,
    external_base_url: Option<&str>,
) -> bool {
    let Some(raw_base) = external_base_url else {
        return false;
    };
    if path == "/machine/ping-response" {
        return true;
    }
    if let Ok(parsed) = url::Url::parse(raw_base) {
        let prefix = parsed.path().trim_end_matches('/');
        if !prefix.is_empty() {
            let expected = format!("{prefix}/machine/ping-response");
            if path == expected {
                return true;
            }
        }
    }
    false
}

pub(crate) fn commit_cand_onto_live(live: &mut NodeRecord, cand: NodeRecord) {
    live.node_key = cand.node_key;
    live.bound_machine_key = cand.bound_machine_key;
    live.bootstrap_key_digest = cand.bootstrap_key_digest;
    live.disco_key = cand.disco_key;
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

pub(crate) fn commit_map_fields_onto_live(live: &mut NodeRecord, cand: NodeRecord) {
    live.cap = cand.cap;
    live.disco_key = cand.disco_key;
    live.endpoints = cand.endpoints;
    live.advertised_routes = cand.advertised_routes;
    live.home_derp = cand.home_derp;
    live.hostinfo = cand.hostinfo;
    live.has_reported_hostinfo = cand.has_reported_hostinfo;
    live.persist_in_flight = false;
}

pub(crate) fn apply_hostinfo_to_record(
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

    hi.routable_ips =
        filter_advertised_routes_for_record(rec, hi.routable_ips, manifest, dynamic_route_budget);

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

/// Validate a node-reported direct UDP `SocketAddr` in `MapRequest.Endpoints`, rejecting
/// unspecified, port-0, `0.0.0.0/8`, `240.0.0.0/4`, loopback, link-local / cloud IMDS
/// (`169.254.0.0/16`, `fe80::/10`, `168.63.129.16`), multicast, broadcast, NAT64 well-known
/// (`64:ff9b::/96`), IPv4-compatible `::/96`, and Tailscale overlay CGNAT/ULA addresses so a
/// malicious peer cannot weaponize control netmaps into host-socket UDP SSRF targets.
pub(crate) fn is_usable_node_endpoint(ep: SocketAddr, manifest: &ValidatedManifest) -> bool {
    if ep.port() == 0 {
        return false;
    }
    match ep.ip().to_canonical() {
        std::net::IpAddr::V4(v4) => {
            let oct = v4.octets();
            let is_this_or_reserved = oct[0] == 0 || oct[0] >= 240;
            let is_ietf_proto = oct[0] == 192 && oct[1] == 0 && oct[2] == 0;
            let is_benchmarking = oct[0] == 198 && (oct[1] & 0xfe) == 18;
            let is_6to4_relay = oct[0] == 192 && oct[1] == 88 && oct[2] == 99;
            let is_cgnat = oct[0] == 100 && (oct[1] & 0xc0) == 64;
            let is_azure_wireserver = oct == [168, 63, 129, 16];
            let in_custom_pool = manifest.raw.ipv4_pool.trunc().contains(&v4);
            !(v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || is_this_or_reserved
                || is_ietf_proto
                || is_benchmarking
                || is_6to4_relay
                || is_cgnat
                || is_azure_wireserver
                || in_custom_pool)
        }
        std::net::IpAddr::V6(v6) => {
            let seg = v6.segments();
            let is_global_or_ula = (seg[0] & 0xe000) == 0x2000 || v6.is_unique_local();
            let is_nat64 = (seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2..6] == [0, 0, 0, 0])
                || (seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001);
            let is_v4_compat = seg[..6] == [0, 0, 0, 0, 0, 0];
            let is_siit = seg[..6] == [0, 0, 0, 0, 0xffff, 0];
            let is_6to4 = seg[0] == 0x2002;
            let is_teredo = seg[0] == 0x2001 && seg[1] == 0x0000;
            let is_bmwg_v6 = seg[0] == 0x2001 && seg[1] == 0x0002 && seg[2] == 0;
            let is_orchid_v6 = seg[0] == 0x2001 && (0x0010..=0x003f).contains(&seg[1]);
            let is_doc_3fff = seg[0] == 0x3fff && (seg[1] & 0xf000) == 0;
            let is_discard = seg[0] == 0x0100 && seg[1..4] == [0, 0, 0];
            let is_site_local = (seg[0] & 0xffc0) == 0xfec0;
            let is_ts_ula = seg[0] == 0xfd7a && seg[1] == 0x115c && seg[2] == 0xa1e0;
            let is_aws_imds_v6 = seg == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254];
            let in_custom_pool = manifest
                .raw
                .ipv6_pool
                .is_some_and(|p6| p6.trunc().contains(&v6));
            is_global_or_ula
                && !(v6.is_unspecified()
                    || v6.is_loopback()
                    || v6.is_multicast()
                    || v6.is_unicast_link_local()
                    || is_nat64
                    || is_v4_compat
                    || is_siit
                    || is_6to4
                    || is_teredo
                    || is_bmwg_v6
                    || is_orchid_v6
                    || is_doc_3fff
                    || is_discard
                    || is_site_local
                    || is_ts_ula
                    || is_aws_imds_v6
                    || in_custom_pool)
        }
    }
}

pub(crate) fn node_key_cofactor_conflicts(
    nodes: &BTreeMap<i64, NodeRecord>,
    candidate: NodePublicKey,
    allow_node_id: Option<i64>,
    ignore_evict_id: Option<i64>,
) -> bool {
    let cb = candidate.to_bytes();
    nodes.values().any(|n| {
        Some(n.id) != allow_node_id
            && Some(n.id) != ignore_evict_id
            && ts_keys::x25519_keys_share_cofactor(&n.node_key.to_bytes(), &cb)
    })
}

pub(crate) fn disco_key_cofactor_conflicts(
    nodes: &BTreeMap<i64, NodeRecord>,
    candidate: DiscoPublicKey,
    owner_node_id: i64,
) -> bool {
    let cb = candidate.to_bytes();
    nodes.values().any(|n| {
        n.id != owner_node_id
            && !n.expired
            && n.disco_key
                .is_some_and(|other| ts_keys::x25519_keys_share_cofactor(&other.to_bytes(), &cb))
    })
}

pub(crate) fn update_record_from_map_req(
    rec: &mut NodeRecord,
    req: &WireMapRequest,
    is_streaming: bool,
    manifest: &ValidatedManifest,
    dynamic_route_budget: usize,
    disco_allowed: bool,
    routes_changed: &mut bool,
) -> bool {
    let mut changed = false;
    if req.version > 0 && rec.cap != req.version {
        rec.cap = req.version;
        changed = true;
    }
    if disco_allowed
        && let Some(dk) = req.disco_key
        && dk.to_bytes().iter().any(|&b| b != 0)
        && ts_keys::is_contributory_x25519_public(&dk.to_bytes())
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
        for &ep in req.endpoints.iter() {
            if bounded_eps.len() >= MAX_ENDPOINTS_PER_NODE {
                break;
            }
            if is_usable_node_endpoint(ep, manifest) && !bounded_eps.contains(&ep) {
                bounded_eps.push(ep);
            }
        }
        if (!is_streaming || rec.endpoints.is_empty()) && rec.endpoints != bounded_eps {
            rec.endpoints = bounded_eps;
            changed = true;
        }
        if let Some(ref hi) = req.hostinfo {
            let prev_effective_routes = rec.candidate_approved_routes(manifest);
            if apply_hostinfo_to_record(rec, hi.clone(), manifest, dynamic_route_budget) {
                changed = true;
                let next_effective_routes = rec.candidate_approved_routes(manifest);
                if next_effective_routes != prev_effective_routes {
                    *routes_changed = true;
                }
            }
        }
    }
    changed
}

pub(crate) fn recompute_derived(inner: &mut InnerState) -> Result<(), String> {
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
pub(crate) fn elect_primary_routes(inner: &mut InnerState) -> bool {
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

pub(crate) fn build_wire_node(inner: &InnerState, rec: &NodeRecord, is_self: bool) -> WireNode {
    let mut addresses = vec![IpNet::V4(Ipv4Net::from(rec.ipv4))];
    if let Some(v6) = rec.ipv6 {
        addresses.push(IpNet::V6(Ipv6Net::from(v6)));
    }

    let mut allowed_ips = addresses.clone();
    let mut primary_routes = Vec::new();
    for route in rec.candidate_approved_routes(&inner.manifest) {
        if route.prefix_len() == 0 {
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

pub(crate) fn sha256_auth_secret(secret: &str) -> [u8; 32] {
    let d = digest(&SHA256, secret.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

pub(crate) fn match_bootstrap_key_digest<'a>(
    manifest: &'a ValidatedManifest,
    actual: &[u8; 32],
) -> Option<&'a ResolvedBootstrapKey> {
    let mut matched = None;
    for bk in &manifest.bootstrap_keys {
        if ct_eq_32(actual, &bk.digest) && matched.is_none() {
            matched = Some(bk);
        }
    }
    matched
}

/// Fast-path outcomes for `/machine/map` (`Stream: false` and `Stream: true`) executed directly
/// under `ControlState::inner` without queuing behind `async_write_lock` / `spawn_blocking`
/// whenever rate-limited, invalid, or requiring zero disk `control-state.json` persistence (`[H-10]`).
/// Reap stale unstreamed ephemerals and immediately propagate derived policy, revision, and
/// `--authorized-keys-out` notifications so no subsequent rejection or persistence error can leave
/// peers or DERP allowlists stale (`[M-01]`).
pub(crate) fn reap_and_sync_unstreamed_ephemerals(
    guard: &mut InnerState,
    rev_tx: &watch::Sender<u64>,
    auth_keys_notify: &tokio::sync::Notify,
    now: DateTime<Utc>,
    exclude_id: Option<i64>,
) {
    let removed = reap_stale_unstreamed_ephemerals_info(guard, now, exclude_id);
    if !removed.is_empty() {
        if removed.len() == 1 {
            let (nid, had_routes) = removed[0];
            recompute_and_bump_isolated(guard, rev_tx, nid, had_routes, None);
        } else {
            drop(recompute_derived(guard));
            bump_revision(guard, rev_tx);
        }
        auth_keys_notify.notify_one();
    }
}

pub(crate) enum FastMapOutcome<T> {
    Done(Result<T, super::state::MapReject>),
    NeedsPersistPath { rate_prechecked: bool },
}

/// Try to apply a non-streaming `/machine/map` update purely in memory under `guard` (`[H-10]`).
/// Enforces `allow_map_mutation` (and `allow_durable_map_persist` for durable dynamic writes)
/// BEFORE any caller can queue on `async_write_lock` (`[M-02]`).
pub(crate) fn try_apply_map_update_fast(
    guard: &mut InnerState,
    rev_tx: &watch::Sender<u64>,
    has_state_path: bool,
    reload_in_flight: bool,
    durable_persists_in_flight: bool,
    client_machine_key: MachinePublicKey,
    req: &WireMapRequest,
) -> FastMapOutcome<i64> {
    let Some(node_key) = req.node_key else {
        return FastMapOutcome::Done(Err(super::state::MapReject::BadRequest));
    };
    let Some(&node_id) = guard.key_to_id.get(&node_key) else {
        return FastMapOutcome::Done(Err(super::state::MapReject::Unauthorized));
    };
    let manifest = Arc::clone(&guard.manifest);
    let route_budget = remaining_dyn_route_budget(guard, Some(node_id));
    let Some(orig_rec) = guard.nodes.get(&node_id) else {
        return FastMapOutcome::Done(Err(super::state::MapReject::Unauthorized));
    };
    if orig_rec.expired || !verify_machine_key(orig_rec, client_machine_key) {
        return FastMapOutcome::Done(Err(super::state::MapReject::Unauthorized));
    }
    let now = Instant::now();
    if reload_in_flight
        || orig_rec.persist_in_flight
        || (durable_persists_in_flight && (req.disco_key.is_some() || req.hostinfo.is_some()))
    {
        let orig_is_durable = !orig_rec.is_static && !orig_rec.ephemeral;
        if !guard.allow_map_mutation(node_id, now) {
            return FastMapOutcome::Done(Err(super::state::MapReject::RateLimited));
        }
        if has_state_path
            && req.read_only != Some(true)
            && orig_is_durable
            && !guard.allow_durable_persist(client_machine_key, now)
        {
            return FastMapOutcome::Done(Err(super::state::MapReject::RateLimited));
        }
        return FastMapOutcome::NeedsPersistPath {
            rate_prechecked: true,
        };
    }
    let mut cand = orig_rec.clone();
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
    if !guard.allow_map_mutation(node_id, now) {
        return FastMapOutcome::Done(Err(super::state::MapReject::RateLimited));
    }
    if has_state_path && durable_changed {
        if !cand.is_static && !guard.allow_durable_persist(client_machine_key, now) {
            return FastMapOutcome::Done(Err(super::state::MapReject::RateLimited));
        }
        return FastMapOutcome::NeedsPersistPath {
            rate_prechecked: true,
        };
    }
    if let Some(live) = guard.nodes.get_mut(&node_id)
        && live.node_key == node_key
    {
        commit_map_fields_onto_live(live, cand);
    }
    if routes_changed {
        drop(recompute_derived(guard));
        bump_revision(guard, rev_tx);
    } else if changed {
        bump_revision_for_node(guard, rev_tx, Some(node_id));
    }
    FastMapOutcome::Done(Ok(node_id))
}

/// Try to open a streaming `/machine/map` (`Stream: true`) session purely in memory (`[H-10]`).
/// Covers 100% of static nodes, ephemeral dynamic nodes, and unchanged durable dynamic reconnects
/// without acquiring `async_write_lock` or `spawn_blocking`.
#[allow(clippy::type_complexity)]
pub(crate) fn try_open_map_session_fast(
    guard: &mut InnerState,
    rev_tx: &watch::Sender<u64>,
    has_state_path: bool,
    reload_in_flight: bool,
    durable_persists_in_flight: bool,
    client_machine_key: MachinePublicKey,
    req: &WireMapRequest,
    max_map_streams: usize,
    hard_max_streams: usize,
    ping_queue_cap: usize,
) -> FastMapOutcome<(
    i64,
    NodePublicKey,
    u64,
    mpsc::Receiver<String>,
    watch::Receiver<bool>,
)> {
    let Some(node_key) = req.node_key else {
        return FastMapOutcome::Done(Err(super::state::MapReject::BadRequest));
    };
    let Some(&node_id) = guard.key_to_id.get(&node_key) else {
        return FastMapOutcome::Done(Err(super::state::MapReject::Unauthorized));
    };
    let manifest = Arc::clone(&guard.manifest);
    let route_budget = remaining_dyn_route_budget(guard, Some(node_id));
    let Some(orig_rec) = guard.nodes.get(&node_id) else {
        return FastMapOutcome::Done(Err(super::state::MapReject::Unauthorized));
    };
    if orig_rec.expired || !verify_machine_key(orig_rec, client_machine_key) {
        return FastMapOutcome::Done(Err(super::state::MapReject::Unauthorized));
    }
    if orig_rec.active_stream_ids.len() >= hard_max_streams {
        return FastMapOutcome::Done(Err(super::state::MapReject::TooManyStreams));
    }
    if reload_in_flight
        || orig_rec.persist_in_flight
        || (durable_persists_in_flight && (req.disco_key.is_some() || req.hostinfo.is_some()))
    {
        let now = Instant::now();
        let orig_is_durable = !orig_rec.is_static && !orig_rec.ephemeral;
        if !guard.allow_map_stream_open(node_id, now) {
            return FastMapOutcome::Done(Err(super::state::MapReject::RateLimited));
        }
        if has_state_path
            && req.read_only != Some(true)
            && orig_is_durable
            && !guard.allow_durable_persist(client_machine_key, now)
        {
            return FastMapOutcome::Done(Err(super::state::MapReject::RateLimited));
        }
        return FastMapOutcome::NeedsPersistPath {
            rate_prechecked: true,
        };
    }
    let mut cand = orig_rec.clone();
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
    let now = Instant::now();
    if !guard.allow_map_stream_open(node_id, now) {
        return FastMapOutcome::Done(Err(super::state::MapReject::RateLimited));
    }
    if has_state_path && durable_changed {
        if !cand.is_static && !guard.allow_durable_persist(client_machine_key, now) {
            return FastMapOutcome::Done(Err(super::state::MapReject::RateLimited));
        }
        return FastMapOutcome::NeedsPersistPath {
            rate_prechecked: true,
        };
    }
    let existing_sids: Vec<u64> = guard
        .stream_ping_senders
        .iter()
        .filter_map(|(&sid, &(nid, _))| (nid == node_id).then_some(sid))
        .collect();
    if existing_sids.len() >= max_map_streams {
        let evict_n = existing_sids.len() + 1 - max_map_streams;
        for sid in existing_sids.into_iter().take(evict_n) {
            evict_stream_signal(guard, sid);
        }
    }
    let stream_id = guard.next_stream_id;
    guard.next_stream_id = guard.next_stream_id.wrapping_add(1);
    let was_online = {
        let Some(live) = guard.nodes.get_mut(&node_id) else {
            return FastMapOutcome::Done(Err(super::state::MapReject::Unauthorized));
        };
        let prev_online = live.is_online();
        commit_map_fields_onto_live(live, cand);
        live.last_seen = Some(Utc::now());
        live.active_stream_ids.insert(stream_id);
        prev_online
    };
    let (ping_tx, ping_rx) = mpsc::channel(ping_queue_cap);
    let (cancel_tx, cancel_rx) = watch::channel(false);
    guard
        .stream_ping_senders
        .insert(stream_id, (node_id, ping_tx));
    guard.stream_cancels.insert(stream_id, (node_id, cancel_tx));
    if !was_online {
        handle_node_online_transition(guard, rev_tx, node_id, routes_changed);
    } else if routes_changed {
        drop(recompute_derived(guard));
        bump_revision(guard, rev_tx);
    } else if map_changed {
        bump_revision_for_node(guard, rev_tx, Some(node_id));
    }
    FastMapOutcome::Done(Ok((node_id, node_key, stream_id, ping_rx, cancel_rx)))
}

/// Outcome of the lock-free `/machine/register` fast path (`[H-10]`, `[M-02]`).
pub(crate) enum FastRegisterOutcome {
    Done((super::wire::WireRegisterResponse, bool)),
    NeedsSlowPath { durable_prechecked: bool },
}

/// Try to handle `/machine/register` for an already-known, active, non-persisting node (e.g. a
/// pinned or already-bound static node or ephemeral dynamic node) purely in memory (`[H-10]`).
pub(crate) fn try_register_existing_fast(
    guard: &mut InnerState,
    rev_tx: &watch::Sender<u64>,
    has_state_path: bool,
    reload_in_flight: bool,
    durable_persists_in_flight: bool,
    client_machine_key: MachinePublicKey,
    req: &super::wire::WireRegisterRequest,
) -> FastRegisterOutcome {
    if reload_in_flight || (durable_persists_in_flight && req.hostinfo.is_some()) {
        return FastRegisterOutcome::NeedsSlowPath {
            durable_prechecked: false,
        };
    }
    let Some(node_key) = req.node_key else {
        return FastRegisterOutcome::NeedsSlowPath {
            durable_prechecked: false,
        };
    };
    if node_key.to_bytes().iter().all(|&b| b == 0) {
        return FastRegisterOutcome::Done((
            super::wire::WireRegisterResponse::rejected(
                "RegisterRequest NodeKey cannot be all zeros",
            ),
            false,
        ));
    }
    if !ts_keys::is_contributory_x25519_public(&node_key.to_bytes()) {
        return FastRegisterOutcome::Done((
            super::wire::WireRegisterResponse::rejected(
                "RegisterRequest NodeKey cannot be a low-order Curve25519 point",
            ),
            false,
        ));
    }
    let now = Utc::now();
    if req.expiry.is_some_and(|exp| exp <= now) {
        return FastRegisterOutcome::NeedsSlowPath {
            durable_prechecked: false,
        };
    }
    if let Some(old_key) = req.old_node_key
        && old_key != node_key
        && guard.key_to_id.contains_key(&old_key)
    {
        return FastRegisterOutcome::NeedsSlowPath {
            durable_prechecked: false,
        };
    }
    let Some(&existing_id) = guard.key_to_id.get(&node_key) else {
        return FastRegisterOutcome::NeedsSlowPath {
            durable_prechecked: false,
        };
    };
    let manifest = Arc::clone(&guard.manifest);
    let route_budget = remaining_dyn_route_budget(guard, Some(existing_id));
    let Some(orig_rec) = guard.nodes.get(&existing_id) else {
        return FastRegisterOutcome::NeedsSlowPath {
            durable_prechecked: false,
        };
    };
    if orig_rec.persist_in_flight || orig_rec.expired {
        return FastRegisterOutcome::NeedsSlowPath {
            durable_prechecked: false,
        };
    }
    if let Some(pinned) = orig_rec.pinned_machine_key {
        if pinned != client_machine_key {
            return FastRegisterOutcome::Done((
                super::wire::WireRegisterResponse::rejected(
                    "Noise machine_key does not match manifest pinned machine_key",
                ),
                false,
            ));
        }
    } else {
        // Needs TOFU persistence when `bound_machine_key` is still `None`.
        let Some(bound) = orig_rec.bound_machine_key else {
            return FastRegisterOutcome::NeedsSlowPath {
                durable_prechecked: false,
            };
        };
        if bound != client_machine_key {
            return FastRegisterOutcome::Done((
                super::wire::WireRegisterResponse::rejected(
                    "Noise machine_key mismatch for registered node_key",
                ),
                false,
            ));
        }
    }

    let mut cand = orig_rec.clone();
    let mut changed = false;
    let mut effective_routes_changed = false;
    let mut durable_changed = false;
    if req.version > 0 && cand.cap != req.version {
        cand.cap = req.version;
        changed = true;
        if !cand.is_static && !cand.ephemeral {
            durable_changed = true;
        }
    }
    if let Some(ref hi) = req.hostinfo {
        let prev_routes = cand.advertised_routes.clone();
        let prev_effective = cand.candidate_approved_routes(&manifest);
        let prev_derp = cand.home_derp;
        let hi_changed = apply_hostinfo_to_record(&mut cand, hi.clone(), &manifest, route_budget);
        changed |= hi_changed;
        effective_routes_changed = cand.candidate_approved_routes(&manifest) != prev_effective;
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
            effective_routes_changed = cand.candidate_approved_routes(&manifest) != prev_effective;
            changed = true;
            if !cand.ephemeral {
                durable_changed = true;
            }
        }
    }
    if has_state_path && durable_changed {
        let mut durable_prechecked = false;
        if !cand.is_static {
            if !guard.allow_durable_persist(client_machine_key, Instant::now()) {
                return FastRegisterOutcome::Done((
                    super::wire::WireRegisterResponse::rejected(
                        "per-machine durable register rate limit exceeded",
                    ),
                    false,
                ));
            }
            durable_prechecked = true;
        }
        return FastRegisterOutcome::NeedsSlowPath { durable_prechecked };
    }
    let (uid, login, display) = resolve_wire_user(&manifest, cand.user_id, &cand.tags);
    if let Some(live) = guard.nodes.get_mut(&existing_id) {
        commit_cand_onto_live(live, cand);
    }
    if changed {
        if effective_routes_changed {
            drop(recompute_derived(guard));
            bump_revision(guard, rev_tx);
        } else {
            bump_revision_for_node(guard, rev_tx, Some(existing_id));
        }
    }
    FastRegisterOutcome::Done((
        super::wire::WireRegisterResponse::authorized(uid, &login, display.as_deref()),
        false,
    ))
}

pub(crate) fn build_map_response_checked_inner(
    guard: &InnerState,
    recipient_id: i64,
    expected_identity: Option<(NodePublicKey, MachinePublicKey)>,
    prev_visible_peers: &mut BTreeSet<i64>,
) -> Option<super::wire::WireMapResponse> {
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

    let self_wire = build_wire_node(guard, me, true);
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
            peers.push(build_wire_node(guard, peer_rec, false));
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

    Some(super::wire::WireMapResponse {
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

pub(crate) fn tick_ha_probes_inner(
    guard: &mut InnerState,
    rev_tx: &watch::Sender<u64>,
    rng: &ring::rand::SystemRandom,
    max_pending_probes: usize,
) -> bool {
    use ring::rand::SecureRandom as _;
    use std::time::Duration;

    let now = Instant::now();
    let utc_now = Utc::now();
    let probe_timeout = Duration::from_secs(guard.manifest.raw.ha_probe_timeout_secs);

    let reaped_ephemerals = reap_stale_unstreamed_ephemerals(guard, utc_now, None);
    if reaped_ephemerals {
        drop(recompute_derived(guard));
        bump_revision(guard, rev_tx);
    }

    let mut newly_unhealthy = false;
    let mut exit_health_changed = false;
    let expired_tokens: Vec<(String, i64)> = guard
        .pending_ha_probes
        .iter()
        .filter(|(_, p)| now >= p.deadline)
        .map(|(tok, p)| (tok.clone(), p.node_id))
        .collect();
    for (tok, nid) in expired_tokens {
        guard.pending_ha_probes.remove(&tok);
        let still_active_online = guard
            .nodes
            .get(&nid)
            .is_some_and(|n| !n.expired && n.is_online());
        if still_active_online && guard.unhealthy_routers.insert(nid) {
            tracing::warn!(
                node_id = nid,
                "HA router missed PingRequest deadline; failing over PrimaryRoutes"
            );
            newly_unhealthy = true;
            exit_health_changed |= router_has_approved_exit_route(guard, nid);
        }
    }
    if newly_unhealthy {
        let shifted = elect_primary_routes(guard);
        if shifted || exit_health_changed {
            bump_revision(guard, rev_tx);
        }
    }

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
    for &unhealthy_id in &guard.unhealthy_routers {
        if guard
            .nodes
            .get(&unhealthy_id)
            .is_some_and(NodeRecord::is_online)
        {
            ha_router_ids.insert(unhealthy_id);
        }
    }

    if !ha_router_ids.is_empty() && guard.pending_ha_probes.len() < max_pending_probes {
        let probe_interval = Duration::from_secs(guard.manifest.raw.ha_probe_interval_secs);
        let mut wedged_streams = Vec::new();
        let mut wedged_unhealthy = false;
        let mut wedged_exit_changed = false;
        let ordered_routers: Vec<i64> = {
            let cursor = guard.ha_probe_cursor;
            ha_router_ids
                .range((
                    std::ops::Bound::Excluded(cursor),
                    std::ops::Bound::Unbounded,
                ))
                .chain(ha_router_ids.range((
                    std::ops::Bound::Unbounded,
                    std::ops::Bound::Included(cursor),
                )))
                .copied()
                .collect()
        };
        for nid in ordered_routers {
            if guard.pending_ha_probes.len() >= max_pending_probes {
                break;
            }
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
            guard.ha_probe_cursor = nid;
            let mut rand_bytes = [0u8; 16];
            if rng.fill(&mut rand_bytes).is_err() {
                continue;
            }
            let mut token = String::with_capacity(32);
            for b in rand_bytes {
                use std::fmt::Write as _;
                let _ = write!(&mut token, "{b:02x}");
            }
            let mut delivered = false;
            let mut saw_full = false;
            for (&sid, (stream_nid, tx)) in &guard.stream_ping_senders {
                if *stream_nid == nid {
                    match tx.try_send(token.clone()) {
                        Ok(()) => {
                            delivered = true;
                        }
                        Err(mpsc::error::TrySendError::Full(_)) => {
                            wedged_streams.push(sid);
                            saw_full = true;
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            wedged_streams.push(sid);
                        }
                    }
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
            } else if saw_full && guard.unhealthy_routers.insert(nid) {
                tracing::warn!(
                    node_id = nid,
                    "HA router map stream ping queue saturated; failing over PrimaryRoutes and closing wedged stream"
                );
                wedged_unhealthy = true;
                wedged_exit_changed |= router_has_approved_exit_route(guard, nid);
            }
        }
        let mut any_went_offline = false;
        for sid in wedged_streams {
            if let Some(off_nid) = cancel_stream_id(guard, sid) {
                clear_ha_probe_state(guard, off_nid, false);
                any_went_offline = true;
            }
        }
        if any_went_offline {
            drop(recompute_derived(guard));
            bump_revision(guard, rev_tx);
        } else if wedged_unhealthy {
            let shifted = elect_primary_routes(guard);
            if shifted || wedged_exit_changed {
                bump_revision(guard, rev_tx);
            }
        }
    }
    reaped_ephemerals
}

pub(crate) fn resolve_wire_user(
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

pub(crate) fn allocate_dynamic_ipv4(
    inner: &InnerState,
    exclude_id: Option<i64>,
) -> Option<Ipv4Addr> {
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

pub(crate) fn allocate_dynamic_ipv6(
    inner: &InnerState,
    exclude_id: Option<i64>,
) -> Option<Ipv6Addr> {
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

pub(crate) fn unique_node_name(raw_host: &str, used: &HashSet<String>, fallback_id: i64) -> String {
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

pub(crate) fn bump_revision(inner: &mut InnerState, rev_tx: &watch::Sender<u64>) {
    bump_revision_for_node(inner, rev_tx, None);
}

pub(crate) fn bump_revision_for_node(
    inner: &mut InnerState,
    rev_tx: &watch::Sender<u64>,
    single_node_id: Option<i64>,
) {
    inner.revision = inner.revision.wrapping_add(1).max(1);
    if let Some(nid) = single_node_id {
        let slot = (inner.revision as usize) & 31;
        inner.recent_single_node_revs[slot] = (inner.revision, nid);
    }
    rev_tx.send_replace(inner.revision);
}

pub(crate) fn recompute_and_bump_isolated(
    guard: &mut InnerState,
    rev_tx: &watch::Sender<u64>,
    single_nid: i64,
    had_approved_routes: bool,
    extra_evicted: Option<(i64, bool)>,
) {
    let prev_primary = guard.primary_owners.clone();
    drop(recompute_derived(guard));
    let has_approved_routes = guard
        .nodes
        .get(&single_nid)
        .is_some_and(|n| !n.candidate_approved_routes(&guard.manifest).is_empty());
    let evicted_had_routes = extra_evicted.is_some_and(|(_, had)| had);
    if !had_approved_routes
        && !has_approved_routes
        && !evicted_had_routes
        && guard.primary_owners == prev_primary
    {
        if let Some((eid, _)) = extra_evicted {
            bump_revision_for_node(guard, rev_tx, Some(eid));
        }
        bump_revision_for_node(guard, rev_tx, Some(single_nid));
    } else {
        bump_revision(guard, rev_tx);
    }
}

pub(crate) fn handle_node_online_transition(
    guard: &mut InnerState,
    rev_tx: &watch::Sender<u64>,
    node_id: i64,
    routes_changed: bool,
) {
    if routes_changed {
        drop(recompute_derived(guard));
        bump_revision(guard, rev_tx);
    } else {
        // Pure online/offline flips never alter compiled ACL visibility (`PolicyNode` ignores
        // `is_online()`). Only re-elect primary routes and avoid waking unrelated peers when no
        // primary owner or exit-route node changed (`RT1 #3`).
        let primary_shifted = elect_primary_routes(guard);
        let has_exit = router_has_approved_exit_route(guard, node_id);
        if primary_shifted || has_exit {
            bump_revision(guard, rev_tx);
        } else {
            bump_revision_for_node(guard, rev_tx, Some(node_id));
        }
    }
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
            advertised_routes: if rec.expired {
                Vec::new()
            } else {
                rec.advertised_routes.clone()
            },
            home_derp: rec.home_derp,
            disco_key: if rec.expired { None } else { rec.disco_key },
            cap: rec.cap,
            created: rec.created,
            last_seen: rec.last_seen,
            expired: rec.expired,
        });
    }
}

pub(crate) fn build_persisted_state(inner: &InnerState) -> PersistedControlState {
    build_persisted_state_with_override(inner, None, None)
}

pub(crate) fn build_persisted_state_from_nodes(
    nodes: &BTreeMap<i64, NodeRecord>,
) -> PersistedControlState {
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

pub(crate) fn build_persisted_state_with_override(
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

pub(crate) fn record_ha_pong_inner(
    guard: &mut InnerState,
    rev_tx: &watch::Sender<u64>,
    token: &str,
    caller_machine_key: Option<MachinePublicKey>,
    caller_ip: Option<std::net::IpAddr>,
) -> bool {
    let trimmed = token.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return false;
    }
    let Some(probe_nid) = guard.pending_ha_probes.get(trimmed).map(|p| p.node_id) else {
        return false;
    };
    let Some(rec) = guard.nodes.get(&probe_nid) else {
        return false;
    };
    if rec.expired {
        return false;
    }
    match caller_machine_key {
        Some(caller_mk) => {
            if rec.effective_machine_key() != Some(caller_mk) {
                return false;
            }
        }
        None => {
            // Outer HTTP/1.1 callback via `--public-url` (`external_base_url`): the 128-bit
            // CSPRNG one-time token in `pending_ha_probes` was delivered exclusively over the
            // router's authenticated `Noise_IK` H2 `/machine/map` stream, so allow reverse-proxy
            // and dual-stack TCP source IPs while rejecting invalid unspecified/multicast peers
            // (`[M-01]`).
            if caller_ip.is_some_and(|ip| ip.is_unspecified() || ip.is_multicast()) {
                return false;
            }
        }
    }
    let Some(probe) = guard.pending_ha_probes.remove(trimmed) else {
        return false;
    };
    if guard.unhealthy_routers.remove(&probe.node_id) {
        tracing::info!(
            node_id = probe.node_id,
            "HA router recovered PingRequest liveness"
        );
        let has_exit = router_has_approved_exit_route(guard, probe.node_id);
        let shifted = elect_primary_routes(guard);
        if shifted || has_exit {
            bump_revision(guard, rev_tx);
        }
    }
    true
}

pub(crate) fn can_skip_single_node_rev_inner(
    guard: &InnerState,
    prev_rev: u64,
    cur_rev: u64,
    node_id: i64,
    visible_peers: &BTreeSet<i64>,
) -> bool {
    if prev_rev == 0 || cur_rev <= prev_rev || (cur_rev - prev_rev) > 32 {
        return false;
    }
    let per_node = guard.compiled_policy.per_node.get(&node_id);
    for r in (prev_rev + 1)..=cur_rev {
        let (slot_rev, changed_nid) = guard.recent_single_node_revs[(r as usize) & 31];
        if slot_rev != r
            || changed_nid == node_id
            || visible_peers.contains(&changed_nid)
            || per_node.is_some_and(|np| np.visible_peer_ids.contains(&changed_nid))
        {
            return false;
        }
    }
    true
}

pub(crate) fn can_accept_ha_pong_inner(
    guard: &InnerState,
    token: &str,
    caller_machine_key: Option<MachinePublicKey>,
) -> Option<crate::state::PreflightAuth> {
    let trimmed = token.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return None;
    }
    let probe_nid = guard.pending_ha_probes.get(trimmed)?.node_id;
    let rec = guard.nodes.get(&probe_nid)?;
    if let Some(caller_mk) = caller_machine_key
        && rec.effective_machine_key() != Some(caller_mk)
    {
        return None;
    }
    Some(if rec.is_static {
        crate::state::PreflightAuth::Static
    } else {
        crate::state::PreflightAuth::Dynamic
    })
}

pub(crate) fn has_active_authorized_machine_inner(
    guard: &InnerState,
    mk: &MachinePublicKey,
) -> bool {
    guard
        .manifest
        .nodes
        .iter()
        .any(|sn| sn.machine_key == Some(*mk))
        || guard.nodes.values().any(|rec| {
            !rec.expired
                && rec.effective_machine_key() == Some(*mk)
                && (rec.is_static
                    || rec.bootstrap_key_digest.is_some_and(|d| {
                        guard
                            .manifest
                            .bootstrap_keys
                            .iter()
                            .any(|bk| bk.digest == d)
                    }))
        })
}

pub(crate) fn has_active_authorized_machine_for_tier_inner(
    guard: &InnerState,
    mk: &MachinePublicKey,
    tier: crate::state::PreflightAuth,
) -> bool {
    match tier {
        crate::state::PreflightAuth::Static => {
            guard
                .manifest
                .nodes
                .iter()
                .any(|sn| sn.machine_key == Some(*mk))
                || guard.nodes.values().any(|rec| {
                    !rec.expired && rec.is_static && rec.effective_machine_key() == Some(*mk)
                })
        }
        crate::state::PreflightAuth::Dynamic => has_active_authorized_machine_inner(guard, mk),
    }
}

pub(crate) use super::state_restore::{assert_invariants_inner, restore_persisted_dynamic_nodes};
