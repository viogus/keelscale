#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

//! Clean-room multi-exit split-routing policy schema, pure-Rust expression
//! evaluator, exit-node group selector, bounded 5-tuple sticky flow slab, and
//! inline `@assert` verifier.

pub mod cn_cidr;
pub mod ecs;
pub mod expr;
pub mod flow_table;
pub mod group;
pub mod policy;

use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::hash::BuildHasher as _;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ipnet::IpNet;
use ts_transport::PeerId;

use crate::cn_cidr::canonicalize_ip;

pub use cn_cidr::{CnCidrLoadError, CnCidrTable};
pub use ecs::{
    DNS_OPT_TYPE, EDNS_OPTION_ECS, EcsCacheEntry, EcsCacheIoError, EcsClassifier, EcsDomainCache,
    MAX_ECS_CACHE_ENTRIES, extract_dns_answer_ips, extract_dns_query_name, inject_edns_ecs,
    split_route_ecs_cache_entries,
};
pub use expr::{
    EvalContext, ExitHealthView, Expr, ExprError, MAX_EXPR_DEPTH, MAX_EXPR_NODES, glob_match,
};
pub use flow_table::{
    DEFAULT_FLOW_IDLE_TTL, FlowKey, MAX_STICKY_FLOWS, StickyFlowTable, split_route_flows_active,
};
pub use group::{
    ExitGroupSelector, GROUP_HYSTERESIS_MS, SplitDecision, split_route_fail_closed_drops_total,
};
pub use policy::{
    AssertFailure, GroupConfig, GroupMember, GroupStrategy, MatchOutcome, PolicyAssert,
    PolicyError, PolicyRule, SplitPolicy, TargetAction, strip_jsonc_comments,
};

/// Maximum number of IP-to-domain/CN classification entries retained in memory.
pub const MAX_DOMAIN_CACHE_ENTRIES: usize = 16_384;

/// Maximum number of active domain names retained per IP address in [`DomainIpCache`].
pub const MAX_DOMAINS_PER_IP: usize = 4;

/// Idle TTL for IP-to-domain cache entries.
pub const DOMAIN_CACHE_TTL: Duration = Duration::from_secs(600);

/// Number of independent [`StickyFlowTable`] shards inside [`SplitRouteRuntime`]
/// (`16 * 512 = 8,192` total slots by default) to eliminate single-lock contention
/// under `IFF_MULTI_QUEUE`.
pub const FLOW_TABLE_SHARDS: usize = 16;

/// Live health snapshot for a single named exit peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerHealthSnapshot {
    pub peer_id: PeerId,
    pub up: bool,
    pub rtt_ms: Option<u32>,
}

/// Read-only status snapshot of [`SplitRouteRuntime`] for CLI/IPC (`keel route status`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitRouteStatusSnapshot {
    pub policy_generation: u64,
    pub rule_count: usize,
    pub group_count: usize,
    pub active_flows: usize,
    pub max_flows: usize,
    pub fail_closed_drops_total: u64,
    pub domain_cache_entries: usize,
    pub group_selections: BTreeMap<String, Option<String>>,
    pub peers: BTreeMap<String, PeerHealthSnapshot>,
}

/// Result of a pure read-only dry-run policy simulation (`keel route test`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimulationResult {
    pub outcome: MatchOutcome,
    pub decision: SplitDecision,
    pub is_cn: bool,
}

#[derive(Debug, Default)]
struct PeerHealthState {
    entries: HashMap<String, PeerHealthSnapshot>,
    peer_ids: HashMap<String, PeerId>,
}

impl ExitHealthView for PeerHealthState {
    fn is_up(&self, name: &str) -> bool {
        self.entries.get(name).is_some_and(|e| e.up)
    }

    fn rtt_ms(&self, name: &str) -> Option<u32> {
        self.entries.get(name).and_then(|e| e.rtt_ms)
    }
}

#[derive(Debug, Clone)]
struct DomainCacheEntry {
    hosts: Vec<String>,
    is_cn: bool,
    updated_at: Instant,
}

#[derive(Debug, Default)]
struct DomainIpCache {
    entries: HashMap<IpAddr, DomainCacheEntry>,
    order: VecDeque<IpAddr>,
}

impl DomainIpCache {
    fn get_mut(&mut self, ip: IpAddr, now: Instant) -> Option<&DomainCacheEntry> {
        let canonical = canonicalize_ip(ip);
        if let Some(entry) = self.entries.get(&canonical)
            && now.saturating_duration_since(entry.updated_at) >= DOMAIN_CACHE_TTL
        {
            self.entries.remove(&canonical);
            if let Some(pos) = self.order.iter().position(|k| *k == canonical) {
                self.order.remove(pos);
            }
            return None;
        }
        if self.entries.contains_key(&canonical) {
            self.touch_lru(canonical);
            self.entries.get(&canonical)
        } else {
            None
        }
    }

    fn peek(&self, ip: IpAddr, now: Instant) -> Option<&DomainCacheEntry> {
        let canonical = canonicalize_ip(ip);
        let entry = self.entries.get(&canonical)?;
        if now.saturating_duration_since(entry.updated_at) >= DOMAIN_CACHE_TTL {
            return None;
        }
        Some(entry)
    }

    fn insert(&mut self, ip: IpAddr, host: Option<String>, is_cn: bool, now: Instant) {
        let canonical = canonicalize_ip(ip);
        let norm_host = host
            .map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|h| !h.is_empty());

        if let Some(existing) = self.entries.get_mut(&canonical) {
            if now.saturating_duration_since(existing.updated_at) >= DOMAIN_CACHE_TTL {
                existing.hosts.clear();
            }
            if let Some(h) = norm_host {
                if let Some(pos) = existing.hosts.iter().position(|x| *x == h) {
                    existing.hosts.remove(pos);
                } else if existing.hosts.len() >= MAX_DOMAINS_PER_IP {
                    existing.hosts.remove(0);
                }
                existing.hosts.push(h);
            }
            existing.is_cn = is_cn;
            existing.updated_at = now;
            self.touch_lru(canonical);
            return;
        }

        while self.entries.len() >= MAX_DOMAIN_CACHE_ENTRIES {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.entries.remove(&oldest);
        }

        let mut hosts = Vec::with_capacity(1);
        if let Some(h) = norm_host {
            hosts.push(h);
        }
        self.entries.insert(
            canonical,
            DomainCacheEntry {
                hosts,
                is_cn,
                updated_at: now,
            },
        );
        self.order.push_back(canonical);
    }

    fn touch_lru(&mut self, ip: IpAddr) {
        if let Some(pos) = self.order.iter().position(|k| *k == ip)
            && let Some(item) = self.order.remove(pos)
        {
            self.order.push_back(item);
        }
    }

    fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Thread-safe, `Arc`-shareable split-routing runtime coordinating the active
/// [`SplitPolicy`], [`ExitGroupSelector`], sharded [`StickyFlowTable`], live exit
/// peer health, and IP-to-domain/CN classification cache.
pub struct SplitRouteRuntime {
    policy: RwLock<Arc<SplitPolicy>>,
    policy_gen: AtomicU64,
    peer_health: RwLock<PeerHealthState>,
    group_selector: Mutex<ExitGroupSelector>,
    flow_shards: [Mutex<StickyFlowTable>; FLOW_TABLE_SHARDS],
    flow_shard_hasher: RandomState,
    domain_cache: Mutex<DomainIpCache>,
    cn_table: RwLock<CnCidrTable>,
    ecs_client_prefix: RwLock<Option<IpNet>>,
    ecs_cache: Mutex<EcsDomainCache>,
}

impl SplitRouteRuntime {
    /// Create a new runtime with [`MAX_STICKY_FLOWS`] sticky capacity and
    /// [`DEFAULT_FLOW_IDLE_TTL`] idle timeout.
    pub fn new(policy: SplitPolicy) -> Self {
        Self::with_flow_capacity(policy, MAX_STICKY_FLOWS, DEFAULT_FLOW_IDLE_TTL)
    }

    /// Create a new runtime with custom sticky flow capacity and idle TTL.
    pub fn with_flow_capacity(
        policy: SplitPolicy,
        max_flows: usize,
        idle_ttl: Duration,
    ) -> Self {
        let initial_ecs_prefix = policy.ecs_client_prefix();
        let initial_cn_table = match policy.cn_cidrs() {
            Some(cidrs) => CnCidrTable::from_cidr_list(cidrs.iter().copied()),
            None => CnCidrTable::default_baseline(),
        };
        let flow_shards = std::array::from_fn(|i| {
            let base = max_flows / FLOW_TABLE_SHARDS;
            let extra = usize::from(i < (max_flows % FLOW_TABLE_SHARDS));
            let shard_cap = (base + extra).max(1);
            Mutex::new(StickyFlowTable::with_capacity_and_ttl(shard_cap, idle_ttl))
        });
        Self {
            policy: RwLock::new(Arc::new(policy)),
            policy_gen: AtomicU64::new(1),
            peer_health: RwLock::new(PeerHealthState::default()),
            group_selector: Mutex::new(ExitGroupSelector::new()),
            flow_shards,
            flow_shard_hasher: RandomState::new(),
            domain_cache: Mutex::new(DomainIpCache::default()),
            cn_table: RwLock::new(initial_cn_table),
            ecs_client_prefix: RwLock::new(initial_ecs_prefix),
            ecs_cache: Mutex::new(EcsDomainCache::new()),
        }
    }

    #[inline]
    fn canonicalize_key(key: FlowKey) -> FlowKey {
        FlowKey {
            src_ip: canonicalize_ip(key.src_ip),
            dst_ip: canonicalize_ip(key.dst_ip),
            ..key
        }
    }

    #[inline]
    fn shard_index(&self, key: &FlowKey) -> usize {
        (self.flow_shard_hasher.hash_one(key) as usize) & (FLOW_TABLE_SHARDS - 1)
    }

    /// Return `true` if `key` is currently pinned in the sticky flow table to
    /// `SplitDecision::Exit(peer)` under the active `policy_gen` (refreshing its
    /// idle TTL on hit). If a stale pin from an earlier policy generation is
    /// found, re-evaluates the active policy so hot-reloading to `Block`
    /// immediately blocks and evicts inbound return traffic too.
    pub fn is_flow_pinned_to_exit(&self, key: &FlowKey, peer: PeerId, now: Instant) -> bool {
        let key = Self::canonicalize_key(*key);
        let current_gen = self.policy_gen.load(Ordering::Acquire);
        let stale_match = {
            let shard = &self.flow_shards[self.shard_index(&key)];
            let mut flows = shard.lock().unwrap_or_else(|e| e.into_inner());
            match flows.lookup_entry(&key, now) {
                Some((SplitDecision::Exit(p), slot_gen)) if p == peer => {
                    if slot_gen == current_gen {
                        return true;
                    }
                    true
                }
                _ => false,
            }
        };
        if stale_match {
            matches!(self.decide_flow(key, now), SplitDecision::Exit(p) if p == peer)
        } else {
            false
        }
    }

    /// Hot-path 5-tuple routing decision.
    ///
    /// Fast path: O(1) zero-allocation lookup in the sharded [`StickyFlowTable`].
    /// Slow path (first packet of a new flow or generation mismatch after policy
    /// reload): evaluates the active policy, resolves exit groups with
    /// hysteresis/fail-closed semantics, and pins non-blocking decisions.
    pub fn decide_flow(&self, key: FlowKey, now: Instant) -> SplitDecision {
        let key = Self::canonicalize_key(key);
        let current_gen = self.policy_gen.load(Ordering::Acquire);
        let shard_idx = self.shard_index(&key);

        let stale_pin = {
            let mut flows = self.flow_shards[shard_idx]
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            match flows.lookup_entry(&key, now) {
                Some((decision, slot_gen)) if slot_gen == current_gen => return decision,
                Some((decision, _)) => Some(decision),
                None => None,
            }
        };

        let (cached_hosts, cached_cn) = {
            let mut cache = self.domain_cache.lock().unwrap_or_else(|e| e.into_inner());
            match cache.get_mut(key.dst_ip, now) {
                Some(entry) => (entry.hosts.clone(), entry.is_cn),
                None => (Vec::new(), false),
            }
        };
        let is_cn = cached_cn || self.is_cn_cidr(key.dst_ip);
        let hour = current_utc_hour();
        let host_refs: Vec<&str> = cached_hosts.iter().map(String::as_str).collect();

        self.evaluate_and_pin(shard_idx, key, &host_refs, is_cn, hour, now, stale_pin)
    }

    /// Deterministic flow decision variant accepting explicit `host`, `is_cn`,
    /// and `hour` (0..=23) instead of querying the domain cache and wall clock.
    pub fn decide_flow_with_context(
        &self,
        key: FlowKey,
        host: Option<&str>,
        is_cn: bool,
        hour: u8,
        now: Instant,
    ) -> SplitDecision {
        let key = Self::canonicalize_key(key);
        let current_gen = self.policy_gen.load(Ordering::Acquire);
        let shard_idx = self.shard_index(&key);

        let stale_pin = {
            let mut flows = self.flow_shards[shard_idx]
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            match flows.lookup_entry(&key, now) {
                Some((decision, slot_gen)) if slot_gen == current_gen => return decision,
                Some((decision, _)) => Some(decision),
                None => None,
            }
        };

        let host_slice: &[&str] = match &host {
            Some(h) => std::slice::from_ref(h),
            None => &[],
        };
        self.evaluate_and_pin(shard_idx, key, host_slice, is_cn, hour, now, stale_pin)
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_and_pin(
        &self,
        shard_idx: usize,
        key: FlowKey,
        hosts: &[&str],
        is_cn: bool,
        hour: u8,
        now: Instant,
        stale_pin: Option<SplitDecision>,
    ) -> SplitDecision {
        let policy = Arc::clone(&self.policy.read().unwrap_or_else(|e| e.into_inner()));
        let policy_gen = self.policy_gen.load(Ordering::Acquire);
        let health = self.peer_health.read().unwrap_or_else(|e| e.into_inner());
        let health_empty = health.entries.is_empty();

        let outcome = policy.evaluate_hosts(
            hosts,
            key.src_ip,
            key.dst_ip,
            key.dst_port,
            key.proto,
            hour,
            is_cn,
            &*health,
        );

        let new_decision = match &outcome.action {
            TargetAction::Direct => SplitDecision::Direct,
            TargetAction::Block => SplitDecision::Block,
            TargetAction::Exit(name) => {
                if health.is_up(name) {
                    health
                        .peer_ids
                        .get(name)
                        .copied()
                        .map_or(SplitDecision::DefaultRoute, SplitDecision::Exit)
                } else {
                    SplitDecision::DefaultRoute
                }
            }
            TargetAction::Group(group_name) => {
                if let Some(cfg) = policy.group(group_name) {
                    let mut selector = self
                        .group_selector
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    selector.select_for_config(group_name, cfg, &*health, &health.peer_ids)
                } else {
                    SplitDecision::DefaultRoute
                }
            }
        };
        drop(health);

        let mut flows = self.flow_shards[shard_idx]
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        if new_decision == SplitDecision::Block {
            if stale_pin.is_some() {
                flows.remove(&key);
            }
            return SplitDecision::Block;
        }

        // On policy reload, preserve an existing Exit(peer) pin when the new
        // policy still permits non-block egress so established TCP connections
        // do not mutate public IPs mid-flow.
        let final_decision = match stale_pin {
            Some(prev @ SplitDecision::Exit(_)) => prev,
            _ => new_decision,
        };

        // Never pin DefaultRoute when peer_health is empty (avoids 300s recovery blackout).
        if final_decision == SplitDecision::DefaultRoute && health_empty {
            if stale_pin.is_some() {
                flows.remove(&key);
            }
            return final_decision;
        }

        flows.insert(key, final_decision, policy_gen, now);
        final_decision
    }

    /// Pure read-only dry-run simulation against the active policy and live
    /// peer health (does not pin flows, mutate group incumbents, or increment
    /// fail-closed drop counters).
    #[allow(clippy::too_many_arguments)]
    pub fn simulate(
        &self,
        host: Option<&str>,
        device: IpAddr,
        dst_ip: IpAddr,
        port: u16,
        proto: u8,
        hour: u8,
        is_cn: Option<bool>,
    ) -> SimulationResult {
        let device = canonicalize_ip(device);
        let dst_ip = canonicalize_ip(dst_ip);
        let now = Instant::now();
        let resolved_cn = is_cn.unwrap_or_else(|| {
            let cached = self
                .domain_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .peek(dst_ip, now)
                .is_some_and(|e| e.is_cn);
            cached || self.is_cn_cidr(dst_ip)
        });

        let policy = Arc::clone(&self.policy.read().unwrap_or_else(|e| e.into_inner()));
        let health = self.peer_health.read().unwrap_or_else(|e| e.into_inner());

        let ctx = EvalContext {
            host,
            device,
            dst_ip,
            port,
            proto,
            hour,
            is_cn: resolved_cn,
            exit_health: &*health,
        };
        let outcome = policy.evaluate(&ctx);

        let decision = match &outcome.action {
            TargetAction::Direct => SplitDecision::Direct,
            TargetAction::Block => SplitDecision::Block,
            TargetAction::Exit(name) => {
                if health.is_up(name) {
                    health
                        .peer_ids
                        .get(name)
                        .copied()
                        .map_or(SplitDecision::DefaultRoute, SplitDecision::Exit)
                } else {
                    SplitDecision::DefaultRoute
                }
            }
            TargetAction::Group(group_name) => {
                if let Some(cfg) = policy.group(group_name) {
                    let selector = self
                        .group_selector
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    selector.preview_for_config(group_name, cfg, &*health, &health.peer_ids)
                } else {
                    SplitDecision::DefaultRoute
                }
            }
        };

        SimulationResult {
            outcome,
            decision,
            is_cn: resolved_cn,
        }
    }

    /// Atomically validate and swap the active [`SplitPolicy`].
    ///
    /// Runs every inline `@assert` against live peer health first; if any
    /// assertion fails, returns `Err(AssertFailure)` and leaves the currently
    /// running policy completely untouched. Existing pinned flows are re-checked
    /// on next packet: if the new policy evaluates to `Block`, they are evicted
    /// and blocked immediately; otherwise existing `Exit` pins are preserved.
    pub fn reload_policy(&self, policy: SplitPolicy) -> Result<usize, AssertFailure> {
        let verified = {
            let health = self.peer_health.read().unwrap_or_else(|e| e.into_inner());
            policy.verify_asserts(&*health)?
        };
        self.restore_policy_unchecked(policy);
        Ok(verified)
    }

    /// Atomically install `policy` without running live `@assert` checks.
    ///
    /// Used exclusively for rolling back to a previously validated active
    /// policy when a multi-flag update fails partway through.
    pub fn restore_policy_unchecked(&self, policy: SplitPolicy) {
        let next_ecs_prefix = policy.ecs_client_prefix();
        let next_cn_table = match policy.cn_cidrs() {
            Some(cidrs) => CnCidrTable::from_cidr_list(cidrs.iter().copied()),
            None => CnCidrTable::default_baseline(),
        };

        let new_policy = Arc::new(policy);
        {
            let mut active = self.policy.write().unwrap_or_else(|e| e.into_inner());
            *active = Arc::clone(&new_policy);
        }
        {
            let mut ecs = self
                .ecs_client_prefix
                .write()
                .unwrap_or_else(|e| e.into_inner());
            *ecs = next_ecs_prefix;
        }
        {
            let mut cn = self.cn_table.write().unwrap_or_else(|e| e.into_inner());
            *cn = next_cn_table;
        }
        self.policy_gen.fetch_add(1, Ordering::AcqRel);

        let mut selector = self
            .group_selector
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        selector.retain_groups(|group_name| new_policy.group(group_name).is_some());
    }

    /// Update liveness and RTT for a named exit peer.
    pub fn update_peer_health(
        &self,
        name: impl Into<String>,
        peer_id: PeerId,
        up: bool,
        rtt_ms: Option<u32>,
    ) {
        let name = name.into();
        let mut health = self.peer_health.write().unwrap_or_else(|e| e.into_inner());
        health.peer_ids.insert(name.clone(), peer_id);
        health
            .entries
            .insert(name, PeerHealthSnapshot { peer_id, up, rtt_ms });
    }

    /// Remove a named exit peer from the live health map.
    pub fn remove_peer_health(&self, name: &str) {
        let mut health = self.peer_health.write().unwrap_or_else(|e| e.into_inner());
        health.entries.remove(name);
        health.peer_ids.remove(name);
    }

    /// Clear all live exit peer health entries.
    pub fn clear_peer_health(&self) {
        let mut health = self.peer_health.write().unwrap_or_else(|e| e.into_inner());
        health.entries.clear();
        health.peer_ids.clear();
    }

    /// Record an IP-to-domain and CN classification entry (fed by MagicDNS/ECS).
    pub fn record_domain_ip(&self, ip: IpAddr, host: Option<String>, is_cn: bool) {
        let mut cache = self.domain_cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.insert(ip, host, is_cn, Instant::now());
    }

    /// Replace the CN CIDR table from a list of prefixes (uses `ts_bart` LPM).
    pub fn set_cn_cidrs(&self, cidrs: Vec<IpNet>) {
        self.set_cn_table(CnCidrTable::from_cidr_list(cidrs));
    }

    /// Replace the [`CnCidrTable`] used for `cn` classification and ECS answer
    /// classification.
    pub fn set_cn_table(&self, table: CnCidrTable) {
        let mut guard = self.cn_table.write().unwrap_or_else(|e| e.into_inner());
        *guard = table;
    }

    /// Configure the optional domestic ECS client prefix (RFC 7871 Option 8)
    /// attached to tunnel-forwarded DNS queries for uncached domains.
    pub fn set_ecs_client_prefix(&self, prefix: Option<IpNet>) {
        let mut guard = self
            .ecs_client_prefix
            .write()
            .unwrap_or_else(|e| e.into_inner());
        *guard = prefix;
    }

    /// Return the currently configured ECS client prefix, if enabled.
    pub fn ecs_client_prefix(&self) -> Option<IpNet> {
        *self
            .ecs_client_prefix
            .read()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// If ECS auto-direct is enabled and the query's domain is not yet cached,
    /// return a modified query buffer with RFC 7871 Option 8 attached.
    pub fn prepare_dns_query_with_ecs(&self, dns_query: &[u8]) -> Option<Vec<u8>> {
        let prefix = self.ecs_client_prefix()?;
        let domain = extract_dns_query_name(dns_query)?;
        {
            let cache = self.ecs_cache.lock().unwrap_or_else(|e| e.into_inner());
            if cache.peek(&domain).is_some() {
                return None;
            }
        }
        inject_edns_ecs(dns_query, prefix)
    }

    /// Inspect a forwarded DNS response, classify each returned A/AAAA IP
    /// against the live [`CnCidrTable`], populate both the runtime's
    /// `IP -> (domain, is_cn)` map and bounded [`EcsDomainCache`], and return
    /// the classified `(ip, is_cn)` pairs.
    pub fn record_dns_response(&self, dns_query: &[u8], dns_resp: &[u8]) -> Vec<(IpAddr, bool)> {
        let domain =
            extract_dns_query_name(dns_query).or_else(|| extract_dns_query_name(dns_resp));
        let ips = extract_dns_answer_ips(dns_resp);
        if ips.is_empty() {
            return Vec::new();
        }

        let classified: Vec<(IpAddr, bool)> = {
            let table = self.cn_table.read().unwrap_or_else(|e| e.into_inner());
            ips.iter().map(|&ip| (ip, table.is_cn(ip))).collect()
        };

        for &(ip, is_cn) in &classified {
            self.record_domain_ip(ip, domain.clone(), is_cn);
        }

        if let Some(domain) = domain {
            let all_cn = classified.iter().all(|&(_, is_cn)| is_cn);
            let mut cache = self.ecs_cache.lock().unwrap_or_else(|e| e.into_inner());
            cache.insert(domain, ips, all_cn);
        }

        classified
    }

    /// Return host-route direct-bypass prefixes (`/32` / `/128`) learned from
    /// ECS-classified domestic DNS responses.
    pub fn direct_bypass_prefixes(&self) -> Vec<IpNet> {
        self.ecs_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .direct_bypass_prefixes()
    }

    /// Number of entries currently stored in this runtime's bounded ECS domain
    /// classification cache.
    pub fn ecs_cache_len(&self) -> usize {
        self.ecs_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    /// Number of entries currently held in the IP-to-domain classification cache.
    pub fn domain_cache_len(&self) -> usize {
        self.domain_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    /// Current monotonic policy generation counter (starts at 1).
    pub fn policy_generation(&self) -> u64 {
        self.policy_gen.load(Ordering::Acquire)
    }

    /// Number of active pinned 5-tuple flows across all shards in this runtime.
    pub fn active_flows(&self) -> usize {
        self.flow_shards
            .iter()
            .map(|s| s.lock().unwrap_or_else(|e| e.into_inner()).len())
            .sum()
    }

    /// Purge expired sticky flows from all shards in this runtime's slab.
    pub fn purge_expired_flows(&self, now: Instant) -> usize {
        self.flow_shards
            .iter()
            .map(|s| s.lock().unwrap_or_else(|e| e.into_inner()).purge_expired(now))
            .sum()
    }

    /// Build a point-in-time status snapshot for `keel route status` and metrics.
    pub fn status_snapshot(&self) -> SplitRouteStatusSnapshot {
        let policy = Arc::clone(&self.policy.read().unwrap_or_else(|e| e.into_inner()));
        let policy_generation = self.policy_gen.load(Ordering::Acquire);

        let (active_flows, max_flows) = self.flow_shards.iter().fold((0usize, 0usize), |(a, m), s| {
            let flows = s.lock().unwrap_or_else(|e| e.into_inner());
            (a + flows.len(), m + flows.capacity())
        });

        let group_selections = {
            let selector = self
                .group_selector
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let mut map = BTreeMap::new();
            for name in policy.groups().keys() {
                map.insert(
                    name.clone(),
                    selector.active_member(name).map(str::to_string),
                );
            }
            map
        };

        let peers = {
            let health = self.peer_health.read().unwrap_or_else(|e| e.into_inner());
            health
                .entries
                .iter()
                .map(|(k, &v)| (k.clone(), v))
                .collect::<BTreeMap<_, _>>()
        };

        SplitRouteStatusSnapshot {
            policy_generation,
            rule_count: policy.rules().len(),
            group_count: policy.groups().len(),
            active_flows,
            max_flows,
            fail_closed_drops_total: split_route_fail_closed_drops_total(),
            domain_cache_entries: self.domain_cache_len(),
            group_selections,
            peers,
        }
    }

    fn is_cn_cidr(&self, ip: IpAddr) -> bool {
        self.cn_table
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .is_cn(ip)
    }
}

fn current_utc_hour() -> u8 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    ((secs / 3600) % 24) as u8
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn sample_policy_jsonc() -> &'static str {
        r#"
        {
            "groups": {
                "clean-home": ["home-isp", "block"],
                "fast-asia": {
                    "strategy": "lowest-rtt",
                    "members": ["tokyo", "osaka"]
                }
            },
            "rules": [
                {
                    "name": "openai",
                    "when": "suffix('openai.com')",
                    "target": "group:clean-home"
                },
                {
                    "name": "cn-direct",
                    "when": "cn",
                    "target": "direct"
                }
            ],
            "default": "group:fast-asia",
            "@assert": [
                {
                    "name": "openai-uses-clean-home",
                    "host": "api.openai.com",
                    "expect": "group:clean-home"
                },
                {
                    "name": "cn-goes-direct",
                    "host": "www.example.cn",
                    "cn": true,
                    "expect": "direct"
                }
            ]
        }
        "#
    }

    #[test]
    fn runtime_pins_flows_enforces_fail_closed_and_reloads_atomically() {
        let policy = SplitPolicy::from_jsonc(sample_policy_jsonc()).unwrap();
        let rt = SplitRouteRuntime::new(policy);

        rt.update_peer_health("home-isp", PeerId(10), true, Some(15));
        rt.update_peer_health("tokyo", PeerId(1), true, Some(40));
        rt.update_peer_health("osaka", PeerId(2), true, Some(55));

        let dst_general = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
        let dst_openai = IpAddr::V4(Ipv4Addr::new(104, 18, 7, 192));
        let dst_cn = IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114));
        rt.record_domain_ip(dst_openai, Some("api.openai.com".into()), false);
        rt.record_domain_ip(dst_cn, Some("www.example.cn".into()), true);

        let t0 = Instant::now();
        let flow_a = FlowKey {
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            dst_ip: dst_general,
            src_port: 50000,
            dst_port: 443,
            proto: 6,
        };
        assert_eq!(rt.decide_flow(flow_a, t0), SplitDecision::Exit(PeerId(1)));

        // Switch fast-asia winner to osaka (>= 12 ms lower RTT).
        rt.update_peer_health("osaka", PeerId(2), true, Some(20));

        // Existing flow_a stays pinned to tokyo (PeerId(1)).
        assert_eq!(
            rt.decide_flow(flow_a, t0 + Duration::from_secs(1)),
            SplitDecision::Exit(PeerId(1))
        );

        // New flow_b picks osaka (PeerId(2)).
        let flow_b = FlowKey {
            src_port: 50001,
            ..flow_a
        };
        assert_eq!(
            rt.decide_flow(flow_b, t0 + Duration::from_secs(1)),
            SplitDecision::Exit(PeerId(2))
        );

        // CN destination goes Direct.
        let flow_cn = FlowKey {
            dst_ip: dst_cn,
            src_port: 50002,
            ..flow_a
        };
        assert_eq!(
            rt.decide_flow(flow_cn, t0 + Duration::from_secs(1)),
            SplitDecision::Direct
        );

        // Fail-closed: take home-isp offline -> openai flow MUST Block and increment counter.
        rt.update_peer_health("home-isp", PeerId(10), false, None);
        let drops_before = split_route_fail_closed_drops_total();
        let flow_openai = FlowKey {
            dst_ip: dst_openai,
            src_port: 50003,
            ..flow_a
        };
        assert_eq!(
            rt.decide_flow(flow_openai, t0 + Duration::from_secs(2)),
            SplitDecision::Block
        );
        assert!(split_route_fail_closed_drops_total() > drops_before);

        // Atomic reload rollback: failing @assert leaves generation at 1.
        let bad_policy = SplitPolicy::from_jsonc(
            r#"{
                "groups": { "clean-home": ["home-isp", "block"] },
                "rules": [],
                "default": "direct",
                "@assert": [{ "host": "api.openai.com", "expect": "block" }]
            }"#,
        )
        .unwrap();
        assert!(rt.reload_policy(bad_policy).is_err());
        assert_eq!(rt.policy_generation(), 1);

        // Valid reload bumps generation to 2 while keeping pinned flows intact.
        let good_policy = SplitPolicy::from_jsonc(sample_policy_jsonc()).unwrap();
        assert_eq!(rt.reload_policy(good_policy), Ok(2));
        assert_eq!(rt.policy_generation(), 2);
        assert_eq!(
            rt.decide_flow(flow_a, t0 + Duration::from_secs(3)),
            SplitDecision::Exit(PeerId(1))
        );

        // Status snapshot & read-only simulation.
        let snap = rt.status_snapshot();
        assert_eq!(snap.policy_generation, 2);
        assert_eq!(snap.rule_count, 2);
        assert_eq!(snap.group_count, 2);
        assert_eq!(snap.active_flows, 3);
        assert_eq!(snap.max_flows, MAX_STICKY_FLOWS);
        assert_eq!(snap.domain_cache_entries, 2);
        assert_eq!(
            snap.group_selections.get("fast-asia"),
            Some(&Some("osaka".to_string()))
        );

        let sim = rt.simulate(
            Some("api.openai.com"),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            dst_openai,
            443,
            6,
            12,
            None,
        );
        assert_eq!(sim.outcome.action, TargetAction::Group("clean-home".into()));
        assert_eq!(sim.decision, SplitDecision::Block);

        // ECS tunnel query preparation & response classification on SplitRouteRuntime.
        rt.set_ecs_client_prefix(Some("223.5.5.0/24".parse().unwrap()));
        let mut q = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        for label in ["cdn", "example", "cn"] {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&1u16.to_be_bytes());
        q.extend_from_slice(&1u16.to_be_bytes());
        assert!(rt.prepare_dns_query_with_ecs(&q).is_some());

        let mut resp = q.clone();
        resp[2] = 0x81;
        resp[6..8].copy_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&[
            0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 223, 5, 5, 5,
        ]);
        let classified = rt.record_dns_response(&q, &resp);
        assert_eq!(
            classified,
            vec![(IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)), true)]
        );
        assert_eq!(rt.ecs_cache_len(), 1);
        assert_eq!(
            rt.direct_bypass_prefixes(),
            vec!["223.5.5.5/32".parse::<IpNet>().unwrap()]
        );
        assert!(rt.prepare_dns_query_with_ecs(&q).is_none());
    }

    #[test]
    fn reload_to_block_immediately_evicts_pinned_flow_and_never_pins_block() {
        let initial = SplitPolicy::from_jsonc(
            r#"{
                "groups": { "g": ["tokyo", "block"] },
                "rules": [],
                "default": "group:g"
            }"#,
        )
        .unwrap();
        let rt = SplitRouteRuntime::new(initial);
        rt.update_peer_health("tokyo", PeerId(1), true, Some(20));

        let t0 = Instant::now();
        let flow = FlowKey {
            src_ip: IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            src_port: 51000,
            dst_port: 443,
            proto: 6,
        };
        assert_eq!(rt.decide_flow(flow, t0), SplitDecision::Exit(PeerId(1)));
        assert!(rt.is_flow_pinned_to_exit(&flow, PeerId(1), t0));
        assert_eq!(rt.active_flows(), 1);

        // Hot-reload policy to Block -> already-pinned flow MUST be evicted and blocked immediately.
        let block_policy = SplitPolicy::from_jsonc(
            r#"{
                "groups": {},
                "rules": [],
                "default": "block"
            }"#,
        )
        .unwrap();
        rt.reload_policy(block_policy).unwrap();
        assert_eq!(
            rt.decide_flow(flow, t0 + Duration::from_secs(1)),
            SplitDecision::Block
        );
        assert_eq!(rt.active_flows(), 0);
        assert!(!rt.is_flow_pinned_to_exit(&flow, PeerId(1), t0 + Duration::from_secs(1)));

        // Fail-closed group drops MUST NOT pin Block so every packet increments the counter
        // and peer recovery works immediately without waiting 300s.
        let fc_policy = SplitPolicy::from_jsonc(
            r#"{
                "groups": { "fc": ["tokyo", "block"] },
                "rules": [],
                "default": "group:fc"
            }"#,
        )
        .unwrap();
        rt.reload_policy(fc_policy).unwrap();
        rt.update_peer_health("tokyo", PeerId(1), false, None);
        let drops_0 = split_route_fail_closed_drops_total();
        assert_eq!(
            rt.decide_flow(flow, t0 + Duration::from_secs(2)),
            SplitDecision::Block
        );
        assert_eq!(
            rt.decide_flow(flow, t0 + Duration::from_secs(3)),
            SplitDecision::Block
        );
        assert!(split_route_fail_closed_drops_total() >= drops_0 + 2);
        assert_eq!(rt.active_flows(), 0);

        // Peer recovers -> next packet immediately routes without waiting 300s.
        rt.update_peer_health("tokyo", PeerId(1), true, Some(20));
        assert_eq!(
            rt.decide_flow(flow, t0 + Duration::from_secs(4)),
            SplitDecision::Exit(PeerId(1))
        );
    }

    #[test]
    fn ipv4_mapped_ipv6_matches_ipv4_domain_cache_and_cidr_and_multi_domain_prevents_clobber() {
        let policy = SplitPolicy::from_jsonc(
            r#"{
                "ecs_client_prefix": "223.5.5.0/24",
                "cn_cidrs": ["203.0.113.0/24"],
                "groups": {},
                "rules": [
                    { "name": "openai", "when": "suffix('openai.com') and cidr('104.18.0.0/16')", "target": "exit:us" }
                ],
                "default": "direct"
            }"#,
        )
        .unwrap();
        let rt = SplitRouteRuntime::new(policy);
        assert_eq!(
            rt.ecs_client_prefix(),
            Some("223.5.5.0/24".parse::<IpNet>().unwrap())
        );
        assert!(rt.is_cn_cidr(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))));
        rt.update_peer_health("us", PeerId(9), true, Some(30));

        let shared_v4 = IpAddr::V4(Ipv4Addr::new(104, 18, 7, 192));
        rt.record_domain_ip(shared_v4, Some("api.openai.com".into()), false);
        // Attacker / unrelated domain resolving to the same CDN IP MUST NOT clobber api.openai.com!
        rt.record_domain_ip(shared_v4, Some("evil.example".into()), false);

        let mapped_v6: IpAddr = "::ffff:104.18.7.192".parse().unwrap();
        let t0 = Instant::now();
        let flow = FlowKey {
            src_ip: "::ffff:100.64.0.2".parse().unwrap(),
            dst_ip: mapped_v6,
            src_port: 52000,
            dst_port: 443,
            proto: 6,
        };
        assert_eq!(rt.decide_flow(flow, t0), SplitDecision::Exit(PeerId(9)));
        assert!(rt.is_flow_pinned_to_exit(
            &FlowKey {
                src_ip: IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2)),
                dst_ip: shared_v4,
                src_port: 52000,
                dst_port: 443,
                proto: 6,
            },
            PeerId(9),
            t0,
        ));
    }
}
