use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use tokio::sync::watch;

use crate::{
    Error,
    actor::{Actor, ActorRef, Context, Message},
    env::Env,
};

const MAX_NAMED_RULESETS: usize = 256;
const MAX_TOTAL_FILTER_RULES: usize = 65_536;
const MAX_TOTAL_DST_MATCHES: usize = 131_072;

/// The latest peer-capability grants retained from control's packet-filter application rules, shared
/// from the [`PacketfilterUpdater`] to [`Runtime::whois`](crate::Runtime::whois) for flow-scoped cap
/// resolution. `Arc`-wrapped so a `watch` clone is cheap.
pub type CapGrants = Arc<Vec<ts_packetfilter::serde_state::CapGrant>>;

pub struct PacketfilterUpdater {
    env: Env,
    pf_state: ts_packetfilter::bart::BartFilter,
    /// Retained peer-capability grants keyed by named packet-filter ruleset (including `"base"`),
    /// matching Go/ts_packetfilter `PacketFilter`/`PacketFilters` delta rules.
    cap_grants_state: BTreeMap<String, Vec<ts_packetfilter::serde_state::CapGrant>>,
    /// Set when control exceeds [`MAX_NAMED_RULESETS`], [`MAX_TOTAL_FILTER_RULES`],
    /// [`MAX_TOTAL_DST_MATCHES`], or `retain_cap_grants` budgets so the filter fails closed under
    /// [`ts_packetfilter::LockdownFilter`].
    filter_limit_exceeded: bool,
    /// Sticky overflow latches so subsequent peer/address deltas cannot clear lockdown (`[H-03]`, `[H-16]`).
    pf_overflow_latched: bool,
    grants_overflow_latched: bool,
    /// Whether at least one bounded `packetfilter` update has been received since start (`[M-12]`).
    has_received_filter: bool,
    /// Whether named rulesets existed prior to overflow so incremental deltas without `"*": null`
    /// cannot clear `*_overflow_latched` (`[H-16]`).
    had_named_pf: bool,
    had_named_grants: bool,
    /// Whether any non-empty `CapGrant` ruleset or `CapGrant` overflow was ever observed (`[H-12]`),
    /// allowing base-only tailnets with zero `CapGrant`s to recover on a clean full base filter.
    ever_had_cap_grants: bool,
    /// This node's own host addresses (tailnet IPv4/IPv6 + MagicDNS + VIP-service addresses), from
    /// the latest netmap self node — the destinations shields-up ([`Env::block_incoming`]) denies.
    /// Empty until the first netmap carrying a self node.
    self_addrs: Vec<std::net::IpAddr>,
    /// Sender for the latest retained cap-grants. The control runner publishes the compiled filter
    /// on the bus (no replay), but `Runtime::whois` needs the *current* grants on demand, so they
    /// ride a `watch` cell whose receiver `Runtime` holds — mirroring `active_exit_rx`/`state_rx`.
    cap_grants_tx: watch::Sender<CapGrants>,
    /// Sender for the live compiled filter the peerAPI DoH source gate reads on demand
    /// ([`LiveFilterRx`]). Written here, at the point of compilation, rather than by a bus
    /// subscriber downstream: the bus has no replay (see [`LiveFilterRx`]), so this cell is what the
    /// gate reads instead of a `PacketFilterState` subscription of its own.
    live_filter_tx: LiveFilterTx,
    /// StableNodeIds currently marked `UnsignedPeerAPIOnly` by control (`[C-03]`).
    unlocked_peers: BTreeSet<ts_control::StableNodeId>,
    /// Mapping from numeric control `NodeId` to tracked unlocked `StableNodeId`(s) so field-level
    /// `PeerChange` patches introducing `cap_map` are attributed reliably even across ID reuse.
    node_id_to_stable: BTreeMap<ts_control::NodeId, Vec<ts_control::StableNodeId>>,
    /// The allowed-IP prefixes of every peer control marked `UnsignedPeerAPIOnly`, keyed by
    /// `StableNodeId` so a delta or key rotation can drop one cleanly without colliding on
    /// reused numeric `NodeId`s (`[C-03]`).
    unlocked_allowed_ips: BTreeMap<ts_control::StableNodeId, Vec<ipnet::IpNet>>,
    /// Any `Node::cap_map` or wire-attempted capability names on `UnsignedPeerAPIOnly` peers
    /// (`[H-03]`, `[C-03]`).
    unlocked_caps: BTreeMap<ts_control::StableNodeId, Vec<String>>,
    /// Whether the compiled filter currently in [`pf_state`](Self::pf_state) grants one of those
    /// peers network access. While set, the published filter is a deny-all instead of the compiled
    /// one — Go's `packetFilter = nil`. Re-derived on every netmap that moves either side.
    unlocked_nodes_permitted: bool,
    /// Sender for [`InvalidPacketFilterRx`]: mirrors
    /// [`unlocked_nodes_permitted`](Self::unlocked_nodes_permitted) out to
    /// [`Runtime::status`](crate::Runtime::status), which reports it as a health warning.
    invalid_filter_tx: InvalidPacketFilterTx,
}

/// The text of the health warning raised while control's packet filter is rejected for granting an
/// unlocked peer access — Go's `invalidPacketFilterWarnable` (code `invalid-packet-filter`,
/// `SeverityHigh`) in `ipn/ipnlocal/local.go`, word for word.
pub const INVALID_PACKET_FILTER_WARNING: &str = "The coordination server sent an invalid packet \
     filter permitting traffic to unlocked nodes; rejecting all packets for safety";

/// Whether the invalid-packet-filter health warning is currently raised (Go
/// `health.SetUnhealthy(invalidPacketFilterWarnable)` / `SetHealthy`). A `watch` for the same reason
/// [`CapGrants`] rides one: `Runtime::status` reads the current value on demand.
pub(crate) type InvalidPacketFilterRx = watch::Receiver<bool>;

/// The writing half of [`InvalidPacketFilterRx`], held by [`PacketfilterUpdater`].
pub(crate) type InvalidPacketFilterTx = watch::Sender<bool>;

/// The health warnings [`Status::health`](crate::Status::health) reports, given whether the
/// invalid-packet-filter warning is raised. Go's `ipnstate.Status.Health` is the text of every
/// unhealthy warnable; this helper supplies the packet-filter warning.
pub(crate) fn health_warnings(invalid_packet_filter: bool) -> Vec<String> {
    if invalid_packet_filter {
        vec![INVALID_PACKET_FILTER_WARNING.to_string()]
    } else {
        Vec::new()
    }
}

#[derive(Clone)]
pub struct PacketFilterState(pub Arc<dyn ts_packetfilter::Filter + Send + Sync>);

/// The live inbound packet filter, as an L7 peerAPI gate reads it on demand.
///
/// The peerAPI DoH gate ([`peerapi_doh::dns_source_allowed`](crate::peerapi_doh::dns_source_allowed))
/// has to consult the *current* filter when a peer's query arrives, so it rides a `watch` cell
/// alongside the shared `DnsView` — the same shape [`CapGrants`] uses for `Runtime::whois`.
///
/// The cell is written directly by [`PacketfilterUpdater`]. The bus now guarantees ordered
/// delivery to registered consumers, and runtime startup waits for security subscribers before
/// control can publish. It still has no replay for late readers. This cell gives the L7 gate the
/// current compiled filter without a second mailbox hop, even while its actor handles a query.
///
/// Control-to-updater delivery uses the guaranteed bus. Compilation and publication remain
/// asynchronous: queued revocations take effect when processed, not atomically at control receipt.
///
/// `None` means no filter has been compiled yet (no netmap since start). That is a **deny** for the
/// gate, not an "allow until control speaks": Go's `isPeerAPIDNSAllowed` returns false outright when
/// `b.filterAtomic.Load()` is nil.
pub(crate) type LiveFilterRx = watch::Receiver<Option<PacketFilterState>>;

/// The writing half of [`LiveFilterRx`], held by [`PacketfilterUpdater`]. Created by
/// `Runtime::spawn` before either end's actor spawns, so neither end depends on start-up order.
pub(crate) type LiveFilterTx = watch::Sender<Option<PacketFilterState>>;

impl Actor for PacketfilterUpdater {
    type Args = (
        Env,
        watch::Sender<CapGrants>,
        LiveFilterTx,
        InvalidPacketFilterTx,
    );
    type Error = Error;

    async fn on_start(
        (env, cap_grants_tx, live_filter_tx, invalid_filter_tx): Self::Args,
        slf: ActorRef<Self>,
    ) -> Result<Self, Self::Error> {
        env.subscribe::<Arc<ts_control::StateUpdate>>(&slf).await?;

        Ok(Self {
            env,
            pf_state: Default::default(),
            cap_grants_state: BTreeMap::new(),
            filter_limit_exceeded: false,
            pf_overflow_latched: false,
            grants_overflow_latched: false,
            has_received_filter: false,
            had_named_pf: false,
            had_named_grants: false,
            ever_had_cap_grants: false,
            self_addrs: Vec::new(),
            cap_grants_tx,
            live_filter_tx,
            unlocked_peers: BTreeSet::new(),
            node_id_to_stable: BTreeMap::new(),
            unlocked_allowed_ips: Default::default(),
            unlocked_caps: Default::default(),
            unlocked_nodes_permitted: false,
            invalid_filter_tx,
        })
    }
}

/// Trigger [`PacketfilterUpdater`] to rebuild and republish its filter after locally advertised
/// routes change (`set_advertise_routes` / `set_advertise_exit_node`).
pub(crate) struct RefreshAdvertisedRoutes;

impl PacketfilterUpdater {
    fn exit_lan_isolation_active(&self) -> bool {
        !self.env.exit_node_allow_host_lan
            && self
                .env
                .advertised_routes()
                .iter()
                .any(|net| net.prefix_len() == 0)
    }

    /// The filter to hand the dataplane: the live control-derived one, unless control has been
    /// caught granting an unlocked peer network access (or exceeding size bounds), in which case
    /// none of it is installed and [`LockdownFilter`](ts_packetfilter::LockdownFilter) rejects all
    /// inbound traffic wholesale (including TCP/ICMP/fragment carve-outs).
    fn published_filter(&self) -> PacketFilterState {
        if !self.has_received_filter || self.unlocked_nodes_permitted || self.filter_limit_exceeded
        {
            self.wrap_for_publication(ts_packetfilter::LockdownFilter)
        } else {
            self.wrap_for_publication(self.pf_state.clone())
        }
    }

    /// Published peer-capability grants for `WhoIs`: empty during Tailnet-Lock lockdown/overflow so
    /// untrusted control rules cannot mint capabilities.
    fn published_cap_grants(&self) -> CapGrants {
        if self.unlocked_nodes_permitted || self.filter_limit_exceeded {
            Arc::default()
        } else {
            Arc::new(self.cap_grants_state.values().flatten().cloned().collect())
        }
    }

    /// Apply exit-node host-LAN isolation and/or shields-up to whichever filter is being published.
    ///
    /// When advertising an exit node with `!exit_node_allow_host_lan`, wraps `inner` in
    /// [`ts_packetfilter::ExitNodeLanFilter`] with `self_addrs` and non-default advertised routes
    /// (`prefix_len > 0`) as `exempt_prefixes` — default routes (`0.0.0.0/0`, `::/0`) are excluded
    /// so advertising an exit node never exempts host-local private/special subnets.
    ///
    /// When [`Env::block_incoming`] (shields-up) is also active, [`ts_packetfilter::ShieldsUpFilter`]
    /// wraps outside [`ts_packetfilter::ExitNodeLanFilter`] so self-destined drops report
    /// `shields_up() == true` without counting as exit-LAN transit drops.
    fn wrap_for_publication(
        &self,
        inner: impl ts_packetfilter::Filter + Send + Sync + 'static,
    ) -> PacketFilterState {
        let advertised = self.env.advertised_routes();
        let isolate_exit_lan = !self.env.exit_node_allow_host_lan
            && advertised.iter().any(|net| net.prefix_len() == 0);
        if isolate_exit_lan {
            let exempt_prefixes: Vec<ipnet::IpNet> = advertised
                .iter()
                .copied()
                .filter(|net| net.prefix_len() > 0)
                .collect();
            let lan_isolated = ts_packetfilter::ExitNodeLanFilter {
                inner,
                self_addrs: self.self_addrs.clone(),
                exempt_prefixes,
            };
            if self.env.block_incoming {
                PacketFilterState(Arc::new(ts_packetfilter::ShieldsUpFilter {
                    inner: lan_isolated,
                    self_addrs: self.self_addrs.clone(),
                }))
            } else {
                PacketFilterState(Arc::new(lan_isolated))
            }
        } else if self.env.block_incoming {
            PacketFilterState(Arc::new(ts_packetfilter::ShieldsUpFilter {
                inner,
                self_addrs: self.self_addrs.clone(),
            }))
        } else {
            PacketFilterState(Arc::new(inner))
        }
    }

    /// Re-track the unlocked (`UnsignedPeerAPIOnly`) peers this netmap carries, reporting whether
    /// the tracked set changed. A full peer set replaces; a delta upserts and removes. Field-level
    /// `PeerChange` patches are deliberately not consulted: the wire form carries neither
    /// `UnsignedPeerAPIOnly` nor `AllowedIPs`, so a patch can never move either side of this.
    fn collect_unlocked_peer_claims(peer: &ts_control::Node) -> (Vec<ipnet::IpNet>, Vec<String>) {
        let mut nets = peer.accepted_routes.clone();
        for addr in &peer.addresses {
            if !addr.addr().is_unspecified() && !nets.contains(addr) {
                nets.push(*addr);
            }
        }
        if !peer.tailnet_address.ipv4.addr().is_unspecified() {
            let p4 = ipnet::IpNet::V4(peer.tailnet_address.ipv4);
            if !nets.contains(&p4) {
                nets.push(p4);
            }
        }
        if !peer.tailnet_address.ipv6.addr().is_unspecified() {
            let p6 = ipnet::IpNet::V6(peer.tailnet_address.ipv6);
            if !nets.contains(&p6) {
                nets.push(p6);
            }
        }
        let mut caps: Vec<String> = peer.cap_map.keys().cloned().collect();
        for c in &peer.unsigned_wire_caps {
            if !caps.contains(c) {
                caps.push(c.clone());
            }
        }
        (nets, caps)
    }

    fn index_unlocked_node_id(
        node_id_to_stable: &mut BTreeMap<ts_control::NodeId, Vec<ts_control::StableNodeId>>,
        node_id: ts_control::NodeId,
        stable_id: &ts_control::StableNodeId,
    ) {
        let entry = node_id_to_stable.entry(node_id).or_default();
        if !entry.contains(stable_id) {
            entry.push(stable_id.clone());
        }
    }

    fn unindex_unlocked_stable(
        node_id_to_stable: &mut BTreeMap<ts_control::NodeId, Vec<ts_control::StableNodeId>>,
        stable_id: &ts_control::StableNodeId,
    ) {
        node_id_to_stable.retain(|_, list| {
            list.retain(|s| s != stable_id);
            !list.is_empty()
        });
    }

    fn track_unlocked_peers(&mut self, state_update: &ts_control::StateUpdate) -> bool {
        if state_update.peer_update.is_none() && state_update.peer_patches.is_empty() {
            return false;
        }

        let before_peers = self.unlocked_peers.clone();
        let before = self.unlocked_allowed_ips.clone();
        let before_caps = self.unlocked_caps.clone();
        if let Some(peer_update) = state_update.peer_update.as_ref() {
            match peer_update {
                ts_control::PeerUpdate::Full(peers) => {
                    self.unlocked_peers.clear();
                    self.node_id_to_stable.clear();
                    self.unlocked_allowed_ips.clear();
                    self.unlocked_caps.clear();
                    for peer in peers.iter().filter(|peer| peer.unsigned_peer_api_only) {
                        let (nets, caps) = Self::collect_unlocked_peer_claims(peer);
                        self.unlocked_peers.insert(peer.stable_id.clone());
                        Self::index_unlocked_node_id(
                            &mut self.node_id_to_stable,
                            peer.id,
                            &peer.stable_id,
                        );
                        self.unlocked_allowed_ips
                            .insert(peer.stable_id.clone(), nets);
                        if !caps.is_empty() {
                            self.unlocked_caps.insert(peer.stable_id.clone(), caps);
                        }
                    }
                }
                ts_control::PeerUpdate::Delta { upsert, remove } => {
                    // Process `remove` before `upsert` (Go `controlclient` ordering) so a delta
                    // that removes an old node by `NodeId` and upserts a successor reusing that
                    // `NodeId` does not drop the successor's unlocked tracking (`[C-03]`).
                    for id in remove {
                        if let Some(stables) = self.node_id_to_stable.remove(id) {
                            for st in stables {
                                self.unlocked_peers.remove(&st);
                                self.unlocked_allowed_ips.remove(&st);
                                self.unlocked_caps.remove(&st);
                            }
                        }
                    }
                    for peer in upsert {
                        Self::unindex_unlocked_stable(&mut self.node_id_to_stable, &peer.stable_id);
                        if peer.unsigned_peer_api_only {
                            let (nets, caps) = Self::collect_unlocked_peer_claims(peer);
                            self.unlocked_peers.insert(peer.stable_id.clone());
                            Self::index_unlocked_node_id(
                                &mut self.node_id_to_stable,
                                peer.id,
                                &peer.stable_id,
                            );
                            self.unlocked_allowed_ips
                                .insert(peer.stable_id.clone(), nets);
                            if caps.is_empty() {
                                self.unlocked_caps.remove(&peer.stable_id);
                            } else {
                                self.unlocked_caps.insert(peer.stable_id.clone(), caps);
                            }
                        } else {
                            // A peer that control has since signed is no longer unlocked.
                            self.unlocked_peers.remove(&peer.stable_id);
                            self.unlocked_allowed_ips.remove(&peer.stable_id);
                            self.unlocked_caps.remove(&peer.stable_id);
                        }
                    }
                }
            }
        }
        // Inspect field-level `PeerChange` patches targeting unlocked nodes (`[C-03]`): a patch
        // cannot toggle `UnsignedPeerAPIOnly`, but it can smuggle `cap_map` grants onto an unlocked
        // peer and must keep `LockdownFilter` armed until a signed peer replacement arrives.
        for patch in &state_update.peer_patches {
            if let Some(cap_map) = patch.cap_map.as_ref()
                && !cap_map.is_empty()
                && let Some(stables) = self.node_id_to_stable.get(&patch.id)
            {
                for st in stables {
                    let entry = self.unlocked_caps.entry(st.clone()).or_default();
                    for cap in cap_map.keys() {
                        if !entry.contains(cap) {
                            entry.push(cap.clone());
                        }
                    }
                }
            }
        }
        self.unlocked_peers != before_peers
            || self.unlocked_allowed_ips != before
            || self.unlocked_caps != before_caps
    }

    /// Re-run Go's `unlockedNodesPermitted` and ruleset size bounds over the compiled filter,
    /// CapGrants, and tracked unlocked peers, returning whether the fail-closed verdict changed.
    /// Logged on every transition, in both directions, because "the ACL this node is enforcing is
    /// not the one control sent" is not something an operator should have to infer from dropped
    /// traffic.
    fn reassess_unlocked_nodes(&mut self) -> bool {
        let allowed: Vec<ipnet::IpNet> = self
            .unlocked_allowed_ips
            .values()
            .flatten()
            .copied()
            .collect();
        let caps: Vec<String> = self.unlocked_caps.values().flatten().cloned().collect();
        let permitted = self.pf_state.iter_rulesets().any(|(_, ruleset)| {
            ts_packetfilter::permits_unlocked_nodes_with_caps(ruleset, &allowed, &caps)
        }) || self.cap_grants_state.values().any(|grants| {
            ts_packetfilter::serde_state::cap_grants_permit_unlocked_nodes_with_caps(
                grants, &allowed, &caps,
            )
        });

        let total_rules: usize = self.pf_state.iter_rulesets().map(|(_, r)| r.len()).sum();
        let total_grants: usize = self.cap_grants_state.values().map(Vec::len).sum();
        let total_dsts: usize = self
            .pf_state
            .iter_rulesets()
            .flat_map(|(_, r)| r.iter())
            .map(|rule| rule.dst.len())
            .sum();
        let total_pfxs: usize = self
            .pf_state
            .iter_rulesets()
            .flat_map(|(_, r)| r.iter())
            .map(|rule| {
                rule.src
                    .pfxs
                    .len()
                    .saturating_add(rule.src.caps.len())
                    .saturating_add(rule.protos.len())
                    .saturating_add(rule.dst.iter().map(|d| d.ips.len()).sum())
            })
            .sum();
        let pf_has_base = self
            .pf_state
            .iter_rulesets()
            .any(|(k, _)| k == ts_packetfilter::DEFAULT_RULESET_NAME);
        let grants_has_base = self
            .cap_grants_state
            .contains_key(ts_packetfilter::DEFAULT_RULESET_NAME);
        let exceeded = self.pf_overflow_latched
            || self.grants_overflow_latched
            || self.pf_state.ruleset_len() > MAX_NAMED_RULESETS + usize::from(pf_has_base)
            || self.cap_grants_state.len() > MAX_NAMED_RULESETS + usize::from(grants_has_base)
            || total_rules.saturating_add(total_grants) > MAX_TOTAL_FILTER_RULES
            || total_dsts > MAX_TOTAL_DST_MATCHES
            || total_pfxs > ts_packetfilter::serde_state::MAX_EXPANDED_PF_PREFIXES_TOTAL;

        let prev_blocked = self.unlocked_nodes_permitted || self.filter_limit_exceeded;
        if exceeded != self.filter_limit_exceeded && exceeded {
            tracing::error!(
                pf_rulesets = self.pf_state.ruleset_len(),
                cap_grant_rulesets = self.cap_grants_state.len(),
                total_rules,
                total_grants,
                total_dsts,
                total_pfxs,
                pf_overflow_latched = self.pf_overflow_latched,
                grants_overflow_latched = self.grants_overflow_latched,
                "control packet filter exceeded size limits; locking down"
            );
        }
        self.filter_limit_exceeded = exceeded;
        self.unlocked_nodes_permitted = permitted;
        let next_blocked = self.unlocked_nodes_permitted || self.filter_limit_exceeded;
        if next_blocked == prev_blocked {
            return false;
        }
        if next_blocked {
            tracing::warn!(
                unlocked_peers = self.unlocked_allowed_ips.len(),
                filter_limit_exceeded = self.filter_limit_exceeded,
                "control's packet filter grants network access to an unlocked peer (UnsignedPeerAPIOnly) or exceeded bounds; enforcing LockdownFilter"
            );
        } else {
            tracing::info!("control's packet filter is acceptable again");
        }
        // Go raises `invalidPacketFilterWarnable` on the same transition and clears it once the
        // filter is acceptable again, so the rejection reaches `Status` and not only the log.
        self.invalid_filter_tx.send_replace(next_blocked);
        true
    }
}

impl Message<Arc<ts_control::StateUpdate>> for PacketfilterUpdater {
    type Reply = ();

    async fn handle(
        &mut self,
        state_update: Arc<ts_control::StateUpdate>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        // Track this node's own addresses (for shields-up and exit-node host-LAN isolation)
        // whenever the netmap carries a self node — independent of the packet-filter ruleset,
        // which may update on a different response. Mirror the self-address set the netstack
        // accepts on.
        let mut self_addrs_changed = false;
        if (self.env.block_incoming || !self.env.exit_node_allow_host_lan)
            && let Some(self_node) = state_update.node.as_ref()
        {
            let v4_ok = ts_control::is_valid_self_v4_prefix(self_node.tailnet_address.ipv4);
            let v6_ok = ts_control::is_valid_self_v6_prefix(self_node.tailnet_address.ipv6);
            if v4_ok || v6_ok {
                // Always include IPv6 self addresses and VIPs in `ShieldsUpFilter` /
                // `ExitNodeLanFilter` even when `!enable_ipv6`, preventing inbound IPv6 delivery
                // bypasses (`[M-11]`).
                let mut next_addrs = self_node_addresses(self_node, true);
                for addr in &self.self_addrs {
                    let keep = match addr {
                        std::net::IpAddr::V4(_) => !v4_ok,
                        std::net::IpAddr::V6(_) => !v6_ok,
                    };
                    if keep && !next_addrs.contains(addr) {
                        next_addrs.push(*addr);
                    }
                }
                for pfx in &self_node.addresses {
                    let ip = pfx.addr();
                    let expected_len = if ip.is_ipv4() { 32 } else { 128 };
                    if pfx.prefix_len() == expected_len
                        && !ip.is_unspecified()
                        && !next_addrs.contains(&ip)
                    {
                        next_addrs.push(ip);
                    }
                }
                if next_addrs != self.self_addrs {
                    self.self_addrs = next_addrs;
                    self_addrs_changed =
                        self.env.block_incoming || self.exit_lan_isolation_active();
                }
            }
        }

        // Apply incremental CapGrant updates per ruleset before judging Tailnet-Lock state.
        let sibling_pf_overflow_blocks_grants = state_update.packetfilter_overflow;
        let mut local_grants_overflow = false;
        let mut grants_changed = false;
        if state_update.cap_grants_overflow || sibling_pf_overflow_blocks_grants {
            self.cap_grants_state.clear();
            self.grants_overflow_latched = true;
            if (state_update.cap_grants_overflow && state_update.overflow_had_named_filters)
                || state_update
                    .cap_grants
                    .as_ref()
                    .is_some_and(|(_, m)| !m.is_empty())
            {
                self.had_named_grants = true;
            }
            if state_update.cap_grants_overflow
                || state_update.cap_grants.as_ref().is_some_and(|(b, m)| {
                    b.as_ref().is_some_and(|v| !v.is_empty()) || !m.is_empty()
                })
            {
                self.ever_had_cap_grants = true;
            }
            grants_changed = true;
        } else if let Some((base_grants, named_grants)) = &state_update.cap_grants {
            let is_full_grant_reset =
                ts_packetfilter::serde_state::should_clear_storage(named_grants)
                    || (!self.had_named_grants && base_grants.is_some() && named_grants.is_empty());
            if self.grants_overflow_latched && !is_full_grant_reset {
                // Keep lockdown latched until control sends a full reset (`"*": null`, or a
                // base-only update when no named rulesets were ever present) (`[H-16]`, `[M-05]`).
                if !named_grants.is_empty() {
                    self.had_named_grants = true;
                }
                if base_grants.as_ref().is_some_and(|v| !v.is_empty()) || !named_grants.is_empty() {
                    self.ever_had_cap_grants = true;
                }
                self.cap_grants_state.clear();
                self.grants_overflow_latched = true;
                grants_changed = true;
            } else {
                let clears_grants =
                    ts_packetfilter::serde_state::should_clear_storage(named_grants);
                let mut next_grants = if clears_grants {
                    BTreeMap::new()
                } else {
                    let mut map = self.cap_grants_state.clone();
                    if let Some(grants) = base_grants {
                        if grants.is_empty() {
                            map.remove(ts_packetfilter::DEFAULT_RULESET_NAME);
                        } else {
                            map.insert(
                                ts_packetfilter::DEFAULT_RULESET_NAME.to_owned(),
                                grants.clone(),
                            );
                        }
                    }
                    map
                };
                for (name, opt_grants) in named_grants {
                    if name == ts_packetfilter::CLEAR_MAP_KEY && opt_grants.is_none() {
                        continue;
                    }
                    match opt_grants {
                        None => {
                            next_grants.remove(name);
                        }
                        Some(grants) if grants.is_empty() => {
                            next_grants.remove(name);
                        }
                        Some(grants) => {
                            next_grants.insert(name.clone(), grants.clone());
                        }
                    }
                }
                let grant_count: usize = next_grants.values().map(Vec::len).sum();
                let src_items: usize = next_grants
                    .values()
                    .flatten()
                    .map(|g| {
                        g.src_pfxs
                            .len()
                            .saturating_add(g.src_node_caps.len())
                            .saturating_add(g.dst_pfxs.len())
                            .saturating_add(g.caps.len())
                    })
                    .sum();
                let grant_bytes: usize = next_grants
                    .values()
                    .flatten()
                    .map(ts_packetfilter::serde_state::estimate_cap_grant_bytes)
                    .sum();
                let grants_limit = MAX_NAMED_RULESETS
                    + usize::from(next_grants.contains_key(ts_packetfilter::DEFAULT_RULESET_NAME));
                if next_grants.len() > grants_limit
                    || grant_count > ts_packetfilter::serde_state::MAX_RETAINED_CAP_GRANTS
                    || src_items > ts_packetfilter::serde_state::MAX_CAP_GRANT_SRC_ITEMS_TOTAL
                    || grant_bytes > ts_packetfilter::serde_state::MAX_CAP_GRANT_BYTES_TOTAL
                {
                    self.cap_grants_state.clear();
                    self.grants_overflow_latched = true;
                    local_grants_overflow = true;
                    self.ever_had_cap_grants = true;
                    if !named_grants.is_empty() {
                        self.had_named_grants = true;
                    }
                } else {
                    self.had_named_grants = if clears_grants {
                        named_grants
                            .iter()
                            .any(|(k, v)| k != ts_packetfilter::CLEAR_MAP_KEY && v.is_some())
                    } else {
                        self.had_named_grants || !named_grants.is_empty()
                    };
                    self.cap_grants_state = next_grants;
                    self.grants_overflow_latched = false;
                    self.ever_had_cap_grants = if is_full_grant_reset {
                        !self.cap_grants_state.is_empty()
                    } else {
                        self.ever_had_cap_grants || !self.cap_grants_state.is_empty()
                    };
                }
                grants_changed = true;
            }
        }
        let sibling_overflow_blocks_pf = state_update.cap_grants_overflow || local_grants_overflow;

        // Track the unlocked peers *before* judging the filter: a single response carries both, and
        // a filter compiled against last response's peer set is exactly the gap this check closes.
        let peers_changed = self.track_unlocked_peers(&state_update);

        let ruleset_stats = |rules: &[ts_packetfilter::Rule]| -> (usize, usize, usize) {
            let mut dsts = 0usize;
            let mut pfxs = 0usize;
            for r in rules {
                dsts = dsts.saturating_add(r.dst.len());
                pfxs = pfxs
                    .saturating_add(r.protos.len())
                    .saturating_add(r.src.pfxs.len())
                    .saturating_add(r.src.caps.len())
                    .saturating_add(r.dst.iter().map(|d| d.ips.len()).sum());
            }
            (rules.len(), dsts, pfxs)
        };
        let filter_changed = if state_update.packetfilter_overflow || sibling_overflow_blocks_pf {
            ts_packetfilter::FilterStorage::clear(&mut self.pf_state);
            self.pf_overflow_latched = true;
            if (state_update.packetfilter_overflow && state_update.overflow_had_named_filters)
                || state_update
                    .packetfilter
                    .as_ref()
                    .is_some_and(|(_, m)| !m.is_empty())
            {
                self.had_named_pf = true;
            }
            true
        } else {
            match &state_update.packetfilter {
                Some((pf_ruleset, pf_map)) => {
                    let should_clear_pf =
                        ts_packetfilter::serde_state::should_clear_storage(pf_map);
                    let is_full_pf_reset = should_clear_pf
                        || (!self.had_named_pf && pf_ruleset.is_some() && pf_map.is_empty());
                    if self.pf_overflow_latched && !is_full_pf_reset {
                        if !pf_map.is_empty() {
                            self.had_named_pf = true;
                        }
                        ts_packetfilter::FilterStorage::clear(&mut self.pf_state);
                        self.pf_overflow_latched = true;
                    } else {
                        // Pre-validate projected rulesets, total rules + grants, dst matches, and
                        // expanded prefixes strictly BEFORE mutating `self.pf_state` (`[C-01]`, `[H-03]`).
                        let mut projected: BTreeMap<String, (usize, usize, usize)> =
                            if should_clear_pf {
                                BTreeMap::new()
                            } else {
                                self.pf_state
                                    .iter_rulesets()
                                    .map(|(k, rules)| (k.to_owned(), ruleset_stats(rules)))
                                    .collect()
                            };
                        if !should_clear_pf && let Some(rules) = pf_ruleset {
                            if rules.is_empty() {
                                projected.remove(ts_packetfilter::DEFAULT_RULESET_NAME);
                            } else {
                                projected.insert(
                                    ts_packetfilter::DEFAULT_RULESET_NAME.to_owned(),
                                    ruleset_stats(rules),
                                );
                            }
                        }
                        for (k, v) in pf_map {
                            if k == ts_packetfilter::CLEAR_MAP_KEY && v.is_none() {
                                continue;
                            }
                            match v {
                                None => {
                                    projected.remove(k.as_str());
                                }
                                Some(rules) if rules.is_empty() => {
                                    projected.remove(k.as_str());
                                }
                                Some(rules) => {
                                    projected.insert(k.clone(), ruleset_stats(rules));
                                }
                            }
                        }
                        let proj_rules: usize = projected.values().map(|(r, _, _)| *r).sum();
                        let proj_dsts: usize = projected.values().map(|(_, d, _)| *d).sum();
                        let proj_pfxs: usize = projected.values().map(|(_, _, p)| *p).sum();
                        let total_grants: usize =
                            self.cap_grants_state.values().map(Vec::len).sum();
                        let pf_limit = MAX_NAMED_RULESETS
                            + usize::from(
                                projected.contains_key(ts_packetfilter::DEFAULT_RULESET_NAME),
                            );
                        if projected.len() > pf_limit
                            || proj_rules.saturating_add(total_grants) > MAX_TOTAL_FILTER_RULES
                            || proj_dsts > MAX_TOTAL_DST_MATCHES
                            || proj_pfxs
                                > ts_packetfilter::serde_state::MAX_EXPANDED_PF_PREFIXES_TOTAL
                            || !ts_packetfilter::serde_state::try_apply_update(
                                &mut self.pf_state,
                                pf_ruleset.clone(),
                                pf_map,
                                ts_packetfilter::bart::MAX_BART_BITSET_WORDS,
                            )
                        {
                            ts_packetfilter::FilterStorage::clear(&mut self.pf_state);
                            self.pf_overflow_latched = true;
                            if !pf_map.is_empty() {
                                self.had_named_pf = true;
                            }
                            // Symmetric latching on local PF overflow so grants committed earlier
                            // in the same `StateUpdate` cannot survive a PF-only reset (`[M-09]`).
                            self.cap_grants_state.clear();
                            self.grants_overflow_latched = true;
                            if state_update
                                .cap_grants
                                .as_ref()
                                .is_some_and(|(_, m)| !m.is_empty())
                            {
                                self.had_named_grants = true;
                            }
                            grants_changed = true;
                        } else {
                            self.had_named_pf = if should_clear_pf {
                                pf_map.iter().any(|(k, v)| {
                                    k != ts_packetfilter::CLEAR_MAP_KEY && v.is_some()
                                })
                            } else {
                                self.had_named_pf || !pf_map.is_empty()
                            };
                            self.pf_overflow_latched = false;
                            self.has_received_filter = true;
                            if is_full_pf_reset
                                && state_update.cap_grants.is_none()
                                && !self.ever_had_cap_grants
                            {
                                self.grants_overflow_latched = false;
                            }
                        }
                    }
                    true
                }
                None => false,
            }
        };

        if !filter_changed && !peers_changed && !grants_changed && !self_addrs_changed {
            return;
        }

        // Go re-runs this whenever either side moves, so a netmap that only *adds* an unlocked peer
        // invalidates a filter that was fine when it was compiled.
        let verdict_changed = self.reassess_unlocked_nodes();

        if grants_changed || verdict_changed {
            self.cap_grants_tx.send_replace(self.published_cap_grants());
        }

        if !filter_changed && !verdict_changed && !self_addrs_changed {
            return;
        }

        let filter = self.published_filter();

        // The L7 gate's copy first, and by assignment rather than by publication: the cell can
        // neither drop it nor deliver it out of order, so the peerAPI DoH gate can never be left
        // refusing peers against a filter older than the one the dataplane is enforcing. See
        // [`LiveFilterRx`] for why the bus alone is not enough for this consumer.
        self.live_filter_tx.send_replace(Some(filter.clone()));

        if let Err(e) = self.env.publish(filter).await {
            tracing::error!(error = %e, "publishing packet filter state");
        }
    }
}

impl Message<RefreshAdvertisedRoutes> for PacketfilterUpdater {
    type Reply = ();

    async fn handle(
        &mut self,
        _msg: RefreshAdvertisedRoutes,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        if !self.has_received_filter && !self.unlocked_nodes_permitted && !self.filter_limit_exceeded
        {
            return;
        }
        let filter = self.published_filter();
        self.live_filter_tx.send_replace(Some(filter.clone()));
        if let Err(e) = self.env.publish(filter).await {
            tracing::error!(error = %e, "republishing packet filter after advertised-route change");
        }
    }
}

/// This node's own host addresses for the shields-up deny set: delegates directly to
/// [`crate::netstack_actor::overlay_addresses`] so the shields-up deny set and the netstack's
/// accepted overlay addresses stay byte-for-byte identical.
fn self_node_addresses(self_node: &ts_control::Node, enable_ipv6: bool) -> Vec<std::net::IpAddr> {
    crate::netstack_actor::overlay_addresses(self_node, enable_ipv6)
}

#[cfg(test)]
mod unlocked_node_tests {
    //! Go refuses to install a packet filter that grants network access to a peer control marked
    //! `UnsignedPeerAPIOnly` — `packetFilterPermitsUnlockedNodes` in `ipn/ipnlocal/local.go`,
    //! reached from `nodeBackend.unlockedNodesPermitted`, at
    //! `023255e8a27ec9f6a21d24e3eda21c052ff72af3`. Such a peer carries no tailnet-lock signature,
    //! so the lock covers nothing control says about it; the route clamp closes `AllowedIPs`, and
    //! this closes the other door, where control writes the peer's own address into the ACL
    //! instead.
    //!
    //! These drive the production `PacketfilterUpdater` over real netmaps and read the filter it
    //! publishes, so they fail if the check is removed anywhere along that path.

    use std::sync::Arc;

    use tokio::sync::watch;
    use ts_control::{Node, StableNodeId, TailnetAddress};
    use ts_packetfilter::FilterExt;

    use super::*;
    use crate::actor::{Spawn, mailbox};

    fn forwarder_cfg() -> crate::env::ForwarderConfig {
        crate::env::ForwarderConfig {
            accept_routes: false,
            snat_subnet_routes: true,
            accept_dns: true,
            exit_node: None,
            forward_routes: vec![],
            forward_tcp_ports: vec![],
            forward_udp_ports: vec![],
            forward_all_ports: false,
            forward_exit_egress: false,
            block_incoming: false,
            exit_node_allow_host_lan: false,
            exit_proxy: None,
            exit_node_dns: None,
            peerapi_port: None,
            enable_ipv6: false,
            wireguard_listen_port: None,
            wireguard_port_pinned: false,
            network_monitor: false,
            port_mapper: None,
            persistent_keepalive_interval: None,
        }
    }

    /// Stand up the production updater, returning it with the live-filter cell and the
    /// invalid-packet-filter health cell it writes — the same cell `Runtime::status` reads.
    fn updater_with_health() -> (
        ActorRef<PacketfilterUpdater>,
        LiveFilterRx,
        InvalidPacketFilterRx,
    ) {
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let env =
            crate::env::Env::new(ts_keys::NodeState::generate(), shutdown_rx, forwarder_cfg());
        let (cap_grants_tx, _cap_grants_rx) = watch::channel(Default::default());
        let (filter_tx, filter_rx) = watch::channel(None);
        let (health_tx, health_rx) = watch::channel(false);
        let updater = PacketfilterUpdater::spawn((env, cap_grants_tx, filter_tx, health_tx));
        (updater, filter_rx, health_rx)
    }

    struct Pause {
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    }

    impl Message<Pause> for PacketfilterUpdater {
        type Reply = ();
        async fn handle(&mut self, pause: Pause, _: &mut Context<Self, ()>) {
            pause.entered.notify_one();
            pause.release.notified().await;
        }
    }

    /// Exercise a real incremental security consumer, not just a bus test double.
    #[tokio::test]
    async fn a_filter_delta_revocation_survives_a_saturated_mailbox() {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let (_shutdown, shutdown_rx) = watch::channel(false);
            let env = crate::Env::new(ts_keys::NodeState::generate(), shutdown_rx, forwarder_cfg());
            let (cap_tx, _cap_rx) = watch::channel(Default::default());
            let (filter_tx, mut filter_rx) = watch::channel(None);
            let (health_tx, _health_rx) = watch::channel(false);
            let updater = PacketfilterUpdater::spawn_with_mailbox(
                (env.clone(), cap_tx, filter_tx, health_tx),
                mailbox::bounded(1),
            );
            updater.wait_for_startup_result().await.unwrap();
            let mut grant = Arc::try_unwrap(netmap(None, None)).unwrap();
            grant.packetfilter = Some((
                None,
                [("exit".to_owned(), Some(vec![tcp_rule("100.64.0.0/24")]))].into(),
            ));
            env.publish(Arc::new(grant)).await.unwrap();
            filter_rx.changed().await.unwrap();
            assert!(admits(&filter_rx, "100.64.0.9"));

            let entered = Arc::new(tokio::sync::Notify::new());
            let release = Arc::new(tokio::sync::Notify::new());
            updater
                .tell(Pause {
                    entered: entered.clone(),
                    release: release.clone(),
                })
                .await
                .unwrap();
            entered.notified().await;
            for _ in 0..128 {
                env.publish(netmap(None, None)).await.unwrap();
            }
            let mut revoke = Arc::try_unwrap(netmap(None, None)).unwrap();
            revoke.packetfilter = Some((None, [("exit".to_owned(), None)].into()));
            env.publish(Arc::new(revoke)).await.unwrap();
            while updater.mailbox_sender().capacity() != Some(0) {
                tokio::task::yield_now().await;
            }
            assert!(admits(&filter_rx, "100.64.0.9"));
            release.notify_one();
            filter_rx.changed().await.unwrap();
            assert!(!admits(&filter_rx, "100.64.0.9"));
            updater.kill();
            env.bus.kill();
        })
        .await
        .unwrap();
    }

    /// Go raises `invalidPacketFilterWarnable` when it rejects the filter and clears it when the
    /// filter is acceptable again. Without it a node dropping all inbound traffic tells the
    /// operator nothing outside its logs.
    #[tokio::test]
    async fn a_rejected_filter_raises_the_health_warning_and_recovery_clears_it() {
        let (updater, mut filter_rx, health_rx) = updater_with_health();

        deliver(
            &updater,
            &mut filter_rx,
            netmap(
                Some(ts_control::PeerUpdate::Full(vec![peer(9, false)])),
                Some(vec![tcp_rule("100.64.0.0/24")]),
            ),
        )
        .await;
        assert!(
            health_warnings(*health_rx.borrow()).is_empty(),
            "an accepted filter raises no warning"
        );

        deliver(
            &updater,
            &mut filter_rx,
            netmap(
                Some(ts_control::PeerUpdate::Delta {
                    upsert: vec![peer(9, true)],
                    remove: vec![],
                }),
                None,
            ),
        )
        .await;
        assert_eq!(
            health_warnings(*health_rx.borrow()),
            vec![INVALID_PACKET_FILTER_WARNING.to_string()],
            "rejecting the filter must raise Go's invalid-packet-filter warning"
        );

        deliver(
            &updater,
            &mut filter_rx,
            netmap(
                Some(ts_control::PeerUpdate::Delta {
                    upsert: vec![],
                    remove: vec![9],
                }),
                None,
            ),
        )
        .await;
        assert!(
            health_warnings(*health_rx.borrow()).is_empty(),
            "the warning clears once the filter is acceptable again"
        );
    }

    /// A peer at `100.64.0.<id>`, `unsigned_peer_api_only` as given. `accepted_routes` mirrors what
    /// `From<ts_control_serde::Node>` produces: its own address, since the #365 clamp has already
    /// run by the time a `Node` exists.
    fn peer(id: i64, unsigned: bool) -> Node {
        let v4: ipnet::IpNet = format!("100.64.0.{id}/32").parse().unwrap();
        Node {
            id,
            stable_id: StableNodeId(format!("n{id}")),
            hostname: format!("peer{id}"),
            user_id: 0,
            tailnet: None,
            tags: vec![],
            addresses: vec![v4],
            tailnet_address: TailnetAddress {
                ipv4: v4.to_string().parse().unwrap(),
                ipv6: "fd7a::1/128".parse().unwrap(),
            },
            node_key: [0u8; 32].into(),
            node_key_expiry: None,
            expired: false,
            online: None,
            last_seen: None,
            machine_key: None,
            disco_key: None,
            accepted_routes: vec![v4],
            underlay_addresses: vec![],
            derp_region: None,
            cap: Default::default(),
            cap_map: Default::default(),
            peerapi_port: None,
            peerapi_dns_proxy: false,
            is_wireguard_only: false,
            exit_node_dns_resolvers: vec![],
            peer_relay: false,
            ssh_host_keys: vec![],
            service_vips: Default::default(),
            unsigned_peer_api_only: unsigned,
            unsigned_wire_caps: vec![],
        }
    }

    /// A rule letting `src` reach this node on every TCP port.
    fn tcp_rule(src: &str) -> ts_packetfilter::Rule {
        ts_packetfilter::Rule {
            src: ts_packetfilter::SrcMatch {
                pfxs: vec![src.parse().unwrap()],
                caps: vec![],
            },
            protos: vec![ts_packetfilter::IpProto::TCP],
            dst: vec![ts_packetfilter::DstMatch {
                ports: 0..=u16::MAX,
                ips: vec!["100.64.0.1/32".parse().unwrap()],
            }],
        }
    }

    /// A netmap update carrying whichever of the peer set and the packet filter is given.
    fn netmap(
        peer_update: Option<ts_control::PeerUpdate>,
        rules: Option<Vec<ts_packetfilter::Rule>>,
    ) -> Arc<ts_control::StateUpdate> {
        Arc::new(ts_control::StateUpdate {
            session_handle: None,
            seq: 0,
            keep_alive: false,
            new_map_session: false,
            derp: None,
            node: None,
            peer_update,
            peer_patches: Vec::new(),
            user_profiles: Vec::new(),
            ping: None,
            packetfilter: rules.map(|r| (Some(r), Default::default())),
            cap_grants: None,
            pop_browser_url: None,
            dial_plan: None,
            dns_config: None,
            online_change: Default::default(),
            peer_seen_change: Default::default(),
            control_time: None,
            health: None,
            display_messages: Default::default(),
            packetfilter_overflow: false,
            cap_grants_overflow: false,
            ..Default::default()
        })
    }

    /// Ask the published filter whether `src` may open TCP 22 on this node — the same question the
    /// inbound dataplane asks.
    fn admits(filter_rx: &LiveFilterRx, src: &str) -> bool {
        let filter = filter_rx.borrow().clone().expect("a filter was published");
        filter.0.can_access(
            &ts_packetfilter::PacketInfo {
                src: src.parse().unwrap(),
                dst: "100.64.0.1".parse().unwrap(),
                ip_proto: ts_packetfilter::IpProto::TCP,
                port: 22,
                l4: ts_packetfilter::L4Header::Unknown,
            },
            core::iter::empty(),
        )
    }

    /// Deliver a netmap and wait for the updater to republish. Every netmap in these tests moves
    /// either the filter or the verdict, so each one is followed by exactly one write to the cell.
    async fn deliver(
        updater: &ActorRef<PacketfilterUpdater>,
        filter_rx: &mut LiveFilterRx,
        update: Arc<ts_control::StateUpdate>,
    ) {
        filter_rx.mark_unchanged();
        updater.tell(update).await.expect("netmap delivered");
        tokio::time::timeout(std::time::Duration::from_secs(5), filter_rx.changed())
            .await
            .expect("the updater republished within five seconds")
            .expect("the live-filter cell is still open");
    }

    /// The whole filter goes, not just the unlocked peer's rule. Upstream drops the match list
    /// wholesale on the reasoning that a control server writing this ACL is broken or malicious, so
    /// nothing else it sent in the same filter is trustworthy either.
    #[tokio::test]
    async fn an_acl_granting_an_unlocked_peer_access_is_ignored_wholesale() {
        let (updater, mut filter_rx, health_rx) = updater_with_health();

        deliver(
            &updater,
            &mut filter_rx,
            netmap(
                Some(ts_control::PeerUpdate::Full(vec![
                    peer(9, true),
                    peer(10, false),
                ])),
                Some(vec![tcp_rule("100.64.0.9/32"), tcp_rule("100.64.0.10/32")]),
            ),
        )
        .await;

        assert!(
            !admits(&filter_rx, "100.64.0.9"),
            "an ACL naming a peer outside tailnet lock must not be installed"
        );
        assert!(
            !admits(&filter_rx, "100.64.0.10"),
            "the rest of that filter must go with it, not be kept as a partial ACL"
        );
        // Dropping every inbound packet must not be visible only in the logs: Go raises
        // `invalidPacketFilterWarnable`, which reaches `ipnstate.Status.Health`.
        assert_eq!(
            health_warnings(*health_rx.borrow()),
            vec![INVALID_PACKET_FILTER_WARNING.to_string()],
            "a rejected filter must raise the invalid-packet-filter health warning"
        );
    }

    /// The negative direction, without which the test above would pass against a filter that simply
    /// never installs anything: the identical ACL, with the peer signed, is installed as sent.
    #[tokio::test]
    async fn the_same_acl_is_installed_when_no_peer_is_unlocked() {
        let (updater, mut filter_rx, health_rx) = updater_with_health();

        deliver(
            &updater,
            &mut filter_rx,
            netmap(
                Some(ts_control::PeerUpdate::Full(vec![
                    peer(9, false),
                    peer(10, false),
                ])),
                Some(vec![tcp_rule("100.64.0.9/32"), tcp_rule("100.64.0.10/32")]),
            ),
        )
        .await;

        assert!(admits(&filter_rx, "100.64.0.9"));
        assert!(admits(&filter_rx, "100.64.0.10"));
        assert!(
            health_warnings(*health_rx.borrow()).is_empty(),
            "an accepted filter raises no health warning"
        );
    }

    /// Either side can move first. A filter that was valid when it was compiled becomes invalid the
    /// moment control adds an unlocked peer the ACL already covers — and that netmap carries no
    /// packet filter at all, so a check wired only to the filter update would miss it.
    #[tokio::test]
    async fn an_unlocked_peer_arriving_later_invalidates_the_installed_filter() {
        let (updater, mut filter_rx, health_rx) = updater_with_health();

        deliver(
            &updater,
            &mut filter_rx,
            netmap(
                Some(ts_control::PeerUpdate::Full(vec![peer(9, false)])),
                Some(vec![tcp_rule("100.64.0.0/24")]),
            ),
        )
        .await;
        assert!(
            admits(&filter_rx, "100.64.0.9"),
            "a filter with no unlocked peer in the netmap is installed"
        );
        assert!(!*health_rx.borrow());

        // Peers only: control marks the same peer unsigned, and sends no new ACL.
        deliver(
            &updater,
            &mut filter_rx,
            netmap(
                Some(ts_control::PeerUpdate::Delta {
                    upsert: vec![peer(9, true)],
                    remove: vec![],
                }),
                None,
            ),
        )
        .await;
        assert!(
            !admits(&filter_rx, "100.64.0.9"),
            "an unlocked peer appearing under an existing ACL must invalidate that ACL"
        );
        assert!(
            *health_rx.borrow(),
            "invalidating an installed filter from a peers-only netmap raises the warning too"
        );
    }

    /// And back again: the filter is set aside, not destroyed, so once the unlocked peer leaves the
    /// netmap the ACL control sent is enforced again without control having to resend it.
    #[tokio::test]
    async fn removing_the_unlocked_peer_restores_the_filter() {
        let (updater, mut filter_rx, health_rx) = updater_with_health();

        deliver(
            &updater,
            &mut filter_rx,
            netmap(
                Some(ts_control::PeerUpdate::Full(vec![peer(9, true)])),
                Some(vec![tcp_rule("100.64.0.0/24")]),
            ),
        )
        .await;
        assert!(!admits(&filter_rx, "100.64.0.9"));
        assert!(*health_rx.borrow());

        deliver(
            &updater,
            &mut filter_rx,
            netmap(
                Some(ts_control::PeerUpdate::Delta {
                    upsert: vec![],
                    remove: vec![9],
                }),
                None,
            ),
        )
        .await;
        assert!(
            admits(&filter_rx, "100.64.0.9"),
            "the compiled filter is set aside while an unlocked peer is present, not dropped"
        );
        assert!(
            !*health_rx.borrow(),
            "the warning clears once the filter is acceptable again (Go `SetHealthy`)"
        );
    }

    #[tokio::test]
    async fn incremental_packet_filters_preserve_base_cap_grants_and_lockdown_blocks_non_syn() {
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let env =
            crate::env::Env::new(ts_keys::NodeState::generate(), shutdown_rx, forwarder_cfg());
        let (cap_grants_tx, cap_grants_rx) = watch::channel(Default::default());
        let (filter_tx, mut filter_rx) = watch::channel(None);
        let (health_tx, _health_rx) = watch::channel(false);
        let updater = PacketfilterUpdater::spawn((env, cap_grants_tx, filter_tx, health_tx));

        let grant = ts_packetfilter::serde_state::CapGrant {
            src_pfxs: vec!["100.64.0.10/32".parse().unwrap()],
            src_node_caps: Vec::new(),
            dst_pfxs: vec!["100.64.0.1/32".parse().unwrap()],
            caps: [("example.com/cap".to_owned(), vec!["\"read\"".to_owned()])].into(),
        };
        let init = Arc::new(ts_control::StateUpdate {
            cap_grants: Some((Some(vec![grant]), Default::default())),
            peer_update: Some(ts_control::PeerUpdate::Full(vec![peer(10, false)])),
            packetfilter: Some((Some(vec![tcp_rule("100.64.0.10/32")]), Default::default())),
            ..Default::default()
        });
        deliver(&updater, &mut filter_rx, init).await;
        assert_eq!(cap_grants_rx.borrow().len(), 1);

        // Incremental named ruleset delta must NOT clobber base CapGrants!
        let mut delta_map = BTreeMap::new();
        delta_map.insert("extra".to_owned(), Some(vec![tcp_rule("100.64.0.11/32")]));
        let mut delta_grants = BTreeMap::new();
        delta_grants.insert("extra".to_owned(), Some(Vec::new()));
        let delta = Arc::new(ts_control::StateUpdate {
            packetfilter: Some((None, delta_map)),
            cap_grants: Some((None, delta_grants)),
            ..Default::default()
        });
        deliver(&updater, &mut filter_rx, delta).await;
        assert_eq!(
            cap_grants_rx.borrow().len(),
            1,
            "base CapGrant must survive incremental PacketFilters update"
        );

        // Introducing unlocked peer covered by ACL activates LockdownFilter and clears CapGrants.
        let unlocked = Arc::new(ts_control::StateUpdate {
            peer_update: Some(ts_control::PeerUpdate::Delta {
                upsert: vec![peer(9, true)],
                remove: vec![],
            }),
            packetfilter: Some((Some(vec![tcp_rule("100.64.0.9/32")]), Default::default())),
            ..Default::default()
        });
        deliver(&updater, &mut filter_rx, unlocked).await;
        assert!(filter_rx.borrow().as_ref().unwrap().0.is_lockdown());
        assert!(cap_grants_rx.borrow().is_empty());
    }

    #[tokio::test]
    async fn cap_grants_overflow_trips_and_recovers_lockdown_and_clear_ignores_base() {
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let env =
            crate::env::Env::new(ts_keys::NodeState::generate(), shutdown_rx, forwarder_cfg());
        let (cap_grants_tx, cap_grants_rx) = watch::channel(Default::default());
        let (filter_tx, mut filter_rx) = watch::channel(None);
        let (health_tx, health_rx) = watch::channel(false);
        let updater = PacketfilterUpdater::spawn((env, cap_grants_tx, filter_tx, health_tx));

        let grant = ts_packetfilter::serde_state::CapGrant {
            src_pfxs: vec!["100.64.0.10/32".parse().unwrap()],
            src_node_caps: Vec::new(),
            dst_pfxs: vec!["100.64.0.1/32".parse().unwrap()],
            caps: [("example.com/cap".to_owned(), vec!["\"read\"".to_owned()])].into(),
        };

        // Combined `"*": null` clear + deprecated `base` in one update: matches `ts_packetfilter::apply_update`
        // (clear wipes state and does not retain `base`).
        let mut clear_map = BTreeMap::new();
        clear_map.insert(ts_packetfilter::CLEAR_MAP_KEY.to_owned(), None);
        let mut clear_pf_map = BTreeMap::new();
        clear_pf_map.insert(ts_packetfilter::CLEAR_MAP_KEY.to_owned(), None);
        let clear_with_base = Arc::new(ts_control::StateUpdate {
            packetfilter: Some((Some(vec![tcp_rule("100.64.0.10/32")]), clear_pf_map)),
            cap_grants: Some((Some(vec![grant.clone()]), clear_map)),
            ..Default::default()
        });
        deliver(&updater, &mut filter_rx, clear_with_base).await;
        assert!(cap_grants_rx.borrow().is_empty());
        assert!(!admits(&filter_rx, "100.64.0.10"));

        // Install a working packet filter so recovery below is observable.
        deliver(
            &updater,
            &mut filter_rx,
            netmap(None, Some(vec![tcp_rule("100.64.0.10/32")])),
        )
        .await;
        assert!(admits(&filter_rx, "100.64.0.10"));
        assert!(!*health_rx.borrow());

        // CapGrants-only overflow (> MAX_NAMED_RULESETS = 256) must fail closed via LockdownFilter.
        let mut overflow_grants = BTreeMap::new();
        for i in 0..=MAX_NAMED_RULESETS {
            overflow_grants.insert(format!("r-{i:03}"), Some(vec![grant.clone()]));
        }
        filter_rx.mark_unchanged();
        updater
            .tell(Arc::new(ts_control::StateUpdate {
                cap_grants: Some((None, overflow_grants)),
                ..Default::default()
            }))
            .await
            .unwrap();
        filter_rx.changed().await.unwrap();
        assert!(filter_rx.borrow().as_ref().unwrap().0.is_lockdown());
        assert!(cap_grants_rx.borrow().is_empty());
        assert!(*health_rx.borrow());

        // Partial removal (`"r-000": null`) without `"*": null` keeps the named-overflow latch (`[H-07]`).
        let mut shrink_grants = BTreeMap::new();
        shrink_grants.insert("r-000".to_owned(), None);
        filter_rx.mark_unchanged();
        updater
            .tell(Arc::new(ts_control::StateUpdate {
                cap_grants: Some((None, shrink_grants)),
                ..Default::default()
            }))
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(100), filter_rx.changed())
                .await
                .is_err(),
            "partial named removal must not clear named overflow latch"
        );
        assert!(filter_rx.borrow().as_ref().unwrap().0.is_lockdown());
        assert!(*health_rx.borrow());

        // Full `"*": null` reset with MAX_NAMED_RULESETS (+ symmetric base packetfilter) restores
        // normal filtering and cap grants (`[M-09]`).
        let mut reset_grants = BTreeMap::new();
        reset_grants.insert(ts_packetfilter::CLEAR_MAP_KEY.to_owned(), None);
        for i in 1..=MAX_NAMED_RULESETS {
            reset_grants.insert(format!("r-{i:03}"), Some(vec![grant.clone()]));
        }
        filter_rx.mark_unchanged();
        updater
            .tell(Arc::new(ts_control::StateUpdate {
                packetfilter: Some((Some(vec![tcp_rule("100.64.0.10/32")]), Default::default())),
                cap_grants: Some((None, reset_grants)),
                ..Default::default()
            }))
            .await
            .unwrap();
        filter_rx.changed().await.unwrap();
        assert!(!filter_rx.borrow().as_ref().unwrap().0.is_lockdown());
        assert!(!*health_rx.borrow());
        assert_eq!(cap_grants_rx.borrow().len(), MAX_NAMED_RULESETS);
    }

    #[tokio::test]
    async fn h11_shields_up_republishes_when_self_addrs_change_without_packetfilter_delta() {
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut cfg = forwarder_cfg();
        cfg.block_incoming = true;
        let env = crate::env::Env::new(ts_keys::NodeState::generate(), shutdown_rx, cfg);
        let (cap_grants_tx, _cap_grants_rx) = watch::channel(Default::default());
        let (filter_tx, mut filter_rx) = watch::channel(None);
        let (health_tx, _health_rx) = watch::channel(false);
        let updater = PacketfilterUpdater::spawn((env, cap_grants_tx, filter_tx, health_tx));

        // Initial StateUpdate assigns self IP `100.64.0.1` + permissive rule for `100.64.0.0/10`.
        let mut self_n = peer(1, false);
        self_n.addresses = vec!["100.64.0.1/32".parse().unwrap()];
        deliver(
            &updater,
            &mut filter_rx,
            Arc::new(ts_control::StateUpdate {
                node: Some(self_n.clone()),
                packetfilter: Some((Some(vec![tcp_rule("100.64.0.0/10")]), Default::default())),
                ..Default::default()
            }),
        )
        .await;

        let check_syn_to = |rx: &LiveFilterRx, dst_ip: &str| {
            let f = rx.borrow().clone().unwrap();
            let info = ts_packetfilter::PacketInfo {
                src: "100.64.0.99".parse().unwrap(),
                dst: dst_ip.parse().unwrap(),
                ip_proto: ts_packetfilter::IpProto::TCP,
                port: 80,
                l4: ts_packetfilter::L4Header::Tcp { flags: 0x02 },
            };
            f.0.can_access(&info, std::iter::empty::<&str>())
        };
        assert!(!check_syn_to(&filter_rx, "100.64.0.1"));

        // Node-only StateUpdate (`packetfilter: None`) rotates self IP to `100.64.0.55`:
        // `ShieldsUpFilter` MUST be recompiled and republished immediately!
        self_n.tailnet_address.ipv4 = "100.64.0.55/32".parse().unwrap();
        self_n.addresses = vec!["100.64.0.55/32".parse().unwrap()];
        deliver(
            &updater,
            &mut filter_rx,
            Arc::new(ts_control::StateUpdate {
                node: Some(self_n),
                packetfilter: None,
                ..Default::default()
            }),
        )
        .await;
        assert!(
            !check_syn_to(&filter_rx, "100.64.0.55"),
            "shields-up must block inbound SYNs to updated self IP even without packetfilter delta"
        );
    }

    #[tokio::test]
    async fn h03_overflow_lockdown_stays_latched_across_peer_only_updates() {
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let env =
            crate::env::Env::new(ts_keys::NodeState::generate(), shutdown_rx, forwarder_cfg());
        let (cap_grants_tx, _cap_grants_rx) = watch::channel(Default::default());
        let (filter_tx, mut filter_rx) = watch::channel(None);
        let (health_tx, health_rx) = watch::channel(false);
        let updater = PacketfilterUpdater::spawn((env, cap_grants_tx, filter_tx, health_tx));

        deliver(
            &updater,
            &mut filter_rx,
            netmap(
                Some(ts_control::PeerUpdate::Full(vec![peer(10, false)])),
                Some(vec![tcp_rule("100.64.0.10/32")]),
            ),
        )
        .await;
        assert!(admits(&filter_rx, "100.64.0.10"));

        // Trigger overflow lockdown via `cap_grants_overflow: true`.
        filter_rx.mark_unchanged();
        updater
            .tell(Arc::new(ts_control::StateUpdate {
                cap_grants_overflow: true,
                ..Default::default()
            }))
            .await
            .unwrap();
        filter_rx.changed().await.unwrap();
        assert!(filter_rx.borrow().as_ref().unwrap().0.is_lockdown());
        assert!(*health_rx.borrow());

        // Subsequent peer-only update must NOT clear lockdown latch or republish an open filter.
        filter_rx.mark_unchanged();
        updater
            .tell(netmap(
                Some(ts_control::PeerUpdate::Delta {
                    upsert: vec![peer(11, false)],
                    remove: vec![],
                }),
                None,
            ))
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(150), filter_rx.changed())
                .await
                .is_err(),
            "peer-only update must not replace latched LockdownFilter"
        );
        assert!(
            filter_rx.borrow().as_ref().unwrap().0.is_lockdown(),
            "overflow lockdown must stay latched across non-filter StateUpdates"
        );
        assert!(*health_rx.borrow());

        // Base-only empty update without `"*": null` keeps the overflow latch (`[H-07]`).
        filter_rx.mark_unchanged();
        updater
            .tell(Arc::new(ts_control::StateUpdate {
                cap_grants: Some((Some(Vec::new()), Default::default())),
                ..Default::default()
            }))
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(100), filter_rx.changed())
                .await
                .is_err(),
            "base-only update must not lift cap_grants_overflow latch"
        );
        assert!(filter_rx.borrow().as_ref().unwrap().0.is_lockdown());
        assert!(*health_rx.borrow());

        // A `cap_grants`-only `"*": null` reset leaves the sibling `pf_overflow_latched` latched
        // (`[M-09]`) until `packetfilter` is also reset.
        let mut clear_map = BTreeMap::new();
        clear_map.insert(ts_packetfilter::CLEAR_MAP_KEY.to_owned(), None);
        filter_rx.mark_unchanged();
        updater
            .tell(Arc::new(ts_control::StateUpdate {
                cap_grants: Some((Some(Vec::new()), clear_map.clone())),
                ..Default::default()
            }))
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(100), filter_rx.changed())
                .await
                .is_err(),
            "cap_grants-only reset must keep sibling pf_overflow_latched locked down"
        );
        assert!(filter_rx.borrow().as_ref().unwrap().0.is_lockdown());
        assert!(*health_rx.borrow());

        // Symmetric `packetfilter` full base reset lifts the remaining latch.
        filter_rx.mark_unchanged();
        updater
            .tell(Arc::new(ts_control::StateUpdate {
                packetfilter: Some((Some(vec![tcp_rule("100.64.0.10/32")]), Default::default())),
                cap_grants: Some((Some(Vec::new()), clear_map)),
                ..Default::default()
            }))
            .await
            .unwrap();
        filter_rx.changed().await.unwrap();
        assert!(!filter_rx.borrow().as_ref().unwrap().0.is_lockdown());
        assert!(!*health_rx.borrow());
    }

    #[tokio::test]
    async fn h07_m11_named_overflow_latch_sibling_pf_overflow_and_shieldsup_v6() {
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut cfg = forwarder_cfg();
        cfg.block_incoming = true;
        cfg.enable_ipv6 = false;
        let env = crate::env::Env::new(ts_keys::NodeState::generate(), shutdown_rx, cfg);
        let (cap_grants_tx, cap_grants_rx) = watch::channel(Default::default());
        let (filter_tx, mut filter_rx) = watch::channel(None);
        let (health_tx, health_rx) = watch::channel(false);
        let updater = PacketfilterUpdater::spawn((env, cap_grants_tx, filter_tx, health_tx));

        let grant = ts_packetfilter::serde_state::CapGrant {
            src_pfxs: vec!["100.64.0.10/32".parse().unwrap()],
            src_node_caps: Vec::new(),
            dst_pfxs: vec!["100.64.0.1/32".parse().unwrap()],
            caps: [("example.com/cap".to_owned(), vec!["\"read\"".to_owned()])].into(),
        };

        // Seed self node with IPv6 address + valid packetfilter + cap_grants.
        let mut self_node = peer(1, false);
        self_node.addresses = vec![
            "100.64.0.1/32".parse().unwrap(),
            "fd7a:115c:a1e0::1/128".parse().unwrap(),
        ];
        self_node.tailnet_address.ipv4 = "100.64.0.1/32".parse().unwrap();
        self_node.tailnet_address.ipv6 = "fd7a:115c:a1e0::1/128".parse().unwrap();
        deliver(
            &updater,
            &mut filter_rx,
            Arc::new(ts_control::StateUpdate {
                node: Some(self_node),
                peer_update: Some(ts_control::PeerUpdate::Full(vec![peer(10, false)])),
                packetfilter: Some((Some(vec![tcp_rule("100.64.0.10/32")]), Default::default())),
                cap_grants: Some((Some(vec![grant]), Default::default())),
                ..Default::default()
            }),
        )
        .await;
        // ShieldsUp must block IPv6 self-address even when `!enable_ipv6` (`[M-11]`).
        let v6_info = ts_packetfilter::PacketInfo {
            src: "fd7a:115c:a1e0::10".parse().unwrap(),
            dst: "fd7a:115c:a1e0::1".parse().unwrap(),
            ip_proto: ts_packetfilter::IpProto::TCP,
            port: 443,
            l4: ts_packetfilter::L4Header::Tcp { flags: 0x02 },
        };
        assert!(
            !filter_rx
                .borrow()
                .as_ref()
                .unwrap()
                .0
                .can_access(&v6_info, std::iter::empty::<&str>()),
            "ShieldsUp must block IPv6 self-address even when !enable_ipv6"
        );

        // Trigger named packetfilter overflow without `"*": null`; sibling cap_grants must clear & lock down.
        filter_rx.mark_unchanged();
        updater
            .tell(Arc::new(ts_control::StateUpdate {
                packetfilter_overflow: true,
                overflow_had_named_filters: true,
                packetfilter: Some((None, Default::default())),
                ..Default::default()
            }))
            .await
            .unwrap();
        filter_rx.changed().await.unwrap();
        assert!(filter_rx.borrow().as_ref().unwrap().0.is_lockdown());
        assert!(*health_rx.borrow());
        assert!(cap_grants_rx.borrow().is_empty());

        // A clean non-`"*": null` delta (empty map) may republish, but MUST stay in LockdownFilter.
        filter_rx.mark_unchanged();
        updater
            .tell(Arc::new(ts_control::StateUpdate {
                packetfilter: Some((Some(vec![tcp_rule("100.64.0.10/32")]), Default::default())),
                ..Default::default()
            }))
            .await
            .unwrap();
        filter_rx.changed().await.unwrap();
        assert!(filter_rx.borrow().as_ref().unwrap().0.is_lockdown());
        assert!(*health_rx.borrow());

        // Explicit `"*": null` reset lifts the overflow latch.
        filter_rx.mark_unchanged();
        let mut reset_named = BTreeMap::new();
        reset_named.insert(ts_packetfilter::CLEAR_MAP_KEY.to_owned(), None);
        updater
            .tell(Arc::new(ts_control::StateUpdate {
                packetfilter: Some((Some(vec![tcp_rule("100.64.0.10/32")]), reset_named)),
                cap_grants: Some((Some(Vec::new()), Default::default())),
                ..Default::default()
            }))
            .await
            .unwrap();
        filter_rx.changed().await.unwrap();
        assert!(!filter_rx.borrow().as_ref().unwrap().0.is_lockdown());
        assert!(!*health_rx.borrow());
    }

    #[tokio::test]
    async fn h12_base_only_overflow_recovers_on_clean_base_update_without_clear_key() {
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let env =
            crate::env::Env::new(ts_keys::NodeState::generate(), shutdown_rx, forwarder_cfg());
        let (cap_grants_tx, _cap_grants_rx) = watch::channel(Default::default());
        let (filter_tx, mut filter_rx) = watch::channel(None);
        let (health_tx, health_rx) = watch::channel(false);
        let updater = PacketfilterUpdater::spawn((env, cap_grants_tx, filter_tx, health_tx));
        let mut self_node = peer(1, false);
        self_node.addresses = vec!["100.64.0.1/32".parse().unwrap()];
        self_node.tailnet_address.ipv4 = "100.64.0.1/32".parse().unwrap();
        deliver(
            &updater,
            &mut filter_rx,
            Arc::new(ts_control::StateUpdate {
                node: Some(self_node),
                peer_update: Some(ts_control::PeerUpdate::Full(vec![peer(10, false)])),
                packetfilter: Some((Some(vec![tcp_rule("100.64.0.10/32")]), Default::default())),
                ..Default::default()
            }),
        )
        .await;
        assert!(!filter_rx.borrow().as_ref().unwrap().0.is_lockdown());

        // Base-only overflow (`overflow_had_named_filters: false`) locks down.
        filter_rx.mark_unchanged();
        updater
            .tell(Arc::new(ts_control::StateUpdate {
                packetfilter_overflow: true,
                overflow_had_named_filters: false,
                packetfilter: Some((None, Default::default())),
                ..Default::default()
            }))
            .await
            .unwrap();
        filter_rx.changed().await.unwrap();
        assert!(filter_rx.borrow().as_ref().unwrap().0.is_lockdown());
        assert!(*health_rx.borrow());

        // Clean base-only replacement lifts lockdown when no named rulesets were involved.
        filter_rx.mark_unchanged();
        updater
            .tell(Arc::new(ts_control::StateUpdate {
                packetfilter: Some((Some(vec![tcp_rule("100.64.0.10/32")]), Default::default())),
                ..Default::default()
            }))
            .await
            .unwrap();
        filter_rx.changed().await.unwrap();
        assert!(!filter_rx.borrow().as_ref().unwrap().0.is_lockdown());
        assert!(!*health_rx.borrow());
    }

    #[tokio::test]
    async fn m05_latched_overflow_drop_records_named_pf_and_grants() {
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let env =
            crate::env::Env::new(ts_keys::NodeState::generate(), shutdown_rx, forwarder_cfg());
        let (cap_grants_tx, _cap_grants_rx) = watch::channel(Default::default());
        let (filter_tx, mut filter_rx) = watch::channel(None);
        let (health_tx, _health_rx) = watch::channel(false);
        let updater = PacketfilterUpdater::spawn((env, cap_grants_tx, filter_tx, health_tx));
        let mut self_node = peer(1, false);
        self_node.addresses = vec!["100.64.0.1/32".parse().unwrap()];
        self_node.tailnet_address.ipv4 = "100.64.0.1/32".parse().unwrap();

        // Trigger base-only overflow lockdown (neither named pf nor named grants seen yet).
        filter_rx.mark_unchanged();
        updater
            .tell(Arc::new(ts_control::StateUpdate {
                node: Some(self_node),
                peer_update: Some(ts_control::PeerUpdate::Full(vec![peer(10, false)])),
                packetfilter_overflow: true,
                overflow_had_named_filters: false,
                packetfilter: Some((None, Default::default())),
                ..Default::default()
            }))
            .await
            .unwrap();
        filter_rx.changed().await.unwrap();
        assert!(filter_rx.borrow().as_ref().unwrap().0.is_lockdown());

        // While latched, deliver a named packetfilter ruleset (dropped by latch); it must set
        // `had_named_pf = true` so a subsequent base-only update cannot clear lockdown.
        let mut named = BTreeMap::new();
        named.insert(
            "ruleset-a".to_owned(),
            Some(vec![tcp_rule("100.64.0.10/32")]),
        );
        updater
            .tell(Arc::new(ts_control::StateUpdate {
                packetfilter: Some((None, named)),
                ..Default::default()
            }))
            .await
            .unwrap();
        updater
            .tell(Arc::new(ts_control::StateUpdate {
                packetfilter: Some((Some(vec![tcp_rule("100.64.0.10/32")]), Default::default())),
                ..Default::default()
            }))
            .await
            .unwrap();
        // Sync by querying an unrelated message or checking latest watch value after mailbox drain.
        let mut clear_map = BTreeMap::new();
        clear_map.insert(ts_packetfilter::CLEAR_MAP_KEY.to_owned(), None);
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        assert!(
            filter_rx.borrow().as_ref().unwrap().0.is_lockdown(),
            "base-only update after dropped named ruleset must keep lockdown latched"
        );
        // Full `"*": null` reset clears lockdown.
        filter_rx.mark_unchanged();
        updater
            .tell(Arc::new(ts_control::StateUpdate {
                packetfilter: Some((Some(vec![tcp_rule("100.64.0.10/32")]), clear_map)),
                ..Default::default()
            }))
            .await
            .unwrap();
        filter_rx.changed().await.unwrap();
        assert!(!filter_rx.borrow().as_ref().unwrap().0.is_lockdown());
    }

    #[tokio::test]
    async fn exit_node_wraps_with_lan_isolation_and_ignores_default_routes_in_exempt_prefixes() {
        let mut cfg = forwarder_cfg();
        cfg.forward_routes = vec![
            "0.0.0.0/0".parse().unwrap(),
            "::/0".parse().unwrap(),
            "192.168.10.0/24".parse().unwrap(),
        ];
        cfg.exit_node_allow_host_lan = false;
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let env = crate::env::Env::new(ts_keys::NodeState::generate(), shutdown_rx, cfg);
        let (cap_tx, _cap_rx) = watch::channel(Default::default());
        let (filter_tx, mut filter_rx) = watch::channel(None);
        let (health_tx, _health_rx) = watch::channel(false);
        let updater = PacketfilterUpdater::spawn((env, cap_tx, filter_tx, health_tx));

        // Allow-all ACL rule from 100.64.0.9 to anywhere.
        let allow_all_rule = ts_packetfilter::Rule {
            src: ts_packetfilter::SrcMatch {
                pfxs: vec!["100.64.0.0/10".parse().unwrap()],
                caps: vec![],
            },
            dst: vec![ts_packetfilter::DstMatch {
                ips: vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()],
                ports: 0..=65535,
            }],
            protos: vec![ts_packetfilter::IpProto::TCP],
        };
        let mut self_node = peer(1, false);
        self_node.tailnet_address = TailnetAddress {
            ipv4: "100.64.0.1/32".parse().unwrap(),
            ipv6: "fd7a:115c:a1e0::1/128".parse().unwrap(),
        };
        updater
            .tell(Arc::new(ts_control::StateUpdate {
                node: Some(self_node),
                packetfilter: Some((Some(vec![allow_all_rule]), Default::default())),
                ..Default::default()
            }))
            .await
            .unwrap();
        filter_rx.changed().await.unwrap();
        let pf = filter_rx.borrow().as_ref().unwrap().clone();

        let pkt = |dst: &str| ts_packetfilter::PacketInfo {
            src: "100.64.0.9".parse().unwrap(),
            dst: dst.parse().unwrap(),
            ip_proto: ts_packetfilter::IpProto::TCP,
            port: 443,
            l4: ts_packetfilter::L4Header::Unknown,
        };

        // Unadvertised RFC1918 & metadata & IPv4-mapped IPv6 are blocked even though 0.0.0.0/0 is
        // advertised and the ACL allows 0.0.0.0/0.
        assert!(!pf.0.can_access(&pkt("192.168.1.1"), []));
        assert!(!pf.0.can_access(&pkt("10.0.0.5"), []));
        assert!(!pf.0.can_access(&pkt("169.254.169.254"), []));
        assert!(!pf.0.can_access(&pkt("::ffff:192.168.1.10"), []));

        // Public internet, self address, and explicitly advertised non-default subnet pass.
        assert!(pf.0.can_access(&pkt("1.1.1.1"), []));
        assert!(pf.0.can_access(&pkt("100.64.0.1"), []));
        assert!(pf.0.can_access(&pkt("192.168.10.50"), []));
    }

    #[tokio::test]
    async fn exit_node_allow_host_lan_true_bypasses_lan_isolation() {
        let mut cfg = forwarder_cfg();
        cfg.forward_routes = vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()];
        cfg.exit_node_allow_host_lan = true;
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let env = crate::env::Env::new(ts_keys::NodeState::generate(), shutdown_rx, cfg);
        let (cap_tx, _cap_rx) = watch::channel(Default::default());
        let (filter_tx, mut filter_rx) = watch::channel(None);
        let (health_tx, _health_rx) = watch::channel(false);
        let updater = PacketfilterUpdater::spawn((env, cap_tx, filter_tx, health_tx));

        let allow_all_rule = ts_packetfilter::Rule {
            src: ts_packetfilter::SrcMatch {
                pfxs: vec!["100.64.0.0/10".parse().unwrap()],
                caps: vec![],
            },
            dst: vec![ts_packetfilter::DstMatch {
                ips: vec!["0.0.0.0/0".parse().unwrap()],
                ports: 0..=65535,
            }],
            protos: vec![ts_packetfilter::IpProto::TCP],
        };
        updater
            .tell(Arc::new(ts_control::StateUpdate {
                packetfilter: Some((Some(vec![allow_all_rule]), Default::default())),
                ..Default::default()
            }))
            .await
            .unwrap();
        filter_rx.changed().await.unwrap();
        let pf = filter_rx.borrow().as_ref().unwrap().clone();

        let pkt = ts_packetfilter::PacketInfo {
            src: "100.64.0.9".parse().unwrap(),
            dst: "192.168.1.1".parse().unwrap(),
            ip_proto: ts_packetfilter::IpProto::TCP,
            port: 443,
            l4: ts_packetfilter::L4Header::Unknown,
        };
        assert!(pf.0.can_access(&pkt, []));
    }
}
