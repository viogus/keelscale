//! Route reconciliation: turns peer/control state into the overlay+underlay route tables.
//!
//! [`RouteUpdater`] resolves the exit-node selector against the live peer set, builds the outbound
//! cryptokey-routing table and the DERP/direct underlay map, splits inbound self-routes between the
//! application and forwarder netstacks, and republishes on every peer/control update plus a periodic
//! recompute that upgrades/downgrades peers as direct paths come and go.
//!
//! Fail-closed: a peer is routed direct only while it holds a live confirmed path (else DERP), and
//! a stale/typo'd exit-node selector grants no `/0` (internet-bound traffic is dropped, not leaked).

use core::time::Duration;
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use tokio::sync::watch;
use ts_bart::RoutingTable;
use ts_router::overlay::{
    inbound::RouteAction as InboundRouteAction, outbound::RouteAction as OutboundRouteAction,
};
use ts_transport::{OverlayTransportId, PeerId, UnderlayTransportId};

use crate::{
    Error,
    actor::{Actor, ActorRef, Context, Message},
    direct::{self, DirectManager},
    env::Env,
    multiderp,
    multiderp::Multiderp,
    peer_tracker::PeerState,
};

/// How often to recompute routes to re-evaluate direct-path availability.
///
/// Direct paths are confirmed/expired asynchronously by the disco machinery, so we poll on
/// this interval to upgrade peers onto a freshly-confirmed direct path and (critically)
/// downgrade them back to DERP the moment a path's trust lapses. Matched to the disco pinger
/// interval; `TRUST_DURATION` (6.5s) is the actual bound on staleness.
const RECOMPUTE_INTERVAL: Duration = Duration::from_secs(2);

pub struct RouteUpdater {
    multiderp: ActorRef<Multiderp>,
    direct: ActorRef<DirectManager>,
    /// The direct underlay transport id, fetched once at startup. It is fixed for the life of the
    /// `DirectManager`, so caching it avoids a second `ask` (and its TOCTOU) on every recompute.
    /// `None` only if the direct manager was unreachable at startup — in which case we never route
    /// direct (fail-closed to DERP).
    direct_tid: Option<UnderlayTransportId>,
    /// Live handle to `MagicSock` for consulting per-peer rotated TCP-TLS `:443` DERP regions.
    direct_sock: Option<Arc<ts_magicsock::MagicSock>>,
    default_overlay_transport: OverlayTransportId,
    /// The forwarder netstack's overlay transport. Inbound packets for advertised subnet routes /
    /// the exit-node default route are delivered here (the any-IP forwarder netstack), while the
    /// node's own tailnet addresses go to [`default_overlay_transport`](Self::default_overlay_transport)
    /// (the application netstack). The split is by [`Node::is_subnet_route`](ts_control::Node::is_subnet_route),
    /// not prefix-equality, so it doesn't depend on control echoing advertised prefixes verbatim.
    forwarder_overlay_transport: OverlayTransportId,
    is_tun_mode: bool,
    env: Env,
    /// The most recent peer state, cached so periodic recomputes can re-evaluate direct paths
    /// without waiting for a new control update.
    last_peer_state: Option<Arc<PeerState>>,
    /// The most recent self node snapshot from control, cached so runtime `--advertise-routes` /
    /// `--advertise-exit-node` changes can immediately re-split inbound routes.
    last_self_node: Option<Arc<ts_control::Node>>,
    /// The underlay map we last published, so a periodic recompute that produces no change can
    /// skip republishing.
    last_underlay: HashMap<PeerId, UnderlayTransportId>,
    last_fallback_underlay: HashMap<PeerId, UnderlayTransportId>,
    /// Sorted outbound overlay route entries last published (`[M-07]`), so periodic recomputes
    /// republish if overlay routes changed even when `underlay_out` stayed identical.
    last_overlay_routes: Vec<(ipnet::IpNet, Option<PeerId>)>,
    /// The stable id of the exit node we last published via [`ActiveExitNode`], so an unchanged
    /// recompute doesn't republish it. `None` means we last published "no exit node".
    last_exit_node_id: Option<ts_control::StableNodeId>,
    /// Last published peerAPI DoH socket address of the active exit node (`[M-16]`), so an in-place
    /// `peerapi_port` / `peerapi_dns_proxy` / IPv4 change on the same `StableNodeId` triggers an
    /// immediate `ActiveExitNode` republication.
    last_exit_doh: Option<core::net::SocketAddr>,
    /// Live cell mirroring the *active* (resolved + fail-closed) exit node's stable id for
    /// [`Runtime::status`](crate::Runtime::status). The route updater is the single authoritative
    /// resolver of [`Env::exit_node`](crate::env::Env::exit_node) against the live peer set, so it is
    /// the only correct source of "which exit node is engaged right now"; `Status` reads this rather
    /// than re-resolving (which would miss the `/0`-advertised fail-closed gate). `None` whenever no
    /// exit node is configured, the selector matches no peer, or the matched peer advertises no
    /// default route.
    active_exit_tx: watch::Sender<Option<ts_control::StableNodeId>>,
    /// Publishes the live quality/cost-picked `ExitNodeSelector::Auto` target into `Env` before
    /// `ActiveExitNode` / `PeerRouteUpdate` are broadcast so `SourceFilterUpdater` and `TunActor`
    /// resolve the exact same peer.
    auto_exit_tx: watch::Sender<Option<ts_control::StableNodeId>>,
    /// Smoothed home DERP region from `ControlRunner`, used for DERP-fallback exit tiebreaking.
    home_region_rx: watch::Receiver<Option<ts_derp::RegionId>>,
    /// Live multi-exit split-routing runtime cell, synced with peer liveness and UDP RTTs on every
    /// route recompute.
    split_route_rx: watch::Receiver<Option<Arc<ts_split_route::SplitRouteRuntime>>>,
    /// Peer names last pushed into `split_route_rx`, used to remove stale peers cleanly.
    synced_split_peers: HashSet<String>,
    /// Periodic / event-driven route-recompute background loop; aborted on [`Drop`].
    recompute_task: tokio::task::JoinHandle<()>,
}

impl Drop for RouteUpdater {
    fn drop(&mut self) {
        self.recompute_task.abort();
    }
}

/// Self-message asking the route updater to recompute routes from cached state.
#[derive(Clone)]
struct RecomputeRoutes;

/// Ask the route updater to re-split inbound self-routes using updated `Env::advertised_routes`.
#[derive(Clone)]
pub(crate) struct RefreshAdvertisedRoutes;

impl Actor for RouteUpdater {
    type Args = (
        ActorRef<Multiderp>,
        ActorRef<DirectManager>,
        Env,
        OverlayTransportId,
        OverlayTransportId,
        watch::Sender<Option<ts_control::StableNodeId>>,
        watch::Sender<Option<ts_control::StableNodeId>>,
        watch::Receiver<Option<ts_derp::RegionId>>,
        watch::Receiver<Option<Arc<ts_split_route::SplitRouteRuntime>>>,
        bool,
    );
    type Error = Error;

    async fn on_start(
        (
            multiderp,
            direct,
            env,
            default_transport,
            forwarder_transport,
            active_exit_tx,
            auto_exit_tx,
            home_region_rx,
            split_route_rx,
            is_tun_mode,
        ): Self::Args,
        actor_ref: ActorRef<Self>,
    ) -> Result<Self, Self::Error> {
        env.subscribe::<Arc<PeerState>>(&actor_ref).await?;
        env.subscribe::<Arc<ts_control::StateUpdate>>(&actor_ref)
            .await?;

        // The direct transport id is fixed once the direct manager has started; fetch it once.
        // On failure we leave it None and stay DERP-only (fail-closed) rather than retrying.
        let direct_tid = match direct.ask(direct::DirectTransportId).await {
            Ok(tid) => tid,
            Err(e) => {
                tracing::error!(error = %e, "direct transport id unavailable at startup, staying on derp");
                None
            }
        };
        let direct_sock = direct.ask(direct::SockHandle).await.ok().flatten();

        // Wake immediately whenever disco/DERP path state changes (`direct_path_changed`), when
        // `exit_node` / `split_route` transitions enable RTT polling, or on runtime `shutdown`,
        // and only arm periodic RTT polling (`RECOMPUTE_INTERVAL`) while `SplitRouteRuntime` or
        // `ExitNodeSelector::Auto` actively consumes smoothed UDP RTT telemetry (`RES-05`).
        // Never capture `Env` here: holding `Env` across an idle park would retain `env.bus` and
        // `env.auth_udp_rx_hook` after `Runtime` shutdown.
        let weak = actor_ref.downgrade();
        let direct_path_changed = env.direct_path_changed.clone();
        let mut exit_rx = env.exit_node_rx.clone();
        let mut split_rx = split_route_rx.clone();
        let mut shutdown_rx = env.shutdown.clone();
        let recompute_task = tokio::spawn(async move {
            let mut exit_open = true;
            let mut split_open = true;
            loop {
                if *shutdown_rx.borrow() {
                    break;
                }
                let notified = direct_path_changed.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                let needs_periodic_rtt = split_rx.borrow().is_some()
                    || matches!(
                        *exit_rx.borrow(),
                        Some(ts_control::ExitNodeSelector::Auto)
                    );
                if needs_periodic_rtt {
                    tokio::select! {
                        res = shutdown_rx.changed() => {
                            if res.is_err() || *shutdown_rx.borrow() {
                                break;
                            }
                            continue;
                        }
                        res = exit_rx.changed(), if exit_open => {
                            if res.is_err() {
                                exit_open = false;
                            }
                            continue;
                        }
                        res = split_rx.changed(), if split_open => {
                            if res.is_err() {
                                split_open = false;
                            }
                            continue;
                        }
                        _ = tokio::time::sleep(RECOMPUTE_INTERVAL) => {}
                        _ = &mut notified => {}
                    }
                } else {
                    tokio::select! {
                        res = shutdown_rx.changed() => {
                            if res.is_err() || *shutdown_rx.borrow() {
                                break;
                            }
                            continue;
                        }
                        res = exit_rx.changed(), if exit_open => {
                            if res.is_err() {
                                exit_open = false;
                            }
                            continue;
                        }
                        res = split_rx.changed(), if split_open => {
                            if res.is_err() {
                                split_open = false;
                            }
                            continue;
                        }
                        _ = &mut notified => {}
                    }
                }
                let Some(aref) = weak.upgrade() else {
                    break;
                };
                if aref.tell(RecomputeRoutes).await.is_err() {
                    break;
                }
            }
        });

        Ok(Self {
            multiderp,
            direct,
            direct_tid,
            direct_sock,
            default_overlay_transport: default_transport,
            forwarder_overlay_transport: forwarder_transport,
            is_tun_mode,
            env,
            last_peer_state: None,
            last_self_node: None,
            last_underlay: HashMap::default(),
            last_fallback_underlay: HashMap::default(),
            last_overlay_routes: Vec::new(),
            last_exit_node_id: None,
            last_exit_doh: None,
            active_exit_tx,
            auto_exit_tx,
            home_region_rx,
            split_route_rx,
            synced_split_peers: HashSet::new(),
            recompute_task,
        })
    }
}

/// Sync live peer liveness and smoothed UDP RTTs into [`ts_split_route::SplitRouteRuntime`] so
/// `up('name')`, `rtt('name')`, and `ExitGroupSelector` reflect live tailnet nodes.
pub(crate) fn sync_split_route_peer_health(
    sr: &ts_split_route::SplitRouteRuntime,
    owned_peers: &[(&PeerId, &ts_control::Node)],
    udp_paths: &HashMap<PeerId, ts_magicsock::PeerUdpPathSummary>,
    synced_names: &mut HashSet<String>,
) {
    let mut current_names = HashSet::with_capacity(owned_peers.len());
    for &(peer_id, node) in owned_peers {
        let name = if !node.hostname.trim().is_empty() {
            node.hostname.trim().to_string()
        } else {
            node.stable_id.0.clone()
        };
        let up = !node.expired && !node.unsigned_peer_api_only && node.online != Some(false);
        let rtt_ms = udp_paths
            .get(peer_id)
            .map(|s| s.ewma_rtt.as_millis().min(u32::MAX as u128) as u32);
        sr.update_peer_health(name.clone(), *peer_id, up, rtt_ms);
        current_names.insert(name);
    }
    for stale in synced_names.difference(&current_names) {
        sr.remove_peer_health(stale);
    }
    *synced_names = current_names;
}

/// Deterministic first-writer-wins ownership of hosted `service_vips` across live tunnel-eligible
/// peers, never claiming reserved infrastructure IPs or any signed peer's primary address (`RT3 #1`).
pub(crate) fn compute_vip_owners_uncached(
    peers: &crate::peer_tracker::PeerDb,
    local_tn: Option<&str>,
) -> HashMap<core::net::IpAddr, PeerId> {
    let mut primary_holders: HashMap<core::net::IpAddr, Option<PeerId>> = HashMap::new();
    let mut record_holder = |ip: core::net::IpAddr, oid: PeerId| {
        primary_holders
            .entry(ip)
            .and_modify(|h| {
                if *h != Some(oid) {
                    *h = None;
                }
            })
            .or_insert(Some(oid));
    };
    let mut live: Vec<(PeerId, &ts_control::Node)> = Vec::new();
    for (&id, p) in peers.peers() {
        if !p.unsigned_peer_api_only && peers.is_node_owner(id) {
            if ts_control::is_valid_self_v4_prefix(p.tailnet_address.ipv4) {
                record_holder(core::net::IpAddr::V4(p.tailnet_address.ipv4.addr()), id);
            }
            if ts_control::is_valid_self_v6_prefix(p.tailnet_address.ipv6) {
                record_holder(core::net::IpAddr::V6(p.tailnet_address.ipv6.addr()), id);
            }
            for a in &p.addresses {
                let valid = match a {
                    ipnet::IpNet::V4(v4) => ts_control::is_valid_self_v4_prefix(*v4),
                    ipnet::IpNet::V6(v6) => ts_control::is_valid_self_v6_prefix(*v6),
                };
                if valid {
                    record_holder(a.addr(), id);
                }
            }
        }
        if !p.expired && !p.unsigned_peer_api_only && peers.is_tunnel_peer_owner(id) {
            live.push((id, p.as_ref()));
        }
    }
    live.sort_by_key(|(_, p)| (!p.in_local_tailnet(local_tn), p.stable_id.0.as_str()));
    let mut out = HashMap::new();
    for (id, p) in live {
        for vip in p.service_addresses() {
            if ts_control::is_reserved_infra_ip(vip) {
                continue;
            }
            let conflicts_primary = primary_holders.get(&vip).is_some_and(|h| *h != Some(id));
            if !conflicts_primary {
                out.entry(vip).or_insert(id);
            }
        }
    }
    out
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn compute_vip_owners(
    peers: &crate::peer_tracker::PeerDb,
    local_tn: Option<&str>,
) -> HashMap<core::net::IpAddr, PeerId> {
    if local_tn == peers.local_tailnet() {
        peers.vip_owners().clone()
    } else {
        compute_vip_owners_uncached(peers, local_tn)
    }
}

/// Shared anti-hijacking admission gate for outbound routes, inbound source filter, host TUN
/// routes, and MagicDNS overlay classification (`RT3 #1`, `Dual 3A H-3`, `Dual 3B #1`).
pub(crate) fn peer_route_allowed(
    peers: &crate::peer_tracker::PeerDb,
    vip_owners: &HashMap<core::net::IpAddr, PeerId>,
    id: PeerId,
    peer: &ts_control::Node,
    route: ipnet::IpNet,
) -> bool {
    let route = route.trunc();
    if route.prefix_len() > 1
        && ts_control::is_tailscale_ip(route.addr())
        && !peer.is_self_address(&route)
    {
        return false;
    }
    let is_host = matches!(route, ipnet::IpNet::V4(v4) if v4.prefix_len() == 32)
        || matches!(route, ipnet::IpNet::V6(v6) if v6.prefix_len() == 128);
    if !is_host {
        return true;
    }
    let is_primary_self = matches!(
        route,
        ipnet::IpNet::V4(v4)
            if ts_control::is_valid_self_v4_prefix(peer.tailnet_address.ipv4)
                && peer.tailnet_address.ipv4.trunc() == v4
    ) || matches!(
        route,
        ipnet::IpNet::V6(v6)
            if ts_control::is_valid_self_v6_prefix(peer.tailnet_address.ipv6)
                && peer.tailnet_address.ipv6.trunc() == v6
    ) || peer.addresses.iter().any(|a| a.trunc() == route);
    if is_primary_self {
        return peers
            .has(&route.addr())
            .filter(|o| peers.is_tunnel_peer_owner(*o))
            == Some(id);
    }
    if peer.service_addresses().contains(&route.addr()) {
        return vip_owners.get(&route.addr()) == Some(&id);
    }
    let raw_owner = peers.has(&route.addr());
    let live_owner = raw_owner.filter(|o| peers.is_tunnel_peer_owner(*o));
    live_owner.is_none_or(|o| o == id)
        && raw_owner.is_none_or(|o| o == id)
        && vip_owners.get(&route.addr()).is_none_or(|o| *o == id)
}

#[derive(Clone)]
pub struct SelfRouteUpdate {
    pub overlay_in_routes: Arc<ts_bart::Table<InboundRouteAction>>,
}

/// The peer currently selected and resolved as this node's exit node, republished whenever it
/// changes.
///
/// The route updater is the single place that resolves [`Env::exit_node`](crate::env::Env::exit_node)
/// against the live peer set (it also installs the matching peer's default route and warns on a
/// stale/typo'd selector), so it is the authoritative source of "which peer is the exit node right
/// now". The MagicDNS responder subscribes to this to delegate recursive DNS to the exit node's
/// peerAPI DoH server ([`Node::peerapi_doh_url`](ts_control::Node::peerapi_doh_url)); resolving the
/// selector here rather than re-resolving it in the responder keeps a single deterministic answer.
///
/// `node` is `None` when no exit node is configured, the selector matches no peer, or the matched
/// peer advertises no default route (all fail-closed: no DoH delegation, recursion stays local).
#[derive(Clone)]
pub struct ActiveExitNode {
    pub node: Option<Arc<ts_control::Node>>,
}

#[derive(Clone)]
pub struct PeerRouteUpdate {
    pub inner: Arc<PeerRoutesInner>,
}

pub struct PeerRoutesInner {
    pub underlay_routes: HashMap<PeerId, UnderlayTransportId>,
    pub fallback_underlay_routes: HashMap<PeerId, UnderlayTransportId>,
    pub overlay_out_routes: ts_bart::Table<OutboundRouteAction>,
}

/// Overlay confirmed direct paths on top of a DERP-derived underlay map.
///
/// Every peer in `direct_ready` is (re)pointed at the direct transport; peers absent from
/// `direct_ready` keep whatever DERP route `derp_underlay` already gave them. This is the
/// fail-closed upgrade/downgrade: a peer is routed direct *only* while it has a live confirmed
/// path, and falls back to DERP the instant it drops out of `direct_ready`.
fn overlay_direct(
    mut derp_underlay: HashMap<PeerId, UnderlayTransportId>,
    direct_ready: &HashSet<PeerId>,
    direct_tid: UnderlayTransportId,
) -> HashMap<PeerId, UnderlayTransportId> {
    for id in direct_ready {
        derp_underlay.insert(*id, direct_tid);
    }
    derp_underlay
}

impl RouteUpdater {
    /// Rebuild and (conditionally) publish the peer route update from cached peer state.
    ///
    /// `force` republishes even if the underlay map is unchanged — used when peer state itself
    /// changed (so overlay routes may differ). Periodic recomputes pass `force = false` and
    /// only republish when the direct overlay actually flipped.
    async fn rebuild_and_publish(&mut self, mut force: bool) {
        let Some(state) = self.last_peer_state.clone() else {
            return;
        };

        let self_expired_or_unsigned = self
            .last_self_node
            .as_ref()
            .is_some_and(|n| n.expired || n.unsigned_peer_api_only);
        let mut overlay_out = ts_bart::Table::default();
        let mut overlay_entries: Vec<(ipnet::IpNet, Option<PeerId>)> = Vec::new();
        let local_ipv6_exit_approved = self.last_self_node.as_ref().is_some_and(|n| {
            n.advertises_exit_v6()
                && is_locally_advertised_exit(
                    &ipnet::IpNet::V6(ipnet::Ipv6Net::default()),
                    &self.env.forward_routes_rx.borrow(),
                )
        });
        let allow_v6_notch = self.env.enable_ipv6 || local_ipv6_exit_approved;
        if !self_expired_or_unsigned {
            for pfx in ts_control::overlay_notch_out_prefixes(allow_v6_notch) {
                overlay_out.insert(pfx, OutboundRouteAction::Drop);
                overlay_entries.push((pfx, None));
            }
        }
        let mut derp_underlay = HashMap::default();
        let local_tn = state.peers.local_tailnet();
        let owned_peers: Vec<(&PeerId, &ts_control::Node)> = if self_expired_or_unsigned {
            Vec::new()
        } else {
            let mut v: Vec<(&PeerId, &ts_control::Node)> = state
                .peers
                .peers()
                .iter()
                .filter(|(id, p)| {
                    !p.expired
                        && !p.unsigned_peer_api_only
                        && state.peers.is_tunnel_peer_owner(**id)
                })
                .map(|(id, p)| (id, p.as_ref()))
                .collect();
            v.sort_by_key(|(_, p)| (p.in_local_tailnet(local_tn), p.stable_id.0.as_str()));
            v
        };
        let peer_ids: Vec<PeerId> = owned_peers.iter().map(|(id, _)| **id).collect();

        // Query the direct manager once for live UDP path summaries (`Direct` or `PeerRelay`),
        // supplying both `direct_ready` and quality/cost telemetry for `ExitNodeSelector::Auto`.
        let udp_paths = if self_expired_or_unsigned {
            HashMap::new()
        } else {
            match self
                .direct
                .ask(direct::PeerUdpPaths { ids: peer_ids })
                .await
            {
                Ok(paths) => paths,
                Err(e) => {
                    tracing::error!(error = %e, "direct manager unavailable, staying on derp");
                    HashMap::new()
                }
            }
        };
        let direct_ready: HashSet<PeerId> = udp_paths.keys().copied().collect();

        if let Some(sr) = self.split_route_rx.borrow().clone() {
            sync_split_route_peer_health(
                &sr,
                &owned_peers,
                &udp_paths,
                &mut self.synced_split_peers,
            );
        } else if !self.synced_split_peers.is_empty() {
            self.synced_split_peers.clear();
        }

        let exit_node_selector = self.env.exit_node();
        let mut auto_exit_changed = false;
        let exit_node_id = if self_expired_or_unsigned {
            if self.auto_exit_tx.borrow().is_some() {
                self.auto_exit_tx.send_replace(None);
                auto_exit_changed = true;
            }
            None
        } else {
            match exit_node_selector.as_ref() {
                Some(ts_control::ExitNodeSelector::Auto) => {
                    let home_region = *self.home_region_rx.borrow();
                    let picked = crate::auto_exit::pick_auto_exit_node_in_tailnet(
                        owned_peers.iter().copied(),
                        &udp_paths,
                        home_region,
                        self.last_exit_node_id.as_ref(),
                        local_tn,
                    );
                    if *self.auto_exit_tx.borrow() != picked {
                        self.auto_exit_tx.send_replace(picked.clone());
                        auto_exit_changed = true;
                        force = true;
                    }
                    picked
                }
                Some(sel) => {
                    if self.auto_exit_tx.borrow().is_some() {
                        self.auto_exit_tx.send_replace(None);
                        auto_exit_changed = true;
                    }
                    sel.resolve_in_tailnet(owned_peers.iter().map(|(_, p)| *p), local_tn)
                }
                None => {
                    if self.auto_exit_tx.borrow().is_some() {
                        self.auto_exit_tx.send_replace(None);
                        auto_exit_changed = true;
                    }
                    None
                }
            }
        };
        // Whether the configured exit node (if any) was matched to a peer that actually advertises
        // a default route. Stays false on a typo'd/stale selector or a peer that dropped its `/0`,
        // which is fail-closed (internet-bound traffic is dropped) but otherwise silent — we warn
        // below so the black-hole is diagnosable in the field.
        let mut exit_node_satisfied = exit_node_selector.is_none() || self_expired_or_unsigned;
        let vip_owners = state.peers.vip_owners();

        for (id, peer) in &owned_peers {
            let span = tracing::trace_span!(
                "peer_update",
                peer_key = %peer.node_key,
                region = ?peer.derp_region,
                peer_id = ?id,
            );

            // Outbound peer-selection. This MUST use the same filtered set as the inbound source
            // filter in `src_filter.rs` (both call `Node::routes_to_install` with the same
            // `env.accept_routes()` and the exit node resolved from `env.exit_node`), so a peer can
            // only source traffic from the exact subnets we route to it. Don't change the filter
            // here without changing it there. Both read the live `accept_routes` cell, so a runtime
            // `set_accept_routes` toggle re-filters both on the next recompute (driven by the
            // `RepublishState` kick), keeping them coupled.
            let local_ipv6_exit_approved_peer = local_ipv6_exit_approved;
            for route in peer.routes_to_install(self.env.accept_routes(), exit_node_id.as_ref()) {
                let allow_reject_v6_host = local_ipv6_exit_approved_peer
                    && matches!(route, ipnet::IpNet::V6(v6) if v6.prefix_len() == 128 && peer.is_self_address(route));
                if !self.env.enable_ipv6
                    && matches!(route, ipnet::IpNet::V6(_))
                    && !allow_reject_v6_host
                {
                    continue;
                }
                if ts_control::is_forbidden_non_exit_prefix(route) {
                    continue;
                }
                let is_host_prefix = matches!(route, ipnet::IpNet::V4(v4) if v4.prefix_len() == 32)
                    || matches!(route, ipnet::IpNet::V6(v6) if v6.prefix_len() == 128);
                let route_is_self = self.last_self_node.as_ref().is_some_and(|me| {
                    me.is_self_address(route)
                        || (is_host_prefix
                            && (route.addr()
                                == core::net::IpAddr::V4(me.tailnet_address.ipv4.addr())
                                || route.addr()
                                    == core::net::IpAddr::V6(me.tailnet_address.ipv6.addr())))
                });
                if route_is_self {
                    continue;
                }
                if !peer_route_allowed(&state.peers, vip_owners, **id, peer, *route) {
                    continue;
                }
                if matches!(route, ipnet::IpNet::V4(_)) && route.prefix_len() <= 1 {
                    exit_node_satisfied = true;
                }
                overlay_out.insert(*route, OutboundRouteAction::Wireguard(**id));
                overlay_entries.push((*route, Some(**id)));
            }

            // The relay region for this peer. Prefer the netmap's home region; when control carried
            // none (common on a self-hosted control plane that doesn't echo `preferred_derp`, or in
            // the window before a peer's netcheck propagates), fall back to a region multiderp has
            // observed traffic from this peer on, else our own home region — so the peer still gets
            // a DERP underlay route instead of being silently dropped (issue #24: a peer with no
            // region got no route at all, so every WireGuard packet to it — handshake included —
            // was discarded, symmetric, and the dial timed out). This is the connectivity floor; the
            // disco machinery still upgrades to a direct path on top whenever one opens.
            let tcp443_region = peer
                .disco_key
                .and_then(|disco| self.direct_sock.as_deref()?.peer_tcp443_derp_region(&disco))
                .and_then(|r| core::num::NonZeroU32::new(u32::from(r)))
                .map(ts_derp::RegionId);
            let mut resolved_tid = None;
            if let Some(rot_region) = tcp443_region {
                match self
                    .multiderp
                    .ask(multiderp::TransportIdForRegion { id: rot_region })
                    .await
                {
                    Ok(Some(transport_id)) => {
                        resolved_tid = Some(transport_id);
                    }
                    Ok(None) => {
                        tracing::trace!(
                            parent: &span,
                            region = %rot_region,
                            "rotated tcp443 derp region unavailable in multiderp; falling back"
                        );
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "multiderp unavailable");
                    }
                }
            }
            if resolved_tid.is_none() {
                let region = match peer.derp_region {
                    Some(region) => Some(region),
                    None => match self
                        .multiderp
                        .ask(multiderp::RegionForPeer { peer: **id })
                        .await
                    {
                        Ok(region) => region,
                        Err(e) => {
                            tracing::error!(error = %e, "multiderp unavailable");
                            None
                        }
                    },
                };
                if let Some(region) = region {
                    match self
                        .multiderp
                        .ask(multiderp::TransportIdForRegion { id: region })
                        .await
                    {
                        Ok(Some(transport_id)) => {
                            resolved_tid = Some(transport_id);
                        }
                        Ok(None) => {
                            tracing::error!(parent: &span, "no region stored in multiderp, no underlay route");
                        }
                        Err(e) => {
                            tracing::error!(error = %e, "multiderp unavailable");
                        }
                    }
                } else {
                    tracing::trace!(parent: &span, "peer has no derp region and none could be inferred");
                }
            }
            if let Some(transport_id) = resolved_tid {
                derp_underlay.insert(**id, transport_id);
            }
        }

        if !exit_node_satisfied {
            // An exit node is configured but either no peer matched the selector, or the matched peer
            // advertises no default route. Egress is fail-closed (internet-bound traffic dropped), not
            // leaked — surface it so the operator can spot the cause. Distinguish the two cases,
            // because they have different fixes and the second is a common false alarm:
            //   - resolved == None  → stale/typo'd selector (no peer matched). Fix the selector.
            //   - resolved == Some  → the peer exists but advertises no `0.0.0.0/0`. This is EXPECTED
            //     if you only want to *reach a peer's port* over the tailnet (e.g. dial its `:1080`),
            //     not route all internet traffic through it — in that case `exit_node` should be
            //     unset; setting it asks for full-tunnel egress the peer isn't offering.
            if exit_node_id.is_some() {
                tracing::warn!(
                    exit_node = ?exit_node_selector,
                    resolved = ?exit_node_id,
                    "configured exit node resolved to a peer that advertises no default route \
                     (0.0.0.0/0); internet-bound traffic will be dropped (fail-closed). If you only \
                     need to reach this peer's ports over the tailnet (not full-tunnel egress), \
                     leave `exit_node` unset — direct peer dials don't require it."
                );
            } else if matches!(exit_node_selector, Some(ts_control::ExitNodeSelector::Auto)) {
                tracing::warn!(
                    "auto exit-node selector active but no online exit-node peer is currently \
                     available; internet-bound traffic will be dropped (fail-closed)"
                );
            } else {
                tracing::warn!(
                    exit_node = ?exit_node_selector,
                    "configured exit node not found among peers (stale or typo'd selector); \
                     internet-bound traffic will be dropped (fail-closed)"
                );
            }
        }

        if !self_expired_or_unsigned && let Some(me) = self.last_self_node.as_deref() {
            let mut notch_self = |pfx: ipnet::IpNet| {
                if !allow_v6_notch && matches!(pfx, ipnet::IpNet::V6(_)) {
                    return;
                }
                overlay_out.insert(pfx, OutboundRouteAction::Drop);
                overlay_entries.push((pfx, None));
            };
            for &addr_net in &me.addresses {
                if !addr_net.addr().is_unspecified() {
                    notch_self(addr_net.trunc());
                }
            }
            if me.tailnet_address.ipv4.prefix_len() == 32
                && !me.tailnet_address.ipv4.addr().is_unspecified()
            {
                notch_self(ipnet::IpNet::V4(me.tailnet_address.ipv4));
            }
            if me.tailnet_address.ipv6.prefix_len() == 128
                && !me.tailnet_address.ipv6.addr().is_unspecified()
            {
                notch_self(ipnet::IpNet::V6(me.tailnet_address.ipv6));
            }
            for vip in me.service_addresses() {
                if !vip.is_unspecified() {
                    notch_self(ipnet::IpNet::from(vip));
                }
            }
        }

        // Republish the active exit node for the MagicDNS responder's DoH delegation. Only an exit
        // node that was actually satisfied (matched a peer advertising a default route) is eligible;
        // a stale/typo'd selector publishes `None` so recursion stays local (fail-closed, no leak).
        let active_exit_id = if self_expired_or_unsigned {
            None
        } else {
            exit_node_satisfied.then(|| exit_node_id.clone()).flatten()
        };
        let active_exit_node = active_exit_id.as_ref().and_then(|id| {
            owned_peers
                .iter()
                .find(|(_, peer)| &peer.stable_id == id)
                .map(|(_, peer)| Arc::new((*peer).clone()))
        });
        let active_exit_doh = active_exit_node
            .as_deref()
            .and_then(|n| n.peerapi_doh_addr());
        if active_exit_id != self.last_exit_node_id
            || active_exit_doh != self.last_exit_doh
            || auto_exit_changed
        {
            self.last_exit_node_id = active_exit_id.clone();
            self.last_exit_doh = active_exit_doh;
            // Mirror the resolved id into the watch cell `Runtime::status` reads. `send_replace`
            // keeps the value current even with no active borrowers (the receiver lives on the
            // Runtime for the whole session).
            self.active_exit_tx.send_replace(active_exit_id);
            if let Err(e) = self
                .env
                .publish(ActiveExitNode {
                    node: active_exit_node,
                })
                .await
            {
                tracing::error!(error = %e, "publishing active exit node");
            }
        }

        let fallback_underlay_out = derp_underlay.clone();
        let underlay_out = match self.direct_tid {
            Some(direct_tid) if !direct_ready.is_empty() => {
                overlay_direct(derp_underlay, &direct_ready, direct_tid)
            }
            _ => derp_underlay,
        };

        overlay_entries.sort_unstable_by_key(|(pfx, id)| {
            let v6 = u8::from(matches!(pfx, ipnet::IpNet::V6(_)));
            let octs = match pfx {
                ipnet::IpNet::V4(v4) => {
                    let mut b = [0u8; 16];
                    b[..4].copy_from_slice(&v4.network().octets());
                    b
                }
                ipnet::IpNet::V6(v6) => v6.network().octets(),
            };
            (v6, pfx.prefix_len(), octs, id.map(|p| p.0))
        });
        overlay_entries.dedup();
        if !force
            && underlay_out == self.last_underlay
            && fallback_underlay_out == self.last_fallback_underlay
            && overlay_entries == self.last_overlay_routes
        {
            tracing::trace!("routes unchanged, skipping republish");
            return;
        }

        self.last_underlay = underlay_out.clone();
        self.last_fallback_underlay = fallback_underlay_out.clone();
        self.last_overlay_routes = overlay_entries;

        if let Err(e) = self
            .env
            .publish(PeerRouteUpdate {
                inner: Arc::new(PeerRoutesInner {
                    underlay_routes: underlay_out,
                    fallback_underlay_routes: fallback_underlay_out,
                    overlay_out_routes: overlay_out,
                }),
            })
            .await
        {
            tracing::error!(error = %e, "publishing peer route update");
        }
    }
}

impl Message<Arc<PeerState>> for RouteUpdater {
    type Reply = ();

    async fn handle(&mut self, msg: Arc<PeerState>, _ctx: &mut Context<Self, Self::Reply>) {
        tracing::trace!(
            n_peers = msg.peers.peers().len(),
            "reconstructing routes for peer update"
        );

        self.last_peer_state = Some(msg);
        self.rebuild_and_publish(true).await;
    }
}

impl Message<RecomputeRoutes> for RouteUpdater {
    type Reply = ();

    async fn handle(&mut self, _msg: RecomputeRoutes, _ctx: &mut Context<Self, Self::Reply>) {
        self.rebuild_and_publish(false).await;
    }
}

/// Build the inbound self-route table, splitting each accepted route between the application
/// netstack and the any-IP forwarder netstack.
///
/// The node's own tailnet host addresses ([`Node::is_subnet_route`] == `false`) terminate in the
/// application netstack (`app_transport`); advertised subnet routes and the exit-node default
/// route (`is_subnet_route` == `true`) are delivered to the forwarder netstack
/// (`forwarder_transport`), which splices them to real OS sockets. Splitting on `is_subnet_route`
/// (the same Go-mirroring predicate `nmcfg.go` uses) rather than matching the advertised prefix set
/// by equality keeps the split independent of how control echoes prefixes back to us.
pub(crate) fn is_forbidden_tun_route(net: &ipnet::IpNet) -> bool {
    net.trunc().prefix_len() <= 1 || ts_control::is_forbidden_non_exit_prefix(net)
}

pub(crate) fn is_locally_advertised_exit(
    route: &ipnet::IpNet,
    advertised: &[ipnet::IpNet],
) -> bool {
    if route.prefix_len() > 1 {
        return false;
    }
    match route {
        ipnet::IpNet::V4(_) => advertised
            .iter()
            .any(|adv| matches!(adv, ipnet::IpNet::V4(v4) if v4.prefix_len() == 0)),
        ipnet::IpNet::V6(_) => advertised
            .iter()
            .any(|adv| matches!(adv, ipnet::IpNet::V6(v6) if v6.prefix_len() == 0)),
    }
}

pub(crate) fn is_locally_advertised_subnet(
    route: &ipnet::IpNet,
    advertised: &[ipnet::IpNet],
) -> bool {
    let r = route.trunc();
    if r.prefix_len() <= 1 {
        return false;
    }
    advertised.iter().any(|adv| {
        let a = adv.trunc();
        match (r, a) {
            (ipnet::IpNet::V4(rv4), ipnet::IpNet::V4(av4)) => {
                av4.prefix_len() > 0
                    && rv4.prefix_len() >= av4.prefix_len()
                    && av4.contains(&rv4.network())
            }
            (ipnet::IpNet::V6(rv6), ipnet::IpNet::V6(av6)) => {
                av6.prefix_len() > 0
                    && rv6.prefix_len() >= av6.prefix_len()
                    && av6.contains(&rv6.network())
            }
            _ => false,
        }
    })
}

fn split_inbound_routes(
    node: &ts_control::Node,
    app_transport: OverlayTransportId,
    forwarder_transport: OverlayTransportId,
    is_tun_mode: bool,
    snat_subnet_routes: bool,
    enable_ipv6: bool,
    advertised_routes: &[ipnet::IpNet],
) -> ts_bart::Table<InboundRouteAction> {
    let mut out = ts_bart::Table::default();
    if node.expired || node.unsigned_peer_api_only {
        return out;
    }

    for &accepted_route in &node.accepted_routes {
        let r = accepted_route.trunc();
        // Keep locally-advertised & control-approved IPv6 exit routes (`::/0`, `/1`) routed to
        // `forwarder_transport` so `ForwarderActor::reject_ipv6` can answer immediately for Happy
        // Eyeballs fallback while excluding IPv6 self/subnet routes when `!enable_ipv6` (`[M-07]`).
        if !enable_ipv6 && matches!(r, ipnet::IpNet::V6(_)) && r.prefix_len() > 1 {
            continue;
        }
        // Forbidden (host-local / cloud-infra) prefixes are rejected BEFORE any self-address or
        // subnet classification so control can never smuggle them in via `addresses`/VIPs.
        if ts_control::is_forbidden_non_exit_prefix(&r) {
            continue;
        }
        let transport = if node.is_self_address(&r) {
            app_transport
        } else if r.prefix_len() <= 1 {
            let control_grants_family_exit = match r {
                ipnet::IpNet::V4(_) => node.advertises_exit_v4(),
                ipnet::IpNet::V6(_) => node.advertises_exit_v6(),
            };
            if !(control_grants_family_exit && is_locally_advertised_exit(&r, advertised_routes)) {
                continue;
            }
            forwarder_transport
        } else {
            if is_forbidden_tun_route(&r) || !is_locally_advertised_subnet(&r, advertised_routes) {
                continue;
            }
            // Non-`/0` locally-advertised subnet routes go directly to `keel0` only when in TUN
            // mode with `--snat-subnet-routes=false`; otherwise they use `forwarder_transport`.
            if is_tun_mode && !snat_subnet_routes {
                app_transport
            } else {
                forwarder_transport
            }
        };

        out.insert(r, InboundRouteAction::ToOverlay(transport));
    }

    out
}

impl RouteUpdater {
    async fn publish_self_routes(&self, node: &ts_control::Node) {
        let advertised = self.env.advertised_routes();
        let out = split_inbound_routes(
            node,
            self.default_overlay_transport,
            self.forwarder_overlay_transport,
            self.is_tun_mode,
            self.env.snat_subnet_routes,
            self.env.enable_ipv6,
            &advertised,
        );

        if let Err(e) = self
            .env
            .publish(SelfRouteUpdate {
                overlay_in_routes: Arc::new(out),
            })
            .await
        {
            tracing::error!(error = %e, "publishing self route update");
        }
    }
}

impl Message<Arc<ts_control::StateUpdate>> for RouteUpdater {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: Arc<ts_control::StateUpdate>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        let Some(node) = msg.node.as_ref() else {
            return;
        };

        tracing::debug!(accepted_routes = ?node.accepted_routes, "populating accepted routes");
        self.last_self_node = Some(Arc::new(node.clone()));
        self.publish_self_routes(node).await;
        if self.last_peer_state.is_some() {
            self.rebuild_and_publish(true).await;
        }
    }
}

impl Message<RefreshAdvertisedRoutes> for RouteUpdater {
    type Reply = ();

    async fn handle(
        &mut self,
        _msg: RefreshAdvertisedRoutes,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        if let Some(node) = self.last_self_node.clone() {
            self.publish_self_routes(&node).await;
        }
        if self.last_peer_state.is_some() {
            self.rebuild_and_publish(true).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_ready_peers_are_upgraded_others_keep_derp() {
        let derp_a = UnderlayTransportId(1);
        let derp_b = UnderlayTransportId(2);
        let direct_tid = UnderlayTransportId(99);

        let peer_a = PeerId(10);
        let peer_b = PeerId(20);
        let peer_c = PeerId(30); // direct-ready but had no derp route

        let mut derp_underlay = HashMap::new();
        derp_underlay.insert(peer_a, derp_a);
        derp_underlay.insert(peer_b, derp_b);

        // a and c are direct-ready; b is not.
        let ready: HashSet<PeerId> = [peer_a, peer_c].into_iter().collect();

        let out = overlay_direct(derp_underlay, &ready, direct_tid);

        assert_eq!(out.get(&peer_a), Some(&direct_tid), "a upgraded to direct");
        assert_eq!(out.get(&peer_b), Some(&derp_b), "b stays on derp");
        assert_eq!(
            out.get(&peer_c),
            Some(&direct_tid),
            "c routed direct even with no derp route"
        );
    }

    /// A subnet-router node: own host /32 + /128, plus an advertised subnet and the exit-node
    /// default route. The split must send host addresses to the app netstack and the
    /// subnet/default routes to the forwarder netstack.
    fn split_router_node() -> ts_control::Node {
        use ts_control::{Node, StableNodeId, TailnetAddress};
        Node {
            id: 1,
            stable_id: StableNodeId("n1".to_string()),
            hostname: "router".to_string(),
            user_id: 0,
            tailnet: Some("ts.net".to_string()),
            tags: vec![],
            addresses: vec![
                "100.64.0.7/32".parse().unwrap(),
                "fd7a:115c:a1e0::7/128".parse().unwrap(),
            ],
            tailnet_address: TailnetAddress {
                ipv4: "100.64.0.7/32".parse().unwrap(),
                ipv6: "fd7a:115c:a1e0::7/128".parse().unwrap(),
            },
            node_key: ts_keys::NodePrivateKey::from([0x44u8; 32]).public_key(),
            node_key_expiry: None,
            expired: false,
            online: None,
            last_seen: None,
            machine_key: None,
            disco_key: None,
            accepted_routes: vec![
                "100.64.0.7/32".parse().unwrap(),
                "fd7a:115c:a1e0::7/128".parse().unwrap(),
                "192.168.1.0/24".parse().unwrap(),
                "0.0.0.0/0".parse().unwrap(),
            ],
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
            unsigned_peer_api_only: false,
            unsigned_wire_caps: vec![],
        }
    }

    fn routed_transport(
        table: &ts_bart::Table<InboundRouteAction>,
        ip: &str,
    ) -> Option<OverlayTransportId> {
        match table.lookup(ip.parse().unwrap()) {
            Some(InboundRouteAction::ToOverlay(id)) => Some(*id),
            _ => None,
        }
    }

    #[test]
    fn inbound_split_sends_subnets_to_forwarder_and_host_addrs_to_app() {
        let app = OverlayTransportId(0);
        let fwd = OverlayTransportId(1);
        let node = split_router_node();
        let advertised: Vec<ipnet::IpNet> = vec![
            "192.168.1.0/24".parse().unwrap(),
            "0.0.0.0/0".parse().unwrap(),
        ];

        let table = split_inbound_routes(&node, app, fwd, false, true, true, &advertised);

        // Own tailnet host addresses terminate in the application netstack.
        assert_eq!(routed_transport(&table, "100.64.0.7"), Some(app));
        assert_eq!(routed_transport(&table, "fd7a:115c:a1e0::7"), Some(app));

        // Advertised subnet route -> forwarder netstack (any-IP, dials real sockets).
        assert_eq!(routed_transport(&table, "192.168.1.5"), Some(fwd));

        // Exit-node default route -> forwarder netstack. (DirectDialer structurally refuses the
        // egress, so this is leak-free until an exit-capable dialer is explicitly wired.)
        assert_eq!(routed_transport(&table, "8.8.8.8"), Some(fwd));

        // In TUN mode with `--snat-subnet-routes=false`, non-/0 subnet routes go to `keel0` (`app`).
        let tun_l3 = split_inbound_routes(&node, app, fwd, true, false, true, &advertised);
        assert_eq!(routed_transport(&tun_l3, "192.168.1.5"), Some(app));
        assert_eq!(routed_transport(&tun_l3, "8.8.8.8"), Some(fwd));

        // In TUN mode with `--snat-subnet-routes=true`, non-/0 subnet routes go to `fwd` for SNAT.
        let tun_snat = split_inbound_routes(&node, app, fwd, true, true, true, &advertised);
        assert_eq!(routed_transport(&tun_snat, "192.168.1.5"), Some(fwd));
        assert_eq!(routed_transport(&tun_snat, "8.8.8.8"), Some(fwd));
    }

    #[test]
    fn inbound_split_rejects_unadvertised_subnets_exit_and_imds_cgnat() {
        let app = OverlayTransportId(0);
        let fwd = OverlayTransportId(1);
        let mut node = split_router_node();
        node.service_vips
            .insert("svc:web".to_string(), vec!["100.64.99.1".parse().unwrap()]);
        node.accepted_routes.extend([
            "100.64.99.1/32".parse::<ipnet::IpNet>().unwrap(),
            "100.100.100.200/32".parse::<ipnet::IpNet>().unwrap(),
            "100.100.2.136/32".parse::<ipnet::IpNet>().unwrap(),
            "172.17.0.0/16".parse::<ipnet::IpNet>().unwrap(),
            "::/1".parse::<ipnet::IpNet>().unwrap(),
        ]);

        // Local node advertised ONLY 192.168.1.0/24 (NOT 172.17/16, NOT 0.0.0.0/0).
        let advertised: Vec<ipnet::IpNet> = vec!["192.168.1.0/24".parse().unwrap()];
        for snat in [true, false] {
            let table = split_inbound_routes(&node, app, fwd, true, snat, true, &advertised);
            let want_subnet = if snat { fwd } else { app };
            assert_eq!(routed_transport(&table, "100.64.0.7"), Some(app));
            assert_eq!(routed_transport(&table, "100.64.99.1"), Some(app));
            assert_eq!(routed_transport(&table, "192.168.1.42"), Some(want_subnet));
            assert_eq!(routed_transport(&table, "172.17.0.2"), None);
            assert_eq!(routed_transport(&table, "8.8.8.8"), None);
            assert_eq!(routed_transport(&table, "100.100.100.200"), None);
            assert_eq!(routed_transport(&table, "100.100.2.136"), None);
            assert_eq!(routed_transport(&table, "2001:4860::1"), None);
        }

        // Local exit-node advertisement does NOT authorize arbitrary unadvertised LAN/Docker/IMDS
        // subnets for `app` (raw `keel0` L3 injection): longest-prefix-match falls through only to
        // `0.0.0.0/0 -> Some(fwd)` where `HostExitDialer` enforces SSRF/RFC1918 blocks.
        let exit_only: Vec<ipnet::IpNet> = vec!["0.0.0.0/0".parse().unwrap()];
        let table_exit = split_inbound_routes(&node, app, fwd, true, false, true, &exit_only);
        for ip in ["192.168.1.42", "172.17.0.2", "100.100.100.200", "8.8.8.8"] {
            let route = routed_transport(&table_exit, ip);
            assert_ne!(route, Some(app), "{ip} must never enter raw keel0 L3 path");
            assert_eq!(
                route,
                Some(fwd),
                "{ip} must only match 0.0.0.0/0 forwarder exit"
            );
        }
        // Partial /1 without 8000::/1 must be rejected even if ::/0 were locally advertised.
        assert_eq!(routed_transport(&table_exit, "2001:4860::1"), None);
    }

    #[test]
    fn empty_ready_set_is_pure_derp() {
        let derp_a = UnderlayTransportId(1);
        let peer_a = PeerId(10);

        let mut derp_underlay = HashMap::new();
        derp_underlay.insert(peer_a, derp_a);

        let out = overlay_direct(
            derp_underlay.clone(),
            &HashSet::new(),
            UnderlayTransportId(99),
        );

        assert_eq!(
            out, derp_underlay,
            "no direct-ready peers => unchanged derp map"
        );
    }

    #[test]
    fn inbound_split_omits_ipv6_routes_when_ipv6_disabled() {
        let app = OverlayTransportId(0);
        let fwd = OverlayTransportId(1);
        let mut node = split_router_node();
        node.accepted_routes.push("fd00:1234::/48".parse().unwrap());
        let advertised: Vec<ipnet::IpNet> = vec![
            "192.168.1.0/24".parse().unwrap(),
            "fd00:1234::/48".parse().unwrap(),
        ];

        let table = split_inbound_routes(&node, app, fwd, true, true, false, &advertised);
        assert_eq!(routed_transport(&table, "100.64.0.7"), Some(app));
        assert_eq!(routed_transport(&table, "192.168.1.5"), Some(fwd));
        assert_eq!(routed_transport(&table, "fd7a:115c:a1e0::7"), None);
        assert_eq!(routed_transport(&table, "fd00:1234::1"), None);
    }

    #[test]
    fn sync_split_route_peer_health_updates_rtt_liveness_and_removes_stale() {
        let policy = ts_split_route::SplitPolicy::from_jsonc(
            r#"{
                "groups": { "asia": { "strategy": "lowest-rtt", "members": ["tokyo", "osaka"] } },
                "rules": [],
                "default": "group:asia"
            }"#,
        )
        .unwrap();
        let rt = ts_split_route::SplitRouteRuntime::new(policy);

        let mut tokyo = split_router_node();
        tokyo.hostname = "tokyo".to_string();
        tokyo.online = Some(true);
        let mut osaka = split_router_node();
        osaka.hostname = "osaka".to_string();
        osaka.online = Some(false);

        let p_tokyo = PeerId(11);
        let p_osaka = PeerId(22);
        let mut udp = HashMap::new();
        udp.insert(
            p_tokyo,
            ts_magicsock::PeerUdpPathSummary {
                leg: ts_magicsock::ActiveUdpLeg::Direct,
                addr: "198.51.100.1:41641".parse().unwrap(),
                vni: None,
                relay_server_disco: None,
                ewma_rtt: Duration::from_millis(28),
                loss_pct: 0,
                effective_score_ms: 28,
            },
        );

        let mut synced = HashSet::new();
        sync_split_route_peer_health(&rt, &[(&p_tokyo, &tokyo), (&p_osaka, &osaka)], &udp, &mut synced);
        let snap = rt.status_snapshot();
        assert_eq!(snap.peers.get("tokyo").map(|p| (p.up, p.rtt_ms)), Some((true, Some(28))));
        assert_eq!(snap.peers.get("osaka").map(|p| (p.up, p.rtt_ms)), Some((false, None)));

        // Remove osaka from owned_peers -> stale peer pruned from health snapshot.
        sync_split_route_peer_health(&rt, &[(&p_tokyo, &tokyo)], &udp, &mut synced);
        let snap2 = rt.status_snapshot();
        assert!(snap2.peers.contains_key("tokyo"));
        assert!(!snap2.peers.contains_key("osaka"));
    }

    #[tokio::test]
    async fn liveness_only_online_change_fails_over_auto_exit_node_end_to_end() {
        use crate::{
            actor::Spawn as _,
            dataplane::DataplaneActor,
            env::{Env, ForwarderConfig},
            peer_tracker::PeerTracker,
        };

        let keys = ts_keys::NodeState::generate();
        let (_sd_tx, sd_rx) = watch::channel(false);
        let fwd_cfg = ForwarderConfig {
            exit_node: Some(ts_control::ExitNodeSelector::Auto),
            ..ForwarderConfig::from_control_config(&ts_control::Config::default())
        };
        let (env, pref_cells) = Env::new_with_runtime_txs(keys, sd_rx, fwd_cfg);

        let dp = DataplaneActor::spawn(env.clone());
        let (_home_tx, home_rx) = watch::channel(None);
        let mderp = Multiderp::spawn((env.clone(), dp.clone(), home_rx.clone()));
        let direct = DirectManager::spawn((env.clone(), dp.clone(), mderp.clone()));
        let tracker = PeerTracker::spawn(env.clone());
        let (active_exit_tx, mut active_exit_rx) = watch::channel(None);
        let (_sr_tx, sr_rx) = watch::channel(None);
        let _updater = RouteUpdater::spawn((
            mderp,
            direct,
            env.clone(),
            OverlayTransportId(0),
            OverlayTransportId(1),
            active_exit_tx,
            pref_cells.auto_exit,
            home_rx,
            sr_rx,
            false,
        ));
        drop(tracker.ask(crate::peer_tracker::AllPeers).await.unwrap());
        tokio::task::yield_now().await;

        let mut self_node = split_router_node();
        self_node.id = 100;
        self_node.stable_id = ts_control::StableNodeId("self-node".to_string());
        self_node.tailnet = Some("ts.net".to_string());
        self_node.accepted_routes.clear();

        let mk_exit = |id: i64, sid: &str, v4_last: u8, key_byte: u8| {
            let mut n = split_router_node();
            n.id = id;
            n.stable_id = ts_control::StableNodeId(sid.to_string());
            n.hostname = sid.to_string();
            n.tailnet = Some("ts.net".to_string());
            n.node_key = ts_keys::NodePrivateKey::from([key_byte; 32]).public_key();
            n.disco_key = Some(ts_keys::DiscoPrivateKey::from([key_byte ^ 0x5A; 32]).public_key());
            let v4: ipnet::Ipv4Net = format!("100.64.0.{v4_last}/32").parse().unwrap();
            n.tailnet_address.ipv4 = v4;
            n.addresses = vec![ipnet::IpNet::V4(v4)];
            n.accepted_routes = vec![
                ipnet::IpNet::V4(v4),
                "0.0.0.0/0".parse().unwrap(),
                "::/0".parse().unwrap(),
            ];
            n.online = Some(true);
            n
        };
        let exit_a = mk_exit(201, "exit-a", 21, 0x61);
        let exit_b = mk_exit(202, "exit-b", 22, 0x62);

        env.publish(Arc::new(ts_control::StateUpdate {
            from_cache: false,
            new_map_session: true,
            node: Some(self_node),
            peer_update: Some(ts_control::PeerUpdate::Full(vec![
                exit_a.clone(),
                exit_b.clone(),
            ])),
            ..Default::default()
        }))
        .await
        .unwrap();

        tokio::time::timeout(Duration::from_secs(2), async {
            while active_exit_rx.borrow().as_ref() != Some(&exit_a.stable_id) {
                active_exit_rx.changed().await.unwrap();
            }
        })
        .await
        .expect("Auto selector must initially pick online exit-a");

        // Flip `exit-a` offline via standalone `OnlineChange` (`PeerState { liveness_only: true }`):
        // `RouteUpdater` MUST immediately fail over `active_exit_rx` to `exit-b`!
        env.publish(Arc::new(ts_control::StateUpdate {
            from_cache: false,
            online_change: std::collections::BTreeMap::from([(exit_a.id, false)]),
            ..Default::default()
        }))
        .await
        .unwrap();

        tokio::time::timeout(Duration::from_secs(2), async {
            while active_exit_rx.borrow().as_ref() != Some(&exit_b.stable_id) {
                active_exit_rx.changed().await.unwrap();
            }
        })
        .await
        .expect("liveness_only OnlineChange must fail over ExitNodeSelector::Auto from exit-a to exit-b");
    }

    #[tokio::test]
    async fn parked_route_updater_releases_magicsock_and_env_on_shutdown() {
        use crate::{
            actor::Spawn as _,
            dataplane::DataplaneActor,
            env::{Env, ForwarderConfig},
        };

        let keys = ts_keys::NodeState::generate();
        let (sd_tx, sd_rx) = watch::channel(false);
        let fwd_cfg = ForwarderConfig::from_control_config(&ts_control::Config::default());
        let (env, pref_cells) = Env::new_with_runtime_txs(keys, sd_rx, fwd_cfg);
        let crate::env::RuntimePrefCells {
            auto_exit,
            exit_node: exit_node_tx,
            ..
        } = pref_cells;

        let dp = DataplaneActor::spawn(env.clone());
        let (_home_tx, home_rx) = watch::channel(None);
        let mderp = Multiderp::spawn((env.clone(), dp.clone(), home_rx.clone()));
        let direct = DirectManager::spawn((env.clone(), dp.clone(), mderp.clone()));
        let (active_exit_tx, _active_exit_rx) = watch::channel(None);
        let (sr_tx, sr_rx) = watch::channel(None);
        let updater = RouteUpdater::spawn((
            mderp.clone(),
            direct.clone(),
            env.clone(),
            OverlayTransportId(0),
            OverlayTransportId(1),
            active_exit_tx,
            auto_exit,
            home_rx,
            sr_rx,
            false,
        ));

        let sock_arc = direct
            .ask(direct::SockHandle)
            .await
            .expect("DirectManager alive")
            .expect("MagicSock bound");
        let weak_sock = Arc::downgrade(&sock_arc);
        drop(sock_arc);
        let weak_hook = Arc::downgrade(&env.auth_udp_rx_hook);
        tokio::task::yield_now().await;

        sd_tx.send_replace(true);
        let bus = env.bus.clone();
        drop((env, exit_node_tx, sr_tx));
        let _ = updater.stop_gracefully().await;
        let _ = direct.stop_gracefully().await;
        let _ = mderp.stop_gracefully().await;
        let _ = dp.stop_gracefully().await;
        let _ = bus.stop_gracefully().await;
        updater.wait_for_shutdown().await;
        direct.wait_for_shutdown().await;
        mderp.wait_for_shutdown().await;
        dp.wait_for_shutdown().await;
        bus.wait_for_shutdown().await;
        drop((updater, direct, mderp, dp, bus));

        tokio::time::timeout(Duration::from_secs(1), async {
            while weak_sock.upgrade().is_some() || weak_hook.upgrade().is_some() {
                tokio::task::yield_now().await;
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("parked RouteUpdater background loop must exit on shutdown and drop MagicSock + Env (no UDP socket FD leak across keel down/up)");
    }
}
