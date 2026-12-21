use std::sync::Arc;

use ts_bart::{RoutingTable, Table};
use ts_transport::PeerId;

use crate::{
    Error,
    actor::{Actor, ActorRef, Context, Message},
    env::Env,
    peer_tracker::PeerState,
};

pub struct SourceFilterUpdater {
    env: Env,
    last_peer_state: Option<Arc<PeerState>>,
    last_self_node: Option<ts_control::Node>,
}

impl Actor for SourceFilterUpdater {
    type Args = Env;
    type Error = Error;

    async fn on_start(env: Self::Args, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        env.subscribe::<Arc<PeerState>>(&slf).await?;
        env.subscribe::<Arc<ts_control::StateUpdate>>(&slf).await?;
        env.subscribe::<crate::route_updater::ActiveExitNode>(&slf)
            .await?;

        Ok(Self {
            env,
            last_peer_state: None,
            last_self_node: None,
        })
    }
}

#[derive(Clone)]
pub struct SourceFilterState {
    pub table: Arc<Table<Option<PeerId>>>,
    pub peer_caps: Arc<ts_dataplane::PeerCapsMap>,
}

impl SourceFilterUpdater {
    async fn rebuild_and_publish(&self, state_update: &PeerState) {
        let mut src_filter = Table::default();
        let mut peer_caps = ts_dataplane::PeerCapsMap::new();

        let self_expired_or_unsigned = self
            .last_self_node
            .as_ref()
            .is_some_and(|n| n.expired || n.unsigned_peer_api_only);
        if self_expired_or_unsigned {
            if let Err(e) = self
                .env
                .publish(SourceFilterState {
                    table: Arc::new(src_filter),
                    peer_caps: Arc::new(peer_caps),
                })
                .await
            {
                tracing::error!(error = %e, "publishing empty source filter state for expired self");
            }
            return;
        }

        let local_tn = state_update.peers.local_tailnet();
        let mut ordered_peers: Vec<(&PeerId, &ts_control::Node)> = state_update
            .peers
            .peers()
            .iter()
            .filter(|(id, n)| {
                !n.expired
                    && !n.unsigned_peer_api_only
                    && state_update.peers.is_tunnel_peer_owner(**id)
            })
            .collect();
        ordered_peers.sort_by_key(|(_, n)| (n.in_local_tailnet(local_tn), n.stable_id.0.as_str()));

        // Resolve the exit-node selector against the live peer set once via `Env::resolve_exit_node`
        // so `ExitNodeSelector::Auto` reads `RouteUpdater`'s exact `auto_exit_rx` choice.
        let exit_node_id = self
            .env
            .resolve_exit_node_in_tailnet(ordered_peers.iter().map(|(_, n)| *n), local_tn);

        let self_owns_ip = |ip: core::net::IpAddr| -> bool {
            self.last_self_node.as_ref().is_some_and(|me| {
                let pfx = match ip {
                    core::net::IpAddr::V4(v4) => ipnet::IpNet::V4(ipnet::Ipv4Net::from(v4)),
                    core::net::IpAddr::V6(v6) => ipnet::IpNet::V6(ipnet::Ipv6Net::from(v6)),
                };
                me.is_self_address(&pfx)
                    || ip == core::net::IpAddr::V4(me.tailnet_address.ipv4.addr())
                    || ip == core::net::IpAddr::V6(me.tailnet_address.ipv6.addr())
            })
        };

        let local_ipv6_exit_approved = self.last_self_node.as_ref().is_some_and(|n| {
            n.advertises_exit_v6()
                && crate::route_updater::is_locally_advertised_exit(
                    &ipnet::IpNet::V6(ipnet::Ipv6Net::default()),
                    &self.env.forward_routes_rx.borrow(),
                )
        });
        let allow_v6_notch = self.env.enable_ipv6 || local_ipv6_exit_approved;
        // Pre-peer notch-outs prevent an exit node's `/0` or `/1` from sourcing CGNAT/ULA or
        // forbidden host-local/cloud-infrastructure traffic (`Red-Team 3 #1`).
        for pfx in ts_control::overlay_notch_out_prefixes(allow_v6_notch) {
            src_filter.insert(pfx, None);
        }

        for (id, node) in ordered_peers {
            if !node.cap_map.is_empty() {
                let caps: Arc<[String]> = node.cap_map.keys().cloned().collect::<Vec<_>>().into();
                for addr_net in &node.addresses {
                    let ip = addr_net.addr();
                    let host_len = if ip.is_ipv4() { 32 } else { 128 };
                    if addr_net.prefix_len() == host_len
                        && !ip.is_unspecified()
                        && !self_owns_ip(ip)
                        && state_update.peers.has(&ip) == Some(*id)
                    {
                        peer_caps.insert((*id, ip), Arc::clone(&caps));
                    }
                }
                let v4_net = node.tailnet_address.ipv4;
                let v4_ip = std::net::IpAddr::V4(v4_net.addr());
                if v4_net.prefix_len() == 32
                    && !v4_net.addr().is_unspecified()
                    && !self_owns_ip(v4_ip)
                    && state_update.peers.has(&v4_ip) == Some(*id)
                {
                    peer_caps.insert((*id, v4_ip), Arc::clone(&caps));
                }
                let v6_net = node.tailnet_address.ipv6;
                let v6_ip = std::net::IpAddr::V6(v6_net.addr());
                if v6_net.prefix_len() == 128
                    && !v6_net.addr().is_unspecified()
                    && !self_owns_ip(v6_ip)
                    && state_update.peers.has(&v6_ip) == Some(*id)
                {
                    peer_caps.insert((*id, v6_ip), Arc::clone(&caps));
                }
            }
            // Inbound source validation. This MUST use the same filtered set as the outbound
            // route table in `route_updater.rs` (both call `Node::routes_to_install` with the same
            // `env.accept_routes()` and the exit node resolved from `env.resolve_exit_node`), so a
            // peer can only source traffic from the exact subnets we route to it.
            for route in node.routes_to_install(self.env.accept_routes(), exit_node_id.as_ref()) {
                // Retain peers' `/128` self IPv6 addresses when local IPv6 exit is approved so
                // `ForwarderActor::reject_ipv6` TCP RST / ICMPv6 replies pass inbound/outbound
                // checks even when `!enable_ipv6` (`[M-10]`).
                let allow_reject_v6_host = local_ipv6_exit_approved
                    && matches!(route, ipnet::IpNet::V6(v6) if v6.prefix_len() == 128 && node.is_self_address(route));
                if !self.env.enable_ipv6
                    && matches!(route, ipnet::IpNet::V6(_))
                    && !allow_reject_v6_host
                {
                    continue;
                }
                // Same forbidden-prefix gate as the outbound table in `route_updater.rs`.
                if ts_control::is_forbidden_non_exit_prefix(route) {
                    continue;
                }
                let is_host_prefix = matches!(route, ipnet::IpNet::V4(v4) if v4.prefix_len() == 32)
                    || matches!(route, ipnet::IpNet::V6(v6) if v6.prefix_len() == 128);
                if self
                    .last_self_node
                    .as_ref()
                    .is_some_and(|me| me.is_self_address(route))
                    || (is_host_prefix && self_owns_ip(route.addr()))
                {
                    continue;
                }
                if is_host_prefix {
                    let addr_owner = state_update
                        .peers
                        .has(&route.addr())
                        .filter(|o| state_update.peers.is_tunnel_peer_owner(*o));
                    if addr_owner.is_some_and(|owner| owner != *id) {
                        continue;
                    }
                    let is_service_vip = node
                        .service_vips
                        .values()
                        .flatten()
                        .any(|vip| *vip == route.addr());
                    if node.is_self_address(route) && !is_service_vip && addr_owner != Some(*id) {
                        continue;
                    }
                } else if node.is_self_address(route)
                    && state_update
                        .peers
                        .has(&route.addr())
                        .filter(|o| state_update.peers.is_tunnel_peer_owner(*o))
                        != Some(*id)
                {
                    continue;
                }
                src_filter.insert(route.to_owned(), Some(*id));
            }
        }

        // Unconditionally notch out self addresses and service VIPs after peer routes.
        if let Some(me) = self.last_self_node.as_ref() {
            let mut notch_self = |pfx: ipnet::IpNet| {
                if !allow_v6_notch && matches!(pfx, ipnet::IpNet::V6(_)) {
                    return;
                }
                src_filter.insert(pfx, None);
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

        tracing::trace!(updated_source_filter = ?src_filter);

        if let Err(e) = self
            .env
            .publish(SourceFilterState {
                table: Arc::new(src_filter),
                peer_caps: Arc::new(peer_caps),
            })
            .await
        {
            tracing::error!(error = %e, "publishing source filter state");
        }
    }
}

impl Message<Arc<PeerState>> for SourceFilterUpdater {
    type Reply = ();

    async fn handle(
        &mut self,
        state_update: Arc<PeerState>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        self.rebuild_and_publish(&state_update).await;
        self.last_peer_state = Some(state_update);
    }
}

impl Message<Arc<ts_control::StateUpdate>> for SourceFilterUpdater {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: Arc<ts_control::StateUpdate>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        if let Some(node) = msg.node.as_ref() {
            self.last_self_node = Some(node.clone());
            if let Some(ref state) = self.last_peer_state {
                self.rebuild_and_publish(state).await;
            }
        }
    }
}

impl Message<crate::route_updater::ActiveExitNode> for SourceFilterUpdater {
    type Reply = ();

    async fn handle(
        &mut self,
        _msg: crate::route_updater::ActiveExitNode,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        if let Some(ref state) = self.last_peer_state {
            self.rebuild_and_publish(state).await;
        }
    }
}

impl Message<crate::route_updater::RefreshAdvertisedRoutes> for SourceFilterUpdater {
    type Reply = ();

    async fn handle(
        &mut self,
        _msg: crate::route_updater::RefreshAdvertisedRoutes,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        if let Some(ref state) = self.last_peer_state {
            self.rebuild_and_publish(state).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use ts_control::{Node, StableNodeId, TailnetAddress};

    use super::*;

    fn subnet_router_node() -> Node {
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
            node_key: ts_keys::NodePrivateKey::from([0x55u8; 32]).public_key(),
            node_key_expiry: None,
            expired: false,
            online: None,
            last_seen: None,
            machine_key: None,
            disco_key: None,
            // Own tailnet addresses plus an advertised LAN subnet.
            accepted_routes: vec![
                "100.64.0.7/32".parse().unwrap(),
                "fd7a:115c:a1e0::7/128".parse().unwrap(),
                "192.168.1.0/24".parse().unwrap(),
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

    /// Build the source-filter table the same way the `Arc<PeerState>` handler does, for a single
    /// peer, under the given `accept_routes` and exit-node selection.
    fn build_table(
        node: &Node,
        accept_routes: bool,
        exit_node: Option<&StableNodeId>,
    ) -> Table<Option<PeerId>> {
        let mut t = Table::default();
        for pfx in ts_control::overlay_notch_out_prefixes(true) {
            t.insert(pfx, None);
        }
        for route in node.routes_to_install(accept_routes, exit_node) {
            t.insert(route.to_owned(), Some(PeerId(node.id as u32)));
        }
        t
    }

    #[test]
    fn subnet_source_rejected_unless_accept_routes() {
        let node = subnet_router_node();
        let peer = PeerId(node.id as u32);

        // accept_routes off: the peer may source its own tailnet addresses, but a packet sourced
        // from inside its advertised subnet is NOT attributable to it (anti-spoof, fail-closed).
        let off = build_table(&node, false, None);
        assert_eq!(off.lookup("100.64.0.7".parse().unwrap()), Some(&Some(peer)));
        assert_eq!(
            off.lookup("fd7a:115c:a1e0::7".parse().unwrap()),
            Some(&Some(peer))
        );
        assert_eq!(off.lookup("192.168.1.5".parse().unwrap()), None);

        // accept_routes on: the peer may now source the advertised subnet too.
        let on = build_table(&node, true, None);
        assert_eq!(on.lookup("192.168.1.5".parse().unwrap()), Some(&Some(peer)));
    }

    /// Guards the runtime accept-routes toggle (`Device::set_accept_routes` → the `Env::accept_routes`
    /// watch cell). Against a FIXED peer set, re-filtering after a flip must ADD the advertised subnet
    /// on ON and REMOVE it on OFF — the anti-leak removal direction, in lock-step with the route
    /// table (both rebuild from the same `routes_to_install` against the same live cell). The peer's
    /// own tailnet address stays reachable regardless. Pure (no `Env` / network) — the network-free
    /// analog of flipping the cell, mirroring `exit_node_selector_change_reresolves_to_different_peer`.
    #[test]
    fn accept_routes_toggle_adds_then_removes_subnet_source() {
        let node = subnet_router_node();
        let peer = PeerId(node.id as u32);
        let subnet_host = "192.168.1.5".parse().unwrap();
        let own_addr = "100.64.0.7".parse().unwrap();

        // ON: the advertised subnet source is attributable to the peer.
        let on = build_table(&node, true, None);
        assert_eq!(on.lookup(subnet_host), Some(&Some(peer)));
        assert_eq!(on.lookup(own_addr), Some(&Some(peer)));

        // Flip OFF (same fixed node): the subnet source is REMOVED from the filter (the anti-leak
        // removal — never accept a source for a route we no longer install), own addr kept.
        let off = build_table(&node, false, None);
        assert_eq!(
            off.lookup(subnet_host),
            None,
            "flip OFF removes the subnet from the source filter"
        );
        assert_eq!(
            off.lookup(own_addr),
            Some(&Some(peer)),
            "the peer's own tailnet addr is always reachable"
        );

        // Flip back ON: re-widens (repeatable / idempotent toggling).
        let on_again = build_table(&node, true, None);
        assert_eq!(
            on_again.lookup(subnet_host),
            Some(&Some(peer)),
            "OFF→ON re-installs the subnet source"
        );
    }

    /// A peer advertising a default route may only source arbitrary internet IPs when it is the
    /// selected exit node — the inbound source filter is coupled to the outbound route table.
    fn exit_router_node() -> Node {
        let mut n = subnet_router_node();
        n.stable_id = StableNodeId("exit1".to_string());
        n.accepted_routes = vec![
            "100.64.0.7/32".parse().unwrap(),
            "fd7a:115c:a1e0::7/128".parse().unwrap(),
            "0.0.0.0/0".parse().unwrap(),
            "::/0".parse().unwrap(),
        ];
        n
    }

    #[test]
    fn internet_source_rejected_unless_peer_is_exit_node() {
        let node = exit_router_node();
        let peer = PeerId(node.id as u32);
        let arbitrary_internet_ip = "8.8.8.8".parse().unwrap();

        // No exit node selected: the peer may source its own tailnet address, but NOT an arbitrary
        // internet IP — return traffic from the internet is not attributable to it (fail-closed).
        let none = build_table(&node, false, None);
        assert_eq!(
            none.lookup("100.64.0.7".parse().unwrap()),
            Some(&Some(peer))
        );
        assert_eq!(none.lookup(arbitrary_internet_ip), None);

        // A different peer is the exit node: this peer still may not source internet IPs.
        let other = StableNodeId("exit2".to_string());
        let other_sel = build_table(&node, false, Some(&other));
        assert_eq!(other_sel.lookup(arbitrary_internet_ip), None);

        // This peer is the selected exit node: it may now source arbitrary internet IPs (return
        // traffic), matched by its installed default route, while CGNAT/ULA/forbidden stay notched.
        let me = StableNodeId("exit1".to_string());
        let sel = build_table(&node, false, Some(&me));
        assert_eq!(sel.lookup(arbitrary_internet_ip), Some(&Some(peer)));
        assert_eq!(sel.lookup("100.64.99.99".parse().unwrap()), Some(&None));
        assert_eq!(sel.lookup("169.254.169.254".parse().unwrap()), Some(&None));
        assert_eq!(
            sel.lookup("fd7a:115c:a1e0::53".parse().unwrap()),
            Some(&None)
        );
    }

    /// End-to-end of the runtime path: an `ExitNodeSelector` (by IP or name) is resolved against
    /// the peer set first, then fed to `routes_to_install` — exactly as the `Arc<PeerState>`
    /// handler does. Proves IP/name selection actually installs the exit peer's default route.
    fn build_table_resolved(
        node: &Node,
        accept_routes: bool,
        selector: Option<&ts_control::ExitNodeSelector>,
    ) -> Table<Option<PeerId>> {
        let peers = [node.clone()];
        let resolved = selector.and_then(|s| s.resolve(peers.iter()));
        let mut t = Table::default();
        for pfx in ts_control::overlay_notch_out_prefixes(true) {
            t.insert(pfx, None);
        }
        for route in node.routes_to_install(accept_routes, resolved.as_ref()) {
            t.insert(route.to_owned(), Some(PeerId(node.id as u32)));
        }
        t
    }

    /// A second exit-advertising peer with a distinct stable id / IP, so we can prove that
    /// *changing* the selector re-resolves to a *different* peer against a fixed peer set.
    fn exit_router_node_2() -> Node {
        let mut n = exit_router_node();
        n.id = 2;
        n.stable_id = StableNodeId("exit2".to_string());
        n.hostname = "router2".to_string();
        // The whole assigned list moves with the identity projection derived from it. Leaving the
        // cloned `.7` behind would credit this node with a prefix control gave the *other* peer.
        n.addresses = vec![
            "100.64.0.8/32".parse().unwrap(),
            "fd7a:115c:a1e0::8/128".parse().unwrap(),
        ];
        n.tailnet_address = TailnetAddress {
            ipv4: "100.64.0.8/32".parse().unwrap(),
            ipv6: "fd7a:115c:a1e0::8/128".parse().unwrap(),
        };
        n.accepted_routes = vec![
            "100.64.0.8/32".parse().unwrap(),
            "fd7a:115c:a1e0::8/128".parse().unwrap(),
            "0.0.0.0/0".parse().unwrap(),
            "::/0".parse().unwrap(),
        ];
        n
    }

    /// Build the whole-tailnet source-filter table exactly as the `Arc<PeerState>` handler does:
    /// resolve the selector ONCE against the full peer set, then attribute each peer's
    /// `routes_to_install` (under that one resolved exit) into the table. This is the path the
    /// runtime re-runs whenever the `env.exit_node` watch cell changes — so calling it twice with
    /// two different selectors is the network-free equivalent of `set_exit_node` flipping the cell.
    fn build_table_resolved_multi(
        peers: &[Node],
        accept_routes: bool,
        selector: Option<&ts_control::ExitNodeSelector>,
    ) -> Table<Option<PeerId>> {
        let resolved = selector.and_then(|s| s.resolve(peers.iter()));
        let mut t = Table::default();
        for pfx in ts_control::overlay_notch_out_prefixes(true) {
            t.insert(pfx, None);
        }
        for node in peers {
            for route in node.routes_to_install(accept_routes, resolved.as_ref()) {
                t.insert(route.to_owned(), Some(PeerId(node.id as u32)));
            }
        }
        t
    }

    /// Guards runtime exit-node switching (`Device::set_exit_node` -> `Env::exit_node` watch cell).
    /// Against a FIXED two-exit peer set, re-resolving with a CHANGED selector must attribute the
    /// internet source to the newly-selected peer and no longer to the old one. A regression that
    /// caches a resolved snapshot instead of re-reading the cell would keep returning the first
    /// peer here and fail. Pure: no Env, no network, no tokio.
    #[test]
    fn exit_node_selector_change_reresolves_to_different_peer() {
        use ts_control::ExitNodeSelector;

        let exit1 = exit_router_node(); // id 1, "exit1", 100.64.0.7
        let exit2 = exit_router_node_2(); // id 2, "exit2", 100.64.0.8
        let peers = [exit1.clone(), exit2.clone()];
        let peer1 = PeerId(exit1.id as u32);
        let peer2 = PeerId(exit2.id as u32);
        let arbitrary_internet_ip = "8.8.8.8".parse().unwrap();

        // Selector A -> exit1: internet source attributed to exit1, NOT exit2.
        let a = build_table_resolved_multi(
            &peers,
            false,
            Some(&ExitNodeSelector::Ip("100.64.0.7".parse().unwrap())),
        );
        assert_eq!(a.lookup(arbitrary_internet_ip), Some(&Some(peer1)));
        assert_eq!(a.lookup("100.64.0.8".parse().unwrap()), Some(&Some(peer2))); // exit2 still sources only its own tailnet addr
        assert_ne!(a.lookup(arbitrary_internet_ip), Some(&Some(peer2)));

        // Selector B -> exit2 (same fixed peer set): internet source now exit2, NOT exit1.
        let b = build_table_resolved_multi(
            &peers,
            false,
            Some(&ExitNodeSelector::StableId(StableNodeId("exit2".into()))),
        );
        assert_eq!(b.lookup(arbitrary_internet_ip), Some(&Some(peer2)));
        assert_ne!(b.lookup(arbitrary_internet_ip), Some(&Some(peer1)));

        // None -> fail-closed: NEITHER peer is the internet source (no `/0` source admitted).
        let none = build_table_resolved_multi(&peers, false, None);
        assert_eq!(none.lookup(arbitrary_internet_ip), None);
        // Each peer still sources only its own tailnet address.
        assert_eq!(
            none.lookup("100.64.0.7".parse().unwrap()),
            Some(&Some(peer1))
        );
        assert_eq!(
            none.lookup("100.64.0.8".parse().unwrap()),
            Some(&Some(peer2))
        );
    }

    /// `exit_router_node_2` renumbers a clone of the `.7` router to `.8`, so its `addresses` (Go
    /// `Node.Addresses` — the prefixes control assigned *this* node) must move with it. A stale
    /// `.7` left in that list credits this peer with the other peer's address, and because
    /// `Node::is_router` asks "does this node route anything besides its own addresses" of exactly
    /// that list, it also reads a peer advertising nothing but its own prefixes as a router.
    #[test]
    fn renumbered_exit_fixture_owns_the_addresses_it_is_assigned() {
        let exit2 = exit_router_node_2();
        let own = vec![
            ipnet::IpNet::V4(exit2.tailnet_address.ipv4),
            ipnet::IpNet::V6(exit2.tailnet_address.ipv6),
        ];

        // Strip the advertised default routes: what is left is this node's own assigned prefixes
        // and nothing else, which is the definition of "not a router".
        let mut plain = exit2.clone();
        plain.accepted_routes = own.clone();
        assert!(
            !plain.is_router(),
            "a peer advertising only the prefixes it was assigned is not a router"
        );

        assert_eq!(
            exit2.addresses, own,
            "the assigned list follows the renumber"
        );
        assert!(
            !exit2.addresses.contains(&"100.64.0.7/32".parse().unwrap()),
            "the .7 peer's address stays the .7 peer's"
        );
    }

    #[test]
    fn exit_node_selected_by_ip_or_name_installs_default_route() {
        use ts_control::ExitNodeSelector;

        let node = exit_router_node(); // stable_id "exit1", tailnet ipv4 100.64.0.7
        let peer = PeerId(node.id as u32);
        let arbitrary_internet_ip = "8.8.8.8".parse().unwrap();

        // Selected by tailnet IP: resolves to this peer, default route installed.
        let by_ip = build_table_resolved(
            &node,
            false,
            Some(&ExitNodeSelector::Ip("100.64.0.7".parse().unwrap())),
        );
        assert_eq!(by_ip.lookup(arbitrary_internet_ip), Some(&Some(peer)));

        // Selected by MagicDNS name (the helper's hostname is "router" in tailnet "ts.net").
        let by_name = build_table_resolved(
            &node,
            false,
            Some(&ExitNodeSelector::Name("router.ts.net".into())),
        );
        assert_eq!(by_name.lookup(arbitrary_internet_ip), Some(&Some(peer)));

        // A non-matching IP selector resolves to None => fail-closed, no internet source allowed.
        let by_wrong_ip = build_table_resolved(
            &node,
            false,
            Some(&ExitNodeSelector::Ip("100.64.0.99".parse().unwrap())),
        );
        assert_eq!(by_wrong_ip.lookup(arbitrary_internet_ip), None);
    }
}
