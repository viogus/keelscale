//! Built-in UDP Peer Relay server lifecycle, `tailscale.com/cap/relay` ACL authorization, and
//! active client-side DERP `0x08`→`0x09`→`0x07` (`CallMeMaybeVia`) path discovery for
//! [`DirectManager`].

use core::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, RwLock},
};

use tokio::sync::watch;
use ts_capability::peer::Name as PeerCapName;
use ts_keys::{DiscoPrivateKey, DiscoPublicKey, NodePublicKey};
use ts_magicsock::{
    DynamicRelayIps, MagicSock, PathPolicy, PeerUdpPathSummary, RelayAllocAuthorizer,
    UdpRelayServer,
};
use ts_transport::PeerId;

use super::{DiscoRelay, discovery_now, poisoned_read};
use crate::{packetfilter::CapGrants, peer_tracker::PeerDb};

/// Cadence on which active peers wanting a Peer Relay path request endpoint allocations (`0x08`).
const RELAY_ALLOC_TICK: Duration = Duration::from_secs(2);

/// Runtime actor message updating the built-in UDP Peer Relay server (`keel set --relay-server-port`).
#[derive(Debug, Clone)]
pub struct ConfigureRelayServer {
    pub port: Option<u16>,
    pub static_endpoints: Vec<SocketAddr>,
}

/// Runtime actor message updating smart UDP path-selection policy & cost knobs.
#[derive(Debug, Clone, Copy)]
pub struct ConfigurePathPolicy {
    pub policy: PathPolicy,
    pub relay_cost_permille: Option<u32>,
    pub allow_private_relay_addrs: bool,
}

/// Query per-peer active UDP leg summaries (`Direct` or `PeerRelay`, EWMA RTT, loss %, score).
#[derive(Debug, Clone)]
pub struct PeerUdpPaths {
    pub ids: Vec<PeerId>,
}

/// Build the fail-closed `RelayAllocAuthorizer` installed on `MagicSock` to gate inbound DERP
/// `AllocateUDPRelayEndpointRequest` (`0x08`) messages on `tailscale.com/cap/relay` `CapGrant`s.
pub(super) fn build_relay_alloc_authorizer(
    peer_db: Arc<RwLock<Option<Arc<PeerDb>>>>,
    self_node: Arc<RwLock<Option<ts_control::Node>>>,
    cap_grants_rx: watch::Receiver<CapGrants>,
) -> RelayAllocAuthorizer {
    Arc::new(move |requester_node_key, client_disco| {
        let (requester, other_alive) = {
            let db = poisoned_read(&peer_db);
            let Some(db) = db.as_ref() else {
                return false;
            };
            let Some((_, req)) = db.get(requester_node_key) else {
                return false;
            };
            let req = req.clone();
            let Some(req_disco) = req.disco_key else {
                return false;
            };
            let [a, b] = *client_disco;
            if a == b {
                return false;
            }
            let other_disco = if a == req_disco {
                b
            } else if b == req_disco {
                a
            } else {
                return false;
            };
            let other_ok = db.peers().values().any(|p| {
                !p.expired && !p.unsigned_peer_api_only && p.disco_key == Some(other_disco)
            });
            (req, other_ok)
        };
        if requester.expired || requester.unsigned_peer_api_only || !other_alive {
            return false;
        }
        let me = poisoned_read(&self_node).clone();
        let Some(me) = me else {
            return false;
        };
        let grants = cap_grants_rx.borrow().clone();
        node_grants_cap(&grants, &requester, &me, PeerCapName::RELAY.as_ref())
    })
}

/// Immediately prune any active `UdpRelayServer` VNI sessions whose peers were removed, expired,
/// marked `unsigned_peer_api_only`, or lost `tailscale.com/cap/relay` authorization.
pub(super) fn revalidate_relay_server_sessions(
    sock: &MagicSock,
    peer_db: &RwLock<Option<Arc<PeerDb>>>,
    self_node: &RwLock<Option<ts_control::Node>>,
    cap_grants_rx: &watch::Receiver<CapGrants>,
) {
    if sock.relay_server().is_none() {
        return;
    }
    let me = poisoned_read(self_node).clone();
    let db = poisoned_read(peer_db).clone();
    let grants = cap_grants_rx.borrow().clone();
    let (Some(me), Some(db)) = (me, db) else {
        sock.retain_relay_server_sessions(|_| false);
        return;
    };
    sock.retain_relay_server_sessions(|[a, b]| {
        if a == b {
            return false;
        }
        let mut node_a = None;
        let mut node_b = None;
        for p in db.peers().values() {
            if p.expired || p.unsigned_peer_api_only {
                continue;
            }
            if p.disco_key == Some(a) {
                node_a = Some(p);
            } else if p.disco_key == Some(b) {
                node_b = Some(p);
            }
        }
        let (Some(na), Some(nb)) = (node_a, node_b) else {
            return false;
        };
        node_grants_cap(&grants, na, &me, PeerCapName::RELAY.as_ref())
            || node_grants_cap(&grants, nb, &me, PeerCapName::RELAY.as_ref())
    });
}

fn node_usable_ips(node: &ts_control::Node) -> Vec<IpAddr> {
    let mut out = Vec::with_capacity(2);
    let v4 = IpAddr::V4(node.tailnet_address.ipv4.addr());
    if !v4.is_unspecified() {
        out.push(v4);
    }
    let v6 = IpAddr::V6(node.tailnet_address.ipv6.addr());
    if !v6.is_unspecified() {
        out.push(v6);
    }
    out
}

/// Whether `grants` authorizes `src_node -> dst_node` for `cap_name`.
pub(super) fn node_grants_cap(
    grants: &[ts_packetfilter::serde_state::CapGrant],
    src_node: &ts_control::Node,
    dst_node: &ts_control::Node,
    cap_name: &str,
) -> bool {
    for src_ip in node_usable_ips(src_node) {
        for dst_ip in node_usable_ips(dst_node) {
            let caps = ts_packetfilter::serde_state::caps_for(grants, src_ip, dst_ip, |c| {
                src_node.has_node_attr(c)
            });
            if caps.contains_key(cap_name) {
                return true;
            }
        }
    }
    false
}

/// Start, update, or stop the `UdpRelayServer` attached to `sock`.
pub(super) async fn apply_relay_server_config(
    sock: &Arc<MagicSock>,
    our_disco: &DiscoPrivateKey,
    enable_ipv6: bool,
    port: Option<u16>,
    static_endpoints: Vec<SocketAddr>,
) -> Result<(), std::io::Error> {
    let target_port = port.filter(|p| *p != 0);
    let Some(target_port) = target_port else {
        if sock.relay_server().is_some() {
            sock.set_relay_server(None);
            tracing::info!("stopped built-in UDP peer relay server");
        }
        return Ok(());
    };

    if let Some(existing) = sock.relay_server()
        && existing.port() == target_port
    {
        existing.set_static_endpoints(static_endpoints);
        return Ok(());
    }

    // Release any previous socket first so rebinding or switching ports never collides with self.
    sock.set_relay_server(None);
    let weak_sock = Arc::downgrade(sock);
    let dyn_ips: DynamicRelayIps = Arc::new(move || {
        weak_sock
            .upgrade()
            .map(|s| s.dynamic_relay_ips())
            .unwrap_or_default()
    });
    let srv = UdpRelayServer::bind(
        target_port,
        enable_ipv6,
        our_disco.clone(),
        static_endpoints,
        dyn_ips,
    )
    .await?;
    tracing::info!(
        addr = %srv.local_addr(),
        "built-in UDP peer relay server listening"
    );
    sock.set_relay_server(Some(srv));
    Ok(())
}

/// Return peers that currently hold a usable UDP leg (`Direct` or `PeerRelay`) on `sock`.
pub(super) fn peers_with_udp_path(
    sock: Option<&MagicSock>,
    peer_db: &RwLock<Option<Arc<PeerDb>>>,
    ids: Vec<PeerId>,
) -> HashSet<PeerId> {
    let mut ready = HashSet::new();
    let Some(sock) = sock else {
        return ready;
    };
    let db = poisoned_read(peer_db);
    let Some(db) = db.as_ref() else {
        return ready;
    };
    for id in ids {
        if let Some((_, node)) = db.get(&id)
            && let Some(disco) = node.disco_key
            && sock.has_udp_path(&disco)
        {
            ready.insert(id);
        }
    }
    ready
}

/// Return live UDP path summaries (`Direct` or `PeerRelay`, EWMA RTT, loss %, effective score)
/// for each peer in `ids` that currently has an active UDP path.
pub(super) fn peer_udp_paths(
    sock: Option<&MagicSock>,
    peer_db: &RwLock<Option<Arc<PeerDb>>>,
    ids: Vec<PeerId>,
) -> HashMap<PeerId, PeerUdpPathSummary> {
    let mut out = HashMap::new();
    let Some(sock) = sock else {
        return out;
    };
    let db = poisoned_read(peer_db);
    let Some(db) = db.as_ref() else {
        return out;
    };
    for id in ids {
        if let Some((_, node)) = db.get(&id)
            && let Some(disco) = node.disco_key
            && let Some(summary) = sock.peer_udp_path_summary(&disco)
        {
            out.insert(id, summary);
        }
    }
    out
}

/// Background task driving active client-side Peer Relay endpoint allocation (`0x08` over DERP)
/// and forwarding queued `CallMeMaybeVia` (`0x07`) announcements once a relay server answers with
/// `0x09`.
pub(super) async fn run_relay_allocator(
    sock: Arc<MagicSock>,
    peer_db: Arc<RwLock<Option<Arc<PeerDb>>>>,
    self_node: Arc<RwLock<Option<ts_control::Node>>>,
    mut cap_grants_rx: watch::Receiver<CapGrants>,
    exit_node_rx: watch::Receiver<Option<ts_control::ExitNodeSelector>>,
    relay: impl DiscoRelay,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut interval = tokio::time::interval(RELAY_ALLOC_TICK);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let via_notify = sock.via_ready_notify();
    let mut relay_cursor: usize = 0;
    let mut tick_count: u64 = 0;

    while !*shutdown.borrow() {
        tokio::select! {
            _ = shutdown.changed() => break,
            changed = cap_grants_rx.changed() => {
                if changed.is_ok() {
                    revalidate_relay_server_sessions(&sock, &peer_db, &self_node, &cap_grants_rx);
                }
            }
            _ = via_notify.notified() => {
                flush_via_announcements(&sock, &relay).await;
            }
            _ = interval.tick() => {
                tick_count = tick_count.wrapping_add(1);
                if tick_count.is_multiple_of(5)
                    && matches!(
                        *exit_node_rx.borrow(),
                        Some(ts_control::ExitNodeSelector::Auto)
                    )
                {
                    warm_auto_exit_candidates(&sock, &peer_db);
                }
                flush_via_announcements(&sock, &relay).await;
                drive_relay_alloc_round(
                    &sock,
                    &peer_db,
                    &self_node,
                    &cap_grants_rx,
                    &relay,
                    &mut relay_cursor,
                )
                .await;
            }
        }
    }
}

fn warm_auto_exit_candidates(sock: &MagicSock, peer_db: &RwLock<Option<Arc<PeerDb>>>) {
    let now = discovery_now();
    let discos: Vec<DiscoPublicKey> = {
        let db = poisoned_read(peer_db);
        let Some(db) = db.as_ref() else {
            return;
        };
        db.peers()
            .values()
            .filter(|n| crate::auto_exit::is_eligible_exit_peer(n))
            .filter_map(|n| n.disco_key)
            .collect()
    };
    for disco in discos {
        sock.note_peer_activity(&disco, now);
    }
}

async fn flush_via_announcements(sock: &MagicSock, relay: &impl DiscoRelay) {
    for via in sock.drain_via_announcements() {
        let region = match via
            .target_region
            .and_then(core::num::NonZeroU32::new)
            .map(ts_derp::RegionId)
        {
            Some(r) => Some(r),
            None => relay.region_for_node(via.target_node).await,
        };
        if let Some(region) = region {
            relay.send_disco(via.target_node, region, via.frame).await;
        }
    }
}

#[derive(Clone)]
struct RelayServerCandidate {
    node_key: NodePublicKey,
    disco: DiscoPublicKey,
    derp_region: Option<ts_derp::RegionId>,
    score_ms: u64,
}

async fn drive_relay_alloc_round(
    sock: &MagicSock,
    peer_db: &RwLock<Option<Arc<PeerDb>>>,
    self_node: &RwLock<Option<ts_control::Node>>,
    cap_grants_rx: &watch::Receiver<CapGrants>,
    relay: &impl DiscoRelay,
    cursor: &mut usize,
) {
    let now = discovery_now();
    let grants = cap_grants_rx.borrow().clone();
    let me = poisoned_read(self_node).clone();

    let (relay_servers, targets) = {
        let db = poisoned_read(peer_db);
        let Some(db) = db.as_ref() else {
            return;
        };

        let any_explicit_peer_relay = db
            .peers()
            .values()
            .any(|n| !n.expired && n.online != Some(false) && n.is_peer_relay());

        let mut servers: Vec<RelayServerCandidate> = db
            .peers()
            .values()
            .filter_map(|node| {
                if node.expired || node.online == Some(false) || !node.cap.is_relay_capable() {
                    return None;
                }
                let disco = node.disco_key?;
                if any_explicit_peer_relay && !node.is_peer_relay() {
                    return None;
                }
                let has_relay_target_cap = me.as_ref().is_some_and(|me_node| {
                    node_grants_cap(&grants, node, me_node, PeerCapName::RELAY_TARGET.as_ref())
                        || node_grants_cap(&grants, me_node, node, PeerCapName::RELAY.as_ref())
                });
                if !node.is_peer_relay() && !has_relay_target_cap {
                    return None;
                }
                let score_ms = sock
                    .peer_udp_path_summary(&disco)
                    .map(|s| s.effective_score_ms)
                    .unwrap_or(u64::MAX / 2);
                Some(RelayServerCandidate {
                    node_key: node.node_key,
                    disco,
                    derp_region: node.derp_region,
                    score_ms,
                })
            })
            .collect();

        if servers.is_empty() {
            return;
        }
        servers.sort_by_key(|s| (s.score_ms, s.node_key));

        let targets: Vec<(NodePublicKey, DiscoPublicKey, Option<ts_derp::RegionId>)> = db
            .peers()
            .values()
            .filter_map(|node| {
                if node.expired || node.online == Some(false) || !node.cap.is_relay_capable() {
                    return None;
                }
                let disco = node.disco_key?;
                if !sock.wants_relay_standby(&disco, now) {
                    return None;
                }
                Some((node.node_key, disco, node.derp_region))
            })
            .collect();

        (servers, targets)
    };

    if targets.is_empty() {
        return;
    }

    for (target_node, target_disco, target_region) in targets {
        let eligible_servers: Vec<&RelayServerCandidate> = relay_servers
            .iter()
            .filter(|srv| srv.node_key != target_node && srv.disco != target_disco)
            .collect();
        if eligible_servers.is_empty() {
            continue;
        }
        let chosen = eligible_servers[*cursor % eligible_servers.len()];
        *cursor = cursor.wrapping_add(1);

        let target_region_u32 = target_region.map(|r| r.0.get());
        let frame = match sock.prepare_relay_alloc_request(
            chosen.disco,
            target_disco,
            target_node,
            target_region_u32,
        ) {
            Ok(Some(f)) => f,
            Ok(None) | Err(_) => continue,
        };

        let srv_region = match chosen.derp_region {
            Some(r) => Some(r),
            None => relay.region_for_node(chosen.node_key).await,
        };
        if let Some(region) = srv_region {
            relay.send_disco(chosen.node_key, region, frame).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use ts_control::{Node, StableNodeId, TailnetAddress};
    use ts_keys::NodePrivateKey;
    use ts_packetfilter::serde_state::CapGrant;

    use super::*;

    fn mk_peer(id: i64, ip: &str, disco: DiscoPublicKey, expired: bool) -> Node {
        let v4: ipnet::Ipv4Net = format!("{ip}/32").parse().unwrap();
        Node {
            id,
            stable_id: StableNodeId(format!("n{id}")),
            hostname: format!("peer{id}"),
            user_id: 0,
            tailnet: Some("ts.net".to_owned()),
            tags: vec![],
            addresses: vec![ipnet::IpNet::V4(v4)],
            tailnet_address: TailnetAddress {
                ipv4: v4,
                ipv6: "fd7a:115c:a1e0::1/128".parse().unwrap(),
            },
            node_key: NodePrivateKey::random().public_key(),
            node_key_expiry: None,
            expired,
            online: Some(true),
            last_seen: None,
            machine_key: None,
            disco_key: Some(disco),
            accepted_routes: vec![ipnet::IpNet::V4(v4)],
            underlay_addresses: vec![],
            derp_region: None,
            cap: ts_capability::CapabilityVersion::CURRENT,
            cap_map: Default::default(),
            peerapi_port: None,
            peerapi_dns_proxy: false,
            is_wireguard_only: false,
            exit_node_dns_resolvers: vec![],
            peer_relay: false,
            ssh_host_keys: vec![],
            service_vips: Default::default(),
            unsigned_peer_api_only: false,
        }
    }

    #[test]
    fn relay_alloc_authorizer_enforces_cap_grant_and_rejects_expired_or_spoofed_peers() {
        let d_req = DiscoPrivateKey::random().public_key();
        let d_dst = DiscoPrivateKey::random().public_key();
        let d_srv = DiscoPrivateKey::random().public_key();

        let req_node = mk_peer(1, "100.64.0.1", d_req, false);
        let dst_node = mk_peer(2, "100.64.0.2", d_dst, false);
        let srv_node = mk_peer(3, "100.64.0.3", d_srv, false);

        let mut db = PeerDb::default();
        let _ = db.upsert(&req_node);
        let _ = db.upsert(&dst_node);
        let peer_db = Arc::new(RwLock::new(Some(Arc::new(db))));
        let self_node = Arc::new(RwLock::new(Some(srv_node)));

        let (grants_tx, grants_rx) = watch::channel(CapGrants::default());
        let auth = build_relay_alloc_authorizer(peer_db.clone(), self_node, grants_rx);

        // 1. Fail-closed when no `tailscale.com/cap/relay` grant exists.
        assert!(!auth(&req_node.node_key, &[d_req, d_dst]));

        // 2. Grant `100.64.0.1 -> 100.64.0.3` `tailscale.com/cap/relay`.
        let mut caps = BTreeMap::new();
        caps.insert(
            PeerCapName::RELAY.as_ref().to_owned(),
            vec!["{}".to_owned()],
        );
        grants_tx.send_replace(Arc::new(vec![CapGrant {
            src_pfxs: vec!["100.64.0.1/32".parse().unwrap()],
            src_node_caps: vec![],
            dst_pfxs: vec!["100.64.0.3/32".parse().unwrap()],
            caps,
        }]));

        assert!(auth(&req_node.node_key, &[d_req, d_dst]));
        // Unauthorized peer `dst_node` requesting allocation must still be denied.
        assert!(!auth(&dst_node.node_key, &[d_dst, d_req]));
        // Requester disco key absent from `client_disco` must be denied.
        let d_unknown = DiscoPrivateKey::random().public_key();
        assert!(!auth(&req_node.node_key, &[d_unknown, d_dst]));
        // Unknown target peer disco key not in netmap must be denied.
        assert!(!auth(&req_node.node_key, &[d_req, d_unknown]));

        // Expired or unsigned Tailnet-Lock target peer in `client_disco` must be denied.
        let mut unsigned_db = PeerDb::default();
        let _ = unsigned_db.upsert(&req_node);
        let mut unsigned_dst = dst_node.clone();
        unsigned_dst.unsigned_peer_api_only = true;
        let _ = unsigned_db.upsert(&unsigned_dst);
        *peer_db.write().unwrap() = Some(Arc::new(unsigned_db));
        assert!(!auth(&req_node.node_key, &[d_req, d_dst]));

        let mut expired_db = PeerDb::default();
        let _ = expired_db.upsert(&req_node);
        let mut expired_dst = dst_node;
        expired_dst.expired = true;
        let _ = expired_db.upsert(&expired_dst);
        *peer_db.write().unwrap() = Some(Arc::new(expired_db));
        assert!(!auth(&req_node.node_key, &[d_req, d_dst]));
    }
}
