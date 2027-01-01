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
    time::Instant,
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

/// Runtime actor message updating the built-in UDP Peer Relay server (`keel set --relay-server-port[s]`).
#[derive(Debug, Clone)]
pub struct ConfigureRelayServer {
    pub port: Option<u16>,
    pub ports: Vec<u16>,
    pub static_endpoints: Vec<SocketAddr>,
}

impl ConfigureRelayServer {
    /// Deduplicated, order-preserving non-zero UDP ports (`ports` when non-empty, else `port`).
    pub fn effective_ports(&self) -> Vec<u16> {
        let mut out = Vec::with_capacity(self.ports.len());
        for &p in &self.ports {
            if p != 0 && !out.contains(&p) {
                out.push(p);
            }
        }
        if out.is_empty()
            && let Some(p) = self.port.filter(|&p| p != 0)
        {
            out.push(p);
        }
        out
    }
}

/// Runtime actor message updating smart UDP path-selection policy & cost knobs.
#[derive(Debug, Clone, Copy)]
pub struct ConfigurePathPolicy {
    pub policy: PathPolicy,
    pub relay_cost_permille: Option<u32>,
    pub allow_private_relay_addrs: bool,
}

/// Runtime actor message updating capability-negotiated UDP FEC mode (`--udp-fec off|auto|on`).
#[derive(Debug, Clone, Copy)]
pub struct ConfigureFecMode {
    pub mode: ts_magicsock::FecMode,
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
        let (requester, req_pid, other_alive) = {
            let db = poisoned_read(&peer_db);
            let Some(db) = db.as_ref() else {
                return false;
            };
            let Some((req_pid, req)) = db.get(requester_node_key) else {
                return false;
            };
            if !db.is_tunnel_peer_owner(req_pid) {
                return false;
            }
            let req = req.clone();
            let Some(req_disco) = req.disco_key else {
                return false;
            };
            let [a, b] = *client_disco;
            if a == b || ts_keys::x25519_keys_share_cofactor(&a.to_bytes(), &b.to_bytes()) {
                return false;
            }
            let other_disco = if a == req_disco {
                b
            } else if b == req_disco {
                a
            } else {
                return false;
            };
            let other_ok = db.peers().iter().any(|(pid, p)| {
                !p.expired
                    && !p.unsigned_peer_api_only
                    && db.is_tunnel_peer_owner(*pid)
                    && p.disco_key == Some(other_disco)
            });
            (req, req_pid, other_ok)
        };
        if requester.expired || requester.unsigned_peer_api_only || !other_alive {
            return false;
        }
        let me = poisoned_read(&self_node).clone();
        let Some(me) = me else {
            return false;
        };
        if me.expired || me.unsigned_peer_api_only {
            return false;
        }
        let db_snap = poisoned_read(&peer_db).clone();
        let Some(db_snap) = db_snap.as_deref() else {
            return false;
        };
        let grants = cap_grants_rx.borrow().clone();
        peer_grants_cap_to_self(
            &grants,
            db_snap,
            &me,
            req_pid,
            &requester,
            PeerCapName::RELAY.as_ref(),
        )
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
    if me.expired || me.unsigned_peer_api_only {
        sock.retain_relay_server_sessions(|_| false);
        return;
    }
    sock.retain_relay_server_sessions(|[a, b]| {
        if a == b || ts_keys::x25519_keys_share_cofactor(&a.to_bytes(), &b.to_bytes()) {
            return false;
        }
        let mut node_a = None;
        let mut node_b = None;
        for (pid, p) in db.peers() {
            if p.expired || p.unsigned_peer_api_only || !db.is_tunnel_peer_owner(*pid) {
                continue;
            }
            if p.disco_key == Some(a) {
                node_a = Some((*pid, p));
            } else if p.disco_key == Some(b) {
                node_b = Some((*pid, p));
            }
        }
        let (Some((pid_a, na)), Some((pid_b, nb))) = (node_a, node_b) else {
            return false;
        };
        peer_grants_cap_to_self(&grants, &db, &me, pid_a, na, PeerCapName::RELAY.as_ref())
            || peer_grants_cap_to_self(&grants, &db, &me, pid_b, nb, PeerCapName::RELAY.as_ref())
    });
}

fn self_usable_ips(node: &ts_control::Node) -> Vec<IpAddr> {
    let mut out = Vec::with_capacity(2);
    if ts_control::is_valid_self_v4_prefix(node.tailnet_address.ipv4) {
        out.push(IpAddr::V4(node.tailnet_address.ipv4.addr()));
    }
    if ts_control::is_valid_self_v6_prefix(node.tailnet_address.ipv6) {
        out.push(IpAddr::V6(node.tailnet_address.ipv6.addr()));
    }
    out
}

fn peer_usable_ips(
    db: &PeerDb,
    me: &ts_control::Node,
    pid: PeerId,
    peer: &ts_control::Node,
) -> Vec<IpAddr> {
    if peer.expired || peer.unsigned_peer_api_only || !db.is_tunnel_peer_owner(pid) {
        return Vec::new();
    }
    let self_ips = self_usable_ips(me);
    self_usable_ips(peer)
        .into_iter()
        .filter(|ip| {
            !self_ips.contains(ip)
                && !me.is_self_address(&ipnet::IpNet::from(*ip))
                && db.has(ip) == Some(pid)
        })
        .collect()
}

fn peer_grants_cap_to_self(
    grants: &[ts_packetfilter::serde_state::CapGrant],
    db: &PeerDb,
    me: &ts_control::Node,
    pid: PeerId,
    peer: &ts_control::Node,
    cap_name: &str,
) -> bool {
    let dst_ips = self_usable_ips(me);
    for src_ip in peer_usable_ips(db, me, pid, peer) {
        for &dst_ip in &dst_ips {
            let caps = ts_packetfilter::serde_state::caps_for(grants, src_ip, dst_ip, |c| {
                peer.has_node_attr(c)
            });
            if caps.contains_key(cap_name) {
                return true;
            }
        }
    }
    false
}

fn self_grants_cap_to_peer(
    grants: &[ts_packetfilter::serde_state::CapGrant],
    db: &PeerDb,
    me: &ts_control::Node,
    pid: PeerId,
    peer: &ts_control::Node,
    cap_name: &str,
) -> bool {
    let src_ips = self_usable_ips(me);
    for &src_ip in &src_ips {
        for dst_ip in peer_usable_ips(db, me, pid, peer) {
            let caps = ts_packetfilter::serde_state::caps_for(grants, src_ip, dst_ip, |c| {
                me.has_node_attr(c)
            });
            if caps.contains_key(cap_name) {
                return true;
            }
        }
    }
    false
}

/// Start, update, or stop the `UdpRelayServer` pool attached to `sock`.
pub(super) async fn apply_relay_server_config(
    sock: &Arc<MagicSock>,
    our_disco: &DiscoPrivateKey,
    enable_ipv6: bool,
    ports: &[u16],
    static_endpoints: Vec<SocketAddr>,
) -> Result<(), std::io::Error> {
    let mut target_ports = Vec::with_capacity(ports.len());
    for &p in ports {
        if p != 0 && !target_ports.contains(&p) {
            target_ports.push(p);
        }
    }
    if target_ports.is_empty() {
        if let Some(prev) = sock.relay_server() {
            sock.set_relay_server(None);
            prev.shutdown().await;
            tracing::info!("stopped built-in UDP peer relay server");
        }
        return Ok(());
    }

    if let Some(existing) = sock.relay_server()
        && existing.ports() == target_ports
    {
        existing.set_allow_private_addrs(sock.allow_private_relay_addrs());
        existing.set_static_endpoints(static_endpoints);
        return Ok(());
    }

    let previous = sock.relay_server();
    let weak_sock = Arc::downgrade(sock);
    let weak_sock_self = Arc::downgrade(sock);
    let dyn_ips: DynamicRelayIps = Arc::new(move || {
        weak_sock
            .upgrade()
            .map(|s| s.dynamic_relay_ips())
            .unwrap_or_default()
    });
    let local_ips: DynamicRelayIps = Arc::new(move || {
        weak_sock_self
            .upgrade()
            .map(|s| s.local_non_loopback_ips())
            .unwrap_or_default()
    });
    let allow_priv = sock.allow_private_relay_addrs();
    let srv = match previous {
        Some(prev) => {
            UdpRelayServer::reconfigure_ports(
                prev,
                &target_ports,
                enable_ipv6,
                our_disco.clone(),
                static_endpoints,
                dyn_ips,
                || sock.set_relay_server(None),
            )
            .await?
        }
        None => {
            UdpRelayServer::bind_ports(
                &target_ports,
                enable_ipv6,
                our_disco.clone(),
                static_endpoints,
                dyn_ips,
            )
            .await?
        }
    };
    srv.set_allow_private_addrs(allow_priv);
    srv.set_local_self_ips(local_ips);
    tracing::info!(
        addr = %srv.local_addr(),
        ports = ?srv.ports(),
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
            && !node.expired
            && !node.unsigned_peer_api_only
            && db.is_tunnel_peer_owner(id)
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
            && !node.expired
            && !node.unsigned_peer_api_only
            && db.is_tunnel_peer_owner(id)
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
    live_self_node_seen: Arc<std::sync::atomic::AtomicBool>,
    mut cap_grants_rx: watch::Receiver<CapGrants>,
    exit_node_rx: watch::Receiver<Option<ts_control::ExitNodeSelector>>,
    relay: impl DiscoRelay,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut interval = tokio::time::interval(RELAY_ALLOC_TICK);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let via_notify = sock.via_ready_notify();
    let standby_notify = sock.relay_standby_notify();
    let mut attempts_by_target: HashMap<DiscoPublicKey, usize> = HashMap::new();
    let mut tick_count: u64 = 0;

    while !*shutdown.borrow() {
        let warm_wake_wait = if live_self_node_seen.load(std::sync::atomic::Ordering::Acquire) {
            sock.next_warm_relay_wake_wait(discovery_now())
        } else {
            None
        };
        tokio::select! {
            _ = shutdown.changed() => break,
            changed = cap_grants_rx.changed() => {
                if changed.is_ok() {
                    revalidate_relay_server_sessions(&sock, &peer_db, &self_node, &cap_grants_rx);
                } else {
                    break;
                }
            }
            _ = via_notify.notified() => {
                if live_self_node_seen.load(std::sync::atomic::Ordering::Acquire) {
                    flush_via_announcements(&sock, &relay).await;
                }
            }
            _ = standby_notify.notified() => {
                if !live_self_node_seen.load(std::sync::atomic::Ordering::Acquire) {
                    continue;
                }
                flush_via_announcements(&sock, &relay).await;
                drive_relay_alloc_round(
                    &sock,
                    &peer_db,
                    &self_node,
                    &cap_grants_rx,
                    &relay,
                    &mut attempts_by_target,
                )
                .await;
            }
            () = async {
                match warm_wake_wait {
                    Some(wait) => tokio::time::sleep(wait).await,
                    None => core::future::pending::<()>().await,
                }
            } => {
                if !live_self_node_seen.load(std::sync::atomic::Ordering::Acquire) {
                    continue;
                }
                flush_via_announcements(&sock, &relay).await;
                drive_relay_alloc_round(
                    &sock,
                    &peer_db,
                    &self_node,
                    &cap_grants_rx,
                    &relay,
                    &mut attempts_by_target,
                )
                .await;
            }
            _ = interval.tick() => {
                if !live_self_node_seen.load(std::sync::atomic::Ordering::Acquire) {
                    continue;
                }
                tick_count = tick_count.wrapping_add(1);
                if tick_count.is_multiple_of(5)
                    && matches!(
                        *exit_node_rx.borrow(),
                        Some(ts_control::ExitNodeSelector::Auto)
                    )
                {
                    warm_auto_exit_candidates(&sock, &peer_db).await;
                }
                flush_via_announcements(&sock, &relay).await;
                drive_relay_alloc_round(
                    &sock,
                    &peer_db,
                    &self_node,
                    &cap_grants_rx,
                    &relay,
                    &mut attempts_by_target,
                )
                .await;
            }
        }
    }
}

async fn warm_auto_exit_candidates(sock: &MagicSock, peer_db: &RwLock<Option<Arc<PeerDb>>>) {
    if sock.only_tcp_443() {
        return;
    }
    let now = discovery_now();
    let discos: Vec<DiscoPublicKey> = {
        let db = poisoned_read(peer_db);
        let Some(db) = db.as_ref() else {
            return;
        };
        let local_tn = db.local_tailnet();
        db.peers()
            .iter()
            .filter(|(pid, n)| {
                db.is_tunnel_peer_owner(**pid)
                    && crate::auto_exit::is_eligible_exit_peer(n)
                    && n.in_local_tailnet(local_tn)
            })
            .filter_map(|(_, n)| n.disco_key)
            .collect()
    };
    let policy = sock.path_policy();
    for disco in discos {
        sock.note_peer_activity(&disco, now);
        if sock.best_addr(&disco).is_none()
            || policy.always_wants_relay_standby()
            || sock.wants_relay_standby(&disco, now)
        {
            drop(sock.wake_dormant_relay_paths_quiet(&disco, now).await);
        }
    }
}

async fn flush_via_announcements(sock: &MagicSock, relay: &impl DiscoRelay) {
    let mut failed = Vec::new();
    for via in sock.drain_via_announcements() {
        let region = match via
            .target_region
            .and_then(core::num::NonZeroU32::new)
            .map(ts_derp::RegionId)
        {
            Some(r) => Some(r),
            None => relay.region_for_node(via.target_node).await,
        };
        let queued = match region {
            Some(region) => {
                relay
                    .send_disco(via.target_node, region, via.frame.clone())
                    .await
            }
            None => false,
        };
        if !queued {
            // A missing region/target will never become deliverable by retrying forever; drop it
            // instead of filling the bounded retry queue with permanently undeliverable frames.
            if region.is_none() {
                tracing::debug!(
                    target = %via.target_node,
                    "dropping CallMeMaybeVia announcement: target region unresolved"
                );
            } else {
                failed.push(via);
            }
        }
    }
    sock.requeue_via_announcements(failed);
}

#[derive(Clone, Debug)]
pub(crate) struct RelayServerCandidate {
    pub(crate) id: String,
    pub(crate) hostname: String,
    pub(crate) node_key: NodePublicKey,
    pub(crate) disco: DiscoPublicKey,
    pub(crate) derp_region: Option<ts_derp::RegionId>,
    pub(crate) score_ms: u64,
    pub(crate) score_source: &'static str,
}

/// Number of distinct candidate relay servers probed in parallel per allocation round so `MagicSock`
/// can compare true 2-hop end-to-end RTT/loss across top transit hubs instead of relying solely on
/// 1st-hop (`client -> relay`) RTT.
const RELAY_RACE_WIDTH: usize = 2;

const UNSCORED_SAME_REGION_SCORE_MS: u64 = u64::MAX / 4;
const UNSCORED_CROSS_REGION_SCORE_MS: u64 = u64::MAX / 2;

/// Deterministic FNV-1a tie-breaker across `(my_node_key, target_disco, server_node_key)` so
/// unscored relay servers never suffer from raw `NodePublicKey` alphabetical bias (`0262...`).
pub(crate) fn relay_tiebreak_hash(
    my_key: Option<&NodePublicKey>,
    target_disco: &DiscoPublicKey,
    server_key: &NodePublicKey,
) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mix = |mut acc: u64, bytes: &[u8]| -> u64 {
        for &b in bytes {
            acc ^= u64::from(b);
            acc = acc.wrapping_mul(0x0100_0000_01b3);
        }
        acc
    };
    if let Some(mk) = my_key {
        h = mix(h, &mk.to_bytes());
    }
    h = mix(h, &target_disco.to_bytes());
    mix(h, &server_key.to_bytes())
}

pub(crate) fn rank_relay_server_score(
    sock: &MagicSock,
    disco: &DiscoPublicKey,
    srv_region: Option<ts_derp::RegionId>,
    my_region: Option<ts_derp::RegionId>,
    now: Instant,
) -> (u64, bool, &'static str) {
    if let Some(live) = sock
        .peer_udp_path_summary(disco)
        .filter(|s| s.leg == ts_magicsock::ActiveUdpLeg::Direct)
    {
        return (live.effective_score_ms, true, "live-direct");
    }
    if let Some(rem) = sock.remembered_direct_score_ms(disco, now) {
        return (rem, true, "remembered-direct");
    }
    if my_region.is_some() && srv_region == my_region {
        (UNSCORED_SAME_REGION_SCORE_MS, false, "unscored-same-region")
    } else {
        (UNSCORED_CROSS_REGION_SCORE_MS, false, "unscored")
    }
}

/// Collect all eligible relay servers in `db` authorized for `me`.
pub(crate) fn collect_relay_server_candidates(
    sock: &MagicSock,
    db: &PeerDb,
    me: Option<&ts_control::Node>,
    grants: &[ts_packetfilter::serde_state::CapGrant],
    now: Instant,
) -> (Vec<RelayServerCandidate>, Vec<DiscoPublicKey>) {
    let my_region = me.and_then(|n| n.derp_region);
    let local_tn = db.local_tailnet();
    let has_relay_cap = |pid: PeerId, node: &ts_control::Node| -> bool {
        me.is_some_and(|me_node| {
            peer_grants_cap_to_self(
                grants,
                db,
                me_node,
                pid,
                node,
                PeerCapName::RELAY_TARGET.as_ref(),
            ) || self_grants_cap_to_peer(
                grants,
                db,
                me_node,
                pid,
                node,
                PeerCapName::RELAY.as_ref(),
            )
        })
    };
    let any_explicit_peer_relay = db.peers().iter().any(|(pid, n)| {
        !n.expired
            && !n.unsigned_peer_api_only
            && db.is_tunnel_peer_owner(*pid)
            && n.online != Some(false)
            && n.in_local_tailnet(local_tn)
            && n.cap.is_relay_capable()
            && n.disco_key.is_some()
            && n.is_peer_relay()
            && has_relay_cap(*pid, n)
    });

    let mut unscored = Vec::new();
    let servers = db
        .peers()
        .iter()
        .filter_map(|(pid, node)| {
            if node.expired
                || node.unsigned_peer_api_only
                || !db.is_tunnel_peer_owner(*pid)
                || node.online == Some(false)
                || !node.in_local_tailnet(local_tn)
                || !node.cap.is_relay_capable()
            {
                return None;
            }
            let disco = node.disco_key?;
            if any_explicit_peer_relay && !node.is_peer_relay() {
                return None;
            }
            if !has_relay_cap(*pid, node) {
                return None;
            }
            let (score_ms, has_direct_score, score_source) =
                rank_relay_server_score(sock, &disco, node.derp_region, my_region, now);
            if !has_direct_score {
                unscored.push(disco);
            }
            Some(RelayServerCandidate {
                id: node.stable_id.0.clone(),
                hostname: node.hostname.clone(),
                node_key: node.node_key,
                disco,
                derp_region: node.derp_region,
                score_ms,
                score_source,
            })
        })
        .collect();
    (servers, unscored)
}

/// Choose up to `RELAY_RACE_WIDTH` (`2`) diverse relay servers for `target_disco`:
/// - Primary: best-ranked candidate at `attempt_idx % len`.
/// - Challenger: when `>= 2` servers exist, prefers a non-degraded server in `target_region`
///   (if different from Primary), else a server in a distinct `derp_region` from Primary, else the
///   next highest-ranked server — ensuring cross-region 2-hop paths race against 1st-hop closest.
pub(super) fn pick_relay_race_pair<'a>(
    ordered: &[&'a RelayServerCandidate],
    degraded_for_target: &[DiscoPublicKey],
    target_region: Option<ts_derp::RegionId>,
    attempt_idx: usize,
) -> Vec<&'a RelayServerCandidate> {
    if ordered.is_empty() {
        return Vec::new();
    }
    let primary_pos = attempt_idx % ordered.len();
    let primary = ordered[primary_pos];
    let mut picks = vec![primary];
    if ordered.len() < 2 || RELAY_RACE_WIDTH < 2 {
        return picks;
    }

    // 1. On initial race (`attempt_idx == 0`), if a non-degraded candidate sits in the target
    //    peer's own home DERP region (and isn't already Primary), race Primary vs Target-Region!
    if attempt_idx == 0
        && let Some(t_reg) = target_region
        && primary.derp_region != Some(t_reg)
        && let Some(&challenger) = ordered.iter().find(|c| {
            c.disco != primary.disco
                && c.derp_region == Some(t_reg)
                && !degraded_for_target.contains(&c.disco)
        })
    {
        picks.push(challenger);
        return picks;
    }

    // 2. Otherwise prefer the highest-ranked non-degraded server in a distinct DERP region from
    //    Primary (starting from `(primary_pos + 1) % len`), falling back to `(primary_pos + 1) % len`.
    let n = ordered.len();
    if primary.derp_region.is_some() {
        for step in 1..n {
            let cand = ordered[(primary_pos + step) % n];
            if cand.disco != primary.disco
                && cand.derp_region != primary.derp_region
                && !degraded_for_target.contains(&cand.disco)
            {
                picks.push(cand);
                return picks;
            }
        }
    }
    let next = ordered[(primary_pos + 1) % n];
    if next.disco != primary.disco
        && (degraded_for_target.contains(&primary.disco)
            || !degraded_for_target.contains(&next.disco))
    {
        picks.push(next);
    }
    picks
}

/// Restrict an upgrade race to candidates that actually improve on the best active healthy relay
/// first-hop score. Used when Auto is still pinned to a degraded Direct leg and a healthy relay
/// slot exists, so periodic upgrade probes do not displace a good relay with a worse candidate.
fn retain_better_relay_upgrade_candidates(
    eligible: &mut Vec<&RelayServerCandidate>,
    relay_servers: &[RelayServerCandidate],
    healthy_or_inflight: &[DiscoPublicKey],
) {
    let Some(best_active_score) = relay_servers
        .iter()
        .filter(|srv| healthy_or_inflight.contains(&srv.disco))
        .map(|srv| srv.score_ms)
        .min()
    else {
        return;
    };
    eligible.retain(|srv| srv.score_ms < best_active_score);
}

fn relay_candidate_eligible_for_target(
    srv: &RelayServerCandidate,
    target_node: &NodePublicKey,
    target_disco: &DiscoPublicKey,
    healthy_or_inflight: &[DiscoPublicKey],
    live_usable: &[DiscoPublicKey],
    degraded_for_target: &[DiscoPublicKey],
) -> bool {
    if srv.node_key == *target_node
        || srv.disco == *target_disco
        || healthy_or_inflight.contains(&srv.disco)
        || live_usable.contains(&srv.disco)
    {
        return false;
    }
    // Degraded slots must not win an upgrade race against a healthy/in-flight relay, but if no
    // healthy/in-flight slot exists they remain eligible so allocation can recover.
    !(degraded_for_target.contains(&srv.disco) && !healthy_or_inflight.is_empty())
}

async fn drive_relay_alloc_round(
    sock: &MagicSock,
    peer_db: &RwLock<Option<Arc<PeerDb>>>,
    self_node: &RwLock<Option<ts_control::Node>>,
    cap_grants_rx: &watch::Receiver<CapGrants>,
    relay: &impl DiscoRelay,
    attempts_by_target: &mut HashMap<DiscoPublicKey, usize>,
) {
    let now = discovery_now();
    let grants = cap_grants_rx.borrow().clone();
    let me = poisoned_read(self_node).clone();
    let my_key = me.as_ref().map(|n| n.node_key);

    let (relay_servers, _unscored_discos, targets) = {
        let db = poisoned_read(peer_db);
        let Some(db) = db.as_ref() else {
            attempts_by_target.clear();
            return;
        };

        let (servers, unscored) =
            collect_relay_server_candidates(sock, db, me.as_ref(), &grants, now);
        if servers.is_empty() {
            attempts_by_target.clear();
            return;
        }

        let targets: Vec<(NodePublicKey, DiscoPublicKey, Option<ts_derp::RegionId>)> = db
            .peers()
            .iter()
            .filter_map(|(pid, node)| {
                if node.expired
                    || node.unsigned_peer_api_only
                    || !db.is_tunnel_peer_owner(*pid)
                    || !node.in_local_tailnet(db.local_tailnet())
                    || node.online == Some(false)
                    || !node.cap.is_relay_capable()
                {
                    return None;
                }
                let disco = node.disco_key?;
                if !sock.wants_relay_standby(&disco, now) {
                    return None;
                }
                Some((node.node_key, disco, node.derp_region))
            })
            .collect();

        (servers, unscored, targets)
    };

    // Prune per-target retry counters for peers that no longer want a relay allocation so once a
    // peer settles (or goes idle), future sessions start back at the #1 best-ranked relay server.
    attempts_by_target.retain(|k, _| targets.iter().any(|(_, td, _)| td == k));

    if targets.is_empty() {
        return;
    }

    // Keep direct RTT rankings for relay servers fresh without calling `note_peer_activity`, so
    // idle relay servers are not held active for 45s. `send_discovery_pings` is a no-op while the
    // path is still trusted and otherwise respects the per-candidate ping floor, so this
    // periodically re-probes stale remembered scores instead of freezing a bad sample forever.
    if sock.path_policy().allows_direct() {
        for srv in &relay_servers {
            drop(sock.send_discovery_pings(&srv.disco, now).await);
        }
    }

    for (target_node, target_disco, target_region) in targets {
        let (healthy_or_inflight, degraded_for_target) =
            sock.relay_server_health_for_target(&target_disco, now);
        let live_usable = sock.relay_usable_servers_for_target(&target_disco, now);
        let mut eligible_servers: Vec<&RelayServerCandidate> = relay_servers
            .iter()
            .filter(|srv| {
                relay_candidate_eligible_for_target(
                    srv,
                    &target_node,
                    &target_disco,
                    &healthy_or_inflight,
                    &live_usable,
                    &degraded_for_target,
                )
            })
            .collect();
        if eligible_servers.is_empty() {
            continue;
        }
        // When one or more healthy/in-flight relay slots already exist, only race relay servers
        // whose first-hop score beats the best active relay. This lets periodic upgrade races
        // find a faster transit node without churning an already good active relay.
        if !healthy_or_inflight.is_empty() {
            retain_better_relay_upgrade_candidates(
                &mut eligible_servers,
                &relay_servers,
                &healthy_or_inflight,
            );
            if eligible_servers.is_empty() {
                continue;
            }
        }
        eligible_servers.sort_by_key(|s| {
            (
                degraded_for_target.contains(&s.disco),
                s.score_ms,
                relay_tiebreak_hash(my_key.as_ref(), &target_disco, &s.node_key),
            )
        });

        let attempt_idx = attempts_by_target.get(&target_disco).copied().unwrap_or(0);
        let picks = pick_relay_race_pair(
            &eligible_servers,
            &degraded_for_target,
            target_region,
            attempt_idx,
        );
        let target_region_u32 = target_region.map(|r| r.0.get());

        let mut sent_any = 0usize;
        for chosen in picks {
            let srv_region = match chosen.derp_region {
                Some(r) => Some(r),
                None => relay.region_for_node(chosen.node_key).await,
            };
            let Some(region) = srv_region else {
                tracing::debug!(
                    server = %chosen.hostname,
                    server_node = %chosen.node_key,
                    target = %target_node,
                    "relay allocation skipped: relay server DERP region unresolved"
                );
                continue;
            };
            let frame = match sock.prepare_relay_alloc_request(
                chosen.disco,
                target_disco,
                target_node,
                target_region_u32,
            ) {
                Ok(Some(f)) => f,
                Ok(None) | Err(_) => continue,
            };
            if relay.send_disco(chosen.node_key, region, frame).await {
                sent_any += 1;
            } else {
                tracing::trace!(
                    server = %chosen.hostname,
                    target = %target_node,
                    "relay allocation request not queued; will retry"
                );
            }
        }
        if sent_any > 0 {
            attempts_by_target.insert(target_disco, attempt_idx.wrapping_add(sent_any));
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
            unsigned_wire_caps: vec![],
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

    #[derive(Clone, Default)]
    struct CapturingDiscoRelay {
        sent: Arc<std::sync::Mutex<Vec<(NodePublicKey, ts_derp::RegionId)>>>,
    }

    impl DiscoRelay for CapturingDiscoRelay {
        async fn send_disco(
            &self,
            dst: NodePublicKey,
            region: ts_derp::RegionId,
            _frame: Vec<u8>,
        ) -> bool {
            self.sent.lock().unwrap().push((dst, region));
            true
        }

        async fn region_for_node(&self, _peer: NodePublicKey) -> Option<ts_derp::RegionId> {
            core::num::NonZeroU32::new(901).map(ts_derp::RegionId)
        }
    }

    #[tokio::test]
    async fn relay_allocator_prefers_same_region_over_alphabetically_smaller_node_key_and_steps_on_retry()
     {
        let our_disco = DiscoPrivateKey::random();
        let me_key = NodePrivateKey::random().public_key();
        let sock = MagicSock::bind("127.0.0.1:0".parse().unwrap(), our_disco.clone(), me_key)
            .await
            .unwrap();
        sock.set_path_policy(PathPolicy::RelayOnly);

        let reg_sg = ts_derp::RegionId(core::num::NonZeroU32::new(902).unwrap());
        let reg_tw = ts_derp::RegionId(core::num::NonZeroU32::new(903).unwrap());

        let mut me_node = mk_peer(1, "100.64.0.1", our_disco.public_key(), false);
        me_node.node_key = me_key;
        me_node.derp_region = Some(reg_tw);

        // Force `srv_sg` to have an alphabetically SMALLER canonical contributory `NodePublicKey`
        // than `srv_tw`, matching the real-world `0262...` vs `cc81...` case.
        let k_a = NodePrivateKey::from([0x10; 32]).public_key();
        let k_b = NodePrivateKey::from([0x20; 32]).public_key();
        let (sg_key, tw_key) = if k_a.to_bytes() < k_b.to_bytes() {
            (k_a, k_b)
        } else {
            (k_b, k_a)
        };
        let mut srv_sg = mk_peer(
            18,
            "100.64.0.13",
            DiscoPrivateKey::random().public_key(),
            false,
        );
        srv_sg.node_key = sg_key;
        srv_sg.derp_region = Some(reg_sg);
        srv_sg.peer_relay = true;

        let mut srv_tw = mk_peer(
            23,
            "100.64.0.14",
            DiscoPrivateKey::random().public_key(),
            false,
        );
        srv_tw.node_key = tw_key;
        srv_tw.derp_region = Some(reg_tw);
        srv_tw.peer_relay = true;

        let target_disco = DiscoPrivateKey::random().public_key();
        let mut target_node = mk_peer(9, "100.64.0.9", target_disco, false);
        target_node.derp_region = Some(reg_sg);

        let mut db = PeerDb::default();
        let _ = db.upsert(&srv_sg);
        let _ = db.upsert(&srv_tw);
        let _ = db.upsert(&target_node);

        let peer_db = Arc::new(RwLock::new(Some(Arc::new(db))));
        let self_node = Arc::new(RwLock::new(Some(me_node)));
        let mut caps = BTreeMap::new();
        caps.insert(
            PeerCapName::RELAY.as_ref().to_owned(),
            vec!["{}".to_owned()],
        );
        let (_grants_tx, grants_rx) = watch::channel(Arc::new(vec![CapGrant {
            src_pfxs: vec!["100.64.0.1/32".parse().unwrap()],
            src_node_caps: vec![],
            dst_pfxs: vec![
                "100.64.0.13/32".parse().unwrap(),
                "100.64.0.14/32".parse().unwrap(),
            ],
            caps,
        }]));
        let relay = CapturingDiscoRelay::default();
        let mut attempts = HashMap::new();

        sock.note_peer_activity(&target_disco, discovery_now());

        // Round 0 MUST pick same-region `srv_tw` (`[0xfe; 32]`) as Primary #1 ahead of
        // alphabetically smaller `srv_sg` (`[0x01; 32]`), AND race target-region `srv_sg` as
        // Challenger #2 in parallel so true 2-hop end-to-end RTT decides the winner.
        drive_relay_alloc_round(
            &sock,
            &peer_db,
            &self_node,
            &grants_rx,
            &relay,
            &mut attempts,
        )
        .await;
        {
            let sent = relay.sent.lock().unwrap();
            assert_eq!(sent.len(), 2);
            assert_eq!(sent[0], (srv_tw.node_key, reg_tw));
            assert_eq!(sent[1], (srv_sg.node_key, reg_sg));
        }
        assert_eq!(attempts.get(&target_disco).copied(), Some(2));
    }

    #[tokio::test]
    async fn v099_relay_driver_rotates_to_third_relay_after_5s_cooldown() {
        tokio::time::pause();
        let our_disco = DiscoPrivateKey::random();
        let me_key = NodePrivateKey::random().public_key();
        let sock = MagicSock::bind("127.0.0.1:0".parse().unwrap(), our_disco.clone(), me_key)
            .await
            .unwrap();
        // Use `PathPolicy::Auto` (not `RelayOnly`) so `wants_relay_standby` executes past the
        // `always_wants_relay_standby()` early return into its tail cooldown path.
        sock.set_path_policy(PathPolicy::Auto);

        let reg = ts_derp::RegionId(core::num::NonZeroU32::new(901).unwrap());
        let mut me_node = mk_peer(1, "100.64.0.1", our_disco.public_key(), false);
        me_node.node_key = me_key;
        me_node.derp_region = Some(reg);

        let mut srvs = Vec::new();
        let mut db = PeerDb::default();
        for (i, (id, ip)) in [(11, "100.64.0.11"), (12, "100.64.0.12"), (13, "100.64.0.13")]
            .into_iter()
            .enumerate()
        {
            let mut srv = mk_peer(id, ip, DiscoPrivateKey::random().public_key(), false);
            srv.node_key = NodePrivateKey::from([0x30 + i as u8; 32]).public_key();
            srv.derp_region = Some(reg);
            srv.peer_relay = true;
            let _ = db.upsert(&srv);
            srvs.push(srv);
        }
        let target_disco = DiscoPrivateKey::random().public_key();
        let mut target_node = mk_peer(9, "100.64.0.9", target_disco, false);
        target_node.derp_region = Some(reg);
        let _ = db.upsert(&target_node);

        let peer_db = Arc::new(RwLock::new(Some(Arc::new(db))));
        let self_node = Arc::new(RwLock::new(Some(me_node)));
        let mut caps = BTreeMap::new();
        caps.insert(
            PeerCapName::RELAY.as_ref().to_owned(),
            vec!["{}".to_owned()],
        );
        let (_grants_tx, grants_rx) = watch::channel(Arc::new(vec![CapGrant {
            src_pfxs: vec!["100.64.0.1/32".parse().unwrap()],
            src_node_caps: vec![],
            dst_pfxs: vec![
                "100.64.0.11/32".parse().unwrap(),
                "100.64.0.12/32".parse().unwrap(),
                "100.64.0.13/32".parse().unwrap(),
            ],
            caps,
        }]));
        let relay = CapturingDiscoRelay::default();
        let mut attempts = HashMap::new();

        sock.note_peer_activity(&target_disco, discovery_now());

        // Round at t=0s sends to the first 2 relays and records cursor=2.
        drive_relay_alloc_round(&sock, &peer_db, &self_node, &grants_rx, &relay, &mut attempts)
            .await;
        let first_two: Vec<NodePublicKey> = relay.sent.lock().unwrap().iter().map(|&(k, _)| k).collect();
        assert_eq!(first_two.len(), 2);
        assert_eq!(attempts.get(&target_disco).copied(), Some(2));

        // Round at t=2s (inside 5s cooldown) MUST preserve cursor=2 and send 0 duplicate frames.
        tokio::time::advance(Duration::from_secs(2)).await;
        drive_relay_alloc_round(&sock, &peer_db, &self_node, &grants_rx, &relay, &mut attempts)
            .await;
        assert_eq!(relay.sent.lock().unwrap().len(), 2);
        assert_eq!(
            attempts.get(&target_disco).copied(),
            Some(2),
            "wants_relay_standby must stay true at t=2s so attempts_by_target keeps cursor=2"
        );

        // Round at t=6s (past 5s cooldown) MUST rotate to the 3rd relay server!
        tokio::time::advance(Duration::from_secs(4)).await;
        drive_relay_alloc_round(&sock, &peer_db, &self_node, &grants_rx, &relay, &mut attempts)
            .await;
        let sent_after: Vec<NodePublicKey> = relay.sent.lock().unwrap().iter().map(|&(k, _)| k).collect();
        assert!(sent_after.len() >= 3);
        let third = srvs
            .iter()
            .map(|s| s.node_key)
            .find(|k| !first_two.contains(k))
            .unwrap();
        assert!(
            sent_after[2..].contains(&third),
            "rotation after 5s cooldown must probe the 3rd relay server instead of looping on [srv1, srv2]"
        );
    }

    #[tokio::test]
    async fn via_announcement_retries_after_transient_disco_send_failure() {
        use core::num::NonZeroU32;
        use std::sync::Mutex;
        use ts_magicsock::ViaAnnouncement;

        #[derive(Default)]
        struct FlakyRelay {
            attempts: Mutex<usize>,
            sent: Mutex<Vec<NodePublicKey>>,
        }

        impl DiscoRelay for FlakyRelay {
            async fn region_for_node(&self, _node: NodePublicKey) -> Option<ts_derp::RegionId> {
                NonZeroU32::new(902).map(ts_derp::RegionId)
            }

            async fn send_disco(
                &self,
                peer: NodePublicKey,
                _region: ts_derp::RegionId,
                _frame: Vec<u8>,
            ) -> bool {
                let mut attempts = self.attempts.lock().unwrap();
                *attempts += 1;
                if *attempts == 1 {
                    return false;
                }
                self.sent.lock().unwrap().push(peer);
                true
            }
        }

        let sock = MagicSock::bind(
            "127.0.0.1:0".parse().unwrap(),
            DiscoPrivateKey::random(),
            NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap();
        let target_node = NodePrivateKey::random().public_key();
        sock.requeue_via_announcements(vec![ViaAnnouncement {
            target_peer_disco: DiscoPrivateKey::random().public_key(),
            target_node,
            target_region: Some(902),
            frame: vec![0x07, 1, 2, 3],
            attempts: 0,
        }]);
        let relay = FlakyRelay::default();

        flush_via_announcements(&sock, &relay).await;
        assert_eq!(*relay.attempts.lock().unwrap(), 1);
        assert!(relay.sent.lock().unwrap().is_empty());
        assert_eq!(
            sock.drain_via_announcements().len(),
            1,
            "failed frame requeued"
        );

        // Re-queue the drained frame and verify a successful retry drains it for good.
        let mut retry = vec![ViaAnnouncement {
            target_peer_disco: DiscoPrivateKey::random().public_key(),
            target_node,
            target_region: Some(902),
            frame: vec![0x07, 1, 2, 3],
            attempts: 0,
        }];
        sock.requeue_via_announcements(core::mem::take(&mut retry));
        flush_via_announcements(&sock, &relay).await;
        assert_eq!(*relay.attempts.lock().unwrap(), 2);
        assert_eq!(relay.sent.lock().unwrap().as_slice(), &[target_node]);
        assert!(sock.drain_via_announcements().is_empty());
    }

    #[test]
    fn degraded_candidate_remains_eligible_without_a_healthy_or_inflight_slot() {
        let target_disco = DiscoPrivateKey::random().public_key();
        let target_node = NodePrivateKey::random().public_key();
        let degraded_disco = DiscoPrivateKey::random().public_key();
        let healthy_disco = DiscoPrivateKey::random().public_key();
        let srv = RelayServerCandidate {
            id: "n".to_owned(),
            hostname: "h".to_owned(),
            node_key: NodePrivateKey::random().public_key(),
            disco: degraded_disco,
            derp_region: None,
            score_ms: 50,
            score_source: "live-direct",
        };
        assert!(relay_candidate_eligible_for_target(
            &srv,
            &target_node,
            &target_disco,
            &[],
            &[],
            &[degraded_disco],
        ));
        assert!(!relay_candidate_eligible_for_target(
            &srv,
            &target_node,
            &target_disco,
            &[healthy_disco],
            &[],
            &[degraded_disco],
        ));
        assert!(!relay_candidate_eligible_for_target(
            &srv,
            &target_node,
            &target_disco,
            &[],
            &[degraded_disco],
            &[degraded_disco],
        ));
        let mut self_srv = srv.clone();
        self_srv.node_key = target_node;
        assert!(!relay_candidate_eligible_for_target(
            &self_srv,
            &target_node,
            &target_disco,
            &[],
            &[],
            &[degraded_disco],
        ));
        let mut target_key_srv = srv.clone();
        target_key_srv.disco = target_disco;
        assert!(!relay_candidate_eligible_for_target(
            &target_key_srv,
            &target_node,
            &target_disco,
            &[],
            &[],
            &[degraded_disco],
        ));
    }

    #[test]
    fn relay_upgrade_filter_only_allows_better_first_hop_candidates() {
        let mk = |score_ms: u64, disco: DiscoPublicKey| RelayServerCandidate {
            id: "n".to_owned(),
            hostname: "h".to_owned(),
            node_key: NodePrivateKey::random().public_key(),
            disco,
            derp_region: None,
            score_ms,
            score_source: "live-direct",
        };
        let active_disco = DiscoPrivateKey::random().public_key();
        let better_disco = DiscoPrivateKey::random().public_key();
        let worse_disco = DiscoPrivateKey::random().public_key();
        let active = mk(154, active_disco);
        let better = mk(129, better_disco);
        let worse = mk(360, worse_disco);
        let servers = vec![
            mk(154, active_disco),
            mk(129, better_disco),
            mk(360, worse_disco),
        ];
        let healthy = vec![active.disco];
        let mut eligible = vec![&better, &worse];
        retain_better_relay_upgrade_candidates(&mut eligible, &servers, &healthy);
        assert_eq!(eligible.len(), 1);
        assert_eq!(eligible[0].score_ms, 129);

        let mut only_worse = vec![&worse];
        retain_better_relay_upgrade_candidates(&mut only_worse, &servers, &healthy);
        assert!(only_worse.is_empty());
    }

    #[tokio::test]
    async fn post_35f8b10_ungranted_peer_relay_cannot_shadow_granted_relays() {
        let our_disco = DiscoPrivateKey::random();
        let me_key = NodePrivateKey::random().public_key();
        let sock = MagicSock::bind("127.0.0.1:0".parse().unwrap(), our_disco.clone(), me_key)
            .await
            .unwrap();
        let mut me_node = mk_peer(1, "100.64.0.1", our_disco.public_key(), false);
        me_node.node_key = me_key;
        let mut rogue = mk_peer(
            2,
            "100.64.0.2",
            DiscoPrivateKey::random().public_key(),
            false,
        );
        rogue.peer_relay = true;
        let granted = mk_peer(
            3,
            "100.64.0.3",
            DiscoPrivateKey::random().public_key(),
            false,
        );
        let mut db = PeerDb::default();
        db.set_local_tailnet(Some("ts.net".to_owned()));
        let _ = db.upsert(&rogue);
        let _ = db.upsert(&granted);

        let mut caps = BTreeMap::new();
        caps.insert(
            PeerCapName::RELAY.as_ref().to_owned(),
            vec!["{}".to_owned()],
        );
        let grants = vec![CapGrant {
            src_pfxs: vec!["100.64.0.1/32".parse().unwrap()],
            src_node_caps: vec![],
            dst_pfxs: vec!["100.64.0.3/32".parse().unwrap()],
            caps,
        }];
        let (servers, _) =
            collect_relay_server_candidates(&sock, &db, Some(&me_node), &grants, Instant::now());
        assert_eq!(servers.len(), 1);
        assert_eq!(servers[0].node_key, granted.node_key);
    }

    #[tokio::test]
    async fn apply_relay_server_config_reconfigures_overlapping_ports_without_eaddrinuse() {
        let our_disco = DiscoPrivateKey::random();
        let me_key = NodePrivateKey::random().public_key();
        let sock = Arc::new(
            MagicSock::bind("127.0.0.1:0".parse().unwrap(), our_disco.clone(), me_key)
                .await
                .unwrap(),
        );

        let reserve_1 = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let reserve_2 = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let busy_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let p1 = reserve_1.local_addr().unwrap().port();
        let p2 = reserve_2.local_addr().unwrap().port();
        let p_busy = busy_sock.local_addr().unwrap().port();
        drop(reserve_1);
        drop(reserve_2);

        apply_relay_server_config(&sock, &our_disco, false, &[p1], vec![])
            .await
            .expect("initial [p1] bind");
        assert_eq!(sock.relay_server().unwrap().ports(), vec![p1]);

        let err = apply_relay_server_config(&sock, &our_disco, false, &[p1, p_busy], vec![]).await;
        assert!(err.is_err(), "conflicting new port must fail cleanly");
        assert_eq!(
            sock.relay_server().unwrap().ports(),
            vec![p1],
            "existing [p1] relay server must stay attached and running on failed expansion"
        );
        drop(busy_sock);

        // Hold an external `Arc<UdpRelayServer>` clone across overlapping `[p1] -> [p1, p2]` and
        // `[p1, p2] -> [p2]` reconfigurations (`R2-4`): reusing surviving `Arc<UdpSocket>` handles
        // directly must avoid any close-rebind `EADDRINUSE` even while concurrent tasks hold clones!
        let held_srv_clone_1 = sock.relay_server().unwrap();
        apply_relay_server_config(&sock, &our_disco, false, &[p1, p2], vec![])
            .await
            .expect("overlapping [p1] -> [p1, p2] expansion must not EADDRINUSE with held Arc clone");
        assert_eq!(sock.relay_server().unwrap().ports(), vec![p1, p2]);

        let held_srv_clone_2 = sock.relay_server().unwrap();
        apply_relay_server_config(&sock, &our_disco, false, &[p2], vec![])
            .await
            .expect("overlapping [p1, p2] -> [p2] shrink must not EADDRINUSE with held Arc clone");
        assert_eq!(sock.relay_server().unwrap().ports(), vec![p2]);
        drop(held_srv_clone_1);
        drop(held_srv_clone_2);

        apply_relay_server_config(&sock, &our_disco, false, &[], vec![])
            .await
            .expect("disable [] shuts down relay server");
        assert!(sock.relay_server().is_none());
    }
}
