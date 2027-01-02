//! Runtime-level peer path diagnostics (`InspectPeerPath` -> `PeerPathReport`) enriching
//! [`ts_magicsock::PeerPathDiag`] with netmap peer metadata, relay server names, and 1st-hop +
//! Top-2 race candidate rankings for `keel path`.

use core::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use ts_keys::DiscoPublicKey;
use ts_magicsock::{DiscoPingLeg, PathHealthCounts, PeerPathDiag, SelectedUdpLeg};
use ts_transport::PeerId;

use super::{
    DirectManager, SockHandle, discovery_now, poisoned_read,
    relay_driver::{
        RelayServerCandidate, collect_relay_server_candidates, pick_relay_race_pair,
        relay_tiebreak_hash,
    },
};
use crate::{
    Error, ErrorKind,
    actor::{Context, DelegatedReply, Message, WeakActorRef},
    peer_tracker::{self, PeerDb, PeerTracker},
};

/// Answering leg resolved by [`crate::RuntimeQueryHandle::ping_active_disco`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActiveDiscoPingResult {
    Direct(SocketAddr),
    PeerRelay {
        relay_name: String,
        addr: SocketAddr,
        vni: u32,
    },
}

pub(crate) fn relay_node_short_hostname(node: &ts_control::Node) -> Option<String> {
    if node.expired || node.unsigned_peer_api_only {
        return None;
    }
    let first_label = |s: &str| {
        let label = s.trim_end_matches('.').split('.').next()?;
        (!label.is_empty()
            && !label.chars().any(|c| {
                ts_control::is_terminal_unsafe_char(c) || c.is_control() || c.is_whitespace()
            }))
        .then(|| label.to_owned())
    };
    first_label(&node.hostname).or_else(|| node.fqdn_opt(false).and_then(|f| first_label(&f)))
}

pub(crate) async fn ping_active_disco_with(
    peer_tracker: &WeakActorRef<PeerTracker>,
    direct: &WeakActorRef<DirectManager>,
    dst: IpAddr,
    timeout: Duration,
    direct_only: bool,
) -> Result<Option<(ActiveDiscoPingResult, Duration)>, Error> {
    let actor_gone = || Error {
        kind: ErrorKind::ActorGone,
        target_actor: None,
        message_ty: None,
    };
    let pt = peer_tracker.upgrade().ok_or_else(actor_gone)?;
    let Some(node) = pt.ask(peer_tracker::PeerByTailnetIp { ip: dst }).await? else {
        return Ok(None);
    };
    if node.expired || node.unsigned_peer_api_only {
        return Ok(None);
    }
    let Some(disco) = node.disco_key else {
        return Ok(None);
    };
    let Some(sock) = direct.upgrade().ok_or_else(actor_gone)?.ask(SockHandle).await? else {
        return Ok(None);
    };
    let reply_err = |_: ts_magicsock::Error| Error {
        kind: ErrorKind::ReplyErr,
        target_actor: None,
        message_ty: None,
    };
    if direct_only {
        return Ok(sock
            .ping_now(&disco, timeout)
            .await
            .map_err(reply_err)?
            .map(|(addr, rtt)| (ActiveDiscoPingResult::Direct(addr), rtt)));
    }
    let Some(pong) = sock.ping_active_now(&disco, timeout).await.map_err(reply_err)? else {
        return Ok(None);
    };
    match pong.leg {
        DiscoPingLeg::Direct { addr } => Ok(Some((ActiveDiscoPingResult::Direct(addr), pong.rtt))),
        DiscoPingLeg::PeerRelay {
            server_disco,
            addr,
            vni,
        } => {
            let relay_name = match peer_tracker.upgrade() {
                Some(pt) => pt
                    .ask(peer_tracker::PeerByDiscoKey { key: server_disco })
                    .await
                    .ok()
                    .flatten()
                    .filter(|n| !n.expired && !n.unsigned_peer_api_only)
                    .and_then(|n| relay_node_short_hostname(&n))
                    .unwrap_or_else(|| format!("{addr}#vni={vni}")),
                None => format!("{addr}#vni={vni}"),
            };
            Ok(Some((
                ActiveDiscoPingResult::PeerRelay {
                    relay_name,
                    addr,
                    vni,
                },
                pong.rtt,
            )))
        }
    }
}

/// Query [`DirectManager`] for a full path-selection diagnostic report for `target` (matched by
/// tailnet IP, hostname/FQDN, or node stable ID), optionally waking an idle session (`wake_probe`).
#[derive(Debug, Clone)]
pub struct InspectPeerPath {
    pub target: String,
    pub wake_probe: bool,
}

/// One eligible relay server in the tailnet, ranked for a specific target peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayCandidateRankReport {
    pub rank: usize,
    pub in_initial_race: bool,
    pub node_id: String,
    pub hostname: String,
    pub derp_region: Option<u32>,
    pub first_hop_source: &'static str,
    pub first_hop_score_ms: Option<u64>,
    pub status: &'static str,
}

/// Enriched runtime report for `keel path <peer>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerPathReport {
    pub node_id: String,
    pub hostname: String,
    pub dns_name: String,
    pub tailscale_ips: Vec<IpAddr>,
    pub online: Option<bool>,
    pub peer_derp_region: Option<u32>,
    pub relay_server_names: Vec<(DiscoPublicKey, String, Option<u32>)>,
    pub candidate_relays: Vec<RelayCandidateRankReport>,
    pub diag: Option<PeerPathDiag>,
    pub active_relay_first_hop_rtt_ms: Option<u64>,
    pub active_relay_two_hop_rtt_ms: Option<u64>,
    pub mtu_probe_payload_bytes: Option<u16>,
    pub local_underlay_port: Option<u16>,
}

const SPLIT_PROBE_TIMEOUT: Duration = Duration::from_millis(1200);

#[inline]
fn dur_to_ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// Request a `Weak`-backed scrape-time path-health snapshot handle from [`DirectManager`].
#[derive(Debug, Clone, Copy)]
pub struct MetricsSnapshotHandle;

/// Non-owning `Weak`-backed handle computing scrape-time [`PathHealthCounts`] with zero
/// steady-state packet hot-path overhead.
#[derive(Clone, Default)]
pub struct DirectMetricsSnapshotHandle {
    pub(super) sock: std::sync::Weak<ts_magicsock::MagicSock>,
    pub(super) peer_db:
        std::sync::Weak<std::sync::RwLock<Option<std::sync::Arc<PeerDb>>>>,
    pub(super) peer_activity: crate::dataplane::WeakPeerActivity,
    pub(super) shutdown_rx: Option<tokio::sync::watch::Receiver<bool>>,
}

impl DirectMetricsSnapshotHandle {
    /// Compute live zero-PII path-health counts across all live non-expired tunnel peers.
    pub fn snapshot(&self) -> PathHealthCounts {
        if self.shutdown_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
            return PathHealthCounts::default();
        }
        let Some(peer_db_lock) = self.peer_db.upgrade() else {
            return PathHealthCounts::default();
        };
        let db = poisoned_read(&peer_db_lock).clone();
        let Some(db) = db else {
            return PathHealthCounts::default();
        };
        let sock_opt = self.sock.upgrade();
        let active_peers = self
            .peer_activity
            .upgrade()
            .map(|pa| pa.active_peers_within(ts_magicsock::SESSION_ACTIVE_TIMEOUT))
            .unwrap_or_default();
        let now = discovery_now();
        let mut counts = PathHealthCounts::default();
        if let Some(sock) = sock_opt.as_deref()
            && !sock.only_tcp_443()
        {
            counts.header_mask_peers_active = sock.header_mask_peers_active();
        }

        for (&pid, node) in db.peers() {
            if node.expired || node.unsigned_peer_api_only || !db.is_tunnel_peer_owner(pid) {
                continue;
            }
            let selected_leg = match (sock_opt.as_deref(), node.disco_key) {
                (Some(sock), Some(disco)) if !sock.only_tcp_443() => {
                    if sock.has_active_mtu_blackhole(&disco, now) {
                        counts.mtu_blackhole_active += 1;
                    }
                    sock.peek_udp_leg(&disco, now)
                }
                _ => None,
            };
            match selected_leg {
                Some(SelectedUdpLeg::Direct { .. }) => {
                    counts.udp_direct_active += 1;
                }
                Some(SelectedUdpLeg::PeerRelay { .. }) => {
                    counts.peer_relay_active += 1;
                }
                None => {
                    let has_recent_data = active_peers.contains(&pid)
                        || match (sock_opt.as_deref(), node.disco_key) {
                            (Some(sock), Some(disco)) if !sock.only_tcp_443() => {
                                sock.has_recent_data_tx(&disco, now)
                            }
                            _ => false,
                        };
                    if has_recent_data {
                        counts.derp_fallback_active += 1;
                    }
                }
            }
        }
        counts
    }
}

impl Message<MetricsSnapshotHandle> for DirectManager {
    type Reply = (DirectMetricsSnapshotHandle,);

    async fn handle(
        &mut self,
        _: MetricsSnapshotHandle,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        (DirectMetricsSnapshotHandle {
            sock: self
                .sock
                .as_ref()
                .map_or_else(std::sync::Weak::new, std::sync::Arc::downgrade),
            peer_db: std::sync::Arc::downgrade(&self.peer_db),
            peer_activity: self.peer_activity.downgrade(),
            shutdown_rx: Some(self.shutdown_rx.clone()),
        },)
    }
}

fn match_peer_target<'a>(
    db: &'a PeerDb,
    raw_target: &str,
) -> Option<(PeerId, &'a ts_control::Node)> {
    let q = raw_target.trim().trim_end_matches('.');
    if q.is_empty() {
        return None;
    }
    if let Ok(ip) = q.parse::<IpAddr>() {
        for (&id, node) in db.peers() {
            if node.expired || node.unsigned_peer_api_only || !db.is_tunnel_peer_owner(id) {
                continue;
            }
            let v4 = ts_control::is_valid_self_v4_prefix(node.tailnet_address.ipv4)
                .then_some(IpAddr::V4(node.tailnet_address.ipv4.addr()));
            let v6 = ts_control::is_valid_self_v6_prefix(node.tailnet_address.ipv6)
                .then_some(IpAddr::V6(node.tailnet_address.ipv6.addr()));
            let has_host_addr = node.addresses.iter().any(|n| match n {
                ipnet::IpNet::V4(n4) => {
                    ts_control::is_valid_self_v4_prefix(*n4) && IpAddr::V4(n4.addr()) == ip
                }
                ipnet::IpNet::V6(n6) => {
                    ts_control::is_valid_self_v6_prefix(*n6) && IpAddr::V6(n6.addr()) == ip
                }
            });
            if v4 == Some(ip) || v6 == Some(ip) || has_host_addr {
                return Some((id, node));
            }
        }
    }
    let q_low = q.to_ascii_lowercase();
    let mut partial = None;
    for (&id, node) in db.peers() {
        if node.expired || node.unsigned_peer_api_only || !db.is_tunnel_peer_owner(id) {
            continue;
        }
        if node.stable_id.0.eq_ignore_ascii_case(q)
            || node.id.to_string() == q
            || node.matches_name(q)
        {
            return Some((id, node));
        }
        let host_low = node.hostname.trim_end_matches('.').to_ascii_lowercase();
        let short_low = host_low.split('.').next().unwrap_or(&host_low);
        if host_low == q_low || short_low == q_low {
            return Some((id, node));
        }
        if partial.is_none() && host_low.starts_with(&format!("{q_low}-")) {
            partial = Some((id, node.as_ref()));
        }
    }
    partial
}

#[inline]
fn bounded_first_hop_wait_after_two_hop(two_hop_rtt: Duration) -> Duration {
    two_hop_rtt
        .saturating_mul(2)
        .saturating_add(Duration::from_millis(150))
        .clamp(Duration::from_millis(250), Duration::from_millis(450))
}

#[allow(clippy::too_many_arguments)]
fn assemble_peer_path_report(
    sock: Option<&ts_magicsock::MagicSock>,
    db: &PeerDb,
    me: Option<&ts_control::Node>,
    grants: &crate::packetfilter::CapGrants,
    target_node: ts_control::Node,
    was_wake_probe: bool,
    probed_srv: Option<DiscoPublicKey>,
    mut active_relay_first_hop_rtt_ms: Option<u64>,
    mut active_relay_two_hop_rtt_ms: Option<u64>,
) -> PeerPathReport {
    let now = discovery_now();
    let my_key = me.map(|n| n.node_key);
    let (mtu_probe_payload_bytes, local_underlay_port) = match sock {
        Some(s) if s.is_bound() => (
            u16::try_from(s.mtu_probe_udp_payload_len()).ok(),
            s.local_port(),
        ),
        _ => (None, None),
    };

    let mut tailscale_ips = Vec::new();
    if ts_control::is_valid_self_v4_prefix(target_node.tailnet_address.ipv4) {
        tailscale_ips.push(IpAddr::V4(target_node.tailnet_address.ipv4.addr()));
    }
    if ts_control::is_valid_self_v6_prefix(target_node.tailnet_address.ipv6) {
        tailscale_ips.push(IpAddr::V6(target_node.tailnet_address.ipv6.addr()));
    }
    let dns_name = match target_node.tailnet.as_deref() {
        Some(sfx) if !sfx.is_empty() && !target_node.hostname.contains('.') => {
            format!("{}.{sfx}", target_node.hostname)
        }
        _ => target_node.hostname.clone(),
    };

    let relay_server_names: Vec<(DiscoPublicKey, String, Option<u32>)> = db
        .peers()
        .iter()
        .filter(|(id, p)| !p.expired && !p.unsigned_peer_api_only && db.is_tunnel_peer_owner(**id))
        .filter_map(|(_, p)| {
            Some((
                p.disco_key?,
                p.hostname.clone(),
                p.derp_region.map(|r| r.0.get()),
            ))
        })
        .collect();

    let (candidate_relays, diag) = match (sock, target_node.disco_key) {
        (Some(sock), Some(target_disco)) => {
            let (servers, _) = collect_relay_server_candidates(sock, db, me, grants, now);
            let (healthy_or_inflight, degraded_for_target) =
                sock.relay_server_health_for_target(&target_disco, now);

            let mut ordered: Vec<&RelayServerCandidate> = servers
                .iter()
                .filter(|s| s.node_key != target_node.node_key && s.disco != target_disco)
                .collect();
            ordered.sort_by_key(|s| {
                (
                    degraded_for_target.contains(&s.disco),
                    s.score_ms,
                    relay_tiebreak_hash(my_key.as_ref(), &target_disco, &s.node_key),
                )
            });

            let race_discos: Vec<DiscoPublicKey> = pick_relay_race_pair(
                &ordered,
                &degraded_for_target,
                target_node.derp_region,
                0,
            )
            .into_iter()
            .map(|c| c.disco)
            .collect();

            let diag = sock.peer_path_diagnostic(&target_disco);
            let active_relay_vni = match diag.selected_leg {
                Some(SelectedUdpLeg::PeerRelay { vni, .. }) => Some(vni),
                _ => None,
            };
            let winning_srv_disco = active_relay_vni.and_then(|vni| {
                diag.relay_slots
                    .iter()
                    .find(|s| s.is_winner && s.vni == vni)
                    .or_else(|| diag.relay_slots.iter().find(|s| s.vni == vni))
                    .map(|s| s.server_disco)
            });

            if !was_wake_probe {
                active_relay_first_hop_rtt_ms = None;
                active_relay_two_hop_rtt_ms = None;
            } else {
                match (diag.selected_leg, winning_srv_disco) {
                    (Some(SelectedUdpLeg::PeerRelay { .. }), Some(win_srv)) => {
                        if probed_srv != Some(win_srv) {
                            active_relay_two_hop_rtt_ms = None;
                            active_relay_first_hop_rtt_ms = sock
                                .best_addr_and_latency(&win_srv)
                                .map(|(_, rtt)| dur_to_ms(rtt));
                        }
                    }
                    (Some(SelectedUdpLeg::PeerRelay { .. }), None) => {}
                    _ => {
                        active_relay_first_hop_rtt_ms = None;
                        active_relay_two_hop_rtt_ms = None;
                    }
                }
            }

            let ranked = ordered
                .iter()
                .enumerate()
                .map(|(idx, c)| {
                    let first_hop_score_ms = (c.score_source == "live-direct"
                        || c.score_source == "remembered-direct")
                        .then_some(c.score_ms);
                    let status = if winning_srv_disco == Some(c.disco) {
                        "selected"
                    } else if healthy_or_inflight.contains(&c.disco) {
                        "active-slot"
                    } else if degraded_for_target.contains(&c.disco) {
                        "degraded"
                    } else {
                        "standby"
                    };
                    RelayCandidateRankReport {
                        rank: idx + 1,
                        in_initial_race: race_discos.contains(&c.disco),
                        node_id: c.id.clone(),
                        hostname: c.hostname.clone(),
                        derp_region: c.derp_region.map(|r| r.0.get()),
                        first_hop_source: c.score_source,
                        first_hop_score_ms,
                        status,
                    }
                })
                .collect();

            (ranked, Some(diag))
        }
        _ => {
            active_relay_first_hop_rtt_ms = None;
            active_relay_two_hop_rtt_ms = None;
            (Vec::new(), None)
        }
    };

    PeerPathReport {
        node_id: target_node.stable_id.0,
        hostname: target_node.hostname,
        dns_name,
        tailscale_ips,
        online: target_node.online,
        peer_derp_region: target_node.derp_region.map(|r| r.0.get()),
        relay_server_names,
        candidate_relays,
        diag,
        active_relay_first_hop_rtt_ms,
        active_relay_two_hop_rtt_ms,
        mtu_probe_payload_bytes,
        local_underlay_port,
    }
}

async fn run_wake_probe_split_rtts(
    sock: &ts_magicsock::MagicSock,
    disco: DiscoPublicKey,
) -> (Option<DiscoPublicKey>, Option<u64>, Option<u64>) {
    if sock.only_tcp_443() {
        return (None, None, None);
    }
    let now = discovery_now();
    sock.note_peer_activity(&disco, now);
    let woke = sock.wake_dormant_relay_paths(&disco, now).await.unwrap_or(0);
    if woke == 0 && sock.wants_relay_standby(&disco, now) {
        sock.relay_standby_notify().notify_one();
    }

    let pre_diag = sock.peer_path_diagnostic(&disco);
    let healthy_direct_selected =
        matches!(pre_diag.selected_leg, Some(SelectedUdpLeg::Direct { .. }))
            && pre_diag
                .direct_candidates
                .iter()
                .any(|c| c.is_best_trusted && !c.is_degraded && !c.mtu_blackhole);

    let candidate_srv_disco = if healthy_direct_selected {
        None
    } else {
        match pre_diag.selected_leg {
            Some(SelectedUdpLeg::PeerRelay { vni, .. }) => pre_diag
                .relay_slots
                .iter()
                .find(|s| s.is_winner && s.vni == vni)
                .or_else(|| pre_diag.relay_slots.iter().find(|s| s.vni == vni))
                .map(|s| s.server_disco),
            _ => pre_diag
                .relay_slots
                .iter()
                .find(|s| s.is_winner)
                .or_else(|| pre_diag.relay_slots.iter().find(|s| s.trusted))
                .or_else(|| pre_diag.relay_slots.first())
                .map(|s| s.server_disco),
        }
    };

    let Some(srv_disco) = candidate_srv_disco else {
        let hop2_res = sock.ping_active_now(&disco, SPLIT_PROBE_TIMEOUT).await;
        if let Ok(Some(pong)) = hop2_res
            && let DiscoPingLeg::PeerRelay {
                server_disco: ans_srv,
                ..
            } = pong.leg
        {
            let hop2_ms = Some(dur_to_ms(pong.rtt));
            let hop1_cap = bounded_first_hop_wait_after_two_hop(pong.rtt);
            let hop1_ms = match sock.ping_now(&ans_srv, hop1_cap).await {
                Ok(Some((_, rtt1))) => Some(dur_to_ms(rtt1)),
                _ => sock
                    .best_addr_and_latency(&ans_srv)
                    .map(|(_, rtt)| dur_to_ms(rtt)),
            };
            return (Some(ans_srv), hop1_ms, hop2_ms);
        }
        return (None, None, None);
    };

    let hop1_fut = sock.ping_now(&srv_disco, SPLIT_PROBE_TIMEOUT);
    let hop2_fut = sock.ping_active_now(&disco, SPLIT_PROBE_TIMEOUT);
    tokio::pin!(hop1_fut);
    tokio::pin!(hop2_fut);

    let mut hop1_done: Option<Result<Option<(SocketAddr, Duration)>, ts_magicsock::Error>> = None;
    let hop2_res = loop {
        tokio::select! {
            res2 = &mut hop2_fut => break res2,
            res1 = &mut hop1_fut, if hop1_done.is_none() => {
                hop1_done = Some(res1);
            }
        }
    };

    let Ok(Some(pong)) = hop2_res else {
        return (None, None, None);
    };
    let DiscoPingLeg::PeerRelay {
        server_disco: ans_srv,
        ..
    } = pong.leg
    else {
        return (None, None, None);
    };

    let hop2_ms = Some(dur_to_ms(pong.rtt));
    let hop1_rem_cap = bounded_first_hop_wait_after_two_hop(pong.rtt);
    let hop1_ms = if ans_srv == srv_disco {
        let final_hop1 = match hop1_done {
            Some(res1) => Some(res1),
            None => tokio::time::timeout(hop1_rem_cap, &mut hop1_fut).await.ok(),
        };
        match final_hop1 {
            Some(Ok(Some((_, rtt1)))) => Some(dur_to_ms(rtt1)),
            _ => sock
                .best_addr_and_latency(&ans_srv)
                .map(|(_, rtt)| dur_to_ms(rtt)),
        }
    } else {
        match sock.ping_now(&ans_srv, hop1_rem_cap).await {
            Ok(Some((_, rtt1))) => Some(dur_to_ms(rtt1)),
            _ => sock
                .best_addr_and_latency(&ans_srv)
                .map(|(_, rtt)| dur_to_ms(rtt)),
        }
    };
    (Some(ans_srv), hop1_ms, hop2_ms)
}

impl Message<InspectPeerPath> for DirectManager {
    type Reply = DelegatedReply<Result<PeerPathReport, String>>;

    async fn handle(
        &mut self,
        msg: InspectPeerPath,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        while self.tasks.try_join_next().is_some() {}
        let (deleg, replier) = ctx.reply_sender();
        let Some(replier) = replier else {
            return deleg;
        };

        let grants = self.cap_grants_rx.borrow().clone();
        let me = poisoned_read(&self.self_node).clone();
        let db_guard = poisoned_read(&self.peer_db).clone();
        let Some(db) = db_guard else {
            replier.send(Err("netmap not loaded yet".to_string()));
            return deleg;
        };

        // Reject self target with a clear message before searching peers.
        if let Some(ref me_node) = me {
            let q = msg.target.trim().trim_end_matches('.');
            let self_ip_match = q.parse::<IpAddr>().ok().is_some_and(|ip| {
                (ts_control::is_valid_self_v4_prefix(me_node.tailnet_address.ipv4)
                    && ip == IpAddr::V4(me_node.tailnet_address.ipv4.addr()))
                    || (ts_control::is_valid_self_v6_prefix(me_node.tailnet_address.ipv6)
                        && ip == IpAddr::V6(me_node.tailnet_address.ipv6.addr()))
            });
            if self_ip_match || me_node.matches_name(q) || me_node.hostname.eq_ignore_ascii_case(q)
            {
                replier.send(Err(format!(
                    "'{}' refers to this local node",
                    msg.target.trim()
                )));
                return deleg;
            }
        }

        let Some((peer_id, target_node)) = match_peer_target(&db, &msg.target) else {
            replier.send(Err(format!("unknown tailnet peer '{}'", msg.target.trim())));
            return deleg;
        };
        let target_node = target_node.clone();

        if !msg.wake_probe {
            let report = assemble_peer_path_report(
                self.sock.as_deref(),
                &db,
                me.as_ref(),
                &grants,
                target_node,
                false,
                None,
                None,
                None,
            );
            replier.send(Ok(report));
            return deleg;
        }

        let sock = self.sock.clone();
        let live_seen = self
            .live_self_node_seen
            .load(std::sync::atomic::Ordering::Acquire);
        let peer_activity = self.peer_activity.clone();
        let peer_db_cell = self.peer_db.clone();
        let self_node_cell = self.self_node.clone();
        let cap_grants_rx = self.cap_grants_rx.clone();

        self.tasks.spawn(async move {
            let (probed_srv, hop1_ms, hop2_ms) = if live_seen {
                peer_activity.note_peers(&[peer_id]);
                match (sock.as_deref(), target_node.disco_key) {
                    (Some(s), Some(disco)) => run_wake_probe_split_rtts(s, disco).await,
                    _ => (None, None, None),
                }
            } else {
                (None, None, None)
            };

            let latest_db = poisoned_read(&peer_db_cell).clone().unwrap_or(db);
            let latest_me = poisoned_read(&self_node_cell).clone().or(me);
            let latest_grants = cap_grants_rx.borrow().clone();
            let refreshed_target = latest_db
                .get(&peer_id)
                .map(|(_, n)| n.clone())
                .unwrap_or(target_node);

            let report = assemble_peer_path_report(
                sock.as_deref(),
                &latest_db,
                latest_me.as_ref(),
                &latest_grants,
                refreshed_target,
                true,
                probed_srv,
                hop1_ms,
                hop2_ms,
            );
            replier.send(Ok(report));
        });
        deleg
    }
}
