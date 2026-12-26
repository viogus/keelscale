//! HA router probing, map-response construction, and unstreamed ephemeral GC extracted from
//! `state_helpers.rs` to keep modules comfortably under the 2,500-line cap.

use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

use chrono::{DateTime, Utc};
use ipnet::IpNet;
use tokio::sync::{mpsc, watch};
use ts_keys::{MachinePublicKey, NodePublicKey};

use super::state_helpers::{
    InnerState, NodeRecord, PendingHaProbe, build_wire_node, bump_revision, bump_revision_for_node,
    cancel_stream_id, clear_ha_probe_state, elect_primary_routes,
    reap_stale_unstreamed_ephemerals_info, recompute_derived, router_has_approved_exit_route,
};

/// Reap stale unstreamed ephemeral nodes and emit per-node revisions when all removed nodes are
/// route-less and global primary ownership is unchanged (fitting within the 32-slot single-node
/// ring buffer), otherwise bump the global revision (`Dual 1A M-2`, `RT1 #4`).
pub(crate) fn sync_reaped_ephemerals(
    guard: &mut InnerState,
    rev_tx: &watch::Sender<u64>,
    utc_now: DateTime<Utc>,
    exclude_id: Option<i64>,
) -> bool {
    let removed = reap_stale_unstreamed_ephemerals_info(guard, utc_now, exclude_id);
    if removed.is_empty() {
        return false;
    }
    let prev_primary = guard.primary_owners.clone();
    drop(recompute_derived(guard));
    if removed.len() <= 32
        && removed.iter().all(|(_, had_routes)| !*had_routes)
        && guard.primary_owners == prev_primary
    {
        for (nid, _) in removed {
            bump_revision_for_node(guard, rev_tx, Some(nid));
        }
    } else {
        bump_revision(guard, rev_tx);
    }
    true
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

pub(crate) fn build_map_stream_update_inner(
    guard: &InnerState,
    recipient_id: i64,
    expected_identity: (NodePublicKey, MachinePublicKey),
    cursor: &mut super::state::MapStreamCursor,
) -> Result<Option<super::wire::WireMapResponse>, ()> {
    let me = guard.nodes.get(&recipient_id).ok_or(())?;
    if me.expired
        || me.node_key != expected_identity.0
        || me.effective_machine_key() != Some(expected_identity.1)
    {
        return Err(());
    }

    if !cursor.sent_initial || guard.policy_rev != cursor.last_policy_rev {
        let resp = build_map_response_checked_inner(
            guard,
            recipient_id,
            Some(expected_identity),
            &mut cursor.prev_peers,
        )
        .ok_or(())?;
        cursor.sent_initial = true;
        cursor.last_policy_rev = guard.policy_rev;
        cursor.last_observed_rev = guard.revision;
        return Ok(Some(resp));
    }

    let prev_rev = cursor.last_observed_rev;
    cursor.last_observed_rev = guard.revision;

    let self_node = (me.node_rev > prev_rev).then(|| build_wire_node(guard, me, true));
    let mut peers_changed = Vec::new();
    let mut visible_count = 0usize;
    let mut membership_changed = false;

    if let Some(node_policy) = guard.compiled_policy.per_node.get(&recipient_id) {
        for &pid in &node_policy.visible_peer_ids {
            if pid == recipient_id {
                continue;
            }
            if let Some(peer_rec) = guard.nodes.get(&pid)
                && !peer_rec.expired
            {
                visible_count += 1;
                let was_visible = cursor.prev_peers.contains(&pid);
                if !was_visible {
                    membership_changed = true;
                }
                if !was_visible || peer_rec.node_rev > prev_rev {
                    peers_changed.push(build_wire_node(guard, peer_rec, false));
                }
            }
        }
    }

    let peers_removed = if !membership_changed && visible_count == cursor.prev_peers.len() {
        None
    } else {
        let mut current_visible = BTreeSet::new();
        if let Some(node_policy) = guard.compiled_policy.per_node.get(&recipient_id) {
            for &pid in &node_policy.visible_peer_ids {
                if pid != recipient_id
                    && guard.nodes.get(&pid).is_some_and(|r| !r.expired)
                {
                    current_visible.insert(pid);
                }
            }
        }
        let removed: Vec<i64> = cursor
            .prev_peers
            .difference(&current_visible)
            .copied()
            .collect();
        cursor.prev_peers = current_visible;
        (!removed.is_empty()).then_some(removed)
    };

    let peers_changed = (!peers_changed.is_empty()).then_some(peers_changed);

    if self_node.is_none() && peers_changed.is_none() && peers_removed.is_none() {
        return Ok(None);
    }

    Ok(Some(super::wire::WireMapResponse {
        keep_alive: None,
        ping_request: None,
        node: self_node,
        derp_map: None,
        peers: None,
        peers_changed,
        peers_removed,
        online_change: BTreeMap::new(),
        peer_seen_change: BTreeMap::new(),
        dns_config: None,
        domain: None,
        packet_filter: None,
        user_profiles: Vec::new(),
        control_time: None,
        health: None,
    }))
}

pub(crate) fn tick_ha_probes_inner(
    guard: &mut InnerState,
    rev_tx: &watch::Sender<u64>,
    rng: &ring::rand::SystemRandom,
    max_pending_probes: usize,
) -> bool {
    use ring::rand::SecureRandom as _;

    let now = std::time::Instant::now();
    let utc_now = Utc::now();
    let probe_timeout = Duration::from_secs(guard.manifest.raw.ha_probe_timeout_secs);

    let reaped_ephemerals = sync_reaped_ephemerals(guard, rev_tx, utc_now, None);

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
