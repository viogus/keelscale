//! Quality and cost-aware automatic exit-node selection (`--exit-node=auto`) with anti-flap
//! stickiness.
//!
//! Ranks eligible online exit-advertising peers primarily by their live
//! [`ts_magicsock::PeerUdpPathSummary`] (`effective_score_ms`, combining smoothed Disco RTT, rolling
//! 8-probe packet-loss penalty, and direct/relay cost weight), falling back to home-DERP affinity
//! when no UDP leg is established yet.

use std::collections::HashMap;

use ts_control::{NODE_ATTR_SUGGEST_EXIT_NODE, Node, StableNodeId};
use ts_derp::RegionId;
use ts_magicsock::PeerUdpPathSummary;
use ts_transport::PeerId;

/// Virtual score (`ms`) assigned to an exit candidate currently reachable only via our own
/// preferred home DERP region (penalized above healthy UDP legs so confirmed Direct/PeerRelay
/// exits win, while beating remote DERP regions when UDP is blocked everywhere).
const HOME_DERP_FALLBACK_SCORE_MS: u64 = 1_500;

/// Virtual score (`ms`) assigned to an exit candidate on a non-home DERP region with no UDP leg.
const REMOTE_DERP_FALLBACK_SCORE_MS: u64 = 3_000;

/// Virtual score (`ms`) assigned to an exit candidate with neither a UDP leg nor a known DERP home.
const UNKNOWN_PATH_FALLBACK_SCORE_MS: u64 = 5_000;

/// Minimum absolute score advantage (`ms`) required for a challenger exit node to displace a still-
/// healthy currently-active exit node.
const EXIT_SWITCH_HYSTERESIS_MS: u64 = 25;

/// Maximum challenger-to-incumbent score ratio (`75%`, i.e. `>= 25%` lower virtual latency/cost)
/// required to displace a still-healthy currently-active exit node.
const EXIT_SWITCH_RATIO_PCT: u64 = 75;

/// Whether `node` advertises an approved exit default route (`0.0.0.0/0` or `::/0`) and is not
/// expired or explicitly offline.
pub fn is_eligible_exit_peer(node: &Node) -> bool {
    !node.expired
        && !node.unsigned_peer_api_only
        && node.online != Some(false)
        && node.advertises_exit_v4()
}

fn score_candidate(
    id: PeerId,
    node: &Node,
    udp_paths: &HashMap<PeerId, PeerUdpPathSummary>,
    home_region: Option<RegionId>,
) -> u64 {
    if let Some(summary) = udp_paths.get(&id) {
        return summary.effective_score_ms;
    }
    match (node.derp_region, home_region) {
        (Some(r), Some(home)) if r == home => HOME_DERP_FALLBACK_SCORE_MS,
        (Some(_), _) => REMOTE_DERP_FALLBACK_SCORE_MS,
        (None, _) => UNKNOWN_PATH_FALLBACK_SCORE_MS,
    }
}

/// Pick the best eligible exit node under [`ts_control::ExitNodeSelector::Auto`].
///
/// - Fails closed (`None`) when no non-expired, non-offline peer advertises a `/0` route.
/// - Prefers peers explicitly marked `online == Some(true)` over `online == None` when any online
///   flag is present.
/// - Prefers peers carrying `NODE_ATTR_SUGGEST_EXIT_NODE` when at least one eligible candidate
///   carries it; otherwise evaluates all eligible exit-route peers (standard self-hosted Headscale).
/// - Applies anti-flap stickiness to `current` while `current` remains in the filtered eligible set.
pub fn pick_auto_exit_node<'a>(
    peers: impl Iterator<Item = (&'a PeerId, &'a Node)>,
    udp_paths: &HashMap<PeerId, PeerUdpPathSummary>,
    home_region: Option<RegionId>,
    current: Option<&StableNodeId>,
) -> Option<StableNodeId> {
    pick_auto_exit_node_in_tailnet(peers, udp_paths, home_region, current, None)
}

/// Tailnet-scoped variant of [`pick_auto_exit_node`] restricting automatic exit-node candidates
/// to `local_tailnet` when known (failing closed on `node.tailnet == None` or mismatches).
pub fn pick_auto_exit_node_in_tailnet<'a>(
    peers: impl Iterator<Item = (&'a PeerId, &'a Node)>,
    udp_paths: &HashMap<PeerId, PeerUdpPathSummary>,
    home_region: Option<RegionId>,
    current: Option<&StableNodeId>,
    local_tailnet: Option<&str>,
) -> Option<StableNodeId> {
    let raw_eligible: Vec<(PeerId, &'a Node)> = peers
        .filter(|(_, node)| is_eligible_exit_peer(node) && node.in_local_tailnet(local_tailnet))
        .map(|(id, node)| (*id, node))
        .collect();
    if raw_eligible.is_empty() {
        return None;
    }

    let any_explicit_online = raw_eligible.iter().any(|(_, n)| n.online == Some(true));
    let online_filtered: Vec<(PeerId, &'a Node)> = raw_eligible
        .into_iter()
        .filter(|(_, n)| !any_explicit_online || n.online == Some(true))
        .collect();

    let any_suggest_attr = online_filtered
        .iter()
        .any(|(_, n)| n.has_node_attr(NODE_ATTR_SUGGEST_EXIT_NODE));
    let pool: Vec<(PeerId, &'a Node, u64)> = online_filtered
        .into_iter()
        .filter(|(_, n)| !any_suggest_attr || n.has_node_attr(NODE_ATTR_SUGGEST_EXIT_NODE))
        .map(|(id, n)| (id, n, score_candidate(id, n, udp_paths, home_region)))
        .collect();

    let (_, best_node, best_score) = pool.iter().min_by(|(_, na, sa), (_, nb, sb)| {
        sa.cmp(sb).then_with(|| na.stable_id.cmp(&nb.stable_id))
    })?;

    if let Some(cur_id) = current
        && let Some((_, _, cur_score)) = pool.iter().find(|(_, n, _)| &n.stable_id == cur_id)
    {
        if &best_node.stable_id == cur_id {
            return Some(cur_id.clone());
        }
        let threshold = cur_score.saturating_mul(EXIT_SWITCH_RATIO_PCT) / 100;
        if best_score.saturating_add(EXIT_SWITCH_HYSTERESIS_MS) < threshold {
            return Some(best_node.stable_id.clone());
        }
        return Some(cur_id.clone());
    }

    Some(best_node.stable_id.clone())
}

#[cfg(test)]
mod tests {
    use core::time::Duration;
    use ts_control::TailnetAddress;
    use ts_magicsock::ActiveUdpLeg;

    use super::*;

    fn mk_exit_node(id: u64, stable: &str, online: Option<bool>, exit: bool, region: u32) -> Node {
        let mut accepted = vec!["100.64.0.10/32".parse().unwrap()];
        if exit {
            accepted.push("0.0.0.0/0".parse().unwrap());
            accepted.push("::/0".parse().unwrap());
        }
        Node {
            id: id as i64,
            stable_id: StableNodeId(stable.to_owned()),
            hostname: stable.to_owned(),
            user_id: 0,
            tailnet: Some("ts.net".to_owned()),
            tags: vec![],
            addresses: vec!["100.64.0.10/32".parse().unwrap()],
            tailnet_address: TailnetAddress {
                ipv4: "100.64.0.10/32".parse().unwrap(),
                ipv6: "fd7a:115c:a1e0::10/128".parse().unwrap(),
            },
            node_key: {
                let mut sk = [0u8; 32];
                sk[1..9].copy_from_slice(&id.to_le_bytes());
                sk[31] = 0x42;
                ts_keys::NodePrivateKey::from(sk).public_key()
            },
            node_key_expiry: None,
            expired: false,
            online,
            last_seen: None,
            machine_key: None,
            disco_key: None,
            accepted_routes: accepted,
            underlay_addresses: vec![],
            derp_region: core::num::NonZeroU32::new(region).map(RegionId),
            cap: Default::default(),
            cap_map: Default::default(),
            peerapi_port: Some(53880),
            peerapi_dns_proxy: true,
            is_wireguard_only: false,
            exit_node_dns_resolvers: vec![],
            peer_relay: false,
            ssh_host_keys: vec![],
            service_vips: Default::default(),
            unsigned_peer_api_only: false,
            unsigned_wire_caps: vec![],
        }
    }

    fn udp_summary(score_ms: u64, loss_pct: u8) -> PeerUdpPathSummary {
        PeerUdpPathSummary {
            leg: ActiveUdpLeg::Direct,
            addr: "198.51.100.10:41641".parse().unwrap(),
            vni: None,
            relay_server_disco: None,
            ewma_rtt: Duration::from_millis(score_ms),
            loss_pct,
            effective_score_ms: score_ms,
        }
    }

    #[test]
    fn picks_lowest_score_exit_sticks_on_minor_jitter_and_fails_over_on_degradation_or_offline() {
        let p1 = PeerId(1);
        let p2 = PeerId(2);
        let mut n1 = mk_exit_node(1, "exit-fast", Some(true), true, 900);
        let n2 = mk_exit_node(2, "exit-backup", Some(true), true, 901);

        let mut peers = HashMap::new();
        peers.insert(p1, n1.clone());
        peers.insert(p2, n2.clone());

        let mut udp = HashMap::new();
        udp.insert(p1, udp_summary(28, 0));
        udp.insert(p2, udp_summary(55, 0));

        // Initial cold pick selects `exit-fast` (28ms < 55ms).
        let picked = pick_auto_exit_node(peers.iter(), &udp, None, None);
        assert_eq!(picked, Some(StableNodeId("exit-fast".to_owned())));

        // Minor jitter (`exit-fast` 62ms vs `exit-backup` 55ms): hysteresis holds `exit-fast` without flapping.
        udp.insert(p1, udp_summary(62, 0));
        let held = pick_auto_exit_node(peers.iter(), &udp, None, picked.as_ref());
        assert_eq!(held, Some(StableNodeId("exit-fast".to_owned())));

        // Severe packet loss / high RTT on `exit-fast` (`score = 260ms` vs `55ms`): switches to `exit-backup`!
        udp.insert(p1, udp_summary(260, 25));
        let switched = pick_auto_exit_node(peers.iter(), &udp, None, held.as_ref());
        assert_eq!(switched, Some(StableNodeId("exit-backup".to_owned())));

        // Restore `exit-fast` to 25ms and mark `exit-backup` offline: immediate failover back to `exit-fast`!
        udp.insert(p1, udp_summary(25, 0));
        let mut n2_off = n2;
        n2_off.online = Some(false);
        peers.insert(p2, n2_off);
        let recovered = pick_auto_exit_node(peers.iter(), &udp, None, switched.as_ref());
        assert_eq!(recovered, Some(StableNodeId("exit-fast".to_owned())));

        // When no exit node is online, fails closed (`None`).
        n1.online = Some(false);
        peers.insert(p1, n1);
        assert_eq!(
            pick_auto_exit_node(peers.iter(), &udp, None, recovered.as_ref()),
            None
        );
    }
}
