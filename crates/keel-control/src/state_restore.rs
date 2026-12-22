//! Persisted dynamic-node restoration and invariant checks extracted from `state_helpers`.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    net::{Ipv4Addr, Ipv6Addr},
    sync::Arc,
};

use ts_keys::NodePublicKey;

use super::{
    manifest::{
        MAX_SAFE_ENTITY_ID, ResolvedBootstrapKey, ValidatedManifest, is_invalid_tailnet_v6,
        is_reserved_tailnet_v4,
    },
    persist::{PersistedControlState, PersistedDynamicNode},
    state_helpers::{
        InnerState, MAX_TOTAL_DYNAMIC_ADVERTISED_ROUTES, NodeRecord, allocate_next_node_id,
        bootstrap_key_allows_node_key, filter_advertised_routes_for_record, unique_node_name,
    },
    wire::WireHostInfo,
};

/// Restore persisted dynamic nodes into `nodes`/`key_to_id`, keeping `state_helpers.rs` well below
/// the 2,500-line cap.
#[allow(clippy::too_many_arguments)]
pub(crate) fn restore_persisted_dynamic_nodes(
    ps: &PersistedControlState,
    manifest_arc: &Arc<ValidatedManifest>,
    nodes: &mut BTreeMap<i64, NodeRecord>,
    key_to_id: &mut HashMap<NodePublicKey, i64>,
    used_v4: &mut HashSet<Ipv4Addr>,
    used_v6: &mut HashSet<Ipv6Addr>,
    used_names: &mut HashSet<String>,
    max_dynamic_nodes: usize,
    default_node_cap: u16,
) -> HashMap<i64, i64> {
    let mut approval_remap = HashMap::new();
    let active_bk_by_digest: HashMap<[u8; 32], &ResolvedBootstrapKey> = manifest_arc
        .bootstrap_keys
        .iter()
        .map(|bk| (bk.digest, bk))
        .collect();
    let mut next_id = nodes
        .keys()
        .next_back()
        .copied()
        .unwrap_or(0)
        .saturating_add(1);
    let mut restored_dynamic = 0usize;
    let mut total_dyn_routes = 0usize;

    let mut ordered_pd: Vec<&PersistedDynamicNode> = ps
        .dynamic_nodes
        .iter()
        .filter(|pd| !pd.expired)
        .chain(ps.dynamic_nodes.iter().filter(|pd| pd.expired))
        .collect();
    ordered_pd.sort_by_key(|pd| (pd.expired, pd.id));

    for pd in ordered_pd {
        if restored_dynamic >= max_dynamic_nodes {
            break;
        }
        if manifest_arc.raw.revoked_node_ids.contains(&pd.id) {
            continue;
        }
        if !ts_keys::is_contributory_x25519_public(&pd.node_key.to_bytes())
            || !ts_keys::is_contributory_x25519_public(&pd.machine_key.to_bytes())
        {
            continue;
        }
        let Ok(digest) = super::manifest::parse_sha256_hex(&pd.bootstrap_key_sha256) else {
            continue;
        };
        let Some(bk) = active_bk_by_digest.get(&digest) else {
            continue;
        };
        if bk.ephemeral || !bootstrap_key_allows_node_key(bk, pd.node_key) {
            continue;
        }
        if key_to_id.contains_key(&pd.node_key)
            || nodes.values().any(|n| {
                ts_keys::x25519_keys_share_cofactor(&n.node_key.to_bytes(), &pd.node_key.to_bytes())
            })
            || is_reserved_tailnet_v4(pd.ipv4)
            || used_v4.contains(&pd.ipv4)
            || !manifest_arc.raw.ipv4_pool.trunc().contains(&pd.ipv4)
            || pd.ipv6.is_some_and(|v6| {
                is_invalid_tailnet_v6(v6)
                    || used_v6.contains(&v6)
                    || manifest_arc
                        .raw
                        .ipv6_pool
                        .is_some_and(|pool6| !pool6.trunc().contains(&v6))
            })
        {
            continue;
        }

        let id = if (1..=MAX_SAFE_ENTITY_ID).contains(&pd.id) && !nodes.contains_key(&pd.id) {
            next_id = next_id.max(pd.id.saturating_add(1));
            pd.id
        } else {
            while next_id <= MAX_SAFE_ENTITY_ID
                && (nodes.contains_key(&next_id)
                    || manifest_arc.raw.revoked_node_ids.contains(&next_id))
            {
                let Some(bumped) = next_id.checked_add(1) else {
                    next_id = MAX_SAFE_ENTITY_ID + 1;
                    break;
                };
                next_id = bumped;
            }
            if (1..=MAX_SAFE_ENTITY_ID).contains(&next_id)
                && !nodes.contains_key(&next_id)
                && !manifest_arc.raw.revoked_node_ids.contains(&next_id)
            {
                let assigned = next_id;
                next_id = next_id.saturating_add(1);
                assigned
            } else {
                let Some(assigned) =
                    allocate_next_node_id(nodes, None, &manifest_arc.raw.revoked_node_ids)
                else {
                    continue;
                };
                assigned
            }
        };
        let name = unique_node_name(&pd.name, used_names, id);
        let disco_key = if pd.expired {
            None
        } else {
            pd.disco_key.filter(|dk| {
                ts_keys::is_contributory_x25519_public(&dk.to_bytes())
                    && !super::state_helpers::disco_key_cofactor_conflicts(nodes, *dk, id)
            })
        };
        let home_derp = pd.home_derp.filter(|&r| r > 0);
        let mut rec = NodeRecord {
            id,
            is_static: false,
            allow_tofu: false,
            ephemeral: false,
            bootstrap_key_digest: Some(digest),
            name: name.clone(),
            user_id: bk.user_id,
            node_key: pd.node_key,
            pinned_machine_key: None,
            bound_machine_key: Some(pd.machine_key),
            disco_key,
            ipv4: pd.ipv4,
            ipv6: pd.ipv6,
            tags: bk.tags.clone(),
            static_approved_routes: bk.auto_approve_routes.clone(),
            advertised_routes: Vec::new(),
            has_reported_hostinfo: false,
            hostinfo: WireHostInfo::default(),
            endpoints: Vec::new(),
            home_derp,
            cap: if pd.cap > 0 { pd.cap } else { default_node_cap },
            created: pd.created,
            last_seen: pd.last_seen,
            active_stream_ids: BTreeSet::new(),
            persist_in_flight: false,
            expired: pd.expired,
        };
        if rec.expired {
            rec.has_reported_hostinfo = false;
            rec.advertised_routes.clear();
            rec.hostinfo.routable_ips.clear();
        } else {
            let rem_approved = MAX_TOTAL_DYNAMIC_ADVERTISED_ROUTES.saturating_sub(total_dyn_routes);
            let clean_routes = filter_advertised_routes_for_record(
                &rec,
                pd.advertised_routes.iter().copied(),
                manifest_arc,
                rem_approved,
            );
            rec.has_reported_hostinfo = !clean_routes.is_empty();
            rec.advertised_routes = clean_routes.clone();
            rec.hostinfo.routable_ips = clean_routes;
            total_dyn_routes += rec.candidate_approved_routes(manifest_arc).len();
        }
        used_v4.insert(rec.ipv4);
        if let Some(v6) = rec.ipv6 {
            used_v6.insert(v6);
        }
        used_names.insert(name);
        key_to_id.insert(rec.node_key, rec.id);
        nodes.insert(rec.id, rec);
        approval_remap.insert(pd.id, id);
        restored_dynamic += 1;
    }
    approval_remap
}

pub(crate) fn assert_invariants_inner(guard: &InnerState) {
    assert_eq!(
        guard.nodes.len(),
        guard.key_to_id.len(),
        "nodes ({}) and key_to_id ({}) counts diverged",
        guard.nodes.len(),
        guard.key_to_id.len()
    );
    let mut seen_ips = std::collections::BTreeSet::new();
    for (&nid, rec) in &guard.nodes {
        assert_eq!(rec.id, nid, "NodeRecord.id must match BTreeMap key");
        assert_eq!(
            guard.key_to_id.get(&rec.node_key).copied(),
            Some(nid),
            "key_to_id bijection broken for node {nid}"
        );
        assert!(
            seen_ips.insert(rec.ipv4),
            "duplicate node IPv4 {} detected in ControlState",
            rec.ipv4
        );
    }
}
