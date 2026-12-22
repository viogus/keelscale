//! `SIGHUP` manifest reconciliation (`reload_manifest` / `reload_manifest_async`).

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use chrono::Utc;
use tokio::sync::Notify;
use ts_keys::NodePublicKey;

use super::{
    manifest::{MAX_SAFE_ENTITY_ID, ValidatedManifest, is_invalid_tailnet_v6},
    policy::{PolicyNode, compile_policy},
    state::{ControlState, DEFAULT_NODE_CAP, MAX_DYNAMIC_NODES},
    state_helpers::{
        MAX_TOTAL_DYNAMIC_ADVERTISED_ROUTES, NodeRecord, UNSTREAMED_EPHEMERAL_TTL_SECS,
        allocate_next_node_id, bootstrap_key_allows_node_key, build_persisted_state,
        build_persisted_state_from_nodes, bump_revision, elect_primary_routes,
        filter_advertised_routes_for_record, recompute_derived, unique_node_name,
    },
};

impl ControlState {
    /// Atomically reconcile a freshly validated `tailnet.hujson` onto live state without dropping
    /// active Noise/HTTP2 `/machine/map` streams, then push delta/full netmaps to all connected
    /// nodes.
    pub fn reload_manifest(&self, next: ValidatedManifest) -> Result<(), String> {
        struct ReloadFlagGuard<'a>(&'a AtomicBool);
        impl Drop for ReloadFlagGuard<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        let _tx = self.lock_write();
        let now = Utc::now();
        let mut next_arc = Arc::new(next);
        let mut guard = self.lock_inner();
        self.reload_in_flight.store(true, Ordering::Release);
        let _reload_guard = ReloadFlagGuard(&self.reload_in_flight);

        // Snapshot dynamic nodes (active first, then expired, matching `build_from_loaded_state`)
        // so `bootstrap_keys` enrollments survive `SIGHUP` consistently when their enrolling
        // `bootstrap_keys` entry remains present in the new manifest.
        let mut dynamic_prev: Vec<NodeRecord> = guard
            .nodes
            .values()
            .filter(|n| !n.is_static)
            .cloned()
            .collect();
        dynamic_prev.sort_by_key(|n| (n.expired, n.id));

        // Index ONLY previous static manifest nodes by `node_key` so live static endpoints, disco
        // keys, and TOFU `bound_machine_key` bindings transfer across `SIGHUP` without ever
        // allowing a prior dynamic node to donate its `MachinePublicKey` onto a newly declared
        // unpinned static node.
        let prev_static_by_key: HashMap<NodePublicKey, NodeRecord> = guard
            .nodes
            .values()
            .filter(|n| n.is_static)
            .map(|n| (n.node_key, n.clone()))
            .collect();

        let active_bk_by_digest: HashMap<[u8; 32], &super::manifest::ResolvedBootstrapKey> =
            next_arc
                .bootstrap_keys
                .iter()
                .map(|bk| (bk.digest, bk))
                .collect();

        let old_approvals = guard.manifest.raw.route_approvals.clone();
        let mut new_nodes = BTreeMap::new();
        let mut new_key_to_id = HashMap::new();
        let mut id_remap: HashMap<i64, i64> = HashMap::new();
        let mut approval_remap: HashMap<i64, i64> = HashMap::new();
        let mut used_v4 = HashSet::new();
        let mut used_v6 = HashSet::new();
        let mut used_names = HashSet::new();
        let mut used_node_cofactors = HashSet::new();
        let mut used_disco_cofactors = HashSet::new();

        for sn in &next_arc.nodes {
            if !(1..=MAX_SAFE_ENTITY_ID).contains(&sn.id) || new_nodes.contains_key(&sn.id) {
                return Err(format!("invalid or duplicate static node id {}", sn.id));
            }
            if new_key_to_id.contains_key(&sn.node_key) {
                return Err(format!("duplicate static node_key on '{}'", sn.name));
            }
            let Some(sn_cid) = ts_keys::x25519_cofactor_id(&sn.node_key.to_bytes()) else {
                return Err(format!("non-contributory static node_key on '{}'", sn.name));
            };
            if !used_node_cofactors.insert(sn_cid) {
                return Err(format!(
                    "static node_key cofactor collision on '{}'",
                    sn.name
                ));
            }
            let prev = prev_static_by_key.get(&sn.node_key);
            let next_bound_mk = sn
                .machine_key
                .or_else(|| prev.and_then(|p| p.bound_machine_key));
            let machine_key_preserved =
                prev.is_some_and(|p| p.effective_machine_key() == next_bound_mk);
            if let Some(p) = prev {
                if p.id == sn.id {
                    approval_remap.insert(p.id, sn.id);
                }
                if machine_key_preserved && p.id == sn.id {
                    id_remap.insert(p.id, sn.id);
                }
            }
            let kept_disco = prev
                .filter(|_| machine_key_preserved)
                .and_then(|p| p.disco_key)
                .filter(|dk| {
                    ts_keys::x25519_cofactor_id(&dk.to_bytes())
                        .is_some_and(|dcid| used_disco_cofactors.insert(dcid))
                });
            let rec = NodeRecord {
                id: sn.id,
                is_static: true,
                allow_tofu: sn.allow_tofu,
                ephemeral: false,
                bootstrap_key_digest: prev
                    .filter(|_| machine_key_preserved)
                    .and_then(|p| p.bootstrap_key_digest),
                name: sn.name.clone(),
                user_id: sn.user_id,
                node_key: sn.node_key,
                pinned_machine_key: sn.machine_key,
                bound_machine_key: next_bound_mk,
                disco_key: kept_disco,
                ipv4: sn.ipv4,
                ipv6: sn.ipv6,
                tags: sn.tags.clone(),
                static_approved_routes: sn.approved_routes.clone(),
                advertised_routes: prev
                    .filter(|_| machine_key_preserved)
                    .map(|p| p.advertised_routes.clone())
                    .unwrap_or_default(),
                has_reported_hostinfo: prev
                    .filter(|_| machine_key_preserved)
                    .is_some_and(|p| p.has_reported_hostinfo),
                hostinfo: prev
                    .filter(|_| machine_key_preserved)
                    .map(|p| p.hostinfo.clone())
                    .unwrap_or_default(),
                endpoints: prev
                    .filter(|_| machine_key_preserved)
                    .map(|p| p.endpoints.clone())
                    .unwrap_or_default(),
                home_derp: prev
                    .filter(|_| machine_key_preserved)
                    .and_then(|p| p.home_derp),
                cap: prev.map(|p| p.cap).unwrap_or(DEFAULT_NODE_CAP),
                created: prev.map(|p| p.created).unwrap_or(now),
                last_seen: prev.and_then(|p| p.last_seen),
                active_stream_ids: prev
                    .filter(|p| machine_key_preserved && p.id == sn.id)
                    .map(|p| p.active_stream_ids.clone())
                    .unwrap_or_default(),
                persist_in_flight: false,
                expired: false,
            };
            used_v4.insert(rec.ipv4);
            if let Some(v6) = rec.ipv6 {
                used_v6.insert(v6);
            }
            used_names.insert(rec.name.clone());
            new_key_to_id.insert(rec.node_key, rec.id);
            new_nodes.insert(rec.id, rec);
        }

        let mut next_id = new_nodes
            .keys()
            .next_back()
            .copied()
            .unwrap_or(0)
            .saturating_add(1);
        let mut kept_dynamic = 0usize;
        let mut total_dyn_routes = 0usize;
        for mut dyn_rec in dynamic_prev {
            if kept_dynamic >= MAX_DYNAMIC_NODES {
                break;
            }
            if next_arc.raw.revoked_node_ids.contains(&dyn_rec.id) {
                continue;
            }
            let Some(digest) = dyn_rec.bootstrap_key_digest else {
                continue;
            };
            let Some(bk) = active_bk_by_digest.get(&digest) else {
                continue;
            };
            if !bootstrap_key_allows_node_key(bk, dyn_rec.node_key) {
                continue;
            }
            // If an offline durable node's bootstrap key is switched to `ephemeral: true` on
            // `SIGHUP` while it has zero open streams, purge it immediately rather than stranding
            // an unstreamed ephemeral zombie in memory.
            if bk.ephemeral && !dyn_rec.ephemeral && dyn_rec.active_stream_ids.is_empty() {
                continue;
            }
            let Some(dyn_cid) = ts_keys::x25519_cofactor_id(&dyn_rec.node_key.to_bytes()) else {
                continue;
            };
            if new_key_to_id.contains_key(&dyn_rec.node_key)
                || used_node_cofactors.contains(&dyn_cid)
                || used_v4.contains(&dyn_rec.ipv4)
                || !next_arc.raw.ipv4_pool.trunc().contains(&dyn_rec.ipv4)
                || dyn_rec.ipv6.is_some_and(|v6| {
                    is_invalid_tailnet_v6(v6)
                        || used_v6.contains(&v6)
                        || next_arc
                            .raw
                            .ipv6_pool
                            .is_some_and(|pool6| !pool6.trunc().contains(&v6))
                })
            {
                continue;
            }
            let prev_id = dyn_rec.id;
            if !(1..=MAX_SAFE_ENTITY_ID).contains(&dyn_rec.id)
                || new_nodes.contains_key(&dyn_rec.id)
            {
                while next_id <= MAX_SAFE_ENTITY_ID
                    && (new_nodes.contains_key(&next_id)
                        || next_arc.raw.revoked_node_ids.contains(&next_id))
                {
                    let Some(bumped) = next_id.checked_add(1) else {
                        next_id = MAX_SAFE_ENTITY_ID + 1;
                        break;
                    };
                    next_id = bumped;
                }
                let assigned = if (1..=MAX_SAFE_ENTITY_ID).contains(&next_id)
                    && !new_nodes.contains_key(&next_id)
                    && !next_arc.raw.revoked_node_ids.contains(&next_id)
                {
                    next_id = next_id.saturating_add(1);
                    next_id - 1
                } else {
                    allocate_next_node_id(&new_nodes, None, &next_arc.raw.revoked_node_ids)
                        .ok_or_else(|| "exhausted dynamic node id space on reload".to_string())?
                };
                dyn_rec.id = assigned;
                // Force the displaced dynamic node's old `/machine/map` stream to reconnect cleanly
                // with its updated NodeId instead of cross-wiring streams.
                dyn_rec.active_stream_ids.clear();
                if dyn_rec.ephemeral || bk.ephemeral {
                    // Displaced ephemeral node's old stream will close immediately; purge on reload
                    // so it re-onboards cleanly on reconnect without leaking its IP.
                    continue;
                }
                approval_remap.insert(prev_id, dyn_rec.id);
            } else {
                next_id = next_id.max(dyn_rec.id.saturating_add(1));
                id_remap.insert(prev_id, dyn_rec.id);
                approval_remap.insert(prev_id, dyn_rec.id);
            }
            // Reserve node/disco cofactors only after confirming this dynamic node is retained
            // (so a displaced ephemeral node that hits `continue` above never blocks a successor).
            used_node_cofactors.insert(dyn_cid);
            if dyn_rec.expired {
                dyn_rec.disco_key = None;
            } else if let Some(dk) = dyn_rec.disco_key {
                match ts_keys::x25519_cofactor_id(&dk.to_bytes()) {
                    Some(dcid) if used_disco_cofactors.insert(dcid) => {}
                    _ => dyn_rec.disco_key = None,
                }
            }
            dyn_rec.tags = bk.tags.clone();
            dyn_rec.static_approved_routes = bk.auto_approve_routes.clone();
            dyn_rec.user_id = bk.user_id;
            dyn_rec.ephemeral |= bk.ephemeral;
            dyn_rec.persist_in_flight = false;
            let rem_approved = MAX_TOTAL_DYNAMIC_ADVERTISED_ROUTES.saturating_sub(total_dyn_routes);
            if dyn_rec.expired {
                dyn_rec.advertised_routes.clear();
                dyn_rec.hostinfo.routable_ips.clear();
                dyn_rec.has_reported_hostinfo = false;
            } else {
                let clean_routes = filter_advertised_routes_for_record(
                    &dyn_rec,
                    dyn_rec.advertised_routes.iter().copied(),
                    &next_arc,
                    rem_approved,
                );
                dyn_rec.advertised_routes = clean_routes.clone();
                dyn_rec.hostinfo.routable_ips = clean_routes;
                total_dyn_routes += dyn_rec.candidate_approved_routes(&next_arc).len();
            }
            if used_names.contains(&dyn_rec.name) {
                dyn_rec.name = unique_node_name(&dyn_rec.name, &used_names, dyn_rec.id);
            }
            used_v4.insert(dyn_rec.ipv4);
            if let Some(v6) = dyn_rec.ipv6 {
                used_v6.insert(v6);
            }
            used_names.insert(dyn_rec.name.clone());
            new_key_to_id.insert(dyn_rec.node_key, dyn_rec.id);
            new_nodes.insert(dyn_rec.id, dyn_rec);
            kept_dynamic += 1;
        }

        // Route approvals are keyed by numeric node ID.  Re-key them across any ID reassignment
        // and drop approvals for removed/unmapped nodes so a stale approval can never bind to a
        // different node that happened to reuse an old ID.
        let mut remapped_approvals = BTreeMap::new();
        for (&id, routes) in &next_arc.raw.route_approvals {
            let target = if old_approvals.contains_key(&id) {
                let Some(&target) = approval_remap.get(&id) else {
                    continue;
                };
                target
            } else {
                id
            };
            if !new_nodes.contains_key(&target) {
                continue;
            }
            let entry: &mut Vec<ipnet::IpNet> = remapped_approvals.entry(target).or_default();
            for r in routes {
                if !entry.contains(r) {
                    entry.push(*r);
                }
            }
        }
        let active_bk_digests: HashSet<[u8; 32]> =
            next_arc.bootstrap_keys.iter().map(|bk| bk.digest).collect();
        drop(active_bk_by_digest);
        if remapped_approvals != next_arc.raw.route_approvals {
            let mut updated = (*next_arc).clone();
            updated.raw.route_approvals = remapped_approvals;
            next_arc = Arc::new(updated);
        }

        let mut candidate_policy = {
            let policy_nodes: Vec<PolicyNode> = new_nodes
                .values()
                .filter(|n| !n.expired)
                .map(|n| n.to_policy_node(&next_arc))
                .collect();
            compile_policy(&next_arc, &policy_nodes)?
        };

        let persist_candidate = if self.state_path.is_some() {
            let next_doc =
                build_persisted_state_from_nodes(&new_nodes, &guard.consumed_bootstrap_digests);
            let cur_doc = build_persisted_state(&guard);
            (!self.is_persist_healthy() || next_doc != cur_doc).then_some(next_doc)
        } else {
            None
        };
        if let Some(ref doc) = persist_candidate {
            drop(guard);
            self.persist_candidate_state(doc)?;
            guard = self.lock_inner();
            // Reconcile `active_stream_ids` by `node_key` (NOT by new `nid`, which may have been
            // reassigned when a newly added static node took an older dynamic node's ID) and purge
            // any `ephemeral` dynamic node whose streams all closed during the `fsync` window.
            let reload_now = Utc::now();
            let mut gone_ephemeral = Vec::new();
            for (&nid, nrec) in &mut new_nodes {
                let live_opt = guard
                    .key_to_id
                    .get(&nrec.node_key)
                    .and_then(|&lid| guard.nodes.get(&lid));
                match live_opt {
                    Some(live) if id_remap.get(&live.id).copied() == Some(nid) => {
                        let had_streams = !nrec.active_stream_ids.is_empty();
                        nrec.active_stream_ids
                            .retain(|sid| live.active_stream_ids.contains(sid));
                        let stale_unstreamed = reload_now
                            .signed_duration_since(live.last_seen.unwrap_or(live.created))
                            .num_seconds()
                            >= UNSTREAMED_EPHEMERAL_TTL_SECS;
                        if nrec.ephemeral
                            && !nrec.is_static
                            && nrec.active_stream_ids.is_empty()
                            && (had_streams || stale_unstreamed)
                        {
                            gone_ephemeral.push((nid, nrec.node_key));
                        }
                    }
                    None if nrec.ephemeral && !nrec.is_static => {
                        gone_ephemeral.push((nid, nrec.node_key));
                    }
                    _ => {
                        nrec.active_stream_ids.clear();
                        if nrec.ephemeral && !nrec.is_static {
                            gone_ephemeral.push((nid, nrec.node_key));
                        }
                    }
                }
            }
            if !gone_ephemeral.is_empty() {
                for (nid, nk) in gone_ephemeral {
                    new_nodes.remove(&nid);
                    new_key_to_id.remove(&nk);
                    id_remap.retain(|_, &mut mapped| mapped != nid);
                }
                let policy_nodes: Vec<PolicyNode> = new_nodes
                    .values()
                    .filter(|n| !n.expired)
                    .map(|n| n.to_policy_node(&next_arc))
                    .collect();
                candidate_policy = compile_policy(&next_arc, &policy_nodes)?;
            }
        }

        guard
            .stream_ping_senders
            .retain(|_, (nid, _)| id_remap.get(nid).copied() == Some(*nid));
        let stale_cancel_sids: Vec<u64> = guard
            .stream_cancels
            .iter()
            .filter_map(|(&sid, &(nid, _))| {
                let keep = id_remap.get(&nid).copied() == Some(nid)
                    && new_nodes
                        .get(&nid)
                        .is_some_and(|n| !n.expired && n.active_stream_ids.contains(&sid));
                (!keep).then_some(sid)
            })
            .collect();
        for sid in stale_cancel_sids {
            if let Some((_, tx)) = guard.stream_cancels.remove(&sid) {
                tx.send_replace(true);
            }
        }
        guard
            .unhealthy_routers
            .retain(|nid| id_remap.get(nid).copied() == Some(*nid));
        guard
            .last_ha_probe_sent
            .retain(|nid, _| id_remap.get(nid).copied() == Some(*nid));
        guard
            .pending_ha_probes
            .retain(|_, p| id_remap.get(&p.node_id).copied() == Some(p.node_id));
        guard
            .map_update_buckets
            .retain(|nid, _| id_remap.get(nid).copied() == Some(*nid));
        guard
            .register_bk_buckets
            .retain(|d, _| active_bk_digests.contains(d));
        guard
            .durable_bk_buckets
            .retain(|d, _| active_bk_digests.contains(d));

        guard.manifest = next_arc;
        guard.nodes = new_nodes;
        guard.key_to_id = new_key_to_id;
        guard.compiled_policy = candidate_policy;
        if persist_candidate.is_some() {
            drop(recompute_derived(&mut guard));
        } else {
            elect_primary_routes(&mut guard);
        }
        bump_revision(&mut guard, &self.rev_tx);
        drop(guard);
        self.auth_keys_notify.notify_one();
        Ok(())
    }

    /// Async wrapper for [`Self::reload_manifest`] that queues on `async_write_lock` and runs disk
    /// `fsync` inside `spawn_blocking` so Tokio workers never stall.
    pub async fn reload_manifest_async(
        self: &Arc<Self>,
        next: ValidatedManifest,
    ) -> Result<(), String> {
        struct PendingReloadGuard<'a>(&'a std::sync::atomic::AtomicUsize, &'a Notify);
        impl Drop for PendingReloadGuard<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::AcqRel);
                self.1.notify_waiters();
            }
        }
        self.pending_reloads.fetch_add(1, Ordering::AcqRel);
        let _pending = PendingReloadGuard(&self.pending_reloads, &self.reload_done);
        let _async_tx = self.async_write_lock.lock().await;
        if self.state_path.is_some() {
            let st = Arc::clone(self);
            tokio::task::spawn_blocking(move || st.reload_manifest(next))
                .await
                .map_err(|e| format!("reload_manifest blocking task failed: {e}"))?
        } else {
            self.reload_manifest(next)
        }
    }
}
