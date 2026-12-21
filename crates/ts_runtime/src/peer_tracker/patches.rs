//! Patch-folding, liveness delta, and expiry re-evaluation methods for [`PeerTracker`].

use super::*;

impl PeerTracker {
    /// Re-run the expiry pass over the peers **already in the peer db**, returning the [`PeerId`]s
    /// whose node changed (empty when nothing expired, the overwhelmingly common case).
    pub(super) fn reevaluate_expiry(
        &mut self,
        now: chrono::DateTime<chrono::Utc>,
    ) -> HashSet<PeerId> {
        let flagged = self
            .peer_db
            .peers()
            .values()
            .filter_map(|peer| self.expiry.flag_expired_peer_from_patch(peer, now))
            .collect::<Vec<ts_control::FlaggedPeer>>();

        if flagged.is_empty() {
            return HashSet::default();
        }

        tracing::info!(
            n = flagged.len(),
            "netmap expiry timer fired; peers whose node keys expired between netmaps"
        );

        let mut upserts = HashSet::default();
        for flagged in &flagged {
            if flagged.first_transition && flagged.peer.expired {
                tracing::info!(
                    stable_id = ?flagged.peer.stable_id,
                    "peer's node key has expired; clearing its endpoints and DERP home and \
                     breaking its node key"
                );
            }
            upserts.insert(self.upsert_from_control_inner(&flagged.peer, now, false));
        }
        self.prune_endpoint_disco();

        upserts
    }

    /// Stop the armed expiry timer and arm a new one for the soonest future key expiry across the
    /// peer db and the self node — Go `setControlClientStatusLocked`'s `nmExpiryTimer` block.
    pub(super) fn rearm_expiry_timer(
        &mut self,
        now: chrono::DateTime<chrono::Utc>,
        slf: &ActorRef<Self>,
    ) {
        if let Some(timer) = self.expiry_timer.take() {
            timer.abort();
        }

        let Some(next) = self.expiry.next_peer_expiry(
            self.peer_db.peers().values(),
            self.self_node.as_ref(),
            now,
        ) else {
            return;
        };

        let delay = (next - now) + chrono::TimeDelta::seconds(ts_control::EXPIRY_TIMER_SLACK_SECS);
        let delay = delay.to_std().unwrap_or(std::time::Duration::ZERO);

        tracing::debug!(
            delay_secs = delay.as_secs(),
            "arming the netmap expiry timer for the next node-key expiry"
        );

        let notify = slf.downgrade();
        self.expiry_timer = Some(tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            let Some(tracker) = notify.upgrade() else {
                return;
            };
            if let Err(e) = tracker.tell(ExpiryTimerFired).await {
                tracing::debug!(error = %e, "peer tracker stopped before the expiry timer fired");
            }
        }));
    }

    /// Apply the response's `MapResponse.PeersChangedPatch` set, choosing the incremental path or
    /// the fall-back-to-full one according to control's `disable-delta-updates` node attribute.
    pub(super) fn apply_peer_patch_set(
        &mut self,
        patches: &[ts_control::PeerChange],
        now: chrono::DateTime<chrono::Utc>,
    ) -> (HashSet<PeerId>, HashSet<PeerId>) {
        if self
            .self_node
            .as_ref()
            .is_some_and(Node::delta_updates_disabled)
        {
            tracing::debug!(
                n = patches.len(),
                "control set disable-delta-updates; applying this response's peer patches as a \
                 full netmap update"
            );
            return self.rebuild_netmap_with_patches(patches, now);
        }

        self.apply_peer_patches(patches, now)
    }

    /// The fall-back-to-full arm of [`apply_peer_patch_set`](Self::apply_peer_patch_set): fold the
    /// patches in, then re-install the **whole** retained netmap rather than the patched nodes
    /// alone.
    fn rebuild_netmap_with_patches(
        &mut self,
        patches: &[ts_control::PeerChange],
        now: chrono::DateTime<chrono::Utc>,
    ) -> (HashSet<PeerId>, HashSet<PeerId>) {
        let (mut upserts, deletions) = self.apply_peer_patches(patches, now);

        let netmap: Vec<Node> = self.peer_db.peers().values().cloned().collect();
        for mut node in netmap {
            node.disco_key = self.control_disco_key(&node.node_key, &node.stable_id);
            upserts.insert(self.upsert_from_control_inner(&node, now, false));
        }
        self.prune_endpoint_disco();

        (upserts, deletions)
    }

    /// Apply field-level peer patches (`MapResponse.PeersChangedPatch`), returning the upserted /
    /// deleted [`PeerId`]s.
    pub(super) fn apply_peer_patches(
        &mut self,
        patches: &[ts_control::PeerChange],
        now: chrono::DateTime<chrono::Utc>,
    ) -> (HashSet<PeerId>, HashSet<PeerId>) {
        let mut upserts = HashSet::default();
        let deletions = HashSet::default();

        tracing::trace!(n = patches.len(), "peer patch update");

        for patch in patches {
            let Some((_id, existing)) = self.peer_db.get(&patch.id) else {
                tracing::debug!(
                    control_node_id = patch.id,
                    "peer patch for unknown node; ignoring"
                );
                continue;
            };

            let mut node = existing.clone();
            if let Some(endpoints) = &patch.underlay_addresses {
                node.underlay_addresses = endpoints.clone();
            }
            if let Some(derp) = patch.derp_region {
                node.derp_region = Some(derp);
            }
            if let Some(cap) = patch.cap {
                node.cap = cap;
            }
            if !node.unsigned_peer_api_only
                && let Some(cap_map) = &patch.cap_map
            {
                node.cap_map = cap_map.clone();
                node.refresh_service_vips();
            }
            node.disco_key = self.control_disco_key(&node.node_key, &node.stable_id);
            if let Some(disco_key) = patch.disco_key {
                node.disco_key = Some(disco_key);
            }
            if let Some(expiry) = patch.node_key_expiry {
                node.node_key_expiry = Some(expiry);
            }
            if let Some(online) = patch.online {
                node.online = Some(online);
            }
            if let Some(last_seen) = patch.last_seen {
                node.last_seen = Some(last_seen);
            }
            if let Some(node_key) = patch.node_key {
                let key_rotated = node_key != node.node_key
                    && ts_keys::node_public_with_bad_old_prefix(node_key) != node.node_key;
                let was_expired = node.expired;
                node.node_key = node_key;
                let clock_usable =
                    self.expiry.control_now(now) >= ts_control::flag_expired_peers_epoch();
                if key_rotated
                    || (patch.node_key_expiry.is_some() && (!was_expired || clock_usable))
                {
                    node.expired = false;
                }
            }

            let displaced = self.displaced_foreign_nk_owner(&node);
            let id = self.upsert_from_control_inner(&node, now, false);
            upserts.insert(id);
            if let Some(prev_id) = displaced
                && prev_id != id
                && !self.peer_db.is_node_owner(prev_id)
            {
                self.scrub_displaced_peer_disco(prev_id);
                upserts.insert(prev_id);
            }
            if !self.peer_db.is_node_owner(id) {
                self.scrub_displaced_peer_disco(id);
            }
        }

        self.prune_endpoint_disco();

        (upserts, deletions)
    }

    /// Apply the standalone online/last-seen delta maps (`MapResponse.OnlineChange` /
    /// `PeerSeenChange`, channels C/D) onto the retained netmap.
    pub(super) fn apply_liveness_changes(
        &mut self,
        online_change: &std::collections::BTreeMap<ts_control::NodeId, bool>,
        peer_seen_change: &std::collections::BTreeMap<ts_control::NodeId, bool>,
        now: chrono::DateTime<chrono::Utc>,
    ) -> bool {
        let mut changed = false;

        for (&node_id, &online) in online_change {
            if let Some((_pid, existing)) = self.peer_db.get(&node_id)
                && existing.online != Some(online)
            {
                let mut node = existing.clone();
                node.online = Some(online);
                self.peer_db.upsert(&node);
                changed = true;
            }
        }

        for (&node_id, &seen) in peer_seen_change {
            let new_last_seen = if seen { Some(now) } else { None };
            if let Some((_pid, existing)) = self.peer_db.get(&node_id)
                && existing.last_seen != new_last_seen
            {
                let mut node = existing.clone();
                node.last_seen = new_last_seen;
                self.peer_db.upsert(&node);
                changed = true;
            }
        }

        changed
    }

    /// Scrub disco state from any peer displaced from `nk_idx` / `nk_cofactor_idx` ownership after
    /// `tailnet_changed`, and re-seat `endpoint_disco` entries for winning live owners.
    pub(super) fn reconcile_tailnet_ownership_change(&mut self) {
        let displaced_ids: Vec<PeerId> = self
            .peer_db
            .peers()
            .iter()
            .filter_map(|(&id, n)| {
                (!self.peer_db.is_node_owner(id)
                    && (n.disco_key.is_some()
                        || self.peer_db.inactive_disco_key(id).is_some()
                        || self.peer_db.is_unverified_tsmp(id)))
                .then_some(id)
            })
            .collect();
        for id in displaced_ids {
            self.scrub_displaced_peer_disco(id);
        }

        let live_owners: Vec<Node> = self
            .peer_db
            .peers()
            .iter()
            .filter(|&(&id, n)| {
                self.peer_db.is_node_owner(id)
                    && !n.expired
                    && !n.unsigned_peer_api_only
                    && self.endpoint_disco_owners.get(&n.node_key) != Some(&n.stable_id)
            })
            .map(|(_, n)| n.clone())
            .collect();
        for owner in live_owners {
            if let Some(prev) = self.endpoint_disco.remove(&owner.node_key) {
                self.endpoint_disco_owners.remove(&owner.node_key);
                self.track_disco_cofactors(owner.node_key, Some(prev), EndpointDisco::default());
            }
            if let Some(dk) = disco_key_from_control(owner.disco_key, self.effective_self_disco()) {
                let mut ep = EndpointDisco::default();
                ep.update_from_control(Some(dk));
                self.endpoint_disco.insert(owner.node_key, ep);
                self.endpoint_disco_owners
                    .insert(owner.node_key, owner.stable_id.clone());
                self.track_disco_cofactors(owner.node_key, None, ep);
            }
        }
        self.prune_endpoint_disco();
    }
}
