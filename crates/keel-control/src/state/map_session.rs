//! Streaming and unary `/machine/map` session lifecycle, cursor delta tracking, and
//! `WireMapResponse` builders for [`ControlState`].

use std::{
    collections::BTreeSet,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};

use chrono::Utc;
use tokio::sync::{mpsc, watch};
use ts_keys::{MachinePublicKey, NodePublicKey};

use crate::{
    state_helpers::{
        FastMapOutcome, build_map_response_checked_inner, build_map_stream_update_inner,
        bump_revision, bump_revision_for_node, clear_ha_probe_state, commit_map_fields_onto_live,
        disco_key_cofactor_conflicts, evict_stream_signal, filter_advertised_routes_for_record,
        handle_node_online_transition, recompute_and_bump_isolated, recompute_derived,
        remaining_dyn_route_budget, try_apply_map_update_fast, try_open_map_session_fast,
        update_record_from_map_req, verify_machine_key,
    },
    wire::{WireMapRequest, WireMapResponse},
};

use super::{ControlState, PreflightAuth};

const MAX_QUEUED_HA_PINGS_PER_STREAM: usize = 8;
/// Max concurrent active `/machine/map` (`Stream: true`) sessions per node (oldest evicted).
pub const MAX_MAP_STREAMS_PER_NODE: usize = 2;
/// Hard ceiling on in-flight `/machine/map` (`Stream: true`) guards per node before async drop.
const HARD_MAX_INFLIGHT_STREAMS_PER_NODE: usize = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MapReject {
    Unauthorized,
    BadRequest,
    TooManyStreams,
    RateLimited,
    PersistFailed,
}

/// Per-stream revision and peer-visibility cursor enabling incremental `PeersChanged` /
/// `PeersRemoved` delta streaming when `policy_rev` is unchanged.
#[derive(Debug, Clone, Default)]
pub struct MapStreamCursor {
    pub(crate) sent_initial: bool,
    pub(crate) last_observed_rev: u64,
    pub(crate) last_policy_rev: u64,
    pub(crate) prev_peers: BTreeSet<i64>,
}

impl MapStreamCursor {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn last_observed_rev(&self) -> u64 {
        self.last_observed_rev
    }

    pub fn visible_peers(&self) -> &BTreeSet<i64> {
        &self.prev_peers
    }

    /// Rewind `last_observed_rev` without cloning `prev_peers` (used by `benches/ci_gate.rs` to
    /// measure steady-state delta synthesis deterministically).
    #[doc(hidden)]
    pub fn rewind_observed_rev_for_bench(&mut self, rev: u64) {
        self.last_observed_rev = rev;
    }
}

/// RAII guard for an active `/machine/map` (`Stream: true`) session; decrements `active_streams`
/// and broadcasts `Online: false` (or purges ephemeral nodes) when dropped.
pub struct MapSessionGuard {
    state: Arc<ControlState>,
    node_id: i64,
    node_key: NodePublicKey,
    client_machine_key: MachinePublicKey,
    stream_id: u64,
    cancel_rx: watch::Receiver<bool>,
    dropped_flag: Arc<AtomicBool>,
}

impl MapSessionGuard {
    pub fn node_id(&self) -> i64 {
        self.node_id
    }
    pub fn node_key(&self) -> NodePublicKey {
        self.node_key
    }
    pub fn client_machine_key(&self) -> MachinePublicKey {
        self.client_machine_key
    }
    pub fn cancelled_rx(&self) -> watch::Receiver<bool> {
        self.cancel_rx.clone()
    }
    pub fn dropped_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.dropped_flag)
    }
}

impl Drop for MapSessionGuard {
    fn drop(&mut self) {
        self.dropped_flag.store(true, Ordering::Release);
        self.state
            .close_map_session(self.node_id, self.node_key, self.stream_id);
    }
}

impl ControlState {
    /// Fast read-only preflight check for `/machine/map` executed *before* reserving
    /// `session_sem` / `machine_limiter` or acquiring `async_write_lock`.
    pub fn preflight_map(
        &self,
        client_machine_key: MachinePublicKey,
        req: &WireMapRequest,
    ) -> Result<PreflightAuth, MapReject> {
        let Some(node_key) = req.node_key else {
            return Err(MapReject::BadRequest);
        };
        let guard = self.lock_inner();
        let Some(&node_id) = guard.key_to_id.get(&node_key) else {
            return Err(MapReject::Unauthorized);
        };
        let Some(orig_rec) = guard.nodes.get(&node_id) else {
            return Err(MapReject::Unauthorized);
        };
        if orig_rec.expired || !verify_machine_key(orig_rec, client_machine_key) {
            return Err(MapReject::Unauthorized);
        }
        if req.stream && orig_rec.active_stream_ids.len() >= HARD_MAX_INFLIGHT_STREAMS_PER_NODE {
            return Err(MapReject::TooManyStreams);
        }
        Ok(if orig_rec.is_static {
            PreflightAuth::Static
        } else {
            PreflightAuth::Dynamic
        })
    }

    /// Async wrapper for [`Self::apply_map_update`]. Pure `ReadOnly: true` polls enforce the
    /// per-node poll rate limit without acquiring `async_write_lock` or `spawn_blocking` so
    /// read-only pollers cannot starve writers (`[D-H03]`).
    pub async fn apply_map_update_async(
        self: &Arc<Self>,
        client_machine_key: MachinePublicKey,
        req: WireMapRequest,
    ) -> Result<i64, MapReject> {
        if req.read_only == Some(true) {
            return self.authorize_readonly_map_poll(client_machine_key, &req);
        }
        let rate_prechecked = {
            let mut guard = self.lock_inner();
            match try_apply_map_update_fast(
                &mut guard,
                &self.rev_tx,
                self.state_path.is_some(),
                self.reload_in_flight.load(Ordering::Acquire),
                self.durable_persists_in_flight.load(Ordering::Acquire) > 0,
                client_machine_key,
                &req,
            ) {
                FastMapOutcome::Done(res) => {
                    let wake_ha = res.is_ok() && crate::state_ha::needs_ha_tick_inner(&guard);
                    drop(guard);
                    self.notify_ha_if_needed(wake_ha);
                    return res;
                }
                FastMapOutcome::NeedsPersistPath { rate_prechecked } => rate_prechecked,
            }
        };
        self.yield_for_pending_reload().await;
        let _async_tx = self.async_write_lock.lock().await;
        if self.state_path.is_some() {
            let st = Arc::clone(self);
            tokio::task::spawn_blocking(move || {
                st.apply_map_update_inner(client_machine_key, &req, rate_prechecked)
            })
            .await
            .unwrap_or(Err(MapReject::PersistFailed))
        } else {
            self.apply_map_update_inner(client_machine_key, &req, rate_prechecked)
        }
    }

    fn authorize_readonly_map_poll(
        &self,
        client_machine_key: MachinePublicKey,
        req: &WireMapRequest,
    ) -> Result<i64, MapReject> {
        let Some(node_key) = req.node_key else {
            return Err(MapReject::BadRequest);
        };
        let mut guard = self.lock_inner();
        let Some(&node_id) = guard.key_to_id.get(&node_key) else {
            return Err(MapReject::Unauthorized);
        };
        let Some(orig_rec) = guard.nodes.get(&node_id) else {
            return Err(MapReject::Unauthorized);
        };
        if orig_rec.expired || !verify_machine_key(orig_rec, client_machine_key) {
            return Err(MapReject::Unauthorized);
        }
        if !guard.allow_map_mutation(node_id, Instant::now()) {
            return Err(MapReject::RateLimited);
        }
        Ok(node_id)
    }

    /// Apply a non-streaming `/machine/map` update (`Stream: false`).
    pub fn apply_map_update(
        &self,
        mk: MachinePublicKey,
        req: &WireMapRequest,
    ) -> Result<i64, MapReject> {
        self.apply_map_update_inner(mk, req, false)
    }

    fn apply_map_update_inner(
        &self,
        client_machine_key: MachinePublicKey,
        req: &WireMapRequest,
        rate_prechecked: bool,
    ) -> Result<i64, MapReject> {
        let Some(node_key) = req.node_key else {
            return Err(MapReject::BadRequest);
        };
        let _tx = self.lock_write();
        let mut guard = self.lock_inner();
        let Some(&node_id) = guard.key_to_id.get(&node_key) else {
            return Err(MapReject::Unauthorized);
        };
        let manifest = Arc::clone(&guard.manifest);
        let route_budget = remaining_dyn_route_budget(&guard, Some(node_id));
        let Some(orig_rec) = guard.nodes.get(&node_id) else {
            return Err(MapReject::Unauthorized);
        };
        if orig_rec.expired || !verify_machine_key(orig_rec, client_machine_key) {
            return Err(MapReject::Unauthorized);
        }
        let mut cand = orig_rec.clone();
        if !rate_prechecked && !guard.allow_map_mutation(node_id, Instant::now()) {
            return Err(MapReject::RateLimited);
        }
        let mut changed = false;
        let mut routes_changed = false;
        let mut durable_changed = false;
        if req.read_only != Some(true) {
            let prev_disco = cand.disco_key;
            let prev_derp = cand.home_derp;
            let prev_cap = cand.cap;
            let prev_adv_routes = cand.advertised_routes.clone();
            let disco_allowed = req
                .disco_key
                .is_none_or(|dk| !disco_key_cofactor_conflicts(&guard.nodes, dk, node_id));
            changed |= update_record_from_map_req(
                &mut cand,
                req,
                false,
                &manifest,
                route_budget,
                disco_allowed,
                &mut routes_changed,
            );
            if !cand.is_static
                && !cand.ephemeral
                && (routes_changed
                    || cand.advertised_routes != prev_adv_routes
                    || cand.disco_key != prev_disco
                    || cand.home_derp != prev_derp
                    || cand.cap != prev_cap)
            {
                durable_changed = true;
            }
        }
        let did_persist = self.state_path.is_some() && durable_changed;
        if did_persist {
            if !rate_prechecked
                && !cand.is_static
                && !guard.allow_durable_persist_with_bk(
                    client_machine_key,
                    cand.bootstrap_key_digest,
                    Instant::now(),
                )
            {
                return Err(MapReject::RateLimited);
            }
            let Ok(reacquired) =
                self.persist_override_with_rollback(guard, Some(node_id), Some(&cand), None, None)
            else {
                return Err(MapReject::PersistFailed);
            };
            guard = reacquired;
            if let Some(live) = guard.nodes.get_mut(&node_id) {
                live.persist_in_flight = false;
            }
        }
        if did_persist {
            let mut post_mutated = false;
            let post_manifest = Arc::clone(&guard.manifest);
            let post_route_budget = remaining_dyn_route_budget(&guard, Some(node_id));
            let disco_conflict_after_persist = cand
                .disco_key
                .is_some_and(|dk| disco_key_cofactor_conflicts(&guard.nodes, dk, node_id));
            if disco_conflict_after_persist {
                cand.disco_key = guard
                    .nodes
                    .get(&node_id)
                    .and_then(|live| live.disco_key)
                    .filter(|&dk| !disco_key_cofactor_conflicts(&guard.nodes, dk, node_id));
                post_mutated = true;
            }
            if !cand.is_static {
                let post_filtered = filter_advertised_routes_for_record(
                    &cand,
                    cand.advertised_routes.iter().copied(),
                    &post_manifest,
                    post_route_budget,
                );
                if cand.advertised_routes != post_filtered {
                    cand.advertised_routes = post_filtered.clone();
                    cand.hostinfo.routable_ips = post_filtered;
                    post_mutated = true;
                }
            }
            if post_mutated && !cand.is_static && !cand.ephemeral {
                let Ok(reacquired2) = self.persist_override_with_rollback(
                    guard,
                    Some(node_id),
                    Some(&cand),
                    None,
                    None,
                ) else {
                    let rb = self.lock_inner();
                    self.best_effort_restore_persisted_state(rb);
                    return Err(MapReject::PersistFailed);
                };
                guard = reacquired2;
            }
        }
        let post_manifest = Arc::clone(&guard.manifest);
        if let Some(live) = guard.nodes.get_mut(&node_id)
            && live.node_key == node_key
        {
            if cand.candidate_approved_routes(&post_manifest)
                != live.candidate_approved_routes(&post_manifest)
            {
                routes_changed = true;
            }
            commit_map_fields_onto_live(live, cand);
        }
        if routes_changed {
            drop(recompute_derived(&mut guard));
            bump_revision(&mut guard, &self.rev_tx);
        } else if changed {
            bump_revision_for_node(&mut guard, &self.rev_tx, Some(node_id));
        }
        let wake_ha = crate::state_ha::needs_ha_tick_inner(&guard);
        drop(guard);
        self.notify_ha_if_needed(wake_ha);
        Ok(node_id)
    }

    /// Async wrapper for [`Self::open_map_session`] serialized via `async_write_lock` +
    /// `spawn_blocking` when disk persistence is enabled.
    pub async fn open_map_session_async(
        self: &Arc<Self>,
        client_machine_key: MachinePublicKey,
        req: WireMapRequest,
    ) -> Result<
        (
            MapSessionGuard,
            mpsc::Receiver<String>,
            watch::Receiver<u64>,
        ),
        MapReject,
    > {
        let rate_prechecked = {
            let mut guard = self.lock_inner();
            match try_open_map_session_fast(
                &mut guard,
                &self.rev_tx,
                self.state_path.is_some(),
                self.reload_in_flight.load(Ordering::Acquire),
                self.durable_persists_in_flight.load(Ordering::Acquire) > 0,
                client_machine_key,
                &req,
                MAX_MAP_STREAMS_PER_NODE,
                HARD_MAX_INFLIGHT_STREAMS_PER_NODE,
                MAX_QUEUED_HA_PINGS_PER_STREAM,
            ) {
                FastMapOutcome::Done(res) => {
                    let wake_ha = res.is_ok() && crate::state_ha::needs_ha_tick_inner(&guard);
                    drop(guard);
                    self.notify_ha_if_needed(wake_ha);
                    return res.map(|(node_id, node_key, stream_id, ping_rx, cancel_rx)| {
                        let rev_rx = self.rev_tx.subscribe();
                        (
                            MapSessionGuard {
                                state: Arc::clone(self),
                                node_id,
                                node_key,
                                client_machine_key,
                                stream_id,
                                cancel_rx,
                                dropped_flag: Arc::new(AtomicBool::new(false)),
                            },
                            ping_rx,
                            rev_rx,
                        )
                    });
                }
                FastMapOutcome::NeedsPersistPath { rate_prechecked } => rate_prechecked,
            }
        };
        self.yield_for_pending_reload().await;
        let _async_tx = self.async_write_lock.lock().await;
        if self.state_path.is_some() {
            let st = Arc::clone(self);
            tokio::task::spawn_blocking(move || {
                st.open_map_session_inner(client_machine_key, &req, rate_prechecked)
            })
            .await
            .unwrap_or(Err(MapReject::PersistFailed))
        } else {
            self.open_map_session_inner(client_machine_key, &req, rate_prechecked)
        }
    }

    /// Register a streaming `/machine/map` (`Stream: true`) long-poll session.
    pub fn open_map_session(
        self: &Arc<Self>,
        client_machine_key: MachinePublicKey,
        req: &WireMapRequest,
    ) -> Result<
        (
            MapSessionGuard,
            mpsc::Receiver<String>,
            watch::Receiver<u64>,
        ),
        MapReject,
    > {
        self.open_map_session_inner(client_machine_key, req, false)
    }

    fn open_map_session_inner(
        self: &Arc<Self>,
        client_machine_key: MachinePublicKey,
        req: &WireMapRequest,
        rate_prechecked: bool,
    ) -> Result<
        (
            MapSessionGuard,
            mpsc::Receiver<String>,
            watch::Receiver<u64>,
        ),
        MapReject,
    > {
        let Some(node_key) = req.node_key else {
            return Err(MapReject::BadRequest);
        };
        let _tx = self.lock_write();
        let mut guard = self.lock_inner();
        let Some(&node_id) = guard.key_to_id.get(&node_key) else {
            return Err(MapReject::Unauthorized);
        };
        let manifest = Arc::clone(&guard.manifest);
        let route_budget = remaining_dyn_route_budget(&guard, Some(node_id));
        let Some(orig_rec) = guard.nodes.get(&node_id) else {
            return Err(MapReject::Unauthorized);
        };
        if orig_rec.expired || !verify_machine_key(orig_rec, client_machine_key) {
            return Err(MapReject::Unauthorized);
        }
        if orig_rec.active_stream_ids.len() >= HARD_MAX_INFLIGHT_STREAMS_PER_NODE {
            return Err(MapReject::TooManyStreams);
        }
        let mut cand = orig_rec.clone();
        if !rate_prechecked && !guard.allow_map_stream_open(node_id, Instant::now()) {
            return Err(MapReject::RateLimited);
        }
        cand.last_seen = Some(Utc::now());
        let mut routes_changed = false;
        let mut map_changed = false;
        let mut durable_changed = false;
        if req.read_only != Some(true) {
            let prev_disco = cand.disco_key;
            let prev_derp = cand.home_derp;
            let prev_cap = cand.cap;
            let prev_adv_routes = cand.advertised_routes.clone();
            let disco_allowed = req
                .disco_key
                .is_none_or(|dk| !disco_key_cofactor_conflicts(&guard.nodes, dk, node_id));
            map_changed |= update_record_from_map_req(
                &mut cand,
                req,
                true,
                &manifest,
                route_budget,
                disco_allowed,
                &mut routes_changed,
            );
            if !cand.is_static
                && !cand.ephemeral
                && (routes_changed
                    || cand.advertised_routes != prev_adv_routes
                    || cand.disco_key != prev_disco
                    || cand.home_derp != prev_derp
                    || cand.cap != prev_cap)
            {
                durable_changed = true;
            }
        }

        let did_persist = self.state_path.is_some() && durable_changed;
        if did_persist {
            if !rate_prechecked
                && !cand.is_static
                && !guard.allow_durable_persist_with_bk(
                    client_machine_key,
                    cand.bootstrap_key_digest,
                    Instant::now(),
                )
            {
                return Err(MapReject::RateLimited);
            }
            let Ok(reacquired) =
                self.persist_override_with_rollback(guard, Some(node_id), Some(&cand), None, None)
            else {
                return Err(MapReject::PersistFailed);
            };
            guard = reacquired;
            if let Some(live) = guard.nodes.get_mut(&node_id) {
                live.persist_in_flight = false;
            }
        }
        if did_persist {
            let mut post_mutated = false;
            let post_manifest = Arc::clone(&guard.manifest);
            let post_route_budget = remaining_dyn_route_budget(&guard, Some(node_id));
            let disco_conflict_after_persist = cand
                .disco_key
                .is_some_and(|dk| disco_key_cofactor_conflicts(&guard.nodes, dk, node_id));
            if disco_conflict_after_persist {
                cand.disco_key = guard
                    .nodes
                    .get(&node_id)
                    .and_then(|live| live.disco_key)
                    .filter(|&dk| !disco_key_cofactor_conflicts(&guard.nodes, dk, node_id));
                post_mutated = true;
            }
            if !cand.is_static {
                let post_filtered = filter_advertised_routes_for_record(
                    &cand,
                    cand.advertised_routes.iter().copied(),
                    &post_manifest,
                    post_route_budget,
                );
                if cand.advertised_routes != post_filtered {
                    cand.advertised_routes = post_filtered.clone();
                    cand.hostinfo.routable_ips = post_filtered;
                    post_mutated = true;
                }
            }
            if post_mutated && !cand.is_static && !cand.ephemeral {
                let Ok(reacquired2) = self.persist_override_with_rollback(
                    guard,
                    Some(node_id),
                    Some(&cand),
                    None,
                    None,
                ) else {
                    let rb = self.lock_inner();
                    self.best_effort_restore_persisted_state(rb);
                    return Err(MapReject::PersistFailed);
                };
                guard = reacquired2;
            }
        }
        let post_manifest = Arc::clone(&guard.manifest);
        let stream_id = guard.next_stream_id;
        guard.next_stream_id = guard.next_stream_id.wrapping_add(1);
        let was_online = {
            let Some(live) = guard.nodes.get_mut(&node_id) else {
                let wake_ha = crate::state_ha::needs_ha_tick_inner(&guard);
                drop(guard);
                self.notify_ha_if_needed(wake_ha);
                return Err(MapReject::Unauthorized);
            };
            live.persist_in_flight = false;
            if live.node_key != node_key
                || live.expired
                || !verify_machine_key(live, client_machine_key)
            {
                let wake_ha = crate::state_ha::needs_ha_tick_inner(&guard);
                drop(guard);
                self.notify_ha_if_needed(wake_ha);
                return Err(MapReject::Unauthorized);
            }
            if live.active_stream_ids.len() >= HARD_MAX_INFLIGHT_STREAMS_PER_NODE {
                let wake_ha = crate::state_ha::needs_ha_tick_inner(&guard);
                drop(guard);
                self.notify_ha_if_needed(wake_ha);
                return Err(MapReject::TooManyStreams);
            }
            if cand.candidate_approved_routes(&post_manifest)
                != live.candidate_approved_routes(&post_manifest)
            {
                routes_changed = true;
            }
            let prev_online = live.is_online();
            commit_map_fields_onto_live(live, cand);
            live.last_seen = Some(Utc::now());
            live.active_stream_ids.insert(stream_id);
            live.bump_cache_gen();
            prev_online
        };

        let existing_sids: Vec<u64> = guard
            .stream_ping_senders
            .iter()
            .filter_map(|(&sid, &(nid, _))| (nid == node_id).then_some(sid))
            .collect();
        if existing_sids.len() >= MAX_MAP_STREAMS_PER_NODE {
            let evict_n = existing_sids.len() + 1 - MAX_MAP_STREAMS_PER_NODE;
            for sid in existing_sids.into_iter().take(evict_n) {
                evict_stream_signal(&mut guard, sid);
            }
        }

        let (ping_tx, ping_rx) = mpsc::channel(MAX_QUEUED_HA_PINGS_PER_STREAM);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        guard
            .stream_ping_senders
            .insert(stream_id, (node_id, ping_tx));
        guard.stream_cancels.insert(stream_id, (node_id, cancel_tx));

        if !was_online {
            handle_node_online_transition(&mut guard, &self.rev_tx, node_id, routes_changed);
        } else if routes_changed {
            drop(recompute_derived(&mut guard));
            bump_revision(&mut guard, &self.rev_tx);
        } else if map_changed {
            bump_revision_for_node(&mut guard, &self.rev_tx, Some(node_id));
        }
        let rev_rx = self.rev_tx.subscribe();
        let wake_ha = crate::state_ha::needs_ha_tick_inner(&guard);
        drop(guard);
        self.notify_ha_if_needed(wake_ha);
        Ok((
            MapSessionGuard {
                state: Arc::clone(self),
                node_id,
                node_key,
                client_machine_key,
                stream_id,
                cancel_rx,
                dropped_flag: Arc::new(AtomicBool::new(false)),
            },
            ping_rx,
            rev_rx,
        ))
    }

    fn close_map_session(&self, node_id: i64, expected_node_key: NodePublicKey, stream_id: u64) {
        let mut guard = self.lock_inner();
        guard.stream_ping_senders.remove(&stream_id);
        guard.stream_cancels.remove(&stream_id);
        let mut went_offline = false;
        let mut remove_ephemeral_key = None;
        let mut removed_ephemeral_had_routes = false;
        let manifest = Arc::clone(&guard.manifest);
        if let Some(rec) = guard.nodes.get_mut(&node_id)
            && rec.active_stream_ids.remove(&stream_id)
        {
            rec.last_seen = Some(Utc::now());
            rec.bump_cache_gen();
            if rec.active_stream_ids.is_empty() {
                went_offline = true;
                if rec.node_key == expected_node_key
                    && rec.ephemeral
                    && !rec.is_static
                    && !rec.persist_in_flight
                {
                    removed_ephemeral_had_routes =
                        !rec.candidate_approved_routes(&manifest).is_empty();
                    remove_ephemeral_key = Some(rec.node_key);
                }
            }
        }
        let removed_ephemeral = remove_ephemeral_key.is_some();
        if let Some(k) = remove_ephemeral_key {
            guard.key_to_id.remove(&k);
            guard.nodes.remove(&node_id);
            guard.map_update_buckets.remove(&node_id);
            clear_ha_probe_state(&mut guard, node_id, false);
        }
        if went_offline {
            clear_ha_probe_state(&mut guard, node_id, false);
            if removed_ephemeral {
                recompute_and_bump_isolated(
                    &mut guard,
                    &self.rev_tx,
                    node_id,
                    removed_ephemeral_had_routes,
                    None,
                );
            } else {
                handle_node_online_transition(&mut guard, &self.rev_tx, node_id, false);
            }
        }
        let wake_ha = crate::state_ha::needs_ha_tick_inner(&guard);
        drop(guard);
        if removed_ephemeral {
            self.auth_keys_notify.notify_one();
            self.revocation_wake.notify_one();
        }
        self.notify_ha_if_needed(wake_ha);
    }

    /// Fast visibility check: returns `true` if the transition `prev_rev -> cur_rev` was a single
    /// non-policy node mutation on a node that is neither `session.node_id` nor visible to it,
    /// allowing the session's map stream to skip building/compressing an identical full netmap.
    pub fn can_skip_single_node_rev(
        &self,
        prev_rev: u64,
        cur_rev: u64,
        session: &MapSessionGuard,
        visible_peers: &BTreeSet<i64>,
    ) -> bool {
        crate::state_helpers::can_skip_single_node_rev_inner(
            &self.lock_inner(),
            prev_rev,
            cur_rev,
            session.node_id,
            visible_peers,
        )
    }

    /// Build either a full `WireMapResponse` snapshot (on the initial frame or after a `policy_rev`
    /// change) or a compact incremental `PeersChanged` / `PeersRemoved` delta for a live
    /// `/machine/map` stream.
    ///
    /// Returns `Err(())` when the session's node was removed, re-ID'd, expired, or had its
    /// `MachinePublicKey` rotated; returns `Ok(None)` when no visible peer or self field changed.
    #[allow(clippy::result_unit_err)]
    pub fn build_map_stream_update(
        &self,
        session: &MapSessionGuard,
        cur_rev: u64,
        cursor: &mut MapStreamCursor,
    ) -> Result<Option<WireMapResponse>, ()> {
        let guard = self.lock_inner();
        let _ = cur_rev;
        build_map_stream_update_inner(
            &guard,
            session.node_id,
            (session.node_key, session.client_machine_key),
            cursor,
        )
    }

    /// Build a `WireMapResponse` for a live `/machine/map` stream, returning `None` immediately if
    /// the node was removed, re-ID'd, expired, or had its `MachinePublicKey` rotated on `SIGHUP`.
    pub fn build_map_response_for_session(
        &self,
        session: &MapSessionGuard,
        prev_visible_peers: &mut BTreeSet<i64>,
    ) -> Option<WireMapResponse> {
        self.build_map_response_checked(
            session.node_id,
            Some((session.node_key, session.client_machine_key)),
            prev_visible_peers,
        )
    }

    /// Build a complete `WireMapResponse` for `recipient_id`, verifying the node still matches
    /// `(expected_node_key, expected_machine_key)` so a non-streaming response cannot return a
    /// map for a node whose key or machine binding changed concurrently.
    pub fn build_map_response_for_identity(
        &self,
        recipient_id: i64,
        expected_node_key: NodePublicKey,
        expected_machine_key: MachinePublicKey,
        prev_visible_peers: &mut BTreeSet<i64>,
    ) -> Option<WireMapResponse> {
        self.build_map_response_checked(
            recipient_id,
            Some((expected_node_key, expected_machine_key)),
            prev_visible_peers,
        )
    }

    /// Build a complete `WireMapResponse` for `recipient_id`, emitting `PeersRemoved` tombstones
    /// whenever previously visible peers are removed (including transitions to zero visible peers).
    pub fn build_map_response_for(
        &self,
        recipient_id: i64,
        prev_visible_peers: &mut BTreeSet<i64>,
    ) -> Option<WireMapResponse> {
        self.build_map_response_checked(recipient_id, None, prev_visible_peers)
    }

    fn build_map_response_checked(
        &self,
        recipient_id: i64,
        expected_identity: Option<(NodePublicKey, MachinePublicKey)>,
        prev_visible_peers: &mut BTreeSet<i64>,
    ) -> Option<WireMapResponse> {
        let guard = self.lock_inner();
        build_map_response_checked_inner(
            &guard,
            recipient_id,
            expected_identity,
            prev_visible_peers,
        )
    }
}
