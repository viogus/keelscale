//! Node registration preflight, rate-limit quota acquisition, and sync/async `/machine/register`
//! state machine for [`ControlState`].

use std::{
    collections::{BTreeSet, HashSet},
    sync::{Arc, atomic::Ordering},
    time::Instant,
};

use chrono::Utc;
use ts_keys::{MachinePublicKey, NodePublicKey};

use crate::{
    persist::format_sha256_hex,
    state_helpers::{
        FastRegisterOutcome, MAX_REGISTER_AUTH_KEY_BYTES, NodeRecord, allocate_dynamic_ipv4,
        allocate_dynamic_ipv6, allocate_next_node_id, apply_hostinfo_to_record,
        bootstrap_key_allows_node_key, bootstrap_principal_matches_record, bump_revision_for_node,
        check_dyn_active_quotas, check_dyn_active_quotas_excluding_stale,
        check_or_select_bk_retained_eviction, clear_ha_probe_state, commit_cand_onto_live,
        disco_key_cofactor_conflicts, filter_advertised_routes_for_record,
        match_bootstrap_key_digest, node_key_cofactor_conflicts,
        reap_and_sync_unstreamed_ephemerals, recompute_and_bump_isolated,
        remaining_dyn_route_budget, remaining_dyn_route_budget_excl2, resolve_wire_user,
        select_expired_dyn_eviction, sha256_auth_secret, try_register_existing_fast,
        unique_node_name, validate_bootstrap_key_usable, validate_static_tofu_bootstrap,
        verify_machine_key,
    },
    wire::{WireHostInfo, WireRegisterRequest, WireRegisterResponse},
};

use super::{ControlState, DEFAULT_NODE_CAP, MAX_DYNAMIC_NODES, PreflightAuth};

const REG_ERR_PERSIST_FAILED: &str = "control plane state persistence failed";
const REG_ERR_WORKER_FAILED: &str = "control plane register worker failed";
const REG_ERR_RATE_LIMITED: &str = "per-machine register rate limit exceeded";
pub(crate) const REG_ERR_DURABLE_RATE_LIMITED: &str =
    "per-machine durable register rate limit exceeded";

pub(crate) fn classify_register_error(err: &str) -> crate::metrics::RpcResult {
    match err {
        REG_ERR_PERSIST_FAILED | REG_ERR_WORKER_FAILED => crate::metrics::RpcResult::Error,
        REG_ERR_RATE_LIMITED | REG_ERR_DURABLE_RATE_LIMITED => {
            crate::metrics::RpcResult::RateLimited
        }
        _ => crate::metrics::RpcResult::Rejected,
    }
}

impl ControlState {
    /// Fast read-only preflight check for `/machine/register` executed *before* reserving
    /// `session_sem` / `machine_limiter` or acquiring `async_write_lock`, rejecting unauthenticated
    /// or malformed probes in microseconds without consuming session slots or queuing on `fsync`.
    #[allow(clippy::result_large_err)]
    pub fn preflight_register(
        &self,
        client_machine_key: MachinePublicKey,
        req: &WireRegisterRequest,
    ) -> Result<PreflightAuth, WireRegisterResponse> {
        let Some(node_key) = req.node_key else {
            return Err(WireRegisterResponse::rejected(
                "RegisterRequest missing NodeKey",
            ));
        };
        if node_key.to_bytes().iter().all(|&b| b == 0) {
            return Err(WireRegisterResponse::rejected(
                "RegisterRequest NodeKey cannot be all zeros",
            ));
        }
        if !ts_keys::is_contributory_x25519_public(&node_key.to_bytes()) {
            return Err(WireRegisterResponse::rejected(
                "RegisterRequest NodeKey cannot be a low-order Curve25519 point",
            ));
        }
        let now = Utc::now();
        let is_past_expiry = req.expiry.is_some_and(|exp| exp <= now);
        let supplied_auth = match req
            .auth
            .as_ref()
            .map(|a| a.auth_key.trim())
            .filter(|s| !s.is_empty())
        {
            Some(s) if s.len() > MAX_REGISTER_AUTH_KEY_BYTES => {
                return Err(WireRegisterResponse::rejected(
                    "RegisterRequest auth key exceeds maximum length",
                ));
            }
            other => other,
        };
        let supplied_digest = supplied_auth.map(sha256_auth_secret);

        let guard = self.lock_inner();
        let matched_bk = supplied_digest
            .as_ref()
            .and_then(|d| match_bootstrap_key_digest(&guard.manifest, d))
            .cloned();
        if let Some(ref bk) = matched_bk {
            let existing_id = guard.key_to_id.get(&node_key).copied().or_else(|| {
                req.old_node_key
                    .and_then(|k| guard.key_to_id.get(&k).copied())
            });
            validate_bootstrap_key_usable(
                &guard.nodes,
                &guard.consumed_bootstrap_digests,
                bk,
                now,
                existing_id,
            )
            .map_err(WireRegisterResponse::rejected)?;
        }

        if let Some(old_key) = req.old_node_key
            && old_key != node_key
            && guard.key_to_id.contains_key(&old_key)
            && (guard.key_to_id.contains_key(&node_key)
                || node_key_cofactor_conflicts(&guard.nodes, node_key, None, None))
        {
            return Err(WireRegisterResponse::rejected(
                "target NodeKey for OldNodeKey rotation is already registered to another node",
            ));
        }

        if let Some(&existing_id) = guard.key_to_id.get(&node_key) {
            let Some(orig_rec) = guard.nodes.get(&existing_id) else {
                return Err(WireRegisterResponse::rejected(
                    "internal node index mismatch",
                ));
            };
            let mut needs_tofu_write = false;
            if let Some(pinned) = orig_rec.pinned_machine_key {
                if pinned != client_machine_key {
                    return Err(WireRegisterResponse::rejected(
                        "Noise machine_key does not match manifest pinned machine_key",
                    ));
                }
            } else if let Some(bound) = orig_rec.bound_machine_key {
                if bound != client_machine_key {
                    return Err(WireRegisterResponse::rejected(
                        "Noise machine_key mismatch for registered node_key",
                    ));
                }
            } else {
                let Some(ref bk) = matched_bk else {
                    return Err(WireRegisterResponse::rejected(
                        "static node without pinned machine_key requires a bootstrap auth key for initial machine binding",
                    ));
                };
                validate_static_tofu_bootstrap(&guard.manifest, orig_rec, bk)
                    .map_err(WireRegisterResponse::rejected)?;
                needs_tofu_write = true;
            }
            if is_past_expiry && orig_rec.is_static {
                return Err(WireRegisterResponse::rejected(
                    "declarative static manifest node cannot self-expire; remove it from tailnet.hujson",
                ));
            }
            if is_past_expiry && orig_rec.expired {
                let (uid, login, _) =
                    resolve_wire_user(&guard.manifest, orig_rec.user_id, &orig_rec.tags);
                return Err(WireRegisterResponse::expired(uid, &login));
            }
            if !is_past_expiry && orig_rec.expired {
                if let Some(ref bk) = matched_bk {
                    if !orig_rec.is_static {
                        if !bootstrap_principal_matches_record(orig_rec, bk)
                            || !bootstrap_key_allows_node_key(bk, node_key)
                        {
                            return Err(WireRegisterResponse::rejected(
                                "bootstrap auth key tags/user/allowed_node_keys do not match existing dynamic node principal",
                            ));
                        }
                        check_dyn_active_quotas_excluding_stale(
                            &guard,
                            MAX_DYNAMIC_NODES,
                            bk.digest,
                            client_machine_key,
                            Some(existing_id),
                            now,
                        )
                        .map_err(WireRegisterResponse::rejected)?;
                        if orig_rec.bootstrap_key_digest != Some(bk.digest) {
                            check_or_select_bk_retained_eviction(&guard, bk.digest, existing_id)
                                .map_err(WireRegisterResponse::rejected)?;
                        }
                    }
                } else if !needs_tofu_write {
                    let (uid, login, _) =
                        resolve_wire_user(&guard.manifest, orig_rec.user_id, &orig_rec.tags);
                    return Err(WireRegisterResponse::expired(uid, &login));
                }
            }
            return Ok(if orig_rec.is_static {
                PreflightAuth::Static
            } else {
                PreflightAuth::Dynamic
            });
        }

        if is_past_expiry {
            return Err(WireRegisterResponse::expired(1, "logged-out"));
        }

        if let Some(old_key) = req.old_node_key
            && let Some(&existing_id) = guard.key_to_id.get(&old_key)
        {
            let Some(ref bk) = matched_bk else {
                return Err(WireRegisterResponse::rejected(
                    "key rotation requires a valid bootstrap auth key",
                ));
            };
            let Some(orig_rec) = guard.nodes.get(&existing_id) else {
                return Err(WireRegisterResponse::rejected(
                    "internal node index mismatch",
                ));
            };
            if orig_rec.is_static {
                return Err(WireRegisterResponse::rejected(
                    "static manifest node_key cannot be rotated via OldNodeKey; update tailnet.hujson",
                ));
            }
            if orig_rec.effective_machine_key() != Some(client_machine_key) {
                return Err(WireRegisterResponse::rejected(
                    "Noise machine_key does not match existing node machine_key for OldNodeKey rotation",
                ));
            }
            if !bootstrap_principal_matches_record(orig_rec, bk)
                || !bootstrap_key_allows_node_key(bk, node_key)
            {
                return Err(WireRegisterResponse::rejected(
                    "bootstrap auth key tags/user/allowed_node_keys do not match existing dynamic node principal",
                ));
            }
            if orig_rec.expired || orig_rec.bootstrap_key_digest != Some(bk.digest) {
                check_dyn_active_quotas_excluding_stale(
                    &guard,
                    MAX_DYNAMIC_NODES,
                    bk.digest,
                    client_machine_key,
                    Some(existing_id),
                    now,
                )
                .map_err(WireRegisterResponse::rejected)?;
            }
            if orig_rec.bootstrap_key_digest != Some(bk.digest) {
                check_or_select_bk_retained_eviction(&guard, bk.digest, existing_id)
                    .map_err(WireRegisterResponse::rejected)?;
            }
            return Ok(PreflightAuth::Dynamic);
        }

        let Some(ref bk) = matched_bk else {
            return Err(WireRegisterResponse::rejected(
                "node_key is not declared in tailnet manifest and no valid bootstrap auth key was provided",
            ));
        };
        if !bootstrap_key_allows_node_key(bk, node_key) {
            return Err(WireRegisterResponse::rejected(
                "bootstrap auth key allowed_node_keys does not permit this node_key",
            ));
        }
        if node_key_cofactor_conflicts(&guard.nodes, node_key, None, None) {
            return Err(WireRegisterResponse::rejected(
                "NodeKey shares a Curve25519 cofactor with an already registered node",
            ));
        }
        check_dyn_active_quotas_excluding_stale(
            &guard,
            MAX_DYNAMIC_NODES,
            bk.digest,
            client_machine_key,
            None,
            now,
        )
        .map_err(WireRegisterResponse::rejected)?;
        Ok(PreflightAuth::Dynamic)
    }

    /// Acquire one `/machine/register` rate-limit token for `client_machine_key` (and for the
    /// enrolling `bootstrap_keys` entry on fresh dynamic enrollments) before acquiring
    /// `async_write_lock` or `spawn_blocking` (`[H-14]`, `[H-05]`).
    pub fn try_acquire_register_quota(
        &self,
        client_machine_key: MachinePublicKey,
        req: &WireRegisterRequest,
    ) -> bool {
        let supplied_auth = req
            .auth
            .as_ref()
            .map(|a| a.auth_key.trim())
            .filter(|s| !s.is_empty());
        if supplied_auth.is_some_and(|s| s.len() > MAX_REGISTER_AUTH_KEY_BYTES) {
            return false;
        }
        let supplied_digest = supplied_auth.map(sha256_auth_secret);
        let mut guard = self.lock_inner();
        let target_bk = req
            .node_key
            .and_then(|k| guard.key_to_id.get(&k))
            .or_else(|| req.old_node_key.and_then(|k| guard.key_to_id.get(&k)))
            .and_then(|id| guard.nodes.get(id))
            .filter(|n| verify_machine_key(n, client_machine_key))
            .and_then(|n| n.bootstrap_key_digest);
        let matched_supplied_bk = supplied_digest
            .as_ref()
            .and_then(|d| match_bootstrap_key_digest(&guard.manifest, d))
            .map(|bk| bk.digest);
        let bk_digest = matched_supplied_bk.or(target_bk);
        let known_mk = bk_digest.is_some()
            || guard
                .nodes
                .values()
                .any(|n| n.effective_machine_key() == Some(client_machine_key));
        guard.allow_register_rpc(client_machine_key, bk_digest, known_mk, Instant::now())
    }

    /// Async wrapper for [`Self::handle_register`] serialized via `async_write_lock` +
    /// `spawn_blocking` when disk persistence is enabled.
    pub async fn handle_register_async(
        self: &Arc<Self>,
        client_machine_key: MachinePublicKey,
        req: WireRegisterRequest,
    ) -> (WireRegisterResponse, bool) {
        if !self.try_acquire_register_quota(client_machine_key, &req) {
            return (WireRegisterResponse::rejected(REG_ERR_RATE_LIMITED), false);
        }
        self.handle_register_prechecked_async(client_machine_key, req)
            .await
    }

    pub(crate) async fn handle_register_prechecked_async(
        self: &Arc<Self>,
        client_machine_key: MachinePublicKey,
        req: WireRegisterRequest,
    ) -> (WireRegisterResponse, bool) {
        let durable_prechecked = {
            let mut guard = self.lock_inner();
            match try_register_existing_fast(
                &mut guard,
                &self.rev_tx,
                self.state_path.is_some(),
                self.reload_in_flight.load(Ordering::Acquire),
                self.durable_persists_in_flight.load(Ordering::Acquire) > 0,
                client_machine_key,
                &req,
            ) {
                FastRegisterOutcome::Done(fast) => {
                    let wake_ha = crate::state_ha::needs_ha_tick_inner(&guard);
                    let wake_rev = fast.0.node_key_expired && fast.1;
                    drop(guard);
                    if fast.1 {
                        self.auth_keys_notify.notify_one();
                    }
                    if wake_rev {
                        self.revocation_wake.notify_one();
                    }
                    self.notify_ha_if_needed(wake_ha);
                    return fast;
                }
                FastRegisterOutcome::NeedsSlowPath { durable_prechecked } => durable_prechecked,
            }
        };
        self.yield_for_pending_reload().await;
        let _async_tx = self.async_write_lock.lock().await;
        if self.state_path.is_some() {
            let st = Arc::clone(self);
            match tokio::task::spawn_blocking(move || {
                st.handle_register_inner(client_machine_key, req, true, durable_prechecked)
            })
            .await
            {
                Ok(res) => res,
                Err(_) => (WireRegisterResponse::rejected(REG_ERR_WORKER_FAILED), false),
            }
        } else {
            self.handle_register_inner(client_machine_key, req, true, durable_prechecked)
        }
    }

    pub fn handle_register(
        &self,
        client_machine_key: MachinePublicKey,
        req: WireRegisterRequest,
    ) -> (WireRegisterResponse, bool) {
        self.handle_register_inner(client_machine_key, req, false, false)
    }

    fn handle_register_inner(
        &self,
        client_machine_key: MachinePublicKey,
        req: WireRegisterRequest,
        quota_prechecked: bool,
        durable_prechecked: bool,
    ) -> (WireRegisterResponse, bool) {
        if !quota_prechecked && !self.try_acquire_register_quota(client_machine_key, &req) {
            return (WireRegisterResponse::rejected(REG_ERR_RATE_LIMITED), false);
        }
        let Some(node_key) = req.node_key else {
            return (
                WireRegisterResponse::rejected("RegisterRequest missing NodeKey"),
                false,
            );
        };
        if node_key.to_bytes().iter().all(|&b| b == 0) {
            return (
                WireRegisterResponse::rejected("RegisterRequest NodeKey cannot be all zeros"),
                false,
            );
        }
        if !ts_keys::is_contributory_x25519_public(&node_key.to_bytes()) {
            return (
                WireRegisterResponse::rejected(
                    "RegisterRequest NodeKey cannot be a low-order Curve25519 point",
                ),
                false,
            );
        }

        let supplied_auth = match req
            .auth
            .as_ref()
            .map(|a| a.auth_key.trim())
            .filter(|s| !s.is_empty())
        {
            Some(s) if s.len() > MAX_REGISTER_AUTH_KEY_BYTES => {
                return (
                    WireRegisterResponse::rejected(
                        "RegisterRequest auth key exceeds maximum length",
                    ),
                    false,
                );
            }
            other => other,
        };
        let supplied_digest = supplied_auth.map(sha256_auth_secret);

        let _tx = self.lock_write();
        let now = Utc::now();
        let is_past_expiry = req.expiry.is_some_and(|exp| exp <= now);

        let mut guard = self.lock_inner();
        let matched_bk = supplied_digest
            .as_ref()
            .and_then(|d| match_bootstrap_key_digest(&guard.manifest, d))
            .cloned();
        if let Some(ref bk) = matched_bk {
            let existing_id = guard.key_to_id.get(&node_key).copied().or_else(|| {
                req.old_node_key
                    .and_then(|k| guard.key_to_id.get(&k).copied())
            });
            if let Err(msg) = validate_bootstrap_key_usable(
                &guard.nodes,
                &guard.consumed_bootstrap_digests,
                bk,
                now,
                existing_id,
            ) {
                return (WireRegisterResponse::rejected(msg), false);
            }
        }

        // Reject `OldNodeKey` -> `NodeKey` collisions up-front whenever `old_key` is still active
        // and `node_key` already belongs to another node (`P0-1`), preventing silent takeover or
        // duplicate `node_key` records in `guard.nodes`.
        if let Some(old_key) = req.old_node_key
            && old_key != node_key
            && guard.key_to_id.contains_key(&old_key)
            && (guard.key_to_id.contains_key(&node_key)
                || node_key_cofactor_conflicts(&guard.nodes, node_key, None, None))
        {
            return (
                WireRegisterResponse::rejected(
                    "target NodeKey for OldNodeKey rotation is already registered to another node",
                ),
                false,
            );
        }

        // 1. Existing `node_key` lookup (zero-reauth static node or returning dynamic node).
        if let Some(&existing_id) = guard.key_to_id.get(&node_key) {
            let manifest = Arc::clone(&guard.manifest);
            let route_budget = remaining_dyn_route_budget(&guard, Some(existing_id));
            let Some(orig_rec) = guard.nodes.get(&existing_id) else {
                return (
                    WireRegisterResponse::rejected("internal node index mismatch"),
                    false,
                );
            };

            let mut bound_new_static_mk = false;
            let next_bound_mk = if let Some(pinned) = orig_rec.pinned_machine_key {
                if pinned != client_machine_key {
                    return (
                        WireRegisterResponse::rejected(
                            "Noise machine_key does not match manifest pinned machine_key",
                        ),
                        false,
                    );
                }
                Some(client_machine_key)
            } else if let Some(bound) = orig_rec.bound_machine_key {
                if bound != client_machine_key {
                    return (
                        WireRegisterResponse::rejected(
                            "Noise machine_key mismatch for registered node_key",
                        ),
                        false,
                    );
                }
                Some(bound)
            } else {
                // Static node declared without `machine_key`: require a matching `bootstrap_keys`
                // secret before initial hardware `MachinePublicKey` binding so knowing a public
                // `nodekey:` cannot hijack an unpinned static node prior to first boot.
                let Some(ref bk) = matched_bk else {
                    return (
                        WireRegisterResponse::rejected(
                            "static node without pinned machine_key requires a bootstrap auth key for initial machine binding",
                        ),
                        false,
                    );
                };
                if let Err(msg) = validate_static_tofu_bootstrap(&manifest, orig_rec, bk) {
                    return (WireRegisterResponse::rejected(msg), false);
                }
                bound_new_static_mk = true;
                Some(client_machine_key)
            };

            // Reject static node self-expiry strictly BEFORE mutating `bound_machine_key` in memory.
            if is_past_expiry && orig_rec.is_static {
                return (
                    WireRegisterResponse::rejected(
                        "declarative static manifest node cannot self-expire; remove it from tailnet.hujson",
                    ),
                    false,
                );
            }

            let orig_had_approved_routes =
                !orig_rec.candidate_approved_routes(&manifest).is_empty();
            let orig_bk_digest = orig_rec.bootstrap_key_digest;
            let mut cand = orig_rec.clone();
            cand.bound_machine_key = next_bound_mk;
            if bound_new_static_mk {
                cand.bootstrap_key_digest = matched_bk.as_ref().map(|bk| bk.digest);
            }

            if is_past_expiry {
                let was_expired = cand.expired;
                let had_approved_routes = !cand.candidate_approved_routes(&manifest).is_empty();
                let bk_digest = cand.bootstrap_key_digest;
                let (uid, login, _display) = resolve_wire_user(&manifest, cand.user_id, &cand.tags);
                if was_expired && !bound_new_static_mk {
                    return (WireRegisterResponse::expired(uid, &login), false);
                }
                let durable_dyn = !cand.ephemeral;
                cand.expired = true;
                cand.disco_key = None;
                if !cand.is_static {
                    cand.advertised_routes.clear();
                    cand.hostinfo.routable_ips.clear();
                    cand.has_reported_hostinfo = false;
                }
                cand.last_seen = Some(now);
                let consumed_digest = matched_bk
                    .as_ref()
                    .filter(|bk| !bk.reusable && bound_new_static_mk)
                    .map(|bk| format_sha256_hex(&bk.digest));
                let need_persist = self.state_path.is_some()
                    && (bound_new_static_mk || (!was_expired && durable_dyn));
                if need_persist {
                    if !cand.is_static
                        && !guard.allow_durable_persist_with_bk(
                            client_machine_key,
                            bk_digest,
                            Instant::now(),
                        )
                    {
                        return (
                            WireRegisterResponse::rejected(REG_ERR_DURABLE_RATE_LIMITED),
                            false,
                        );
                    }
                    let Ok(reacquired) = self.persist_override_with_rollback(
                        guard,
                        Some(existing_id),
                        Some(&cand),
                        None,
                        consumed_digest.as_deref(),
                    ) else {
                        return (
                            WireRegisterResponse::rejected(REG_ERR_PERSIST_FAILED),
                            false,
                        );
                    };
                    guard = reacquired;
                }
                if let Some(live) = guard.nodes.get_mut(&existing_id) {
                    commit_cand_onto_live(live, cand);
                }
                clear_ha_probe_state(&mut guard, existing_id, true);
                recompute_and_bump_isolated(
                    &mut guard,
                    &self.rev_tx,
                    existing_id,
                    had_approved_routes,
                    None,
                );
                if let Some(digest) = consumed_digest.as_deref() {
                    guard.consumed_bootstrap_digests.insert(digest.to_string());
                }
                let wake_ha = crate::state_ha::needs_ha_tick_inner(&guard);
                drop(guard);
                if !was_expired {
                    self.auth_keys_notify.notify_one();
                    self.revocation_wake.notify_one();
                }
                self.notify_ha_if_needed(wake_ha);
                return (WireRegisterResponse::expired(uid, &login), !was_expired);
            }

            let mut unexpired = false;
            let mut cross_key_evict: Option<(i64, NodePublicKey, bool)> = None;
            let was_durable_dyn = !cand.is_static && !cand.ephemeral;
            if cand.expired {
                if let Some(ref bk) = matched_bk {
                    if !cand.is_static {
                        if !bootstrap_principal_matches_record(&cand, bk)
                            || !bootstrap_key_allows_node_key(bk, node_key)
                        {
                            return (
                                WireRegisterResponse::rejected(
                                    "bootstrap auth key tags/user/allowed_node_keys do not match existing dynamic node principal",
                                ),
                                false,
                            );
                        }
                        reap_and_sync_unstreamed_ephemerals(
                            &mut guard,
                            &self.rev_tx,
                            &self.auth_keys_notify,
                            now,
                            Some(existing_id),
                        );
                        if let Err(msg) = check_dyn_active_quotas(
                            &guard,
                            MAX_DYNAMIC_NODES,
                            bk.digest,
                            client_machine_key,
                            Some(existing_id),
                        ) {
                            return (WireRegisterResponse::rejected(msg), false);
                        }
                        if cand.bootstrap_key_digest != Some(bk.digest) {
                            match check_or_select_bk_retained_eviction(
                                &guard,
                                bk.digest,
                                existing_id,
                            ) {
                                Ok(ev) => cross_key_evict = ev,
                                Err(msg) => return (WireRegisterResponse::rejected(msg), false),
                            }
                        }
                    }
                    cand.expired = false;
                    cand.disco_key = None;
                    cand.last_seen = Some(now);
                    unexpired = true;
                    if !cand.is_static {
                        cand.bootstrap_key_digest = Some(bk.digest);
                        cand.static_approved_routes = bk.auto_approve_routes.clone();
                        cand.ephemeral = bk.ephemeral || req.ephemeral;
                    }
                } else {
                    let (uid, login, _display) =
                        resolve_wire_user(&manifest, cand.user_id, &cand.tags);
                    if self.state_path.is_some() && bound_new_static_mk {
                        let Ok(reacquired) = self.persist_override_with_rollback(
                            guard,
                            Some(existing_id),
                            Some(&cand),
                            None,
                            None,
                        ) else {
                            return (
                                WireRegisterResponse::rejected(
                                    "control plane state persistence failed",
                                ),
                                false,
                            );
                        };
                        guard = reacquired;
                    }
                    if let Some(live) = guard.nodes.get_mut(&existing_id) {
                        commit_cand_onto_live(live, cand);
                    }
                    return (WireRegisterResponse::expired(uid, &login), false);
                }
            }

            let (uid, login, display) = resolve_wire_user(&manifest, cand.user_id, &cand.tags);
            let mut changed = unexpired;
            let mut effective_routes_changed = false;
            let mut durable_changed = bound_new_static_mk
                || (unexpired && (was_durable_dyn || (!cand.is_static && !cand.ephemeral)));
            if req.version > 0 && cand.cap != req.version {
                cand.cap = req.version;
                changed = true;
                if !cand.is_static && !cand.ephemeral {
                    durable_changed = true;
                }
            }
            if let Some(hi) = req.hostinfo {
                let prev_routes = cand.advertised_routes.clone();
                let prev_effective = cand.candidate_approved_routes(&manifest);
                let prev_derp = cand.home_derp;
                let hi_changed = apply_hostinfo_to_record(&mut cand, hi, &manifest, route_budget);
                changed |= hi_changed;
                effective_routes_changed =
                    cand.candidate_approved_routes(&manifest) != prev_effective;
                if !cand.is_static
                    && !cand.ephemeral
                    && (cand.advertised_routes != prev_routes || cand.home_derp != prev_derp)
                {
                    durable_changed = true;
                }
            } else if !cand.is_static {
                let prev_effective = cand.candidate_approved_routes(&manifest);
                let filtered = filter_advertised_routes_for_record(
                    &cand,
                    cand.advertised_routes.clone(),
                    &manifest,
                    route_budget,
                );
                if cand.advertised_routes != filtered {
                    cand.advertised_routes = filtered.clone();
                    cand.hostinfo.routable_ips = filtered;
                    effective_routes_changed =
                        cand.candidate_approved_routes(&manifest) != prev_effective;
                    changed = true;
                    if !cand.ephemeral {
                        durable_changed = true;
                    }
                }
            }
            let had_approved_routes = orig_had_approved_routes;
            let consumed_digest = matched_bk
                .as_ref()
                .filter(|bk| !bk.reusable && (bound_new_static_mk || unexpired))
                .map(|bk| format_sha256_hex(&bk.digest));
            let did_persist = self.state_path.is_some()
                && (durable_changed || cross_key_evict.is_some() || consumed_digest.is_some());
            if did_persist {
                if (!durable_prechecked || unexpired || cross_key_evict.is_some())
                    && !cand.is_static
                    && !guard.allow_durable_persist_with_bk(
                        client_machine_key,
                        cand.bootstrap_key_digest.or(orig_bk_digest),
                        Instant::now(),
                    )
                {
                    return (
                        WireRegisterResponse::rejected(REG_ERR_DURABLE_RATE_LIMITED),
                        false,
                    );
                }
                let Ok(reacquired) = self.persist_override_with_rollback(
                    guard,
                    Some(existing_id),
                    Some(&cand),
                    cross_key_evict.map(|(id, _, _)| id),
                    consumed_digest.as_deref(),
                ) else {
                    return (
                        WireRegisterResponse::rejected(REG_ERR_PERSIST_FAILED),
                        false,
                    );
                };
                guard = reacquired;
                let mut post_mutated = false;
                let post_manifest = Arc::clone(&guard.manifest);
                if cand
                    .disco_key
                    .is_some_and(|dk| disco_key_cofactor_conflicts(&guard.nodes, dk, existing_id))
                {
                    cand.disco_key = None;
                    post_mutated = true;
                }
                if !cand.is_static {
                    let post_budget = remaining_dyn_route_budget_excl2(
                        &guard,
                        Some(existing_id),
                        cross_key_evict.map(|(id, _, _)| id),
                    );
                    let post_filtered = filter_advertised_routes_for_record(
                        &cand,
                        cand.advertised_routes.iter().copied(),
                        &post_manifest,
                        post_budget,
                    );
                    if cand.advertised_routes != post_filtered {
                        let prev_eff = guard
                            .nodes
                            .get(&existing_id)
                            .map(|live| live.candidate_approved_routes(&post_manifest));
                        cand.advertised_routes = post_filtered.clone();
                        cand.hostinfo.routable_ips = post_filtered;
                        effective_routes_changed |= prev_eff
                            .is_some_and(|p| cand.candidate_approved_routes(&post_manifest) != p);
                        post_mutated = true;
                    }
                }
                if post_mutated && !cand.is_static && !cand.ephemeral {
                    let Ok(reacquired2) = self.persist_override_with_rollback(
                        guard,
                        Some(existing_id),
                        Some(&cand),
                        cross_key_evict.map(|(id, _, _)| id),
                        consumed_digest.as_deref(),
                    ) else {
                        let rb = self.lock_inner();
                        self.best_effort_restore_persisted_state(rb);
                        return (
                            WireRegisterResponse::rejected(REG_ERR_PERSIST_FAILED),
                            false,
                        );
                    };
                    guard = reacquired2;
                }
            }
            let extra_evict_info = cross_key_evict.map(|(eid, _, _)| {
                let had = guard
                    .nodes
                    .get(&eid)
                    .is_some_and(|n| !n.candidate_approved_routes(&guard.manifest).is_empty());
                (eid, had)
            });
            if let Some((eid, enk, _)) = cross_key_evict {
                guard.key_to_id.remove(&enk);
                guard.nodes.remove(&eid);
                clear_ha_probe_state(&mut guard, eid, true);
                guard.map_update_buckets.remove(&eid);
            }
            if let Some(live) = guard.nodes.get_mut(&existing_id) {
                commit_cand_onto_live(live, cand);
            }
            if let Some(digest) = consumed_digest.as_deref() {
                guard.consumed_bootstrap_digests.insert(digest.to_string());
            }
            if changed {
                if unexpired || effective_routes_changed {
                    recompute_and_bump_isolated(
                        &mut guard,
                        &self.rev_tx,
                        existing_id,
                        had_approved_routes,
                        extra_evict_info,
                    );
                } else {
                    bump_revision_for_node(&mut guard, &self.rev_tx, Some(existing_id));
                }
            }
            let wake_ha = crate::state_ha::needs_ha_tick_inner(&guard);
            let did_evict = cross_key_evict.is_some();
            drop(guard);
            if unexpired {
                self.auth_keys_notify.notify_one();
            }
            if did_evict {
                self.revocation_wake.notify_one();
            }
            self.notify_ha_if_needed(wake_ha);
            return (
                WireRegisterResponse::authorized(uid, &login, display.as_deref()),
                unexpired,
            );
        }

        if is_past_expiry {
            return (WireRegisterResponse::expired(1, "logged-out"), false);
        }

        // 2. Dynamic key rotation (`OldNodeKey` -> `NodeKey`) gated on BOTH a valid `bootstrap_keys`
        //    secret AND cryptographic proof that the caller holds the node's bound `MachinePrivateKey`.
        if let Some(old_key) = req.old_node_key
            && let Some(&existing_id) = guard.key_to_id.get(&old_key)
        {
            let Some(bk) = matched_bk else {
                return (
                    WireRegisterResponse::rejected(
                        "key rotation requires a valid bootstrap auth key",
                    ),
                    false,
                );
            };
            let manifest = Arc::clone(&guard.manifest);
            let route_budget = remaining_dyn_route_budget(&guard, Some(existing_id));
            let Some(orig_rec) = guard.nodes.get(&existing_id) else {
                return (
                    WireRegisterResponse::rejected("internal node index mismatch"),
                    false,
                );
            };
            if orig_rec.is_static {
                return (
                    WireRegisterResponse::rejected(
                        "static manifest node_key cannot be rotated via OldNodeKey; update tailnet.hujson",
                    ),
                    false,
                );
            }
            if orig_rec.effective_machine_key() != Some(client_machine_key) {
                return (
                    WireRegisterResponse::rejected(
                        "Noise machine_key does not match existing node machine_key for OldNodeKey rotation",
                    ),
                    false,
                );
            }
            if !bootstrap_principal_matches_record(orig_rec, &bk)
                || !bootstrap_key_allows_node_key(&bk, node_key)
            {
                return (
                    WireRegisterResponse::rejected(
                        "bootstrap auth key tags/user/allowed_node_keys do not match existing dynamic node principal",
                    ),
                    false,
                );
            }
            if guard.key_to_id.contains_key(&node_key)
                || node_key_cofactor_conflicts(&guard.nodes, node_key, None, None)
            {
                return (
                    WireRegisterResponse::rejected(
                        "target NodeKey for OldNodeKey rotation is already registered to another node",
                    ),
                    false,
                );
            }

            let orig_was_expired = orig_rec.expired;
            let had_approved_routes = !orig_rec.candidate_approved_routes(&manifest).is_empty();
            let orig_bk_digest = orig_rec.bootstrap_key_digest;
            let was_durable_dyn = !orig_rec.ephemeral;
            let mut cand = orig_rec.clone();
            let mut cross_key_evict: Option<(i64, NodePublicKey, bool)> = None;
            if orig_was_expired || orig_bk_digest != Some(bk.digest) {
                reap_and_sync_unstreamed_ephemerals(
                    &mut guard,
                    &self.rev_tx,
                    &self.auth_keys_notify,
                    now,
                    Some(existing_id),
                );
                if let Err(msg) = check_dyn_active_quotas(
                    &guard,
                    MAX_DYNAMIC_NODES,
                    bk.digest,
                    client_machine_key,
                    Some(existing_id),
                ) {
                    return (WireRegisterResponse::rejected(msg), false);
                }
                if orig_bk_digest != Some(bk.digest) {
                    match check_or_select_bk_retained_eviction(&guard, bk.digest, existing_id) {
                        Ok(ev) => cross_key_evict = ev,
                        Err(msg) => return (WireRegisterResponse::rejected(msg), false),
                    }
                }
            }
            cand.node_key = node_key;
            cand.bound_machine_key = Some(client_machine_key);
            cand.bootstrap_key_digest = Some(bk.digest);
            cand.expired = false;
            if orig_was_expired
                || cand
                    .disco_key
                    .is_some_and(|dk| disco_key_cofactor_conflicts(&guard.nodes, dk, existing_id))
            {
                cand.disco_key = None;
            }
            cand.static_approved_routes = bk.auto_approve_routes;
            cand.ephemeral = bk.ephemeral || req.ephemeral;
            // Detach all pre-rotation stream IDs so dropping an old-key `/machine/map` stream
            // after rotation can never auto-remove the newly rotated ephemeral node (`H-2`), and
            // refresh `last_seen` so the 60s unstreamed-ephemeral reaper gives the new key a fresh
            // grace window to establish its `/machine/map` stream (`H-10`).
            cand.active_stream_ids.clear();
            cand.last_seen = Some(now);
            if req.version > 0 {
                cand.cap = req.version;
            }
            if let Some(hi) = req.hostinfo {
                let _ = apply_hostinfo_to_record(&mut cand, hi, &manifest, route_budget);
            } else {
                let filtered = filter_advertised_routes_for_record(
                    &cand,
                    cand.advertised_routes.clone(),
                    &manifest,
                    route_budget,
                );
                cand.advertised_routes = filtered.clone();
                cand.hostinfo.routable_ips = filtered;
            }
            let now_durable_dyn = !cand.ephemeral;
            let (uid, login, display) = resolve_wire_user(&manifest, cand.user_id, &cand.tags);
            let consumed_digest = (!bk.reusable).then(|| format_sha256_hex(&bk.digest));
            let did_persist = self.state_path.is_some()
                && (was_durable_dyn
                    || now_durable_dyn
                    || cross_key_evict.is_some()
                    || consumed_digest.is_some());
            if did_persist {
                if !guard.allow_durable_persist_with_bk(
                    client_machine_key,
                    Some(bk.digest),
                    Instant::now(),
                ) {
                    return (
                        WireRegisterResponse::rejected(REG_ERR_DURABLE_RATE_LIMITED),
                        false,
                    );
                }
                let Ok(reacquired) = self.persist_override_with_rollback(
                    guard,
                    Some(existing_id),
                    Some(&cand),
                    cross_key_evict.map(|(id, _, _)| id),
                    consumed_digest.as_deref(),
                ) else {
                    return (
                        WireRegisterResponse::rejected(REG_ERR_PERSIST_FAILED),
                        false,
                    );
                };
                guard = reacquired;
            }
            let collision_after_persist = guard.key_to_id.get(&old_key) != Some(&existing_id)
                || guard.key_to_id.contains_key(&node_key)
                || node_key_cofactor_conflicts(&guard.nodes, node_key, None, None)
                || guard
                    .nodes
                    .get(&existing_id)
                    .is_none_or(|n| n.is_static || n.node_key != old_key);
            if collision_after_persist {
                if let Some(live) = guard.nodes.get_mut(&existing_id) {
                    live.persist_in_flight = false;
                }
                if did_persist {
                    self.best_effort_restore_persisted_state(guard);
                } else {
                    let wake_ha = crate::state_ha::needs_ha_tick_inner(&guard);
                    drop(guard);
                    self.notify_ha_if_needed(wake_ha);
                }
                return (
                    WireRegisterResponse::rejected(
                        "concurrent node state mutation conflicted with OldNodeKey rotation",
                    ),
                    false,
                );
            }
            if did_persist {
                let mut post_mutated = false;
                let post_manifest = Arc::clone(&guard.manifest);
                if cand
                    .disco_key
                    .is_some_and(|dk| disco_key_cofactor_conflicts(&guard.nodes, dk, existing_id))
                {
                    cand.disco_key = None;
                    post_mutated = true;
                }
                let post_budget = remaining_dyn_route_budget_excl2(
                    &guard,
                    Some(existing_id),
                    cross_key_evict.map(|(id, _, _)| id),
                );
                let post_filtered = filter_advertised_routes_for_record(
                    &cand,
                    cand.advertised_routes.iter().copied(),
                    &post_manifest,
                    post_budget,
                );
                if cand.advertised_routes != post_filtered {
                    cand.advertised_routes = post_filtered.clone();
                    cand.hostinfo.routable_ips = post_filtered;
                    post_mutated = true;
                }
                if post_mutated && now_durable_dyn {
                    let Ok(reacquired2) = self.persist_override_with_rollback(
                        guard,
                        Some(existing_id),
                        Some(&cand),
                        cross_key_evict.map(|(id, _, _)| id),
                        consumed_digest.as_deref(),
                    ) else {
                        let rb = self.lock_inner();
                        self.best_effort_restore_persisted_state(rb);
                        return (
                            WireRegisterResponse::rejected(REG_ERR_PERSIST_FAILED),
                            false,
                        );
                    };
                    guard = reacquired2;
                }
            }
            let extra_evict_info = cross_key_evict.map(|(eid, _, _)| {
                let had = guard
                    .nodes
                    .get(&eid)
                    .is_some_and(|n| !n.candidate_approved_routes(&guard.manifest).is_empty());
                (eid, had)
            });
            if let Some((eid, enk, _)) = cross_key_evict {
                guard.key_to_id.remove(&enk);
                guard.nodes.remove(&eid);
                clear_ha_probe_state(&mut guard, eid, true);
                guard.map_update_buckets.remove(&eid);
            }

            guard.key_to_id.remove(&old_key);
            guard.key_to_id.insert(node_key, existing_id);
            clear_ha_probe_state(&mut guard, existing_id, true);
            if let Some(live) = guard.nodes.get_mut(&existing_id) {
                live.active_stream_ids.clear();
                commit_cand_onto_live(live, cand);
            }
            recompute_and_bump_isolated(
                &mut guard,
                &self.rev_tx,
                existing_id,
                had_approved_routes,
                extra_evict_info,
            );
            if let Some(digest) = consumed_digest.as_deref() {
                guard.consumed_bootstrap_digests.insert(digest.to_string());
            }
            let wake_ha = crate::state_ha::needs_ha_tick_inner(&guard);
            let did_evict = cross_key_evict.is_some();
            drop(guard);
            self.auth_keys_notify.notify_one();
            if did_evict {
                self.revocation_wake.notify_one();
            }
            self.notify_ha_if_needed(wake_ha);
            return (
                WireRegisterResponse::authorized(uid, &login, display.as_deref()),
                true,
            );
        }

        // 3. New dynamic node onboarding via `bootstrap_keys` SHA-256 digest.
        let Some(bk) = matched_bk else {
            return (
                WireRegisterResponse::rejected(
                    "node_key is not declared in tailnet manifest and no valid bootstrap auth key was provided",
                ),
                false,
            );
        };
        if !bootstrap_key_allows_node_key(&bk, node_key) {
            return (
                WireRegisterResponse::rejected(
                    "bootstrap auth key allowed_node_keys does not permit this node_key",
                ),
                false,
            );
        }

        // Reap any unstreamed `ephemeral: true` dynamic registrations older than 60s before
        // enforcing dynamic node capacity or IPv4 pool limits (`H-4b`).
        reap_and_sync_unstreamed_ephemerals(
            &mut guard,
            &self.rev_tx,
            &self.auth_keys_notify,
            now,
            None,
        );

        if let Err(msg) = check_dyn_active_quotas(
            &guard,
            MAX_DYNAMIC_NODES,
            bk.digest,
            client_machine_key,
            None,
        ) {
            return (WireRegisterResponse::rejected(msg), false);
        }
        let (mut evict_expired, oldest_expired) = match select_expired_dyn_eviction(
            &guard,
            MAX_DYNAMIC_NODES,
            bk.digest,
            client_machine_key,
        ) {
            Ok(pair) => pair,
            Err(msg) => return (WireRegisterResponse::rejected(msg), false),
        };

        let ipv4 = match allocate_dynamic_ipv4(&guard, evict_expired.map(|(id, _, _)| id)) {
            Some(ip) => ip,
            None => {
                if evict_expired.is_none()
                    && let Some(exp) = oldest_expired
                    && let Some(ip) = allocate_dynamic_ipv4(&guard, Some(exp.0))
                {
                    evict_expired = Some(exp);
                    ip
                } else {
                    return (WireRegisterResponse::rejected("ipv4_pool exhausted"), false);
                }
            }
        };
        let evict_id = evict_expired.map(|(id, _, _)| id);
        if node_key_cofactor_conflicts(&guard.nodes, node_key, None, evict_id) {
            return (
                WireRegisterResponse::rejected(
                    "NodeKey shares a Curve25519 cofactor with an already registered node",
                ),
                false,
            );
        }
        let ipv6 = allocate_dynamic_ipv6(&guard, evict_id);
        let Some(new_id) =
            allocate_next_node_id(&guard.nodes, evict_id, &guard.manifest.raw.revoked_node_ids)
        else {
            return (
                WireRegisterResponse::rejected("dynamic node id space exhausted"),
                false,
            );
        };
        let used_names: HashSet<String> = guard
            .nodes
            .values()
            .filter(|n| Some(n.id) != evict_id)
            .map(|n| n.name.clone())
            .collect();
        let requested_host = req
            .hostinfo
            .as_ref()
            .and_then(|h| h.hostname.as_deref())
            .unwrap_or("");
        let name = unique_node_name(requested_host, &used_names, new_id);
        let route_budget = remaining_dyn_route_budget(&guard, evict_id);

        let mut rec = NodeRecord {
            id: new_id,
            is_static: false,
            allow_tofu: false,
            ephemeral: bk.ephemeral || req.ephemeral,
            bootstrap_key_digest: Some(bk.digest),
            name,
            user_id: bk.user_id,
            node_key,
            pinned_machine_key: None,
            bound_machine_key: Some(client_machine_key),
            disco_key: None,
            ipv4,
            ipv6,
            tags: bk.tags,
            static_approved_routes: bk.auto_approve_routes,
            advertised_routes: Vec::new(),
            has_reported_hostinfo: false,
            hostinfo: WireHostInfo::default(),
            endpoints: Vec::new(),
            home_derp: None,
            cap: if req.version > 0 {
                req.version
            } else {
                DEFAULT_NODE_CAP
            },
            created: now,
            last_seen: Some(now),
            active_stream_ids: BTreeSet::new(),
            persist_in_flight: false,
            expired: false,
            node_rev: 1,
            node_cache_gen: 1,
            derived_cache: Default::default(),
        };
        if let Some(hi) = req.hostinfo {
            let manifest = Arc::clone(&guard.manifest);
            let _ = apply_hostinfo_to_record(&mut rec, hi, &manifest, route_budget);
        }
        let is_durable_dyn = !rec.ephemeral;
        let evicted_was_durable = evict_expired.is_some_and(|(_, _, dur)| dur);
        let consumed_digest = (!bk.reusable).then(|| format_sha256_hex(&bk.digest));
        let (uid, login, display) = resolve_wire_user(&guard.manifest, rec.user_id, &rec.tags);
        if self.state_path.is_some()
            && (is_durable_dyn || evicted_was_durable || consumed_digest.is_some())
        {
            if !guard.allow_durable_persist_with_bk(
                client_machine_key,
                Some(bk.digest),
                Instant::now(),
            ) {
                return (
                    WireRegisterResponse::rejected(REG_ERR_DURABLE_RATE_LIMITED),
                    false,
                );
            }
            let Ok(reacquired) = self.persist_override_with_rollback(
                guard,
                None,
                Some(&rec),
                evict_id,
                consumed_digest.as_deref(),
            ) else {
                return (
                    WireRegisterResponse::rejected(REG_ERR_PERSIST_FAILED),
                    false,
                );
            };
            guard = reacquired;
            if guard.key_to_id.contains_key(&node_key)
                || (evict_id != Some(new_id) && guard.nodes.contains_key(&new_id))
            {
                self.best_effort_restore_persisted_state(guard);
                return (
                    WireRegisterResponse::rejected(
                        "concurrent node registration conflicted during state persistence",
                    ),
                    false,
                );
            }
            let post_manifest = Arc::clone(&guard.manifest);
            let post_budget = remaining_dyn_route_budget(&guard, evict_id);
            let post_filtered = filter_advertised_routes_for_record(
                &rec,
                rec.advertised_routes.iter().copied(),
                &post_manifest,
                post_budget,
            );
            if rec.advertised_routes != post_filtered {
                rec.advertised_routes = post_filtered.clone();
                rec.hostinfo.routable_ips = post_filtered;
                if is_durable_dyn {
                    let Ok(reacquired2) = self.persist_override_with_rollback(
                        guard,
                        None,
                        Some(&rec),
                        evict_id,
                        consumed_digest.as_deref(),
                    ) else {
                        let rb = self.lock_inner();
                        self.best_effort_restore_persisted_state(rb);
                        return (
                            WireRegisterResponse::rejected(REG_ERR_PERSIST_FAILED),
                            false,
                        );
                    };
                    guard = reacquired2;
                }
            }
        }
        let extra_evict_info = evict_expired.map(|(eid, _, _)| {
            let had = guard
                .nodes
                .get(&eid)
                .is_some_and(|n| !n.candidate_approved_routes(&guard.manifest).is_empty());
            (eid, had)
        });
        if let Some((eid, enk, _)) = evict_expired {
            guard.key_to_id.remove(&enk);
            guard.nodes.remove(&eid);
            clear_ha_probe_state(&mut guard, eid, true);
            guard.map_update_buckets.remove(&eid);
        }
        guard.key_to_id.insert(node_key, new_id);
        guard.nodes.insert(new_id, rec);
        recompute_and_bump_isolated(&mut guard, &self.rev_tx, new_id, false, extra_evict_info);
        if let Some(digest) = consumed_digest.as_deref() {
            guard.consumed_bootstrap_digests.insert(digest.to_string());
        }
        let wake_ha = crate::state_ha::needs_ha_tick_inner(&guard);
        let did_evict = evict_expired.is_some();
        drop(guard);
        self.auth_keys_notify.notify_one();
        if did_evict {
            self.revocation_wake.notify_one();
        }
        self.notify_ha_if_needed(wake_ha);
        (
            WireRegisterResponse::authorized(uid, &login, display.as_deref()),
            true,
        )
    }
}
