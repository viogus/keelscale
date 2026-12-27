//! Per-peer path selection diagnostics (`MagicSock::peer_path_diagnostic`) powering `keel path`.

use core::{net::SocketAddr, time::Duration};

use ts_keys::DiscoPublicKey;

use super::*;
use crate::{
    path::DirectCandidateDiag,
    quality::{
        ActiveUdpLeg, DEFAULT_DIRECT_COST_PERMILLE, DEFAULT_RELAY_COST_PERMILLE,
        DEFAULT_RELAY_HOP_OVERHEAD_MS, PathPolicy,
    },
    relay::HandshakeState,
    sock::relay_alloc::COLD_START_DIRECT_GRACE,
};

/// Diagnostic snapshot of one tracked `RelayPath` slot for a target peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelaySlotDiag {
    pub server_disco: DiscoPublicKey,
    pub vni: u32,
    pub lamport_id: u64,
    pub state: &'static str,
    pub trusted: bool,
    pub is_winner: bool,
    pub addr: Option<SocketAddr>,
    pub candidate_addrs: Vec<SocketAddr>,
    pub ewma_rtt: Option<Duration>,
    pub loss_pct: u8,
    pub sample_count: u8,
    pub two_hop_raw_score_ms: Option<u64>,
    pub weighted_score_ms: Option<u64>,
    pub is_degraded: bool,
    pub age_ms: u64,
}

/// Complete `MagicSock`-level path selection snapshot and human-readable decision explanation for
/// one peer (`keel path <peer>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerPathDiag {
    pub path_policy: PathPolicy,
    pub effective_relay_cost_permille: u32,
    pub relay_hop_overhead_ms: u64,
    pub allow_private_relay_addrs: bool,
    pub only_tcp_443: bool,
    pub session_active: bool,
    pub active_duration_ms: Option<u64>,
    pub cold_start_grace_ms: u64,
    pub wants_relay_standby: bool,
    pub selected_leg: Option<SelectedUdpLeg>,
    pub selected_score_ms: Option<u64>,
    pub decision_reason: String,
    pub remembered_direct_score_ms: Option<u64>,
    pub direct_candidates: Vec<DirectCandidateDiag>,
    pub relay_slots: Vec<RelaySlotDiag>,
}

impl MagicSock {
    /// Build a read-only diagnostic snapshot of all direct candidates, parallel 2-hop relay slots,
    /// effective scores, and the exact selection decision for `peer`.
    pub fn peer_path_diagnostic(&self, peer: &DiscoPublicKey) -> PeerPathDiag {
        let now = Self::clock_now();
        let policy = self.path_policy();
        let cost_override = self.relay_cost_permille();
        let (default_cost, hop_overhead) = match policy {
            PathPolicy::RelayPreferred => (650u32, 0u64),
            _ => (DEFAULT_RELAY_COST_PERMILLE, DEFAULT_RELAY_HOP_OVERHEAD_MS),
        };
        let eff_relay_cost = cost_override.unwrap_or(default_cost);
        let allow_private = self.allow_private_relay_addrs();
        let only_tcp = self.only_tcp_443();
        let session_active = self.is_peer_active(peer, now);
        let wants_standby = self.wants_relay_standby(peer, now);
        let selected_leg = if only_tcp {
            None
        } else {
            self.peek_udp_leg(peer, now)
        };

        let (
            active_duration_ms,
            remembered_direct_score_ms,
            remembered_direct_degraded,
            direct_best_q,
            direct_mtu_blackhole,
            direct_candidates,
        ) = {
            let paths = lock(&self.paths);
            match paths.get(peer) {
                Some(pp) => {
                    let act_ms = pp
                        .active_duration(now)
                        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
                    let rem_q = if policy.allows_direct() {
                        pp.remembered_direct_quality(now)
                    } else {
                        None
                    };
                    let rem_score =
                        rem_q.and_then(|q| q.effective_score_ms(DEFAULT_DIRECT_COST_PERMILLE, 0));
                    let rem_deg = policy == PathPolicy::Auto
                        && (pp.remembered_direct_mtu_blackholed(now)
                            || rem_q.is_some_and(|q| q.is_degraded()));
                    let best_q = if policy.allows_direct() {
                        pp.best_quality(now)
                    } else {
                        None
                    };
                    let mtu_bh = policy.allows_direct() && pp.is_best_mtu_blackholed(now);
                    (
                        act_ms,
                        rem_score,
                        rem_deg,
                        best_q,
                        mtu_bh,
                        pp.direct_candidates_diag(now),
                    )
                }
                None => (None, None, false, None, false, Vec::new()),
            }
        };
        let skip_cold_start_grace = remembered_direct_degraded
            || (policy == PathPolicy::Auto
                && self.peek_remembered_udp_leg(peer, now) == Some(ActiveUdpLeg::PeerRelay));

        let (best_relay_q, has_waking_warm_relay, mut relay_slots) = {
            let relay = lock(&self.relay_paths);
            let winner = relay.best_usable(peer, now);
            let win_key = winner.map(|w| (w.endpoint.server_disco, w.endpoint.vni));
            let win_q = winner.and_then(|w| w.usable_quality(now));
            let waking_warm = win_q.is_none() && relay.has_waking_warm_slot(peer, now);
            let slots: Vec<RelaySlotDiag> = relay
                .slots(peer)
                .iter()
                .map(|rp| {
                    let trusted = rp.usable(now).is_some();
                    let rq = rp.raw_quality();
                    let stalled = rp.is_warm_refresh_stalled(now);
                    let stalled_or_degraded =
                        stalled || (rq.sample_count() > 0 && rq.is_relay_degraded());
                    let state = if trusted {
                        "confirmed"
                    } else if rp.is_warm_standby(now) {
                        if stalled_or_degraded {
                            "warm-stalled"
                        } else {
                            "warm-standby"
                        }
                    } else if rp.has_confirmed_record() {
                        "expired"
                    } else if rp.active_or_answered_addr().is_some()
                        && rp.state >= HandshakeState::AnswerSent
                    {
                        "answer-sent"
                    } else {
                        "bind-sent"
                    };
                    let raw_2hop = rq.effective_score_ms(DEFAULT_DIRECT_COST_PERMILLE, 0);
                    let weighted = rq.effective_score_ms(eff_relay_cost, hop_overhead);
                    RelaySlotDiag {
                        server_disco: rp.endpoint.server_disco,
                        vni: rp.endpoint.vni,
                        lamport_id: rp.endpoint.lamport_id,
                        state,
                        trusted,
                        is_winner: trusted
                            && win_key == Some((rp.endpoint.server_disco, rp.endpoint.vni)),
                        addr: rp.active_or_answered_addr(),
                        candidate_addrs: rp.endpoint.addr_ports.clone(),
                        ewma_rtt: rq.ewma_rtt(),
                        loss_pct: rq.loss_pct(),
                        sample_count: rq.sample_count(),
                        two_hop_raw_score_ms: raw_2hop,
                        weighted_score_ms: weighted,
                        is_degraded: stalled_or_degraded,
                        age_ms: u64::try_from(rp.age(now).as_millis()).unwrap_or(u64::MAX),
                    }
                })
                .collect();
            (win_q, waking_warm, slots)
        };
        relay_slots.sort_by_key(|s| {
            (
                !s.is_winner,
                !s.trusted,
                s.two_hop_raw_score_ms.unwrap_or(u64::MAX),
                s.vni,
            )
        });

        let direct_score =
            direct_best_q.and_then(|q| q.effective_score_ms(DEFAULT_DIRECT_COST_PERMILLE, 0));
        let relay_score =
            best_relay_q.and_then(|q| q.effective_score_ms(eff_relay_cost, hop_overhead));
        let selected_score_ms = match selected_leg {
            Some(SelectedUdpLeg::Direct { .. }) => direct_score,
            Some(SelectedUdpLeg::PeerRelay { .. }) => relay_score,
            None => None,
        };

        let grace_ms = u64::try_from(COLD_START_DIRECT_GRACE.as_millis()).unwrap_or(2500);
        let decision_reason = explain_path_decision(
            policy,
            only_tcp,
            session_active,
            active_duration_ms,
            grace_ms,
            skip_cold_start_grace,
            wants_standby,
            has_waking_warm_relay,
            !direct_candidates.is_empty(),
            selected_leg.map(|l| match l {
                SelectedUdpLeg::Direct { .. } => ActiveUdpLeg::Direct,
                SelectedUdpLeg::PeerRelay { .. } => ActiveUdpLeg::PeerRelay,
            }),
            direct_score,
            direct_best_q.is_some_and(|q| q.is_degraded()),
            direct_mtu_blackhole,
            relay_score,
            &relay_slots,
        );

        PeerPathDiag {
            path_policy: policy,
            effective_relay_cost_permille: eff_relay_cost,
            relay_hop_overhead_ms: hop_overhead,
            allow_private_relay_addrs: allow_private,
            only_tcp_443: only_tcp,
            session_active,
            active_duration_ms,
            cold_start_grace_ms: grace_ms,
            wants_relay_standby: wants_standby,
            selected_leg,
            selected_score_ms,
            decision_reason,
            remembered_direct_score_ms,
            direct_candidates,
            relay_slots,
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn explain_path_decision(
    policy: PathPolicy,
    only_tcp: bool,
    session_active: bool,
    active_duration_ms: Option<u64>,
    grace_ms: u64,
    skip_cold_start_grace: bool,
    wants_standby: bool,
    has_waking_warm_relay: bool,
    has_direct_candidates: bool,
    chosen: Option<ActiveUdpLeg>,
    direct_score: Option<u64>,
    direct_degraded: bool,
    direct_mtu_blackhole: bool,
    relay_score: Option<u64>,
    relay_slots: &[RelaySlotDiag],
) -> String {
    if only_tcp {
        return "DERP TCP-443 forced by control plane (UDP disabled)".to_string();
    }
    match chosen {
        Some(ActiveUdpLeg::Direct) => match (policy, direct_score, relay_score) {
            (PathPolicy::DirectFirst, Some(ds), _) if direct_mtu_blackhole => {
                format!(
                    "direct UDP preferred unconditionally under direct-first (score {ds}ms; large-packet/MTU blackhole detected)"
                )
            }
            (PathPolicy::DirectFirst, Some(ds), _) => {
                format!("direct UDP preferred unconditionally under direct-first (score {ds}ms)")
            }
            (_, Some(ds), None) if direct_mtu_blackhole => format!(
                "direct UDP active (score {ds}ms, large-packet/MTU blackhole detected; probing peer-relay candidates in background)"
            ),
            (_, Some(ds), Some(rs)) if direct_mtu_blackhole => format!(
                "direct UDP retained despite large-packet/MTU blackhole (direct {ds}ms; peer-relay {rs}ms has >=50% probe loss)"
            ),
            (_, Some(ds), Some(rs)) => format!(
                "direct UDP won quality/cost comparison (direct {ds}ms vs weighted peer-relay {rs}ms)"
            ),
            (_, Some(ds), None) if !direct_degraded => {
                format!("direct UDP healthy (score {ds}ms; no standby peer-relay needed)")
            }
            (_, Some(ds), None) => format!(
                "direct UDP active (score {ds}ms, degraded; probing peer-relay candidates in background)"
            ),
            _ => "direct UDP confirmed".to_string(),
        },
        Some(ActiveUdpLeg::PeerRelay) => {
            let rival_note = relay_slots
                .iter()
                .find(|s| s.trusted && !s.is_winner)
                .and_then(|r| r.two_hop_raw_score_ms)
                .map(|r_ms| format!("; beat rival relay {r_ms}ms in 2-hop race"))
                .unwrap_or_default();
            match (policy, direct_score, relay_score) {
                (PathPolicy::RelayOnly, _, Some(rs)) => format!(
                    "peer-relay enforced by relay-only policy (weighted score {rs}ms{rival_note})"
                ),
                (_, Some(ds), Some(rs)) if direct_mtu_blackhole => format!(
                    "peer-relay selected due to direct UDP large-packet/MTU blackhole (direct small-ping {ds}ms -> weighted relay {rs}ms{rival_note})"
                ),
                (_, Some(ds), Some(rs)) => format!(
                    "peer-relay outperformed direct UDP (weighted relay {rs}ms < direct {ds}ms{rival_note})"
                ),
                (_, None, Some(rs)) => format!(
                    "peer-relay selected (no confirmed direct UDP leg; weighted score {rs}ms{rival_note})"
                ),
                _ => format!("peer-relay confirmed{rival_note}"),
            }
        }
        None => {
            if !session_active {
                if relay_slots.iter().any(|s| s.state == "warm-standby") {
                    "idle (no traffic within 45s; warm peer-relay VNI retained on standby, ready on demand or `--probe`)"
                        .to_string()
                } else if relay_slots.iter().any(|s| s.state == "warm-stalled") {
                    "idle (no traffic within 45s; stalled warm peer-relay VNI awaiting reallocation on demand or `--probe`)"
                        .to_string()
                } else {
                    "idle (no traffic within 45s; probes quieted, ready on demand or `--probe`)"
                        .to_string()
                }
            } else if has_waking_warm_relay {
                "DERP fallback while waking warm peer-relay VNI (1-RTT resume probe in flight)"
                    .to_string()
            } else if !wants_standby
                && !skip_cold_start_grace
                && !relay_slots.iter().any(|s| s.is_degraded)
                && policy.allows_direct()
                && has_direct_candidates
                && active_duration_ms.is_some_and(|ms| ms < grace_ms)
            {
                let elapsed = active_duration_ms.unwrap_or(0);
                format!(
                    "DERP fallback during cold-start direct Disco grace ({elapsed}ms / {grace_ms}ms)"
                )
            } else {
                "DERP fallback (no confirmed direct or peer-relay UDP path)".to_string()
            }
        }
    }
}
