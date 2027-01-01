//! Sub-second (`200–450 ms`) active `PeerRelay` dead-hub fast failover, concurrent standby
//! pre-warming, and per-`addr_port` ECMP port-probe selection for [`super::RelayPath`] and
//! [`super::RelayPaths`].

use core::{net::SocketAddr, time::Duration};
use std::time::Instant;

use ts_keys::DiscoPublicKey;

use super::{
    ANSWERSENT_WAKE_RETRY_INTERVAL, DormantWakeCandidate, HandshakeState, MAX_RELAY_PINGS_IN_FLIGHT,
    RELAY_PING_TIMEOUT, RelayPath, RelayPaths, RelaySlotKey,
};
use crate::{
    path::{SESSION_ACTIVE_TIMEOUT, TRUST_DURATION},
    quality::{DEFAULT_DIRECT_COST_PERMILLE, ProbeQuality},
    sock::canonical_socket_addr,
};

/// Minimum interval (`50 ms`) between relay-UDP receive timestamp updates so high-PPS
/// bidirectional traffic avoids locking `relay_paths` on every batch while keeping the
/// unanswered-relay-TX detector continuously disarmed.
pub(crate) const RELAY_RX_STAMP_THROTTLE: Duration = Duration::from_millis(50);

/// Window (`100 ms`, `2 * RELAY_RX_STAMP_THROTTLE`) during which a recent authenticated inbound
/// Geneve packet keeps outbound relay sends from arming rapid dead-hub probing.
const RELAY_RX_FRESH_WINDOW: Duration = Duration::from_millis(100);

/// Bounds (`150ms..=500ms`) on `2 * two_hop_rtt` of outbound silence without any inbound
/// authenticated Geneve packet before emitting the first rapid 2-hop probe and pre-waking standby
/// relays.
const RELAY_FAST_SUSPECT_MIN: Duration = Duration::from_millis(150);
const RELAY_FAST_SUSPECT_MAX: Duration = Duration::from_millis(500);
const RELAY_FAST_SUSPECT_RTT_PAD: Duration = Duration::from_millis(80);

/// Bounds (`120ms..=400ms`) on `2 * two_hop_rtt` spacing between rapid 2-hop dead-hub probes.
const RELAY_FAST_PROBE_MIN: Duration = Duration::from_millis(120);
const RELAY_FAST_PROBE_MAX: Duration = Duration::from_millis(400);
const RELAY_FAST_PROBE_RTT_PAD: Duration = Duration::from_millis(60);

/// Consecutive unanswered rapid probes (`2`) after which a dead incumbent `RelayPath`'s
/// `trust_until` is immediately expired even when no alternate standby relay is usable yet.
const RELAY_FAST_MAX_UNANSWERED: u8 = 2;

/// Piggybacked `0x06` `BindUdpRelayEndpointAnswer` retransmission count (`2` retries after the
/// initial `0x06` = `3` spaced `0x06` transmissions total) during an in-place ECMP port re-bind
/// (`R2-1`, `R3-1`).
pub(crate) const MAX_REBIND_ANSWER_RETRIES: u8 = 2;

/// One rapid 2-hop probe scheduled by [`RelayPaths::step_all_fast_failover`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RelayFastProbeTarget {
    pub(crate) peer: DiscoPublicKey,
    pub(crate) server_disco: DiscoPublicKey,
    pub(crate) addr: SocketAddr,
    pub(crate) vni: u32,
    pub(crate) is_primary_fast_probe: bool,
}

/// Authenticated in-place `0x04 -> 0x05 -> 0x06` re-bind request emitted when an active VNI
/// promotes a healthier/live alternate ECMP `addr_port` (`F1`, `F5`, `R2-1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RelayPortRebind {
    pub(crate) peer: DiscoPublicKey,
    pub(crate) peer_disco: DiscoPublicKey,
    pub(crate) server_disco: DiscoPublicKey,
    pub(crate) addr: SocketAddr,
    pub(crate) vni: u32,
    pub(crate) existing_generation: Option<u32>,
}

/// Control-plane re-bind packet (`0x04` or `0x06`) scheduled during fast-failover or periodic ticks (`R2-1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RelayRebindAction {
    SendBind(RelayPortRebind),
    ResendAnswer { addr: SocketAddr, wire: Vec<u8> },
}

/// Aggregated actions across all active peers produced by [`RelayPaths::step_all_fast_failover`].
#[derive(Debug, Default)]
pub(crate) struct RelayFastFailoverBatch {
    pub(crate) any_armed: bool,
    pub(crate) next_wait: Option<Duration>,
    pub(crate) fast_probes: Vec<RelayFastProbeTarget>,
    pub(crate) prewakes: Vec<(DiscoPublicKey, DormantWakeCandidate)>,
    pub(crate) rebind_actions: Vec<RelayRebindAction>,
    pub(crate) any_promoted_port: bool,
    pub(crate) any_expired: bool,
    pub(crate) any_lapsed_all_relay: bool,
    pub(crate) degraded_peers: Vec<DiscoPublicKey>,
    pub(crate) hop_trigger_peers: Vec<DiscoPublicKey>,
    pub(crate) deferred_expiry_slots: Vec<(DiscoPublicKey, RelaySlotKey, SocketAddr)>,
}

impl RelayPath {
    #[inline]
    pub(crate) fn clear_fast_failover_state(&mut self) {
        self.unanswered_relay_tx_since = None;
        self.fast_probes_sent = 0;
        self.last_fast_probe_at = None;
        self.pending_fast_probe_txid = None;
    }

    #[inline]
    pub(crate) fn has_unanswered_relay_tx(&self) -> bool {
        self.unanswered_relay_tx_since.is_some()
    }

    /// Whether one more relayed ping would be admitted under [`MAX_RELAY_PINGS_IN_FLIGHT`] at
    /// `now` (same live-entry predicate `note_ping_sent` prunes with), so a probe suppressed by
    /// the local cap is never counted as sent (`DM-4`).
    fn has_ping_capacity(&self, now: Instant) -> bool {
        self.in_flight
            .values()
            .filter(|&&(_, sent, _)| now.saturating_duration_since(sent) < RELAY_PING_TIMEOUT)
            .count()
            < MAX_RELAY_PINGS_IN_FLIGHT
    }

    #[inline]
    pub(crate) fn is_relay_rx_fresh(&self, now: Instant) -> bool {
        self.last_relay_rx_at
            .is_some_and(|rx| now.saturating_duration_since(rx) < RELAY_RX_FRESH_WINDOW)
    }

    /// Record authenticated inbound Geneve activity (WireGuard data or relayed Disco `Ping`/`Pong`)
    /// on this slot at `now`, immediately clearing `unanswered_relay_tx_since` and rapid-probe state.
    #[inline]
    pub(crate) fn note_relay_rx(&mut self, now: Instant) {
        self.last_relay_rx_at = Some(self.last_relay_rx_at.map_or(now, |t| t.max(now)));
        self.clear_fast_failover_state();
    }

    /// Record an outbound Geneve WireGuard send on this slot at `now`. Arms
    /// `unanswered_relay_tx_since` and returns `true` on the leading edge when this slot is
    /// currently trusted, heartbeats are enabled (`!heartbeat_disabled`), no fresh inbound relay RX
    /// was seen within `RELAY_RX_FRESH_WINDOW`, and no unanswered-TX window is already active.
    #[inline]
    pub(crate) fn note_relay_tx(&mut self, now: Instant, heartbeat_disabled: bool) -> bool {
        if heartbeat_disabled
            || self.unanswered_relay_tx_since.is_some()
            || self.usable(now).is_none()
            || self.is_relay_rx_fresh(now)
        {
            return false;
        }
        self.unanswered_relay_tx_since = Some(now);
        self.fast_probes_sent = 0;
        self.last_fast_probe_at = None;
        self.pending_fast_probe_txid = None;
        true
    }

    /// Select an alternate advertised `addr_port` (`alt != c.addr`) on this VNI for ECMP quality
    /// probing when the active port is degraded/lossy or due for periodic evaluation.
    pub(crate) fn ecmp_alt_target(&self, now: Instant, refresh_lead: Duration) -> Option<SocketAddr> {
        let c = self.confirmed?;
        if self.endpoint.addr_ports.len() <= 1 {
            return None;
        }
        let live_in_flight = self
            .in_flight
            .values()
            .filter(|&&(_, sent, _)| now.saturating_duration_since(sent) < RELAY_PING_TIMEOUT)
            .count();
        if live_in_flight >= MAX_RELAY_PINGS_IN_FLIGHT.saturating_sub(1) {
            return None;
        }
        let cur_q = self
            .addr_qualities
            .get(&c.addr)
            .copied()
            .unwrap_or(self.quality);
        let cur_losses = self.addr_consecutive_losses.get(&c.addr).copied().unwrap_or(0);
        let cur_degraded = cur_q.is_degraded() || cur_losses >= 1;

        if cur_degraded {
            return self.best_ecmp_challenger_addr(c.addr, now, Duration::from_secs(1));
        }

        if c.trust_until <= now || !self.wants_ping(now, refresh_lead) {
            return None;
        }

        // Probe any unmeasured alternate `addr_port` once so every port gets a baseline RTT sample.
        for &raw_alt in &self.endpoint.addr_ports {
            let alt = canonical_socket_addr(raw_alt);
            if alt == c.addr {
                continue;
            }
            let unmeasured = self
                .addr_qualities
                .get(&alt)
                .is_none_or(|q| q.sample_count() == 0);
            let in_flight = self.in_flight.values().any(|&(to, sent, _)| {
                to == alt && now.saturating_duration_since(sent) < RELAY_PING_TIMEOUT
            });
            if unmeasured && !in_flight {
                return Some(alt);
            }
        }

        // Periodically (~every 15s) re-evaluate one alternate `addr_port` in round-robin order.
        let age_secs = now.saturating_duration_since(self.created_at).as_secs();
        if (age_secs % 15) >= 3 {
            return None;
        }
        let alts: Vec<SocketAddr> = self
            .endpoint
            .addr_ports
            .iter()
            .map(|&a| canonical_socket_addr(a))
            .filter(|&a| a != c.addr)
            .collect();
        if alts.is_empty() {
            return None;
        }
        let pick = alts[((age_secs / 15) as usize) % alts.len()];
        let in_flight = self.in_flight.values().any(|&(to, sent, _)| {
            to == pick && now.saturating_duration_since(sent) < RELAY_PING_TIMEOUT
        });
        (!in_flight).then_some(pick)
    }

    /// Pick the most promising alternate `addr_port` (`!= cur_addr`) for ECMP probing (`R2-5`).
    ///
    /// During an active fast-failover episode (`unanswered_relay_tx_since == Some(tx_since)`),
    /// skips any candidate that already answered a live pong during this episode (`at >= tx_since`
    /// with `addr_consecutive_losses == 0`) AND skips any candidate already probed during this
    /// episode (`sent >= tx_since`), so Tick 1 probes challenger #1 (`p2`), Tick 2 advances to
    /// challenger #2 (`p3`) on `>= 3`-port VNIs, and a 2-port VNI never emits a redundant second
    /// probe to an in-flight/live `p2`.
    pub(super) fn best_ecmp_challenger_addr(
        &self,
        cur_addr: SocketAddr,
        now: Instant,
        min_spacing: Duration,
    ) -> Option<SocketAddr> {
        let active_tx_since = self.unanswered_relay_tx_since;
        self.endpoint
            .addr_ports
            .iter()
            .map(|&a| canonical_socket_addr(a))
            .filter(|&alt| {
                if alt == cur_addr {
                    return false;
                }
                if let Some(tx_since) = active_tx_since {
                    let already_confirmed_live = self
                        .addr_quality_at
                        .get(&alt)
                        .is_some_and(|&at| at >= tx_since)
                        && self.addr_consecutive_losses.get(&alt).copied().unwrap_or(0) == 0;
                    if already_confirmed_live {
                        return false;
                    }
                    let already_probed_this_episode = self
                        .addr_last_probe_sent_at
                        .get(&alt)
                        .is_some_and(|&sent| sent >= tx_since)
                        || self
                            .in_flight
                            .values()
                            .any(|&(to, sent, _)| to == alt && sent >= tx_since);
                    !already_probed_this_episode
                } else {
                    !self.in_flight.values().any(|&(to, sent, _)| {
                        to == alt && now.saturating_duration_since(sent) < min_spacing
                    })
                }
            })
            .min_by_key(|alt| {
                let losses = self.addr_consecutive_losses.get(alt).copied().unwrap_or(0);
                let (unmeasured_first, score) = match self.addr_qualities.get(alt) {
                    Some(q) if q.sample_count() > 0 => (
                        1u8,
                        q.effective_score_ms(DEFAULT_DIRECT_COST_PERMILLE, 0)
                            .unwrap_or(u64::MAX),
                    ),
                    _ => (0u8, 0u64),
                };
                (losses, unmeasured_first, score)
            })
    }

    pub(crate) fn fast_failover_timings(&self, now: Instant) -> (Duration, Duration) {
        let rtt = self
            .usable_quality(now)
            .and_then(|q| q.ewma_rtt())
            .or_else(|| self.latency())
            .unwrap_or(Duration::from_millis(40))
            .min(RELAY_PING_TIMEOUT);
        let suspect_silence = rtt
            .saturating_mul(2)
            .clamp(RELAY_FAST_SUSPECT_MIN, RELAY_FAST_SUSPECT_MAX)
            .max(rtt.saturating_add(RELAY_FAST_SUSPECT_RTT_PAD));
        let probe_spacing = rtt
            .saturating_mul(2)
            .clamp(RELAY_FAST_PROBE_MIN, RELAY_FAST_PROBE_MAX)
            .max(rtt.saturating_add(RELAY_FAST_PROBE_RTT_PAD));
        (suspect_silence, probe_spacing)
    }

    fn attribute_unanswered_fast_probe(&mut self, now: Instant) -> (bool, bool) {
        let Some(prev_tx) = self.pending_fast_probe_txid.take() else {
            return (false, false);
        };
        let Some((to, _sent, track_loss)) = self.in_flight.get_mut(&prev_tx) else {
            return (false, false);
        };
        if !*track_loss {
            return (false, false);
        }
        *track_loss = false;
        let to_addr = *to;
        let was_degraded = self.quality.sample_count() > 0 && self.quality.is_relay_degraded();
        let aq = self.addr_qualities.entry(to_addr).or_default();
        if self
            .addr_quality_at
            .get(&to_addr)
            .is_some_and(|&at| now.saturating_duration_since(at) > TRUST_DURATION.saturating_mul(2))
        {
            *aq = ProbeQuality::default();
        }
        self.addr_quality_at.insert(to_addr, now);
        aq.record_loss();
        let updated_q = *aq;
        let losses = self.addr_consecutive_losses.entry(to_addr).or_insert(0);
        *losses = losses.saturating_add(1);
        let mut became_degraded = false;
        if self.confirmed.is_some_and(|c| c.addr == to_addr) {
            self.quality = updated_q;
            self.last_probe_timed_out = true;
            let now_degraded =
                self.quality.sample_count() > 0 && self.quality.is_relay_degraded();
            became_degraded = !was_degraded && now_degraded;
        }
        (true, became_degraded)
    }

    /// Select the best alternate ECMP `addr_port` (`!= cur_addr`) on this VNI that proved live
    /// during the current fast-failover episode (`at >= tx_since`, `addr_consecutive_losses == 0`,
    /// `!is_relay_degraded()`) for in-place dead-port failover (`F5`, `R2-5`).
    fn fresh_healthy_ecmp_alt(
        &self,
        cur_addr: SocketAddr,
        tx_since: Instant,
    ) -> Option<(SocketAddr, ProbeQuality, Instant, u64)> {
        self.endpoint
            .addr_ports
            .iter()
            .map(|&a| canonical_socket_addr(a))
            .filter(|&alt| alt != cur_addr)
            .filter_map(|alt| {
                if self.addr_consecutive_losses.get(&alt).copied().unwrap_or(0) != 0 {
                    return None;
                }
                let q = *self.addr_qualities.get(&alt)?;
                if q.sample_count() == 0 || q.is_relay_degraded() {
                    return None;
                }
                let at = *self.addr_quality_at.get(&alt)?;
                if at < tx_since {
                    return None;
                }
                let score = q
                    .effective_score_ms(DEFAULT_DIRECT_COST_PERMILLE, 0)
                    .unwrap_or(u64::MAX);
                Some((alt, q, at, score))
            })
            .min_by_key(|&(_, _, _, score)| score)
    }

    fn promote_ecmp_port_in_place(
        &mut self,
        alt_addr: SocketAddr,
        alt_q: ProbeQuality,
        alt_at: Instant,
        now: Instant,
    ) {
        let alt_addr = canonical_socket_addr(alt_addr);
        let prev_latency = self
            .confirmed
            .map(|c| c.latency)
            .unwrap_or(Duration::from_millis(40));
        let prev_trust = self.confirmed.map(|c| c.trust_until).unwrap_or(alt_at);
        self.confirmed = Some(super::ConfirmedRelay {
            addr: alt_addr,
            latency: alt_q.ewma_rtt().unwrap_or(prev_latency),
            confirmed_at: alt_at,
            trust_until: prev_trust.max(alt_at + TRUST_DURATION),
            gso_disabled: false,
        });
        self.answered_addr = Some(alt_addr);
        self.cached_bind_answer = None;
        self.last_probe_timed_out = false;
        self.last_wake_attempt_at = None;
        self.quality = alt_q;
        if self.is_rebind_settled(alt_addr) {
            self.last_relay_rx_at = Some(self.last_relay_rx_at.map_or(alt_at, |t| t.max(alt_at)));
            self.clear_fast_failover_state();
        } else {
            // Keep fast-failover armed across the 1-hop `0x04 -> 0x05 -> 0x06` rebind until
            // inbound WireGuard RX or completed `0x06` retries settle the server binding (`R3-1`).
            self.unanswered_relay_tx_since = Some(now);
            self.fast_probes_sent = 0;
            self.last_fast_probe_at = Some(now);
            self.pending_fast_probe_txid = None;
        }
    }

    /// Settle `server_bound_addr = Some(c.addr)` and disarm `unanswered_relay_tx_since` once `0x05`
    /// was answered (`rebind_pending.is_none()`), all spaced `0x06` retries have been transmitted
    /// (`left == 0`), `c.addr` has `0` consecutive probe losses with no unanswered fast probe
    /// (`R3-1.4`), AND a solicited `Pong` from the re-bind target actually arrived after `0x05`
    /// (`DM-11`): ticks whose probes failed locally or were cap-suppressed are not answers.
    pub(crate) fn try_settle_rebind_after_answers(&mut self, now: Instant) -> bool {
        let Some(c) = self.confirmed.filter(|c| c.trust_until > now) else {
            return false;
        };
        let ready = self.rebind_pending.is_none()
            && self
                .rebind_cached_answer
                .as_ref()
                .is_some_and(|(target, _, left)| *target == c.addr && *left == 0)
            && self.addr_consecutive_losses.get(&c.addr).copied().unwrap_or(0) == 0
            && self.pending_fast_probe_txid.is_none()
            && self.rebind_target_ponged;
        if ready {
            self.server_bound_addr = Some(c.addr);
            self.rebind_cached_answer = None;
            self.note_relay_rx(now);
            true
        } else {
            false
        }
    }

    /// Produce any due `0x04` or `0x06` retransmission for an in-flight ECMP port re-bind (`R2-1`, `R3-1`).
    pub(crate) fn take_due_rebind_retry(
        &mut self,
        peer: DiscoPublicKey,
        now: Instant,
    ) -> Option<RelayRebindAction> {
        let Some(c) = self.confirmed else {
            self.rebind_pending = None;
            self.client_port_rebind = false;
            self.rebind_cached_answer = None;
            return None;
        };
        if c.trust_until <= now && !(self.client_port_rebind && self.is_warm_standby(now)) {
            self.rebind_pending = None;
            self.client_port_rebind = false;
            self.rebind_cached_answer = None;
            return None;
        }
        if self.is_rebind_settled(c.addr) {
            return None;
        }
        if let Some((generation, target)) = self.rebind_pending {
            if target == c.addr {
                return Some(RelayRebindAction::SendBind(RelayPortRebind {
                    peer,
                    peer_disco: self.peer_disco,
                    server_disco: self.endpoint.server_disco,
                    addr: target,
                    vni: self.endpoint.vni,
                    existing_generation: Some(generation),
                }));
            }
            self.rebind_pending = None;
            self.client_port_rebind = false;
        }
        let mut resend = None;
        let mut check_settle = false;
        if let Some((target, ref wire, ref mut left)) = self.rebind_cached_answer {
            if target != c.addr {
                self.rebind_cached_answer = None;
                return None;
            }
            if *left > 0 {
                *left -= 1;
                resend = Some(RelayRebindAction::ResendAnswer {
                    addr: target,
                    wire: wire.clone(),
                });
                if *left == 0 && !self.has_unanswered_relay_tx() {
                    check_settle = true;
                }
            } else {
                check_settle = true;
            }
        }
        if check_settle {
            let _ = self.try_settle_rebind_after_answers(now);
        }
        resend
    }
}

impl RelayPaths {
    #[inline]
    pub(crate) fn has_any_unanswered_relay_tx(&self) -> bool {
        self.by_peer
            .values()
            .any(|slots| slots.iter().any(RelayPath::has_unanswered_relay_tx))
    }

    pub(crate) fn armed_fast_failover_peers(&self) -> Vec<DiscoPublicKey> {
        self.by_peer
            .iter()
            .filter_map(|(&peer, slots)| {
                slots
                    .iter()
                    .any(RelayPath::has_unanswered_relay_tx)
                    .then_some(peer)
            })
            .collect()
    }

    pub(crate) fn disarm_peer_fast_failover(&mut self, peer: &DiscoPublicKey) -> bool {
        let Some(slots) = self.by_peer.get_mut(peer) else {
            return false;
        };
        let mut disarmed = false;
        for slot in slots {
            if slot.has_unanswered_relay_tx() {
                disarmed = true;
            }
            slot.clear_fast_failover_state();
        }
        disarmed
    }

    pub(crate) fn disarm_all_fast_failover_state(&mut self) {
        for slots in self.by_peer.values_mut() {
            for slot in slots {
                slot.clear_fast_failover_state();
            }
        }
    }

    /// Collect due `0x04` / `0x06` re-bind retries across all active slots (`R2-1`).
    ///
    /// Peers for which `is_active` returns `false` are skipped before any slot is touched, so an
    /// inactive peer's `rebind_cached_answer` retry budget is not consumed (`DM-10`).
    pub(crate) fn take_periodic_rebind_retries(
        &mut self,
        now: Instant,
        is_active: impl Fn(&DiscoPublicKey) -> bool,
    ) -> Vec<(DiscoPublicKey, RelayRebindAction)> {
        let mut out = Vec::new();
        for (&peer, slots) in &mut self.by_peer {
            if !is_active(&peer) {
                continue;
            }
            for slot in slots {
                if let Some(act) = slot.take_due_rebind_retry(peer, now) {
                    out.push((peer, act));
                }
            }
        }
        out
    }

    /// Record authenticated inbound Geneve WireGuard activity from `from` for `peer`, returning
    /// `(matched_relay_slot, disarmed_active_tx)`.
    pub(crate) fn note_authenticated_rx_from(
        &mut self,
        peer: &DiscoPublicKey,
        from: SocketAddr,
        now: Instant,
    ) -> (bool, bool) {
        let from = canonical_socket_addr(from);
        let Some(slots) = self.by_peer.get_mut(peer) else {
            return (false, false);
        };
        let mut matched = false;
        let mut disarmed = false;
        for slot in slots {
            let owns_addr = slot.confirmed.is_some_and(|c| c.addr == from)
                || slot.answered_addr == Some(from)
                || slot
                    .endpoint
                    .addr_ports
                    .iter()
                    .any(|&a| canonical_socket_addr(a) == from)
                || self
                    .by_addr_vni
                    .get(&(from, slot.endpoint.vni))
                    .is_some_and(|&(owner, srv)| {
                        owner == *peer && srv == slot.endpoint.server_disco
                    });
            if owns_addr {
                matched = true;
                let matches_active_target = match slot.confirmed {
                    Some(c) => !slot.is_sibling_advertised_addr(c.addr, from),
                    None => true,
                };
                if matches_active_target {
                    let bound_target = slot.confirmed.map_or(from, |c| c.addr);
                    slot.server_bound_addr = Some(bound_target);
                    if slot
                        .rebind_pending
                        .is_some_and(|(_, target)| target == bound_target)
                    {
                        slot.rebind_pending = None;
                        slot.client_port_rebind = false;
                    }
                    if slot
                        .rebind_cached_answer
                        .as_ref()
                        .is_some_and(|(target, _, _)| *target == bound_target)
                    {
                        slot.rebind_cached_answer = None;
                    }
                    if slot.is_rebind_settled(bound_target) {
                        disarmed |= slot.has_unanswered_relay_tx();
                        slot.note_relay_rx(now);
                    }
                } else if slot.rebind_pending.is_none() && slot.rebind_cached_answer.is_none() {
                    slot.server_bound_addr = Some(from);
                }
            }
        }
        (matched, disarmed)
    }

    /// Collect dormant warm-standby or unconfirmed `AnswerSent` runner-up slots (`!= exclude_key`)
    /// for `peer` to pre-wake concurrently when the incumbent slot enters suspect silence.
    fn collect_runner_up_prewakes(
        peer: DiscoPublicKey,
        slots: &mut [RelayPath],
        exclude_key: RelaySlotKey,
        now: Instant,
        rebind_actions: &mut Vec<RelayRebindAction>,
    ) -> Vec<DormantWakeCandidate> {
        let mut due = Vec::new();
        for slot in slots {
            if slot.slot_key() == exclude_key {
                continue;
            }
            if slot.is_awaiting_client_port_rebind() {
                if let Some(retry) = slot.take_due_rebind_retry(peer, now) {
                    rebind_actions.push(retry);
                }
                continue;
            }
            if slot.is_warm_standby(now)
                && !slot.quality.is_relay_degraded()
                && !slot.is_warm_refresh_stalled(now)
            {
                let Some(c) = slot.confirmed else {
                    continue;
                };
                let target_addr = c.addr;
                let grace = slot.warm_wake_grace();
                let recent_attempt = slot.last_wake_attempt_at.is_some_and(|t| {
                    t >= c.trust_until && now.saturating_duration_since(t) < grace
                });
                let already_probing = recent_attempt
                    || slot.in_flight.values().any(|&(to, sent, _)| {
                        to == target_addr
                            && sent >= c.trust_until
                            && now.saturating_duration_since(sent) < grace
                    });
                if !already_probing {
                    slot.last_wake_attempt_at = Some(now);
                    due.push(DormantWakeCandidate {
                        server_disco: slot.endpoint.server_disco,
                        addr: target_addr,
                        vni: slot.endpoint.vni,
                        cached_answer: None,
                    });
                }
            } else if slot.confirmed.is_none()
                && slot.state == HandshakeState::AnswerSent
                && slot.age(now) < RELAY_PING_TIMEOUT
                && !slot.last_probe_timed_out
                && let Some(addr) = slot.answered_addr
            {
                let live_in_flight = slot
                    .in_flight
                    .values()
                    .filter(|&&(_, sent, _)| now.saturating_duration_since(sent) < RELAY_PING_TIMEOUT)
                    .count();
                if live_in_flight >= MAX_RELAY_PINGS_IN_FLIGHT {
                    continue;
                }
                let recent_attempt = slot.last_wake_attempt_at.is_some_and(|t| {
                    now.saturating_duration_since(t) < ANSWERSENT_WAKE_RETRY_INTERVAL
                });
                let already_probing = recent_attempt
                    || slot.in_flight.values().any(|&(to, sent, _)| {
                        to == addr
                            && now.saturating_duration_since(sent) < ANSWERSENT_WAKE_RETRY_INTERVAL
                    });
                if !already_probing {
                    slot.last_wake_attempt_at = Some(now);
                    due.push(DormantWakeCandidate {
                        server_disco: slot.endpoint.server_disco,
                        addr,
                        vni: slot.endpoint.vni,
                        cached_answer: slot.unconfirmed_bind_answer().map(<[u8]>::to_vec),
                    });
                }
            }
        }
        due
    }

    /// Advance sub-second active `PeerRelay` dead-hub fast failover across all armed peers.
    #[cfg(test)]
    pub(crate) fn step_all_fast_failover(&mut self, now: Instant) -> RelayFastFailoverBatch {
        self.step_all_fast_failover_with_hop(now, &[])
    }

    /// Advance sub-second active `PeerRelay` dead-hub fast failover across all armed peers,
    /// preserving `c.trust_until` for `hop_eligible_peers` about to undergo a make-before-break
    /// client source-port hop.
    pub(crate) fn step_all_fast_failover_with_hop(
        &mut self,
        now: Instant,
        hop_eligible_peers: &[DiscoPublicKey],
    ) -> RelayFastFailoverBatch {
        let mut out = RelayFastFailoverBatch::default();
        let peers: Vec<DiscoPublicKey> = self
            .by_peer
            .iter()
            .filter_map(|(&peer, slots)| {
                slots
                    .iter()
                    .any(RelayPath::has_unanswered_relay_tx)
                    .then_some(peer)
            })
            .collect();

        for peer in peers {
            let can_port_hop = hop_eligible_peers.contains(&peer);
            self.step_peer_fast_failover(peer, now, can_port_hop, &mut out);
        }
        out
    }

    fn step_peer_fast_failover(
        &mut self,
        peer: DiscoPublicKey,
        now: Instant,
        can_port_hop: bool,
        out: &mut RelayFastFailoverBatch,
    ) {
        self.prune_stale_slots_for_peer(&peer, now);
        let best_key = self.best_usable(&peer, now).map(RelayPath::slot_key);
        let Some(slots) = self.by_peer.get_mut(&peer) else {
            return;
        };

        let mut armed_idx: Option<usize> = None;
        for (idx, slot) in slots.iter_mut().enumerate() {
            let Some(tx_since) = slot.unanswered_relay_tx_since else {
                continue;
            };
            let awaiting_rebind = slot
                .usable(now)
                .is_some_and(|(a, _)| !slot.is_rebind_settled(a));
            if now.saturating_duration_since(tx_since) > SESSION_ACTIVE_TIMEOUT
                || slot.usable(now).is_none()
                || (!awaiting_rebind && slot.last_relay_rx_at.is_some_and(|rx| rx >= tx_since))
                || best_key != Some(slot.slot_key())
            {
                slot.clear_fast_failover_state();
                continue;
            }
            armed_idx = Some(idx);
            break;
        }

        let Some(idx) = armed_idx else {
            return;
        };

        let (slot_key, srv_disco, cur_addr, vni, tx_since, probes_sent, last_probe_at) = {
            let slot = &slots[idx];
            let Some(tx_since) = slot.unanswered_relay_tx_since else {
                return;
            };
            let Some((addr, vni)) = slot.usable(now) else {
                return;
            };
            (
                slot.slot_key(),
                slot.endpoint.server_disco,
                addr,
                vni,
                tx_since,
                slot.fast_probes_sent,
                slot.last_fast_probe_at,
            )
        };
        let (suspect_silence, probe_spacing) = slots[idx].fast_failover_timings(now);
        let awaiting_rebind = !slots[idx].is_rebind_settled(cur_addr);

        if probes_sent == 0 {
            let target_wait = if awaiting_rebind {
                probe_spacing
            } else {
                suspect_silence
            };
            let elapsed = now.saturating_duration_since(tx_since);
            if elapsed < target_wait {
                let wait = (target_wait - elapsed).max(Duration::from_millis(1));
                out.any_armed = true;
                out.next_wait = Some(out.next_wait.map_or(wait, |cur| cur.min(wait)));
                return;
            }
            if let Some(prev) = last_probe_at {
                let since_prev = now.saturating_duration_since(prev);
                if since_prev < probe_spacing {
                    let wait = (probe_spacing - since_prev).max(Duration::from_millis(1));
                    out.any_armed = true;
                    out.next_wait = Some(out.next_wait.map_or(wait, |cur| cur.min(wait)));
                    return;
                }
            }
            if let Some(retry) = slots[idx].take_due_rebind_retry(peer, now) {
                out.rebind_actions.push(retry);
            }
            let suppress_primary_ping = slots[idx].is_awaiting_client_port_rebind();
            let alt_ecmp = (!suppress_primary_ping)
                .then(|| slots[idx].best_ecmp_challenger_addr(cur_addr, now, probe_spacing))
                .flatten();
            // DM-4: a primary probe the sender will drop at `MAX_RELAY_PINGS_IN_FLIGHT` is not sent.
            if suppress_primary_ping || slots[idx].has_ping_capacity(now) {
                slots[idx].fast_probes_sent = 1;
            }
            slots[idx].last_fast_probe_at = Some(now);
            out.any_armed = true;
            out.next_wait = Some(
                out.next_wait
                    .map_or(probe_spacing, |cur| cur.min(probe_spacing)),
            );
            if !suppress_primary_ping {
                out.fast_probes.push(RelayFastProbeTarget {
                    peer,
                    server_disco: srv_disco,
                    addr: cur_addr,
                    vni,
                    is_primary_fast_probe: true,
                });
            }
            if let Some(alt_addr) = alt_ecmp {
                out.fast_probes.push(RelayFastProbeTarget {
                    peer,
                    server_disco: srv_disco,
                    addr: alt_addr,
                    vni,
                    is_primary_fast_probe: false,
                });
            }
            for cand in
                Self::collect_runner_up_prewakes(peer, slots, slot_key, now, &mut out.rebind_actions)
            {
                out.prewakes.push((peer, cand));
            }
            return;
        }

        let last_probe = last_probe_at.unwrap_or(tx_since);
        let since_probe = now.saturating_duration_since(last_probe);
        if since_probe < probe_spacing {
            let wait = (probe_spacing - since_probe).max(Duration::from_millis(1));
            out.any_armed = true;
            out.next_wait = Some(out.next_wait.map_or(wait, |cur| cur.min(wait)));
            return;
        }

        // Rapid probe went unanswered across `probe_spacing`: attribute loss immediately and disarm
        // `track_loss` in `in_flight` so 5s pruning never double-counts it.
        let (attributed_loss, became_relay_degraded) =
            slots[idx].attribute_unanswered_fast_probe(now);
        if slots[idx].try_settle_rebind_after_answers(now) {
            return;
        }

        let best_alt_slot_score = slots
            .iter()
            .enumerate()
            .filter(|&(i, s)| i != idx && s.usable(now).is_some())
            .map(|(_, s)| s.two_hop_score_ms(now).unwrap_or(u64::MAX))
            .min();
        let has_usable_alternate = best_alt_slot_score.is_some();

        // R3-1.4: While `0x05` has been answered (`rebind_pending.is_none()`) and piggybacked
        // `0x06` retries are still draining for `cur_addr` (`left > 0`) with `0` consecutive probe
        // losses on `cur_addr`, keep emitting spaced `0x06` retries + rapid probes instead of
        // expiring `c.trust_until = now` onto a slower backup hub or DERP.
        let active_healthy_answer_retries = slots[idx].rebind_pending.is_none()
            && slots[idx]
                .rebind_cached_answer
                .as_ref()
                .is_some_and(|(target, _, left)| *target == cur_addr && *left > 0)
            && slots[idx]
                .addr_consecutive_losses
                .get(&cur_addr)
                .copied()
                .unwrap_or(0)
                == 0;

        if !active_healthy_answer_retries
            && (has_usable_alternate || probes_sent >= RELAY_FAST_MAX_UNANSWERED)
        {
            if let Some((alt_addr, alt_q, alt_at, alt_score)) =
                slots[idx].fresh_healthy_ecmp_alt(cur_addr, tx_since)
                && (probes_sent >= RELAY_FAST_MAX_UNANSWERED
                    || best_alt_slot_score.is_none_or(|backup_score| alt_score < backup_score))
            {
                let peer_disco = slots[idx].peer_disco;
                let slot_addrs = slots[idx].endpoint.addr_ports.clone();
                slots[idx].promote_ecmp_port_in_place(alt_addr, alt_q, alt_at, now);
                let already_bound = slots[idx].is_rebind_settled(alt_addr);
                self.set_confirmed_addrs(
                    peer,
                    srv_disco,
                    slot_addrs.into_iter().chain([alt_addr]),
                    vni,
                );
                self.mark_usable(peer);
                let _ = self.select_best_usable(&peer, now);
                out.any_promoted_port = true;
                if !already_bound {
                    out.any_armed = true;
                    out.next_wait = Some(
                        out.next_wait
                            .map_or(probe_spacing, |cur| cur.min(probe_spacing)),
                    );
                    out.rebind_actions
                        .push(RelayRebindAction::SendBind(RelayPortRebind {
                            peer,
                            peer_disco,
                            server_disco: srv_disco,
                            addr: alt_addr,
                            vni,
                            existing_generation: None,
                        }));
                }
                return;
            }
            if can_port_hop
                && !has_usable_alternate
                && slots[idx].is_rebind_settled(cur_addr)
                && slots[idx]
                    .addr_consecutive_losses
                    .get(&cur_addr)
                    .copied()
                    .unwrap_or(0)
                    >= 2
            {
                // Preserve `c.trust_until` across an imminent make-before-break client port hop
                // (`drive_relay_fast_failover_at` immediately runs `maybe_hop_on_degradation_at`,
                // and expires `deferred_expiry_slots` immediately if the hop does not execute).
                for cand in Self::collect_runner_up_prewakes(
                    peer,
                    slots,
                    slot_key,
                    now,
                    &mut out.rebind_actions,
                ) {
                    out.prewakes.push((peer, cand));
                }
                out.any_armed = true;
                out.next_wait = Some(
                    out.next_wait
                        .map_or(probe_spacing, |cur| cur.min(probe_spacing)),
                );
                out.degraded_peers.push(peer);
                out.hop_trigger_peers.push(peer);
                out.deferred_expiry_slots.push((peer, slot_key, cur_addr));
                return;
            }
            if slots[idx].rebind_pending.is_some() || !slots[idx].is_rebind_settled(cur_addr) {
                // R3-1.3: Prune in-flight probes targeting `cur_addr` and increment consecutive
                // losses so late mirrored pongs from an expired wedged re-bind cannot resurrect it.
                slots[idx].in_flight.retain(|_, (to, _, _)| *to != cur_addr);
                if slots[idx]
                    .pending_fast_probe_txid
                    .is_some_and(|tx| !slots[idx].in_flight.contains_key(&tx))
                {
                    slots[idx].pending_fast_probe_txid = None;
                }
                let losses = slots[idx].addr_consecutive_losses.entry(cur_addr).or_insert(0);
                *losses = losses.saturating_add(1);
            }
            if let Some(ref mut c) = slots[idx].confirmed {
                c.trust_until = now;
            }
            slots[idx].rebind_pending = None;
            slots[idx].client_port_rebind = false;
            slots[idx].rebind_cached_answer = None;
            slots[idx].last_probe_timed_out = true;
            slots[idx].clear_fast_failover_state();
            out.any_expired = true;
            let _ = self.select_best_usable(&peer, now);
            if self.take_lapsed_usable_for_peer(&peer, now) || !has_usable_alternate {
                out.any_lapsed_all_relay = true;
            }
            return;
        }

        // 1st rapid probe timed out and no alternate relay server is usable yet: retransmit any
        // due `0x04`/`0x06` rebind control frame, emit rapid probe #2 on the incumbent, probe the
        // next unprobed alternate ECMP `addr_port` on the same VNI, and pre-wake standby slots.
        if let Some(retry) = slots[idx].take_due_rebind_retry(peer, now) {
            out.rebind_actions.push(retry);
        }
        let suppress_primary_ping = slots[idx].is_awaiting_client_port_rebind();
        let alt_ecmp = (!suppress_primary_ping)
            .then(|| slots[idx].best_ecmp_challenger_addr(cur_addr, now, probe_spacing))
            .flatten();
        let has_racing_ecmp_alt = alt_ecmp.is_some()
            || slots[idx]
                .fresh_healthy_ecmp_alt(cur_addr, tx_since)
                .is_some()
            || slots[idx]
                .in_flight
                .values()
                .any(|&(to, sent, _)| canonical_socket_addr(to) != cur_addr && sent >= tx_since);
        // DM-4: only count a rapid probe the sender will actually admit under the in-flight cap.
        if suppress_primary_ping || slots[idx].has_ping_capacity(now) {
            slots[idx].fast_probes_sent = probes_sent.saturating_add(1);
        }
        slots[idx].last_fast_probe_at = Some(now);
        out.any_armed = true;
        out.next_wait = Some(
            out.next_wait
                .map_or(probe_spacing, |cur| cur.min(probe_spacing)),
        );
        if !suppress_primary_ping {
            out.fast_probes.push(RelayFastProbeTarget {
                peer,
                server_disco: srv_disco,
                addr: cur_addr,
                vni,
                is_primary_fast_probe: true,
            });
        }
        if let Some(alt_addr) = alt_ecmp {
            out.fast_probes.push(RelayFastProbeTarget {
                peer,
                server_disco: srv_disco,
                addr: alt_addr,
                vni,
                is_primary_fast_probe: false,
            });
        }
        for cand in
            Self::collect_runner_up_prewakes(peer, slots, slot_key, now, &mut out.rebind_actions)
        {
            out.prewakes.push((peer, cand));
        }
        out.degraded_peers.push(peer);
        if can_port_hop
            && !has_usable_alternate
            && slots[idx].is_rebind_settled(cur_addr)
            && attributed_loss
            && became_relay_degraded
            && !has_racing_ecmp_alt
        {
            out.hop_trigger_peers.push(peer);
        }
    }

    /// Expire slots whose `probes_sent >= RELAY_FAST_MAX_UNANSWERED` expiry was deferred in
    /// expectation of a make-before-break client port hop when `hop_ephemeral_port_at` did not
    /// execute (`T4-R2-1`). Returns `(any_expired, any_lapsed_all_relay, any_still_armed)`.
    pub(crate) fn expire_deferred_slots(
        &mut self,
        deferred: &[(DiscoPublicKey, RelaySlotKey, SocketAddr)],
        now: Instant,
    ) -> (bool, bool, bool) {
        let mut any_expired = false;
        let mut any_lapsed_all = false;
        for &(peer, slot_key, cur_addr) in deferred {
            let mut expired_this = false;
            if let Some(slots) = self.by_peer.get_mut(&peer)
                && let Some(slot) = slots.iter_mut().find(|s| s.slot_key() == slot_key)
                && slot.usable(now).is_some()
            {
                slot.in_flight.retain(|_, (to, _, _)| *to != cur_addr);
                if slot.rebind_pending.is_some() || !slot.is_rebind_settled(cur_addr) {
                    let losses = slot.addr_consecutive_losses.entry(cur_addr).or_insert(0);
                    *losses = losses.saturating_add(1);
                }
                if let Some(ref mut c) = slot.confirmed {
                    c.trust_until = now;
                }
                slot.rebind_pending = None;
                slot.client_port_rebind = false;
                slot.rebind_cached_answer = None;
                slot.last_probe_timed_out = true;
                slot.clear_fast_failover_state();
                expired_this = true;
                any_expired = true;
            }
            if expired_this {
                let _ = self.select_best_usable(&peer, now);
                if self.take_lapsed_usable_for_peer(&peer, now)
                    || self.best_usable(&peer, now).is_none()
                {
                    any_lapsed_all = true;
                }
            }
        }
        (any_expired, any_lapsed_all, self.has_any_unanswered_relay_tx())
    }

    /// Whether `peer`'s currently active winning `RelayPath` is eligible for a periodic-probe
    /// degradation port hop (`T4-R3-1`): requires `confirmed_consecutive_losses() >= 2`, disarmed
    /// fast-failover (`!has_unanswered_relay_tx()`, since `step_peer_fast_failover` ->
    /// `hop_trigger_peers` is authoritative whenever fast-failover is armed), a settled rebind on
    /// `confirmed.addr`, no usable backup relay slot, and no viable sibling ECMP `addr_port`.
    pub(crate) fn periodic_winner_eligible_for_port_hop(
        &self,
        peer: &DiscoPublicKey,
        now: Instant,
    ) -> bool {
        let Some(win) = self.best_usable(peer, now) else {
            return false;
        };
        if win.confirmed_consecutive_losses() < 2 || win.has_unanswered_relay_tx() {
            return false;
        }
        let Some(c) = win.confirmed else {
            return false;
        };
        if !win.is_rebind_settled(c.addr) {
            return false;
        }
        let win_key = win.slot_key();
        let has_usable_backup = self.by_peer.get(peer).is_some_and(|slots| {
            slots
                .iter()
                .any(|s| s.slot_key() != win_key && s.usable(now).is_some())
        });
        if has_usable_backup {
            return false;
        }
        let has_viable_ecmp_alt = win.endpoint.addr_ports.iter().any(|&a| {
            let canon = canonical_socket_addr(a);
            canon != c.addr
                && win
                    .addr_consecutive_losses
                    .get(&canon)
                    .copied()
                    .unwrap_or(0)
                    < 2
                && !win
                    .addr_qualities
                    .get(&canon)
                    .is_some_and(|q| q.is_relay_degraded())
        });
        !has_viable_ecmp_alt
    }
}
