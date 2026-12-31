//! Padded `1200 B` path-MTU probe scheduling, differential blackhole attribution, and
//! exponential-backoff recovery for [`PeerPaths`].

use core::net::SocketAddr;
use std::time::{Duration, Instant};

use super::{Candidate, InFlight, PING_TIMEOUT, PeerPaths, REMEMBERED_QUALITY_MAX_AGE, SESSION_ACTIVE_TIMEOUT};
use crate::{disco::TxId, quality::ProbeQuality};

/// Window (`15s`) after outbound WireGuard data activity during which low-cadence padded `1200 B`
/// MTU probes validate the confirmed direct `best` path (`0` padded probes when idle or control-only).
const MTU_ACTIVE_DATA_WINDOW: Duration = Duration::from_secs(15);

/// Minimum RTT-scaled timeout (`1.5s`, up to `PING_TIMEOUT = 5s`) before an unanswered padded
/// `1200 B` MTU probe is evaluated for differential small-vs-large packet loss.
const MTU_PROBE_MIN_TIMEOUT: Duration = Duration::from_millis(1500);

/// Spacing (`2s`) between initial or suspect (`failures in 1..3`) padded MTU probes.
const MTU_PROBE_SUSPECT_INTERVAL: Duration = Duration::from_secs(2);

/// Steady-state cadence (`15s`, `~80 B/s` during active data transfers) for padded MTU validation
/// once a direct candidate has passed at least one `1200 B` probe.
const MTU_PROBE_VERIFIED_INTERVAL: Duration = Duration::from_secs(15);

/// Base background recovery re-probe cadence (`30s`) for a direct candidate flagged
/// `mtu_blackhole`, backed off exponentially (`30s -> 60s -> 120s -> 240s -> 300s`) across
/// repeated blackhole episodes until sustained verified health returns.
const MTU_RECOVERY_PROBE_INTERVAL: Duration = Duration::from_secs(30);
const MTU_RECOVERY_MAX_INTERVAL: Duration = Duration::from_secs(300);

/// Consecutive padded `1200 B` recovery `Pong`s (`2`) required to clear `mtu_blackhole` (keeping
/// `mtu_verified = false` on exit so the next `2s` tick immediately re-validates under bulk load).
const MTU_RECOVERY_CONFIRM_THRESHOLD: u8 = 2;

/// Consecutive differential padded-probe timeouts (`3`, each paired with a confirmed small `124 B`
/// `Pong` sent at/after the padded probe and `<= 25%` small-packet loss) required to flag
/// `mtu_blackhole`.
const MTU_BLACKHOLE_THRESHOLD: u8 = 3;
const MTU_DIFFERENTIAL_MAX_SMALL_LOSS_PCT: u8 = 25;

/// Minimum spacing (`250ms`) between `last_data_tx_at` updates on steady-state WireGuard TX bursts.
const DATA_TX_STAMP_THROTTLE: Duration = Duration::from_millis(250);

/// Per-candidate padded `1200 B` path-MTU probing and blackhole recovery state.
#[derive(Debug, Clone, Default)]
pub(super) struct CandidateMtuState {
    /// True once at least one solicited `Pong` answered a padded `1200 B` MTU probe on this
    /// candidate (cleared on `mtu_blackhole`, `invalidate_best`, or `invalidate_disco_path`).
    pub(super) verified: bool,
    /// True when `MTU_BLACKHOLE_THRESHOLD` consecutive padded `1200 B` MTU probes timed out while
    /// contemporaneous small `124 B` Disco `Ping`s succeeded with low loss.
    pub(super) blackhole: bool,
    /// Consecutive differential padded-probe timeouts observed since the last padded `Pong`.
    pub(super) probe_failures: u8,
    /// Consecutive recovery padded `Pong`s observed while `mtu_blackhole` is active (`0..2`).
    pub(super) recovery_successes: u8,
    /// When the most recent recovery padded `Pong` arrived while `mtu_blackhole` was active
    /// (stamped only on `Pong` receipt, never on probe send, so retried/cancelled sends cannot
    /// artificially keep partial recovery progress alive past `REMEMBERED_QUALITY_MAX_AGE`).
    pub(super) last_recovery_pong_at: Option<Instant>,
    /// Repeated `mtu_blackhole` episode count driving `30s..=300s` exponential recovery backoff.
    pub(super) blackhole_episodes: u8,
    /// Consecutive verified `1200 B` `Pong`s observed since clearing `mtu_blackhole` (resets
    /// `mtu_blackhole_episodes` once `>= 2`).
    pub(super) verified_streak: u8,
    /// When we last sent a padded `1200 B` MTU probe to this candidate.
    pub(super) last_probe_at: Option<Instant>,
    /// `sent` timestamp of the most recent small (`124 B`) Disco `Ping` answered by a `Pong` on
    /// this candidate (prevents delayed pre-outage pongs from faking differential health).
    pub(super) last_small_pong_sent_at: Option<Instant>,
}

impl CandidateMtuState {
    #[inline]
    pub(super) fn has_fresh_recovery_progress(&self, now: Instant) -> bool {
        self.recovery_successes > 0
            && self
                .last_recovery_pong_at
                .is_some_and(|prev| now.saturating_duration_since(prev) <= REMEMBERED_QUALITY_MAX_AGE)
    }

    #[inline]
    pub(super) fn recovery_interval(&self, now: Instant) -> Duration {
        if self.has_fresh_recovery_progress(now) {
            return MTU_PROBE_SUSPECT_INTERVAL;
        }
        let shift = self.blackhole_episodes.saturating_sub(1).min(4);
        MTU_RECOVERY_PROBE_INTERVAL
            .saturating_mul(1u32 << shift)
            .min(MTU_RECOVERY_MAX_INTERVAL)
    }

    #[inline]
    pub(super) fn reset(&mut self) {
        *self = Self::default();
    }

    #[inline]
    pub(super) fn is_default(&self) -> bool {
        !self.verified
            && !self.blackhole
            && self.probe_failures == 0
            && self.recovery_successes == 0
            && self.last_recovery_pong_at.is_none()
            && self.blackhole_episodes == 0
            && self.verified_streak == 0
            && self.last_probe_at.is_none()
            && self.last_small_pong_sent_at.is_none()
    }

    #[inline]
    pub(super) fn clear_transient(&mut self) {
        self.probe_failures = 0;
        self.recovery_successes = 0;
        self.last_recovery_pong_at = None;
    }

    #[inline]
    pub(super) fn note_small_pong_sent(&mut self, sent: Instant) {
        self.last_small_pong_sent_at = Some(
            self.last_small_pong_sent_at
                .map_or(sent, |prev| prev.max(sent)),
        );
    }
}

impl Candidate {
    /// Update MTU state and rolling quality on receipt of a solicited padded `1200 B` `Pong`.
    ///
    /// Returns `(count_direct_rx, mtu_state_changed)`.
    pub(super) fn record_mtu_pong(
        &mut self,
        latency: Duration,
        now: Instant,
        is_best: bool,
    ) -> (bool, bool) {
        let mut count_direct_rx = true;
        let mut state_changed = false;
        let was_blackholed = self.mtu.blackhole;
        let quality_at_stale = self
            .quality_at
            .is_none_or(|at| now.saturating_duration_since(at) > REMEMBERED_QUALITY_MAX_AGE);
        let pong_stale = self
            .last_pong_at
            .is_none_or(|at| now.saturating_duration_since(at) > REMEMBERED_QUALITY_MAX_AGE);
        let reset_quality =
            quality_at_stale || (pong_stale && self.quality.ewma_rtt().is_some());
        self.mtu.probe_failures = 0;
        if was_blackholed {
            self.latency = Some(latency);
            self.last_pong_at = Some(now);
            self.consecutive_small_probe_losses = 0;
            if reset_quality || self.quality.sample_count() == 0 {
                self.quality = ProbeQuality::default();
                self.quality.record_pong(latency);
            } else {
                self.quality.refresh_rtt_preserving_loss(latency);
            }
            self.quality_at = Some(now);
            self.mtu.recovery_successes = self.mtu.recovery_successes.saturating_add(1);
            self.mtu.last_recovery_pong_at = Some(now);
            if self.mtu.recovery_successes >= MTU_RECOVERY_CONFIRM_THRESHOLD {
                self.mtu.blackhole = false;
                self.mtu.recovery_successes = 0;
                self.mtu.last_recovery_pong_at = None;
                // Keep `mtu_verified = false` on recovery exit so the next `2s` pinger tick
                // immediately validates `1200 B` delivery under real bulk traffic (`[RT-I1]`).
                self.mtu.verified = false;
                self.mtu.verified_streak = 0;
                state_changed = true;
                crate::metrics::metrics().mtu_blackhole_cleared.inc();
            } else if !is_best {
                count_direct_rx = false;
            }
        } else {
            self.mtu.verified = true;
            self.mtu.verified_streak = self.mtu.verified_streak.saturating_add(1);
            if self.mtu.verified_streak >= 2 {
                self.mtu.blackhole_episodes = 0;
            }
            if self.latency.is_none() || quality_at_stale || pong_stale {
                self.latency = Some(latency);
                self.last_pong_at = Some(now);
                self.consecutive_small_probe_losses = 0;
                if reset_quality {
                    self.quality = ProbeQuality::default();
                }
                self.quality_at = Some(now);
                self.quality.record_pong(latency);
            }
        }
        (count_direct_rx, state_changed)
    }

    pub(super) fn evaluate_expired_mtu_probe(&mut self, sent: Instant, now: Instant) -> bool {
        let not_suspended = now.saturating_duration_since(sent) <= REMEMBERED_QUALITY_MAX_AGE;
        if self.mtu.blackhole {
            if self.mtu.recovery_successes > 0 {
                self.mtu.recovery_successes = 0;
                self.mtu.last_recovery_pong_at = None;
                if not_suspended {
                    self.mtu.blackhole_episodes =
                        self.mtu.blackhole_episodes.saturating_add(1).min(8);
                }
            }
            return false;
        }
        let small_ok = not_suspended
            && self
                .mtu
                .last_small_pong_sent_at
                .is_some_and(|small_sent| small_sent >= sent)
            && self.quality.loss_pct() <= MTU_DIFFERENTIAL_MAX_SMALL_LOSS_PCT;
        if small_ok {
            self.mtu.verified_streak = 0;
            self.mtu.probe_failures = self.mtu.probe_failures.saturating_add(1);
            if self.mtu.probe_failures >= MTU_BLACKHOLE_THRESHOLD {
                self.mtu.blackhole = true;
                self.mtu.verified = false;
                self.mtu.recovery_successes = 0;
                self.mtu.last_recovery_pong_at = None;
                self.mtu.blackhole_episodes = self.mtu.blackhole_episodes.saturating_add(1).min(8);
                crate::metrics::metrics().mtu_blackhole_detected.inc();
                return true;
            }
        } else {
            self.mtu.probe_failures = 0;
        }
        false
    }
}

impl PeerPaths {
    pub(super) fn candidate_mtu_probe_timeout(cand: &Candidate) -> Duration {
        let rtt = cand
            .quality
            .ewma_rtt()
            .or(cand.latency)
            .unwrap_or(Duration::from_millis(50));
        rtt.saturating_mul(3)
            .saturating_add(Duration::from_millis(250))
            .clamp(MTU_PROBE_MIN_TIMEOUT, PING_TIMEOUT)
    }

    /// Record outbound WireGuard data activity for MTU probe scheduling (`250ms`-throttled).
    #[inline]
    pub fn note_data_tx(&mut self, now: Instant) {
        if let Some(prev) = self.last_data_tx_at
            && now.saturating_duration_since(prev) < DATA_TX_STAMP_THROTTLE
        {
            return;
        }
        self.last_data_tx_at = Some(self.last_data_tx_at.map_or(now, |t| t.max(now)));
    }

    /// Whether outbound WireGuard application data was sent within [`SESSION_ACTIVE_TIMEOUT`].
    #[inline]
    pub fn has_recent_data_tx(&self, now: Instant) -> bool {
        self.last_data_tx_at
            .is_some_and(|t| now.saturating_duration_since(t) <= SESSION_ACTIVE_TIMEOUT)
    }

    /// Candidate addresses due for a padded `1200 B` direct-UDP MTU probe as of `now` (`<= 2`:
    /// the trusted `best` path plus at most 1 background recovery candidate every `30s`).
    pub fn mtu_probes_due(&self, now: Instant) -> Vec<SocketAddr> {
        if self.heartbeat_disabled || !self.is_active(now) {
            return Vec::new();
        }
        let Some(data_tx) = self.last_data_tx_at else {
            return Vec::new();
        };
        let data_age = now.saturating_duration_since(data_tx);
        if data_age > SESSION_ACTIVE_TIMEOUT {
            return Vec::new();
        }

        let has_live_mtu_inflight = |addr: SocketAddr, cand: &Candidate| -> bool {
            let timeout = Self::candidate_mtu_probe_timeout(cand);
            self.in_flight.values().any(|i| {
                i.is_mtu_probe && i.to == addr && now.saturating_duration_since(i.sent) < timeout
            })
        };

        let mut out = Vec::new();
        let mut queued_unconfirmed_recovery = false;
        let trusted_best = self.best_addr(now);
        // Note: matching Go `handlePongConnLocked` asymmetric-NAT compatibility, `best_addr(now)`
        // does not require `source_verified == true`, so padded probes follow the exact same
        // trusted `best` endpoint that already receives WireGuard data packets.
        if let Some(best) = trusted_best
            && let Some(cand) = self.candidates.get(&best)
            && !has_live_mtu_inflight(best, cand)
        {
            let due = if cand.mtu.blackhole {
                let rec_ivl = cand.mtu.recovery_interval(now);
                cand.mtu
                    .last_probe_at
                    .is_none_or(|t| now.saturating_duration_since(t) >= rec_ivl)
            } else if data_age <= MTU_ACTIVE_DATA_WINDOW {
                let interval = if cand.mtu.verified && cand.mtu.probe_failures == 0 {
                    MTU_PROBE_VERIFIED_INTERVAL
                } else {
                    MTU_PROBE_SUSPECT_INTERVAL
                };
                cand.mtu
                    .last_probe_at
                    .is_none_or(|t| now.saturating_duration_since(t) >= interval)
            } else {
                false
            };
            if due {
                if cand.mtu.blackhole && !cand.mtu.has_fresh_recovery_progress(now) {
                    queued_unconfirmed_recovery = true;
                }
                out.push(best);
            }
        }

        // Background recovery for at most 1 demoted `mtu_blackhole` candidate per peer every
        // `30s..=300s` (with a `2s` confirming follow-up after 1 fresh passing recovery Pong) so a
        // healed primary candidate can reclaim `best` without oscillating.
        let peer_recovery_ready = !queued_unconfirmed_recovery
            && self
                .last_mtu_recovery_probe_at
                .is_none_or(|t| now.saturating_duration_since(t) >= MTU_RECOVERY_PROBE_INTERVAL);
        if let Some((&rec_addr, _)) = self
            .candidates
            .iter()
            .filter(|&(&addr, cand)| {
                if Some(addr) == trusted_best
                    || !cand.mtu.blackhole
                    || has_live_mtu_inflight(addr, cand)
                {
                    return false;
                }
                let fresh_progress = cand.mtu.has_fresh_recovery_progress(now);
                if !fresh_progress && !peer_recovery_ready {
                    return false;
                }
                let rec_ivl = cand.mtu.recovery_interval(now);
                cand.mtu
                    .last_probe_at
                    .is_none_or(|t| now.saturating_duration_since(t) >= rec_ivl)
            })
            .min_by_key(|&(&addr, cand)| {
                (
                    !cand.mtu.has_fresh_recovery_progress(now),
                    cand.mtu.last_probe_at,
                    addr,
                )
            })
        {
            out.push(rec_addr);
        }

        out
    }

    /// Whether a due `1200 B` padded MTU probe to `addr` requires a companion `124 B` small Disco
    /// `Ping` on the same tick (needed for differential timeout proof on non-blackholed paths, not
    /// needed for background recovery probes on already-`mtu_blackhole` candidates).
    #[inline]
    pub fn needs_companion_small_ping(&self, addr: SocketAddr, _now: Instant) -> bool {
        self.candidates
            .get(&addr)
            .is_some_and(|cand| !cand.mtu.blackhole)
    }

    /// Record a padded `1200 B` MTU probe dispatched to `to` at `sent`.
    pub fn note_mtu_probe_sent(&mut self, tx_id: TxId, to: SocketAddr, sent: Instant) {
        self.prune_expired_pings(sent);
        if !self.candidates.contains_key(&to)
            || self
                .in_flight
                .values()
                .any(|i| i.is_mtu_probe && i.to == to)
        {
            return;
        }
        let mut prev_mtu_probe_at = None;
        let mut prev_peer_recovery_at = None;
        if let Some(cand) = self.candidates.get_mut(&to) {
            prev_mtu_probe_at = cand.mtu.last_probe_at;
            if prev_mtu_probe_at
                .is_some_and(|prev| sent.saturating_duration_since(prev) > REMEMBERED_QUALITY_MAX_AGE)
            {
                cand.mtu.probe_failures = 0;
            }
            if cand.mtu.recovery_successes > 0 && !cand.mtu.has_fresh_recovery_progress(sent) {
                cand.mtu.recovery_successes = 0;
                cand.mtu.last_recovery_pong_at = None;
            }
            cand.mtu.last_probe_at = Some(sent);
            if cand.mtu.blackhole && cand.mtu.recovery_successes == 0 {
                prev_peer_recovery_at = Some(self.last_mtu_recovery_probe_at);
                self.last_mtu_recovery_probe_at = Some(sent);
            }
        }
        self.in_flight.insert(
            tx_id,
            InFlight {
                to,
                sent,
                track_loss: false,
                is_mtu_probe: true,
                prev_last_ping: None,
                prev_mtu_probe_at,
                prev_peer_recovery_at,
            },
        );
    }

    /// Remove a previously recorded in-flight probe when socket emission was suppressed or failed
    /// locally before transmission.
    ///
    /// Rolls back `PeerPaths::last_mtu_recovery_probe_at` only if this exact probe updated it
    /// (`prev_peer_recovery_at == Some(_)`). When `keep_cand_cooldown_on_err` is `true` (local
    /// seal/send failure rather than `only_tcp_443` `Ok(false)` or on-demand `ping_now`), keeps
    /// `cand.last_ping` / `cand.mtu.last_probe_at` stamped and resets any partial
    /// `mtu_recovery_successes` on `mtu_blackhole` candidates so persistent local `ENETUNREACH`
    /// errors neither retry every `2s` nor starve sibling recovery candidates.
    pub fn cancel_inflight_ping(&mut self, tx_id: &TxId, keep_cand_cooldown_on_err: bool) {
        let Some(inflight) = self.in_flight.remove(tx_id) else {
            return;
        };
        if self.pending_fast_probe_txid == Some(*tx_id) {
            self.pending_fast_probe_txid = None;
        }
        if inflight.is_mtu_probe {
            if let Some(cand) = self.candidates.get_mut(&inflight.to) {
                if keep_cand_cooldown_on_err {
                    if cand.mtu.blackhole {
                        cand.mtu.recovery_successes = 0;
                        cand.mtu.last_recovery_pong_at = None;
                    }
                } else if cand.mtu.last_probe_at == Some(inflight.sent) {
                    cand.mtu.last_probe_at = inflight.prev_mtu_probe_at;
                }
            }
            if let Some(prev_peer_rec) = inflight.prev_peer_recovery_at
                && self.last_mtu_recovery_probe_at == Some(inflight.sent)
            {
                self.last_mtu_recovery_probe_at = prev_peer_rec;
            }
        } else if !keep_cand_cooldown_on_err
            && !self
                .in_flight
                .values()
                .any(|i| !i.is_mtu_probe && i.to == inflight.to && i.sent >= inflight.sent)
            && let Some(cand) = self.candidates.get_mut(&inflight.to)
            && cand.last_ping == Some(inflight.sent)
            && cand.last_pong_at.is_none_or(|p| p < inflight.sent)
        {
            cand.last_ping = inflight.prev_last_ping;
        }
    }

    /// Whether the currently trusted `best` direct path has a confirmed large-packet/MTU blackhole.
    pub fn is_best_mtu_blackholed(&self, now: Instant) -> bool {
        self.best_addr(now)
            .and_then(|best| self.candidates.get(&best))
            .is_some_and(|c| c.mtu.blackhole)
    }

    /// Whether the most recently stored `best` direct candidate (within `REMEMBERED_QUALITY_MAX_AGE`),
    /// or every remaining fresh measured candidate when `best` is absent/stale, has a confirmed
    /// large-packet/MTU blackhole.
    pub fn remembered_direct_mtu_blackholed(&self, now: Instant) -> bool {
        let fresh = |c: &Candidate| {
            c.quality_at
                .is_some_and(|at| now.saturating_duration_since(at) <= REMEMBERED_QUALITY_MAX_AGE)
                && c.quality.ewma_rtt().is_some()
        };
        if let Some(best) = self.best
            && let Some(cand) = self.candidates.get(&best)
            && fresh(cand)
        {
            return cand.mtu.blackhole;
        }
        let mut any_fresh_bh = false;
        for c in self.candidates.values().filter(|c| fresh(c)) {
            if !c.mtu.blackhole {
                return false;
            }
            any_fresh_bh = true;
        }
        any_fresh_bh
    }

    /// Consume any pending `mtu_blackhole` edge transition (`false <-> true`) for notifications.
    pub fn take_mtu_state_changed(&mut self) -> bool {
        core::mem::take(&mut self.mtu_state_changed)
    }

    /// Phase 2 of [`Self::prune_expired_pings`]: evaluate expired padded `1200 B` MTU probes
    /// against small-probe quality updated in Phase 1.
    pub(super) fn prune_expired_mtu_probes(&mut self, now: Instant) {
        let candidates = &mut self.candidates;
        let mtu_state_changed = &mut self.mtu_state_changed;
        self.in_flight.retain(|_, inflight| {
            if !inflight.is_mtu_probe {
                return true;
            }
            let timeout = candidates
                .get(&inflight.to)
                .map_or(MTU_PROBE_MIN_TIMEOUT, Self::candidate_mtu_probe_timeout);
            let alive = now.saturating_duration_since(inflight.sent) < timeout;
            if !alive
                && let Some(cand) = candidates.get_mut(&inflight.to)
                && cand.evaluate_expired_mtu_probe(inflight.sent, now)
            {
                *mtu_state_changed = true;
            }
            alive
        });
    }
}
