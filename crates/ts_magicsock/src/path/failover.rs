//! RTT-adaptive rapid blackhole detection, small-probe timeout calculation, and bounded degraded
//! quality verification for [`PeerPaths`].

use core::net::SocketAddr;
use std::time::{Duration, Instant};

use super::{
    Candidate, PING_TIMEOUT, PeerPaths, REMEMBERED_QUALITY_MAX_AGE, SESSION_ACTIVE_TIMEOUT,
};
use crate::quality::ProbeQuality;

/// Lower/upper bounds (`150ms..=800ms`) on `4 * ewma_rtt` of outbound silence without any inbound
/// direct UDP packet before emitting the first rapid blackhole probe (`150ms` stays well above
/// Linux `40ms` delayed-ACK timers while scaling automatically up to `800ms` on high-RTT links).
const FAST_FAILOVER_SUSPECT_MIN: Duration = Duration::from_millis(150);
const FAST_FAILOVER_SUSPECT_MAX: Duration = Duration::from_millis(800);

/// Lower/upper bounds (`120ms..=500ms`) on `3 * ewma_rtt` spacing between rapid blackhole probes,
/// giving both LAN/regional links (`>= 6x..120x` RTT) and high-RTT links (`3x` RTT) full
/// round-trip headroom without false loss attribution.
const FAST_FAILOVER_PROBE_MIN: Duration = Duration::from_millis(120);
const FAST_FAILOVER_PROBE_MAX: Duration = Duration::from_millis(500);

/// Consecutive unanswered rapid blackhole probes (`3`) required to expire `trust_until` early
/// instead of waiting out the full `6.5s` `TRUST_DURATION`.
const FAST_FAILOVER_MAX_UNANSWERED: u8 = 3;

/// Floor (`600 ms`) for RTT-adaptive non-MTU small-probe timeouts (`4 * rtt + 200 ms`), leaving
/// generous headroom above regional jitter while catching losses far sooner than `PING_TIMEOUT`.
const SMALL_PROBE_MIN_TIMEOUT: Duration = Duration::from_millis(600);

/// Maximum rapid quality-verification probes sent per active degraded direct episode while
/// `sample_count < DEGRADED_VERIFY_TARGET_SAMPLES`.
pub(super) const DEGRADED_VERIFY_MAX_PROBES: u8 = 3;

/// Probe sample count (`4`) sufficient to distinguish a lossy degraded direct link (`>= 25%` with
/// 1 loss) from a healthy `0%`-loss high-RTT link (e.g. `244 ms` trans-hemisphere direct).
const DEGRADED_VERIFY_TARGET_SAMPLES: u8 = 4;

/// Bounds (`250ms..=600ms`) on `2 * rtt` spacing between bounded degraded verification probes.
const DEGRADED_VERIFY_MIN_SPACING: Duration = Duration::from_millis(250);
const DEGRADED_VERIFY_MAX_SPACING: Duration = Duration::from_millis(600);

/// Window (`15s`) after recent outbound data or idle-to-active wakeup during which bounded degraded
/// verification probes are permitted.
const DEGRADED_VERIFY_ACTIVITY_WINDOW: Duration = Duration::from_secs(15);

/// Next step computed by [`PeerPaths::step_fast_failover`] for an active peer with unanswered
/// outbound direct-UDP traffic.
#[derive(Debug, PartialEq, Eq)]
pub enum FastFailoverAction {
    /// Peer is idle, receiving healthy inbound traffic, under `silent-disco`, or has no trusted
    /// direct path to monitor.
    Idle,
    /// Re-check after this non-zero duration.
    Wait(Duration),
    /// Emit a rapid blackhole probe to `best` now and re-check after `next_wait`.
    Probe {
        best: SocketAddr,
        next_wait: Duration,
        became_degraded: bool,
    },
    /// Three rapid probes went unanswered: `trust_until` was cleared immediately and any eligible
    /// alternate candidates are returned for immediate discovery probing.
    ExpiredBest { discovery_addrs: Vec<SocketAddr> },
}

impl PeerPaths {
    /// RTT-adaptive timeout for a non-MTU small disco probe.
    ///
    /// Returns the full [`PING_TIMEOUT`] (`5,000 ms`) whenever the candidate has no measured RTT
    /// yet so cold hole-punch round trips and high-RTT links are never prematurely scored as lost;
    /// once measured, scales as `(4 * rtt + 200 ms).clamp(600 ms, PING_TIMEOUT)`.
    pub(super) fn candidate_small_probe_timeout(cand: &Candidate) -> Duration {
        let Some(rtt) = cand.quality.ewma_rtt().or(cand.latency) else {
            return PING_TIMEOUT;
        };
        rtt.saturating_mul(4)
            .saturating_add(Duration::from_millis(200))
            .clamp(SMALL_PROBE_MIN_TIMEOUT, PING_TIMEOUT)
    }

    pub(super) fn small_probe_timeout_at(cand: Option<&Candidate>, now: Instant) -> Duration {
        cand.filter(|c| {
            c.quality.ewma_rtt().is_some()
                && c.consecutive_small_probe_losses < 2
                && c.last_pong_at
                    .is_some_and(|at| now.saturating_duration_since(at) <= REMEMBERED_QUALITY_MAX_AGE)
        })
        .map_or(PING_TIMEOUT, Self::candidate_small_probe_timeout)
    }

    /// Earliest remaining duration until any tracked non-MTU `in_flight` probe reaches its
    /// `candidate_small_probe_timeout`, allowing the pinger
    /// task to attribute losses promptly without waiting for a `2s` tick + `5s` timeout.
    pub fn next_small_probe_expiry(&self, now: Instant) -> Option<Duration> {
        self.in_flight
            .values()
            .filter(|i| !i.is_mtu_probe && i.track_loss)
            .map(|i| {
                let timeout = Self::small_probe_timeout_at(self.candidates.get(&i.to), now);
                timeout.saturating_sub(now.saturating_duration_since(i.sent))
            })
            .min()
    }

    #[inline]
    pub(crate) fn has_tracked_small_inflight(&self) -> bool {
        self.in_flight
            .values()
            .any(|i| !i.is_mtu_probe && i.track_loss)
    }

    /// Whether this peer currently has a tracked non-MTU small probe in flight on a trusted
    /// `best` path or an active bounded degraded quality-verification episode requiring prompt
    /// RTT-adaptive timer wakeups.
    #[inline]
    pub(crate) fn has_probe_maintenance(&self, now: Instant, allow_degraded_verify: bool) -> bool {
        (self.best_addr(now).is_some() && self.has_tracked_small_inflight())
            || (allow_degraded_verify && self.has_degraded_verify_work(now))
    }

    #[inline]
    pub(super) fn clear_degraded_verify_state(&mut self) {
        self.degraded_verify_probes_sent = 0;
        self.last_degraded_verify_at = None;
        self.degraded_verify_addr = None;
    }

    #[inline]
    fn has_recent_verify_activity(&self, now: Instant) -> bool {
        self.last_data_tx_at
            .is_some_and(|t| now.saturating_duration_since(t) <= DEGRADED_VERIFY_ACTIVITY_WINDOW)
            || self
                .active_duration(now)
                .is_some_and(|d| d <= DEGRADED_VERIFY_ACTIVITY_WINDOW)
    }

    /// Whether a bounded degraded quality-verification probe burst is currently pending (or still
    /// waiting for spacing) on the trusted `best` direct candidate.
    pub(crate) fn has_degraded_verify_work(&self, now: Instant) -> bool {
        if self.heartbeat_disabled || !self.has_recent_verify_activity(now) {
            return false;
        }
        let Some(best) = self.best_addr(now) else {
            return false;
        };
        let Some(cand) = self.candidates.get(&best) else {
            return false;
        };
        if cand.quality.ewma_rtt().is_none()
            || cand
                .last_pong_at
                .is_none_or(|at| now.saturating_duration_since(at) > REMEMBERED_QUALITY_MAX_AGE)
            || !cand.quality.is_degraded()
            || cand.quality.sample_count() >= DEGRADED_VERIFY_TARGET_SAMPLES
        {
            return false;
        }
        let in_flight_verify = self
            .in_flight
            .values()
            .filter(|i| !i.is_mtu_probe && i.track_loss && i.to == best)
            .count();
        if usize::from(cand.quality.sample_count()).saturating_add(in_flight_verify)
            >= usize::from(DEGRADED_VERIFY_TARGET_SAMPLES)
        {
            return false;
        }
        self.degraded_verify_addr != Some(best)
            || self.degraded_verify_probes_sent < DEGRADED_VERIFY_MAX_PROBES
    }

    /// Remaining wait before the next bounded degraded quality-verification probe is due, if an
    /// active episode still has probes remaining.
    pub(crate) fn next_degraded_verify_wait(&self, now: Instant) -> Option<Duration> {
        if !self.has_degraded_verify_work(now) {
            return None;
        }
        let best = self.best_addr(now)?;
        let cand = self.candidates.get(&best)?;
        let rtt = cand.quality.ewma_rtt()?;
        let spacing = rtt
            .saturating_mul(2)
            .clamp(DEGRADED_VERIFY_MIN_SPACING, DEGRADED_VERIFY_MAX_SPACING);
        let base = if self.degraded_verify_addr != Some(best)
            || self.degraded_verify_probes_sent == 0
        {
            match (cand.last_ping, cand.last_pong_at) {
                (Some(lp), Some(lpa)) if lp > lpa => Some(lp),
                _ => None,
            }
        } else {
            match (self.last_degraded_verify_at, cand.last_ping) {
                (Some(lv), Some(lp)) => Some(lv.max(lp)),
                (a, b) => a.or(b),
            }
        };
        let Some(base) = base else {
            return Some(Duration::from_millis(1));
        };
        Some(
            spacing
                .saturating_sub(now.saturating_duration_since(base))
                .max(Duration::from_millis(1)),
        )
    }

    /// Bounded rapid quality-verification schedule for an active degraded direct `best` path.
    ///
    /// Emits at most `DEGRADED_VERIFY_MAX_PROBES` (`3`) probes per active degraded episode,
    /// spaced by `clamp(2 * rtt, 250 ms, 600 ms)`, strictly when `!self.heartbeat_disabled`,
    /// `best_addr(now)` is `Some(best)` with fresh `cand.quality.is_degraded()` and
    /// `sample_count() < 4` (and `sample_count() + in_flight_verify < 4`), and recent outbound
    /// data/wakeup activity exists (`<= 15s`).
    /// Returns `Some((best, spacing))` when a verify probe should be emitted immediately.
    pub fn degraded_verify_ping_due(&mut self, now: Instant) -> Option<(SocketAddr, Duration)> {
        if self.heartbeat_disabled {
            self.clear_degraded_verify_state();
            return None;
        }
        let Some(best) = self.best_addr(now) else {
            self.clear_degraded_verify_state();
            return None;
        };
        let Some((quality_fresh, is_degraded, sample_count, rtt, last_ping, last_pong_at)) =
            self.candidates.get(&best).map(|c| {
                (
                    c.quality.ewma_rtt().is_some()
                        && c.last_pong_at.is_some_and(|at| {
                            now.saturating_duration_since(at) <= REMEMBERED_QUALITY_MAX_AGE
                        }),
                    c.quality.is_degraded(),
                    c.quality.sample_count(),
                    c.quality.ewma_rtt(),
                    c.last_ping,
                    c.last_pong_at,
                )
            })
        else {
            self.clear_degraded_verify_state();
            return None;
        };
        if !quality_fresh || !is_degraded {
            self.clear_degraded_verify_state();
            return None;
        }
        if self.degraded_verify_addr != Some(best) {
            self.clear_degraded_verify_state();
            self.degraded_verify_addr = Some(best);
        }
        let in_flight_verify = self
            .in_flight
            .values()
            .filter(|i| !i.is_mtu_probe && i.track_loss && i.to == best)
            .count();
        if sample_count >= DEGRADED_VERIFY_TARGET_SAMPLES
            || usize::from(sample_count).saturating_add(in_flight_verify)
                >= usize::from(DEGRADED_VERIFY_TARGET_SAMPLES)
            || self.degraded_verify_probes_sent >= DEGRADED_VERIFY_MAX_PROBES
            || !self.has_recent_verify_activity(now)
        {
            return None;
        }
        let rtt = rtt?;
        let spacing = rtt
            .saturating_mul(2)
            .clamp(DEGRADED_VERIFY_MIN_SPACING, DEGRADED_VERIFY_MAX_SPACING);
        let base = match (self.degraded_verify_probes_sent, last_ping, last_pong_at) {
            (0, Some(lp), Some(lpa)) if lp > lpa => Some(lp),
            (0, _, _) => None,
            (_, Some(lp), _) => Some(match self.last_degraded_verify_at {
                Some(lv) => lv.max(lp),
                None => lp,
            }),
            (_, None, _) => self.last_degraded_verify_at,
        };
        if let Some(base) = base
            && now.saturating_duration_since(base) < spacing
        {
            return None;
        }
        self.degraded_verify_probes_sent = self.degraded_verify_probes_sent.saturating_add(1);
        self.last_degraded_verify_at = Some(now);
        Some((best, spacing))
    }

    /// Advance the RTT-adaptive rapid blackhole probe state machine as of `now`.
    pub fn step_fast_failover(&mut self, now: Instant) -> FastFailoverAction {
        let Some(tx_since) = self.unanswered_direct_tx_since else {
            return FastFailoverAction::Idle;
        };
        if self.heartbeat_disabled
            || now.saturating_duration_since(tx_since) > SESSION_ACTIVE_TIMEOUT
        {
            self.clear_fast_failover_state();
            return FastFailoverAction::Idle;
        }
        let Some(best) = self.best_addr(now) else {
            self.clear_fast_failover_state();
            return FastFailoverAction::Idle;
        };
        if self.last_direct_rx_at.is_some_and(|rx| rx >= tx_since) {
            self.clear_fast_failover_state();
            return FastFailoverAction::Idle;
        }

        let rtt = self
            .best_quality(now)
            .and_then(|q| q.ewma_rtt())
            .or_else(|| self.candidates.get(&best).and_then(|c| c.latency))
            .unwrap_or(Duration::from_millis(25));
        let min_rtt_window = rtt
            .min(PING_TIMEOUT)
            .saturating_add(Duration::from_millis(100));
        let suspect_silence = rtt
            .saturating_mul(4)
            .clamp(FAST_FAILOVER_SUSPECT_MIN, FAST_FAILOVER_SUSPECT_MAX)
            .max(min_rtt_window);
        let probe_spacing = rtt
            .saturating_mul(3)
            .clamp(FAST_FAILOVER_PROBE_MIN, FAST_FAILOVER_PROBE_MAX)
            .max(min_rtt_window);

        if self.fast_probes_sent == 0 {
            let elapsed = now.saturating_duration_since(tx_since);
            if elapsed < suspect_silence {
                return FastFailoverAction::Wait(
                    (suspect_silence - elapsed).max(Duration::from_millis(1)),
                );
            }
            self.fast_probes_sent = 1;
            self.last_fast_probe_at = Some(now);
            return FastFailoverAction::Probe {
                best,
                next_wait: probe_spacing,
                became_degraded: false,
            };
        }

        let last_probe = self.last_fast_probe_at.unwrap_or(tx_since);
        let since_probe = now.saturating_duration_since(last_probe);
        if since_probe < probe_spacing {
            return FastFailoverAction::Wait(
                (probe_spacing - since_probe).max(Duration::from_millis(1)),
            );
        }

        // Previous rapid probe went unanswered across a full RTT-scaled window (`>= 3 * ewma_rtt`,
        // `>= 200ms`): attribute its loss immediately and disarm `track_loss` on the retained
        // `in_flight` entry so a 5s prune never double-counts it while a very late pong can still
        // match and recover.
        let was_degraded = self
            .candidates
            .get(&best)
            .is_some_and(|c| c.quality.sample_count() > 0 && c.quality.is_degraded());
        if let Some(prev_tx) = self.pending_fast_probe_txid.take()
            && let Some(inflight) = self.in_flight.get_mut(&prev_tx)
            && inflight.track_loss
        {
            inflight.track_loss = false;
            if let Some(cand) = self.candidates.get_mut(&inflight.to) {
                let quality_at_stale = cand
                    .quality_at
                    .is_none_or(|at| now.saturating_duration_since(at) > REMEMBERED_QUALITY_MAX_AGE);
                let pong_stale = cand
                    .last_pong_at
                    .is_none_or(|at| now.saturating_duration_since(at) > REMEMBERED_QUALITY_MAX_AGE);
                if quality_at_stale || (pong_stale && cand.quality.ewma_rtt().is_some()) {
                    cand.quality = ProbeQuality::default();
                }
                cand.quality_at = Some(now);
                cand.quality.record_loss();
                cand.consecutive_small_probe_losses =
                    cand.consecutive_small_probe_losses.saturating_add(1);
            }
        }
        let now_degraded = self
            .candidates
            .get(&best)
            .is_some_and(|c| c.quality.sample_count() > 0 && c.quality.is_degraded());
        let became_degraded = !was_degraded && now_degraded;

        if self.fast_probes_sent >= FAST_FAILOVER_MAX_UNANSWERED {
            self.trust_until = None;
            self.was_trusted_on_last_tick = false;
            self.clear_fast_failover_state();
            for (&addr, cand) in &mut self.candidates {
                if addr != best {
                    cand.last_ping = None;
                }
            }
            let discovery_addrs = self.candidates_to_ping(now);
            return FastFailoverAction::ExpiredBest { discovery_addrs };
        }

        self.fast_probes_sent = self.fast_probes_sent.saturating_add(1);
        self.last_fast_probe_at = Some(now);
        FastFailoverAction::Probe {
            best,
            next_wait: probe_spacing,
            became_degraded,
        }
    }
}
