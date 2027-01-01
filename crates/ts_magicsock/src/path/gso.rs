//! Per-candidate adaptive `UDP_SEGMENT` (GSO) payload capping, micro-burst pacing, and
//! closed-loop peer-RX-progress blackhole fallback.

use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

/// Healthy-path `UDP_SEGMENT` aggregate payload cap (`64_000 B`).
pub(crate) const GSO_HEALTHY_PAYLOAD_CAP: usize = 64_000;
/// Degraded-path `UDP_SEGMENT` aggregate payload cap (`12_288 B`).
pub(crate) const GSO_DEGRADED_PAYLOAD_CAP: usize = 12_288;
/// Minimum accumulated token balance required before emitting a degraded-mode GSO burst (`2_560 B`).
pub(crate) const GSO_DEGRADED_MIN_BURST: usize = 2_560;
/// Shallow micro-burst token bucket ceiling on degraded paths (`24_576 B`, 2 × degraded cap).
const GSO_DEGRADED_MAX_BURST: usize = 24_576;
/// Token refill rate on degraded paths (`1_228_800 B/s` = `12_288 B` per `10 ms`).
const GSO_DEGRADED_REFILL_BYTES_PER_SEC: u128 = 1_228_800;
/// Minimum cumulative GSO TX bytes without peer RX progress before blackhole fallback may latch.
pub(crate) const GSO_BLACKHOLE_MIN_BYTES: u64 = 32_768;
/// Minimum elapsed window with zero peer RX progress before blackhole fallback may latch.
pub(crate) const GSO_BLACKHOLE_WINDOW: Duration = Duration::from_secs(2);
/// Initial blackhole recovery backoff (`60s`).
const GSO_BLACKHOLE_INITIAL_BACKOFF: Duration = Duration::from_secs(60);
/// Maximum blackhole recovery backoff (`300s`).
const GSO_BLACKHOLE_MAX_BACKOFF: Duration = Duration::from_secs(300);
/// Maximum age of a succeeding non-GSO probe used as evidence that only GSO is blackholed.
const GSO_NON_GSO_PROBE_FRESH_WINDOW: Duration = Duration::from_secs(10);

static GSO_ADAPTIVE_CLAMPS_TOTAL: AtomicU64 = AtomicU64::new(0);
static GSO_BLACKHOLE_FALLBACKS_TOTAL: AtomicU64 = AtomicU64::new(0);

/// Total number of adaptive GSO payload clamps applied on degraded candidate paths.
pub fn gso_adaptive_clamps_total() -> u64 {
    GSO_ADAPTIVE_CLAMPS_TOTAL.load(Ordering::Relaxed)
}

/// Total number of closed-loop GSO blackhole fallback latches across all candidate paths.
pub fn gso_blackhole_fallbacks_total() -> u64 {
    GSO_BLACKHOLE_FALLBACKS_TOTAL.load(Ordering::Relaxed)
}

/// Per-candidate adaptive GSO payload cap, micro-burst pacer, and blackhole detector state.
#[derive(Debug, Clone, Copy)]
pub(crate) struct GsoAdaptiveState {
    /// Available bytes in the degraded-mode shallow micro-burst token bucket.
    tokens: usize,
    /// Last timestamp when `tokens` was refilled or reset.
    last_refill_at: Option<Instant>,
    /// Start of the current unanswered GSO TX window.
    window_start: Option<Instant>,
    /// Cumulative GSO TX bytes sent since `window_start` without peer RX progress.
    gso_tx_bytes_since_rx: u64,
    /// Most recent timestamp of confirmed peer RX progress.
    last_rx_at: Option<Instant>,
    /// Most recent timestamp of a succeeding non-GSO probe (e.g. solicited Disco pong).
    last_non_gso_probe_ok_at: Option<Instant>,
    /// If `Some(until)` and `now < until`, GSO is blackhole-disabled until `until`.
    blackhole_until: Option<Instant>,
    /// Current recovery backoff duration (`60s` initial, doubling up to `300s` on repeat).
    backoff: Duration,
    /// True after a blackhole backoff expires until RX progress confirms healthy GSO again.
    recovered_probing: bool,
}

impl Default for GsoAdaptiveState {
    fn default() -> Self {
        Self {
            tokens: GSO_DEGRADED_MAX_BURST,
            last_refill_at: None,
            window_start: None,
            gso_tx_bytes_since_rx: 0,
            last_rx_at: None,
            last_non_gso_probe_ok_at: None,
            blackhole_until: None,
            backoff: Duration::ZERO,
            recovered_probing: false,
        }
    }
}

impl GsoAdaptiveState {
    /// Reset all adaptive and blackhole state (e.g. on path/NAT invalidation).
    pub(crate) fn reset(&mut self) {
        *self = Self::default();
    }

    /// Read-only check whether GSO is currently latched disabled by the blackhole detector.
    pub(crate) fn is_disabled(&self, now: Instant) -> bool {
        self.blackhole_until.is_some_and(|until| now < until)
    }

    /// Compute the effective `UDP_SEGMENT` aggregate payload cap for this candidate at `now`.
    ///
    /// Returns `0` when GSO is blackhole-disabled or when the degraded-mode micro-burst token
    /// bucket is exhausted; returns `GSO_HEALTHY_PAYLOAD_CAP` (`64_000`) on healthy paths and up
    /// to `GSO_DEGRADED_PAYLOAD_CAP` (`12_288`) on degraded paths.
    pub(crate) fn effective_payload_cap(&mut self, degraded: bool, now: Instant) -> usize {
        if self.check_blackhole(now) {
            return 0;
        }
        if !degraded {
            self.tokens = GSO_DEGRADED_MAX_BURST;
            self.last_refill_at = Some(now);
            return GSO_HEALTHY_PAYLOAD_CAP;
        }

        match self.last_refill_at {
            Some(prev) => {
                let elapsed_us = now.saturating_duration_since(prev).as_micros();
                if elapsed_us > 0 {
                    let added = (elapsed_us.saturating_mul(GSO_DEGRADED_REFILL_BYTES_PER_SEC)
                        / 1_000_000)
                        .min(GSO_DEGRADED_MAX_BURST as u128) as usize;
                    if added > 0 {
                        self.tokens = self.tokens.saturating_add(added).min(GSO_DEGRADED_MAX_BURST);
                        self.last_refill_at = Some(now);
                    }
                }
            }
            None => {
                self.tokens = GSO_DEGRADED_MAX_BURST;
                self.last_refill_at = Some(now);
            }
        }

        if self.tokens < GSO_DEGRADED_MIN_BURST {
            return 0;
        }
        GSO_ADAPTIVE_CLAMPS_TOTAL.fetch_add(1, Ordering::Relaxed);
        let cap = self.tokens.min(GSO_DEGRADED_PAYLOAD_CAP);
        self.tokens -= cap;
        cap
    }

    /// Record `bytes` transmitted via `UDP_SEGMENT` (GSO) on this candidate at `now`.
    pub(crate) fn record_gso_tx(&mut self, bytes: usize, now: Instant) {
        if bytes == 0 || self.is_disabled(now) {
            return;
        }
        if self.window_start.is_none() {
            self.window_start = Some(now);
        }
        self.gso_tx_bytes_since_rx = self.gso_tx_bytes_since_rx.saturating_add(bytes as u64);
    }

    /// Record confirmed inbound peer data RX progress on this candidate at `now`.
    pub(crate) fn record_rx_progress(&mut self, now: Instant) {
        self.last_rx_at = Some(self.last_rx_at.map_or(now, |t| t.max(now)));
        if self.gso_tx_bytes_since_rx > 0 && !self.is_disabled(now) && self.recovered_probing {
            self.backoff = Duration::ZERO;
            self.recovered_probing = false;
        }
        self.window_start = None;
        self.gso_tx_bytes_since_rx = 0;
    }

    /// Record a succeeding small non-GSO probe (e.g. solicited Disco pong) on this candidate.
    pub(crate) fn record_non_gso_probe_ok(&mut self, now: Instant) {
        self.last_non_gso_probe_ok_at =
            Some(self.last_non_gso_probe_ok_at.map_or(now, |t| t.max(now)));
    }

    /// Evaluate the closed-loop GSO blackhole detector at `now`.
    ///
    /// Returns `true` while GSO is latched disabled. Auto-recovers once the backoff expires
    /// (`60s` initial, doubling up to `300s` on repeated blackholes without healthy RX progress).
    pub(crate) fn check_blackhole(&mut self, now: Instant) -> bool {
        if let Some(until) = self.blackhole_until {
            if now < until {
                return true;
            }
            self.blackhole_until = None;
            self.recovered_probing = true;
            self.window_start = None;
            self.gso_tx_bytes_since_rx = 0;
            return false;
        }

        let Some(start) = self.window_start else {
            return false;
        };
        if self.gso_tx_bytes_since_rx < GSO_BLACKHOLE_MIN_BYTES {
            return false;
        }
        if now.saturating_duration_since(start) < GSO_BLACKHOLE_WINDOW {
            return false;
        }
        if self.last_rx_at.is_some_and(|rx| rx >= start) {
            return false;
        }
        let non_gso_ok = self.last_non_gso_probe_ok_at.is_some_and(|probe_at| {
            probe_at >= start
                && now.saturating_duration_since(probe_at) <= GSO_NON_GSO_PROBE_FRESH_WINDOW
        });
        if !non_gso_ok {
            return false;
        }

        let next_backoff = if self.recovered_probing && !self.backoff.is_zero() {
            self.backoff
                .saturating_mul(2)
                .min(GSO_BLACKHOLE_MAX_BACKOFF)
        } else {
            GSO_BLACKHOLE_INITIAL_BACKOFF
        };
        self.backoff = next_backoff;
        self.blackhole_until = Some(now + next_backoff);
        self.window_start = None;
        self.gso_tx_bytes_since_rx = 0;
        self.recovered_probing = false;
        GSO_BLACKHOLE_FALLBACKS_TOTAL.fetch_add(1, Ordering::Relaxed);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn healthy_path_uses_64k_degraded_path_clamps_to_12k_with_burst_pacing() {
        let mut st = GsoAdaptiveState::default();
        let t0 = Instant::now();

        // Healthy path gets full 64 KiB cap.
        assert_eq!(st.effective_payload_cap(false, t0), GSO_HEALTHY_PAYLOAD_CAP);

        let before_clamps = gso_adaptive_clamps_total();

        // Degraded path clamps to 12_288 B with a 24_576 B shallow burst bucket.
        let c1 = st.effective_payload_cap(true, t0);
        assert_eq!(c1, GSO_DEGRADED_PAYLOAD_CAP);
        let c2 = st.effective_payload_cap(true, t0);
        assert_eq!(c2, GSO_DEGRADED_PAYLOAD_CAP);

        // Third immediate burst at the exact same instant exhausts the 24_576 B bucket -> paced to 0.
        let c3 = st.effective_payload_cap(true, t0);
        assert_eq!(c3, 0, "exhausted degraded token bucket must pace burst to 0");
        assert!(gso_adaptive_clamps_total() >= before_clamps + 2);

        // After refill time elapses, tokens replenish and allow 12_288 B again.
        let t1 = t0 + Duration::from_millis(20);
        let c4 = st.effective_payload_cap(true, t1);
        assert_eq!(c4, GSO_DEGRADED_PAYLOAD_CAP);

        // Returning to healthy restores 64_000 B immediately.
        assert_eq!(st.effective_payload_cap(false, t1), GSO_HEALTHY_PAYLOAD_CAP);
    }

    #[test]
    fn degraded_token_bucket_accumulates_under_high_rate_without_starving() {
        let mut st = GsoAdaptiveState::default();
        let t0 = Instant::now();

        // Drain the initial 24_576 B burst (2 × 12_288 B).
        assert_eq!(st.effective_payload_cap(true, t0), GSO_DEGRADED_PAYLOAD_CAP);
        assert_eq!(st.effective_payload_cap(true, t0), GSO_DEGRADED_PAYLOAD_CAP);
        assert_eq!(st.effective_payload_cap(true, t0), 0);

        // Call every 200 µs (~245 B refill per step, well below GSO_DEGRADED_MIN_BURST = 2_560 B).
        // Tokens must accumulate without deducting on zero-budget waits and emit usable bursts.
        let mut now = t0;
        let mut emitted_bursts = 0usize;
        for _ in 0..50 {
            now += Duration::from_micros(200);
            let cap = st.effective_payload_cap(true, now);
            if cap > 0 {
                assert!(
                    cap >= GSO_DEGRADED_MIN_BURST,
                    "emitted degraded burst {cap} must be >= GSO_DEGRADED_MIN_BURST"
                );
                emitted_bursts += 1;
            }
        }
        assert!(
            emitted_bursts >= 3,
            "10 ms of 200 µs-spaced degraded traffic must emit >= 3 usable GSO bursts, got {emitted_bursts}"
        );
    }

    #[test]
    fn gso_blackhole_latches_only_when_tx_exceeds_32k_over_2s_with_zero_rx_and_non_gso_ok() {
        let mut st = GsoAdaptiveState::default();
        let t0 = Instant::now();

        // Send 32_768 B over GSO with no RX progress, but NO non-GSO probe ok yet -> must NOT latch.
        st.record_gso_tx(16_384, t0);
        st.record_gso_tx(16_384, t0 + Duration::from_millis(500));
        assert!(!st.check_blackhole(t0 + Duration::from_secs(2)));

        // Once a non-GSO probe succeeds during the window, check_blackhole latches.
        let before_fallbacks = gso_blackhole_fallbacks_total();
        st.record_non_gso_probe_ok(t0 + Duration::from_secs(1));
        assert!(st.check_blackhole(t0 + Duration::from_secs(2)));
        assert!(gso_blackhole_fallbacks_total() > before_fallbacks);

        // While latched, effective_payload_cap returns 0 even on a healthy path.
        assert_eq!(
            st.effective_payload_cap(false, t0 + Duration::from_secs(3)),
            0
        );
    }

    #[test]
    fn gso_blackhole_does_not_false_trigger_on_small_tx_or_when_rx_progresses() {
        let mut st = GsoAdaptiveState::default();
        let t0 = Instant::now();

        // Small GSO TX (< 32_768 B) with non-GSO probe ok over >= 2s must NOT trigger.
        st.record_gso_tx(32_767, t0);
        st.record_non_gso_probe_ok(t0 + Duration::from_secs(1));
        assert!(!st.check_blackhole(t0 + Duration::from_secs(3)));

        // Large GSO TX (>= 32_768 B) with window < 2s must NOT trigger.
        let mut st_short = GsoAdaptiveState::default();
        st_short.record_gso_tx(40_000, t0);
        st_short.record_non_gso_probe_ok(t0 + Duration::from_millis(500));
        assert!(!st_short.check_blackhole(t0 + Duration::from_millis(1999)));

        // Large GSO TX where peer RX progresses must reset window and NOT trigger.
        let mut st_rx = GsoAdaptiveState::default();
        st_rx.record_gso_tx(40_000, t0);
        st_rx.record_non_gso_probe_ok(t0 + Duration::from_secs(1));
        st_rx.record_rx_progress(t0 + Duration::from_millis(1500));
        assert!(!st_rx.check_blackhole(t0 + Duration::from_secs(3)));
        assert_eq!(
            st_rx.effective_payload_cap(false, t0 + Duration::from_secs(3)),
            GSO_HEALTHY_PAYLOAD_CAP
        );
    }

    #[test]
    fn gso_blackhole_recovers_after_backoff_and_doubles_to_300s_on_repeat() {
        let mut st = GsoAdaptiveState::default();
        let t0 = Instant::now();

        // 1st blackhole -> 60s backoff.
        st.record_gso_tx(GSO_BLACKHOLE_MIN_BYTES as usize, t0);
        st.record_non_gso_probe_ok(t0 + Duration::from_secs(1));
        let t_latch1 = t0 + Duration::from_secs(2);
        assert!(st.check_blackhole(t_latch1));
        assert!(st.check_blackhole(t_latch1 + Duration::from_secs(59)));
        assert!(!st.check_blackhole(t_latch1 + Duration::from_secs(60)));
        assert_eq!(
            st.effective_payload_cap(false, t_latch1 + Duration::from_secs(60)),
            GSO_HEALTHY_PAYLOAD_CAP
        );

        // 2nd blackhole on repeat -> doubles to 120s.
        let t_r2 = t_latch1 + Duration::from_secs(60);
        st.record_gso_tx(GSO_BLACKHOLE_MIN_BYTES as usize, t_r2);
        st.record_non_gso_probe_ok(t_r2 + Duration::from_secs(1));
        let t_latch2 = t_r2 + Duration::from_secs(2);
        assert!(st.check_blackhole(t_latch2));
        assert!(st.check_blackhole(t_latch2 + Duration::from_secs(119)));
        assert!(!st.check_blackhole(t_latch2 + Duration::from_secs(120)));

        // 3rd blackhole on repeat -> doubles to 240s.
        let t_r3 = t_latch2 + Duration::from_secs(120);
        st.record_gso_tx(GSO_BLACKHOLE_MIN_BYTES as usize, t_r3);
        st.record_non_gso_probe_ok(t_r3 + Duration::from_secs(1));
        let t_latch3 = t_r3 + Duration::from_secs(2);
        assert!(st.check_blackhole(t_latch3));
        assert!(st.check_blackhole(t_latch3 + Duration::from_secs(239)));
        assert!(!st.check_blackhole(t_latch3 + Duration::from_secs(240)));

        // 4th blackhole on repeat -> caps at 300s.
        let t_r4 = t_latch3 + Duration::from_secs(240);
        st.record_gso_tx(GSO_BLACKHOLE_MIN_BYTES as usize, t_r4);
        st.record_non_gso_probe_ok(t_r4 + Duration::from_secs(1));
        let t_latch4 = t_r4 + Duration::from_secs(2);
        assert!(st.check_blackhole(t_latch4));
        assert!(st.check_blackhole(t_latch4 + Duration::from_secs(299)));
        assert!(!st.check_blackhole(t_latch4 + Duration::from_secs(300)));

        // Healthy GSO TX + RX progress after recovery resets backoff back to 60s.
        let t_ok = t_latch4 + Duration::from_secs(300);
        st.record_gso_tx(4096, t_ok);
        st.record_rx_progress(t_ok + Duration::from_millis(50));
        let t_r5 = t_ok + Duration::from_secs(1);
        st.record_gso_tx(GSO_BLACKHOLE_MIN_BYTES as usize, t_r5);
        st.record_non_gso_probe_ok(t_r5 + Duration::from_secs(1));
        let t_latch5 = t_r5 + Duration::from_secs(2);
        assert!(st.check_blackhole(t_latch5));
        assert!(st.check_blackhole(t_latch5 + Duration::from_secs(59)));
        assert!(!st.check_blackhole(t_latch5 + Duration::from_secs(60)));
    }
}
