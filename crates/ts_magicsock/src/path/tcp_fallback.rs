//! Deterministic `1.5–2.5s` all-UDP blackhole detection -> multi-endpoint TCP-TLS `:443` (DERP)
//! fast fallback, bounded UDP recovery probing (`15s -> 30s -> 60s` backoff), and DERP region
//! rotation on stall.

use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

/// Minimum RTT-scaled all-UDP blackhole silence window before entering TCP-TLS `:443` fallback.
pub(crate) const TCP443_FALLBACK_MIN: Duration = Duration::from_millis(1500);
/// Maximum RTT-scaled all-UDP blackhole silence window before entering TCP-TLS `:443` fallback.
pub(crate) const TCP443_FALLBACK_MAX: Duration = Duration::from_millis(2500);
/// Default fallback window when no RTT sample is available yet (`2.0s`, centered in `1.5–2.5s`).
const TCP443_FALLBACK_DEFAULT: Duration = Duration::from_millis(2000);

/// Initial bounded UDP recovery probe interval (`15s`) while in TCP-TLS `:443` fallback.
const RECOVERY_BACKOFF_INITIAL: Duration = Duration::from_secs(15);
/// Maximum bounded UDP recovery probe interval (`60s`; sequence `15s -> 30s -> 60s`).
const RECOVERY_BACKOFF_MAX: Duration = Duration::from_secs(60);

static TCP443_FAST_FALLBACKS_TOTAL: AtomicU64 = AtomicU64::new(0);

/// Total number of transitions into TCP-TLS `:443` (DERP) fast fallback across all peers.
pub fn tcp443_fast_fallbacks_total() -> u64 {
    TCP443_FAST_FALLBACKS_TOTAL.load(Ordering::Relaxed)
}

/// Action produced by [`Tcp443FallbackState::poll_fallback`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tcp443Action {
    /// Normal UDP operation (peer is idle, receiving UDP RX, or within grace window).
    UdpNormal,
    /// Transitioned into TCP-TLS `:443` (DERP) fast fallback on this poll.
    EnterFallback,
    /// Already in TCP-TLS `:443` (DERP) fast fallback.
    StayFallback,
}

/// Per-peer all-UDP blackhole fast-fallback and auto-UDP recovery state.
///
/// Invariants:
/// - An idle peer with zero outbound UDP TX (`unanswered_udp_tx_since == None`) NEVER triggers
///   fallback.
/// - Fallback latches only when outbound UDP data observes zero authenticated UDP RX across all
///   UDP legs for the RTT-scaled `1.5s..=2.5s` window (`TCP443_FALLBACK_MIN..=TCP443_FALLBACK_MAX`).
/// - Any authenticated direct or PeerRelay UDP RX immediately clears `Active` fallback and resets
///   recovery probe backoff to `15s`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Tcp443FallbackState {
    active: bool,
    unanswered_udp_tx_since: Option<Instant>,
    last_udp_rx_at: Option<Instant>,
    next_recovery_probe_at: Option<Instant>,
    recovery_backoff: Duration,
    active_derp_region: Option<u16>,
}

impl Default for Tcp443FallbackState {
    fn default() -> Self {
        Self {
            active: false,
            unanswered_udp_tx_since: None,
            last_udp_rx_at: None,
            next_recovery_probe_at: None,
            recovery_backoff: RECOVERY_BACKOFF_INITIAL,
            active_derp_region: None,
        }
    }
}

impl Tcp443FallbackState {
    #[inline]
    fn fallback_window(rtt: Option<Duration>) -> Duration {
        match rtt {
            Some(r) => TCP443_FALLBACK_MIN
                .saturating_add(r.saturating_mul(4))
                .clamp(TCP443_FALLBACK_MIN, TCP443_FALLBACK_MAX),
            None => TCP443_FALLBACK_DEFAULT,
        }
    }

    /// Record an active outbound UDP data send at `now`.
    ///
    /// Arms `unanswered_udp_tx_since` on the leading edge when not already in fallback.
    #[inline]
    pub(crate) fn record_udp_tx(&mut self, now: Instant) {
        if self.active {
            return;
        }
        if self.unanswered_udp_tx_since.is_none() {
            self.unanswered_udp_tx_since = Some(now);
        }
    }

    /// Record authenticated direct or PeerRelay UDP RX at `now`.
    ///
    /// Immediately clears active TCP-TLS `:443` fallback, disarms any unanswered TX timer, and
    /// resets bounded UDP recovery probe backoff back to `15s`.
    #[inline]
    pub(crate) fn record_udp_rx(&mut self, now: Instant) {
        self.last_udp_rx_at = Some(self.last_udp_rx_at.map_or(now, |prev| prev.max(now)));
        self.unanswered_udp_tx_since = None;
        self.active = false;
        self.next_recovery_probe_at = None;
        self.recovery_backoff = RECOVERY_BACKOFF_INITIAL;
        self.active_derp_region = None;
    }

    /// Whether this peer is currently latched in TCP-TLS `:443` (DERP) fast fallback.
    #[inline]
    pub(crate) fn is_active(&self) -> bool {
        self.active
    }

    /// Currently active rotated DERP region while latched in TCP-TLS `:443` fallback,
    /// or `None` when inactive or not yet rotated.
    #[inline]
    pub fn active_derp_region(&self) -> Option<u16> {
        self.active.then_some(self.active_derp_region).flatten()
    }

    /// Evaluate whether the unanswered outbound UDP TX window has elapsed into an all-UDP
    /// blackhole, transitioning into TCP-TLS `:443` fallback on the `Inactive -> Active` edge.
    pub(crate) fn poll_fallback(
        &mut self,
        now: Instant,
        rtt: Option<Duration>,
    ) -> Tcp443Action {
        if self.active {
            return Tcp443Action::StayFallback;
        }
        let Some(since) = self.unanswered_udp_tx_since else {
            return Tcp443Action::UdpNormal;
        };
        if self.last_udp_rx_at.is_some_and(|rx| rx > since) {
            self.unanswered_udp_tx_since = None;
            return Tcp443Action::UdpNormal;
        }
        let window = Self::fallback_window(rtt);
        if now.saturating_duration_since(since) >= window {
            self.active = true;
            self.recovery_backoff = RECOVERY_BACKOFF_INITIAL;
            self.next_recovery_probe_at = Some(now + RECOVERY_BACKOFF_INITIAL);
            TCP443_FAST_FALLBACKS_TOTAL.fetch_add(1, Ordering::Relaxed);
            Tcp443Action::EnterFallback
        } else {
            Tcp443Action::UdpNormal
        }
    }

    /// Check whether a bounded UDP recovery probe is due at `now` while in TCP-TLS `:443`
    /// fallback. When due, advances the probe schedule with `15s -> 30s -> 60s` backoff.
    pub(crate) fn next_recovery_probe_due(&mut self, now: Instant) -> bool {
        if !self.active {
            return false;
        }
        let Some(due) = self.next_recovery_probe_at else {
            return false;
        };
        if now < due {
            return false;
        }
        let next_backoff = self
            .recovery_backoff
            .saturating_mul(2)
            .min(RECOVERY_BACKOFF_MAX);
        self.recovery_backoff = next_backoff;
        self.next_recovery_probe_at = Some(now + next_backoff);
        true
    }

    /// Rotate to the next available DERP region when the current TCP-TLS `:443` stream stalls.
    ///
    /// Cycles deterministically across `available`, returning `None` only when `available` is
    /// empty.
    pub(crate) fn rotate_derp_region(&mut self, available: &[u16]) -> Option<u16> {
        if available.is_empty() {
            return None;
        }
        let next = match self
            .active_derp_region
            .and_then(|cur| available.iter().position(|&r| r == cur))
        {
            Some(idx) => available[(idx + 1) % available.len()],
            None => available[0],
        };
        self.active_derp_region = Some(next);
        Some(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_peer_never_triggers_tcp443_fallback() {
        let t0 = Instant::now();
        let mut st = Tcp443FallbackState::default();

        // Idle peer with zero outbound UDP TX must NEVER trigger fallback even after minutes.
        for secs in [1, 2, 3, 10, 60, 300] {
            assert_eq!(
                st.poll_fallback(
                    t0 + Duration::from_secs(secs),
                    Some(Duration::from_millis(30))
                ),
                Tcp443Action::UdpNormal
            );
            assert!(!st.is_active());
            assert!(!st.next_recovery_probe_due(t0 + Duration::from_secs(secs)));
        }

        // Bidirectional traffic that receives authenticated UDP RX also stays in UdpNormal.
        st.record_udp_tx(t0 + Duration::from_secs(301));
        st.record_udp_rx(t0 + Duration::from_secs(301) + Duration::from_millis(40));
        assert_eq!(
            st.poll_fallback(
                t0 + Duration::from_secs(310),
                Some(Duration::from_millis(30))
            ),
            Tcp443Action::UdpNormal
        );
        assert!(!st.is_active());
    }

    #[test]
    fn sustained_udp_blackhole_triggers_fallback_within_1500_to_2500ms_and_recovers_on_udp_rx() {
        let t0 = Instant::now();
        let mut st = Tcp443FallbackState::default();
        let before = tcp443_fast_fallbacks_total();

        // Low RTT (25 ms) -> window = (1500 + 4*25) = 1600 ms, within [1500ms, 2500ms].
        let rtt = Some(Duration::from_millis(25));
        st.record_udp_tx(t0);

        // Before 1500 ms: must NOT trigger yet.
        assert_eq!(
            st.poll_fallback(t0 + Duration::from_millis(1499), rtt),
            Tcp443Action::UdpNormal
        );
        assert!(!st.is_active());

        // Still before 1600 ms: must NOT trigger yet.
        assert_eq!(
            st.poll_fallback(t0 + Duration::from_millis(1599), rtt),
            Tcp443Action::UdpNormal
        );
        assert!(!st.is_active());

        // At 1600 ms: triggers EnterFallback and increments counter exactly once.
        assert_eq!(
            st.poll_fallback(t0 + Duration::from_millis(1600), rtt),
            Tcp443Action::EnterFallback
        );
        assert!(st.is_active());
        assert_eq!(tcp443_fast_fallbacks_total(), before + 1);

        // Subsequent polls stay in StayFallback without double-incrementing counter.
        assert_eq!(
            st.poll_fallback(t0 + Duration::from_millis(2000), rtt),
            Tcp443Action::StayFallback
        );
        assert_eq!(tcp443_fast_fallbacks_total(), before + 1);

        // High RTT (500 ms) clamps at TCP443_FALLBACK_MAX (2500 ms).
        let mut st_hi = Tcp443FallbackState::default();
        st_hi.record_udp_tx(t0);
        assert_eq!(
            st_hi.poll_fallback(
                t0 + Duration::from_millis(2499),
                Some(Duration::from_millis(500))
            ),
            Tcp443Action::UdpNormal
        );
        assert_eq!(
            st_hi.poll_fallback(
                t0 + Duration::from_millis(2500),
                Some(Duration::from_millis(500))
            ),
            Tcp443Action::EnterFallback
        );

        // Any authenticated UDP RX immediately clears Active fallback and resets state.
        st.record_udp_rx(t0 + Duration::from_millis(2100));
        assert!(!st.is_active());
        assert_eq!(
            st.poll_fallback(t0 + Duration::from_millis(5000), rtt),
            Tcp443Action::UdpNormal
        );
    }

    #[test]
    fn recovery_probe_backs_off_15s_30s_60s_and_derp_rotation_cycles_regions() {
        let t0 = Instant::now();
        let mut st = Tcp443FallbackState::default();
        st.record_udp_tx(t0);
        let t_enter = t0 + Duration::from_millis(2500);
        assert_eq!(st.poll_fallback(t_enter, None), Tcp443Action::EnterFallback);
        assert!(st.is_active());

        // First recovery probe due at +15s.
        assert!(!st.next_recovery_probe_due(t_enter + Duration::from_secs(14)));
        assert!(st.next_recovery_probe_due(t_enter + Duration::from_secs(15)));

        // Second recovery probe backs off to +30s (at +45s total).
        assert!(!st.next_recovery_probe_due(t_enter + Duration::from_secs(44)));
        assert!(st.next_recovery_probe_due(t_enter + Duration::from_secs(45)));

        // Third recovery probe backs off to +60s (at +105s total).
        assert!(!st.next_recovery_probe_due(t_enter + Duration::from_secs(104)));
        assert!(st.next_recovery_probe_due(t_enter + Duration::from_secs(105)));

        // Fourth recovery probe stays capped at +60s (at +165s total).
        assert!(!st.next_recovery_probe_due(t_enter + Duration::from_secs(164)));
        assert!(st.next_recovery_probe_due(t_enter + Duration::from_secs(165)));

        // DERP region rotation cycles through available regions deterministically.
        assert_eq!(st.rotate_derp_region(&[]), None);
        let regions = [101u16, 202, 303];
        assert_eq!(st.rotate_derp_region(&regions), Some(101));
        assert_eq!(st.rotate_derp_region(&regions), Some(202));
        assert_eq!(st.rotate_derp_region(&regions), Some(303));
        assert_eq!(st.rotate_derp_region(&regions), Some(101));

        // Authenticated UDP RX resets recovery backoff back to 15s on a future fallback.
        let t_rx = t_enter + Duration::from_secs(170);
        st.record_udp_rx(t_rx);
        assert!(!st.is_active());

        let t_tx2 = t_rx + Duration::from_secs(1);
        st.record_udp_tx(t_tx2);
        let t_enter2 = t_tx2 + Duration::from_millis(2500);
        assert_eq!(
            st.poll_fallback(t_enter2, None),
            Tcp443Action::EnterFallback
        );
        assert!(!st.next_recovery_probe_due(t_enter2 + Duration::from_secs(14)));
        assert!(st.next_recovery_probe_due(t_enter2 + Duration::from_secs(15)));
    }

    #[test]
    fn active_derp_region_tracks_rotation_and_clears_on_udp_recovery() {
        let t0 = Instant::now();
        let mut st = Tcp443FallbackState::default();

        // Inactive state reports None even before or after rotation attempts.
        assert_eq!(st.active_derp_region(), None);
        assert_eq!(st.rotate_derp_region(&[10, 20]), Some(10));
        assert_eq!(st.active_derp_region(), None);

        // Enter TCP-TLS :443 fallback and rotate across regions.
        st.record_udp_tx(t0);
        let t_enter = t0 + Duration::from_millis(2500);
        assert_eq!(st.poll_fallback(t_enter, None), Tcp443Action::EnterFallback);
        assert_eq!(st.active_derp_region(), Some(10));

        assert_eq!(st.rotate_derp_region(&[10, 20, 30]), Some(20));
        assert_eq!(st.active_derp_region(), Some(20));

        assert_eq!(st.rotate_derp_region(&[10, 20, 30]), Some(30));
        assert_eq!(st.active_derp_region(), Some(30));

        // Authenticated UDP RX clears active fallback and active_derp_region back to None.
        st.record_udp_rx(t_enter + Duration::from_secs(1));
        assert!(!st.is_active());
        assert_eq!(st.active_derp_region(), None);
    }
}
