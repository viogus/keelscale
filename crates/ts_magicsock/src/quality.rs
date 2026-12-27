//! Quality and cost-aware UDP path scoring (`Direct` vs `PeerRelay`) with anti-flap hysteresis.
//!
//! Combines rolling EWMA round-trip latency, an 8-probe delivery/loss bitmap, and configurable
//! path cost weights so healthy direct paths ("线路机") win naturally with zero overhead while
//! high-loss / high-latency / expensive direct paths ("落地机") smoothly shift onto a healthier
//! `PeerRelay` without route flapping.

use core::{fmt, str::FromStr, time::Duration};

/// Penalty added per percentage point of observed Disco probe loss (`6 ms` per `1%` loss, i.e.
/// `25%` loss adds `150 ms` of virtual latency).
pub const LOSS_PENALTY_MS_PER_PCT: u64 = 6;

/// Default cost multiplier for direct UDP paths (`1000` permille = `1.00x`).
pub const DEFAULT_DIRECT_COST_PERMILLE: u32 = 1000;

/// Default cost multiplier for Peer Relay paths (`1150` permille = `1.15x`).
pub const DEFAULT_RELAY_COST_PERMILLE: u32 = 1150;

/// Small baseline hop overhead (`5 ms`) attributed to a 2-hop Peer Relay in `Auto` mode so two
/// identical 0-ms/0%-loss paths deterministically prefer `Direct`.
pub const DEFAULT_RELAY_HOP_OVERHEAD_MS: u64 = 5;

/// Minimum absolute improvement (`15 ms` virtual score) required before switching away from an
/// already-active `Direct` leg to `PeerRelay` in `Auto` mode.
pub const DIRECT_TO_RELAY_HYSTERESIS_MS: u64 = 15;

/// Minimum virtual score advantage (`12 ms`) required for a challenger `PeerRelay` slot to unseat
/// an already-incumbent usable `PeerRelay` slot during dual-relay 2-hop racing.
pub const RELAY_SWITCH_HYSTERESIS_MS: u64 = 12;

/// Minimum relative score ratio (`80%`, i.e. >= 20% better) required before switching away from
/// an already-active `Direct` leg to `PeerRelay` in `Auto` mode.
pub const DIRECT_TO_RELAY_RATIO_PCT: u64 = 80;

/// Minimum relative score ratio (`90%`, i.e. >= 10% better) required before switching away from
/// an already-active `Direct` leg to `PeerRelay` in `RelayPreferred` mode (`[L-05]`).
pub const DIRECT_TO_RELAY_PREFERRED_RATIO_PCT: u64 = 90;

/// Loss threshold (`15%`) or EWMA RTT threshold (`180 ms`) on a direct path that triggers
/// proactive Peer Relay standby allocation/probing in `Auto` mode even while `best_addr` is still
/// within its 6.5s trust window.
pub const DEGRADED_DIRECT_LOSS_PCT: u8 = 15;
pub const DEGRADED_DIRECT_RTT: Duration = Duration::from_millis(180);

/// EWMA RTT threshold (`320 ms`) at which an already-active `PeerRelay` leg is considered
/// high-latency enough (alongside `>= DEGRADED_DIRECT_LOSS_PCT` loss) to periodically probe an
/// alternate relay server for a better transit route.
pub const DEGRADED_RELAY_RTT: Duration = Duration::from_millis(320);

/// Operator policy governing how `MagicSock` chooses between confirmed `Direct` UDP, confirmed
/// `PeerRelay` UDP, and fallback `DERP`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum PathPolicy {
    /// Quality & cost-aware smart routing (default): healthy direct UDP wins; shifts to
    /// `PeerRelay` when direct UDP is unreachable or degraded by packet loss / high RTT / cost.
    #[default]
    Auto,
    /// Classic upstream Tailscale rule: any trusted direct UDP path unconditionally beats
    /// `PeerRelay`, which beats `DERP`.
    DirectFirst,
    /// Bias routing toward `PeerRelay` (`0.65x` relay cost multiplier, proactive standby relay
    /// allocation) so landing/destination nodes prefer transit relays unless direct is markedly
    /// superior.
    RelayPreferred,
    /// Never transmit WireGuard data over direct peer-to-peer UDP; use `PeerRelay` when confirmed,
    /// else `DERP`.
    RelayOnly,
}

impl PathPolicy {
    /// Canonical CLI string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::DirectFirst => "direct-first",
            Self::RelayPreferred => "relay-preferred",
            Self::RelayOnly => "relay-only",
        }
    }

    /// Encode as a compact `u8` for lock-free atomic storage on [`crate::MagicSock`].
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::Auto => 0,
            Self::DirectFirst => 1,
            Self::RelayPreferred => 2,
            Self::RelayOnly => 3,
        }
    }

    /// Decode from [`Self::to_u8`], defaulting unknown values to [`Self::Auto`].
    pub const fn from_u8(raw: u8) -> Self {
        match raw {
            1 => Self::DirectFirst,
            2 => Self::RelayPreferred,
            3 => Self::RelayOnly,
            _ => Self::Auto,
        }
    }

    /// Whether direct UDP may carry WireGuard data or Disco probes under this policy.
    pub const fn allows_direct(self) -> bool {
        !matches!(self, Self::RelayOnly)
    }

    /// Whether `PeerRelay` should be proactively allocated even when a healthy direct path exists.
    pub const fn always_wants_relay_standby(self) -> bool {
        matches!(self, Self::RelayPreferred | Self::RelayOnly)
    }
}

impl fmt::Display for PathPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PathPolicy {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" | "smart" => Ok(Self::Auto),
            "direct-first" | "direct" => Ok(Self::DirectFirst),
            "relay-preferred" | "prefer-relay" => Ok(Self::RelayPreferred),
            "relay-only" => Ok(Self::RelayOnly),
            other => Err(format!(
                "invalid path policy '{other}': expected auto, direct-first, relay-preferred, or relay-only"
            )),
        }
    }
}

/// Which UDP leg is currently carrying a peer's WireGuard datagrams (used for anti-flap hysteresis).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveUdpLeg {
    Direct,
    PeerRelay,
}

/// Rolling EWMA RTT + 8-probe delivery window for a single direct candidate or relay path.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProbeQuality {
    ewma_rtt_us: Option<u64>,
    outcomes_bits: u8,
    probe_samples: u8,
}

impl ProbeQuality {
    /// Record a successful probe round-trip `rtt`.
    pub fn record_pong(&mut self, rtt: Duration) {
        let sample_us = u64::try_from(rtt.as_micros()).unwrap_or(u64::MAX / 4);
        self.ewma_rtt_us = Some(match self.ewma_rtt_us {
            Some(prev) => (prev.saturating_mul(3).saturating_add(sample_us)) / 4,
            None => sample_us,
        });
        self.outcomes_bits = (self.outcomes_bits << 1) | 1;
        self.probe_samples = (self.probe_samples + 1).min(8);
    }

    /// Replace stored RTT from a padded recovery probe without shifting `outcomes_bits` /
    /// `probe_samples`, preserving recent small-packet loss history when `quality_at` is fresh.
    pub fn refresh_rtt_preserving_loss(&mut self, rtt: Duration) {
        if self.probe_samples == 0 {
            self.record_pong(rtt);
            return;
        }
        let sample_us = u64::try_from(rtt.as_micros()).unwrap_or(u64::MAX / 4);
        self.ewma_rtt_us = Some(sample_us);
    }

    /// Record a timed-out probe that received no pong within the probe window.
    pub fn record_loss(&mut self) {
        self.outcomes_bits <<= 1;
        self.probe_samples = (self.probe_samples + 1).min(8);
    }

    /// Smoothed round-trip time, if at least one pong has been observed.
    pub fn ewma_rtt(&self) -> Option<Duration> {
        self.ewma_rtt_us.map(Duration::from_micros)
    }

    /// Number of probe outcomes (`0..=8`) accumulated in the rolling quality window.
    pub const fn sample_count(&self) -> u8 {
        self.probe_samples
    }

    /// Rolling packet-loss percentage (`0..=100`) over the last up-to-8 completed probes.
    pub fn loss_pct(&self) -> u8 {
        if self.probe_samples == 0 {
            return 0;
        }
        let mask = if self.probe_samples >= 8 {
            0xFFu8
        } else {
            (1u8 << self.probe_samples) - 1
        };
        let delivered = (self.outcomes_bits & mask).count_ones() as u16;
        let total = u16::from(self.probe_samples);
        let lost = total.saturating_sub(delivered);
        ((lost * 100) / total) as u8
    }

    /// Whether this path's observed loss or RTT exceeds the degradation threshold where a standby
    /// `PeerRelay` should be probed for potential failover.
    pub fn is_degraded(&self) -> bool {
        self.loss_pct() >= DEGRADED_DIRECT_LOSS_PCT
            || self
                .ewma_rtt()
                .is_some_and(|rtt| rtt >= DEGRADED_DIRECT_RTT)
    }

    /// Whether an active `PeerRelay` leg itself suffers from packet loss (`>= 15%`) or excessive
    /// detour RTT (`>= 320 ms`) warranting an alternate relay server probe.
    pub fn is_relay_degraded(&self) -> bool {
        self.loss_pct() >= DEGRADED_DIRECT_LOSS_PCT
            || self.ewma_rtt().is_some_and(|rtt| rtt >= DEGRADED_RELAY_RTT)
    }

    /// Virtual path cost score in milliseconds: `(ewma_rtt_ms + loss_pct * 6) * cost_permille / 1000 + hop_overhead_ms`.
    pub fn effective_score_ms(&self, cost_permille: u32, hop_overhead_ms: u64) -> Option<u64> {
        let rtt_ms = self.ewma_rtt_us? / 1_000;
        let raw = rtt_ms.saturating_add(u64::from(self.loss_pct()) * LOSS_PENALTY_MS_PER_PCT);
        let weighted = raw
            .saturating_mul(u64::from(cost_permille.max(1)))
            .div_ceil(1000);
        Some(weighted.saturating_add(hop_overhead_ms))
    }
}

/// Choose between an available `Direct` leg and an available `PeerRelay` leg given `policy`,
/// optional `relay_cost_override_permille`, and the `previous` active leg (for hysteresis).
pub fn choose_udp_leg(
    policy: PathPolicy,
    relay_cost_override_permille: Option<u32>,
    direct_quality: Option<ProbeQuality>,
    relay_quality: Option<ProbeQuality>,
    previous: Option<ActiveUdpLeg>,
) -> Option<ActiveUdpLeg> {
    choose_udp_leg_with_mtu(
        policy,
        relay_cost_override_permille,
        direct_quality,
        false,
        relay_quality,
        previous,
    )
}

/// Choose between an available `Direct` leg and an available `PeerRelay` leg, accounting for
/// differential large-packet / MTU blackhole state on the direct path.
pub fn choose_udp_leg_with_mtu(
    policy: PathPolicy,
    relay_cost_override_permille: Option<u32>,
    direct_quality: Option<ProbeQuality>,
    direct_mtu_blackhole: bool,
    relay_quality: Option<ProbeQuality>,
    previous: Option<ActiveUdpLeg>,
) -> Option<ActiveUdpLeg> {
    if matches!(policy, PathPolicy::Auto | PathPolicy::RelayPreferred)
        && direct_mtu_blackhole
        && let Some(rq) = relay_quality
        && rq.sample_count() > 0
        && rq.loss_pct() < 50
    {
        return Some(ActiveUdpLeg::PeerRelay);
    }
    match policy {
        PathPolicy::RelayOnly => relay_quality.map(|_| ActiveUdpLeg::PeerRelay),
        PathPolicy::DirectFirst => {
            if direct_quality.is_some() {
                Some(ActiveUdpLeg::Direct)
            } else if relay_quality.is_some() {
                Some(ActiveUdpLeg::PeerRelay)
            } else {
                None
            }
        }
        PathPolicy::Auto | PathPolicy::RelayPreferred => {
            match (direct_quality, relay_quality) {
                (Some(_), None) => Some(ActiveUdpLeg::Direct),
                (None, Some(_)) => Some(ActiveUdpLeg::PeerRelay),
                (None, None) => None,
                (Some(dq), Some(rq)) => {
                    let (default_relay_cost, hop_overhead) = match policy {
                        PathPolicy::RelayPreferred => (650, 0),
                        _ => (DEFAULT_RELAY_COST_PERMILLE, DEFAULT_RELAY_HOP_OVERHEAD_MS),
                    };
                    let relay_cost = relay_cost_override_permille.unwrap_or(default_relay_cost);
                    let d_opt = dq.effective_score_ms(DEFAULT_DIRECT_COST_PERMILLE, 0);
                    let r_opt = rq.effective_score_ms(relay_cost, hop_overhead);
                    let (d_score, r_score) = match (d_opt, r_opt) {
                        (Some(d), Some(r)) => (d, r),
                        // An unmeasured path (`sample_count == 0`, `None` score) must NEVER be
                        // treated as `0 ms` and preempt a measured healthy path (`[M-15]`).
                        (None, Some(_)) => return Some(ActiveUdpLeg::PeerRelay),
                        (Some(_), None) => return Some(ActiveUdpLeg::Direct),
                        (None, None) => return previous.or(Some(ActiveUdpLeg::Direct)),
                    };

                    match previous {
                        // When already on PeerRelay (or initial tie under RelayPreferred), only
                        // switch to Direct when Direct's effective score is genuinely `<= r_score`
                        // (e.g. a healthy 0%-loss direct path has `d_score <= r_score`, whereas a
                        // still-lossy direct path stays above `r_score` and will not flap!).
                        Some(ActiveUdpLeg::PeerRelay) => {
                            if d_score <= r_score {
                                Some(ActiveUdpLeg::Direct)
                            } else {
                                Some(ActiveUdpLeg::PeerRelay)
                            }
                        }
                        // On cold start (`previous == None`) under `RelayPreferred`, pick
                        // `PeerRelay` whenever its weighted score strictly beats `Direct`; once
                        // `Direct` is already active, require both the policy's relative ratio
                        // (20% in `Auto`, 10% in `RelayPreferred`) and `DIRECT_TO_RELAY_HYSTERESIS_MS`
                        // to prevent route flapping (`[L-05]`).
                        None => {
                            if policy == PathPolicy::RelayPreferred && r_score < d_score {
                                return Some(ActiveUdpLeg::PeerRelay);
                            }
                            let threshold = d_score.saturating_mul(DIRECT_TO_RELAY_RATIO_PCT) / 100;
                            if r_score.saturating_add(DIRECT_TO_RELAY_HYSTERESIS_MS) < threshold {
                                Some(ActiveUdpLeg::PeerRelay)
                            } else {
                                Some(ActiveUdpLeg::Direct)
                            }
                        }
                        Some(ActiveUdpLeg::Direct) => {
                            let ratio_pct = if policy == PathPolicy::RelayPreferred {
                                DIRECT_TO_RELAY_PREFERRED_RATIO_PCT
                            } else {
                                DIRECT_TO_RELAY_RATIO_PCT
                            };
                            let threshold = d_score.saturating_mul(ratio_pct) / 100;
                            if r_score.saturating_add(DIRECT_TO_RELAY_HYSTERESIS_MS) < threshold {
                                Some(ActiveUdpLeg::PeerRelay)
                            } else {
                                Some(ActiveUdpLeg::Direct)
                            }
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn healthy_direct_path_wins_in_auto_even_after_relay_was_active() {
        let mut dq = ProbeQuality::default();
        dq.record_pong(Duration::from_millis(12));

        let mut rq = ProbeQuality::default();
        rq.record_pong(Duration::from_millis(15));

        assert_eq!(
            choose_udp_leg(
                PathPolicy::Auto,
                None,
                Some(dq),
                Some(rq),
                Some(ActiveUdpLeg::PeerRelay)
            ),
            Some(ActiveUdpLeg::Direct),
            "healthy low-loss direct line ('线路机') must win over peer-relay"
        );
    }

    #[test]
    fn choose_udp_leg_with_mtu_covers_all_policies_and_fallback_guards() {
        let mut fast_direct = ProbeQuality::default();
        fast_direct.record_pong(Duration::from_millis(4));

        let mut healthy_relay = ProbeQuality::default();
        healthy_relay.record_pong(Duration::from_millis(45));

        // 1. Auto & RelayPreferred shift to healthy (< 50% loss) PeerRelay on `direct_mtu_blackhole`,
        // overriding incumbent Direct hysteresis.
        for policy in [PathPolicy::Auto, PathPolicy::RelayPreferred] {
            assert_eq!(
                choose_udp_leg_with_mtu(
                    policy,
                    None,
                    Some(fast_direct),
                    true,
                    Some(healthy_relay),
                    Some(ActiveUdpLeg::Direct),
                ),
                Some(ActiveUdpLeg::PeerRelay),
                "{policy:?} must fail over to healthy PeerRelay when direct_mtu_blackhole is true"
            );
            // When no PeerRelay exists (`None`), keep Direct rather than blackholing all traffic!
            assert_eq!(
                choose_udp_leg_with_mtu(
                    policy,
                    None,
                    Some(fast_direct),
                    true,
                    None,
                    Some(ActiveUdpLeg::Direct),
                ),
                Some(ActiveUdpLeg::Direct),
                "{policy:?} must never drop Direct when no PeerRelay leg exists"
            );
        }

        // 2. Unmeasured `ProbeQuality::default()` (`sample_count() == 0`) must NOT trigger the
        // `direct_mtu_blackhole` override (`[A2-M1]`); `< 50%` measured loss (`3/7 = 42%`) still
        // shifts to PeerRelay, whereas `>= 50%` loss (`1/2 = 50%`) falls back to normal scoring.
        assert_eq!(
            choose_udp_leg_with_mtu(
                PathPolicy::Auto,
                None,
                Some(fast_direct),
                true,
                Some(ProbeQuality::default()),
                Some(ActiveUdpLeg::Direct),
            ),
            Some(ActiveUdpLeg::Direct),
            "unmeasured ProbeQuality::default() relay must never preempt Direct"
        );

        let mut moderate_loss_relay = ProbeQuality::default();
        for _ in 0..4 {
            moderate_loss_relay.record_pong(Duration::from_millis(35));
        }
        for _ in 0..3 {
            moderate_loss_relay.record_loss();
        }
        assert_eq!(moderate_loss_relay.loss_pct(), 42);
        assert_eq!(
            choose_udp_leg_with_mtu(
                PathPolicy::Auto,
                None,
                Some(fast_direct),
                true,
                Some(moderate_loss_relay),
                Some(ActiveUdpLeg::Direct),
            ),
            Some(ActiveUdpLeg::PeerRelay)
        );

        let mut lossy_relay = ProbeQuality::default();
        lossy_relay.record_pong(Duration::from_millis(80));
        lossy_relay.record_loss();
        assert_eq!(lossy_relay.loss_pct(), 50);
        assert_eq!(
            choose_udp_leg_with_mtu(
                PathPolicy::Auto,
                None,
                Some(fast_direct),
                true,
                Some(lossy_relay),
                Some(ActiveUdpLeg::Direct),
            ),
            Some(ActiveUdpLeg::Direct),
            "Auto must not force MTU-blackholed Direct onto a >=50%-loss PeerRelay"
        );

        // 3. DirectFirst unconditionally keeps Direct; RelayOnly never selects Direct.
        assert_eq!(
            choose_udp_leg_with_mtu(
                PathPolicy::DirectFirst,
                None,
                Some(fast_direct),
                true,
                Some(healthy_relay),
                Some(ActiveUdpLeg::PeerRelay),
            ),
            Some(ActiveUdpLeg::Direct)
        );
        assert_eq!(
            choose_udp_leg_with_mtu(
                PathPolicy::RelayOnly,
                None,
                Some(fast_direct),
                false,
                Some(healthy_relay),
                Some(ActiveUdpLeg::Direct),
            ),
            Some(ActiveUdpLeg::PeerRelay)
        );
        assert_eq!(
            choose_udp_leg_with_mtu(
                PathPolicy::RelayOnly,
                None,
                Some(fast_direct),
                true,
                None,
                Some(ActiveUdpLeg::Direct),
            ),
            None
        );
    }

    #[test]
    fn lossy_high_rtt_direct_shifts_to_peer_relay_and_hysteresis_prevents_flapping() {
        // Landing machine ('落地机'): 210ms direct with 25% packet loss (6/8 delivered).
        let mut dq = ProbeQuality::default();
        for _ in 0..6 {
            dq.record_pong(Duration::from_millis(210));
        }
        dq.record_loss();
        dq.record_loss();
        assert_eq!(dq.loss_pct(), 25);
        assert!(dq.is_degraded());

        // CN2 Peer Relay: 50ms, 0% loss.
        let mut rq = ProbeQuality::default();
        for _ in 0..4 {
            rq.record_pong(Duration::from_millis(50));
        }
        assert_eq!(rq.loss_pct(), 0);

        let picked = choose_udp_leg(
            PathPolicy::Auto,
            None,
            Some(dq),
            Some(rq),
            Some(ActiveUdpLeg::Direct),
        );
        assert_eq!(picked, Some(ActiveUdpLeg::PeerRelay));

        // One lucky 180ms direct pong arrives while 2 losses remain in the 8-probe window: must NOT
        // flap back to Direct!
        dq.record_pong(Duration::from_millis(180));
        assert_eq!(
            choose_udp_leg(PathPolicy::Auto, None, Some(dq), Some(rq), picked),
            Some(ActiveUdpLeg::PeerRelay)
        );

        // Once all 8 probes succeed at 40ms (0% loss), Direct cleanly reclaims the session.
        for _ in 0..8 {
            dq.record_pong(Duration::from_millis(40));
        }
        assert_eq!(dq.loss_pct(), 0);
        assert_eq!(
            choose_udp_leg(PathPolicy::Auto, None, Some(dq), Some(rq), picked),
            Some(ActiveUdpLeg::Direct)
        );
    }

    #[test]
    fn relay_preferred_and_relay_only_policies_behave_as_documented() {
        let mut dq = ProbeQuality::default();
        dq.record_pong(Duration::from_millis(60));
        let mut rq = ProbeQuality::default();
        rq.record_pong(Duration::from_millis(65));

        assert_eq!(
            choose_udp_leg(PathPolicy::RelayPreferred, None, Some(dq), Some(rq), None),
            Some(ActiveUdpLeg::PeerRelay)
        );
        assert_eq!(
            choose_udp_leg(PathPolicy::RelayOnly, None, Some(dq), None, None),
            None
        );
        assert_eq!(
            choose_udp_leg(PathPolicy::RelayOnly, None, Some(dq), Some(rq), None),
            Some(ActiveUdpLeg::PeerRelay)
        );

        // `[M-15]`: An unmeasured (`sample_count == 0`) direct path must never be scored as `0 ms`
        // and preempt a measured healthy `PeerRelay` leg.
        let unmeasured_dq = ProbeQuality::default();
        assert_eq!(
            choose_udp_leg(
                PathPolicy::Auto,
                None,
                Some(unmeasured_dq),
                Some(rq),
                Some(ActiveUdpLeg::PeerRelay)
            ),
            Some(ActiveUdpLeg::PeerRelay)
        );
    }
}
