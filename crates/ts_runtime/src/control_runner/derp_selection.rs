use core::time::Duration;
use std::{collections::HashMap, sync::Arc, time::Instant};

use ts_control::{Endpoint, EndpointType};
use ts_magicsock::SelfEndpointType;

use crate::{
    actor::{Context, Message},
    direct::EndpointAdvertisement,
};

use super::ControlRunner;

/// Gate measurement application against `last_applied_seq` so paired bus/RPC deliveries apply
/// once and out-of-order stale sweeps cannot overwrite newer measurements (`seq == 0` is only
/// allowed before the first real sweep arrives).
pub(crate) fn should_apply_measurement_seq(last_applied_seq: &mut u64, seq: u64) -> bool {
    if seq == 0 {
        return *last_applied_seq == 0;
    }
    if seq <= *last_applied_seq {
        return false;
    }
    *last_applied_seq = seq;
    true
}

/// Direct synchronous RPC to apply a fresh DERP measurement and return the updated `NetcheckReport`
/// without racing the async `MessageBus`.
pub struct ApplyDerpMeasurement(pub Arc<Vec<ts_netcheck::RegionResult>>, pub u64);

impl Message<ApplyDerpMeasurement> for ControlRunner {
    type Reply = crate::status::NetcheckReport;

    async fn handle(
        &mut self,
        msg: ApplyDerpMeasurement,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.apply_derp_measurement(msg.0, msg.1).await
    }
}

/// Rolling window over which DERP-latency samples stay valid (`PERIODIC_MEASURE_INTERVAL +
/// REPORT_TIMEOUT` = 305s, matching Go `netcheck` `fullReportInterval + ReportTimeout`).
pub(super) const DERP_HISTORY_MAX_AGE: Duration =
    crate::derp_latency::PERIODIC_MEASURE_INTERVAL.saturating_add(ts_netcheck::REPORT_TIMEOUT);

/// Compute each region's `bestRecent` — its **minimum** latency over the reports within
/// `max_age` of `now` (Go `addReportHistoryAndSetPreferredDERP`'s `bestRecent` map). Reports older
/// than the window are ignored. `now` and `max_age` are parameters (not clock-read) so this is
/// deterministically unit-testable. A region absent from every in-window report is absent from the
/// result.
///
/// This is also the body of Go's `netcheck.Client.RecentRegionLatency()` — the same "lowest latency
/// seen per region across the retained history" map — which is why
/// [`ControlRunner::recent_region_latency`] serves the exit-node suggestion straight out of it
/// rather than keeping a second history.
pub(super) fn best_recent(
    history: &[(Instant, Arc<Vec<ts_netcheck::RegionResult>>)],
    now: Instant,
    max_age: Duration,
) -> HashMap<ts_derp::RegionId, Duration> {
    let mut best: HashMap<ts_derp::RegionId, Duration> = HashMap::new();
    for (stamp, report) in history {
        // Skip reports outside the window. `saturating_duration_since` guards a `stamp` that is
        // somehow after `now` (clock skew): age 0, always in-window.
        if now.saturating_duration_since(*stamp) > max_age {
            continue;
        }
        for r in report.iter() {
            best.entry(r.id)
                .and_modify(|d| {
                    if r.latency < *d {
                        *d = r.latency;
                    }
                })
                .or_insert(r.latency);
        }
    }
    best
}

/// Keelscale Phase 1 DERP home selector:
/// - Tier-1 Private DERP (`region_id >= 900`) strictly outranks Tier-2 Public (`< 900`) whenever
///   any Tier-1 region is reachable in `measurements`.
/// - `preferred_derp`, when set and reachable in the winning tier (or any reachable Tier-1),
///   takes priority; if unreachable it fails open to the lowest-latency reachable region.
/// - If `current` dropped out of `measurements` (timed out / unreachable), switches immediately in
///   1 cycle (failover).
/// - When `current` IS still reachable: upgrades from Tier-2 to Tier-1 or switches back to a newly
///   reachable `preferred_derp` after 2 consecutive healthy probes (`challenger_streak == 2`);
///   same-tier auto-switches additionally require a >= 15 ms advantage over `current`.
pub(crate) fn select_home_region_tiered(
    current: Option<ts_derp::RegionId>,
    measurements: &[ts_netcheck::RegionResult],
    best_recent: &HashMap<ts_derp::RegionId, Duration>,
    preferred_derp: Option<u16>,
    challenger_streak: &mut Option<(ts_derp::RegionId, u8)>,
) -> Option<ts_derp::RegionId> {
    const FAILBACK_MIN_MARGIN: Duration = Duration::from_millis(15);
    const REQUIRED_STREAK: u8 = 2;
    const PRIVATE_TIER_MIN_ID: u32 = 900;

    if measurements.is_empty() {
        *challenger_streak = None;
        return None;
    }

    let is_tier1 = |id: ts_derp::RegionId| id.0.get() >= PRIVATE_TIER_MIN_ID;
    let tier1: Vec<&ts_netcheck::RegionResult> =
        measurements.iter().filter(|m| is_tier1(m.id)).collect();
    let pool: Vec<&ts_netcheck::RegionResult> = if !tier1.is_empty() {
        tier1
    } else {
        measurements.iter().collect()
    };

    let smoothed = |m: &ts_netcheck::RegionResult| -> Duration {
        best_recent.get(&m.id).copied().unwrap_or(m.latency)
    };

    // Check `preferred_derp` across ALL reachable tiers first so pinning a Tier-2 fallback (< 900)
    // is never overridden by Tier-1 auto-selection.
    let preferred_match = preferred_derp.and_then(|pref| {
        measurements
            .iter()
            .find(|m| m.id.0.get() == u32::from(pref))
    });

    let Some(target) = preferred_match.or_else(|| {
        pool.iter()
            .min_by_key(|m| (smoothed(m), m.latency, m.id.0.get()))
            .copied()
    }) else {
        *challenger_streak = None;
        return None;
    };

    let Some(old_id) = current else {
        *challenger_streak = None;
        return Some(target.id);
    };
    if old_id == target.id {
        *challenger_streak = None;
        return Some(target.id);
    }

    let Some(old_cur) = measurements.iter().find(|m| m.id == old_id) else {
        // Current home region dropped out of measurements: immediate 1-cycle failover.
        *challenger_streak = None;
        return Some(target.id);
    };

    let tier_upgrade = !is_tier1(old_id) && is_tier1(target.id);
    let preferred_override = preferred_match.is_some_and(|p| p.id == target.id);
    // Require each consecutive confirmation sweep to genuinely beat `old_cur.latency` on that
    // sweep's own measured `target.latency`, so a 1-sweep lucky spike cached in `best_recent`
    // cannot push `challenger_streak` past 1 when the subsequent confirmation sweep regresses.
    let beats_by_margin = old_cur.latency.saturating_sub(target.latency) >= FAILBACK_MIN_MARGIN;

    if !(tier_upgrade || preferred_override || beats_by_margin) {
        *challenger_streak = None;
        return Some(old_id);
    }

    let streak = match *challenger_streak {
        Some((cand, count)) if cand == target.id => count.saturating_add(1),
        _ => 1,
    };
    if streak >= REQUIRED_STREAK {
        *challenger_streak = None;
        Some(target.id)
    } else {
        *challenger_streak = Some((target.id, streak));
        Some(old_id)
    }
}

/// The wire form of our endpoints, in the advertised (priority) order.
pub(crate) fn wire_endpoints(eps: &[ts_magicsock::SelfEndpoint]) -> Vec<Endpoint> {
    eps.iter()
        .map(|ep| Endpoint {
            endpoint: ep.addr,
            ty: match ep.ty {
                SelfEndpointType::Local => EndpointType::Local,
                SelfEndpointType::Stun => EndpointType::Stun,
                SelfEndpointType::Stun4LocalPort => EndpointType::Stun4LocalPort,
                SelfEndpointType::PortMapped => EndpointType::PortMapped,
            },
        })
        .collect()
}

impl Message<EndpointAdvertisement> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, msg: EndpointAdvertisement, _ctx: &mut Context<Self, Self::Reply>) {
        if self.last_endpoint_adv.as_ref() == Some(&msg) {
            return;
        }
        self.last_endpoint_adv = Some(msg.clone());
        let endpoints = wire_endpoints(&msg.endpoints);

        tracing::debug!(
            n_endpoints = endpoints.len(),
            "advertising endpoints to control"
        );

        self.client
            .set_endpoints(endpoints, msg.stun, msg.port_map)
            .await;
    }
}
