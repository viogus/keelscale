//! Calculate latency to collections of derp servers.

use core::{fmt::Debug, net::SocketAddr, time::Duration};

use ts_control::DerpMap;
use ts_derp::RegionId;

/// Hard upper bound on a whole derp-map measurement, the default for
/// [`Config::report_timeout`] — Go netcheck's exported `ReportTimeout` (5s).
///
/// Named as a const (rather than living only inside the `Default` impl) because callers *outside*
/// the measurement size windows off it: `ts_runtime`'s rolling DERP-latency history retains
/// `re-measure interval + REPORT_TIMEOUT`, exactly the way Go's netcheck sets its report-history
/// `maxAge = fullReportInterval + ReportTimeout` — the window has to cover a whole measurement
/// cycle *plus* the time a measurement itself is allowed to take, or a report can age out before
/// its successor has been produced.
pub const REPORT_TIMEOUT: Duration = Duration::from_secs(5);

/// Configuration for probing derp map latency.
#[derive(Debug, Copy, Clone)]
pub struct Config {
    /// The number of region probes that must succeed for the probe to end.
    ///
    /// After `complete_threshold` and `min_timeout` are met (or all region probes
    /// complete, or [`report_timeout`](Self::report_timeout) elapses), the derp map measurement
    /// ends.
    pub complete_threshold: usize,

    /// The shortest duration for a derp map probe.
    ///
    /// After `complete_threshold` and `min_timeout` are met (or all region probes complete, or
    /// [`report_timeout`](Self::report_timeout) elapses), the derp map measurement ends.
    pub min_timeout: Duration,

    /// Hard upper bound on a whole derp-map measurement — the measurement returns whatever results
    /// it has once this elapses, regardless of `complete_threshold`. Without it the harvest loop
    /// could only end on `complete_threshold` results *or* every spawned probe completing, so a
    /// derp map with fewer than `complete_threshold` reachable regions (a small/partial map) would
    /// block until the slowest probe finished — and a probe to a black-holed server can hang for
    /// the OS-default connect timeout (minutes). Since `measure_derp_map` is awaited inside the
    /// latency-measurer actor, that stalls the actor. Mirrors Go netcheck's `ReportTimeout` (5s).
    pub report_timeout: Duration,

    /// Per-region probe timeout — a single region's measurement is abandoned (counts as a failed
    /// probe) after this long, so one slow/black-holed server can't consume the whole
    /// [`report_timeout`](Self::report_timeout) budget on its own. Mirrors Go netcheck's
    /// `httpsProbeTimeout`.
    pub probe_timeout: Duration,

    /// Config for HTTP probes.
    pub https: crate::https::Config,

    /// Optional explicit non-Tier-1 region id that should never be cut off early by `complete_threshold`.
    pub priority_region: Option<RegionId>,

    /// Maximum number of *non-priority* region probes running at once.
    ///
    /// Every in-flight probe holds a TCP socket (plus a DNS lookup socket while resolving), so
    /// probing a ~27-region public derp map all at once briefly multiplied the daemon's open
    /// file descriptors (17 idle -> 74 peak on a VPS) and opened that many simultaneous TLS
    /// handshakes on small routers. With 3 uncapped private Tier-1 regions (`id >= 900`), capping
    /// concurrent public probes at `2` keeps total concurrent HTTPS/DNS probes at `<= 5` (`~25–29`
    /// FDs from a `17–18` baseline, within the `<= 32` patrol soft ceiling). Tier-1 private regions
    /// and `priority_region` bypass this queue so home-region selection is never delayed. Values
    /// below 1 are treated as 1.
    pub max_public_probes: usize,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            complete_threshold: 3,
            min_timeout: Duration::from_millis(250),
            report_timeout: REPORT_TIMEOUT,
            probe_timeout: Duration::from_secs(3),

            https: Default::default(),
            priority_region: None,
            max_public_probes: 2,
        }
    }
}

/// Result of measuring latency for a particular derp region.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RegionResult {
    // NOTE(npry): field order is load-bearing wrt. *Ord derives. `latency` must come first to
    // ensure results are primarily sorted by latency.
    /// The measured latency.
    pub latency: Duration,
    /// The id of the region.
    pub id: RegionId,
    /// The latency map key (in the format to be submitted to control).
    pub latency_map_key: String,
    /// The remote peer we successfully ran the measurement against.
    pub connected_remote: SocketAddr,
}

/// Measure all regions in the supplied [`DerpMap`] and return results sorted by latency.
#[tracing::instrument(skip_all)]
pub async fn measure_derp_map(map: &DerpMap, config: &Config) -> Vec<RegionResult> {
    measure_derp_map_with_hints(map, config, &[]).await
}

/// Measure all regions in `map` while running up to `config.max_public_probes` hinted public
/// regions in `preferred_public` ahead of the remaining `map` order.
#[tracing::instrument(skip_all)]
pub async fn measure_derp_map_with_hints(
    map: &DerpMap,
    config: &Config,
    preferred_public: &[RegionId],
) -> Vec<RegionResult> {
    let (priority_regions, public_regions) = order_regions(map, config, preferred_public);
    let total = priority_regions.len() + public_regions.len();
    let private_pending = priority_regions.len();
    let mut joinset = tokio::task::JoinSet::new();
    let slots_cap = config
        .max_public_probes
        .clamp(1, tokio::sync::Semaphore::MAX_PERMITS);
    let public_slots = std::sync::Arc::new(tokio::sync::Semaphore::new(slots_cap));

    // Spawn priority regions without queue limits, followed by ordered public regions whose first
    // `max_public_probes` entries hold pre-acquired permits so multi-task scheduling cannot reorder
    // which hinted public regions occupy the initial concurrent slots.
    let scheduled = priority_regions
        .into_iter()
        .map(|(id, region)| (id, region, ProbeGate::Unbounded))
        .chain(public_regions.into_iter().map(|(id, region)| {
            let gate = match public_slots.clone().try_acquire_owned() {
                Ok(permit) => ProbeGate::PreAcquired(permit),
                Err(_) => ProbeGate::Queued(public_slots.clone()),
            };
            (id, region, gate)
        }));

    for (id, region, gate) in scheduled {
        let servers = region.servers.clone();
        let https_config = config.https;
        let probe_timeout = config.probe_timeout;

        joinset.spawn(async move {
            let sample_info = gated_probe(gate, async {
                probe_with_timeout(
                    id,
                    probe_timeout,
                    crate::measure_https_latency(&servers, https_config),
                )
                .await
            })
            .await;
            let latency_map_key = match &sample_info {
                Some((_, addr)) if addr.is_ipv6() => format!("{id}-v6"),
                _ => format!("{id}-v4"),
            };

            Result::<_, crate::https::Error>::Ok((id, latency_map_key, sample_info))
        });
    }

    harvest_results(&mut joinset, total, private_pending, config).await
}

type RegionEntry<'a> = (RegionId, &'a ts_control::DerpRegion);
type OrderedRegions<'a> = (Vec<RegionEntry<'a>>, Vec<RegionEntry<'a>>);

/// Partition `map` into unbounded priority regions and deterministically ordered public regions,
/// placing valid unique `preferred_public` entries ahead of the remaining `BTreeMap` order.
fn order_regions<'a>(
    map: &'a DerpMap,
    config: &Config,
    preferred_public: &[RegionId],
) -> OrderedRegions<'a> {
    let mut priority = Vec::new();
    let mut public = Vec::with_capacity(map.len());
    let mut seen_public = std::collections::BTreeSet::new();

    for &id in preferred_public {
        let Some(region) = map.get(&id) else {
            continue;
        };
        if region.info.no_measure_no_home || id.0.get() >= 900 || config.priority_region == Some(id)
        {
            continue;
        }
        if seen_public.insert(id) {
            public.push((id, region));
        }
    }

    for (&id, region) in map {
        if region.info.no_measure_no_home {
            tracing::trace!(region_id = %id, "skip! region is no_measure_no_home");
            continue;
        }
        if id.0.get() >= 900 || config.priority_region == Some(id) {
            priority.push((id, region));
        } else if !seen_public.contains(&id) {
            public.push((id, region));
        }
    }

    (priority, public)
}

enum ProbeGate {
    Unbounded,
    PreAcquired(tokio::sync::OwnedSemaphorePermit),
    Queued(std::sync::Arc<tokio::sync::Semaphore>),
}

/// Gate `probe` by `ProbeGate`: priority probes run immediately (`Unbounded`), initial ordered
/// public probes keep their synchronously pre-acquired permit (`PreAcquired`), and overflow public
/// probes wait in `Queued`. Holding the permit is scoped to this call so aborted tasks release
/// their slots immediately.
async fn gated_probe<F>(gate: ProbeGate, probe: F) -> F::Output
where
    F: core::future::Future,
{
    let _permit = match gate {
        ProbeGate::Unbounded => None,
        ProbeGate::PreAcquired(permit) => Some(permit),
        ProbeGate::Queued(slots) => slots.acquire_owned().await.ok(),
    };
    probe.await
}

/// Bound a single region's latency probe by `probe_timeout`, collapsing its result to the
/// `(latency, remote)` pair `harvest_results` consumes. A black-holed server otherwise hangs on the
/// OS-default TCP connect timeout (minutes), which would consume the whole report budget; on timeout
/// the region is treated as having no reachable server (a failed probe), matching the
/// `measure_https_latency` -> `None` path. Generic over the probe future's `Server` so it doesn't
/// name the borrowed `ServerConnInfo` lifetime, and so the timeout behavior is unit-testable with a
/// virtual-time future (a real dial does not respect a paused clock).
async fn probe_with_timeout<Server, F>(
    id: RegionId,
    probe_timeout: Duration,
    probe: F,
) -> Option<(Duration, SocketAddr)>
where
    F: core::future::Future<Output = Option<(Duration, Server, SocketAddr)>>,
{
    match tokio::time::timeout(probe_timeout, probe).await {
        Ok(res) => res.map(|(dur, _info, addr)| (dur, addr)),
        Err(_elapsed) => {
            tracing::debug!(region_id = %id, ?probe_timeout, "region probe timed out");
            None
        }
    }
}

/// The probe-task result type spawned by [`measure_derp_map`]: `(region id, latency map key,
/// Some((latency, remote)) on success or None when no server was reachable)`, wrapped in the HTTPS
/// probe `Result`.
type ProbeResult = Result<(RegionId, String, Option<(Duration, SocketAddr)>), crate::https::Error>;

/// Harvest spawned region-probe results into a sorted [`RegionResult`] list, bounded three ways:
/// stop once `complete_threshold` results have arrived AND `min_timeout` elapsed (the fast path on a
/// healthy map), or when every probe completes, or — the hard backstop — when `report_timeout`
/// elapses. The last is what prevents a stall: the `complete_threshold`+`min_timeout` condition can
/// never be met by a map with fewer than `complete_threshold` reachable regions, so without the
/// deadline the loop would wait for the slowest probe, and a probe to a black-holed server hangs for
/// the OS-default connect timeout — stalling the latency-measurer actor that awaits this.
///
/// Split out of [`measure_derp_map`] so the deadline logic is unit-testable with virtual-time tasks
/// (a real network dial does not respect a paused clock).
async fn harvest_results(
    joinset: &mut tokio::task::JoinSet<ProbeResult>,
    capacity: usize,
    mut private_pending: usize,
    config: &Config,
) -> Vec<RegionResult> {
    let mut out = Vec::with_capacity(capacity);

    let process_joinset_result =
        |out: &mut Vec<RegionResult>,
         private_pending: &mut usize,
         ret: Result<ProbeResult, tokio::task::JoinError>| match ret {
            Ok(Ok((id, latency_map_key, sample))) => {
                if id.0.get() >= 900 || config.priority_region == Some(id) {
                    *private_pending = private_pending.saturating_sub(1);
                }
                if let Some((dur, addr)) = sample {
                    out.push(RegionResult {
                        latency: dur,
                        connected_remote: addr,
                        id,
                        latency_map_key,
                    });
                } else {
                    tracing::debug!(%id, "region had no reachable servers");
                }
            }
            Ok(Err(e)) => {
                tracing::debug!(error = %e, "measuring region failed");
            }
            Err(e) => {
                tracing::error!(error = %e, "failed to join");
            }
        };

    let mut timeout = core::pin::pin![tokio::time::sleep(config.min_timeout)];
    // Hard upper bound on the whole measurement (Go netcheck `ReportTimeout`). The loop's own
    // condition can only end on `complete_threshold` results plus `min_timeout`, or on every probe
    // completing — neither bounds a map with fewer than `complete_threshold` reachable regions whose
    // slowest probe hangs. This deadline guarantees the loop returns with whatever it has.
    let mut report_deadline = core::pin::pin![tokio::time::sleep(config.report_timeout)];

    while !(out.len() >= config.complete_threshold && timeout.is_elapsed() && private_pending == 0)
    {
        tokio::select! {
            ret = joinset.join_next() => {
                let Some(ret) = ret else {
                    break;
                };

                process_joinset_result(&mut out, &mut private_pending, ret);
            },
            // The `if !timeout.is_elapsed()` precondition is load-bearing: a completed `sleep`
            // polled again returns `Ready` immediately, so without the guard this arm would fire on
            // every iteration once `min_timeout` elapsed — busy-spinning at 100% CPU (and never
            // parking, so the report deadline below would never get a chance to fire) for the whole
            // window between `min_timeout` elapsing and the last probe completing. Disabling the arm
            // once elapsed lets the loop park on `join_next` + `report_deadline`.
            _ = &mut timeout, if !timeout.is_elapsed() => {},
            // No `is_elapsed` guard is needed on this arm precisely because it unconditionally
            // `break`s — a completed `report_deadline` is therefore never re-polled, so it can't
            // busy-spin the way the empty-bodied `timeout` arm above would. If this arm ever gains a
            // `continue` or loses the `break`, it MUST get the same `if !…is_elapsed()` guard.
            _ = &mut report_deadline => {
                tracing::debug!(
                    report_timeout = ?config.report_timeout,
                    collected = out.len(),
                    "derp-map measurement hit the report deadline; returning partial results"
                );
                break;
            },
        }
    }

    // If there are any more ready results available without waiting, add them.
    while let Some(x) = joinset.try_join_next() {
        process_joinset_result(&mut out, &mut private_pending, x);
    }

    out.sort();

    out
}

#[cfg(test)]
mod test {
    use super::*;

    /// Spawn `n` probe tasks that never resolve in virtual time (`sleep(1h)`), modelling regions
    /// whose dial hangs (a black-holed server). Virtual-time `sleep` respects the paused clock — a
    /// real network dial would not, which is why these tests drive `harvest_results` directly rather
    /// than `measure_derp_map`'s real `measure_https_latency` probes.
    fn hanging_joinset(n: usize) -> tokio::task::JoinSet<ProbeResult> {
        let mut js = tokio::task::JoinSet::new();
        for i in 0..n {
            js.spawn(async move {
                tokio::time::sleep(Duration::from_secs(3600)).await;
                // Never reached within the test's virtual-time horizon.
                Ok((
                    RegionId(core::num::NonZeroU32::new((i + 1) as u32).unwrap()),
                    format!("{}-v4", i + 1),
                    None,
                ))
            });
        }
        js
    }

    /// The report deadline bounds the harvest even when fewer than `complete_threshold` probes ever
    /// complete (the bug: the loop's `complete_threshold` + `min_timeout` condition is unsatisfiable
    /// with too few reachable regions, so without the deadline it waits for the slowest probe — and a
    /// black-holed connect hangs for the OS-default timeout, stalling the latency-measurer actor that
    /// awaits this). `start_paused` fires the deadline in virtual time. Without the `report_deadline`
    /// arm this test would hang (the tasks sleep for 1h), so it is a real regression guard.
    #[tokio::test(start_paused = true)]
    async fn report_deadline_bounds_hanging_probes() {
        // One hanging probe < the default complete_threshold of 3, so only the deadline can end it.
        let mut js = hanging_joinset(1);
        let config = Config {
            report_timeout: Duration::from_secs(5),
            probe_timeout: Duration::from_secs(30),
            ..Default::default()
        };

        let result = harvest_results(&mut js, 1, 0, &config).await;
        assert!(
            result.is_empty(),
            "hanging probes yield no results; the deadline returns an empty report"
        );
    }

    /// The genuine fast-path exit: the `out.len() >= complete_threshold && min_timeout elapsed`
    /// `while` condition (not the empty-joinset `join_next() -> None` break). To reach it the set
    /// must still be NON-empty when the threshold is met, so this spawns `complete_threshold` fast
    /// probes PLUS one that hangs past the deadline: the threshold is hit with the hanger still
    /// pending, the loop parks until `min_timeout` elapses, then the `while` condition exits — well
    /// before the report deadline, and without waiting on the hanger. This is the common-case path
    /// the deadline must not penalize.
    #[tokio::test(start_paused = true)]
    async fn fast_results_return_on_the_threshold_fast_path() {
        let mut js: tokio::task::JoinSet<ProbeResult> = tokio::task::JoinSet::new();
        for i in 0..3u32 {
            js.spawn(async move {
                Ok((
                    RegionId(core::num::NonZeroU32::new(i + 1).unwrap()),
                    format!("{}-v4", i + 1),
                    Some((Duration::from_millis(10 * u64::from(i + 1)), addr())),
                ))
            });
        }
        // A 4th probe that never resolves before the deadline keeps the set non-empty after the
        // first 3 are collected, forcing the exit through the threshold+min_timeout `while`
        // condition rather than the empty-set break.
        js.spawn(async {
            tokio::time::sleep(Duration::from_secs(3600)).await;
            Ok((
                RegionId(core::num::NonZeroU32::new(99).unwrap()),
                "99-v4".to_owned(),
                None,
            ))
        });

        let config = Config {
            complete_threshold: 3,
            min_timeout: Duration::from_millis(250),
            report_timeout: Duration::from_secs(5),
            ..Default::default()
        };

        let result = harvest_results(&mut js, 4, 0, &config).await;
        assert_eq!(
            result.len(),
            3,
            "the three fast probes are collected at the threshold"
        );
        // Sorted by latency (the Ord on RegionResult): region 1 (10ms) first.
        assert_eq!(
            result[0].id,
            RegionId(core::num::NonZeroU32::new(1).unwrap())
        );
    }

    /// `probe_with_timeout` (the per-region bound — the *other* half of the fix from the report
    /// deadline) abandons a hanging probe and reports it as a failed probe (`None`), in virtual
    /// time. Without the `tokio::time::timeout` wrapper this would hang on the 1h sleep.
    #[tokio::test(start_paused = true)]
    async fn probe_with_timeout_abandons_a_hanging_probe() {
        let id = RegionId(core::num::NonZeroU32::new(1).unwrap());
        // A probe future that never produces a result within the test horizon.
        let hanging = async {
            tokio::time::sleep(Duration::from_secs(3600)).await;
            Some((Duration::from_millis(1), "server", addr()))
        };

        let result = probe_with_timeout(id, Duration::from_secs(2), hanging).await;
        assert_eq!(
            result, None,
            "a probe that exceeds probe_timeout is a failed probe"
        );
    }

    /// `probe_with_timeout` passes through a probe that completes before the timeout, collapsing the
    /// `(latency, server, remote)` triple to the `(latency, remote)` pair the harvester consumes.
    #[tokio::test(start_paused = true)]
    async fn probe_with_timeout_passes_through_a_fast_probe() {
        let id = RegionId(core::num::NonZeroU32::new(1).unwrap());
        let fast = async { Some((Duration::from_millis(7), "server", addr())) };

        let result = probe_with_timeout(id, Duration::from_secs(5), fast).await;
        assert_eq!(result, Some((Duration::from_millis(7), addr())));
    }

    /// Mixed: some probes resolve fast, the rest hang. The fast ones are collected and the deadline
    /// caps the wait for the hangers — the harvest returns the partial set rather than blocking on
    /// the stuck probes (with `complete_threshold` above the number of fast results, so the fast
    /// path can't end it and the deadline must).
    #[tokio::test(start_paused = true)]
    async fn partial_results_returned_at_deadline_when_some_probes_hang() {
        let mut js: tokio::task::JoinSet<ProbeResult> = tokio::task::JoinSet::new();
        // Two fast successes...
        for i in 0..2u32 {
            js.spawn(async move {
                Ok((
                    RegionId(core::num::NonZeroU32::new(i + 1).unwrap()),
                    format!("{}-v4", i + 1),
                    Some((Duration::from_millis(20), addr())),
                ))
            });
        }
        // ...and one that hangs past the deadline.
        js.spawn(async {
            tokio::time::sleep(Duration::from_secs(3600)).await;
            Ok((
                RegionId(core::num::NonZeroU32::new(9).unwrap()),
                "9-v4".to_owned(),
                None,
            ))
        });

        let config = Config {
            // 3 required but only 2 will ever succeed → the fast path can't fire; the deadline must.
            complete_threshold: 3,
            report_timeout: Duration::from_secs(5),
            ..Default::default()
        };

        let result = harvest_results(&mut js, 3, 0, &config).await;
        assert_eq!(
            result.len(),
            2,
            "the two fast probes are returned; the hanger is dropped"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn slow_private_region_is_never_starved_by_fast_public_regions() {
        let mut js: tokio::task::JoinSet<ProbeResult> = tokio::task::JoinSet::new();
        for i in 1..=3u32 {
            js.spawn(async move {
                tokio::time::sleep(Duration::from_millis(10)).await;
                Ok((
                    RegionId(core::num::NonZeroU32::new(i).unwrap()),
                    format!("{i}-v4"),
                    Some((Duration::from_millis(10), addr())),
                ))
            });
        }
        js.spawn(async move {
            tokio::time::sleep(Duration::from_millis(350)).await;
            Ok((
                RegionId(core::num::NonZeroU32::new(901).unwrap()),
                "901-v4".to_owned(),
                Some((Duration::from_millis(45), addr())),
            ))
        });

        let config = Config {
            complete_threshold: 3,
            min_timeout: Duration::from_millis(100),
            report_timeout: Duration::from_secs(5),
            ..Default::default()
        };

        let result = harvest_results(&mut js, 4, 1, &config).await;
        assert!(
            result.iter().any(|r| r.id.0.get() == 901),
            "private Tier-1 region >= 900 must not be starved by complete_threshold + min_timeout"
        );
    }

    /// Public-region probes never run more than the configured number at once, but the limit is
    /// actually reached (so it is a real cap, not an accidental serialization to 1), and every
    /// probe still completes. This is the FD-spike regression guard: each in-flight probe holds a
    /// socket, so peak concurrency is what bounds the daemon's transient file-descriptor count.
    #[tokio::test(start_paused = true)]
    async fn public_probes_respect_the_concurrency_limit() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        let limit = Config::default().max_public_probes;
        assert_eq!(limit, 2, "default public probe concurrency must be 2");
        let slots = Arc::new(tokio::sync::Semaphore::new(limit));
        let in_flight = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));

        let mut js = tokio::task::JoinSet::new();
        for _ in 0..12 {
            let (slots, in_flight, peak) = (slots.clone(), in_flight.clone(), peak.clone());
            js.spawn(async move {
                gated_probe(ProbeGate::Queued(slots), async {
                    let now = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(now, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    in_flight.fetch_sub(1, Ordering::SeqCst);
                })
                .await;
            });
        }
        while js.join_next().await.is_some() {}

        assert_eq!(
            peak.load(Ordering::SeqCst),
            limit,
            "peak must reach, not exceed, the limit"
        );
        assert_eq!(in_flight.load(Ordering::SeqCst), 0, "all probes completed");
    }

    /// Priority regions (`Unbounded`) are never queued behind public probes: with every public
    /// slot held by a hanging probe, a priority probe still runs immediately, while another public
    /// probe stays blocked until a slot frees. This is what keeps Tier-1 home-region selection from
    /// being delayed by the limit.
    #[tokio::test(start_paused = true)]
    async fn priority_probe_is_not_queued_behind_public_probes() {
        use std::sync::Arc;

        let slots = Arc::new(tokio::sync::Semaphore::new(1));
        let pre = slots.clone().try_acquire_owned().unwrap();
        // Occupy the only public slot with a probe that hangs.
        let holder = tokio::spawn(gated_probe(ProbeGate::PreAcquired(pre), async {
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }));
        tokio::task::yield_now().await;
        assert_eq!(slots.available_permits(), 0, "the public slot is held");

        let priority = tokio::time::timeout(
            Duration::from_millis(10),
            gated_probe(ProbeGate::Unbounded, async { 7 }),
        )
        .await;
        assert_eq!(
            priority.ok(),
            Some(7),
            "a priority probe must not wait for a public slot"
        );

        let blocked = tokio::time::timeout(
            Duration::from_millis(10),
            gated_probe(ProbeGate::Queued(slots.clone()), async { 1 }),
        )
        .await;
        assert!(
            blocked.is_err(),
            "a second public probe must wait while the slot is held"
        );

        holder.abort();
        drop(holder.await);
        assert_eq!(
            slots.available_permits(),
            1,
            "an aborted probe releases its slot"
        );
    }

    #[test]
    fn order_regions_places_valid_unique_public_hints_first() {
        use ts_control::DerpRegion;

        let rid = |n: u32| RegionId(core::num::NonZeroU32::new(n).unwrap());
        let mk = |n: u32, nomap: bool| DerpRegion {
            info: ts_derp::RegionInfo {
                name: format!("Region {n}"),
                code: format!("r{n}"),
                no_measure_no_home: nomap,
            },
            servers: Vec::new(),
        };

        let mut map = DerpMap::new();
        for (id, nomap) in [
            (1, false),
            (2, false),
            (5, true),
            (10, false),
            (20, false),
            (50, false),
            (900, false),
            (901, false),
            (902, true),
        ] {
            map.insert(rid(id), mk(id, nomap));
        }

        let cfg = Config {
            priority_region: Some(rid(50)),
            ..Default::default()
        };
        // Includes unknown (999), priority (50, 900), no_measure_no_home (5, 902), and duplicates (20).
        let hints = [
            rid(20),
            rid(999),
            rid(50),
            rid(5),
            rid(900),
            rid(902),
            rid(20),
            rid(10),
        ];
        let (priority, public) = order_regions(&map, &cfg, &hints);

        let pri_ids: Vec<u32> = priority.into_iter().map(|(id, _)| id.0.get()).collect();
        let pub_ids: Vec<u32> = public.into_iter().map(|(id, _)| id.0.get()).collect();
        assert_eq!(pri_ids, vec![50, 900, 901]);
        assert_eq!(pub_ids, vec![20, 10, 1, 2]);
    }

    #[tokio::test(start_paused = true)]
    async fn preacquired_slots_prioritize_hinted_public_probes_deterministically() {
        use std::sync::{Arc, Mutex};

        let slots = Arc::new(tokio::sync::Semaphore::new(2));
        let started = Arc::new(Mutex::new(Vec::<u32>::new()));
        let release_notify = Arc::new(tokio::sync::Notify::new());

        let mut js = tokio::task::JoinSet::new();
        // Simulated ordered public list [20, 10, 1, 2]
        for id in [20u32, 10, 1, 2] {
            let gate = match slots.clone().try_acquire_owned() {
                Ok(permit) => ProbeGate::PreAcquired(permit),
                Err(_) => ProbeGate::Queued(slots.clone()),
            };
            let started = started.clone();
            let release_notify = release_notify.clone();
            js.spawn(async move {
                gated_probe(gate, async move {
                    started.lock().unwrap().push(id);
                    if id == 20 || id == 10 {
                        release_notify.notified().await;
                    }
                })
                .await;
            });
        }

        // Poll until both pre-acquired slots start, while queued tasks [1, 2] are still blocked.
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;
        {
            let mut got = started.lock().unwrap().clone();
            got.sort_unstable();
            assert_eq!(
                got,
                vec![10, 20],
                "only hinted regions 20 and 10 start before slots free"
            );
        }

        release_notify.notify_waiters();
        while js.join_next().await.is_some() {}

        let mut all = started.lock().unwrap().clone();
        all.sort_unstable();
        assert_eq!(all, vec![1, 2, 10, 20], "queued probes run once slots free");
        assert_eq!(slots.available_permits(), 2, "all permits released");
    }

    fn addr() -> SocketAddr {
        "203.0.113.1:443".parse().unwrap()
    }

    fn run_net_tests() -> bool {
        std::env::var("TS_RS_TEST_NET")
            .is_ok_and(|s| matches!(s.to_ascii_lowercase().as_str(), "1" | "true" | "on" | "yes"))
    }

    #[tracing_test::traced_test]
    #[tokio::test]
    async fn map() {
        if !run_net_tests() {
            return;
        }

        let map = load_derp_map().await;
        let result = measure_derp_map(&map, &Default::default()).await;

        tracing::info!("measured latencies:\n{result:#?}");
    }

    async fn load_derp_map() -> DerpMap {
        use ts_http_util::{ClientExt as _, EmptyBody, ResponseExt as _};

        const DERP_MAP_URL: &str = "https://login.tailscale.com/derpmap/default";

        let url: url::Url = DERP_MAP_URL.parse().unwrap();
        let client = ts_http_util::http2::connect_tls::<EmptyBody>(&url)
            .await
            .unwrap();
        let body = client
            .get(&url, [])
            .await
            .unwrap()
            .collect_bytes_limited(4 << 20)
            .await
            .unwrap();

        let map = serde_json::from_slice::<ts_control_serde::DerpMap>(&body).unwrap();

        ts_control::convert_derp_map(&map).collect()
    }
}
