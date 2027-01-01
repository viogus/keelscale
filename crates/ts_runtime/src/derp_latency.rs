use std::sync::Arc;

use ts_netcheck::RegionResult;

use crate::{
    Error,
    actor::{Actor, ActorRef, Context, Message},
    env::Env,
};

#[derive(Clone)]
pub struct DerpLatencyMeasurement {
    pub(crate) seq: u64,
    pub measurement: Arc<Vec<RegionResult>>,
}

/// Bus request to re-measure DERP latency **now**, against the most recently seen derp map.
///
/// Published by the [`NetmonSupervisor`](crate::netmon::NetmonSupervisor) on a coalesced link
/// change: today the measurer only re-measures when control pushes a *new* derp map, so without
/// this a Wi-Fi switch / sleep-wake would leave the home-region selection (driven downstream off
/// `DerpLatencyMeasurement`) stale until the next map arrives. This keeps the decoupled bus
/// architecture — the supervisor needs no `ActorRef<DerpLatencyMeasurer>`, it just publishes this
/// onto the same bus the measurer already subscribes to. A no-op if no derp map has been seen yet
/// (there is nothing to measure against).
#[derive(Clone, Copy, Debug)]
pub struct MeasureNow;

/// Direct request to run an immediate DERP-latency measurement and publish the result before
/// returning, used by `keel netcheck`.
#[derive(Clone, Copy, Debug)]
pub struct RunNetcheckNow;

/// Periodic DERP latency re-measurement interval (Go `netcheck` `fullReportInterval` = 5m).
/// Interface changes (`netmon`) and home DERP disconnects (`multiderp`) still trigger immediate
/// `MeasureNow` re-measurements, avoiding idle wakeups and log churn every 25s.
pub(crate) const PERIODIC_MEASURE_INTERVAL: core::time::Duration =
    core::time::Duration::from_secs(300);

/// Faster retry cadence used only while no home DERP region has been selected yet (e.g. when a
/// co-located `keel-derper` or WAN interface comes up shortly after `keelscaled` boots).
const HOMELESS_RETRY_INTERVAL: core::time::Duration = core::time::Duration::from_secs(15);

const PUBLIC_CHALLENGER_MARGIN: core::time::Duration = core::time::Duration::from_millis(15);

#[derive(Default, Debug, Clone)]
struct PublicProbeTracker {
    best_public: Option<ts_derp::RegionId>,
    pending_challenger: Option<ts_derp::RegionId>,
    probed_challenger: Option<ts_derp::RegionId>,
    /// One-shot Slot-1 bridge protecting a newly promoted or cold-start selected public region
    /// against asynchronous `home_region_rx` update lag on back-to-back sweeps.
    transition_guard: Option<ts_derp::RegionId>,
    cursor: usize,
}

impl PublicProbeTracker {
    fn append_rotated(
        list: &[ts_derp::RegionId],
        step: usize,
        cursor: &mut usize,
        hints: &mut Vec<ts_derp::RegionId>,
    ) {
        if list.is_empty() {
            return;
        }
        let start = *cursor % list.len();
        *cursor = (start + (step % list.len())) % list.len();
        hints.extend_from_slice(&list[start..]);
        hints.extend_from_slice(&list[..start]);
    }

    /// Build the ordered public-region hint list for `measure_derp_map_with_hints`, pinning the
    /// authoritative active Tier-2 `home_region` (or `best_public` standby fallback) in Slot 0,
    /// scheduling any 1-sweep challenger or mailbox-lag transition bridge in Slot 1 (`slots >= 2`),
    /// and advancing `cursor` round-robin across remaining public regions without drifting when no
    /// concurrent exploration slot exists.
    fn next_hints(
        &mut self,
        derp_map: &ts_control::DerpMap,
        priority_region: Option<ts_derp::RegionId>,
        active_home: Option<ts_derp::RegionId>,
        max_public_probes: usize,
    ) -> Vec<ts_derp::RegionId> {
        let eligible: Vec<ts_derp::RegionId> = derp_map
            .iter()
            .filter_map(|(&id, region)| {
                (!region.info.no_measure_no_home && id.0.get() < 900 && Some(id) != priority_region)
                    .then_some(id)
            })
            .collect();
        if eligible.is_empty() {
            self.pending_challenger = None;
            self.probed_challenger = None;
            self.transition_guard = None;
            return Vec::new();
        }

        let slots = max_public_probes.clamp(1, tokio::sync::Semaphore::MAX_PERMITS);
        let pinned = active_home
            .filter(|id| eligible.binary_search(id).is_ok())
            .or_else(|| {
                self.best_public
                    .filter(|id| eligible.binary_search(id).is_ok())
            });
        let challenger = self
            .pending_challenger
            .take()
            .filter(|&c| Some(c) != pinned && eligible.binary_search(&c).is_ok());
        let transition = self
            .transition_guard
            .take()
            .filter(|&t| Some(t) != pinned && eligible.binary_search(&t).is_ok());

        let mut hints = Vec::with_capacity(eligible.len());
        if let Some(pin) = pinned {
            hints.push(pin);
            let slot1 = if slots >= 2 {
                if let Some(chal) = challenger {
                    self.probed_challenger = Some(chal);
                    Some(chal)
                } else {
                    self.probed_challenger = None;
                    transition
                }
            } else {
                self.probed_challenger = None;
                None
            };
            if let Some(s1) = slot1 {
                hints.push(s1);
            }
            let reserved = if slot1.is_some() { 2 } else { 1 };
            let explore_slots = slots.saturating_sub(reserved);
            let others: Vec<ts_derp::RegionId> = eligible
                .into_iter()
                .filter(|&id| id != pin && Some(id) != slot1)
                .collect();
            Self::append_rotated(&others, explore_slots, &mut self.cursor, &mut hints);
        } else {
            self.probed_challenger = None;
            Self::append_rotated(&eligible, slots, &mut self.cursor, &mut hints);
        }

        hints
    }

    /// Update sticky `best_public`, one-shot `pending_challenger`, and `transition_guard` from a
    /// sorted sweep result, mirroring `ControlRunner`'s 15 ms failback margin + 2-sweep streak
    /// while guarding cold-start and transition windows against async `home_region_rx` lag.
    fn observe_results(
        &mut self,
        latencies: &[RegionResult],
        priority_region: Option<ts_derp::RegionId>,
        active_home: Option<ts_derp::RegionId>,
    ) {
        let just_probed_challenger = self.probed_challenger.take();
        let is_eligible_pub =
            |id: &ts_derp::RegionId| id.0.get() < 900 && Some(*id) != priority_region;
        let fastest = latencies.iter().find(|r| is_eligible_pub(&r.id));
        let Some(fastest) = fastest else {
            self.best_public = None;
            self.pending_challenger = None;
            self.transition_guard = None;
            return;
        };

        // Cold-start alignment (`active_home == None`): ControlRunner selects the fastest region in
        // 1 cycle with zero hysteresis, so track `fastest` directly and guard `prev` for 1 sweep
        // in case ControlRunner already selected `prev` before its subscription attached.
        let Some(active_pub_home) = active_home.filter(is_eligible_pub) else {
            if active_home.is_none() {
                let prev = self.best_public.filter(is_eligible_pub);
                self.best_public = Some(fastest.id);
                self.pending_challenger = None;
                self.transition_guard = prev.filter(|&p| p != fastest.id);
                return;
            }
            // Tier-1 active_home (`>= 900` or `priority_region`): maintain standby `best_public`
            // hysteresis independently below.
            let ref_id = self.best_public.filter(is_eligible_pub);
            let ref_res = ref_id.and_then(|id| latencies.iter().find(|r| r.id == id));
            self.observe_warm(fastest, ref_res, just_probed_challenger, None);
            return;
        };

        let ref_res = latencies.iter().find(|r| r.id == active_pub_home);
        self.observe_warm(
            fastest,
            ref_res,
            just_probed_challenger,
            Some(active_pub_home),
        );
    }

    fn observe_warm(
        &mut self,
        fastest: &RegionResult,
        ref_res: Option<&RegionResult>,
        just_probed_challenger: Option<ts_derp::RegionId>,
        active_pub_home: Option<ts_derp::RegionId>,
    ) {
        let Some(ref_res) = ref_res else {
            // Reference public home missed/dropped: ControlRunner fails over in 1 cycle to
            // `fastest`, so arm a 1-sweep `transition_guard` in case a queued MeasureNow runs
            // before `home_region_rx` updates away from `active_pub_home`.
            self.best_public = Some(fastest.id);
            self.pending_challenger = None;
            self.transition_guard = active_pub_home
                .filter(|&h| h != fastest.id)
                .map(|_| fastest.id);
            return;
        };

        if fastest.id != ref_res.id
            && ref_res.latency.saturating_sub(fastest.latency) >= PUBLIC_CHALLENGER_MARGIN
        {
            if just_probed_challenger == Some(fastest.id) {
                // 2nd consecutive >=15ms win confirmed: promote `best_public` without re-arming
                // `pending_challenger`, and arm a 1-sweep `transition_guard` if `active_home` still
                // points to `ref_res.id` so a rapid next sweep keeps `fastest.id` in Slot 1 while
                // ControlRunner updates `home_region_rx`.
                self.best_public = Some(fastest.id);
                self.pending_challenger = None;
                self.transition_guard = active_pub_home
                    .filter(|&h| h != fastest.id)
                    .map(|_| fastest.id);
            } else if self.best_public == Some(fastest.id) {
                // Already promoted & bridged on the preceding sweeps while ControlRunner kept
                // `active_pub_home` via `best_recent`: yield Slot 1 back to round-robin discovery.
                self.pending_challenger = None;
                self.transition_guard = None;
            } else {
                if self.best_public.is_none() {
                    self.best_public = Some(ref_res.id);
                }
                self.pending_challenger = Some(fastest.id);
                self.transition_guard = None;
            }
        } else {
            self.best_public = Some(ref_res.id);
            self.pending_challenger = None;
            self.transition_guard = None;
        }
    }
}

pub struct DerpLatencyMeasurer {
    env: Env,
    /// Optional configured preferred DERP region passed from startup config so probes wait for it.
    priority_region: Option<ts_derp::RegionId>,
    /// Authoritative DERP home region published by `ControlRunner` so active Tier-2 homes remain
    /// pinned in Slot 0 across bounded public sweeps.
    home_region_rx: tokio::sync::watch::Receiver<Option<ts_derp::RegionId>>,
    /// Sticky standby public-region tracker and round-robin discovery state.
    probe_tracker: PublicProbeTracker,
    /// Monotonic sweep sequence stamped onto published measurements for `ControlRunner`
    /// deduplication and stale-sweep rejection.
    sweep_seq: u64,
    /// The most recently observed derp map, cached so [`MeasureNow`] can re-measure on demand
    /// (e.g. after a link change) without waiting for control to push a fresh map. `None` until the
    /// first map arrives. Cloning a [`ts_control::DerpMap`] (a `BTreeMap`) is cheap relative to the
    /// network measurement it gates.
    last_derp_map: Option<ts_control::DerpMap>,
    periodic_task: Option<tokio::task::JoinHandle<()>>,
}

impl DerpLatencyMeasurer {
    /// Run a DERP-latency measurement against `derp_map` and publish the result on the bus,
    /// returning `(shared_arc, seq)` so callers (`Runtime::netcheck_now`) can pass it to
    /// `ApplyDerpMeasurement` without triggering duplicate application or stale overwrites.
    async fn measure_and_publish(
        &mut self,
        derp_map: &ts_control::DerpMap,
    ) -> (Arc<Vec<RegionResult>>, u64) {
        let cfg = ts_netcheck::Config {
            priority_region: self.priority_region,
            ..Default::default()
        };
        let active_home = *self.home_region_rx.borrow();
        let hints = self.probe_tracker.next_hints(
            derp_map,
            self.priority_region,
            active_home,
            cfg.max_public_probes,
        );
        let latencies = ts_netcheck::measure_derp_map_with_hints(derp_map, &cfg, &hints).await;
        self.probe_tracker
            .observe_results(&latencies, self.priority_region, active_home);

        self.sweep_seq = self.sweep_seq.saturating_add(1);
        let seq = self.sweep_seq;
        tracing::trace!(seq, ?latencies, "measurement complete");

        let shared = Arc::new(latencies);
        if let Err(e) = self
            .env
            .publish(DerpLatencyMeasurement {
                seq,
                measurement: shared.clone(),
            })
            .await
        {
            tracing::error!(error = %e, "publishing");
        };
        (shared, seq)
    }
}

impl Actor for DerpLatencyMeasurer {
    type Args = (
        Env,
        Option<u16>,
        tokio::sync::watch::Receiver<Option<ts_derp::RegionId>>,
    );
    type Error = Error;

    async fn on_start(
        (env, preferred_derp, home_region_rx): Self::Args,
        slf: ActorRef<Self>,
    ) -> Result<Self, Self::Error> {
        let priority_region = preferred_derp
            .and_then(|id| core::num::NonZeroU32::new(u32::from(id)))
            .map(ts_derp::RegionId);
        env.subscribe::<Arc<ts_control::StateUpdate>>(&slf).await?;
        // Also listen for on-demand re-measure requests (the supervisor publishes `MeasureNow` on a
        // link change). Same bus, no extra ActorRef threading.
        env.subscribe::<MeasureNow>(&slf).await?;

        let weak = slf.downgrade();
        let mut shutdown = env.shutdown.clone();
        let home_rx = home_region_rx.clone();
        let periodic_task = tokio::spawn(async move {
            loop {
                let wait = if home_rx.borrow().is_none() {
                    HOMELESS_RETRY_INTERVAL
                } else {
                    PERIODIC_MEASURE_INTERVAL
                };
                tokio::select! {
                    _ = shutdown.changed() => break,
                    () = tokio::time::sleep(wait) => {
                        let Some(actor) = weak.upgrade() else {
                            break;
                        };
                        if actor.tell(MeasureNow).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });

        tracing::trace!("derp latency measurer running");

        Ok(Self {
            env,
            priority_region,
            home_region_rx,
            probe_tracker: PublicProbeTracker::default(),
            sweep_seq: 0,
            last_derp_map: None,
            periodic_task: Some(periodic_task),
        })
    }
}

impl Drop for DerpLatencyMeasurer {
    fn drop(&mut self) {
        if let Some(task) = self.periodic_task.take() {
            task.abort();
        }
    }
}

impl Message<Arc<ts_control::StateUpdate>> for DerpLatencyMeasurer {
    type Reply = ();

    async fn handle(
        &mut self,
        state_update: Arc<ts_control::StateUpdate>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let Some(derp_map) = &state_update.derp else {
            return;
        };

        tracing::trace!("new derp map: beginning measurement");

        // Cache the map so a later `MeasureNow` (link change) can re-measure against it without a
        // fresh map from control.
        self.last_derp_map = Some(derp_map.clone());

        drop(self.measure_and_publish(derp_map).await);
    }
}

impl Message<MeasureNow> for DerpLatencyMeasurer {
    type Reply = ();

    async fn handle(&mut self, _msg: MeasureNow, _ctx: &mut Context<Self, Self::Reply>) {
        let Some(derp_map) = self.last_derp_map.clone() else {
            // No derp map seen yet — nothing to measure against. The next new-map update will
            // measure and cache; a subsequent `MeasureNow` will then have a map.
            tracing::trace!("MeasureNow with no cached derp map; skipping on-demand re-measure");
            return;
        };

        tracing::trace!("on-demand re-measure (MeasureNow) against cached derp map");

        drop(self.measure_and_publish(&derp_map).await);
    }
}

impl Message<RunNetcheckNow> for DerpLatencyMeasurer {
    type Reply = (Arc<Vec<RegionResult>>, u64);

    async fn handle(
        &mut self,
        _msg: RunNetcheckNow,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let Some(derp_map) = self.last_derp_map.clone() else {
            return (Arc::new(Vec::new()), 0);
        };
        tracing::debug!("on-demand RunNetcheckNow against cached derp map");
        self.measure_and_publish(&derp_map).await
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::sync::watch;

    use super::*;
    use crate::actor::Spawn as _;

    /// A minimal `ForwarderConfig` for standing up an `Env` in these bus tests (mirrors the inline
    /// configs the sibling actor tests use; nothing here depends on the forwarding fields).
    fn forwarder_cfg() -> crate::env::ForwarderConfig {
        crate::env::ForwarderConfig {
            accept_routes: false,
            snat_subnet_routes: true,
            accept_dns: true,
            exit_node: None,
            forward_routes: vec![],
            forward_tcp_ports: vec![],
            forward_udp_ports: vec![],
            forward_all_ports: false,
            forward_exit_egress: false,
            block_incoming: false,
            exit_node_allow_host_lan: false,
            exit_proxy: None,
            exit_node_dns: None,
            peerapi_port: None,
            enable_ipv6: false,
            wireguard_listen_port: None,
            wireguard_port_pinned: false,
            network_monitor: false,
            port_mapper: None,
            persistent_keepalive_interval: None,
        }
    }

    /// A `StateUpdate` carrying only an (empty) derp map. An empty derp map measures instantly (no
    /// regions to probe), so this exercises the cache + publish path without any network.
    fn derp_update() -> Arc<ts_control::StateUpdate> {
        Arc::new(ts_control::StateUpdate {
            session_handle: None,
            seq: 0,
            keep_alive: false,
            new_map_session: false,
            derp: Some(ts_control::DerpMap::new()),
            node: None,
            peer_update: None,
            peer_patches: Vec::new(),
            user_profiles: Vec::new(),
            ping: None,
            packetfilter: None,
            cap_grants: None,
            pop_browser_url: None,
            dial_plan: None,
            dns_config: None,
            online_change: Default::default(),
            peer_seen_change: Default::default(),
            control_time: None,
            health: None,
            display_messages: Default::default(),
            packetfilter_overflow: false,
            cap_grants_overflow: false,
            ..Default::default()
        })
    }

    /// Feeding a derp map then publishing `MeasureNow` produces a SECOND `DerpLatencyMeasurement`
    /// (the on-demand re-measure fires against the cached map). With an empty derp map the
    /// measurement completes immediately (no regions to probe), so this exercises the cache + the
    /// `MeasureNow` re-publish without any network.
    #[tokio::test]
    async fn measure_now_re_publishes_against_cached_map() {
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let env = Env::new(ts_keys::NodeState::generate(), shutdown_rx, forwarder_cfg());

        // A tap actor that counts published DerpLatencyMeasurements.
        let counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let tap = MeasurementTap::spawn((env.clone(), counter.clone()));
        env.subscribe::<DerpLatencyMeasurement>(&tap).await.unwrap();

        let (_home_tx, home_rx) = watch::channel(None);
        let measurer = DerpLatencyMeasurer::spawn((env.clone(), None, home_rx));

        // Push an (empty) derp map: this measures + publishes once and caches the map.
        measurer
            .tell(derp_update())
            .await
            .expect("state update delivered to measurer");

        // Wait for the first publish to land at the tap.
        wait_until(&counter, 1, "first measurement (new derp map)").await;

        // Now publish MeasureNow on the bus: the measurer must re-measure against the cached map
        // and publish a second measurement.
        env.publish(MeasureNow).await.unwrap();
        wait_until(&counter, 2, "second measurement (MeasureNow re-measure)").await;
    }

    /// `MeasureNow` with no derp map ever seen is a no-op: no measurement is published.
    #[tokio::test]
    async fn measure_now_without_cached_map_is_noop() {
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let env = Env::new(ts_keys::NodeState::generate(), shutdown_rx, forwarder_cfg());

        let counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let tap = MeasurementTap::spawn((env.clone(), counter.clone()));
        env.subscribe::<DerpLatencyMeasurement>(&tap).await.unwrap();

        let (_home_tx, home_rx) = watch::channel(None);
        let _measurer = DerpLatencyMeasurer::spawn((env.clone(), None, home_rx));

        env.publish(MeasureNow).await.unwrap();

        // Give the bus + actor time to (not) publish. A short sleep is enough: with no cached map
        // the handler returns without publishing.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            counter.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "MeasureNow with no cached derp map must not publish a measurement"
        );
    }

    /// Counts `DerpLatencyMeasurement`s published on the bus.
    struct MeasurementTap {
        count: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl Actor for MeasurementTap {
        type Args = (Env, Arc<std::sync::atomic::AtomicUsize>);
        type Error = Error;

        async fn on_start(
            (_env, count): Self::Args,
            _slf: ActorRef<Self>,
        ) -> Result<Self, Self::Error> {
            Ok(Self { count })
        }
    }

    impl Message<DerpLatencyMeasurement> for MeasurementTap {
        type Reply = ();

        async fn handle(
            &mut self,
            _msg: DerpLatencyMeasurement,
            _ctx: &mut Context<Self, Self::Reply>,
        ) {
            self.count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// Poll `counter` until it reaches `want` or a generous timeout elapses (the bus + actor mailbox
    /// hops are async). Fails the test with `what` on timeout rather than hanging.
    async fn wait_until(counter: &std::sync::atomic::AtomicUsize, want: usize, what: &str) {
        for _ in 0..200 {
            if counter.load(std::sync::atomic::Ordering::SeqCst) >= want {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!(
            "timed out waiting for {what}: count={} want={want}",
            counter.load(std::sync::atomic::Ordering::SeqCst)
        );
    }

    fn test_derp_map(entries: &[(u32, bool)]) -> ts_control::DerpMap {
        let mut map = ts_control::DerpMap::new();
        for &(id, no_measure_no_home) in entries {
            let rid = ts_derp::RegionId(core::num::NonZeroU32::new(id).unwrap());
            map.insert(
                rid,
                ts_control::DerpRegion {
                    info: ts_derp::RegionInfo {
                        name: format!("Region {id}"),
                        code: format!("r{id}"),
                        no_measure_no_home,
                    },
                    servers: Vec::new(),
                },
            );
        }
        map
    }

    fn test_result(id: u32, ms: u64) -> RegionResult {
        RegionResult {
            latency: Duration::from_millis(ms),
            id: ts_derp::RegionId(core::num::NonZeroU32::new(id).unwrap()),
            latency_map_key: format!("{id}-v4"),
            connected_remote: "203.0.113.1:443".parse().unwrap(),
        }
    }

    fn ids(hints: &[ts_derp::RegionId]) -> Vec<u32> {
        hints.iter().map(|r| r.0.get()).collect()
    }

    #[test]
    fn tracker_cold_start_steps_round_robin_and_wraps() {
        let map = test_derp_map(&[
            (1, false),
            (2, false),
            (3, false),
            (4, false),
            (5, false),
            (900, false),
        ]);
        let mut tracker = PublicProbeTracker::default();

        assert_eq!(
            ids(&tracker.next_hints(&map, None, None, 2)),
            vec![1, 2, 3, 4, 5]
        );
        assert_eq!(
            ids(&tracker.next_hints(&map, None, None, 2)),
            vec![3, 4, 5, 1, 2]
        );
        assert_eq!(
            ids(&tracker.next_hints(&map, None, None, 2)),
            vec![5, 1, 2, 3, 4]
        );
        assert_eq!(
            ids(&tracker.next_hints(&map, None, None, 2)),
            vec![2, 3, 4, 5, 1]
        );
    }

    #[test]
    fn tracker_warm_hysteresis_and_empty_reset() {
        let map = test_derp_map(&[
            (1, false),
            (2, false),
            (3, false),
            (4, false),
            (5, false),
            (901, false),
        ]);
        let rid2 = ts_derp::RegionId(core::num::NonZeroU32::new(2).unwrap());
        let rid5 = ts_derp::RegionId(core::num::NonZeroU32::new(5).unwrap());
        let tier1_home = Some(ts_derp::RegionId(core::num::NonZeroU32::new(901).unwrap()));
        let mut tracker = PublicProbeTracker::default();

        // Initial cold sweep establishes region 2 as best public (ignoring faster 901).
        tracker.observe_results(
            &[test_result(901, 5), test_result(2, 60), test_result(1, 70)],
            None,
            tier1_home,
        );
        assert_eq!(tracker.best_public, Some(rid2));

        // 1-sweep sub-15ms faster challenger (3 at 50ms vs 2 at 60ms) must NOT displace 2 or arm challenger.
        let h1 = tracker.next_hints(&map, None, tier1_home, 2);
        assert_eq!(ids(&h1), vec![2, 1, 3, 4, 5]);
        tracker.observe_results(
            &[test_result(901, 5), test_result(3, 50), test_result(2, 60)],
            None,
            tier1_home,
        );
        assert_eq!(tracker.best_public, Some(rid2));
        assert_eq!(tracker.pending_challenger, None);

        // Cursor continues round-robin without skipping: Slot 1 moves to region 3 (cursor was 1 -> 2, others=[1,3,4,5]).
        let h2 = tracker.next_hints(&map, None, tier1_home, 2);
        assert_eq!(ids(&h2), vec![2, 3, 4, 5, 1]);

        // 1-sweep >=15ms faster spike (3 at 40ms vs 2 at 60ms) keeps 2 in Slot 0 and schedules 3 for confirmation in Slot 1.
        tracker.observe_results(&[test_result(3, 40), test_result(2, 60)], None, tier1_home);
        assert_eq!(tracker.best_public, Some(rid2));
        let confirm = tracker.next_hints(&map, None, tier1_home, 2);
        assert_eq!(ids(&confirm), vec![2, 3, 5, 1, 4]);

        // False alarm on confirmation (2 wins back): 2 stays pinned and round-robin resumes cleanly from cursor (4).
        tracker.observe_results(&[test_result(2, 58), test_result(3, 62)], None, tier1_home);
        assert_eq!(tracker.best_public, Some(rid2));
        assert_eq!(
            ids(&tracker.next_hints(&map, None, tier1_home, 2)),
            vec![2, 4, 5, 1, 3]
        );

        // Genuine 2-sweep >=15ms challenger (5 at 35ms): Sweep 1 arms 5, Slot 1 probes 5, Sweep 2 promotes 5.
        tracker.observe_results(&[test_result(5, 35), test_result(2, 60)], None, tier1_home);
        assert_eq!(
            ids(&tracker.next_hints(&map, None, tier1_home, 2))[0..2],
            [2, 5]
        );
        tracker.observe_results(&[test_result(5, 36), test_result(2, 60)], None, tier1_home);
        assert_eq!(tracker.best_public, Some(rid5));
        assert_eq!(tracker.pending_challenger, None);

        // No public region answers (only Tier-1 or empty): resets best_public to None.
        tracker.observe_results(&[test_result(901, 5)], None, tier1_home);
        assert_eq!(tracker.best_public, None);
        tracker.observe_results(&[], None, tier1_home);
        assert_eq!(tracker.best_public, None);
    }

    #[test]
    fn tracker_honors_active_home_and_guards_transition_and_cold_start_lags() {
        let map = test_derp_map(&[(1, false), (2, false), (3, false), (4, false), (901, false)]);
        let home_a = ts_derp::RegionId(core::num::NonZeroU32::new(1).unwrap());
        let rid2 = ts_derp::RegionId(core::num::NonZeroU32::new(2).unwrap());
        let tier1_home = ts_derp::RegionId(core::num::NonZeroU32::new(901).unwrap());
        let mut tracker = PublicProbeTracker {
            best_public: Some(rid2),
            ..Default::default()
        };

        // Authoritative Tier-2 active_home beats stale best_public for Slot 0, and Sweep 1 aligns best_public.
        let h1 = tracker.next_hints(&map, None, Some(home_a), 2);
        assert_eq!(ids(&h1)[0], 1);
        tracker.observe_results(&[test_result(1, 60)], None, Some(home_a));
        assert_eq!(tracker.best_public, Some(home_a));

        // Challenger 2 beats active_home 1 by >=15ms once -> scheduled for confirmation in Slot 1.
        tracker.observe_results(
            &[test_result(2, 40), test_result(1, 60)],
            None,
            Some(home_a),
        );
        assert_eq!(
            ids(&tracker.next_hints(&map, None, Some(home_a), 2))[0..2],
            [1, 2]
        );

        // Warm 2nd consecutive win promotes best_public=2 and sets 1-sweep transition_guard=Some(2).
        // If rapid Sweep 3 fires while `active_home` still shows stale `home_a=1`, [1, 2] stay in Slots 0..2.
        tracker.observe_results(
            &[test_result(2, 41), test_result(1, 60)],
            None,
            Some(home_a),
        );
        assert_eq!(tracker.pending_challenger, None);
        assert_eq!(tracker.best_public, Some(rid2));
        let lag_sweep = tracker.next_hints(&map, None, Some(home_a), 2);
        assert_eq!(ids(&lag_sweep)[0..2], [1, 2]);

        // Next sweep (transition_guard consumed) resumes round-robin without Slot-1 starvation even if
        // smoothed history kept `active_home=1`. Further >=15ms raw wins by already-promoted R2 also
        // stay yielded until a non-R2 sweep realigns `best_public` back to R1.
        let post_lag = tracker.next_hints(&map, None, Some(home_a), 2);
        assert_eq!(ids(&post_lag)[0], 1);
        assert_eq!(ids(&post_lag)[1], 3);
        tracker.observe_results(
            &[test_result(2, 41), test_result(1, 60)],
            None,
            Some(home_a),
        );
        assert_eq!(tracker.pending_challenger, None);
        assert_eq!(tracker.transition_guard, None);
        assert_eq!(
            ids(&tracker.next_hints(&map, None, Some(home_a), 2))[0..2],
            [1, 4]
        );
        // Once R2 no longer leads raw latencies, best_public realigns to active_home R1.
        tracker.observe_results(
            &[test_result(1, 55), test_result(4, 60)],
            None,
            Some(home_a),
        );
        assert_eq!(tracker.best_public, Some(home_a));

        // Dead-home 1-cycle failover (active_home=1 missing from latencies, R2 fastest): arms
        // transition_guard=Some(2) so a rapid Sweep 3 before home_region_rx updates schedules [1, 2].
        let rid3 = ts_derp::RegionId(core::num::NonZeroU32::new(3).unwrap());
        let mut dead_home = PublicProbeTracker {
            best_public: Some(home_a),
            ..Default::default()
        };
        dead_home.observe_results(
            &[test_result(2, 50), test_result(3, 70)],
            None,
            Some(home_a),
        );
        assert_eq!(dead_home.best_public, Some(rid2));
        assert_eq!(dead_home.transition_guard, Some(rid2));
        assert_eq!(
            ids(&dead_home.next_hints(&map, None, Some(home_a), 2))[0..2],
            [1, 2]
        );
        assert_eq!(dead_home.transition_guard, None);
        assert_ne!(dead_home.best_public, Some(rid3));

        // Tier-1 active_home (>= 900) does NOT hijack Slot 0 from standby best_public (2).
        let mut t_tier1 = PublicProbeTracker {
            best_public: Some(rid2),
            ..Default::default()
        };
        assert_eq!(
            ids(&t_tier1.next_hints(&map, None, Some(tier1_home), 2))[0],
            2
        );

        // Cold-start alignment (`active_home == None`): 1st sweep sets R1 (60ms); 2nd sweep sees R2 (50ms)
        // -> promotes R2 immediately and guards R1 in Slot 1 for 1 sweep in case ControlRunner already picked R1.
        let mut cold = PublicProbeTracker::default();
        cold.observe_results(&[test_result(1, 60)], None, None);
        assert_eq!(cold.best_public, Some(home_a));
        cold.observe_results(&[test_result(2, 50), test_result(1, 60)], None, None);
        assert_eq!(cold.best_public, Some(rid2));
        assert_eq!(ids(&cold.next_hints(&map, None, None, 2))[0..2], [2, 1]);
        assert_eq!(cold.transition_guard, None);
        // Subsequent sweeps resume normal round-robin exploration across [1, 3, 4].
        assert_eq!(ids(&cold.next_hints(&map, None, None, 2))[0..2], [2, 1]);
        assert_eq!(ids(&cold.next_hints(&map, None, None, 2))[0..2], [2, 3]);
    }

    #[test]
    fn tracker_edge_cases_empty_single_priority_slot1_and_max_permits() {
        let rid2 = ts_derp::RegionId(core::num::NonZeroU32::new(2).unwrap());
        let rid3 = ts_derp::RegionId(core::num::NonZeroU32::new(3).unwrap());
        let tier1_home = Some(ts_derp::RegionId(core::num::NonZeroU32::new(900).unwrap()));
        let mut tracker = PublicProbeTracker::default();

        // Eligible len == 0 clears pending_challenger & transition_guard cleanly.
        let empty = test_derp_map(&[]);
        tracker.pending_challenger = Some(rid2);
        tracker.transition_guard = Some(rid3);
        assert!(tracker.next_hints(&empty, None, Some(rid2), 2).is_empty());
        assert_eq!(tracker.pending_challenger, None);
        assert_eq!(tracker.transition_guard, None);

        let no_pub = test_derp_map(&[(2, true), (3, false), (900, false)]);
        tracker.best_public = Some(rid2);
        assert!(
            tracker
                .next_hints(&no_pub, Some(rid3), Some(rid2), 2)
                .is_empty()
        );

        // Priority region excluded cleanly even if previously cached as best_public.
        let pri_map = test_derp_map(&[(1, false), (2, false), (3, false), (900, false)]);
        tracker.best_public = Some(rid3);
        let h_pri = tracker.next_hints(&pri_map, Some(rid3), tier1_home, 2);
        assert_eq!(ids(&h_pri), vec![1, 2]);
        tracker.observe_results(
            &[test_result(3, 1), test_result(900, 2), test_result(2, 50)],
            Some(rid3),
            tier1_home,
        );
        assert_eq!(tracker.best_public, Some(rid2));

        // Eligible len == 1 with best_public pinned and slots == 1 (must not panic or drift).
        let single = test_derp_map(&[(2, false), (900, false)]);
        let mut t1 = PublicProbeTracker {
            best_public: Some(rid2),
            ..Default::default()
        };
        assert_eq!(ids(&t1.next_hints(&single, None, None, 1)), vec![2]);

        // slots == 1 with pinned public keeps cursor stationary across sweeps; usize::MAX does not overflow.
        let multi = test_derp_map(&[(1, false), (2, false), (3, false), (4, false)]);
        let mut t_slot1 = PublicProbeTracker {
            best_public: Some(rid2),
            cursor: 1,
            ..Default::default()
        };
        assert_eq!(
            ids(&t_slot1.next_hints(&multi, None, None, 1)),
            vec![2, 3, 4, 1]
        );
        assert_eq!(
            t_slot1.cursor, 1,
            "slots==1 leaves no exploration slot so cursor must not drift"
        );
        assert_eq!(
            ids(&t_slot1.next_hints(&multi, None, None, usize::MAX))[0],
            2
        );
    }
}
