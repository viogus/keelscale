//! The packet processing dataplane, with full-duplex TX/RX lock splitting and inline direct
//! `TUN <-> MagicSock` fast-path entrypoints.

use std::{
    collections::HashMap,
    convert::Infallible,
    ops::{Deref, DerefMut},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use tokio::sync::{Mutex, mpsc};
use ts_packet::PacketMut;
use ts_transport::{OverlayTransportId, PeerId, UnderlayTransportId};
use ts_tunnel::NodeKeyPair;

mod express_lane;
mod io_batches;

pub use self::express_lane::express_lane_promoted_packets;

use self::io_batches::{
    coalesce_overlay_batches, coalesce_same_peer_underlay, dispatch_inbound_hooks,
    send_one_underlay, try_take_rx_underlay, write_fast_to_overlay, write_fast_to_underlay,
};
use crate::{
    DataplaneSnap, EventResult, FastInboundResult, FastOutboundResult, FastUnderlayOut,
};

/// Bounded capacity for dataplane overlay/underlay queues so kernel TUN/socket buffers provide
/// backpressure instead of letting userspace `Vec<PacketMut>` allocations grow without bound.
pub const DATAPLANE_CHANNEL_CAP: usize = 512;

/// Queue for packets entering the data plane "down" from an overlay transport.
pub type DataplaneToOverlay = mpsc::Sender<Vec<PacketMut>>;

/// Queue for decrypted plaintext packets leaving the data plane "up" into an overlay transport,
/// wrapped in [`ts_packet::pool::PlaintextBatch`] so any batch left in a closing channel slot is
/// deterministically zeroized and recycled on drop.
pub type DataplaneFromOverlay = mpsc::Receiver<ts_packet::pool::PlaintextBatch>;

/// Queue for packets leaving the data plane "down" into an underlay transport.
pub type DataplaneToUnderlay = mpsc::Sender<(PeerId, Vec<PacketMut>)>;

/// Queue for packets entering the data plane "up" from an underlay transport.
pub type DataplaneFromUnderlay = mpsc::Receiver<(PeerId, Vec<PacketMut>)>;

/// A disco key a peer advertised over TSMP, paired with the WireGuard peer that sent it. See
/// [`crate::InboundResult::learned_disco_keys`].
pub type LearnedDiscoKey = (PeerId, ts_packet::tsmp::DiscoKeyAdvertisement);

/// Default maximum number of distinct peers tracked in a bounded [`disco_key_channel`].
pub const DEFAULT_DISCO_KEY_SINK_CAP: usize = 1024;

const DISCO_KEY_DEDUP_TTL: Duration = Duration::from_secs(30);

struct DiscoKeyQueueState {
    order: std::collections::VecDeque<PeerId>,
    latest: HashMap<PeerId, ts_packet::tsmp::DiscoKeyAdvertisement>,
    last_emitted: HashMap<PeerId, ([u8; 32], Instant)>,
    max_peers: usize,
}

impl DiscoKeyQueueState {
    fn pop_next(&mut self) -> Option<LearnedDiscoKey> {
        let peer = self.order.pop_front()?;
        let advert = self.latest.remove(&peer)?;
        let now = Instant::now();
        if self.last_emitted.len() >= self.max_peers
            && !self.last_emitted.contains_key(&peer)
            && let Some(evict) = self
                .last_emitted
                .iter()
                .min_by_key(|(_, (_, ts))| *ts)
                .map(|(&k, _)| k)
        {
            self.last_emitted.remove(&evict);
        }
        self.last_emitted.insert(peer, (advert.key, now));
        Some((peer, advert))
    }
}

/// Bounded, per-peer coalescing sink the data plane writes TSMP-learned peer disco keys to,
/// installed by the embedder with [`DataPlane::install_disco_key_sink`].
#[derive(Clone)]
pub struct DataplaneToDiscoKeySink {
    state: Arc<std::sync::Mutex<DiscoKeyQueueState>>,
    wake_tx: mpsc::Sender<()>,
}

impl DataplaneToDiscoKeySink {
    /// Non-blocking enqueue/coalesce of `learned`; returns `Err` only if the receiver was dropped.
    pub fn send(&self, learned: LearnedDiscoKey) -> Result<(), LearnedDiscoKey> {
        if self.wake_tx.is_closed() {
            return Err(learned);
        }
        let (peer, advert) = learned;
        let should_wake = {
            let mut st = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let dup_queued = st
                .latest
                .get(&peer)
                .is_some_and(|cur| cur.key == advert.key);
            let now = Instant::now();
            let dup_emitted = !st.latest.contains_key(&peer)
                && st.last_emitted.get(&peer).is_some_and(|&(k, ts)| {
                    k == advert.key && now.saturating_duration_since(ts) < DISCO_KEY_DEDUP_TTL
                });
            if dup_queued || dup_emitted {
                false
            } else {
                if !st.latest.contains_key(&peer) {
                    if st.order.len() >= st.max_peers
                        && let Some(evicted) = st.order.pop_front()
                    {
                        st.latest.remove(&evicted);
                    }
                    st.order.push_back(peer);
                }
                st.latest.insert(peer, advert);
                true
            }
        };
        if !should_wake {
            return Ok(());
        }
        match self.wake_tx.try_send(()) {
            Ok(()) | Err(mpsc::error::TrySendError::Full(())) => Ok(()),
            Err(mpsc::error::TrySendError::Closed(())) => Err(learned),
        }
    }
}

/// Read end of a bounded, per-peer coalescing [`DataplaneToDiscoKeySink`].
pub struct DiscoKeysFromDataplane {
    state: Arc<std::sync::Mutex<DiscoKeyQueueState>>,
    wake_rx: mpsc::Receiver<()>,
}

impl DiscoKeysFromDataplane {
    /// Pop the next coalesced `(PeerId, DiscoKeyAdvertisement)` without waiting, if any.
    pub fn try_recv(&mut self) -> Option<LearnedDiscoKey> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pop_next()
    }

    /// Await the next coalesced `(PeerId, DiscoKeyAdvertisement)`, or `None` when all senders drop.
    pub async fn recv(&mut self) -> Option<LearnedDiscoKey> {
        loop {
            if let Some(item) = self.try_recv() {
                return Some(item);
            }
            if self.wake_rx.recv().await.is_none() {
                return self.try_recv();
            }
        }
    }
}

/// Create a bounded, per-peer coalescing `(DataplaneToDiscoKeySink, DiscoKeysFromDataplane)` pair.
pub fn disco_key_channel(max_peers: usize) -> (DataplaneToDiscoKeySink, DiscoKeysFromDataplane) {
    let max_peers = max_peers.max(1);
    let state = Arc::new(std::sync::Mutex::new(DiscoKeyQueueState {
        order: std::collections::VecDeque::new(),
        latest: HashMap::new(),
        last_emitted: HashMap::new(),
        max_peers,
    }));
    let (wake_tx, wake_rx) = mpsc::channel(1);
    (
        DataplaneToDiscoKeySink {
            state: Arc::clone(&state),
            wake_tx,
        },
        DiscoKeysFromDataplane { state, wake_rx },
    )
}

/// Callback invoked on outbound overlay traffic batches with the routed target peer IDs.
pub type OutboundActivityHook = Arc<dyn Fn(&[PeerId]) + Send + Sync>;

/// Callback invoked when the dataplane emits a WireGuard handshake response to one or more
/// peers (captured before `ur_out` routing, so a missing or stalled DERP underlay does not mask it).
pub type HandshakeResponseHook = Arc<dyn Fn(&[PeerId]) + Send + Sync>;

/// Callback invoked when unauthenticated-underlay (UDP) WireGuard packets authenticate via AEAD,
/// carrying each `(PeerId, udp_src, local_ip, is_relay)` tuple.
pub type AuthenticatedUdpRxHook =
    Arc<dyn Fn(&[(PeerId, std::net::SocketAddr, Option<std::net::IpAddr>, bool)]) + Send + Sync>;

#[derive(Clone)]
struct AsyncDataplaneSnap {
    version: u64,
    outbound_policy_gen: u64,
    dp: DataplaneSnap,
    overlay_transports:
        Arc<HashMap<OverlayTransportId, mpsc::Sender<ts_packet::pool::PlaintextBatch>>>,
    underlay_transports: Arc<HashMap<UnderlayTransportId, DataplaneToUnderlay>>,
    disco_key_sink: Option<DataplaneToDiscoKeySink>,
    outbound_activity_hook: Option<OutboundActivityHook>,
    handshake_response_hook: Option<HandshakeResponseHook>,
    authenticated_udp_rx_hook: Option<AuthenticatedUdpRxHook>,
}

#[derive(Default)]
struct TransportConfig {
    overlay_transports: HashMap<OverlayTransportId, mpsc::Sender<ts_packet::pool::PlaintextBatch>>,
    underlay_transports: HashMap<UnderlayTransportId, DataplaneToUnderlay>,
    disco_key_sink: Option<DataplaneToDiscoKeySink>,
    outbound_activity_hook: Option<OutboundActivityHook>,
    handshake_response_hook: Option<HandshakeResponseHook>,
    authenticated_udp_rx_hook: Option<AuthenticatedUdpRxHook>,
}

impl TransportConfig {
    fn build_async_snap(
        &self,
        version: u64,
        outbound_policy_gen: u64,
        dp: DataplaneSnap,
    ) -> Arc<AsyncDataplaneSnap> {
        Arc::new(AsyncDataplaneSnap {
            version,
            outbound_policy_gen,
            dp,
            overlay_transports: Arc::new(self.overlay_transports.clone()),
            underlay_transports: Arc::new(self.underlay_transports.clone()),
            disco_key_sink: self.disco_key_sink.clone(),
            outbound_activity_hook: self.outbound_activity_hook.clone(),
            handshake_response_hook: self.handshake_response_hook.clone(),
            authenticated_udp_rx_hook: self.authenticated_udp_rx_hook.clone(),
        })
    }
}

/// Caller-owned generation-tracked cache of the latest immutable dataplane routing/filter snapshot,
/// avoiding `RwLock` acquisitions and `Arc` refcount traffic on steady-state packet batches.
#[derive(Default)]
pub struct SnapCache {
    version: u64,
    snap: Option<Arc<AsyncDataplaneSnap>>,
}

/// Caller-owned reusable scratch buffers for zero-allocation outbound batch routing and sealing.
#[derive(Default)]
pub struct TxInlineScratch {
    or_wg: Vec<(PeerId, Vec<PacketMut>)>,
    or_loopback: Vec<(OverlayTransportId, Vec<PacketMut>)>,
    wg_send: Vec<(ts_tunnel::PeerId, Vec<PacketMut>)>,
    ur_out: Vec<((UnderlayTransportId, PeerId), Vec<PacketMut>)>,
    send_jobs: Vec<ts_tunnel::PreparedBatchJob>,
    accepted_peers: Vec<ts_tunnel::PeerId>,
    direct_peers: Vec<(PeerId, Vec<PacketMut>)>,
    pending_flows: Vec<crate::PendingOutboundFlow>,
    express_lane: express_lane::ExpressLaneScratch,
}

impl TxInlineScratch {
    #[inline]
    fn reclaim_ur_out(
        &mut self,
        mut batches: Vec<((UnderlayTransportId, PeerId), Vec<PacketMut>)>,
    ) {
        batches.clear();
        if batches.capacity() <= 256 && self.ur_out.capacity() < batches.capacity() {
            self.ur_out = batches;
        }
    }

    #[inline]
    fn reclaim_loopback(&mut self, mut batches: Vec<(OverlayTransportId, Vec<PacketMut>)>) {
        batches.clear();
        if batches.capacity() <= 256 && self.or_loopback.capacity() < batches.capacity() {
            self.or_loopback = batches;
        }
    }

    #[inline]
    pub fn reclaim_direct_peers(&mut self, mut batches: Vec<(PeerId, Vec<PacketMut>)>) {
        batches.clear();
        if batches.capacity() <= 256 && self.direct_peers.capacity() < batches.capacity() {
            self.direct_peers = batches;
        }
    }
}

/// Error returned by inline dataplane entrypoints when packet processing has been halted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataplaneHalted;

/// Encrypted peer batches returned directly to an inline direct-underlay caller (e.g. `TunActor`
/// sending straight through `MagicSock` without traversing an intermediate channel).
pub enum DirectPeerBatches {
    Empty,
    Single(PeerId, Vec<PacketMut>),
    Many(Vec<(PeerId, Vec<PacketMut>)>),
}

struct TxPollState {
    from_overlay: mpsc::Receiver<Vec<PacketMut>>,
    pending_overlay: Option<Vec<PacketMut>>,
    fast_turns: u8,
    scratch: TxInlineScratch,
    snap_cache: SnapCache,
}

struct RxPollState {
    from_underlay: DataplaneFromUnderlay,
    from_auth_underlay: DataplaneFromUnderlay,
    pending_underlay: Option<(PeerId, Vec<PacketMut>)>,
    pending_auth_underlay: Option<(PeerId, Vec<PacketMut>)>,
    prefer_auth_underlay: bool,
    fast_turns: u8,
    snap_cache: SnapCache,
}

#[derive(Default)]
struct StepCursor {
    underlay_streak: u8,
    overlay_streak: u8,
    fast_turns: u8,
}

/// Transforms packets to make tailscale happen.
pub struct DataPlane {
    /// Fast synchronous slot holding `Some(crate::DataPlane)` during steady-state operation so
    /// two-phase `prepare_*` / `commit_*` calls lock for ~80 ns without async mutex overhead,
    /// and temporarily checked out to `None` under `control_lock` while `inner()` is held.
    fast_dp: std::sync::Mutex<Option<crate::DataPlane>>,
    /// Lock-free flag set while `inner()` holds `crate::DataPlane` checked out, avoiding any
    /// `fast_dp` mutex acquisition on steady-state snapshot freshness checks.
    dp_checked_out: AtomicBool,
    /// Serializes control-plane updates and `inner()` checkouts (never touched on steady-state TX/RX).
    control_lock: Mutex<TransportConfig>,
    /// Immutable routing/filter/transport snapshot read lock-free via `snap_gen` + [`SnapCache`].
    snapshot: std::sync::RwLock<Arc<AsyncDataplaneSnap>>,
    snap_gen: AtomicU64,
    /// Monotonic generation bumped when routing/security policy (`apply_peer_routes*`,
    /// `set_node_key`, or `inner()` updates to `or_out` / `src_filter_*` / `packet_filter`)
    /// mutates, while pure transport queue or activity-hook registrations leave it unchanged.
    outbound_policy_gen: AtomicU64,

    tx_poll: Mutex<TxPollState>,
    rx_poll: Mutex<RxPollState>,
    step_cursor: Mutex<StepCursor>,

    transports_changed: tokio::sync::Notify,
    event_wake: tokio::sync::Notify,
    /// Tripped fail-closed when `run_arc` is aborted (e.g. `SecurityGuard::packet_pump`).
    pump_halted: AtomicBool,

    underlay_down: DataplaneToUnderlay,
    auth_underlay_down: DataplaneToUnderlay,
    auth_underlay_pending: AtomicBool,
    auth_underlay_inflight: std::sync::atomic::AtomicUsize,
    unauth_ctrl_derp_fair_sem: tokio::sync::Semaphore,
    overlay_up: DataplaneToOverlay,

    next_underlay_transport: AtomicU32,
    next_overlay_transport: AtomicU32,
    acl_drops: Arc<AtomicU64>,
    acl_drop_log: Arc<crate::AclDropLog>,
    /// Lock-free cache of `sync.next_event()` (nanos since `NEXT_EVENT_EPOCH`).
    cached_next_event_ns: AtomicU64,
    #[cfg(test)]
    fast_dp_locks: AtomicU64,
    #[cfg(test)]
    post_decrypt_pause:
        std::sync::Mutex<Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>>,
}

static NEXT_EVENT_EPOCH: OnceLock<Instant> = OnceLock::new();
const NEXT_EVENT_INVALID: u64 = 0;
const NEXT_EVENT_NONE: u64 = u64::MAX;

#[inline]
fn encode_next_event(next: Option<Instant>) -> u64 {
    let Some(t) = next else {
        return NEXT_EVENT_NONE;
    };
    let epoch = *NEXT_EVENT_EPOCH.get_or_init(Instant::now);
    let Some(dur) = t.checked_duration_since(epoch) else {
        return NEXT_EVENT_INVALID;
    };
    let ns = dur.as_nanos();
    if ns == 0 || ns >= u128::from(NEXT_EVENT_NONE) {
        NEXT_EVENT_INVALID
    } else {
        ns as u64
    }
}

#[inline]
fn decode_next_event(raw: u64) -> Option<Option<Instant>> {
    match raw {
        NEXT_EVENT_INVALID => None,
        NEXT_EVENT_NONE => Some(None),
        ns => {
            let epoch = NEXT_EVENT_EPOCH.get()?;
            Some(Some(*epoch + Duration::from_nanos(ns)))
        }
    }
}

/// Maximum packets coalesced in a single batch across queued channel batches.
const MAX_COALESCED_PKTS: usize = 128;
/// Bound consecutive underlay fast-path steps in [`DataPlane::step`] so RX bursts cannot starve TX.
const MAX_UNDERLAY_STREAK: u8 = 4;
/// Bound consecutive overlay fast-path steps in [`DataPlane::step`] so TX bursts cannot starve RX.
const MAX_OVERLAY_STREAK: u8 = 4;
/// Cooperative yield interval on sustained non-blocking fast-path runs.
const COOP_YIELD_TURNS: u8 = 16;

struct OwnedPumpHaltGuard(std::sync::Weak<DataPlane>);

struct DecUsizeOnDrop<'a>(&'a std::sync::atomic::AtomicUsize);

impl Drop for DecUsizeOnDrop<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Drop for OwnedPumpHaltGuard {
    fn drop(&mut self) {
        if let Some(dp) = self.0.upgrade() {
            dp.pump_halted.store(true, Ordering::Release);
        }
    }
}

impl DataPlane {
    /// Create a new data plane for a wireguard node key.
    pub fn new(my_key: NodeKeyPair) -> Self {
        let (overlay_up, overlay_down) = mpsc::channel(DATAPLANE_CHANNEL_CAP);
        let (underlay_down, underlay_up) = mpsc::channel(DATAPLANE_CHANNEL_CAP);
        let (auth_underlay_down, auth_underlay_up) = mpsc::channel(DATAPLANE_CHANNEL_CAP);

        let mut sync = crate::DataPlane::new(my_key);
        let acl_drops = sync.acl_drops.clone();
        let acl_drop_log = sync.acl_drop_log.clone();
        let ctrl = TransportConfig::default();
        let initial_snap = ctrl.build_async_snap(1, 1, sync.build_snap());

        Self {
            fast_dp: std::sync::Mutex::new(Some(sync)),
            dp_checked_out: AtomicBool::new(false),
            control_lock: Mutex::new(ctrl),
            snapshot: std::sync::RwLock::new(initial_snap),
            snap_gen: AtomicU64::new(1),
            outbound_policy_gen: AtomicU64::new(1),

            tx_poll: Mutex::new(TxPollState {
                from_overlay: overlay_down,
                pending_overlay: None,
                fast_turns: 0,
                scratch: TxInlineScratch::default(),
                snap_cache: SnapCache::default(),
            }),
            rx_poll: Mutex::new(RxPollState {
                from_underlay: underlay_up,
                from_auth_underlay: auth_underlay_up,
                pending_underlay: None,
                pending_auth_underlay: None,
                prefer_auth_underlay: true,
                fast_turns: 0,
                snap_cache: SnapCache::default(),
            }),
            step_cursor: Mutex::new(StepCursor::default()),

            transports_changed: tokio::sync::Notify::new(),
            event_wake: tokio::sync::Notify::new(),
            pump_halted: AtomicBool::new(false),

            underlay_down,
            auth_underlay_down,
            auth_underlay_pending: AtomicBool::new(false),
            auth_underlay_inflight: std::sync::atomic::AtomicUsize::new(0),
            unauth_ctrl_derp_fair_sem: tokio::sync::Semaphore::const_new(1),
            overlay_up,

            next_overlay_transport: Default::default(),
            next_underlay_transport: Default::default(),
            acl_drops,
            acl_drop_log,
            cached_next_event_ns: AtomicU64::new(NEXT_EVENT_INVALID),
            #[cfg(test)]
            fast_dp_locks: AtomicU64::new(0),
            #[cfg(test)]
            post_decrypt_pause: std::sync::Mutex::new(None),
        }
    }

    /// Report whether packet processing was halted by [`Self::halt`] or aborting [`Self::run_arc`].
    #[inline]
    pub fn is_halted(&self) -> bool {
        self.pump_halted.load(Ordering::Acquire)
    }

    #[inline]
    fn has_queued_auth_underlay(&self) -> bool {
        self.auth_underlay_inflight.load(Ordering::Acquire) > 0
            || self.auth_underlay_pending.load(Ordering::Acquire)
            || self.auth_underlay_down.capacity() < self.auth_underlay_down.max_capacity()
    }

    #[inline]
    fn sync_auth_underlay_pending(&self, has_pending: bool) {
        if self.auth_underlay_pending.load(Ordering::Relaxed) != has_pending {
            self.auth_underlay_pending
                .store(has_pending, Ordering::Release);
        }
    }

    /// Synchronously trip the fail-closed inline packet-processing gate for direct inline callers.
    ///
    /// Production supervision (`PacketPumpAbort::abort` and `DataplaneActor::drop`) pairs this
    /// with aborting the `run_arc` task handle so background channel loops stop together.
    #[inline]
    pub fn halt(&self) {
        self.pump_halted.store(true, Ordering::Release);
    }

    #[inline]
    fn load_snap<'a>(&self, cache: &'a mut SnapCache) -> &'a Arc<AsyncDataplaneSnap> {
        let cur_gen = self.snap_gen.load(Ordering::Acquire);
        if cache.version != cur_gen || cache.snap.is_none() {
            let fresh = self
                .snapshot
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            cache.version = fresh.version;
            cache.snap = Some(fresh);
        }
        match cache.snap.as_ref() {
            Some(s) => s,
            None => unreachable!("snapshot just populated"),
        }
    }

    #[inline]
    fn latest_snap_if_changed(&self, snap: &Arc<AsyncDataplaneSnap>) -> Arc<AsyncDataplaneSnap> {
        if self.snap_gen.load(Ordering::Acquire) == snap.version {
            Arc::clone(snap)
        } else {
            self.snapshot
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        }
    }

    #[inline]
    fn refresh_snap_if_changed(&self, snap: &mut Arc<AsyncDataplaneSnap>) {
        if self.snap_gen.load(Ordering::Acquire) != snap.version {
            *snap = self
                .snapshot
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
        }
    }

    fn publish_built_snap(
        &self,
        ctrl: &TransportConfig,
        dp_snap: DataplaneSnap,
        bump_outbound_policy: bool,
    ) -> Arc<AsyncDataplaneSnap> {
        let next_policy = if bump_outbound_policy {
            self.outbound_policy_gen.fetch_add(1, Ordering::AcqRel) + 1
        } else {
            self.outbound_policy_gen.load(Ordering::Acquire)
        };
        let next_ver = self.snap_gen.load(Ordering::Relaxed) + 1;
        let snap = ctrl.build_async_snap(next_ver, next_policy, dp_snap);
        *self
            .snapshot
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::clone(&snap);
        self.snap_gen.store(next_ver, Ordering::Release);
        snap
    }

    /// Synchronize `cached_next_event_ns` INSIDE `fast_dp` so concurrent threads can never
    /// overwrite an earlier timer with a stale timestamp, while skipping `dp.events` mutex locking
    /// and cross-core atomic writes when neither WireGuard timers nor `dp.events` mutated.
    #[inline]
    fn update_next_event_locked(&self, dp: &mut crate::DataPlane) -> bool {
        let prev_raw = self.cached_next_event_ns.load(Ordering::Acquire);
        let cur_wg_tag = dp.wireguard.scheduler_tag();
        if prev_raw != NEXT_EVENT_INVALID
            && dp.async_cached_timer_tags == Some((cur_wg_tag, dp.timer_cache_gen))
            && dp.wg_timer_unchanged()
        {
            return false;
        }
        let next = dp.sync_wg_next_event_and_get();
        dp.async_cached_timer_tags = Some((dp.wireguard.scheduler_tag(), dp.timer_cache_gen));
        let new_raw = encode_next_event(next);
        if prev_raw == new_raw {
            return false;
        }
        self.cached_next_event_ns.store(new_raw, Ordering::Release);
        new_raw == NEXT_EVENT_INVALID
            || (new_raw != NEXT_EVENT_NONE
                && (prev_raw == NEXT_EVENT_NONE
                    || prev_raw == NEXT_EVENT_INVALID
                    || new_raw < prev_raw))
    }

    #[inline]
    fn is_checked_out(&self) -> bool {
        self.dp_checked_out.load(Ordering::Acquire)
    }

    #[inline]
    async fn with_dp_mut<R>(&self, f: impl FnOnce(&mut crate::DataPlane) -> R) -> R {
        let mut f = Some(f);
        loop {
            {
                let mut slot = self
                    .fast_dp
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(dp) = slot.as_mut() {
                    #[cfg(test)]
                    self.fast_dp_locks.fetch_add(1, Ordering::Relaxed);
                    let func = f.take().expect("closure runs once");
                    return func(dp);
                }
            }
            let _gate = self.control_lock.lock().await;
        }
    }

    async fn refresh_control_snap(&self, ctrl: &TransportConfig) {
        let mut slot = self
            .fast_dp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(dp) = slot.as_mut() {
            let dp_snap = dp.build_snap();
            // Publish updated snapshot BEFORE releasing `fast_dp` (`fast_dp -> snapshot` leaf).
            self.publish_built_snap(ctrl, dp_snap, false);
        }
    }

    /// Replace the local WireGuard static keypair in-place after control confirms a node-key
    /// rotation, keeping the lock-free `next_event` deadline cache synchronized.
    pub async fn set_node_key(&self, my_key: NodeKeyPair) -> bool {
        let ctrl = self.control_lock.lock().await;
        let (changed, wake_ev) = {
            let mut slot = self
                .fast_dp
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let dp = slot.as_mut().expect("fast_dp present under control_lock");
            let changed = dp.set_node_key(my_key);
            if changed {
                let dp_snap = dp.build_snap();
                self.publish_built_snap(&ctrl, dp_snap, true);
                let wake = self.update_next_event_locked(dp);
                (true, wake)
            } else {
                (false, false)
            }
        };
        if changed {
            if wake_ev {
                self.event_wake.notify_one();
            }
            drop(ctrl);
            self.transports_changed.notify_waiters();
        }
        changed
    }

    /// Remove a retired underlay transport queue.
    pub async fn remove_underlay_transport(&self, id: UnderlayTransportId) {
        let mut ctrl = self.control_lock.lock().await;
        let removed = ctrl.underlay_transports.remove(&id).is_some();
        if removed {
            self.refresh_control_snap(&ctrl).await;
            drop(ctrl);
            self.transports_changed.notify_waiters();
        }
    }

    /// Allocate a new underlay transport.
    pub async fn new_underlay_transport(
        &self,
    ) -> (
        UnderlayTransportId,
        DataplaneFromUnderlay,
        DataplaneToUnderlay,
    ) {
        let id = self
            .next_underlay_transport
            .fetch_add(1, Ordering::Relaxed)
            .into();
        let (tx, rx) = mpsc::channel(DATAPLANE_CHANNEL_CAP);
        {
            let mut ctrl = self.control_lock.lock().await;
            ctrl.underlay_transports.insert(id, tx);
            self.refresh_control_snap(&ctrl).await;
        }
        self.transports_changed.notify_waiters();
        (id, rx, self.underlay_down.clone())
    }

    /// Allocate a new authenticated relay/DERP underlay transport (`[H-06]`).
    pub async fn new_authenticated_underlay_transport(
        &self,
    ) -> (
        UnderlayTransportId,
        DataplaneFromUnderlay,
        DataplaneToUnderlay,
    ) {
        let id = self
            .next_underlay_transport
            .fetch_add(1, Ordering::Relaxed)
            .into();
        let (tx, rx) = mpsc::channel(DATAPLANE_CHANNEL_CAP);
        {
            let mut ctrl = self.control_lock.lock().await;
            ctrl.underlay_transports.insert(id, tx);
            self.refresh_control_snap(&ctrl).await;
        }
        self.transports_changed.notify_waiters();
        (id, rx, self.auth_underlay_down.clone())
    }

    /// Allocate a new overlay transport.
    pub async fn new_overlay_transport(
        &self,
    ) -> (OverlayTransportId, DataplaneToOverlay, DataplaneFromOverlay) {
        let id = self
            .next_overlay_transport
            .fetch_add(1, Ordering::Relaxed)
            .into();
        let (tx, rx) = mpsc::channel(DATAPLANE_CHANNEL_CAP);
        {
            let mut ctrl = self.control_lock.lock().await;
            ctrl.overlay_transports.insert(id, tx);
            self.refresh_control_snap(&ctrl).await;
        }
        self.transports_changed.notify_waiters();
        (id, self.overlay_up.clone(), rx)
    }

    /// Install (`Some`) or clear (`None`) the sink that receives peer disco keys learned from TSMP.
    pub async fn install_disco_key_sink(&self, sink: Option<DataplaneToDiscoKeySink>) {
        let mut ctrl = self.control_lock.lock().await;
        ctrl.disco_key_sink = sink;
        self.refresh_control_snap(&ctrl).await;
    }

    /// Install (`Some`) or clear (`None`) the hook notified whenever outbound overlay packets
    /// route toward one or more peers.
    pub async fn install_outbound_activity_hook(&self, hook: Option<OutboundActivityHook>) {
        let mut ctrl = self.control_lock.lock().await;
        ctrl.outbound_activity_hook = hook;
        self.refresh_control_snap(&ctrl).await;
    }

    /// Install (`Some`) or clear (`None`) the hook notified whenever an inbound WireGuard handshake
    /// initiation causes the dataplane to emit a handshake response toward one or more peers.
    pub async fn install_handshake_response_hook(&self, hook: Option<HandshakeResponseHook>) {
        let mut ctrl = self.control_lock.lock().await;
        ctrl.handshake_response_hook = hook;
        self.refresh_control_snap(&ctrl).await;
    }

    /// Install (`Some`) or clear (`None`) the hook notified after UDP WireGuard packets verify AEAD.
    pub async fn install_authenticated_udp_rx_hook(&self, hook: Option<AuthenticatedUdpRxHook>) {
        let mut ctrl = self.control_lock.lock().await;
        ctrl.authenticated_udp_rx_hook = hook;
        self.refresh_control_snap(&ctrl).await;
    }

    /// Install (`Some`) or clear (`None`) the multi-exit [`ts_split_route::SplitRouteRuntime`]
    /// on the outbound overlay router and publish a fresh dataplane snapshot atomically.
    ///
    /// Preserved across subsequent [`Self::apply_peer_routes`] and
    /// [`Self::apply_peer_routes_with_fallback`] updates.
    pub async fn set_split_route(&self, rt: Option<Arc<ts_split_route::SplitRouteRuntime>>) {
        let ctrl = self.control_lock.lock().await;
        let mut slot = self
            .fast_dp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dp = slot.as_mut().expect("fast_dp present under control_lock");
        dp.set_split_route(rt);
        let dp_snap = dp.build_snap();
        drop(self.publish_built_snap(&ctrl, dp_snap, true));
    }

    /// Return the currently installed [`ts_split_route::SplitRouteRuntime`], if any.
    pub fn split_route(&self) -> Option<Arc<ts_split_route::SplitRouteRuntime>> {
        self.snapshot
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .dp
            .or_out
            .split_route()
            .cloned()
    }

    /// Atomically install new outbound overlay + underlay routing tables and re-emit any pending
    /// WireGuard handshake initiations for peers whose underlay transport just changed.
    pub async fn apply_peer_routes(
        &self,
        overlay_out: ts_bart::Table<crate::or::outbound::RouteAction>,
        underlay_out: HashMap<PeerId, UnderlayTransportId>,
    ) {
        self.apply_peer_routes_with_fallback(overlay_out, underlay_out, HashMap::new())
            .await;
    }

    /// Variant of [`Self::apply_peer_routes`] also installing fallback underlay transports.
    pub async fn apply_peer_routes_with_fallback(
        &self,
        overlay_out: ts_bart::Table<crate::or::outbound::RouteAction>,
        underlay_out: HashMap<PeerId, UnderlayTransportId>,
        fallback_underlay_out: HashMap<PeerId, UnderlayTransportId>,
    ) {
        let ctrl = self.control_lock.lock().await;
        let (to_peers, wake_ev, async_snap) = {
            let mut slot = self
                .fast_dp
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let dp = slot.as_mut().expect("fast_dp present under control_lock");
            let changed_peers: Vec<PeerId> = underlay_out
                .iter()
                .filter_map(|(&peer_id, &new_tid)| {
                    let prev = dp.ur_out.table.get(&peer_id).copied();
                    (prev != Some(new_tid)).then_some(peer_id)
                })
                .collect();

            dp.or_out.replace(overlay_out);
            dp.ur_out.table = underlay_out.into_iter().collect();
            dp.fallback_ur_out = fallback_underlay_out;

            let retried = if changed_peers.is_empty() {
                HashMap::new()
            } else {
                dp.retry_pending_handshakes(changed_peers)
            };
            let dp_snap = dp.build_snap();
            let async_snap = self.publish_built_snap(&ctrl, dp_snap, true);
            let wake_ev = self.update_next_event_locked(dp);
            (retried, wake_ev, async_snap)
        };
        if wake_ev {
            self.event_wake.notify_one();
        }
        let notify_waiters = !to_peers.is_empty();
        for ((tid, peer_id), packets) in to_peers {
            send_one_underlay(&async_snap, tid, peer_id, packets);
        }
        drop(ctrl);
        if notify_waiters {
            self.transports_changed.notify_waiters();
        }
    }

    #[inline]
    async fn read_next_event(&self) -> Option<Instant> {
        if let Some(cached) = decode_next_event(self.cached_next_event_ns.load(Ordering::Acquire)) {
            return cached;
        }
        let (next, wake) = self
            .with_dp_mut(|dp| {
                let next = dp.sync_wg_next_event_and_get();
                dp.async_cached_timer_tags =
                    Some((dp.wireguard.scheduler_tag(), dp.timer_cache_gen));
                let prev_raw = self.cached_next_event_ns.load(Ordering::Acquire);
                let new_raw = encode_next_event(next);
                let wake = if prev_raw != new_raw {
                    self.cached_next_event_ns.store(new_raw, Ordering::Release);
                    new_raw != NEXT_EVENT_NONE
                        && new_raw != NEXT_EVENT_INVALID
                        && (prev_raw == NEXT_EVENT_NONE
                            || prev_raw == NEXT_EVENT_INVALID
                            || new_raw < prev_raw)
                } else {
                    false
                };
                (next, wake)
            })
            .await;
        if wake {
            self.event_wake.notify_one();
        }
        next
    }

    async fn run_outbound_loop(&self) -> Infallible {
        loop {
            let mut tx = self.tx_poll.lock().await;
            if tx.fast_turns >= COOP_YIELD_TURNS {
                tx.fast_turns = 0;
                drop(tx);
                tokio::task::yield_now().await;
                tx = self.tx_poll.lock().await;
            }
            let overlay_pkts = if let Some(first) = tx
                .pending_overlay
                .take()
                .or_else(|| tx.from_overlay.try_recv().ok())
            {
                tx.fast_turns = tx.fast_turns.saturating_add(1);
                let TxPollState {
                    from_overlay,
                    pending_overlay,
                    ..
                } = &mut *tx;
                coalesce_overlay_batches(first, from_overlay, pending_overlay)
            } else {
                tx.fast_turns = 0;
                let Some(first) = tx.from_overlay.recv().await else {
                    drop(tx);
                    tokio::task::yield_now().await;
                    continue;
                };
                let TxPollState {
                    from_overlay,
                    pending_overlay,
                    ..
                } = &mut *tx;
                coalesce_overlay_batches(first, from_overlay, pending_overlay)
            };

            let initial_snap = self.load_snap(&mut tx.snap_cache).clone();
            let (
                FastOutboundResult {
                    to_peers,
                    loopback,
                    active_peers,
                },
                snap,
            ) = self
                .execute_outbound_with_snap(&initial_snap, &mut tx.scratch, overlay_pkts)
                .await;
            write_fast_to_underlay(&snap, Some(&mut tx.scratch), to_peers);
            write_fast_to_overlay(&snap, Some(&mut tx.scratch), loopback);
            drop(tx);

            let active_slice = active_peers.as_slice();
            if !active_slice.is_empty()
                && let Some(hook) = &snap.outbound_activity_hook
            {
                hook(active_slice);
            }
        }
    }

    async fn run_inbound_loop(&self) -> Infallible {
        loop {
            let mut _auth_inflight: Option<DecUsizeOnDrop<'_>> = None;
            let (peer_id, authenticated, underlay_pkts, snap) = {
                let mut rx = self.rx_poll.lock().await;
                if rx.fast_turns >= COOP_YIELD_TURNS {
                    rx.fast_turns = 0;
                    drop(rx);
                    tokio::task::yield_now().await;
                    rx = self.rx_poll.lock().await;
                }
                if let Some((pid, auth, pkts)) = try_take_rx_underlay(&mut rx) {
                    if auth {
                        self.auth_underlay_inflight.fetch_add(1, Ordering::AcqRel);
                        _auth_inflight = Some(DecUsizeOnDrop(&self.auth_underlay_inflight));
                    }
                    self.sync_auth_underlay_pending(rx.pending_auth_underlay.is_some());
                    let snap = self.load_snap(&mut rx.snap_cache).clone();
                    (pid, auth, pkts, snap)
                } else {
                    rx.fast_turns = 0;
                    let (pid, auth, pkts) = {
                        let RxPollState {
                            from_underlay,
                            from_auth_underlay,
                            pending_underlay,
                            pending_auth_underlay,
                            prefer_auth_underlay,
                            ..
                        } = &mut *rx;
                        tokio::select! {
                            auth_pkts = from_auth_underlay.recv() => {
                                let Some((peer_id, first)) = auth_pkts else {
                                    drop(rx);
                                    tokio::task::yield_now().await;
                                    continue;
                                };
                                *prefer_auth_underlay = false;
                                let pkts = coalesce_same_peer_underlay(
                                    peer_id,
                                    first,
                                    from_auth_underlay,
                                    pending_auth_underlay,
                                );
                                (peer_id, true, pkts)
                            }
                            unauth_pkts = from_underlay.recv() => {
                                let Some((peer_id, first)) = unauth_pkts else {
                                    drop(rx);
                                    tokio::task::yield_now().await;
                                    continue;
                                };
                                *prefer_auth_underlay = true;
                                let pkts = coalesce_same_peer_underlay(
                                    peer_id,
                                    first,
                                    from_underlay,
                                    pending_underlay,
                                );
                                (peer_id, false, pkts)
                            }
                        }
                    };
                    if auth {
                        self.auth_underlay_inflight.fetch_add(1, Ordering::AcqRel);
                        _auth_inflight = Some(DecUsizeOnDrop(&self.auth_underlay_inflight));
                    }
                    self.sync_auth_underlay_pending(rx.pending_auth_underlay.is_some());
                    let snap = self.load_snap(&mut rx.snap_cache).clone();
                    (pid, auth, pkts, snap)
                }
            };

            let (
                FastInboundResult {
                    to_local,
                    to_peers,
                    learned_disco_keys,
                    rejected_flows: _,
                    handshake_responded_peers,
                    authenticated_udp_peers,
                },
                snap,
            ) = self
                .execute_inbound_with_snap(&snap, peer_id, authenticated, false, underlay_pkts)
                .await;

            write_fast_to_underlay(&snap, None, to_peers);
            write_fast_to_overlay(&snap, None, to_local);
            dispatch_inbound_hooks(
                &snap,
                &handshake_responded_peers,
                &authenticated_udp_peers,
                learned_disco_keys,
            );
        }
    }

    async fn run_events_loop(&self) -> Infallible {
        let mut snap_cache = SnapCache::default();
        loop {
            let next_event = self.read_next_event().await;
            if !next_event.is_some_and(|t| t <= Instant::now()) {
                tokio::select! {
                    _ = self.event_wake.notified() => {}
                    _ = self.transports_changed.notified() => {}
                    _ = sleep_until_event(next_event.map(Into::into)) => {}
                }
            }
            let next_after_wake = self.read_next_event().await;
            if next_after_wake.is_some_and(|t| t <= Instant::now()) {
                let (EventResult { to_peers }, wake_ev) = self
                    .with_dp_mut(|dp| {
                        let res = dp.process_events();
                        let wake = self.update_next_event_locked(dp);
                        (res, wake)
                    })
                    .await;
                if wake_ev {
                    self.event_wake.notify_one();
                }
                if !to_peers.is_empty() {
                    let snap = self.load_snap(&mut snap_cache).clone();
                    write_fast_to_underlay(&snap, None, FastUnderlayOut::Many(to_peers));
                }
            }
        }
    }

    /// Run the data plane across three independent concurrent tasks (TX, RX, and WireGuard timers)
    /// supervised by a single `JoinSet`. Aborting the returned future (even before its first poll)
    /// aborts all three tasks and trips [`Self::is_halted`] fail-closed.
    pub fn run_arc(self: Arc<Self>) -> impl core::future::Future<Output = Infallible> + Send {
        self.pump_halted.store(false, Ordering::Release);
        let halt_guard = OwnedPumpHaltGuard(Arc::downgrade(&self));

        async move {
            let _halt_guard = halt_guard;
            let mut workers = tokio::task::JoinSet::new();
            let tx_dp = Arc::clone(&self);
            workers.spawn(async move {
                let _ = tx_dp.run_outbound_loop().await;
            });
            let rx_dp = Arc::clone(&self);
            workers.spawn(async move {
                let _ = rx_dp.run_inbound_loop().await;
            });
            let ev_dp = Arc::clone(&self);
            workers.spawn(async move {
                let _ = ev_dp.run_events_loop().await;
            });

            match workers.join_next().await {
                Some(Err(join_err)) if join_err.is_panic() => {
                    std::panic::resume_unwind(join_err.into_panic());
                }
                _ => unreachable!("dataplane sub-loops are Infallible unless aborted"),
            }
        }
    }

    /// Run the data plane forever, concurrently polling outbound TX, inbound RX, and timer loops.
    pub async fn run(&self) -> Infallible {
        let (_, _, _) = tokio::join!(
            self.run_outbound_loop(),
            self.run_inbound_loop(),
            self.run_events_loop(),
        );
        unreachable!("sub-loops are Infallible")
    }

    /// Run the data plane for a single step.
    #[tracing::instrument(level = "trace", skip_all)]
    pub async fn step(&self) {
        enum SelectResult {
            OverlayDown(Vec<PacketMut>),
            UnderlayUp {
                peer_id: PeerId,
                authenticated: bool,
                packets: Vec<PacketMut>,
            },
            TransportsChanged,
            Event,
        }

        let mut cursor = self.step_cursor.lock().await;
        if cursor.fast_turns >= COOP_YIELD_TURNS {
            cursor.fast_turns = 0;
            drop(cursor);
            tokio::task::yield_now().await;
            cursor = self.step_cursor.lock().await;
        }
        let next_event = self.read_next_event().await;
        let event_due = next_event.is_some_and(|t| t <= Instant::now());

        let mut tx = self.tx_poll.lock().await;
        let mut rx = self.rx_poll.lock().await;

        let try_take_step_overlay = |tx: &mut TxPollState, cur: &mut StepCursor| {
            let first = tx
                .pending_overlay
                .take()
                .or_else(|| tx.from_overlay.try_recv().ok())?;
            cur.underlay_streak = 0;
            cur.overlay_streak = cur.overlay_streak.saturating_add(1);
            cur.fast_turns = cur.fast_turns.saturating_add(1);
            let TxPollState {
                from_overlay,
                pending_overlay,
                ..
            } = tx;
            Some(SelectResult::OverlayDown(coalesce_overlay_batches(
                first,
                from_overlay,
                pending_overlay,
            )))
        };

        let try_take_step_underlay = |rx: &mut RxPollState, cur: &mut StepCursor| {
            let (peer_id, authenticated, packets) = try_take_rx_underlay(rx)?;
            cur.overlay_streak = 0;
            cur.underlay_streak = cur.underlay_streak.saturating_add(1);
            cur.fast_turns = cur.fast_turns.saturating_add(1);
            Some(SelectResult::UnderlayUp {
                peer_id,
                authenticated,
                packets,
            })
        };

        let select_result = if event_due {
            cursor.underlay_streak = 0;
            cursor.overlay_streak = 0;
            cursor.fast_turns = cursor.fast_turns.saturating_add(1);
            SelectResult::Event
        } else {
            let prefer_overlay = if cursor.overlay_streak >= MAX_OVERLAY_STREAK {
                cursor.overlay_streak = 0;
                false
            } else if cursor.underlay_streak >= MAX_UNDERLAY_STREAK {
                cursor.underlay_streak = 0;
                true
            } else {
                cursor.underlay_streak == 0
            };

            let ready = if prefer_overlay {
                try_take_step_overlay(&mut tx, &mut cursor)
                    .or_else(|| try_take_step_underlay(&mut rx, &mut cursor))
            } else {
                try_take_step_underlay(&mut rx, &mut cursor)
                    .or_else(|| try_take_step_overlay(&mut tx, &mut cursor))
            };

            if let Some(res) = ready {
                res
            } else {
                cursor.underlay_streak = 0;
                cursor.overlay_streak = 0;
                cursor.fast_turns = 0;

                let TxPollState {
                    from_overlay: overlay_down,
                    pending_overlay,
                    ..
                } = &mut *tx;
                let RxPollState {
                    from_underlay: underlay_up,
                    from_auth_underlay: auth_underlay_up,
                    pending_underlay,
                    pending_auth_underlay,
                    prefer_auth_underlay,
                    ..
                } = &mut *rx;

                tokio::select! {
                    overlay_pkts = overlay_down.recv() => {
                        let Some(first) = overlay_pkts else {
                            drop(rx);
                            drop(tx);
                            drop(cursor);
                            tokio::task::yield_now().await;
                            return;
                        };
                        let overlay_pkts =
                            coalesce_overlay_batches(first, overlay_down, pending_overlay);
                        SelectResult::OverlayDown(overlay_pkts)
                    }
                    auth_pkts = auth_underlay_up.recv() => {
                        let Some((peer_id, first)) = auth_pkts else {
                            drop(rx);
                            drop(tx);
                            drop(cursor);
                            tokio::task::yield_now().await;
                            return;
                        };
                        *prefer_auth_underlay = false;
                        let packets = coalesce_same_peer_underlay(
                            peer_id,
                            first,
                            auth_underlay_up,
                            pending_auth_underlay,
                        );
                        SelectResult::UnderlayUp {
                            peer_id,
                            authenticated: true,
                            packets,
                        }
                    }
                    underlay_pkts = underlay_up.recv() => {
                        let Some((peer_id, first)) = underlay_pkts else {
                            drop(rx);
                            drop(tx);
                            drop(cursor);
                            tokio::task::yield_now().await;
                            return;
                        };
                        *prefer_auth_underlay = true;
                        let packets = coalesce_same_peer_underlay(
                            peer_id,
                            first,
                            underlay_up,
                            pending_underlay,
                        );
                        SelectResult::UnderlayUp {
                            peer_id,
                            authenticated: false,
                            packets,
                        }
                    }
                    _ = self.event_wake.notified() => SelectResult::TransportsChanged,
                    _ = self.transports_changed.notified() => SelectResult::TransportsChanged,
                    _ = sleep_until_event(next_event.map(Into::into)) => SelectResult::Event,
                }
            }
        };

        let _step_auth_inflight = matches!(
            &select_result,
            SelectResult::UnderlayUp {
                authenticated: true,
                ..
            }
        )
        .then(|| {
            self.auth_underlay_inflight.fetch_add(1, Ordering::AcqRel);
            DecUsizeOnDrop(&self.auth_underlay_inflight)
        });
        self.sync_auth_underlay_pending(rx.pending_auth_underlay.is_some());
        drop(rx);
        drop(cursor);

        let initial_snap = self.load_snap(&mut tx.snap_cache).clone();
        match select_result {
            SelectResult::OverlayDown(overlay_down) => {
                let (
                    FastOutboundResult {
                        to_peers,
                        loopback,
                        active_peers,
                    },
                    snap,
                ) = self
                    .execute_outbound_with_snap(&initial_snap, &mut tx.scratch, overlay_down)
                    .await;
                write_fast_to_underlay(&snap, Some(&mut tx.scratch), to_peers);
                write_fast_to_overlay(&snap, Some(&mut tx.scratch), loopback);
                drop(tx);

                let active_slice = active_peers.as_slice();
                if !active_slice.is_empty()
                    && let Some(hook) = &snap.outbound_activity_hook
                {
                    hook(active_slice);
                }
            }
            SelectResult::UnderlayUp {
                peer_id,
                authenticated,
                packets,
            } => {
                drop(tx);
                let (
                    FastInboundResult {
                        to_local,
                        to_peers,
                        learned_disco_keys,
                        rejected_flows: _,
                        handshake_responded_peers,
                        authenticated_udp_peers,
                    },
                    snap,
                ) = self
                    .execute_inbound_with_snap(
                        &initial_snap,
                        peer_id,
                        authenticated,
                        false,
                        packets,
                    )
                    .await;
                write_fast_to_underlay(&snap, None, to_peers);
                write_fast_to_overlay(&snap, None, to_local);
                dispatch_inbound_hooks(
                    &snap,
                    &handshake_responded_peers,
                    &authenticated_udp_peers,
                    learned_disco_keys,
                );
            }
            SelectResult::Event => {
                drop(tx);
                let (EventResult { to_peers }, wake_ev) = self
                    .with_dp_mut(|dp| {
                        let res = dp.process_events();
                        let wake = self.update_next_event_locked(dp);
                        (res, wake)
                    })
                    .await;
                if wake_ev {
                    self.event_wake.notify_one();
                }
                let snap = self.latest_snap_if_changed(&initial_snap);
                write_fast_to_underlay(&snap, None, FastUnderlayOut::Many(to_peers));
            }
            SelectResult::TransportsChanged => {
                drop(tx);
                let wake_ev = self
                    .with_dp_mut(|dp| self.update_next_event_locked(dp))
                    .await;
                if wake_ev {
                    self.event_wake.notify_one();
                }
            }
        }
    }

    /// Get a mutable reference to the inner [`crate::DataPlane`].
    pub async fn inner(&self) -> impl DerefMut<Target = crate::DataPlane> + '_ {
        struct InnerGuard<'a> {
            slf: &'a DataPlane,
            ctrl: tokio::sync::MutexGuard<'a, TransportConfig>,
            dp: Option<crate::DataPlane>,
        }
        impl Deref for InnerGuard<'_> {
            type Target = crate::DataPlane;
            fn deref(&self) -> &Self::Target {
                self.dp.as_ref().expect("DataPlane checked out")
            }
        }
        impl DerefMut for InnerGuard<'_> {
            fn deref_mut(&mut self) -> &mut Self::Target {
                self.dp.as_mut().expect("DataPlane checked out")
            }
        }
        impl Drop for InnerGuard<'_> {
            fn drop(&mut self) {
                if let Some(mut dp) = self.dp.take() {
                    dp.timer_cache_gen = dp.timer_cache_gen.wrapping_add(1);
                    dp.async_cached_timer_tags = None;
                    dp.sync_wireguard_timers();
                    let dp_snap = dp.build_snap();
                    // Publish the new snapshot BEFORE restoring `fast_dp = Some(dp)` so any caller
                    // acquiring `fast_dp` immediately observes the matching `snap_gen` / `outbound_policy_gen`.
                    self.slf.publish_built_snap(&self.ctrl, dp_snap, true);
                    *self
                        .slf
                        .fast_dp
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(dp);
                }
                self.slf.dp_checked_out.store(false, Ordering::Release);
                self.slf.event_wake.notify_one();
                self.slf.transports_changed.notify_waiters();
            }
        }

        let ctrl = self.control_lock.lock().await;
        let mut dp = {
            let mut slot = self
                .fast_dp
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let taken = slot.take().expect("fast_dp present under control_lock");
            self.dp_checked_out.store(true, Ordering::Release);
            taken
        };
        dp.async_cached_timer_tags = None;
        // Invalidate the lock-free next-event cache while `inner()` is checked out (`[M-22]`).
        self.cached_next_event_ns
            .store(NEXT_EVENT_INVALID, Ordering::Release);
        InnerGuard {
            slf: self,
            ctrl,
            dp: Some(dp),
        }
    }

    /// Lock-free handle to the total inbound ACL packet-drop counter.
    pub fn acl_drops_handle(&self) -> Arc<AtomicU64> {
        self.acl_drops.clone()
    }

    /// Shared handle to the bounded recent inbound ACL drop ring buffer.
    pub fn acl_drop_log_handle(&self) -> Arc<crate::AclDropLog> {
        self.acl_drop_log.clone()
    }
}

/// The longest the dataplane will sleep waiting for a timer when *no* event is scheduled.
const MAX_IDLE_SLEEP: core::time::Duration = core::time::Duration::from_secs(5);

async fn sleep_until_event(deadline: Option<tokio::time::Instant>) {
    let until = next_wakeup(deadline, tokio::time::Instant::now(), MAX_IDLE_SLEEP);
    tokio::time::sleep_until(until).await;
}

fn next_wakeup<I: core::ops::Add<core::time::Duration, Output = I> + Copy>(
    deadline: Option<I>,
    now: I,
    max_idle_sleep: core::time::Duration,
) -> I {
    match deadline {
        Some(deadline) => deadline,
        None => now + max_idle_sleep,
    }
}

#[cfg(test)]
mod tests;
