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
use ts_router::overlay as or;
use ts_transport::{OverlayTransportId, PeerId, UnderlayTransportId};
use ts_tunnel::NodeKeyPair;

use crate::{
    DataplaneSnap, EventResult, FastInboundResult, FastOutboundResult, FastOverlayIn,
    FastUnderlayOut, InlineAuthUdpPeers, InlinePeers,
};

/// Bounded capacity for dataplane overlay/underlay queues so kernel TUN/socket buffers provide
/// backpressure instead of letting userspace `Vec<PacketMut>` allocations grow without bound.
pub const DATAPLANE_CHANNEL_CAP: usize = 512;

/// Queue for packets leaving the data plane "up" into an overlay transport.
pub type DataplaneToOverlay = mpsc::Sender<Vec<PacketMut>>;

/// Queue for packets entering the data plane "down" from an overlay transport.
pub type DataplaneFromOverlay = mpsc::Receiver<Vec<PacketMut>>;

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
/// carrying each `(PeerId, direct_udp_src, local_ip)` tuple.
pub type AuthenticatedUdpRxHook =
    Arc<dyn Fn(&[(PeerId, std::net::SocketAddr, Option<std::net::IpAddr>)]) + Send + Sync>;

#[derive(Clone)]
struct AsyncDataplaneSnap {
    dp: DataplaneSnap,
    overlay_transports: Arc<HashMap<OverlayTransportId, DataplaneToOverlay>>,
    underlay_transports: Arc<HashMap<UnderlayTransportId, DataplaneToUnderlay>>,
    disco_key_sink: Option<DataplaneToDiscoKeySink>,
    outbound_activity_hook: Option<OutboundActivityHook>,
    handshake_response_hook: Option<HandshakeResponseHook>,
    authenticated_udp_rx_hook: Option<AuthenticatedUdpRxHook>,
}

#[derive(Default)]
struct TransportConfig {
    overlay_transports: HashMap<OverlayTransportId, DataplaneToOverlay>,
    underlay_transports: HashMap<UnderlayTransportId, DataplaneToUnderlay>,
    disco_key_sink: Option<DataplaneToDiscoKeySink>,
    outbound_activity_hook: Option<OutboundActivityHook>,
    handshake_response_hook: Option<HandshakeResponseHook>,
    authenticated_udp_rx_hook: Option<AuthenticatedUdpRxHook>,
}

impl TransportConfig {
    fn build_async_snap(&self, dp: DataplaneSnap) -> Arc<AsyncDataplaneSnap> {
        Arc::new(AsyncDataplaneSnap {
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
    direct_peers: Vec<(PeerId, Vec<PacketMut>)>,
}

impl TxInlineScratch {
    #[inline]
    fn reclaim_ur_out(&mut self, mut batches: Vec<((UnderlayTransportId, PeerId), Vec<PacketMut>)>) {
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
    from_overlay: DataplaneFromOverlay,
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
    /// Serializes control-plane updates and `inner()` checkouts (never touched on steady-state TX/RX).
    control_lock: Mutex<TransportConfig>,
    /// Immutable routing/filter/transport snapshot read lock-free via `snap_gen` + [`SnapCache`].
    snapshot: std::sync::RwLock<Arc<AsyncDataplaneSnap>>,
    snap_gen: AtomicU64,

    tx_poll: Mutex<TxPollState>,
    rx_poll: Mutex<RxPollState>,
    step_cursor: Mutex<StepCursor>,

    transports_changed: tokio::sync::Notify,
    event_wake: tokio::sync::Notify,
    /// Tripped fail-closed when `run_arc` is aborted (e.g. `SecurityGuard::packet_pump`).
    pump_halted: AtomicBool,

    underlay_down: DataplaneToUnderlay,
    auth_underlay_down: DataplaneToUnderlay,
    overlay_up: DataplaneToOverlay,

    next_underlay_transport: AtomicU32,
    next_overlay_transport: AtomicU32,
    acl_drops: Arc<AtomicU64>,
    acl_drop_log: Arc<crate::AclDropLog>,
    /// Lock-free cache of `sync.next_event()` (nanos since `NEXT_EVENT_EPOCH`).
    cached_next_event_ns: AtomicU64,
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

fn coalesce_same_peer_underlay(
    peer_id: PeerId,
    mut underlay_pkts: Vec<PacketMut>,
    from_underlay: &mut DataplaneFromUnderlay,
    pending_underlay: &mut Option<(PeerId, Vec<PacketMut>)>,
) -> Vec<PacketMut> {
    if underlay_pkts.len() > MAX_COALESCED_PKTS {
        let tail = underlay_pkts.split_off(MAX_COALESCED_PKTS);
        *pending_underlay = Some((peer_id, tail));
        return underlay_pkts;
    }
    while underlay_pkts.len() < MAX_COALESCED_PKTS {
        match from_underlay.try_recv() {
            Ok((next_peer, mut more)) if next_peer == peer_id => {
                let remaining = MAX_COALESCED_PKTS - underlay_pkts.len();
                if more.len() > remaining {
                    let tail = more.split_off(remaining);
                    underlay_pkts.append(&mut more);
                    ts_packet::pool::recycle_packet_vec(more);
                    *pending_underlay = Some((next_peer, tail));
                    break;
                }
                underlay_pkts.append(&mut more);
                ts_packet::pool::recycle_packet_vec(more);
            }
            Ok(other) => {
                *pending_underlay = Some(other);
                break;
            }
            Err(_) => break,
        }
    }
    underlay_pkts
}

fn coalesce_overlay_batches(
    mut overlay_pkts: Vec<PacketMut>,
    from_overlay: &mut DataplaneFromOverlay,
    pending_overlay: &mut Option<Vec<PacketMut>>,
) -> Vec<PacketMut> {
    if overlay_pkts.len() > MAX_COALESCED_PKTS {
        *pending_overlay = Some(overlay_pkts.split_off(MAX_COALESCED_PKTS));
        return overlay_pkts;
    }
    while overlay_pkts.len() < MAX_COALESCED_PKTS {
        let Ok(mut more) = from_overlay.try_recv() else {
            break;
        };
        let remaining = MAX_COALESCED_PKTS - overlay_pkts.len();
        if more.len() > remaining {
            *pending_overlay = Some(more.split_off(remaining));
            overlay_pkts.append(&mut more);
            ts_packet::pool::recycle_packet_vec(more);
            break;
        }
        overlay_pkts.append(&mut more);
        ts_packet::pool::recycle_packet_vec(more);
    }
    overlay_pkts
}

struct OwnedPumpHaltGuard(std::sync::Weak<DataPlane>);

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
        let initial_snap = ctrl.build_async_snap(sync.build_snap());

        Self {
            fast_dp: std::sync::Mutex::new(Some(sync)),
            control_lock: Mutex::new(ctrl),
            snapshot: std::sync::RwLock::new(initial_snap),
            snap_gen: AtomicU64::new(1),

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
            overlay_up,

            next_overlay_transport: Default::default(),
            next_underlay_transport: Default::default(),
            acl_drops,
            acl_drop_log,
            cached_next_event_ns: AtomicU64::new(NEXT_EVENT_INVALID),
        }
    }

    /// Report whether packet processing was halted by [`Self::halt`] or aborting [`Self::run_arc`].
    #[inline]
    pub fn is_halted(&self) -> bool {
        self.pump_halted.load(Ordering::Acquire)
    }

    /// Synchronously trip the fail-closed inline packet-processing gate.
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
            cache.version = cur_gen;
            cache.snap = Some(fresh);
        }
        match cache.snap.as_ref() {
            Some(s) => s,
            None => unreachable!("snapshot just populated"),
        }
    }

    fn publish_snap(&self, snap: Arc<AsyncDataplaneSnap>) {
        *self
            .snapshot
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = snap;
        self.snap_gen.fetch_add(1, Ordering::Release);
    }

    #[inline]
    fn store_next_event(&self, next: Option<Instant>) {
        let new_raw = encode_next_event(next);
        let prev_raw = self.cached_next_event_ns.swap(new_raw, Ordering::AcqRel);
        let wake_timer = new_raw == NEXT_EVENT_INVALID
            || (new_raw != NEXT_EVENT_NONE
                && (prev_raw == NEXT_EVENT_NONE
                    || prev_raw == NEXT_EVENT_INVALID
                    || new_raw < prev_raw));
        if wake_timer {
            self.event_wake.notify_one();
        }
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
            drop(slot);
            self.publish_snap(ctrl.build_async_snap(dp_snap));
        }
    }

    /// Replace the local WireGuard static keypair in-place after control confirms a node-key
    /// rotation, keeping the lock-free `next_event` deadline cache synchronized.
    pub async fn set_node_key(&self, my_key: NodeKeyPair) -> bool {
        let ctrl = self.control_lock.lock().await;
        let (changed, next_ev, dp_snap) = {
            let mut slot = self
                .fast_dp
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let dp = slot.as_mut().expect("fast_dp present under control_lock");
            let changed = dp.set_node_key(my_key);
            if changed {
                (true, dp.next_event(), Some(dp.build_snap()))
            } else {
                (false, None, None)
            }
        };
        if let Some(dp_snap) = dp_snap {
            self.publish_snap(ctrl.build_async_snap(dp_snap));
            self.store_next_event(next_ev);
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
        let (to_peers, next_ev, dp_snap) = {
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

            dp.or_out.swap(overlay_out);
            dp.ur_out.table = underlay_out;
            dp.fallback_ur_out = fallback_underlay_out;

            let retried = if changed_peers.is_empty() {
                HashMap::new()
            } else {
                dp.retry_pending_handshakes(changed_peers)
            };
            (retried, dp.next_event(), dp.build_snap())
        };
        let async_snap = ctrl.build_async_snap(dp_snap);
        let notify_waiters = !to_peers.is_empty();
        for ((tid, peer_id), packets) in to_peers {
            send_one_underlay(&async_snap, tid, peer_id, packets);
        }
        self.publish_snap(async_snap);
        self.store_next_event(next_ev);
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
        let next = self
            .with_dp_mut(|dp| dp.sync_wg_next_event_and_get())
            .await;
        self.cached_next_event_ns
            .store(encode_next_event(next), Ordering::Release);
        next
    }

    async fn execute_outbound_with_snap(
        &self,
        snap: &AsyncDataplaneSnap,
        scratch: &mut TxInlineScratch,
        mut packets: Vec<PacketMut>,
    ) -> FastOutboundResult {
        snap.dp.filter_and_track_outbound(&mut packets);

        match snap
            .dp
            .or_out
            .route_vec_into(packets, &mut scratch.or_wg, &mut scratch.or_loopback)
        {
            or::outbound::FastVecResult::Empty => FastOutboundResult {
                to_peers: FastUnderlayOut::Empty,
                loopback: FastOverlayIn::Empty,
                active_peers: InlinePeers::Empty,
            },
            or::outbound::FastVecResult::SingleWireguard(peer, pkts) => {
                let active_peers = if pkts.is_empty() {
                    InlinePeers::Empty
                } else {
                    InlinePeers::One(peer)
                };
                let wg_peer = ts_tunnel::PeerId(peer.0);
                let now = Instant::now();
                let (prepared, imm_ev) = self
                    .with_dp_mut(|dp| {
                        let prep = dp.wireguard.prepare_send_single(wg_peer, pkts, now);
                        let ev = match &prep {
                            ts_tunnel::PreparedSendSingle::Immediate(_) => {
                                Some(dp.sync_wg_next_event_and_get())
                            }
                            ts_tunnel::PreparedSendSingle::Ready { .. } => None,
                        };
                        (prep, ev)
                    })
                    .await;
                let encrypted = match prepared {
                    ts_tunnel::PreparedSendSingle::Immediate(pkts) => {
                        if let Some(ev) = imm_ev {
                            self.store_next_event(ev);
                        }
                        pkts
                    }
                    ts_tunnel::PreparedSendSingle::Ready {
                        session,
                        start_nonce,
                        count,
                        mut packets,
                    } => {
                        // Phase 2: AEAD seal runs completely unlocked in parallel with RX!
                        session.seal_prepared_slice(start_nonce, count, &mut packets);
                        let next_ev = self
                            .with_dp_mut(|dp| {
                                dp.wireguard
                                    .commit_send_single(wg_peer, &session, &mut packets, now);
                                dp.sync_wg_next_event_and_get()
                            })
                            .await;
                        self.store_next_event(next_ev);
                        packets
                    }
                };
                let to_peers = if encrypted.is_empty() {
                    ts_packet::pool::recycle_packet_vec(encrypted);
                    FastUnderlayOut::Empty
                } else if let Some(&tid) = snap.dp.ur_out.table.get(&peer) {
                    FastUnderlayOut::Single((tid, peer), encrypted)
                } else {
                    ts_packet::pool::recycle_packet_vec(encrypted);
                    FastUnderlayOut::Empty
                };
                FastOutboundResult {
                    to_peers,
                    loopback: FastOverlayIn::Empty,
                    active_peers,
                }
            }
            or::outbound::FastVecResult::General => {
                let active_peers = InlinePeers::from_wg_batches(&scratch.or_wg);
                let to_peers = if scratch.or_wg.is_empty() {
                    FastUnderlayOut::Empty
                } else {
                    scratch.wg_send.clear();
                    scratch.wg_send.extend(
                        scratch
                            .or_wg
                            .drain(..)
                            .map(|(k, v)| (ts_tunnel::PeerId(k.0), v)),
                    );
                    if scratch.or_wg.capacity() > 256 {
                        scratch.or_wg = Vec::new();
                    }
                    let now = Instant::now();
                    let wg_send = &mut scratch.wg_send;
                    let send_jobs = &mut scratch.send_jobs;
                    let (prep, imm_ev) = self
                        .with_dp_mut(|dp| {
                            let res = dp.wireguard.prepare_send_batch(now, wg_send, send_jobs);
                            let ev = if res.is_none() {
                                Some(dp.sync_wg_next_event_and_get())
                            } else {
                                None
                            };
                            (res, ev)
                        })
                        .await;
                    if let Some((total_pkts, total_work)) = prep {
                        let (parallel_ran, any_err) = ts_tunnel::Endpoint::seal_prepared_batch(
                            &mut scratch.wg_send,
                            &scratch.send_jobs,
                            total_pkts,
                            total_work,
                        );
                        let wg_send = &mut scratch.wg_send;
                        let send_jobs = &mut scratch.send_jobs;
                        let next_ev = self
                            .with_dp_mut(|dp| {
                                dp.wireguard.commit_send_batch(
                                    now,
                                    wg_send,
                                    send_jobs,
                                    parallel_ran,
                                    any_err,
                                );
                                dp.sync_wg_next_event_and_get()
                            })
                            .await;
                        self.store_next_event(next_ev);
                    } else if let Some(ev) = imm_ev {
                        self.store_next_event(ev);
                    }
                    if scratch.send_jobs.capacity() > 256 {
                        scratch.send_jobs = Vec::new();
                    }
                    let mut ur_batch = core::mem::take(&mut scratch.ur_out);
                    snap.dp.ur_out.route_into_vec(
                        scratch.wg_send.drain(..).map(|(k, v)| (PeerId(k.0), v)),
                        &mut ur_batch,
                    );
                    if scratch.wg_send.capacity() > 256 {
                        scratch.wg_send = Vec::new();
                    }
                    if ur_batch.is_empty() {
                        scratch.reclaim_ur_out(ur_batch);
                        FastUnderlayOut::Empty
                    } else if ur_batch.len() == 1
                        && let Some((key, pkts)) = ur_batch.pop()
                    {
                        scratch.reclaim_ur_out(ur_batch);
                        FastUnderlayOut::Single(key, pkts)
                    } else {
                        FastUnderlayOut::BatchVec(ur_batch)
                    }
                };
                let loopback = if scratch.or_loopback.is_empty() {
                    FastOverlayIn::Empty
                } else if scratch.or_loopback.len() == 1
                    && let Some((id, pkts)) = scratch.or_loopback.pop()
                {
                    if scratch.or_loopback.capacity() > 256 {
                        scratch.or_loopback = Vec::new();
                    }
                    FastOverlayIn::Single(id, pkts)
                } else {
                    FastOverlayIn::BatchVec(core::mem::take(&mut scratch.or_loopback))
                };
                FastOutboundResult {
                    to_peers,
                    loopback,
                    active_peers,
                }
            }
        }
    }

    async fn execute_inbound_with_snap(
        &self,
        snap: &AsyncDataplaneSnap,
        peer_id: PeerId,
        authenticated: bool,
        mut packets: Vec<PacketMut>,
    ) -> FastInboundResult {
        if packets.is_empty() {
            ts_packet::pool::recycle_packet_vec(packets);
            return FastInboundResult {
                to_local: FastOverlayIn::Empty,
                to_peers: FastUnderlayOut::Empty,
                learned_disco_keys: Vec::new(),
                rejected_flows: Vec::new(),
                handshake_responded_peers: Vec::new(),
                authenticated_udp_peers: InlineAuthUdpPeers::Empty,
            };
        }

        let first_kind =
            ts_tunnel::prefilter_inbound_packet(&snap.dp.mac_receiver, packets[0].as_ref());
        let single_sid = match first_kind {
            ts_tunnel::InboundFrameKind::TransportData(sid)
                if packets[1..].iter().all(|p| {
                    ts_tunnel::prefilter_inbound_packet(&snap.dp.mac_receiver, p.as_ref())
                        == ts_tunnel::InboundFrameKind::TransportData(sid)
                }) =>
            {
                Some(sid)
            }
            _ => None,
        };

        let wg_from = Some(ts_tunnel::PeerId(peer_id.0));
        let recv_res = if let Some(sid) = single_sid {
            let now = Instant::now();
            let (prep, imm_ev) = self
                .with_dp_mut(|dp| {
                    let p = dp.wireguard.prepare_recv_single_session(
                        wg_from,
                        authenticated,
                        sid,
                        packets,
                        now,
                    );
                    let ev = match &p {
                        ts_tunnel::PreparedRecvSingle::Completed(_) => {
                            Some(dp.sync_wg_next_event_and_get())
                        }
                        ts_tunnel::PreparedRecvSingle::Active { .. } => None,
                    };
                    (p, ev)
                })
                .await;
            match prep {
                ts_tunnel::PreparedRecvSingle::Completed(done) => {
                    if let Some(ev) = imm_ev {
                        self.store_next_event(ev);
                    }
                    done
                }
                ts_tunnel::PreparedRecvSingle::Active {
                    target_peer_id,
                    session,
                    packets,
                } => {
                    // Phase 2: AEAD open + ReplayWindow commit runs completely outside `fast_dp`!
                    let decrypted = session.decrypt_shared(packets);
                    if decrypted.is_empty() {
                        ts_packet::pool::recycle_packet_vec(decrypted);
                        return FastInboundResult {
                            to_local: FastOverlayIn::Empty,
                            to_peers: FastUnderlayOut::Empty,
                            learned_disco_keys: Vec::new(),
                            rejected_flows: Vec::new(),
                            handshake_responded_peers: Vec::new(),
                            authenticated_udp_peers: InlineAuthUdpPeers::Empty,
                        };
                    }
                    let (committed, next_ev) = self
                        .with_dp_mut(|dp| {
                            let r = dp.wireguard.commit_recv_single_session(
                                target_peer_id,
                                &session,
                                decrypted,
                                now,
                            );
                            let ev = dp.sync_wg_next_event_and_get();
                            (r, ev)
                        })
                        .await;
                    self.store_next_event(next_ev);
                    committed
                }
            }
        } else {
            // Prefilter malformed frames and bad-mac1 HandshakeInitiation/Response outside `fast_dp`.
            let mut write = 0usize;
            for read in 0..packets.len() {
                if ts_tunnel::prefilter_inbound_packet(&snap.dp.mac_receiver, packets[read].as_ref())
                    != ts_tunnel::InboundFrameKind::Drop
                {
                    if write != read {
                        packets.swap(write, read);
                    }
                    write += 1;
                }
            }
            if write < packets.len() {
                ts_packet::pool::recycle_batch(packets.drain(write..));
            }
            if packets.is_empty() {
                ts_packet::pool::recycle_packet_vec(packets);
                return FastInboundResult {
                    to_local: FastOverlayIn::Empty,
                    to_peers: FastUnderlayOut::Empty,
                    learned_disco_keys: Vec::new(),
                    rejected_flows: Vec::new(),
                    handshake_responded_peers: Vec::new(),
                    authenticated_udp_peers: InlineAuthUdpPeers::Empty,
                };
            }
            let (res, next_ev) = self
                .with_dp_mut(|dp| {
                    let r = dp
                        .wireguard
                        .recv_from_origin_fast(wg_from, authenticated, packets);
                    let ev = dp.sync_wg_next_event_and_get();
                    (r, ev)
                })
                .await;
            self.store_next_event(next_ev);
            res
        };

        // Post-decrypt source filter, ACL packet filter, FlowCache, and inbound BART routing
        // all execute outside `fast_dp`!
        let (mut inbound_res, mut raw_to_peers, deferred_tsmp) =
            snap.dp.filter_and_route_inbound(authenticated, recv_res);
        if let Some(deferred) = deferred_tsmp {
            let next_ev = self
                .with_dp_mut(|dp| {
                    dp.seal_deferred_inbound_tsmp(deferred, &mut raw_to_peers);
                    dp.sync_wg_next_event_and_get()
                })
                .await;
            self.store_next_event(next_ev);
        }
        inbound_res.to_peers = snap.dp.route_inbound_underlay_replies(raw_to_peers);
        inbound_res
    }

    /// Zero-channel-hop outbound fast path for direct `TUN -> DataPlane -> MagicSock` execution.
    ///
    /// Returns `Err(DataplaneHalted)` immediately (recycling `packets`) if [`Self::run_arc`] was halted.
    pub async fn process_outbound_inline(
        &self,
        scratch: &mut TxInlineScratch,
        snap_cache: &mut SnapCache,
        packets: Vec<PacketMut>,
        direct_underlay: Option<UnderlayTransportId>,
    ) -> Result<DirectPeerBatches, DataplaneHalted> {
        if self.is_halted() {
            ts_packet::pool::recycle_packet_vec(packets);
            return Err(DataplaneHalted);
        }
        let snap = self.load_snap(snap_cache).clone();
        let FastOutboundResult {
            to_peers,
            loopback,
            active_peers,
        } = self
            .execute_outbound_with_snap(&snap, scratch, packets)
            .await;

        if self.is_halted() {
            drop_fast_underlay(to_peers, scratch);
            drop_fast_overlay(loopback, scratch);
            return Err(DataplaneHalted);
        }

        write_fast_to_overlay(&snap, Some(scratch), loopback);

        let active_slice = active_peers.as_slice();
        if !active_slice.is_empty()
            && let Some(hook) = &snap.outbound_activity_hook
        {
            hook(active_slice);
        }

        let direct_out = match (direct_underlay, to_peers) {
            (_, FastUnderlayOut::Empty) => DirectPeerBatches::Empty,
            (Some(want_tid), FastUnderlayOut::Single((tid, peer), pkts)) if tid == want_tid => {
                DirectPeerBatches::Single(peer, pkts)
            }
            (_, single @ FastUnderlayOut::Single(..)) => {
                write_fast_to_underlay(&snap, Some(scratch), single);
                DirectPeerBatches::Empty
            }
            (Some(want_tid), FastUnderlayOut::BatchVec(mut batches)) => {
                scratch.direct_peers.clear();
                for ((tid, peer), pkts) in batches.drain(..) {
                    if tid == want_tid {
                        scratch.direct_peers.push((peer, pkts));
                    } else {
                        send_one_underlay(&snap, tid, peer, pkts);
                    }
                }
                scratch.reclaim_ur_out(batches);
                if scratch.direct_peers.is_empty() {
                    DirectPeerBatches::Empty
                } else if scratch.direct_peers.len() == 1
                    && let Some((peer, pkts)) = scratch.direct_peers.pop()
                {
                    DirectPeerBatches::Single(peer, pkts)
                } else {
                    DirectPeerBatches::Many(core::mem::take(&mut scratch.direct_peers))
                }
            }
            (None, bv @ FastUnderlayOut::BatchVec(..)) => {
                write_fast_to_underlay(&snap, Some(scratch), bv);
                DirectPeerBatches::Empty
            }
            (Some(want_tid), FastUnderlayOut::Many(map)) => {
                scratch.direct_peers.clear();
                for ((tid, peer), pkts) in map {
                    if tid == want_tid {
                        scratch.direct_peers.push((peer, pkts));
                    } else {
                        send_one_underlay(&snap, tid, peer, pkts);
                    }
                }
                if scratch.direct_peers.is_empty() {
                    DirectPeerBatches::Empty
                } else if scratch.direct_peers.len() == 1
                    && let Some((peer, pkts)) = scratch.direct_peers.pop()
                {
                    DirectPeerBatches::Single(peer, pkts)
                } else {
                    DirectPeerBatches::Many(core::mem::take(&mut scratch.direct_peers))
                }
            }
            (None, many @ FastUnderlayOut::Many(..)) => {
                write_fast_to_underlay(&snap, Some(scratch), many);
                DirectPeerBatches::Empty
            }
        };

        Ok(direct_out)
    }

    /// Zero-channel-hop inbound fast path for direct `MagicSock -> DataPlane -> TUN` execution.
    ///
    /// Returns `Err(DataplaneHalted)` immediately (recycling `packets`) if [`Self::run_arc`] was halted.
    pub async fn process_inbound_inline(
        &self,
        snap_cache: &mut SnapCache,
        peer_id: PeerId,
        authenticated: bool,
        packets: Vec<PacketMut>,
        direct_overlay: Option<OverlayTransportId>,
    ) -> Result<Option<Vec<PacketMut>>, DataplaneHalted> {
        if self.is_halted() {
            ts_packet::pool::recycle_packet_vec(packets);
            return Err(DataplaneHalted);
        }
        let snap = self.load_snap(snap_cache).clone();
        let FastInboundResult {
            to_local,
            to_peers,
            learned_disco_keys,
            rejected_flows: _,
            handshake_responded_peers,
            authenticated_udp_peers,
        } = self
            .execute_inbound_with_snap(&snap, peer_id, authenticated, packets)
            .await;

        if self.is_halted() {
            let mut tmp = TxInlineScratch::default();
            drop_fast_underlay(to_peers, &mut tmp);
            drop_fast_overlay(to_local, &mut tmp);
            return Err(DataplaneHalted);
        }

        write_fast_to_underlay(&snap, None, to_peers);

        let direct_local = match (direct_overlay, to_local) {
            (_, FastOverlayIn::Empty) => None,
            (Some(want_id), FastOverlayIn::Single(id, pkts)) if id == want_id => Some(pkts),
            (_, single @ FastOverlayIn::Single(..)) => {
                write_fast_to_overlay(&snap, None, single);
                None
            }
            (Some(want_id), FastOverlayIn::BatchVec(mut batches)) => {
                let mut found: Option<Vec<PacketMut>> = None;
                for (id, mut pkts) in batches.drain(..) {
                    if id == want_id {
                        match &mut found {
                            None => found = Some(pkts),
                            Some(existing) => {
                                existing.append(&mut pkts);
                                ts_packet::pool::recycle_packet_vec(pkts);
                            }
                        }
                    } else {
                        send_one_overlay(&snap, id, pkts);
                    }
                }
                found
            }
            (None, bv @ FastOverlayIn::BatchVec(..)) => {
                write_fast_to_overlay(&snap, None, bv);
                None
            }
            (Some(want_id), FastOverlayIn::Many(mut map)) => {
                let found = map.remove(&want_id);
                for (id, pkts) in map {
                    send_one_overlay(&snap, id, pkts);
                }
                found
            }
            (None, many @ FastOverlayIn::Many(..)) => {
                write_fast_to_overlay(&snap, None, many);
                None
            }
        };

        dispatch_inbound_hooks(
            &snap,
            &handshake_responded_peers,
            &authenticated_udp_peers,
            learned_disco_keys,
        );

        Ok(direct_local)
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

            let snap = self.load_snap(&mut tx.snap_cache).clone();
            let FastOutboundResult {
                to_peers,
                loopback,
                active_peers,
            } = self
                .execute_outbound_with_snap(&snap, &mut tx.scratch, overlay_pkts)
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
            let (peer_id, authenticated, underlay_pkts, snap) = {
                let mut rx = self.rx_poll.lock().await;
                if rx.fast_turns >= COOP_YIELD_TURNS {
                    rx.fast_turns = 0;
                    drop(rx);
                    tokio::task::yield_now().await;
                    rx = self.rx_poll.lock().await;
                }
                if let Some((pid, auth, pkts)) = try_take_rx_underlay(&mut rx) {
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
                    let snap = self.load_snap(&mut rx.snap_cache).clone();
                    (pid, auth, pkts, snap)
                }
            };

            let FastInboundResult {
                to_local,
                to_peers,
                learned_disco_keys,
                rejected_flows: _,
                handshake_responded_peers,
                authenticated_udp_peers,
            } = self
                .execute_inbound_with_snap(&snap, peer_id, authenticated, underlay_pkts)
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
                let (EventResult { to_peers }, next_ev) = self
                    .with_dp_mut(|dp| {
                        let res = dp.process_events();
                        let ev = dp.next_event();
                        (res, ev)
                    })
                    .await;
                self.store_next_event(next_ev);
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
                    _ = self.transports_changed.notified() => SelectResult::TransportsChanged,
                    _ = sleep_until_event(next_event.map(Into::into)) => SelectResult::Event,
                }
            }
        };

        drop(rx);
        drop(cursor);

        let snap = self.load_snap(&mut tx.snap_cache).clone();
        match select_result {
            SelectResult::OverlayDown(overlay_down) => {
                let FastOutboundResult {
                    to_peers,
                    loopback,
                    active_peers,
                } = self
                    .execute_outbound_with_snap(&snap, &mut tx.scratch, overlay_down)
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
                let FastInboundResult {
                    to_local,
                    to_peers,
                    learned_disco_keys,
                    rejected_flows: _,
                    handshake_responded_peers,
                    authenticated_udp_peers,
                } = self
                    .execute_inbound_with_snap(&snap, peer_id, authenticated, packets)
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
                let (EventResult { to_peers }, next_ev) = self
                    .with_dp_mut(|dp| {
                        let res = dp.process_events();
                        let ev = dp.next_event();
                        (res, ev)
                    })
                    .await;
                self.store_next_event(next_ev);
                write_fast_to_underlay(&snap, None, FastUnderlayOut::Many(to_peers));
            }
            SelectResult::TransportsChanged => {
                drop(tx);
                let next_ev = self
                    .with_dp_mut(|dp| dp.sync_wg_next_event_and_get())
                    .await;
                self.store_next_event(next_ev);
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
                    dp.sync_wireguard_timers();
                    let dp_snap = dp.build_snap();
                    let async_snap = self.ctrl.build_async_snap(dp_snap);
                    *self
                        .slf
                        .fast_dp
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(dp);
                    self.slf.publish_snap(async_snap);
                }
                self.slf.event_wake.notify_one();
                self.slf.transports_changed.notify_waiters();
            }
        }

        let ctrl = self.control_lock.lock().await;
        let dp = self
            .fast_dp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .expect("fast_dp present under control_lock");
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

fn try_take_rx_underlay(rx: &mut RxPollState) -> Option<(PeerId, bool, Vec<PacketMut>)> {
    let take_auth = |rx: &mut RxPollState| -> Option<(PeerId, bool, Vec<PacketMut>)> {
        let (peer_id, first) = rx
            .pending_auth_underlay
            .take()
            .or_else(|| rx.from_auth_underlay.try_recv().ok())?;
        rx.fast_turns = rx.fast_turns.saturating_add(1);
        rx.prefer_auth_underlay = false;
        let RxPollState {
            from_auth_underlay,
            pending_auth_underlay,
            ..
        } = rx;
        let pkts = coalesce_same_peer_underlay(
            peer_id,
            first,
            from_auth_underlay,
            pending_auth_underlay,
        );
        Some((peer_id, true, pkts))
    };

    let take_unauth = |rx: &mut RxPollState| -> Option<(PeerId, bool, Vec<PacketMut>)> {
        let (peer_id, first) = rx
            .pending_underlay
            .take()
            .or_else(|| rx.from_underlay.try_recv().ok())?;
        rx.fast_turns = rx.fast_turns.saturating_add(1);
        rx.prefer_auth_underlay = true;
        let RxPollState {
            from_underlay,
            pending_underlay,
            ..
        } = rx;
        let pkts = coalesce_same_peer_underlay(peer_id, first, from_underlay, pending_underlay);
        Some((peer_id, false, pkts))
    };

    if rx.prefer_auth_underlay {
        take_auth(rx).or_else(|| take_unauth(rx))
    } else {
        take_unauth(rx).or_else(|| take_auth(rx))
    }
}

#[inline]
fn dispatch_inbound_hooks(
    snap: &AsyncDataplaneSnap,
    handshake_responded_peers: &[PeerId],
    authenticated_udp_peers: &InlineAuthUdpPeers,
    learned_disco_keys: Vec<LearnedDiscoKey>,
) {
    if !handshake_responded_peers.is_empty()
        && let Some(hook) = &snap.handshake_response_hook
    {
        hook(handshake_responded_peers);
    }

    let auth_udp_slice = authenticated_udp_peers.as_slice();
    if !auth_udp_slice.is_empty()
        && let Some(hook) = &snap.authenticated_udp_rx_hook
    {
        hook(auth_udp_slice);
    }

    if !learned_disco_keys.is_empty()
        && let Some(sink) = &snap.disco_key_sink
    {
        for learned in learned_disco_keys {
            if sink.send(learned).is_err() {
                tracing::debug!("disco key sink closed; dropping TSMP disco-key advertisement");
                break;
            }
        }
    }
}

fn drop_fast_overlay(out: FastOverlayIn, scratch: &mut TxInlineScratch) {
    match out {
        FastOverlayIn::Empty => {}
        FastOverlayIn::Single(_, packets) => ts_packet::pool::recycle_packet_vec(packets),
        FastOverlayIn::BatchVec(mut batches) => {
            for (_, packets) in batches.drain(..) {
                ts_packet::pool::recycle_packet_vec(packets);
            }
            scratch.reclaim_loopback(batches);
        }
        FastOverlayIn::Many(map) => {
            for (_, packets) in map {
                ts_packet::pool::recycle_packet_vec(packets);
            }
        }
    }
}

fn drop_fast_underlay(out: FastUnderlayOut, scratch: &mut TxInlineScratch) {
    match out {
        FastUnderlayOut::Empty => {}
        FastUnderlayOut::Single(_, packets) => ts_packet::pool::recycle_packet_vec(packets),
        FastUnderlayOut::BatchVec(mut batches) => {
            for (_, packets) in batches.drain(..) {
                ts_packet::pool::recycle_packet_vec(packets);
            }
            scratch.reclaim_ur_out(batches);
        }
        FastUnderlayOut::Many(map) => {
            for (_, packets) in map {
                ts_packet::pool::recycle_packet_vec(packets);
            }
        }
    }
}

#[inline]
fn send_one_overlay(snap: &AsyncDataplaneSnap, id: OverlayTransportId, packets: Vec<PacketMut>) {
    if let Some(queue) = snap.overlay_transports.get(&id) {
        tracing::trace!(overlay_id = ?id, n_packets = packets.len());
        match queue.try_send(packets) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(dropped)) => {
                tracing::trace!(overlay_id = ?id, n_packets = dropped.len(), "overlay queue full; tail-dropping batch");
                ts_packet::pool::recycle_packet_vec(dropped);
            }
            Err(mpsc::error::TrySendError::Closed(dropped)) => {
                tracing::debug!(overlay_id = ?id, "overlay queue closed during send");
                ts_packet::pool::recycle_packet_vec(dropped);
            }
        }
    } else {
        ts_packet::pool::recycle_packet_vec(packets);
    }
}

#[inline]
fn write_fast_to_overlay(
    snap: &AsyncDataplaneSnap,
    scratch: Option<&mut TxInlineScratch>,
    out: FastOverlayIn,
) {
    match out {
        FastOverlayIn::Empty => {}
        FastOverlayIn::Single(id, packets) => send_one_overlay(snap, id, packets),
        FastOverlayIn::BatchVec(mut batches) => {
            for (id, packets) in batches.drain(..) {
                send_one_overlay(snap, id, packets);
            }
            if let Some(sc) = scratch {
                sc.reclaim_loopback(batches);
            }
        }
        FastOverlayIn::Many(map) => {
            for (id, packets) in map {
                send_one_overlay(snap, id, packets);
            }
        }
    }
}

#[inline]
fn send_one_underlay(
    snap: &AsyncDataplaneSnap,
    tid: UnderlayTransportId,
    peer_id: PeerId,
    packets: Vec<PacketMut>,
) {
    tracing::trace!(underlay_id = ?tid, %peer_id, n_packets = packets.len());

    if let Some(queue) = snap.underlay_transports.get(&tid) {
        match queue.try_send((peer_id, packets)) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full((_, dropped))) => {
                tracing::trace!(underlay_id = ?tid, %peer_id, n_packets = dropped.len(), "underlay queue full; tail-dropping batch");
                ts_packet::pool::recycle_packet_vec(dropped);
            }
            Err(mpsc::error::TrySendError::Closed((_, dropped))) => {
                tracing::debug!(underlay_id = ?tid, %peer_id, "underlay queue closed during send");
                ts_packet::pool::recycle_packet_vec(dropped);
            }
        }
    } else {
        ts_packet::pool::recycle_packet_vec(packets);
    }
}

#[inline]
fn write_fast_to_underlay(
    snap: &AsyncDataplaneSnap,
    scratch: Option<&mut TxInlineScratch>,
    out: FastUnderlayOut,
) {
    match out {
        FastUnderlayOut::Empty => {}
        FastUnderlayOut::Single((tid, peer_id), packets) => {
            send_one_underlay(snap, tid, peer_id, packets);
        }
        FastUnderlayOut::BatchVec(mut batches) => {
            for ((tid, peer_id), packets) in batches.drain(..) {
                send_one_underlay(snap, tid, peer_id, packets);
            }
            if let Some(sc) = scratch {
                sc.reclaim_ur_out(batches);
            }
        }
        FastUnderlayOut::Many(map) => {
            for ((tid, peer_id), packets) in map {
                send_one_underlay(snap, tid, peer_id, packets);
            }
        }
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
mod tests {
    use super::*;

    #[test]
    fn no_scheduled_event_still_wakes_within_floor() {
        let now = std::time::Instant::now();
        let woke = next_wakeup(None, now, MAX_IDLE_SLEEP);
        assert_eq!(
            woke,
            now + MAX_IDLE_SLEEP,
            "a None deadline must collapse to the bounded floor, never block forever"
        );
    }

    #[test]
    fn near_event_is_honored_exactly() {
        let now = std::time::Instant::now();
        let soon = now + core::time::Duration::from_millis(50);
        assert_eq!(
            next_wakeup(Some(soon), now, MAX_IDLE_SLEEP),
            soon,
            "an event sooner than the floor must wake exactly on its deadline"
        );
    }

    #[test]
    fn far_event_is_honored_not_clamped() {
        let now = std::time::Instant::now();
        let far = now + core::time::Duration::from_secs(3600);
        assert_eq!(
            next_wakeup(Some(far), now, MAX_IDLE_SLEEP),
            far,
            "a far-off scheduled event must be honored exactly, not clamped to the idle floor"
        );
    }

    #[test]
    fn keepalive_in_25s_sleeps_to_the_deadline_not_the_floor() {
        let now = std::time::Instant::now();
        let keepalive_due = now + core::time::Duration::from_secs(25);
        let woke = next_wakeup(Some(keepalive_due), now, MAX_IDLE_SLEEP);
        assert_eq!(
            woke, keepalive_due,
            "a 25s keepalive deadline must be slept to directly (one wakeup), not capped at the idle floor"
        );
        assert!(
            woke > now + MAX_IDLE_SLEEP,
            "the wakeup must be well past the idle floor: the floor must not shorten a real deadline"
        );
    }

    #[test]
    fn idle_wakeup_is_coarse_and_never_busy_spins() {
        assert!(
            MAX_IDLE_SLEEP > core::time::Duration::ZERO,
            "the idle floor must be a positive cadence, else step() would busy-spin"
        );

        let base = std::time::Instant::now();
        for offset_ms in [0u64, 1, 250, 5_000, 60_000] {
            let now = base + core::time::Duration::from_millis(offset_ms);
            let woke = next_wakeup(None, now, MAX_IDLE_SLEEP);

            assert!(
                woke > now,
                "idle wakeup must be strictly after now (no busy-spin); got {woke:?} <= {now:?}"
            );
            assert_eq!(
                woke,
                now + MAX_IDLE_SLEEP,
                "idle wakeup must land on the bounded coarse floor, never sooner and never never"
            );
        }
    }

    #[tokio::test]
    async fn underlay_coalescing_preserves_peer_fifo_and_boundary() {
        let my_key = NodeKeyPair::new();
        let dp = DataPlane::new(my_key);
        let (_tid, _rx_out, tx_in) = dp.new_underlay_transport().await;

        let p1 = PeerId(1);
        let p2 = PeerId(2);
        tx_in
            .try_send((p1, vec![PacketMut::from(&b"a1"[..])]))
            .unwrap();
        tx_in
            .try_send((p1, vec![PacketMut::from(&b"a2"[..])]))
            .unwrap();
        tx_in
            .try_send((p2, vec![PacketMut::from(&b"b1"[..])]))
            .unwrap();
        tx_in
            .try_send((p1, vec![PacketMut::from(&b"a3"[..])]))
            .unwrap();

        dp.step().await;
        dp.step().await;
        dp.step().await;

        let rx = dp.rx_poll.lock().await;
        assert!(rx.pending_underlay.is_none());
    }

    #[tokio::test]
    async fn pending_underlay_does_not_starve_overlay_or_overshoot_cap() {
        let my_key = NodeKeyPair::new();
        let dp = DataPlane::new(my_key);
        let (_tid_in, _rx_underlay, tx_underlay) = dp.new_underlay_transport().await;
        let (_tid_ov, tx_overlay, _rx_overlay) = dp.new_overlay_transport().await;

        let p1 = PeerId(1);
        let p2 = PeerId(2);
        let oversized: Vec<PacketMut> = (0..(MAX_COALESCED_PKTS + 6))
            .map(|i| PacketMut::from(&[i as u8][..]))
            .collect();
        tx_underlay.try_send((p1, oversized)).unwrap();
        for i in 0..34u8 {
            let peer = if i % 2 == 0 { p2 } else { p1 };
            tx_underlay
                .try_send((peer, vec![PacketMut::from(&[i][..])]))
                .unwrap();
        }

        dp.step().await;
        {
            let rx = dp.rx_poll.lock().await;
            let (left_peer, left_pkts) = rx.pending_underlay.as_ref().unwrap();
            assert_eq!(*left_peer, p1);
            assert_eq!(left_pkts.len(), 6);
        }

        tx_overlay
            .try_send(vec![PacketMut::from(&b"ov1"[..])])
            .unwrap();

        let mut overlay_preempted_underlay = false;
        for _ in 0..34 {
            dp.step().await;
            let tx = dp.tx_poll.lock().await;
            let rx = dp.rx_poll.lock().await;
            if tx.from_overlay.is_empty() {
                assert!(
                    rx.pending_underlay.is_some(),
                    "overlay should service before continuous underlay empties completely"
                );
                overlay_preempted_underlay = true;
                break;
            }
        }
        assert!(
            overlay_preempted_underlay,
            "pending_underlay starved from_overlay across 34 steps"
        );

        for _ in 0..40 {
            let done = {
                let tx = dp.tx_poll.lock().await;
                let rx = dp.rx_poll.lock().await;
                rx.pending_underlay.is_none()
                    && tx.pending_overlay.is_none()
                    && rx.from_underlay.is_empty()
                    && tx.from_overlay.is_empty()
            };
            if done {
                break;
            }
            dp.step().await;
        }

        let tx = dp.tx_poll.lock().await;
        let rx = dp.rx_poll.lock().await;
        assert!(rx.pending_underlay.is_none());
        assert!(tx.pending_overlay.is_none());
    }

    #[tokio::test]
    async fn cached_next_event_invalidates_on_inner_access() {
        let dp = DataPlane::new(NodeKeyPair::new());
        let initial = dp.read_next_event().await;
        assert_eq!(initial, None);
        assert_eq!(
            dp.cached_next_event_ns.load(Ordering::Acquire),
            NEXT_EVENT_NONE
        );

        {
            let _guard = dp.inner().await;
            assert_eq!(
                dp.cached_next_event_ns.load(Ordering::Acquire),
                NEXT_EVENT_INVALID
            );
        }
        assert_eq!(
            dp.cached_next_event_ns.load(Ordering::Acquire),
            NEXT_EVENT_INVALID
        );

        let future = Instant::now() + Duration::from_secs(5);
        let raw = encode_next_event(Some(future));
        assert_ne!(raw, NEXT_EVENT_INVALID);
        assert_eq!(decode_next_event(raw), Some(Some(future)));
    }

    #[tokio::test]
    async fn continuous_overlay_does_not_starve_underlay() {
        let dp = DataPlane::new(NodeKeyPair::new());
        let (_tid_in, _rx_underlay, tx_underlay) = dp.new_underlay_transport().await;
        let (_tid_ov, tx_overlay, _rx_overlay) = dp.new_overlay_transport().await;

        for i in 0..12u8 {
            let batch: Vec<PacketMut> = (0..MAX_COALESCED_PKTS)
                .map(|j| PacketMut::from(&[i, j as u8][..]))
                .collect();
            tx_overlay.try_send(batch).unwrap();
        }
        tx_underlay
            .try_send((PeerId(7), vec![PacketMut::from(&b"rx1"[..])]))
            .unwrap();

        let mut underlay_serviced = false;
        for _ in 0..(MAX_OVERLAY_STREAK as usize + 2) {
            dp.step().await;
            let tx = dp.tx_poll.lock().await;
            let rx = dp.rx_poll.lock().await;
            if rx.from_underlay.is_empty() {
                assert!(
                    !tx.from_overlay.is_empty(),
                    "underlay must be serviced before continuous overlay drains completely"
                );
                underlay_serviced = true;
                break;
            }
        }
        assert!(
            underlay_serviced,
            "continuous overlay starved from_underlay past MAX_OVERLAY_STREAK"
        );
    }

    #[tokio::test]
    async fn fast_turns_yields_and_resets_after_coop_interval() {
        let dp = DataPlane::new(NodeKeyPair::new());
        let (_tid_in, _rx_underlay, tx_underlay) = dp.new_underlay_transport().await;

        let total_batches = usize::from(COOP_YIELD_TURNS) + 2;
        for i in 0..total_batches {
            let batch: Vec<PacketMut> = (0..MAX_COALESCED_PKTS)
                .map(|j| PacketMut::from(&[i as u8, j as u8][..]))
                .collect();
            tx_underlay.try_send((PeerId(1), batch)).unwrap();
        }

        for _ in 0..COOP_YIELD_TURNS {
            dp.step().await;
        }
        assert_eq!(dp.step_cursor.lock().await.fast_turns, COOP_YIELD_TURNS);

        dp.step().await;
        assert_eq!(dp.step_cursor.lock().await.fast_turns, 1);
    }

    #[tokio::test]
    async fn handshake_response_hook_fires_even_with_empty_ur_out() {
        let initiator_keys = NodeKeyPair::new();
        let responder_keys = NodeKeyPair::new();
        let peer_a = PeerId(3);
        let peer_b = PeerId(4);

        let mut initiator = crate::DataPlane::new(initiator_keys.clone());
        initiator.wireguard.upsert_peer(
            ts_tunnel::PeerId(peer_b.0),
            ts_tunnel::PeerConfig {
                key: responder_keys.public,
                psk: [0u8; 32].into(),
                persistent_keepalive_interval: None,
            },
        );
        let init_pkts = initiator
            .wireguard
            .send([(
                ts_tunnel::PeerId(peer_b.0),
                vec![PacketMut::from(&b"hello"[..])],
            )])
            .to_peers
            .remove(&ts_tunnel::PeerId(peer_b.0))
            .expect("handshake initiation");

        let dp = DataPlane::new(responder_keys);
        dp.inner().await.wireguard.upsert_peer(
            ts_tunnel::PeerId(peer_a.0),
            ts_tunnel::PeerConfig {
                key: initiator_keys.public,
                psk: [0u8; 32].into(),
                persistent_keepalive_interval: None,
            },
        );

        let recorded = Arc::new(std::sync::Mutex::new(Vec::<PeerId>::new()));
        let recorded_cb = recorded.clone();
        dp.install_handshake_response_hook(Some(Arc::new(move |peers| {
            recorded_cb.lock().unwrap().extend_from_slice(peers);
        })))
        .await;

        let (_tid_in, _rx_underlay, tx_underlay) = dp.new_underlay_transport().await;
        tx_underlay.try_send((peer_a, init_pkts)).unwrap();
        dp.step().await;

        assert_eq!(*recorded.lock().unwrap(), vec![peer_a]);
    }

    #[tokio::test]
    async fn p1_3_bounded_disco_key_channel_coalesces_flood_without_dropping_other_peers() {
        let (tx, mut rx) = disco_key_channel(8);
        let src: std::net::IpAddr = "100.64.0.9".parse().unwrap();
        let dst: std::net::IpAddr = "100.64.0.1".parse().unwrap();

        for i in 0..5_000u32 {
            let mut key = [0u8; 32];
            key[..4].copy_from_slice(&i.to_le_bytes());
            tx.send((
                PeerId(1),
                ts_packet::tsmp::DiscoKeyAdvertisement { src, dst, key },
            ))
            .unwrap();
        }
        let mut peer2_key = [0xabu8; 32];
        peer2_key[0] = 0xcd;
        tx.send((
            PeerId(2),
            ts_packet::tsmp::DiscoKeyAdvertisement {
                src,
                dst,
                key: peer2_key,
            },
        ))
        .unwrap();

        assert_eq!(tx.state.lock().unwrap().order.len(), 2);

        let mut expected_p1_latest = [0u8; 32];
        expected_p1_latest[..4].copy_from_slice(&4_999u32.to_le_bytes());
        let first = rx.recv().await.expect("first coalesced item");
        let second = rx.recv().await.expect("second coalesced item");
        assert_eq!(first.0, PeerId(1));
        assert_eq!(first.1.key, expected_p1_latest);
        assert_eq!(second.0, PeerId(2));
        assert_eq!(second.1.key, peer2_key);
        assert!(rx.try_recv().is_none());

        tx.send((
            PeerId(2),
            ts_packet::tsmp::DiscoKeyAdvertisement {
                src,
                dst,
                key: peer2_key,
            },
        ))
        .unwrap();
        assert!(rx.try_recv().is_none());
    }

    #[tokio::test]
    async fn post_b654850_prefer_auth_underlay_alternates_fairly_under_burst() {
        let dp = DataPlane::new(NodeKeyPair::new());
        let (_id_u, _rx_u, tx_u) = dp.new_underlay_transport().await;
        let (_id_a, _rx_a, tx_a) = dp.new_authenticated_underlay_transport().await;
        for _ in 0..4 {
            tx_u.try_send((PeerId(1), Vec::new())).unwrap();
            tx_a.try_send((PeerId(2), Vec::new())).unwrap();
        }
        let before = dp.rx_poll.lock().await.prefer_auth_underlay;
        assert!(before);
        dp.step().await;
        let after_first = dp.rx_poll.lock().await.prefer_auth_underlay;
        assert!(
            !after_first,
            "must flip to unauthenticated after serving authenticated batch"
        );
        dp.step().await;
        let after_second = dp.rx_poll.lock().await.prefer_auth_underlay;
        assert!(
            after_second,
            "must flip back to authenticated after serving unauthenticated batch"
        );
    }

    #[tokio::test]
    async fn inner_guard_drop_syncs_new_wireguard_timer_into_next_event() {
        let a_key = NodeKeyPair::new();
        let b_key = NodeKeyPair::new();
        let b_pub = b_key.public;
        let wg_peer = ts_tunnel::PeerId(7);

        let dp = DataPlane::new(a_key);
        assert!(dp.read_next_event().await.is_none());

        {
            let mut inner = dp.inner().await;
            inner.wireguard.upsert_peer(
                wg_peer,
                ts_tunnel::PeerConfig {
                    key: b_pub,
                    psk: [0u8; 32].into(),
                    persistent_keepalive_interval: None,
                },
            );
            drop(
                inner
                    .wireguard
                    .send([(wg_peer, vec![PacketMut::from(&b"probe"[..])])]),
            );
            assert!(inner.wireguard.next_event().is_some());
        }

        let next = dp.read_next_event().await;
        assert!(
            next.is_some(),
            "InnerGuard drop must synchronize outer DataPlane wg_next with inner.wireguard timers"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn full_duplex_run_arc_concurrent_tx_rx_and_abort_halt() {
        use std::net::{IpAddr, Ipv4Addr};
        use ts_bart::RoutingTable;

        let a_key = NodeKeyPair::new();
        let b_key = NodeKeyPair::new();
        let a_pub = a_key.public;
        let b_pub = b_key.public;
        let a_ip = Ipv4Addr::new(100, 64, 0, 1);
        let b_ip = Ipv4Addr::new(100, 64, 0, 2);
        let peer_a = PeerId(1);
        let peer_b = PeerId(2);

        let dp_a = Arc::new(DataPlane::new(a_key));
        let dp_b = Arc::new(DataPlane::new(b_key));

        let (ov_a_id, ov_a_tx, mut ov_a_rx) = dp_a.new_overlay_transport().await;
        let (ur_a_id, mut ur_a_rx, ur_a_tx) = dp_a.new_underlay_transport().await;
        let (ov_b_id, ov_b_tx, mut ov_b_rx) = dp_b.new_overlay_transport().await;
        let (ur_b_id, mut ur_b_rx, ur_b_tx) = dp_b.new_underlay_transport().await;

        for (dp, remote_peer, remote_pub, self_ip, remote_ip, ov_id, ur_id) in [
            (&dp_a, peer_b, b_pub, a_ip, b_ip, ov_a_id, ur_a_id),
            (&dp_b, peer_a, a_pub, b_ip, a_ip, ov_b_id, ur_b_id),
        ] {
            let mut inner = dp.inner().await;
            inner.set_packet_filter(Arc::new(ts_packetfilter::BTreeFilter::default()));
            inner.local_flow_self_addrs = vec![IpAddr::V4(self_ip)];
            inner.wireguard.upsert_peer(
                ts_tunnel::PeerId(remote_peer.0),
                ts_tunnel::PeerConfig {
                    key: remote_pub,
                    psk: [0u8; 32].into(),
                    persistent_keepalive_interval: None,
                },
            );
            let mut out_tbl = ts_bart::Table::default();
            out_tbl.insert(
                ipnet::IpNet::from(IpAddr::V4(remote_ip)),
                ts_router::overlay::outbound::RouteAction::Wireguard(remote_peer),
            );
            drop(inner.or_out.swap(out_tbl));
            let mut in_tbl = ts_bart::Table::default();
            in_tbl.insert(
                ipnet::IpNet::from(IpAddr::V4(self_ip)),
                ts_router::overlay::inbound::RouteAction::ToOverlay(ov_id),
            );
            drop(inner.or_in.swap(in_tbl));
            let mut src_in = ts_bart::Table::default();
            src_in.insert(ipnet::IpNet::from(IpAddr::V4(remote_ip)), Some(remote_peer));
            inner.src_filter_in = Arc::new(src_in);
            inner.ur_out.table.insert(remote_peer, ur_id);
        }

        let make_udp = |src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16, seq: u16| {
            let mut pkt = vec![0u8; 64];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&64u16.to_be_bytes());
            pkt[8] = 64;
            pkt[9] = 17;
            pkt[12..16].copy_from_slice(&src.octets());
            pkt[16..20].copy_from_slice(&dst.octets());
            pkt[20..22].copy_from_slice(&sport.to_be_bytes());
            pkt[22..24].copy_from_slice(&dport.to_be_bytes());
            pkt[24..26].copy_from_slice(&44u16.to_be_bytes());
            pkt[28..30].copy_from_slice(&seq.to_be_bytes());
            PacketMut::from(pkt.as_slice())
        };

        let pump_a = tokio::spawn(Arc::clone(&dp_a).run_arc());
        let pump_b = tokio::spawn(Arc::clone(&dp_b).run_arc());

        let wire_ab = tokio::spawn(async move {
            while let Some((_, pkts)) = ur_a_rx.recv().await {
                if ur_b_tx.send((peer_a, pkts)).await.is_err() {
                    break;
                }
            }
        });
        let wire_ba = tokio::spawn(async move {
            while let Some((_, pkts)) = ur_b_rx.recv().await {
                if ur_a_tx.send((peer_b, pkts)).await.is_err() {
                    break;
                }
            }
        });

        ov_a_tx
            .send(vec![make_udp(a_ip, b_ip, 41000, 42000, 0)])
            .await
            .unwrap();
        drop(tokio::time::timeout(Duration::from_secs(2), ov_b_rx.recv()).await);
        ov_b_tx
            .send(vec![make_udp(b_ip, a_ip, 42000, 41000, 0)])
            .await
            .unwrap();
        let first_at_a = tokio::time::timeout(Duration::from_secs(2), ov_a_rx.recv())
            .await
            .expect("handshake + seed")
            .expect("batch");
        assert!(!first_at_a.is_empty());
        while ov_b_rx.try_recv().is_ok() {}
        while ov_a_rx.try_recv().is_ok() {}

        let send_ab = tokio::spawn(async move {
            for b_idx in 0..64u16 {
                let batch: Vec<PacketMut> = (0..16u16)
                    .map(|i| make_udp(a_ip, b_ip, 41000, 42000, b_idx * 16 + i + 1))
                    .collect();
                ov_a_tx.send(batch).await.unwrap();
            }
        });
        let send_ba = tokio::spawn(async move {
            for b_idx in 0..64u16 {
                let batch: Vec<PacketMut> = (0..16u16)
                    .map(|i| make_udp(b_ip, a_ip, 42000, 41000, b_idx * 16 + i + 1))
                    .collect();
                ov_b_tx.send(batch).await.unwrap();
            }
        });

        let (mut got_b, mut got_a) = (0usize, 0usize);
        tokio::time::timeout(Duration::from_secs(5), async {
            while got_b < 1024 || got_a < 1024 {
                tokio::select! {
                    Some(pkts) = ov_b_rx.recv(), if got_b < 1024 => got_b += pkts.len(),
                    Some(pkts) = ov_a_rx.recv(), if got_a < 1024 => got_a += pkts.len(),
                }
            }
        })
        .await
        .expect("full-duplex delivery");
        send_ab.await.unwrap();
        send_ba.await.unwrap();
        assert_eq!(got_b, 1024);
        assert_eq!(got_a, 1024);

        pump_a.abort();
        drop(pump_a.await);
        let mut scratch = TxInlineScratch::default();
        let mut snap_cache = SnapCache::default();
        assert!(
            dp_a.process_outbound_inline(
                &mut scratch,
                &mut snap_cache,
                vec![make_udp(a_ip, b_ip, 41000, 42000, 999)],
                Some(ur_a_id),
            )
            .await
            .is_err(),
            "aborted run_arc must immediately halt process_outbound_inline fail-closed"
        );
        assert!(
            dp_a.process_inbound_inline(
                &mut snap_cache,
                peer_b,
                false,
                vec![PacketMut::from(&[4u8; 48][..])],
                Some(ov_a_id),
            )
            .await
            .is_err(),
            "aborted run_arc must immediately halt process_inbound_inline fail-closed"
        );

        pump_b.abort();
        wire_ab.abort();
        wire_ba.abort();
    }

    #[tokio::test]
    async fn bad_mac1_handshake_flood_drops_outside_wg_lock() {
        let dp = DataPlane::new(NodeKeyPair::new());
        let (ov_id, _ov_tx, _ov_rx) = dp.new_overlay_transport().await;

        let _exclusive = dp.inner().await;
        let mut snap_cache = SnapCache::default();
        let forged_flood: Vec<PacketMut> = (0..128u8)
            .map(|i| {
                let mut pkt = [0u8; 148];
                pkt[0] = 1;
                pkt[4] = i;
                PacketMut::from(&pkt[..])
            })
            .collect();

        let outcome = tokio::time::timeout(
            Duration::from_millis(50),
            dp.process_inbound_inline(&mut snap_cache, PeerId(9), false, forged_flood, Some(ov_id)),
        )
        .await
        .expect("forged mac1 flood must drop without waiting on checked-out DataPlane");
        assert!(outcome.is_ok_and(|opt| opt.is_none()));
    }
}
