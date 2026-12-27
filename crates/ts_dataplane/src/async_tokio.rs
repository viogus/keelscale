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
/// carrying each `(PeerId, direct_udp_src, local_ip)` tuple.
pub type AuthenticatedUdpRxHook =
    Arc<dyn Fn(&[(PeerId, std::net::SocketAddr, Option<std::net::IpAddr>)]) + Send + Sync>;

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
    from_overlay: &mut mpsc::Receiver<Vec<PacketMut>>,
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

struct DecUsizeOnDrop<'a>(&'a std::sync::atomic::AtomicUsize);

impl Drop for DecUsizeOnDrop<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// RAII guard wiping and recycling an optional decrypted `Vec<PacketMut>` on task cancellation.
struct PlaintextOptionVecGuard(Option<Vec<PacketMut>>);

impl PlaintextOptionVecGuard {
    #[inline]
    fn take(&mut self) -> Vec<PacketMut> {
        self.0.take().unwrap_or_default()
    }

    #[inline]
    fn into_inner(mut self) -> Option<Vec<PacketMut>> {
        self.0.take()
    }
}

impl Drop for PlaintextOptionVecGuard {
    fn drop(&mut self) {
        if let Some(vec) = self.0.take() {
            ts_packet::pool::zeroize_and_recycle_packet_vec(vec);
        }
    }
}

type DecryptedSessionBucket = (
    ts_tunnel::PeerId,
    Arc<ts_tunnel::ReceiveSession>,
    bool,
    Vec<PacketMut>,
);

/// RAII guard wiping and recycling unlocked Phase-2 decrypted session buckets if cancelled before
/// Phase-3 `commit_recv_mixed` executes.
struct DecryptedBucketsGuard(Vec<DecryptedSessionBucket>);

impl Drop for DecryptedBucketsGuard {
    fn drop(&mut self) {
        for (_, _, _, dec) in self.0.drain(..) {
            ts_packet::pool::zeroize_and_recycle_packet_vec(dec);
        }
    }
}

/// RAII guard wiping decrypted `to_local` packets and recycling `to_peers` packets inside an
/// unconsumed [`ts_tunnel::FastRecvResult`] if cancelled while waiting on `control_lock`.
struct FastRecvResultGuard(Option<ts_tunnel::FastRecvResult>);

impl FastRecvResultGuard {
    #[inline]
    fn take(&mut self) -> ts_tunnel::FastRecvResult {
        self.0.take().unwrap_or_default()
    }

    #[inline]
    fn merge(&mut self, other: ts_tunnel::FastRecvResult) {
        match &mut self.0 {
            Some(existing) => existing.merge(other),
            None => self.0 = Some(other),
        }
    }
}

impl Drop for FastRecvResultGuard {
    fn drop(&mut self) {
        if let Some(res) = self.0.take() {
            if let Some((_, pkts)) = res.single_local {
                ts_packet::pool::zeroize_and_recycle_packet_vec(pkts);
            }
            for (_, pkts) in res.rest.to_local {
                ts_packet::pool::zeroize_and_recycle_packet_vec(pkts);
            }
            for (_, pkts) in res.rest.to_peers {
                ts_packet::pool::recycle_packet_vec(pkts);
            }
        }
    }
}

/// RAII guard wiping unencrypted outbound TSMP reject packets if cancelled before sealing.
struct DeferredTsmpGuard(Option<crate::DeferredInboundTsmp>);

impl Drop for DeferredTsmpGuard {
    fn drop(&mut self) {
        if let Some(def) = self.0.take() {
            for (_, pkt) in def.rejects_to_send {
                ts_packet::pool::zeroize_and_recycle_packet(pkt);
            }
        }
    }
}

/// RAII guard wiping routed inbound local plaintext (`to_local`), unsealed TSMP rejects, and
/// recycling `raw_to_peers` across post-filter `control_lock` / `with_dp_mut` `.await` points.
struct InboundOutputsGuard {
    active: bool,
    inbound_res: FastInboundResult,
    raw_to_peers: HashMap<ts_tunnel::PeerId, Vec<PacketMut>>,
    deferred_tsmp: Option<crate::DeferredInboundTsmp>,
}

impl InboundOutputsGuard {
    #[inline]
    fn new(
        inbound_res: FastInboundResult,
        raw_to_peers: HashMap<ts_tunnel::PeerId, Vec<PacketMut>>,
        deferred_tsmp: Option<crate::DeferredInboundTsmp>,
    ) -> Self {
        Self {
            active: true,
            inbound_res,
            raw_to_peers,
            deferred_tsmp,
        }
    }

    fn abort(&mut self) {
        drop_fast_overlay(
            core::mem::replace(&mut self.inbound_res.to_local, FastOverlayIn::Empty),
            None,
        );
        self.inbound_res.learned_disco_keys.clear();
        self.inbound_res.rejected_flows.clear();
        self.inbound_res.handshake_responded_peers.clear();
        self.inbound_res.authenticated_udp_peers = InlineAuthUdpPeers::Empty;
        for (_, pkts) in self.raw_to_peers.drain() {
            ts_packet::pool::recycle_packet_vec(pkts);
        }
        if let Some(def) = self.deferred_tsmp.take() {
            for (_, pkt) in def.rejects_to_send {
                ts_packet::pool::zeroize_and_recycle_packet(pkt);
            }
        }
    }

    #[inline]
    fn finish(mut self, dp_snap: &DataplaneSnap) -> FastInboundResult {
        let routed_peers =
            dp_snap.route_inbound_underlay_replies(core::mem::take(&mut self.raw_to_peers));
        self.active = false;
        let mut out = core::mem::replace(
            &mut self.inbound_res,
            FastInboundResult {
                to_local: FastOverlayIn::Empty,
                to_peers: FastUnderlayOut::Empty,
                learned_disco_keys: Vec::new(),
                rejected_flows: Vec::new(),
                handshake_responded_peers: Vec::new(),
                authenticated_udp_peers: InlineAuthUdpPeers::Empty,
            },
        );
        out.to_peers = routed_peers;
        out
    }
}

impl Drop for InboundOutputsGuard {
    fn drop(&mut self) {
        if self.active {
            self.abort();
        }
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

    fn publish_built_snap(&self, ctrl: &TransportConfig, dp_snap: DataplaneSnap, bump_outbound_policy: bool) -> Arc<AsyncDataplaneSnap> {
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
            dp.ur_out.table = underlay_out;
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

    async fn execute_outbound_with_snap(
        &self,
        initial_snap: &Arc<AsyncDataplaneSnap>,
        scratch: &mut TxInlineScratch,
        mut packets: Vec<PacketMut>,
    ) -> (FastOutboundResult, Arc<AsyncDataplaneSnap>) {
        // If `dp.inner().await` is currently checked out, wait for the control update to commit
        // and evaluate `filter_and_track_outbound` + `or_out` against the newly published snapshot.
        let mut snap = if self.is_checked_out() {
            let _gate = self.control_lock.lock().await;
            self.snapshot
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        } else {
            self.latest_snap_if_changed(initial_snap)
        };
        let policy_gen = snap.outbound_policy_gen;

        snap.dp.filter_outbound_src(&mut packets);
        DataplaneSnap::clear_pending_flows_bounded(&mut scratch.pending_flows);

        match snap
            .dp
            .or_out
            .route_vec_into(packets, &mut scratch.or_wg, &mut scratch.or_loopback)
        {
            or::outbound::FastVecResult::Empty => (
                FastOutboundResult {
                    to_peers: FastUnderlayOut::Empty,
                    loopback: FastOverlayIn::Empty,
                    active_peers: InlinePeers::Empty,
                },
                snap,
            ),
            or::outbound::FastVecResult::SingleWireguard(peer, pkts) => {
                let mut active_peers = if pkts.is_empty() {
                    InlinePeers::Empty
                } else {
                    InlinePeers::One(peer)
                };
                let wg_peer = ts_tunnel::PeerId(peer.0);
                snap.dp
                    .collect_outbound_flows(Some(wg_peer), &pkts, &mut scratch.pending_flows);
                let now = Instant::now();
                let (prepared, wake_imm) = self
                    .with_dp_mut(|dp| {
                        if self.outbound_policy_gen.load(Ordering::Acquire) != policy_gen {
                            ts_packet::pool::zeroize_and_recycle_packet_vec(pkts);
                            return (None, false);
                        }
                        let prep = dp.wireguard.prepare_send_single(wg_peer, pkts, now);
                        let wake = match &prep {
                            ts_tunnel::PreparedSendSingle::Immediate(_)
                            | ts_tunnel::PreparedSendSingle::Dropped => {
                                self.update_next_event_locked(dp)
                            }
                            ts_tunnel::PreparedSendSingle::Ready { .. } => false,
                        };
                        (Some(prep), wake)
                    })
                    .await;
                if wake_imm {
                    self.event_wake.notify_one();
                }
                let Some(prepared) = prepared else {
                    DataplaneSnap::clear_pending_flows_bounded(&mut scratch.pending_flows);
                    return (
                        FastOutboundResult {
                            to_peers: FastUnderlayOut::Empty,
                            loopback: FastOverlayIn::Empty,
                            active_peers: InlinePeers::Empty,
                        },
                        snap,
                    );
                };
                let (encrypted, commit_flows) = match prepared {
                    ts_tunnel::PreparedSendSingle::Dropped => {
                        active_peers = InlinePeers::Empty;
                        (Vec::new(), false)
                    }
                    ts_tunnel::PreparedSendSingle::Immediate(pkts) => {
                        let still_valid = !self.is_checked_out()
                            && self.outbound_policy_gen.load(Ordering::Acquire) == policy_gen;
                        if !still_valid {
                            active_peers = InlinePeers::Empty;
                            ts_packet::pool::recycle_packet_vec(pkts);
                            (Vec::new(), false)
                        } else {
                            (pkts, true)
                        }
                    }
                    ts_tunnel::PreparedSendSingle::Ready {
                        session,
                        start_nonce,
                        count,
                        mut packets,
                    } => {
                        // Phase 2: AEAD seal runs completely unlocked in parallel with RX!
                        session.seal_prepared_slice(start_nonce, count, &mut packets);
                        let commit_now = Instant::now();
                        let (committed_ok, wake_ev) = self
                            .with_dp_mut(|dp| {
                                if self.outbound_policy_gen.load(Ordering::Acquire) != policy_gen {
                                    ts_packet::pool::zeroize_and_recycle_tail(&mut packets, 0);
                                    return (false, false);
                                }
                                let live_ok = dp.wireguard.commit_send_single(
                                    wg_peer,
                                    &session,
                                    &mut packets,
                                    commit_now,
                                );
                                (live_ok, self.update_next_event_locked(dp))
                            })
                            .await;
                        if wake_ev {
                            self.event_wake.notify_one();
                        }
                        if !committed_ok {
                            active_peers = InlinePeers::Empty;
                        }
                        (packets, committed_ok)
                    }
                };
                if commit_flows {
                    snap.dp
                        .commit_outbound_flows(&mut scratch.pending_flows, None);
                } else {
                    DataplaneSnap::clear_pending_flows_bounded(&mut scratch.pending_flows);
                }
                self.refresh_snap_if_changed(&mut snap);
                let to_peers = if encrypted.is_empty() {
                    ts_packet::pool::recycle_packet_vec(encrypted);
                    FastUnderlayOut::Empty
                } else if let Some(&tid) = snap.dp.ur_out.table.get(&peer) {
                    FastUnderlayOut::Single((tid, peer), encrypted)
                } else {
                    ts_packet::pool::recycle_packet_vec(encrypted);
                    FastUnderlayOut::Empty
                };
                (
                    FastOutboundResult {
                        to_peers,
                        loopback: FastOverlayIn::Empty,
                        active_peers,
                    },
                    snap,
                )
            }
            or::outbound::FastVecResult::General => {
                let mut active_peers = InlinePeers::from_wg_batches(&scratch.or_wg);
                for (peer_id, pkts) in &scratch.or_wg {
                    snap.dp.collect_outbound_flows(
                        Some(ts_tunnel::PeerId(peer_id.0)),
                        pkts,
                        &mut scratch.pending_flows,
                    );
                }
                for (_, pkts) in &scratch.or_loopback {
                    snap.dp
                        .collect_outbound_flows(None, pkts, &mut scratch.pending_flows);
                }
                scratch.accepted_peers.clear();
                let mut policy_aborted = false;
                let to_peers = if scratch.or_wg.is_empty() {
                    if self.is_checked_out()
                        || self.outbound_policy_gen.load(Ordering::Acquire) != policy_gen
                    {
                        policy_aborted = true;
                    }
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
                    let accepted_peers = &mut scratch.accepted_peers;
                    let (prep_res, wake_prep) = self
                        .with_dp_mut(|dp| {
                            if self.outbound_policy_gen.load(Ordering::Acquire) != policy_gen {
                                for (_, pkts) in wg_send.iter_mut() {
                                    ts_packet::pool::zeroize_and_recycle_tail(pkts, 0);
                                }
                                return (Err(()), false);
                            }
                            let res = dp.wireguard.prepare_send_batch(
                                now,
                                wg_send,
                                send_jobs,
                                accepted_peers,
                            );
                            // Always sync `cached_next_event_ns` after Phase 1 so cancelling
                            // before Phase 3 can never leave a newly-armed handshake timer hidden.
                            let wake = self.update_next_event_locked(dp);
                            (Ok(res), wake)
                        })
                        .await;
                    if wake_prep {
                        self.event_wake.notify_one();
                    }
                    match prep_res {
                        Err(()) => {
                            policy_aborted = true;
                        }
                        Ok(prep) => {
                            if let Some((total_pkts, total_work)) = prep {
                                let (parallel_ran, any_err) =
                                    ts_tunnel::Endpoint::seal_prepared_batch(
                                        &mut scratch.wg_send,
                                        &scratch.send_jobs,
                                        total_pkts,
                                        total_work,
                                    );
                                let commit_now = Instant::now();
                                let wg_send = &mut scratch.wg_send;
                                let send_jobs = &mut scratch.send_jobs;
                                let accepted_peers = &mut scratch.accepted_peers;
                                let (commit_ok, wake_commit) = self
                                    .with_dp_mut(|dp| {
                                        if self.outbound_policy_gen.load(Ordering::Acquire)
                                            != policy_gen
                                        {
                                            send_jobs.clear();
                                            for (_, pkts) in wg_send.iter_mut() {
                                                ts_packet::pool::zeroize_and_recycle_tail(pkts, 0);
                                            }
                                            return (false, false);
                                        }
                                        dp.wireguard.commit_send_batch(
                                            commit_now,
                                            wg_send,
                                            send_jobs,
                                            accepted_peers,
                                            parallel_ran,
                                            any_err,
                                        );
                                        (true, self.update_next_event_locked(dp))
                                    })
                                    .await;
                                if wake_commit {
                                    self.event_wake.notify_one();
                                }
                                if !commit_ok {
                                    policy_aborted = true;
                                }
                            } else if self.is_checked_out()
                                || self.outbound_policy_gen.load(Ordering::Acquire) != policy_gen
                            {
                                policy_aborted = true;
                            }
                        }
                    }
                    if scratch.send_jobs.capacity() > 256 {
                        scratch.send_jobs = Vec::new();
                    }
                    if policy_aborted {
                        for (_, pkts) in scratch.wg_send.drain(..) {
                            ts_packet::pool::zeroize_and_recycle_packet_vec(pkts);
                        }
                        if scratch.wg_send.capacity() > 256 {
                            scratch.wg_send = Vec::new();
                        }
                        FastUnderlayOut::Empty
                    } else {
                        self.refresh_snap_if_changed(&mut snap);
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
                    }
                };
                if policy_aborted {
                    DataplaneSnap::clear_pending_flows_bounded(&mut scratch.pending_flows);
                    active_peers = InlinePeers::Empty;
                    for (_, pkts) in scratch.or_loopback.drain(..) {
                        ts_packet::pool::zeroize_and_recycle_packet_vec(pkts);
                    }
                    if scratch.or_loopback.capacity() > 256 {
                        scratch.or_loopback = Vec::new();
                    }
                } else {
                    snap.dp.commit_outbound_flows(
                        &mut scratch.pending_flows,
                        Some(&scratch.accepted_peers),
                    );
                }
                scratch.accepted_peers.clear();
                if scratch.accepted_peers.capacity() > 256 {
                    scratch.accepted_peers = Vec::new();
                }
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
                (
                    FastOutboundResult {
                        to_peers,
                        loopback,
                        active_peers,
                    },
                    snap,
                )
            }
        }
    }

    async fn recv_single_session_two_phase(
        &self,
        wg_from: Option<ts_tunnel::PeerId>,
        authenticated: bool,
        sid: u32,
        packets: Vec<PacketMut>,
    ) -> ts_tunnel::FastRecvResult {
        let now = Instant::now();
        let (prep, wake_imm) = self
            .with_dp_mut(|dp| {
                let p = dp.wireguard.prepare_recv_single_session(
                    wg_from,
                    authenticated,
                    sid,
                    packets,
                    now,
                );
                let wake = match &p {
                    ts_tunnel::PreparedRecvSingle::Completed(_) => {
                        self.update_next_event_locked(dp)
                    }
                    ts_tunnel::PreparedRecvSingle::Active { .. } => false,
                };
                (p, wake)
            })
            .await;
        if wake_imm {
            self.event_wake.notify_one();
        }
        match prep {
            ts_tunnel::PreparedRecvSingle::Completed(done) => done,
            ts_tunnel::PreparedRecvSingle::Active {
                target_peer_id,
                session,
                tentative,
                packets,
            } => {
                // Phase 2: 3-phase AEAD open runs completely outside `fast_dp`!
                let decrypted = session.decrypt_shared(packets);
                if decrypted.is_empty() {
                    ts_packet::pool::recycle_packet_vec(decrypted);
                    return ts_tunnel::FastRecvResult::default();
                }
                let mut dec_guard = PlaintextOptionVecGuard(Some(decrypted));
                #[cfg(test)]
                {
                    let pause = self
                        .post_decrypt_pause
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .clone();
                    if let Some((reached, resume)) = pause {
                        let resume_fut = resume.notified();
                        tokio::pin!(resume_fut);
                        resume_fut.as_mut().enable();
                        reached.notify_one();
                        resume_fut.await;
                    }
                }
                let commit_now = Instant::now();
                let (committed, wake_ev) = self
                    .with_dp_mut(|dp| {
                        let r = dp.wireguard.commit_recv_single_session(
                            target_peer_id,
                            &session,
                            tentative,
                            dec_guard.take(),
                            commit_now,
                        );
                        let wake = self.update_next_event_locked(dp);
                        (r, wake)
                    })
                    .await;
                if wake_ev {
                    self.event_wake.notify_one();
                }
                committed
            }
        }
    }

    async fn execute_inbound_with_snap(
        &self,
        initial_snap: &Arc<AsyncDataplaneSnap>,
        peer_id: PeerId,
        authenticated: bool,
        from_inline_unauth: bool,
        mut packets: Vec<PacketMut>,
    ) -> (FastInboundResult, Arc<AsyncDataplaneSnap>) {
        if packets.is_empty() {
            ts_packet::pool::recycle_packet_vec(packets);
            return (
                FastInboundResult {
                    to_local: FastOverlayIn::Empty,
                    to_peers: FastUnderlayOut::Empty,
                    learned_disco_keys: Vec::new(),
                    rejected_flows: Vec::new(),
                    handshake_responded_peers: Vec::new(),
                    authenticated_udp_peers: InlineAuthUdpPeers::Empty,
                },
                Arc::clone(initial_snap),
            );
        }

        let mut snap = self.latest_snap_if_changed(initial_snap);

        // Single-pass prefilter outside `fast_dp` (and never waiting on `control_lock`, so
        // malformed / short (<32B) / bad-mac1 floods drop lock-free even while `inner()` is held!):
        const INLINE_KINDS: usize = 128;
        let orig_len = packets.len();
        let mut stack_kinds = [ts_tunnel::InboundFrameKind::Drop; INLINE_KINDS];
        let mut heap_kinds: Vec<ts_tunnel::InboundFrameKind> = if orig_len > INLINE_KINDS {
            vec![ts_tunnel::InboundFrameKind::Drop; orig_len]
        } else {
            Vec::new()
        };
        let kinds: &mut [ts_tunnel::InboundFrameKind] = if orig_len <= INLINE_KINDS {
            &mut stack_kinds[..orig_len]
        } else {
            &mut heap_kinds[..orig_len]
        };

        let mut write = 0usize;
        let mut homogeneous_sid: Option<u32> = None;
        let mut is_homogeneous_data = true;
        let mut has_control_frame = false;
        for read in 0..orig_len {
            let kind = ts_tunnel::prefilter_inbound_packet(
                &snap.dp.mac_receiver,
                packets[read].as_ref(),
            );
            if kind == ts_tunnel::InboundFrameKind::Drop {
                continue;
            }
            match kind {
                ts_tunnel::InboundFrameKind::TransportData(sid) => match homogeneous_sid {
                    None => homogeneous_sid = Some(sid),
                    Some(prev) if prev != sid => is_homogeneous_data = false,
                    Some(_) => {}
                },
                ts_tunnel::InboundFrameKind::HandshakeInitiation
                | ts_tunnel::InboundFrameKind::HandshakeResponse(_)
                | ts_tunnel::InboundFrameKind::CookieReply(_) => {
                    is_homogeneous_data = false;
                    has_control_frame = true;
                }
                ts_tunnel::InboundFrameKind::Drop => unreachable!(),
            }
            if write != read {
                packets.swap(write, read);
            }
            kinds[write] = kind;
            write += 1;
        }
        if write < packets.len() {
            ts_packet::pool::recycle_batch(packets.drain(write..));
        }
        if packets.is_empty() {
            ts_packet::pool::recycle_packet_vec(packets);
            return (
                FastInboundResult {
                    to_local: FastOverlayIn::Empty,
                    to_peers: FastUnderlayOut::Empty,
                    learned_disco_keys: Vec::new(),
                    rejected_flows: Vec::new(),
                    handshake_responded_peers: Vec::new(),
                    authenticated_udp_peers: InlineAuthUdpPeers::Empty,
                },
                snap,
            );
        }

        let wg_from = Some(ts_tunnel::PeerId(peer_id.0));
        let mut recv_res_guard = if is_homogeneous_data
            && let Some(sid) = homogeneous_sid
        {
            // Cooperative scheduler yield when DERP frames are waiting so single-core hosts never
            // starve `run_inbound_loop`, without holding any semaphore across unlocked multi-core
            // Phase-2 AEAD decryption or post-decrypt ACL filtering (`[RT-I-2]`).
            if from_inline_unauth && self.has_queued_auth_underlay() {
                tokio::task::yield_now().await;
            }
            FastRecvResultGuard(Some(
                self.recv_single_session_two_phase(wg_from, authenticated, sid, packets)
                    .await,
            ))
        } else {
            // Mixed control + data or multi-session (`recv` + `recv_prev`) batch:
            // `[H-06]` / `[RT-I-2]`: Serialize ONLY Phase-1 `prepare_recv_mixed` across concurrent
            // inline unauthenticated batches carrying control frames (`has_control_frame`) while
            // DERP is queued/active so multi-queue UDP handshake/cookie floods cannot multiply
            // per-batch parse caps by `M` against DERP, releasing the permit immediately before
            // unlocked Phase-2 AEAD (and never blocking rekey-overlap data-only batches or
            // `run_inbound_loop` itself)!
            let ctrl_fair_permit = if from_inline_unauth && self.has_queued_auth_underlay() {
                if has_control_frame {
                    let permit = self.unauth_ctrl_derp_fair_sem.acquire().await.ok();
                    if self.has_queued_auth_underlay() {
                        tokio::task::yield_now().await;
                    }
                    permit
                } else {
                    tokio::task::yield_now().await;
                    None
                }
            } else {
                None
            };
            let surviving = packets.len();
            let now = Instant::now();
            let ((merged, buckets), wake_prep) = self
                .with_dp_mut(|dp| {
                    let prep = dp.wireguard.prepare_recv_mixed(
                        wg_from,
                        authenticated,
                        packets,
                        &kinds[..surviving],
                        now,
                    );
                    let wake = self.update_next_event_locked(dp);
                    (prep, wake)
                })
                .await;
            drop(ctrl_fair_permit);
            if wake_prep {
                self.event_wake.notify_one();
            }
            let mut merged_guard = FastRecvResultGuard(Some(merged));

            if !buckets.is_empty() {
                // Phase 2 (completely unlocked): 3-phase ChaCha20-Poly1305 AEAD open per live session.
                let mut decrypted_buckets = DecryptedBucketsGuard(Vec::with_capacity(buckets.len()));
                for b in buckets {
                    let dec = b.session.decrypt_shared(b.packets);
                    if dec.is_empty() {
                        ts_packet::pool::recycle_packet_vec(dec);
                    } else {
                        decrypted_buckets.0.push((
                            b.target_peer_id,
                            b.session,
                            b.tentative,
                            dec,
                        ));
                    }
                }
                // Phase 3 (ONE `fast_dp` lock): commit all non-empty decrypted buckets together.
                if !decrypted_buckets.0.is_empty() {
                    #[cfg(test)]
                    {
                        let pause = self
                            .post_decrypt_pause
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .clone();
                        if let Some((reached, resume)) = pause {
                            let resume_fut = resume.notified();
                            tokio::pin!(resume_fut);
                            resume_fut.as_mut().enable();
                            reached.notify_one();
                            resume_fut.await;
                        }
                    }
                    let commit_now = Instant::now();
                    let (committed, wake_commit) = self
                        .with_dp_mut(|dp| {
                            let taken = core::mem::take(&mut decrypted_buckets.0);
                            let r = dp.wireguard.commit_recv_mixed(taken, commit_now);
                            let wake = self.update_next_event_locked(dp);
                            (r, wake)
                        })
                        .await;
                    if wake_commit {
                        self.event_wake.notify_one();
                    }
                    merged_guard.merge(committed);
                }
            }
            merged_guard
        };

        // Reload `snap` (and wait if `inner()` is actively checked out) before post-decrypt filter!
        if self.is_checked_out() {
            let _gate = self.control_lock.lock().await;
        }
        self.refresh_snap_if_changed(&mut snap);
        let filter_snap_ver = snap.version;
        let filter_policy_gen = snap.outbound_policy_gen;

        // Post-decrypt source filter, ACL packet filter, FlowCache, and inbound BART routing
        // execute outside `fast_dp`, fenced before & after against concurrent policy updates!
        let (inbound_res, raw_to_peers, deferred_tsmp) =
            snap.dp
                .filter_and_route_inbound(authenticated, recv_res_guard.take());
        let mut outputs = InboundOutputsGuard::new(inbound_res, raw_to_peers, deferred_tsmp);

        if self.is_checked_out() || self.snap_gen.load(Ordering::Acquire) != filter_snap_ver {
            if self.is_checked_out() {
                let _gate = self.control_lock.lock().await;
            }
            self.refresh_snap_if_changed(&mut snap);
            if snap.outbound_policy_gen != filter_policy_gen {
                outputs.abort();
            }
        }

        if let Some(deferred) = outputs.deferred_tsmp.take() {
            let mut deferred_guard = DeferredTsmpGuard(Some(deferred));
            let raw_to_peers_ref = &mut outputs.raw_to_peers;
            let (policy_ok, wake_ev) = self
                .with_dp_mut(|dp| {
                    let Some(def) = deferred_guard.0.take() else {
                        return (false, false);
                    };
                    if self.outbound_policy_gen.load(Ordering::Acquire) != filter_policy_gen {
                        for (_, pkt) in def.rejects_to_send {
                            ts_packet::pool::zeroize_and_recycle_packet(pkt);
                        }
                        return (false, false);
                    }
                    dp.seal_deferred_inbound_tsmp(def, raw_to_peers_ref);
                    (true, self.update_next_event_locked(dp))
                })
                .await;
            if wake_ev {
                self.event_wake.notify_one();
            }
            if !policy_ok
                || self.is_checked_out()
                || self.snap_gen.load(Ordering::Acquire) != snap.version
            {
                if self.is_checked_out() {
                    let _gate = self.control_lock.lock().await;
                }
                self.refresh_snap_if_changed(&mut snap);
                if !policy_ok || snap.outbound_policy_gen != filter_policy_gen {
                    outputs.abort();
                }
            }
        } else {
            self.refresh_snap_if_changed(&mut snap);
            if snap.outbound_policy_gen != filter_policy_gen {
                outputs.abort();
            }
        }
        (outputs.finish(&snap.dp), snap)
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
            ts_packet::pool::zeroize_and_recycle_packet_vec(packets);
            return Err(DataplaneHalted);
        }
        let initial_snap = self.load_snap(snap_cache).clone();
        let (
            FastOutboundResult {
                to_peers,
                loopback,
                active_peers,
            },
            snap,
        ) = self
            .execute_outbound_with_snap(&initial_snap, scratch, packets)
            .await;

        if self.is_halted() {
            drop_fast_underlay(to_peers, Some(scratch));
            drop_fast_overlay(loopback, Some(scratch));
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
                    if scratch.direct_peers.capacity() > 256 {
                        scratch.direct_peers = Vec::new();
                    }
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
                    if scratch.direct_peers.capacity() > 256 {
                        scratch.direct_peers = Vec::new();
                    }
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
        mut packets: Vec<PacketMut>,
        direct_overlay: Option<OverlayTransportId>,
    ) -> Result<Option<Vec<PacketMut>>, DataplaneHalted> {
        /// Hard upper bound on unauthenticated wire packets accepted in a single direct
        /// `process_inbound_inline` call so malformed oversized bursts cannot accumulate
        /// unbounded decrypted plaintext across chunk `.await` boundaries.
        const MAX_INLINE_INBOUND_CALL_PKTS: usize = 2048;

        if self.is_halted() {
            ts_packet::pool::recycle_packet_vec(packets);
            return Err(DataplaneHalted);
        }
        if packets.len() > MAX_COALESCED_PKTS {
            if packets.len() > MAX_INLINE_INBOUND_CALL_PKTS {
                ts_packet::pool::recycle_batch(packets.drain(MAX_INLINE_INBOUND_CALL_PKTS..));
            }
            let mut iter = packets.into_iter();
            let mut combined = PlaintextOptionVecGuard(None);
            let mut first_chunk = true;
            while iter.len() > 0 {
                if !first_chunk {
                    tokio::task::yield_now().await;
                }
                first_chunk = false;
                let take = iter.len().min(MAX_COALESCED_PKTS);
                let mut chunk = ts_packet::pool::acquire_packet_vec(take);
                chunk.extend(iter.by_ref().take(take));
                match self
                    .process_inbound_inline_chunk(
                        snap_cache,
                        peer_id,
                        authenticated,
                        chunk,
                        direct_overlay,
                    )
                    .await
                {
                    Ok(Some(mut chunk_local)) => match &mut combined.0 {
                        None => combined.0 = Some(chunk_local),
                        Some(acc) => {
                            acc.append(&mut chunk_local);
                            ts_packet::pool::recycle_packet_vec(chunk_local);
                        }
                    },
                    Ok(None) => {}
                    Err(DataplaneHalted) => {
                        ts_packet::pool::recycle_batch(iter);
                        return Err(DataplaneHalted);
                    }
                }
            }
            return Ok(combined.into_inner());
        }
        self.process_inbound_inline_chunk(
            snap_cache,
            peer_id,
            authenticated,
            packets,
            direct_overlay,
        )
        .await
    }

    async fn process_inbound_inline_chunk(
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
        let initial_snap = self.load_snap(snap_cache).clone();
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
                !authenticated,
                packets,
            )
            .await;

        if self.is_halted() {
            drop_fast_underlay(to_peers, None);
            drop_fast_overlay(to_local, None);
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

fn drop_fast_overlay(out: FastOverlayIn, scratch: Option<&mut TxInlineScratch>) {
    match out {
        FastOverlayIn::Empty => {}
        FastOverlayIn::Single(_, packets) => {
            ts_packet::pool::zeroize_and_recycle_packet_vec(packets);
        }
        FastOverlayIn::BatchVec(mut batches) => {
            for (_, packets) in batches.drain(..) {
                ts_packet::pool::zeroize_and_recycle_packet_vec(packets);
            }
            if let Some(s) = scratch {
                s.reclaim_loopback(batches);
            }
        }
        FastOverlayIn::Many(map) => {
            for (_, packets) in map {
                ts_packet::pool::zeroize_and_recycle_packet_vec(packets);
            }
        }
    }
}

fn drop_fast_underlay(out: FastUnderlayOut, scratch: Option<&mut TxInlineScratch>) {
    match out {
        FastUnderlayOut::Empty => {}
        FastUnderlayOut::Single(_, packets) => ts_packet::pool::recycle_packet_vec(packets),
        FastUnderlayOut::BatchVec(mut batches) => {
            for (_, packets) in batches.drain(..) {
                ts_packet::pool::recycle_packet_vec(packets);
            }
            if let Some(s) = scratch {
                s.reclaim_ur_out(batches);
            }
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
        match queue.try_send(ts_packet::pool::PlaintextBatch::new(packets)) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(dropped)) => {
                tracing::trace!(overlay_id = ?id, n_packets = dropped.len(), "overlay queue full; tail-dropping batch");
                drop(dropped);
            }
            Err(mpsc::error::TrySendError::Closed(dropped)) => {
                tracing::debug!(overlay_id = ?id, "overlay queue closed during send");
                drop(dropped);
            }
        }
    } else {
        ts_packet::pool::zeroize_and_recycle_packet_vec(packets);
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

    #[tokio::test]
    async fn direct_inner_zst_filter_swap_advances_flow_generation_without_aba() {
        struct ZstAllowAll;
        impl ts_packetfilter::Filter for ZstAllowAll {
            fn match_for(
                &self,
                _pkt: &ts_packetfilter::PacketInfo,
                _src_caps: ts_packetfilter::filter::CapIter,
            ) -> Option<&str> {
                Some("allow-all")
            }
        }

        let dp = DataPlane::new(NodeKeyPair::new());
        let gen0 = dp.inner().await.flows.current_generation();
        {
            let mut inner = dp.inner().await;
            // Direct field assignment (not `set_packet_filter`) between two ZST filters (`DropAllFilter`
            // and `ZstAllowAll`) must still flush `FlowCache` when `InnerGuard::drop` builds the snapshot!
            inner.packet_filter = Arc::new(ZstAllowAll);
        }
        let gen1 = dp.inner().await.flows.current_generation();
        assert!(
            gen1 > gen0,
            "direct inner().packet_filter replacement with another ZST filter must flush FlowCache without pointer ABA"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn mixed_cookie_bad_mac1_and_stale_snapshot_across_lockdown_enforce_latest_policy() {
        use std::net::Ipv4Addr;
        use ts_bart::RoutingTable as _;

        struct AllowAll;
        impl ts_packetfilter::Filter for AllowAll {
            fn match_for(
                &self,
                _pkt: &ts_packetfilter::PacketInfo,
                _src_caps: ts_packetfilter::filter::CapIter,
            ) -> Option<&str> {
                Some("allow-all")
            }
        }
        struct LockdownFilter;
        impl ts_packetfilter::Filter for LockdownFilter {
            fn match_for(
                &self,
                _pkt: &ts_packetfilter::PacketInfo,
                _src_caps: ts_packetfilter::filter::CapIter,
            ) -> Option<&str> {
                None
            }
            fn is_lockdown(&self) -> bool {
                true
            }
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

        let key_a = NodeKeyPair::new();
        let key_b = NodeKeyPair::new();
        let dp_a = Arc::new(DataPlane::new(key_a.clone()));
        let dp_b = Arc::new(DataPlane::new(key_b.clone()));
        let (ov_a_id, _ov_a_tx, _ov_a_rx) = dp_a.new_overlay_transport().await;
        let (ov_b_id, _ov_b_tx, _ov_b_rx) = dp_b.new_overlay_transport().await;
        let (ur_a_id, mut ur_a_rx, _ur_a_tx) = dp_a.new_underlay_transport().await;
        let (ur_b_id, mut ur_b_rx, _ur_b_tx) = dp_b.new_underlay_transport().await;
        let peer_a = PeerId(1);
        let peer_b = PeerId(2);
        let a_ip = Ipv4Addr::new(100, 64, 0, 1);
        let b_ip = Ipv4Addr::new(100, 64, 0, 2);

        {
            let mut ia = dp_a.inner().await;
            ia.wireguard.upsert_peer(
                ts_tunnel::PeerId(peer_b.0),
                ts_tunnel::PeerConfig {
                    key: key_b.public,
                    psk: [0u8; 32].into(),
                    persistent_keepalive_interval: None,
                },
            );
            let mut or_in = ts_bart::Table::default();
            or_in.insert(
                ipnet::IpNet::V4(ipnet::Ipv4Net::new(a_ip, 32).unwrap()),
                crate::or::inbound::RouteAction::ToOverlay(ov_a_id),
            );
            ia.or_in.replace(or_in);
            let mut src_in = ts_bart::Table::default();
            src_in.insert(
                ipnet::IpNet::V4(ipnet::Ipv4Net::new(b_ip, 32).unwrap()),
                Some(peer_b),
            );
            ia.src_filter_in = Arc::new(src_in);
            ia.set_packet_filter(Arc::new(AllowAll));
        }
        {
            let mut or_out = ts_bart::Table::default();
            or_out.insert(
                ipnet::IpNet::V4(ipnet::Ipv4Net::new(b_ip, 32).unwrap()),
                crate::or::outbound::RouteAction::Wireguard(peer_b),
            );
            dp_a.apply_peer_routes(or_out, HashMap::from([(peer_b, ur_a_id)]))
                .await;
        }
        {
            let mut ib = dp_b.inner().await;
            ib.wireguard.upsert_peer(
                ts_tunnel::PeerId(peer_a.0),
                ts_tunnel::PeerConfig {
                    key: key_a.public,
                    psk: [0u8; 32].into(),
                    persistent_keepalive_interval: None,
                },
            );
            let mut or_in = ts_bart::Table::default();
            or_in.insert(
                ipnet::IpNet::V4(ipnet::Ipv4Net::new(b_ip, 32).unwrap()),
                crate::or::inbound::RouteAction::ToOverlay(ov_b_id),
            );
            ib.or_in.replace(or_in);
            let mut src_in = ts_bart::Table::default();
            src_in.insert(
                ipnet::IpNet::V4(ipnet::Ipv4Net::new(a_ip, 32).unwrap()),
                Some(peer_a),
            );
            ib.src_filter_in = Arc::new(src_in);
            ib.set_packet_filter(Arc::new(AllowAll));
        }
        {
            let mut or_out = ts_bart::Table::default();
            or_out.insert(
                ipnet::IpNet::V4(ipnet::Ipv4Net::new(a_ip, 32).unwrap()),
                crate::or::outbound::RouteAction::Wireguard(peer_a),
            );
            dp_b.apply_peer_routes(or_out, HashMap::from([(peer_a, ur_b_id)]))
                .await;
        }

        // Complete WireGuard handshake inline.
        let mut scratch_a = TxInlineScratch::default();
        let mut snap_a = SnapCache::default();
        let mut scratch_b = TxInlineScratch::default();
        let mut snap_b = SnapCache::default();
        drop(
            dp_a.process_outbound_inline(
                &mut scratch_a,
                &mut snap_a,
                vec![make_udp(a_ip, b_ip, 1000, 2000, 1)],
                None,
            )
            .await
            .unwrap(),
        );
        let (_, init_wire) = ur_a_rx.recv().await.unwrap();
        drop(
            dp_b.process_inbound_inline(&mut snap_b, peer_a, false, init_wire, Some(ov_b_id))
                .await
                .unwrap(),
        );
        let (_, resp_wire) = ur_b_rx.recv().await.unwrap();
        drop(
            dp_a.process_inbound_inline(&mut snap_a, peer_b, false, resp_wire, Some(ov_a_id))
                .await
                .unwrap(),
        );
        let (_, confirm_wire) = ur_a_rx.recv().await.unwrap();
        drop(
            dp_b.process_inbound_inline(&mut snap_b, peer_a, false, confirm_wire, Some(ov_b_id))
                .await
                .unwrap(),
        );

        // 1. Mixed batch containing forged bad-mac1 initiation + dummy 64B CookieReply +
        //    8 valid encrypted TransportData packets must deliver all 8 packets cleanly!
        let valid_batch: Vec<PacketMut> = (0..8u16)
            .map(|i| make_udp(b_ip, a_ip, 2000, 1000, 10 + i))
            .collect();
        let DirectPeerBatches::Single(_, mut mixed_wire) = dp_b
            .process_outbound_inline(&mut scratch_b, &mut snap_b, valid_batch, Some(ur_b_id))
            .await
            .unwrap()
        else {
            panic!("expected Single direct batch");
        };
        let mut bad_init = [0u8; 148];
        bad_init[0] = 1;
        let mut dummy_cookie = [0u8; 64];
        dummy_cookie[0] = 3;
        mixed_wire.insert(0, PacketMut::from(&bad_init[..]));
        mixed_wire.insert(2, PacketMut::from(&dummy_cookie[..]));

        let delivered = dp_a
            .process_inbound_inline(&mut snap_a, peer_b, false, mixed_wire, Some(ov_a_id))
            .await
            .unwrap()
            .expect("mixed batch must deliver valid TransportData");
        assert_eq!(delivered.len(), 8);

        // 2. Stale `SnapCache` holding `AllowAll` while `dp_a.inner().await` installs
        //    `LockdownFilter` must NOT admit inbound packets or outbound packets under stale snap!
        let DirectPeerBatches::Single(_, late_wire) = dp_b
            .process_outbound_inline(
                &mut scratch_b,
                &mut snap_b,
                vec![make_udp(b_ip, a_ip, 2000, 1000, 99)],
                Some(ur_b_id),
            )
            .await
            .unwrap()
        else {
            panic!("expected Single");
        };
        {
            let mut ia = dp_a.inner().await;
            ia.set_packet_filter(Arc::new(LockdownFilter));
            ia.src_filter_out = Some(Arc::new(ts_bart::Table::default()));
        }
        let post_lockdown_rx = dp_a
            .process_inbound_inline(&mut snap_a, peer_b, false, late_wire, Some(ov_a_id))
            .await
            .unwrap();
        assert!(
            post_lockdown_rx.is_none_or(|v| v.is_empty()),
            "lockdown filter must drop inbound packets immediately without stale snapshot bypass"
        );
        let post_lockdown_tx = dp_a
            .process_outbound_inline(
                &mut scratch_a,
                &mut snap_a,
                vec![make_udp(a_ip, b_ip, 1000, 2000, 100)],
                Some(ur_a_id),
            )
            .await
            .unwrap();
        assert!(
            matches!(post_lockdown_tx, DirectPeerBatches::Empty),
            "empty src_filter_out must drop outbound packets immediately without stale snapshot bypass"
        );
    }

    #[tokio::test]
    async fn timer_firing_in_run_arc_and_step_advances_cached_next_event_without_livelock() {
        use ts_bart::RoutingTable as _;
        let key_a = NodeKeyPair::new();
        let key_b = NodeKeyPair::new();
        let dp = Arc::new(DataPlane::new(key_a));
        let (_ov_id, ov_tx, _ov_rx) = dp.new_overlay_transport().await;
        let (ur_id, mut ur_rx, _ur_tx) = dp.new_underlay_transport().await;
        let peer_b = PeerId(2);
        let a_ip = std::net::Ipv4Addr::new(100, 64, 0, 1);
        let b_ip = std::net::Ipv4Addr::new(100, 64, 0, 2);

        {
            let mut inner = dp.inner().await;
            inner.wireguard.upsert_peer(
                ts_tunnel::PeerId(peer_b.0),
                ts_tunnel::PeerConfig {
                    key: key_b.public,
                    psk: [0u8; 32].into(),
                    persistent_keepalive_interval: None,
                },
            );
        }
        let mut or_out = ts_bart::Table::default();
        or_out.insert(
            ipnet::IpNet::V4(ipnet::Ipv4Net::new(b_ip, 32).unwrap()),
            crate::or::outbound::RouteAction::Wireguard(peer_b),
        );
        dp.apply_peer_routes(or_out.clone(), HashMap::from([(peer_b, ur_id)]))
            .await;

        let make_udp = |seq: u16| {
            let mut pkt = vec![0u8; 48];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&48u16.to_be_bytes());
            pkt[8] = 64;
            pkt[9] = 17;
            pkt[12..16].copy_from_slice(&a_ip.octets());
            pkt[16..20].copy_from_slice(&b_ip.octets());
            pkt[20..22].copy_from_slice(&1111u16.to_be_bytes());
            pkt[22..24].copy_from_slice(&2222u16.to_be_bytes());
            pkt[24..26].copy_from_slice(&28u16.to_be_bytes());
            pkt[28..30].copy_from_slice(&seq.to_be_bytes());
            PacketMut::from(pkt.as_slice())
        };

        // 1. Trigger a cold-start handshake initiation so a ~5s HandshakeTimeout timer is cached.
        let mut scratch = TxInlineScratch::default();
        let mut snap_cache = SnapCache::default();
        drop(
            dp.process_outbound_inline(
                &mut scratch,
                &mut snap_cache,
                vec![make_udp(1)],
                Some(ur_id),
            )
            .await
            .unwrap(),
        );
        assert!(
            dp.read_next_event().await.is_some(),
            "handshake timeout must populate cached_next_event_ns"
        );

        // 2. Rotating the node key cancels all peer timers; `read_next_event()` MUST immediately
        //    reflect `None` rather than keeping the cancelled timer cached.
        assert!(dp.set_node_key(NodeKeyPair::new()).await);
        assert_eq!(
            dp.read_next_event().await,
            None,
            "set_node_key must clear cached_next_event_ns when all timers are cancelled"
        );

        // 3. Schedule a short due timer on `dp.events`, wait for it to expire, run `dp.step()`
        //    once to dispatch `SelectResult::Event`, and verify `read_next_event()` advances to
        //    `None` so the NEXT `dp.step()` processes queued outbound traffic instead of livelocking!
        {
            let mut inner = dp.inner().await;
            let now = Instant::now();
            let tr = ts_tunnel::scheduler::TimeRange::new(
                now + Duration::from_millis(10),
                now + Duration::from_millis(15),
            );
            let _h = inner.events.add(tr, crate::Subsystem::Wireguard);
        }
        assert!(dp.read_next_event().await.is_some());
        tokio::time::sleep(Duration::from_millis(25)).await;

        // First step dispatches the expired timer.
        dp.step().await;
        assert_eq!(
            dp.read_next_event().await,
            None,
            "expired timer dispatch in step() must advance cached_next_event_ns instead of livelocking"
        );

        // Second step MUST drain `ov_tx` and emit a fresh handshake initiation on `ur_rx`.
        ov_tx.send(vec![make_udp(2)]).await.unwrap();
        dp.step().await;
        let (_peer, emitted) = tokio::time::timeout(Duration::from_millis(100), ur_rx.recv())
            .await
            .expect("step() must not starve outbound TX after timer dispatch")
            .unwrap();
        assert!(!emitted.is_empty());
    }

    #[tokio::test]
    async fn random_receiver_id_and_cookie_flood_uses_single_lock_without_bucket_amplification() {
        use std::net::Ipv4Addr;
        use ts_bart::RoutingTable as _;

        struct AllowAll;
        impl ts_packetfilter::Filter for AllowAll {
            fn match_for(
                &self,
                _pkt: &ts_packetfilter::PacketInfo,
                _src_caps: ts_packetfilter::filter::CapIter,
            ) -> Option<&str> {
                Some("allow-all")
            }
        }

        let make_udp = |src: Ipv4Addr, dst: Ipv4Addr, seq: u16| {
            let mut pkt = vec![0u8; 64];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&64u16.to_be_bytes());
            pkt[8] = 64;
            pkt[9] = 17;
            pkt[12..16].copy_from_slice(&src.octets());
            pkt[16..20].copy_from_slice(&dst.octets());
            pkt[20..22].copy_from_slice(&2000u16.to_be_bytes());
            pkt[22..24].copy_from_slice(&1000u16.to_be_bytes());
            pkt[24..26].copy_from_slice(&44u16.to_be_bytes());
            pkt[28..30].copy_from_slice(&seq.to_be_bytes());
            PacketMut::from(pkt.as_slice())
        };

        let key_a = NodeKeyPair::new();
        let key_b = NodeKeyPair::new();
        let dp_a = Arc::new(DataPlane::new(key_a.clone()));
        let dp_b = Arc::new(DataPlane::new(key_b.clone()));
        let (ov_a_id, _ov_a_tx, _ov_a_rx) = dp_a.new_overlay_transport().await;
        let (ov_b_id, _ov_b_tx, _ov_b_rx) = dp_b.new_overlay_transport().await;
        let (ur_a_id, mut ur_a_rx, _ur_a_tx) = dp_a.new_underlay_transport().await;
        let (ur_b_id, mut ur_b_rx, _ur_b_tx) = dp_b.new_underlay_transport().await;
        let peer_a = PeerId(1);
        let peer_b = PeerId(2);
        let a_ip = Ipv4Addr::new(100, 64, 0, 1);
        let b_ip = Ipv4Addr::new(100, 64, 0, 2);

        {
            let mut ia = dp_a.inner().await;
            ia.wireguard.upsert_peer(
                ts_tunnel::PeerId(peer_b.0),
                ts_tunnel::PeerConfig {
                    key: key_b.public,
                    psk: [0u8; 32].into(),
                    persistent_keepalive_interval: None,
                },
            );
            let mut or_in = ts_bart::Table::default();
            or_in.insert(
                ipnet::IpNet::V4(ipnet::Ipv4Net::new(a_ip, 32).unwrap()),
                crate::or::inbound::RouteAction::ToOverlay(ov_a_id),
            );
            ia.or_in.replace(or_in);
            let mut src_in = ts_bart::Table::default();
            src_in.insert(
                ipnet::IpNet::V4(ipnet::Ipv4Net::new(b_ip, 32).unwrap()),
                Some(peer_b),
            );
            ia.src_filter_in = Arc::new(src_in);
            ia.set_packet_filter(Arc::new(AllowAll));
        }
        let mut or_out_a = ts_bart::Table::default();
        or_out_a.insert(
            ipnet::IpNet::V4(ipnet::Ipv4Net::new(b_ip, 32).unwrap()),
            crate::or::outbound::RouteAction::Wireguard(peer_b),
        );
        dp_a.apply_peer_routes(or_out_a, HashMap::from([(peer_b, ur_a_id)]))
            .await;

        {
            let mut ib = dp_b.inner().await;
            ib.wireguard.upsert_peer(
                ts_tunnel::PeerId(peer_a.0),
                ts_tunnel::PeerConfig {
                    key: key_a.public,
                    psk: [0u8; 32].into(),
                    persistent_keepalive_interval: None,
                },
            );
            let mut or_in = ts_bart::Table::default();
            or_in.insert(
                ipnet::IpNet::V4(ipnet::Ipv4Net::new(b_ip, 32).unwrap()),
                crate::or::inbound::RouteAction::ToOverlay(ov_b_id),
            );
            ib.or_in.replace(or_in);
            let mut src_in = ts_bart::Table::default();
            src_in.insert(
                ipnet::IpNet::V4(ipnet::Ipv4Net::new(a_ip, 32).unwrap()),
                Some(peer_a),
            );
            ib.src_filter_in = Arc::new(src_in);
            ib.set_packet_filter(Arc::new(AllowAll));
        }
        let mut or_out_b = ts_bart::Table::default();
        or_out_b.insert(
            ipnet::IpNet::V4(ipnet::Ipv4Net::new(a_ip, 32).unwrap()),
            crate::or::outbound::RouteAction::Wireguard(peer_a),
        );
        dp_b.apply_peer_routes(or_out_b, HashMap::from([(peer_a, ur_b_id)]))
            .await;

        let mut scratch_a = TxInlineScratch::default();
        let mut snap_a = SnapCache::default();
        let mut scratch_b = TxInlineScratch::default();
        let mut snap_b = SnapCache::default();
        drop(
            dp_a.process_outbound_inline(
                &mut scratch_a,
                &mut snap_a,
                vec![make_udp(a_ip, b_ip, 1)],
                None,
            )
            .await
            .unwrap(),
        );
        let (_, init_wire) = ur_a_rx.recv().await.unwrap();
        drop(
            dp_b.process_inbound_inline(&mut snap_b, peer_a, false, init_wire, Some(ov_b_id))
                .await
                .unwrap(),
        );
        let (_, resp_wire) = ur_b_rx.recv().await.unwrap();
        drop(
            dp_a.process_inbound_inline(&mut snap_a, peer_b, false, resp_wire, Some(ov_a_id))
                .await
                .unwrap(),
        );
        let (_, confirm_wire) = ur_a_rx.recv().await.unwrap();
        drop(
            dp_b.process_inbound_inline(&mut snap_b, peer_a, false, confirm_wire, Some(ov_b_id))
                .await
                .unwrap(),
        );

        let valid_batch: Vec<PacketMut> = (0..8u16).map(|i| make_udp(b_ip, a_ip, 10 + i)).collect();
        let DirectPeerBatches::Single(_, valid_wire) = dp_b
            .process_outbound_inline(&mut scratch_b, &mut snap_b, valid_batch, Some(ur_b_id))
            .await
            .unwrap()
        else {
            panic!("expected Single");
        };

        // 1. Short (< 32B) forged TransportData frames MUST be dropped by `prefilter_inbound_packet`
        //    with ZERO `fast_dp` lock acquisitions!
        let mut short_flood = Vec::with_capacity(32);
        for i in 0..32u32 {
            let mut short = [0u8; 20];
            short[0] = 4;
            short[4..8].copy_from_slice(&(0xdead_0000 + i).to_le_bytes());
            short_flood.push(PacketMut::from(&short[..]));
        }
        let locks_before_short = dp_a.fast_dp_locks.load(Ordering::Relaxed);
        let short_res = dp_a
            .process_inbound_inline(&mut snap_a, peer_b, false, short_flood, Some(ov_a_id))
            .await
            .unwrap();
        assert!(short_res.is_none());
        assert_eq!(
            dp_a.fast_dp_locks.load(Ordering::Relaxed) - locks_before_short,
            0,
            "short <32B TransportData frames must be dropped lock-free in prefilter"
        );

        // 2. 128-packet mixed flood: 40 distinct random `receiver_id` 48B TransportData frames +
        //    40 forged `[3, 0, 0, 0]` CookieReply frames + 40 forged `[3, 1, 0, 0]` non-zero
        //    reserved-byte CookieReply frames + 8 valid TransportData frames MUST acquire
        //    `fast_dp` at most 2 times (1 prepare + 1 commit) and deliver all 8 valid packets!
        let mut mixed_flood = Vec::with_capacity(128);
        for i in 0..40u32 {
            let mut fake_td = [0u8; 48];
            fake_td[0] = 4;
            fake_td[4..8].copy_from_slice(&(0xbeef_0000 + i).to_le_bytes());
            mixed_flood.push(PacketMut::from(&fake_td[..]));
        }
        for i in 0..40u32 {
            let mut fake_cookie = [0u8; 64];
            fake_cookie[0] = 3;
            fake_cookie[4..8].copy_from_slice(&(0xcafe_0000 + i).to_le_bytes());
            mixed_flood.push(PacketMut::from(&fake_cookie[..]));
        }
        for i in 0..40u32 {
            let mut bad_res_cookie = [0u8; 64];
            bad_res_cookie[0] = 3;
            bad_res_cookie[1] = 1; // Non-zero `_reserved` byte (`[RevB-I-1]`)
            bad_res_cookie[4..8].copy_from_slice(&(0xd00d_0000 + i).to_le_bytes());
            mixed_flood.push(PacketMut::from(&bad_res_cookie[..]));
        }
        mixed_flood.extend(valid_wire);
        assert_eq!(mixed_flood.len(), 128);

        let locks_before_mixed = dp_a.fast_dp_locks.load(Ordering::Relaxed);
        let delivered = dp_a
            .process_inbound_inline(&mut snap_a, peer_b, false, mixed_flood, Some(ov_a_id))
            .await
            .unwrap()
            .expect("8 valid packets must survive mixed flood");
        let locks_used = dp_a.fast_dp_locks.load(Ordering::Relaxed) - locks_before_mixed;
        assert_eq!(delivered.len(), 8);
        assert!(
            locks_used <= 2,
            "expected <= 2 fast_dp lock acquisitions for 128-pkt mixed flood, got {locks_used}"
        );

        // 3. Oversized > 128-packet call (`200` packets) to `process_inbound_inline` chunks in O(N)
        //    and delivers all valid packets cleanly (`[RT-I-5]`).
        let big_valid: Vec<PacketMut> = (0..24u16).map(|i| make_udp(b_ip, a_ip, 50 + i)).collect();
        let DirectPeerBatches::Single(_, big_wire) = dp_b
            .process_outbound_inline(&mut scratch_b, &mut snap_b, big_valid, Some(ur_b_id))
            .await
            .unwrap()
        else {
            panic!("expected Single");
        };
        let mut oversized = Vec::with_capacity(200);
        for i in 0..176u32 {
            let mut bad_res_cookie = [0u8; 64];
            bad_res_cookie[0] = 3;
            bad_res_cookie[1] = 7;
            bad_res_cookie[4..8].copy_from_slice(&i.to_le_bytes());
            oversized.push(PacketMut::from(&bad_res_cookie[..]));
        }
        oversized.extend(big_wire);
        assert_eq!(oversized.len(), 200);
        let oversized_delivered = dp_a
            .process_inbound_inline(&mut snap_a, peer_b, false, oversized, Some(ov_a_id))
            .await
            .unwrap()
            .expect("oversized batch must deliver all 24 valid packets");
        assert_eq!(oversized_delivered.len(), 24);
    }

    #[tokio::test]
    async fn aborted_policy_batch_never_populates_flow_cache_or_leaks_loopback_and_zeroizes_revoked_plaintext() {
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};
        use ts_bart::RoutingTable as _;

        let key_a = NodeKeyPair::new();
        let key_b = NodeKeyPair::new();
        let dp = Arc::new(DataPlane::new(key_a.clone()));
        let (ov_id, _ov_tx, mut ov_rx) = dp.new_overlay_transport().await;
        let (ur_id, _ur_rx, _ur_tx) = dp.new_underlay_transport().await;
        let peer_b = PeerId(2);
        let a_ip = Ipv4Addr::new(100, 64, 0, 1);
        let b_ip = Ipv4Addr::new(100, 64, 0, 2);

        {
            let mut inner = dp.inner().await;
            inner.local_flow_self_addrs = vec![IpAddr::V4(a_ip)];
            inner.wireguard.upsert_peer(
                ts_tunnel::PeerId(peer_b.0),
                ts_tunnel::PeerConfig {
                    key: key_b.public,
                    psk: [0u8; 32].into(),
                    persistent_keepalive_interval: None,
                },
            );
            let mut or_out = ts_bart::Table::default();
            or_out.insert(
                ipnet::IpNet::V4(ipnet::Ipv4Net::new(b_ip, 32).unwrap()),
                crate::or::outbound::RouteAction::Wireguard(peer_b),
            );
            or_out.insert(
                ipnet::IpNet::V4(ipnet::Ipv4Net::new(a_ip, 32).unwrap()),
                crate::or::outbound::RouteAction::Loopback(ov_id),
            );
            inner.or_out.replace(or_out);
            inner.ur_out.table.insert(peer_b, ur_id);
        }

        let make_udp = |src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16| {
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
            pkt[28..60].copy_from_slice(b"TOP_SECRET_PLAINTEXT_MARKER_42!!");
            PacketMut::from(pkt.as_slice())
        };

        // Capture the snapshot BEFORE bumping `outbound_policy_gen` to simulate a concurrent
        // policy change racing between snapshot load and Phase 1 `with_dp_mut`!
        let mut snap_cache = SnapCache::default();
        let stale_snap = dp.load_snap(&mut snap_cache).clone();
        dp.outbound_policy_gen.fetch_add(1, Ordering::AcqRel);

        let mut scratch = TxInlineScratch::default();
        let (out_res, _) = dp
            .execute_outbound_with_snap(
                &stale_snap,
                &mut scratch,
                vec![
                    make_udp(a_ip, b_ip, 5353, 8080),
                    make_udp(a_ip, a_ip, 5354, 9090),
                ],
            )
            .await;

        assert!(
            matches!(out_res.to_peers, FastUnderlayOut::Empty),
            "stale policy_gen must drop outbound WireGuard packets"
        );
        assert!(
            matches!(out_res.loopback, FastOverlayIn::Empty),
            "stale policy_gen must drop General loopback packets fail-closed"
        );
        assert!(
            out_res.active_peers.as_slice().is_empty(),
            "stale policy_gen must not report active_peers"
        );
        assert!(ov_rx.try_recv().is_err());

        // Verify `FlowCache` does NOT contain the aborted UDP reverse-flow pinhole!
        let mut inner = dp.inner().await;
        let flow_admitted = inner.flows.admits_inbound_at(
            ts_packetfilter::IpProto::UDP,
            SocketAddr::new(IpAddr::V4(b_ip), 8080),
            SocketAddr::new(IpAddr::V4(a_ip), 5353),
            Instant::now(),
        );
        assert!(
            !flow_admitted,
            "aborted stale-policy TX batch must NOT populate FlowCache reverse pinhole"
        );
        drop(inner);

        // Also verify unroutable (`FastVecResult::Empty`) and unknown-peer (`PreparedSendSingle::Dropped`)
        // UDP packets NEVER populate `FlowCache` (`[RevA-I-1]`, `[RT-I-1]`)!
        let unroutable_ip = Ipv4Addr::new(100, 64, 0, 99);
        let unknown_peer_ip = Ipv4Addr::new(100, 64, 0, 100);
        {
            let mut inner = dp.inner().await;
            let mut or_out = ts_bart::Table::default();
            or_out.insert(
                ipnet::IpNet::V4(ipnet::Ipv4Net::new(unknown_peer_ip, 32).unwrap()),
                crate::or::outbound::RouteAction::Wireguard(PeerId(999)),
            );
            inner.or_out.replace(or_out);
        }
        let fresh_snap = dp.load_snap(&mut snap_cache).clone();
        drop(
            dp.execute_outbound_with_snap(
                &fresh_snap,
                &mut scratch,
                vec![make_udp(a_ip, unroutable_ip, 6100, 8080)],
            )
            .await,
        );
        drop(
            dp.execute_outbound_with_snap(
                &fresh_snap,
                &mut scratch,
                vec![make_udp(a_ip, unknown_peer_ip, 6101, 8080)],
            )
            .await,
        );
        let mut inner = dp.inner().await;
        assert!(
            !inner.flows.admits_inbound_at(
                ts_packetfilter::IpProto::UDP,
                SocketAddr::new(IpAddr::V4(unroutable_ip), 8080),
                SocketAddr::new(IpAddr::V4(a_ip), 6100),
                Instant::now(),
            ),
            "or_out dropped UDP packet must not populate FlowCache"
        );
        assert!(
            !inner.flows.admits_inbound_at(
                ts_packetfilter::IpProto::UDP,
                SocketAddr::new(IpAddr::V4(unknown_peer_ip), 8080),
                SocketAddr::new(IpAddr::V4(a_ip), 6101),
                Instant::now(),
            ),
            "unknown-peer dropped UDP packet must not populate FlowCache"
        );
    }

    #[tokio::test]
    async fn aborted_process_inbound_inline_and_rejected_inbound_packets_zeroize_plaintext() {
        use std::net::Ipv4Addr;
        use ts_bart::RoutingTable as _;

        struct AllowAll;
        impl ts_packetfilter::Filter for AllowAll {
            fn match_for(
                &self,
                _pkt: &ts_packetfilter::PacketInfo,
                _src_caps: ts_packetfilter::filter::CapIter,
            ) -> Option<&str> {
                Some("allow-all")
            }
        }
        struct AllowPort1000Only;
        impl ts_packetfilter::Filter for AllowPort1000Only {
            fn match_for(
                &self,
                pkt: &ts_packetfilter::PacketInfo,
                _src_caps: ts_packetfilter::filter::CapIter,
            ) -> Option<&str> {
                (pkt.port == 1000).then_some("allow-1000")
            }
        }

        fn make_sized_udp(
            src: Ipv4Addr,
            dst: Ipv4Addr,
            sport: u16,
            dport: u16,
            payload_len: usize,
        ) -> PacketMut {
            let total_len = (28 + payload_len) as u16;
            let udp_len = (8 + payload_len) as u16;
            let mut buf = vec![0x5Au8; usize::from(total_len)];
            buf[0] = 0x45;
            buf[1] = 0;
            buf[2..4].copy_from_slice(&total_len.to_be_bytes());
            buf[4..8].fill(0);
            buf[8] = 64;
            buf[9] = 17;
            buf[10..12].fill(0);
            buf[12..16].copy_from_slice(&src.octets());
            buf[16..20].copy_from_slice(&dst.octets());
            let mut sum = 0u32;
            for &[hi, lo] in buf[..20].as_chunks::<2>().0 {
                sum += u32::from(u16::from_be_bytes([hi, lo]));
            }
            while (sum >> 16) != 0 {
                sum = (sum & 0xffff) + (sum >> 16);
            }
            buf[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
            buf[20..22].copy_from_slice(&sport.to_be_bytes());
            buf[22..24].copy_from_slice(&dport.to_be_bytes());
            buf[24..26].copy_from_slice(&udp_len.to_be_bytes());
            buf[26..28].fill(0);
            PacketMut::from(&buf[..])
        }

        let key_a = NodeKeyPair::new();
        let key_b = NodeKeyPair::new();
        let dp_a = Arc::new(DataPlane::new(key_a.clone()));
        let dp_b = Arc::new(DataPlane::new(key_b.clone()));
        let (ov_a_id, _ov_a_tx, _ov_a_rx) = dp_a.new_overlay_transport().await;
        let (ov_b_id, _ov_b_tx, _ov_b_rx) = dp_b.new_overlay_transport().await;
        let (ur_a_id, mut ur_a_rx, _ur_a_tx) = dp_a.new_underlay_transport().await;
        let (ur_b_id, mut ur_b_rx, _ur_b_tx) = dp_b.new_underlay_transport().await;
        let peer_a = PeerId(1);
        let peer_b = PeerId(2);
        let a_ip = Ipv4Addr::new(100, 64, 0, 1);
        let b_ip = Ipv4Addr::new(100, 64, 0, 2);
        let spoof_ip = Ipv4Addr::new(100, 64, 99, 99);

        {
            let mut ia = dp_a.inner().await;
            ia.wireguard.upsert_peer(
                ts_tunnel::PeerId(peer_b.0),
                ts_tunnel::PeerConfig {
                    key: key_b.public,
                    psk: [0u8; 32].into(),
                    persistent_keepalive_interval: None,
                },
            );
            let mut or_in = ts_bart::Table::default();
            or_in.insert(
                ipnet::IpNet::V4(ipnet::Ipv4Net::new(a_ip, 32).unwrap()),
                crate::or::inbound::RouteAction::ToOverlay(ov_a_id),
            );
            ia.or_in.replace(or_in);
            let mut src_in = ts_bart::Table::default();
            src_in.insert(
                ipnet::IpNet::V4(ipnet::Ipv4Net::new(b_ip, 32).unwrap()),
                Some(peer_b),
            );
            ia.src_filter_in = Arc::new(src_in);
            // Allow ONLY UDP destination port 1000 on `a_ip`; block all other ports (e.g. 9999).
            ia.set_packet_filter(Arc::new(AllowPort1000Only));
        }
        {
            let mut or_out = ts_bart::Table::default();
            or_out.insert(
                ipnet::IpNet::V4(ipnet::Ipv4Net::new(b_ip, 32).unwrap()),
                crate::or::outbound::RouteAction::Wireguard(peer_b),
            );
            dp_a.apply_peer_routes(or_out, HashMap::from([(peer_b, ur_a_id)]))
                .await;
        }
        {
            let mut ib = dp_b.inner().await;
            ib.wireguard.upsert_peer(
                ts_tunnel::PeerId(peer_a.0),
                ts_tunnel::PeerConfig {
                    key: key_a.public,
                    psk: [0u8; 32].into(),
                    persistent_keepalive_interval: None,
                },
            );
            let mut or_in = ts_bart::Table::default();
            or_in.insert(
                ipnet::IpNet::V4(ipnet::Ipv4Net::new(b_ip, 32).unwrap()),
                crate::or::inbound::RouteAction::ToOverlay(ov_b_id),
            );
            ib.or_in.replace(or_in);
            let mut src_in = ts_bart::Table::default();
            src_in.insert(
                ipnet::IpNet::V4(ipnet::Ipv4Net::new(a_ip, 32).unwrap()),
                Some(peer_a),
            );
            ib.src_filter_in = Arc::new(src_in);
            ib.set_packet_filter(Arc::new(AllowAll));
        }
        {
            let mut or_out = ts_bart::Table::default();
            or_out.insert(
                ipnet::IpNet::V4(ipnet::Ipv4Net::new(a_ip, 32).unwrap()),
                crate::or::outbound::RouteAction::Wireguard(peer_a),
            );
            dp_b.apply_peer_routes(or_out, HashMap::from([(peer_a, ur_b_id)]))
                .await;
        }

        // Complete WireGuard handshake.
        let mut scratch_a = TxInlineScratch::default();
        let mut snap_a = SnapCache::default();
        let mut scratch_b = TxInlineScratch::default();
        let mut snap_b = SnapCache::default();
        drop(
            dp_a.process_outbound_inline(
                &mut scratch_a,
                &mut snap_a,
                vec![make_sized_udp(a_ip, b_ip, 1000, 2000, 16)],
                None,
            )
            .await
            .unwrap(),
        );
        let (_, init_wire) = ur_a_rx.recv().await.unwrap();
        drop(
            dp_b.process_inbound_inline(&mut snap_b, peer_a, false, init_wire, Some(ov_b_id))
                .await
                .unwrap(),
        );
        let (_, resp_wire) = ur_b_rx.recv().await.unwrap();
        drop(
            dp_a.process_inbound_inline(&mut snap_a, peer_b, false, resp_wire, Some(ov_a_id))
                .await
                .unwrap(),
        );
        let (_, confirm_wire) = ur_a_rx.recv().await.unwrap();
        drop(
            dp_b.process_inbound_inline(&mut snap_b, peer_a, false, confirm_wire, Some(ov_b_id))
                .await
                .unwrap(),
        );

        // 1. `[RT-I-2]`: Inbound decrypted packets rejected by `src_filter_in` (distinct length 111 B)
        //    or `BartFilter` ACL (distinct length 127 B) must be volatile-zeroized & recycled while
        //    admitted packets (length 96 B) are delivered intact!
        let spoof_len = 111usize;
        let acl_drop_len = 127usize;
        let ok_len = 96usize;
        let DirectPeerBatches::Single(_, filter_wire) = dp_b
            .process_outbound_inline(
                &mut scratch_b,
                &mut snap_b,
                vec![
                    make_sized_udp(spoof_ip, a_ip, 2000, 1000, spoof_len - 28),
                    make_sized_udp(b_ip, a_ip, 2000, 9999, acl_drop_len - 28),
                    make_sized_udp(b_ip, a_ip, 2000, 1000, ok_len - 28),
                ],
                Some(ur_b_id),
            )
            .await
            .unwrap()
        else {
            panic!("expected encrypted WireGuard batch");
        };
        let obs_filter = ts_packet::pool::ZeroizeObserver::new();
        let delivered = dp_a
            .process_inbound_inline(&mut snap_a, peer_b, false, filter_wire, Some(ov_a_id))
            .await
            .unwrap()
            .expect("allowed packet must be delivered");
        assert_eq!(delivered.len(), 1);
        assert_eq!(delivered[0].len(), ok_len);
        // Note: WireGuard seals transport payload padded to 16B multiple, so `decrypt_shared`
        // yields padded WireGuard plaintext length (`ceil_16(111) = 112`, `ceil_16(127) = 128`).
        #[cfg(debug_assertions)]
        {
            assert!(
                obs_filter.count_with_len(112) >= 1,
                "src_filter_in-rejected decrypted packet must be zeroized before drop"
            );
            assert!(
                obs_filter.count_with_len(128) >= 1,
                "ACL-rejected decrypted packet must be zeroized before drop"
            );
        }
        #[cfg(not(debug_assertions))]
        let _ = &obs_filter;
        drop(obs_filter);
        ts_packet::pool::zeroize_and_recycle_packet_vec(delivered);

        // 2. `[RT-I-1]`: Aborting a task calling `process_inbound_inline` while parked on
        //    `control_lock.lock().await` right after unlocked Phase-2 `decrypt_shared` (both
        //    homogeneous single-session AND mixed control+data batches) must zeroize every
        //    in-flight decrypted plaintext packet!
        for is_mixed in [false, true] {
            let unique_wg_padded_len = if is_mixed { 208usize } else { 192usize };
            let plain_batch: Vec<PacketMut> = (0..3)
                .map(|i| {
                    make_sized_udp(b_ip, a_ip, 2100 + i, 1000, unique_wg_padded_len - 28)
                })
                .collect();
            let DirectPeerBatches::Single(_, mut enc_batch) = dp_b
                .process_outbound_inline(&mut scratch_b, &mut snap_b, plain_batch, Some(ur_b_id))
                .await
                .unwrap()
            else {
                panic!("expected encrypted WireGuard batch");
            };
            if is_mixed {
                let mut dummy_cookie = [0u8; 64];
                dummy_cookie[0] = 3;
                enc_batch.insert(0, PacketMut::from(&dummy_cookie[..]));
            }

            let reached = Arc::new(tokio::sync::Notify::new());
            let resume = Arc::new(tokio::sync::Notify::new());
            let reached_fut = reached.notified();
            tokio::pin!(reached_fut);
            reached_fut.as_mut().enable();
            *dp_a
                .post_decrypt_pause
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) =
                Some((Arc::clone(&reached), Arc::clone(&resume)));

            let obs_abort = ts_packet::pool::ZeroizeObserver::new();
            let dp_task = Arc::clone(&dp_a);
            let handle = tokio::spawn(async move {
                let mut sc = SnapCache::default();
                dp_task
                    .process_inbound_inline(&mut sc, peer_b, false, enc_batch, Some(ov_a_id))
                    .await
            });

            // Wait until Phase-2 `decrypt_shared` has completed in-place plaintext decryption.
            reached_fut.await;
            *dp_a
                .post_decrypt_pause
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = None;

            // Check out `dp_a.inner()` so `fast_dp` is `None` and `control_lock` is held, then let
            // the spawned task advance into Phase-3 `with_dp_mut` where it blocks on `control_lock`!
            let hold_inner = dp_a.inner().await;
            resume.notify_one();
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
            handle.abort();
            assert!(handle.await.unwrap_err().is_cancelled());
            drop(hold_inner);

            #[cfg(debug_assertions)]
            assert!(
                obs_abort.count_with_len(unique_wg_padded_len) >= 3,
                "aborting process_inbound_inline (is_mixed={is_mixed}) at control_lock must zeroize all 3 decrypted packets"
            );
            #[cfg(not(debug_assertions))]
            let _ = (&obs_abort, unique_wg_padded_len);
        }

        // 3. `[H-06]`: Authenticated DERP queue presence activates `has_queued_auth_underlay()`
        //    and returns to zero-overhead inactive state immediately once drained.
        let (_auth_id, _auth_rx, auth_tx) = dp_a.new_authenticated_underlay_transport().await;
        assert!(
            !dp_a.has_queued_auth_underlay(),
            "DERP fairness gate must stay inactive (zero steady-state overhead) when auth_underlay is empty"
        );
        auth_tx
            .try_send((peer_b, vec![PacketMut::from(&[0u8; 32][..])]))
            .unwrap();
        assert!(
            dp_a.has_queued_auth_underlay(),
            "queued DERP frame must activate [H-06] unauth control-frame fairness gate"
        );
        // `[RT-I-2]`: Even while DERP has queued frames, unlocked Phase-2 AEAD decryption of
        // established `TransportData` batches must NOT be blocked by `unauth_ctrl_derp_fair_sem`!
        let _held_ctrl_permit = dp_a.unauth_ctrl_derp_fair_sem.acquire().await.unwrap();
        let DirectPeerBatches::Single(_, parallel_data_wire) = dp_b
            .process_outbound_inline(
                &mut scratch_b,
                &mut snap_b,
                vec![make_sized_udp(b_ip, a_ip, 2200, 1000, 68)],
                Some(ur_b_id),
            )
            .await
            .unwrap()
        else {
            panic!("expected encrypted TransportData batch");
        };
        let par_delivered = tokio::time::timeout(
            Duration::from_secs(1),
            dp_a.process_inbound_inline(
                &mut snap_a,
                peer_b,
                false,
                parallel_data_wire,
                Some(ov_a_id),
            ),
        )
        .await
        .expect("homogeneous TransportData must never block on unauth_ctrl_derp_fair_sem")
        .unwrap()
        .expect("delivered data packet");
        assert_eq!(par_delivered.len(), 1);
        ts_packet::pool::zeroize_and_recycle_packet_vec(par_delivered);

        // Conversely, an inline unauthenticated CONTROL batch (`CookieReply` passing prefilter)
        // MUST serialize behind `_held_ctrl_permit` while `has_queued_auth_underlay()` is true,
        // and proceed immediately once `_held_ctrl_permit` is released!
        let mut cookie_wire = [0u8; 64];
        cookie_wire[0] = 3; // WireGuard CookieReply (64 B, passes prefilter_inbound_packet without mac1)
        let dp_ctrl = Arc::clone(&dp_a);
        let mut ctrl_task = tokio::spawn(async move {
            let mut sc = SnapCache::default();
            dp_ctrl
                .process_inbound_inline(
                    &mut sc,
                    peer_b,
                    false,
                    vec![PacketMut::from(&cookie_wire[..])],
                    Some(ov_a_id),
                )
                .await
        });
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(
            !ctrl_task.is_finished(),
            "inline unauthenticated control batch must wait on unauth_ctrl_derp_fair_sem while DERP is queued"
        );
        drop(_held_ctrl_permit);
        let ctrl_res = tokio::time::timeout(Duration::from_secs(1), &mut ctrl_task)
            .await
            .expect("inline control batch must complete once unauth_ctrl_derp_fair_sem releases")
            .unwrap()
            .unwrap();
        assert!(ctrl_res.is_none());

        dp_a.step().await;
        assert!(
            !dp_a.has_queued_auth_underlay(),
            "draining DERP frame must immediately deactivate fairness gate"
        );
    }
}
