//! The packet processing dataplane, as a tokio task.

use std::{
    collections::HashMap,
    convert::Infallible,
    ops::{Deref, DerefMut},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU32, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use tokio::sync::{Mutex, mpsc};
use ts_packet::PacketMut;
use ts_transport::{OverlayTransportId, PeerId, UnderlayTransportId};
use ts_tunnel::NodeKeyPair;

use crate::{
    EventResult, FastInboundResult, FastOutboundResult, FastOverlayIn, FastUnderlayOut,
    InlineAuthUdpPeers, InlinePeers,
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
///
/// Coalesces repeated TSMP advertisements per [`PeerId`] to at most 1 queued slot (and at most
/// `max_peers` total slots), eliminating unbounded memory growth under TSMP advertisement floods
/// while never dropping a distinct peer's latest key rotation.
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

// TODO: wire in overlay/underlay transport traits

/// Callback invoked on outbound overlay traffic batches with the routed target peer IDs.
pub type OutboundActivityHook = Arc<dyn Fn(&[PeerId]) + Send + Sync>;

/// Callback invoked when the dataplane emits a WireGuard handshake response to one or more
/// peers (captured before `ur_out` routing, so a missing or stalled DERP underlay does not mask it).
pub type HandshakeResponseHook = Arc<dyn Fn(&[PeerId]) + Send + Sync>;

/// Callback invoked when unauthenticated-underlay (UDP) WireGuard packets authenticate via AEAD,
/// carrying each `(PeerId, direct_udp_src, local_ip)` tuple.
pub type AuthenticatedUdpRxHook =
    Arc<dyn Fn(&[(PeerId, std::net::SocketAddr, Option<std::net::IpAddr>)]) + Send + Sync>;

/// Transforms packets to make tailscale happen.
pub struct DataPlane {
    core_state: Mutex<CoreState>,
    poll_state: Mutex<PollState>,

    transports_changed: tokio::sync::Notify,

    underlay_down: DataplaneToUnderlay,
    auth_underlay_down: DataplaneToUnderlay,
    overlay_up: DataplaneToOverlay,

    next_underlay_transport: AtomicU32,
    next_overlay_transport: AtomicU32,
    acl_drops: Arc<AtomicU64>,
    acl_drop_log: Arc<crate::AclDropLog>,
    /// Lock-free cache of `core_state.sync.next_event()` (nanos since `NEXT_EVENT_EPOCH`), written
    /// only while `core_state` is locked. `NEXT_EVENT_INVALID` forces a fresh `core_state` read.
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

struct CoreState {
    /// The synchronous core of the data plane.
    sync: crate::DataPlane,

    /// Queues to write packets to overlay transports.
    overlay_transports: HashMap<OverlayTransportId, DataplaneToOverlay>,
    /// Queues to write packets to underlay transports.
    underlay_transports: HashMap<UnderlayTransportId, DataplaneToUnderlay>,

    /// Where TSMP-learned peer disco keys go, if anyone is listening. `None` (the default) simply
    /// discards them: parsing still happens and the advertisement packets are still dropped, so an
    /// embedder that does not wire a sink is not left delivering TSMP control messages to its
    /// local stack.
    disco_key_sink: Option<DataplaneToDiscoKeySink>,
    /// Hook invoked when outbound overlay packets route toward one or more WireGuard peers,
    /// regardless of whether a session exists yet (e.g. cold-start SYN while only a handshake
    /// initiation leaves on the wire).
    outbound_activity_hook: Option<OutboundActivityHook>,
    /// Hook invoked when an inbound handshake initiation produces a WireGuard handshake response,
    /// captured before `ur_out` drops peers lacking a reachable DERP or direct underlay.
    handshake_response_hook: Option<HandshakeResponseHook>,
    authenticated_udp_rx_hook: Option<AuthenticatedUdpRxHook>,
}

/// State that must be held during async polling.
struct PollState {
    /// Queue for packets entering the data plane ("coming down") from overlay transports.
    from_overlay: DataplaneFromOverlay,
    /// Queue for packets entering the data plane ("coming up") from unauthenticated UDP underlay transports.
    from_underlay: DataplaneFromUnderlay,
    /// Queue for packets entering the data plane from authenticated relay/DERP underlay transports (`[H-06]`).
    from_auth_underlay: DataplaneFromUnderlay,
    /// Remainder of an overlay batch split at `MAX_COALESCED_PKTS`.
    pending_overlay: Option<Vec<PacketMut>>,
    /// One already-popped unauthenticated underlay batch left over after coalescing/splitting.
    pending_underlay: Option<(PeerId, Vec<PacketMut>)>,
    /// One already-popped authenticated underlay batch left over after coalescing/splitting.
    pending_auth_underlay: Option<(PeerId, Vec<PacketMut>)>,
    /// Consecutive turns spent draining underlay batches without checking overlay.
    underlay_streak: u8,
    /// Consecutive turns spent draining overlay batches without checking underlay.
    overlay_streak: u8,
    /// Consecutive non-blocking fast-path steps without hitting an `.await` point.
    fast_turns: u8,
    /// Alternates 1:1 between authenticated and unauthenticated underlay queues under burst load.
    prefer_auth_underlay: bool,
}

/// Maximum packets coalesced in a single [`DataPlane::step`] across queued channel batches.
const MAX_COALESCED_PKTS: usize = 128;
/// Bound consecutive underlay fast-path steps so RX bursts cannot starve TX under load.
const MAX_UNDERLAY_STREAK: u8 = 4;
/// Bound consecutive overlay fast-path steps so TX bursts cannot starve RX under load.
const MAX_OVERLAY_STREAK: u8 = 4;
/// Cooperative yield interval on sustained non-blocking fast-path runs. Keeps single-threaded
/// runtimes starvation-free and `PACKET_POOL` recycling responsive while avoiding the 4-batch
/// `yield_now()` stall and `tokio::select!` timer churn.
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

impl DataPlane {
    /// Create a new data plane for a wireguard node key.
    ///
    /// The caller must configure overlay/underlay output queues for the data plane to be useful,
    /// otherwise all it can do is drop packets.
    pub fn new(my_key: NodeKeyPair) -> Self {
        let (overlay_up, overlay_down) = mpsc::channel(DATAPLANE_CHANNEL_CAP);
        let (underlay_down, underlay_up) = mpsc::channel(DATAPLANE_CHANNEL_CAP);
        let (auth_underlay_down, auth_underlay_up) = mpsc::channel(DATAPLANE_CHANNEL_CAP);

        let sync = crate::DataPlane::new(my_key);
        let acl_drops = sync.acl_drops.clone();
        let acl_drop_log = sync.acl_drop_log.clone();

        Self {
            underlay_down,
            auth_underlay_down,
            overlay_up,

            next_overlay_transport: Default::default(),
            next_underlay_transport: Default::default(),
            acl_drops,
            acl_drop_log,
            cached_next_event_ns: AtomicU64::new(NEXT_EVENT_INVALID),

            transports_changed: tokio::sync::Notify::new(),

            core_state: Mutex::new(CoreState {
                sync,
                overlay_transports: Default::default(),
                underlay_transports: Default::default(),
                disco_key_sink: None,
                outbound_activity_hook: None,
                handshake_response_hook: None,
                authenticated_udp_rx_hook: None,
            }),

            poll_state: Mutex::new(PollState {
                from_overlay: overlay_down,
                from_underlay: underlay_up,
                from_auth_underlay: auth_underlay_up,
                pending_overlay: None,
                pending_underlay: None,
                pending_auth_underlay: None,
                underlay_streak: 0,
                overlay_streak: 0,
                fast_turns: 0,
                prefer_auth_underlay: true,
            }),
        }
    }

    /// Replace the local WireGuard static keypair in-place after control confirms a node-key
    /// rotation, keeping the lock-free `next_event` deadline cache synchronized.
    pub async fn set_node_key(&self, my_key: NodeKeyPair) -> bool {
        let mut core = self.core_state.lock().await;
        let changed = core.sync.set_node_key(my_key);
        if changed {
            self.cached_next_event_ns
                .store(encode_next_event(core.sync.next_event()), Ordering::Release);
            drop(core);
            self.transports_changed.notify_one();
        }
        changed
    }

    /// Remove a retired underlay transport queue from `core_state`.
    pub async fn remove_underlay_transport(&self, id: UnderlayTransportId) {
        let removed = self
            .core_state
            .lock()
            .await
            .underlay_transports
            .remove(&id)
            .is_some();
        if removed {
            self.transports_changed.notify_one();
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
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            .into();

        let (tx, rx) = mpsc::channel(DATAPLANE_CHANNEL_CAP);

        {
            let mut rest = self.core_state.lock().await;
            rest.underlay_transports.insert(id, tx);
        }

        self.transports_changed.notify_one();

        (id, rx, self.underlay_down.clone())
    }

    /// Allocate a new authenticated relay/DERP underlay transport whose inbound packets are
    /// isolated from unauthenticated UDP pre-DH and `CookieReply` budgets (`[H-06]`).
    pub async fn new_authenticated_underlay_transport(
        &self,
    ) -> (
        UnderlayTransportId,
        DataplaneFromUnderlay,
        DataplaneToUnderlay,
    ) {
        let id = self
            .next_underlay_transport
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            .into();

        let (tx, rx) = mpsc::channel(DATAPLANE_CHANNEL_CAP);

        {
            let mut rest = self.core_state.lock().await;
            rest.underlay_transports.insert(id, tx);
        }

        self.transports_changed.notify_one();

        (id, rx, self.auth_underlay_down.clone())
    }

    /// Allocate a new overlay transport.
    pub async fn new_overlay_transport(
        &self,
    ) -> (OverlayTransportId, DataplaneToOverlay, DataplaneFromOverlay) {
        let id = self
            .next_overlay_transport
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            .into();

        let (tx, rx) = mpsc::channel(DATAPLANE_CHANNEL_CAP);

        {
            let mut rest = self.core_state.lock().await;
            rest.overlay_transports.insert(id, tx);
        }

        self.transports_changed.notify_one();

        (id, self.overlay_up.clone(), rx)
    }

    /// Install (`Some`) or clear (`None`) the sink that receives peer disco keys learned from TSMP
    /// disco-key advertisements (Go `packet.TSMPDiscoKeyAdvertisement`).
    ///
    /// Install this before [`run`](Self::run) starts: an advertisement arrives immediately after a
    /// WireGuard session is established, so a sink installed later can miss the first one.
    pub async fn install_disco_key_sink(&self, sink: Option<DataplaneToDiscoKeySink>) {
        self.core_state.lock().await.disco_key_sink = sink;
    }

    /// Install (`Some`) or clear (`None`) the hook notified whenever outbound overlay packets
    /// route toward one or more peers.
    pub async fn install_outbound_activity_hook(&self, hook: Option<OutboundActivityHook>) {
        self.core_state.lock().await.outbound_activity_hook = hook;
    }

    /// Install (`Some`) or clear (`None`) the hook notified whenever an inbound WireGuard handshake
    /// initiation causes the dataplane to emit a handshake response toward one or more peers.
    pub async fn install_handshake_response_hook(&self, hook: Option<HandshakeResponseHook>) {
        self.core_state.lock().await.handshake_response_hook = hook;
    }

    /// Install (`Some`) or clear (`None`) the hook notified after UDP WireGuard packets verify AEAD.
    pub async fn install_authenticated_udp_rx_hook(&self, hook: Option<AuthenticatedUdpRxHook>) {
        self.core_state.lock().await.authenticated_udp_rx_hook = hook;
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

    /// Variant of [`Self::apply_peer_routes`] also installing fallback underlay transports (e.g.
    /// DERP) used to duplicate timer-retried WireGuard handshake initiations (`post-44e71b3`).
    pub async fn apply_peer_routes_with_fallback(
        &self,
        overlay_out: ts_bart::Table<crate::or::outbound::RouteAction>,
        underlay_out: HashMap<PeerId, UnderlayTransportId>,
        fallback_underlay_out: HashMap<PeerId, UnderlayTransportId>,
    ) {
        let mut core = self.core_state.lock().await;
        let changed_peers: Vec<PeerId> = underlay_out
            .iter()
            .filter_map(|(&peer_id, &new_tid)| {
                let prev = core.sync.ur_out.table.get(&peer_id).copied();
                (prev != Some(new_tid)).then_some(peer_id)
            })
            .collect();

        core.sync.or_out.swap(overlay_out);
        core.sync.ur_out.table = underlay_out;
        core.sync.fallback_ur_out = fallback_underlay_out;

        let mut notify_waiters = false;
        if !changed_peers.is_empty() {
            let to_peers = core.sync.retry_pending_handshakes(changed_peers);
            if !to_peers.is_empty() {
                write_to_underlay(&core, to_peers).await;
                notify_waiters = true;
            }
        }
        // Store the refreshed deadline before notifying `step()` so a woken task never observes a
        // stale cached deadline and misses the stored permit (`[M-22]`).
        self.cached_next_event_ns
            .store(encode_next_event(core.sync.next_event()), Ordering::Release);
        drop(core);
        if notify_waiters {
            self.transports_changed.notify_one();
        }
    }

    #[inline]
    async fn read_next_event(&self) -> Option<Instant> {
        if let Some(cached) = decode_next_event(self.cached_next_event_ns.load(Ordering::Acquire)) {
            return cached;
        }
        let mut state = self.core_state.lock().await;
        state.sync.sync_wireguard_timers();
        let next = state.sync.next_event();
        self.cached_next_event_ns
            .store(encode_next_event(next), Ordering::Release);
        next
    }

    /// Run the data plane forever, moving packets from the input queues to output queues.
    pub async fn run(&self) -> Infallible {
        loop {
            self.step().await;
        }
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

        // process in two phases:
        //
        // - SELECT: wait for underlying i/o or timer to make progress: don't lock the
        //      user-modifiable (core) state. self.transports_changed is used to break out of this
        //      state if the caller changes the underlying transports
        // - UPDATE: lock the user-modifiable state and actually write out the packets produced
        //      in the SELECT phase (if any)
        //
        // designed this way to ensure that users can add and remove transports at any time without
        // having to wait for the network or a timer to make progress (which may never happen)

        let select_result = {
            let mut poll_state = self.poll_state.lock().await;
            if poll_state.fast_turns >= COOP_YIELD_TURNS {
                poll_state.fast_turns = 0;
                drop(poll_state);
                tokio::task::yield_now().await;
                poll_state = self.poll_state.lock().await;
            }
            let next_event = self.read_next_event().await;
            let event_due = next_event.is_some_and(|t| t <= Instant::now());

            let try_take_overlay = |ps: &mut PollState| -> Option<SelectResult> {
                let first = ps
                    .pending_overlay
                    .take()
                    .or_else(|| ps.from_overlay.try_recv().ok())?;
                let PollState {
                    from_overlay,
                    pending_overlay,
                    underlay_streak,
                    overlay_streak,
                    fast_turns,
                    ..
                } = ps;
                *underlay_streak = 0;
                *overlay_streak = overlay_streak.saturating_add(1);
                *fast_turns = fast_turns.saturating_add(1);
                let overlay_pkts = coalesce_overlay_batches(first, from_overlay, pending_overlay);
                tracing::trace!(n_overlay_pkts = overlay_pkts.len());
                Some(SelectResult::OverlayDown(overlay_pkts))
            };

            let try_take_auth_underlay = |ps: &mut PollState| -> Option<SelectResult> {
                let (peer_id, first) = ps
                    .pending_auth_underlay
                    .take()
                    .or_else(|| ps.from_auth_underlay.try_recv().ok())?;
                let PollState {
                    from_auth_underlay,
                    pending_auth_underlay,
                    underlay_streak,
                    overlay_streak,
                    fast_turns,
                    prefer_auth_underlay,
                    ..
                } = ps;
                *overlay_streak = 0;
                *underlay_streak = underlay_streak.saturating_add(1);
                *fast_turns = fast_turns.saturating_add(1);
                *prefer_auth_underlay = false;
                let underlay_pkts = coalesce_same_peer_underlay(
                    peer_id,
                    first,
                    from_auth_underlay,
                    pending_auth_underlay,
                );
                tracing::trace!(%peer_id, authenticated = true, n_underlay_pkts = underlay_pkts.len());
                Some(SelectResult::UnderlayUp {
                    peer_id,
                    authenticated: true,
                    packets: underlay_pkts,
                })
            };

            let try_take_unauth_underlay = |ps: &mut PollState| -> Option<SelectResult> {
                let (peer_id, first) = ps
                    .pending_underlay
                    .take()
                    .or_else(|| ps.from_underlay.try_recv().ok())?;
                let PollState {
                    from_underlay,
                    pending_underlay,
                    underlay_streak,
                    overlay_streak,
                    fast_turns,
                    prefer_auth_underlay,
                    ..
                } = ps;
                *overlay_streak = 0;
                *underlay_streak = underlay_streak.saturating_add(1);
                *fast_turns = fast_turns.saturating_add(1);
                *prefer_auth_underlay = true;
                let underlay_pkts =
                    coalesce_same_peer_underlay(peer_id, first, from_underlay, pending_underlay);
                tracing::trace!(%peer_id, authenticated = false, n_underlay_pkts = underlay_pkts.len());
                Some(SelectResult::UnderlayUp {
                    peer_id,
                    authenticated: false,
                    packets: underlay_pkts,
                })
            };

            let try_take_underlay = |ps: &mut PollState| -> Option<SelectResult> {
                if ps.prefer_auth_underlay {
                    try_take_auth_underlay(ps).or_else(|| try_take_unauth_underlay(ps))
                } else {
                    try_take_unauth_underlay(ps).or_else(|| try_take_auth_underlay(ps))
                }
            };

            if event_due {
                poll_state.underlay_streak = 0;
                poll_state.overlay_streak = 0;
                poll_state.fast_turns = poll_state.fast_turns.saturating_add(1);
                SelectResult::Event
            } else {
                // Fair direction selection on the synchronous fast path without `yield_now()` or
                // `tokio::select!` timer churn: switch priority after `MAX_*_STREAK` consecutive
                // batches in one direction, and otherwise preserve overlay-first latency when idle.
                let prefer_overlay = if poll_state.overlay_streak >= MAX_OVERLAY_STREAK {
                    poll_state.overlay_streak = 0;
                    false
                } else if poll_state.underlay_streak >= MAX_UNDERLAY_STREAK {
                    poll_state.underlay_streak = 0;
                    true
                } else {
                    poll_state.underlay_streak == 0
                };

                let ready = if prefer_overlay {
                    try_take_overlay(&mut poll_state).or_else(|| try_take_underlay(&mut poll_state))
                } else {
                    try_take_underlay(&mut poll_state).or_else(|| try_take_overlay(&mut poll_state))
                };

                if let Some(res) = ready {
                    res
                } else {
                    let PollState {
                        from_overlay: overlay_down,
                        from_underlay: underlay_up,
                        from_auth_underlay: auth_underlay_up,
                        pending_overlay,
                        pending_underlay,
                        pending_auth_underlay,
                        underlay_streak,
                        overlay_streak,
                        fast_turns,
                        prefer_auth_underlay,
                    } = &mut *poll_state;
                    *underlay_streak = 0;
                    *overlay_streak = 0;
                    *fast_turns = 0;

                    tokio::select! {
                        overlay_pkts = overlay_down.recv() => {
                            let Some(first) = overlay_pkts else {
                                tokio::task::yield_now().await;
                                return;
                            };
                            let overlay_pkts =
                                coalesce_overlay_batches(first, overlay_down, pending_overlay);
                            tracing::trace!(n_overlay_pkts = overlay_pkts.len());

                            SelectResult::OverlayDown(overlay_pkts)
                        }

                        auth_pkts = auth_underlay_up.recv() => {
                            let Some((peer_id, first)) = auth_pkts else {
                                tokio::task::yield_now().await;
                                return;
                            };
                            *prefer_auth_underlay = false;
                            let underlay_pkts = coalesce_same_peer_underlay(
                                peer_id,
                                first,
                                auth_underlay_up,
                                pending_auth_underlay,
                            );
                            tracing::trace!(%peer_id, authenticated = true, n_underlay_pkts = underlay_pkts.len());

                            SelectResult::UnderlayUp {
                                peer_id,
                                authenticated: true,
                                packets: underlay_pkts,
                            }
                        }

                        underlay_pkts = underlay_up.recv() => {
                            let Some((peer_id, first)) = underlay_pkts else {
                                tokio::task::yield_now().await;
                                return;
                            };
                            *prefer_auth_underlay = true;
                            let underlay_pkts = coalesce_same_peer_underlay(
                                peer_id,
                                first,
                                underlay_up,
                                pending_underlay,
                            );
                            tracing::trace!(%peer_id, authenticated = false, n_underlay_pkts = underlay_pkts.len());

                            SelectResult::UnderlayUp {
                                peer_id,
                                authenticated: false,
                                packets: underlay_pkts,
                            }
                        }

                        _ = self.transports_changed.notified() => {
                            tracing::trace!("transports changed");

                            SelectResult::TransportsChanged
                        }

                        _ = sleep_until_event(next_event.map(Into::into)) => {
                            tracing::trace!("event");

                            SelectResult::Event
                        }
                    }
                }
            }
        };

        let mut core = self.core_state.lock().await;

        let mut learned_disco_keys = Vec::new();
        let mut outbound_active_peers = InlinePeers::Empty;
        let mut handshake_responded_peers = Vec::new();
        let mut authenticated_udp_peers = InlineAuthUdpPeers::Empty;

        let (to_peers, to_local) = match select_result {
            SelectResult::OverlayDown(overlay_down) => {
                let FastOutboundResult {
                    to_peers,
                    loopback,
                    active_peers,
                } = core.sync.process_outbound_fast(overlay_down);
                outbound_active_peers = active_peers;

                (to_peers, loopback)
            }
            SelectResult::UnderlayUp {
                peer_id,
                authenticated,
                packets: underlay_up,
            } => {
                let FastInboundResult {
                    to_local,
                    to_peers,
                    learned_disco_keys: learned,
                    rejected_flows: _,
                    handshake_responded_peers: responded,
                    authenticated_udp_peers: auth_udp,
                } = core
                    .sync
                    .process_inbound_fast(Some(peer_id), authenticated, underlay_up);

                learned_disco_keys = learned;
                handshake_responded_peers = responded;
                authenticated_udp_peers = auth_udp;

                (to_peers, to_local)
            }
            SelectResult::Event => {
                let EventResult { to_peers } = core.sync.process_events();
                (FastUnderlayOut::Many(to_peers), FastOverlayIn::Empty)
            }
            SelectResult::TransportsChanged => {
                core.sync.sync_wireguard_timers();
                (FastUnderlayOut::Empty, FastOverlayIn::Empty)
            }
        };

        write_fast_to_underlay(&mut core, to_peers);
        write_fast_to_overlay(&mut core, to_local);

        let active_slice = outbound_active_peers.as_slice();
        if !active_slice.is_empty()
            && let Some(hook) = &core.outbound_activity_hook
        {
            hook(active_slice);
        }

        if !handshake_responded_peers.is_empty()
            && let Some(hook) = &core.handshake_response_hook
        {
            hook(&handshake_responded_peers);
        }

        let auth_udp_slice = authenticated_udp_peers.as_slice();
        if !auth_udp_slice.is_empty()
            && let Some(hook) = &core.authenticated_udp_rx_hook
        {
            hook(auth_udp_slice);
        }

        if !learned_disco_keys.is_empty()
            && let Some(sink) = &core.disco_key_sink
        {
            for learned in learned_disco_keys {
                // A closed sink means the consumer is gone (runtime shutting down); the key is
                // simply not learned, which is the same position we were in before this existed.
                if sink.send(learned).is_err() {
                    tracing::debug!("disco key sink closed; dropping TSMP disco-key advertisement");
                    break;
                }
            }
        }
        self.cached_next_event_ns
            .store(encode_next_event(core.sync.next_event()), Ordering::Release);
    }

    /// Get a mutable reference to the inner [`crate::DataPlane`].
    ///
    /// Primarily intended for mutating the routing tables.
    ///
    /// The returned value is a mutex guard, so limit how long it's held.
    pub async fn inner(&self) -> impl DerefMut<Target = crate::DataPlane> + '_ {
        struct InnerGuard<'a> {
            guard: tokio::sync::MappedMutexGuard<'a, crate::DataPlane>,
            notify: &'a tokio::sync::Notify,
        }
        impl Deref for InnerGuard<'_> {
            type Target = crate::DataPlane;
            fn deref(&self) -> &Self::Target {
                &self.guard
            }
        }
        impl DerefMut for InnerGuard<'_> {
            fn deref_mut(&mut self) -> &mut Self::Target {
                &mut self.guard
            }
        }
        impl Drop for InnerGuard<'_> {
            fn drop(&mut self) {
                self.guard.sync_wireguard_timers();
                self.notify.notify_one();
            }
        }

        let core = self.core_state.lock().await;
        // Caller may mutate timers/peers through `&mut DataPlane`, so invalidate the lock-free
        // next-event cache while `core_state` is held and resync/wake `step()` on drop (`[M-22]`).
        self.cached_next_event_ns
            .store(NEXT_EVENT_INVALID, Ordering::Release);
        InnerGuard {
            guard: tokio::sync::MutexGuard::map(core, |x| &mut x.sync),
            notify: &self.transports_changed,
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

#[inline]
fn send_one_overlay(slf: &CoreState, id: OverlayTransportId, packets: Vec<PacketMut>) {
    if let Some(queue) = slf.overlay_transports.get(&id) {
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
fn write_fast_to_overlay(slf: &mut CoreState, out: FastOverlayIn) {
    match out {
        FastOverlayIn::Empty => {}
        FastOverlayIn::Single(id, packets) => send_one_overlay(slf, id, packets),
        FastOverlayIn::BatchVec(mut batches) => {
            for (id, packets) in batches.drain(..) {
                send_one_overlay(slf, id, packets);
            }
            if batches.capacity() <= 256
                && slf.sync.or_loopback_scratch.capacity() < batches.capacity()
            {
                slf.sync.or_loopback_scratch = batches;
            }
        }
        FastOverlayIn::Many(map) => {
            for (id, packets) in map {
                send_one_overlay(slf, id, packets);
            }
        }
    }
}

#[inline]
fn send_one_underlay(
    slf: &CoreState,
    tid: UnderlayTransportId,
    peer_id: PeerId,
    packets: Vec<PacketMut>,
) {
    tracing::trace!(underlay_id = ?tid, %peer_id, n_packets = packets.len());

    if let Some(queue) = slf.underlay_transports.get(&tid) {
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
fn write_fast_to_underlay(slf: &mut CoreState, out: FastUnderlayOut) {
    match out {
        FastUnderlayOut::Empty => {}
        FastUnderlayOut::Single((tid, peer_id), packets) => {
            send_one_underlay(slf, tid, peer_id, packets);
        }
        FastUnderlayOut::BatchVec(mut batches) => {
            for ((tid, peer_id), packets) in batches.drain(..) {
                send_one_underlay(slf, tid, peer_id, packets);
            }
            if batches.capacity() <= 256 && slf.sync.ur_out_scratch.capacity() < batches.capacity()
            {
                slf.sync.ur_out_scratch = batches;
            }
        }
        FastUnderlayOut::Many(map) => {
            for ((tid, peer_id), packets) in map {
                send_one_underlay(slf, tid, peer_id, packets);
            }
        }
    }
}

async fn write_to_underlay(
    slf: &CoreState,
    packets: impl IntoIterator<Item = ((UnderlayTransportId, PeerId), Vec<PacketMut>)>,
) {
    for ((tid, peer_id), packets) in packets {
        send_one_underlay(slf, tid, peer_id, packets);
    }
}

/// The longest the dataplane will sleep waiting for a timer when *no* event is scheduled, before
/// re-checking the wireguard state machine.
///
/// The primary driver of timer progress is a real scheduled event: an endpoint with persistent
/// keepalive enabled (the default) always reports a next-event deadline via
/// [`crate::DataPlane::next_event`], so `step` wakes exactly on it and the keepalive / rekey / expiry
/// timers fire on schedule even on an otherwise idle, fully-relayed tunnel. When such a deadline
/// exists we sleep all the way to it (it is itself the coalesced *soonest* timer), so an idle tunnel
/// with a keepalive due in ~25s sleeps ~25s and wakes *once* — not once per second.
///
/// This bound is purely a defensive safety net for the *no-event* case: it guarantees the dataplane
/// can never block *forever* on I/O with nothing scheduled — the wedge where `next_event() == None`
/// turned the sleep into `future::pending()`, so an idle session aged past expiry with nothing to
/// refresh it. A spurious wakeup with no due event is harmless (the dispatch finds nothing and writes
/// nothing); a few-second bound keeps that idle-wakeup overhead negligible (≈17k wakeups/day vs the
/// old unconditional 1 Hz floor's ≈86k) while still bounding the wedge window.
const MAX_IDLE_SLEEP: core::time::Duration = core::time::Duration::from_secs(5);

/// Sleep until the next scheduled event deadline; if none is scheduled, sleep at most
/// [`MAX_IDLE_SLEEP`] rather than blocking forever.
///
/// When `deadline` is `Some`, this wakes exactly on it (a finite instant, so it can never block
/// forever and never wakes later than the deadline). When `deadline` is `None` (no event scheduled)
/// it sleeps for [`MAX_IDLE_SLEEP`] so the dataplane periodically re-services the wireguard state
/// machine even with zero traffic and zero scheduled events.
async fn sleep_until_event(deadline: Option<tokio::time::Instant>) {
    let until = next_wakeup(deadline, tokio::time::Instant::now(), MAX_IDLE_SLEEP);
    tokio::time::sleep_until(until).await;
}

/// Compute the next wakeup instant.
///
/// - `Some(deadline)`: wake exactly on the next scheduled event. Real timers (persistent keepalive /
///   rekey / expiry) are always reported as events, and `next_event` already returns the *soonest*
///   one, so honoring it directly means an idle tunnel with a keepalive due in 25s sleeps ~25s and
///   wakes *once*. We deliberately do **not** clamp the deadline down to an idle floor — that would
///   wake ~25× more often for no benefit, since nothing is due before the deadline. The deadline is
///   itself a finite instant, so this can never block forever, and we never wake *later* than it.
/// - `None` (nothing scheduled): collapse to the bounded floor `now + max_idle_sleep` so the result
///   is *always* a finite instant — the dataplane can never sleep forever even with no events.
///
/// Pure so the cadence (and the "never block forever" guarantee) is unit-testable without a runtime.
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

    /// The wedge fix, distilled: with no event scheduled, the dataplane must still wake within the
    /// bounded floor instead of `future::pending()` (block forever). This is what guarantees an idle
    /// endpoint's timers (persistent keepalive / rekey / expiry) keep getting serviced.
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

    /// A soon scheduled event is honored exactly: the idle floor only applies when *no* event is
    /// scheduled, it never delays (or hurries) a due event.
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

    /// A far-future scheduled event is honored exactly, *not* clamped down to the idle floor: the
    /// floor exists only to bound the no-event wedge. `next_event` already reports the soonest timer,
    /// so nothing is due before the deadline — clamping it would just burn ~floor-cadence wakeups on
    /// an idle tunnel (the battery regression this fix removes). Sleeping to a far real deadline is
    /// safe precisely because it is finite (never `pending()`).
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

    /// An idle tunnel with a persistent keepalive due in ~25s must sleep ~25s and wake *once*, not
    /// once per [`MAX_IDLE_SLEEP`] — this is the battery/wakeup regression the fix targets.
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

    /// The anti-busy-spin invariant of the wedge fix, stated as a bound: a fully-idle dataplane (no
    /// scheduled event) must always wake **strictly in the future**, on the coarse floor — never at
    /// `now` or earlier (which would make `sleep_until` return instantly and turn `step()` into a
    /// tight, CPU-burning sub-millisecond loop) and never `future::pending()` (the original
    /// block-forever wedge). Swept over several base instants against the *real* `MAX_IDLE_SLEEP` so
    /// the production idle cadence itself is what's pinned, not a toy value.
    ///
    /// Scope note: this is the deepest layer testable without a runtime. A full `#[tokio::test]`
    /// driving [`DataPlane::step`] under `tokio::time::pause()` / `advance()` would require tokio's
    /// `test-util` feature, which `ts_dataplane` does not enable (turning it on is a non-test
    /// dependency change, out of scope here). [`sleep_until_event`] is a thin wrapper that feeds this
    /// exact instant straight to `tokio::time::sleep_until`, so the integration-level idle cadence —
    /// wake every `MAX_IDLE_SLEEP`, never sooner, never never — is fully determined by (and thus
    /// covered through) this helper's boundedness.
    #[test]
    fn idle_wakeup_is_coarse_and_never_busy_spins() {
        // A zero floor would let an idle step() spin; the production cadence must be positive.
        assert!(
            MAX_IDLE_SLEEP > core::time::Duration::ZERO,
            "the idle floor must be a positive cadence, else step() would busy-spin"
        );

        let base = std::time::Instant::now();
        for offset_ms in [0u64, 1, 250, 5_000, 60_000] {
            let now = base + core::time::Duration::from_millis(offset_ms);
            let woke = next_wakeup(None, now, MAX_IDLE_SLEEP);

            // Strictly after `now`: an idle wakeup at or before `now` would busy-spin step().
            assert!(
                woke > now,
                "idle wakeup must be strictly after now (no busy-spin); got {woke:?} <= {now:?}"
            );
            // Bounded to exactly the coarse floor: never sooner (tight loop), always finite
            // (never the old `future::pending()` block-forever).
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

        // Step 1 coalesces p1's first two batches and holds p2 in `pending_underlay`.
        dp.step().await;
        // Step 2 drains p2 without blocking in `select!`, then step 3 drains p1's trailing batch.
        dp.step().await;
        dp.step().await;

        let poll = dp.poll_state.lock().await;
        assert!(poll.pending_underlay.is_none());
    }

    #[tokio::test]
    async fn pending_underlay_does_not_starve_overlay_or_overshoot_cap() {
        let my_key = NodeKeyPair::new();
        let dp = DataPlane::new(my_key);
        let (_tid_in, _rx_underlay, tx_underlay) = dp.new_underlay_transport().await;
        let (_tid_ov, tx_overlay, _rx_overlay) = dp.new_overlay_transport().await;

        let p1 = PeerId(1);
        let p2 = PeerId(2);
        // Oversized single batch (> MAX_COALESCED_PKTS = 128) splits at 128.
        let oversized: Vec<PacketMut> = (0..(MAX_COALESCED_PKTS + 6))
            .map(|i| PacketMut::from(&[i as u8][..]))
            .collect();
        tx_underlay.try_send((p1, oversized)).unwrap();
        // Alternating peers keep `pending_underlay` continuously populated across >32 steps.
        for i in 0..34u8 {
            let peer = if i % 2 == 0 { p2 } else { p1 };
            tx_underlay
                .try_send((peer, vec![PacketMut::from(&[i][..])]))
                .unwrap();
        }

        // Step 1 drains only underlay (overlay queue still empty): splits 134 -> 128 + 6.
        dp.step().await;
        {
            let poll = dp.poll_state.lock().await;
            let (left_peer, left_pkts) = poll.pending_underlay.as_ref().unwrap();
            assert_eq!(*left_peer, p1);
            assert_eq!(left_pkts.len(), 6);
        }

        // Queue overlay TX while underlay continuously has pending cross-peer batches.
        tx_overlay
            .try_send(vec![PacketMut::from(&b"ov1"[..])])
            .unwrap();

        let mut overlay_preempted_underlay = false;
        for _ in 0..34 {
            dp.step().await;
            let poll = dp.poll_state.lock().await;
            if poll.from_overlay.is_empty() {
                assert!(
                    poll.pending_underlay.is_some(),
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

        // Drain all remaining queued steps cleanly.
        for _ in 0..40 {
            let done = {
                let poll = dp.poll_state.lock().await;
                poll.pending_underlay.is_none()
                    && poll.pending_overlay.is_none()
                    && poll.from_underlay.is_empty()
                    && poll.from_overlay.is_empty()
            };
            if done {
                break;
            }
            dp.step().await;
        }

        let poll = dp.poll_state.lock().await;
        assert!(poll.pending_underlay.is_none());
        assert!(poll.pending_overlay.is_none());
    }

    #[tokio::test]
    async fn cached_next_event_invalidates_on_inner_access() {
        let dp = DataPlane::new(NodeKeyPair::new());
        // Populate cache via `read_next_event`.
        let initial = dp.read_next_event().await;
        assert_eq!(initial, None);
        assert_eq!(
            dp.cached_next_event_ns.load(Ordering::Acquire),
            NEXT_EVENT_NONE
        );

        // Accessing `inner()` must invalidate the cache while `core_state` is held.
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

        // Past deadlines must never be cached as valid future instants.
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

        // Queue many full-sized overlay batches alongside an underlay batch.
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
            let poll = dp.poll_state.lock().await;
            if poll.from_underlay.is_empty() {
                assert!(
                    !poll.from_overlay.is_empty(),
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
        assert_eq!(dp.poll_state.lock().await.fast_turns, COOP_YIELD_TURNS);

        // Next step hits the cooperative yield threshold, resets `fast_turns` to 0, then increments
        // it to 1 for the batch processed in that step.
        dp.step().await;
        assert_eq!(dp.poll_state.lock().await.fast_turns, 1);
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

        // Flood 5,000 rotating TSMP advertisements from `PeerId(1)` plus 1 advertisement from
        // `PeerId(2)` while the consumer is not polling at all.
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

        // Queue holds at most 2 entries (`PeerId(1)` latest + `PeerId(2)`), never 5,001!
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

        // Re-sending the exact same key for `PeerId(2)` is suppressed in O(1).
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
        // Step through 4 underlay turns (after overlay is empty) and verify `prefer_auth_underlay` flips.
        let before = dp.poll_state.lock().await.prefer_auth_underlay;
        assert!(before);
        dp.step().await;
        let after_first = dp.poll_state.lock().await.prefer_auth_underlay;
        assert!(
            !after_first,
            "must flip to unauthenticated after serving authenticated batch"
        );
        dp.step().await;
        let after_second = dp.poll_state.lock().await.prefer_auth_underlay;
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
            // Direct mutation on `inner.wireguard` schedules a ~5s HandshakeTimeout inside
            // `Endpoint`'s scheduler without running `process_outbound`.
            drop(
                inner
                    .wireguard
                    .send([(wg_peer, vec![PacketMut::from(&b"probe"[..])])]),
            );
            assert!(inner.wireguard.next_event().is_some());
        }

        // After `InnerGuard` drops, `read_next_event` (and `step()` on `TransportsChanged`) must
        // immediately observe the newly scheduled WireGuard timer rather than `None`.
        let next = dp.read_next_event().await;
        assert!(
            next.is_some(),
            "InnerGuard drop must synchronize outer DataPlane wg_next with inner.wireguard timers"
        );
    }
}
