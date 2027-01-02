use std::{collections::HashMap, net::IpAddr, sync::Arc};

use tokio::sync::mpsc;
#[cfg(test)]
use ts_dataplane::async_tokio::DATAPLANE_CHANNEL_CAP;
use ts_dataplane::{AdvertisementTarget, DiscoAdvertisementState};
use ts_packet::PacketMut;
use ts_transport::{OverlayTransportId, PeerId, UnderlayTransportId};

use crate::{
    Error,
    actor::{Actor, ActorRef, Context, Message},
    env::Env,
    packetfilter::PacketFilterState,
    peer_tracker::PeerState,
    route_updater::{PeerRouteUpdate, SelfRouteUpdate},
    src_filter::SourceFilterState,
};

/// How long ago the application datapath last sent a packet towards the tailnet — the fork's
/// `tstun.Wrapper.IdleDuration`, the activity signal Go `wgengine/userspace.go` wires into
/// magicsock as `Conn.idleFunc`.
///
/// Go measures idleness at its single TUN device, which every path — the OS stack in TUN mode, the
/// userspace netstack in netstack mode, and forwarded exit/subnet flows — passes through. This tree
/// has no single device, but it does have a single *seam*: every overlay transport writes to the
/// dataplane through [`OverlayToDataplane::send`], and that is where the timestamp is taken. So the
/// application netstack, the TUN pump and the forwarder netstack all feed one clock, exactly as they
/// would all feed one `tstun.Wrapper` upstream.
///
/// Only the **send** direction is recorded, which is what the consumer needs: the periodic STUN
/// sweep exists to keep this node's NAT mapping open so peers can reach *us*, and it is our own
/// outbound traffic that both proves someone here still wants that mapping and refreshes it.
/// Inbound-only traffic keeps arriving over an already-working path.
///
/// The clock is monotonic and lock-free: an origin [`Instant`](std::time::Instant) fixed at
/// construction plus an [`AtomicU64`](std::sync::atomic::AtomicU64) of milliseconds since it. Before
/// the first send the counter is `0`, so [`idle_duration`](Self::idle_duration) reads as "idle since
/// the runtime started" — which is also how Go reads its zero `mono.Time`.
#[derive(Debug, Clone)]
pub struct DatapathActivity(Arc<DatapathActivityInner>);

#[derive(Debug)]
struct DatapathActivityInner {
    /// Fixed at construction; every recorded send is stored as a millisecond offset from it, so the
    /// whole clock fits in one atomic and can never go backwards.
    origin: std::time::Instant,
    /// Milliseconds from `origin` to the last datapath send, or `0` when there has been none.
    last_send_millis: std::sync::atomic::AtomicU64,
}

impl DatapathActivity {
    /// A clock with no send recorded yet, whose origin is now.
    pub fn new() -> Self {
        Self(Arc::new(DatapathActivityInner {
            origin: std::time::Instant::now(),
            last_send_millis: std::sync::atomic::AtomicU64::new(0),
        }))
    }

    /// Record that the datapath just sent towards the tailnet (Go `tstun.Wrapper.noteActivity`).
    ///
    /// `Relaxed` is the right ordering: the value is a coarse timestamp read by an unrelated task on
    /// a ~23s cadence, it is never used to publish other state, and a monotonic store is still
    /// monotonic without a fence.
    fn note_send(&self) {
        let millis = u64::try_from(self.0.origin.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.0
            .last_send_millis
            .store(millis, std::sync::atomic::Ordering::Relaxed);
    }

    /// How long since the last datapath send, or since this clock's origin when there has been none.
    pub fn idle_duration(&self) -> std::time::Duration {
        let last = std::time::Duration::from_millis(
            self.0
                .last_send_millis
                .load(std::sync::atomic::Ordering::Relaxed),
        );
        // `saturating_sub`: a send recorded concurrently with this read can carry an offset a hair
        // past the `elapsed()` sampled just above, and "slightly negative idle" must read as zero,
        // not wrap.
        self.0.origin.elapsed().saturating_sub(last)
    }

    /// A clock that already reads as idle for `idle` — the backdated-origin equivalent of letting
    /// `idle` of wall-clock elapse, so the idle stop condition can be exercised without a sleep.
    /// [`note_send`](Self::note_send) still resets it, which is what makes the "traffic resumes"
    /// assertion go through the production path.
    #[cfg(test)]
    pub(crate) fn idle_for(idle: std::time::Duration) -> Self {
        let now = std::time::Instant::now();
        Self(Arc::new(DatapathActivityInner {
            origin: now.checked_sub(idle).unwrap_or(now),
            last_send_millis: std::sync::atomic::AtomicU64::new(0),
        }))
    }
}

impl Default for DatapathActivity {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone)]
#[cfg_attr(not(any(feature = "tun", test)), allow(dead_code))]
pub(crate) struct WeakDirectUnderlayEntry {
    pub(crate) id: UnderlayTransportId,
    pub(crate) sock: std::sync::Weak<ts_magicsock::MagicSock>,
    pub(crate) peer_db: Arc<std::sync::RwLock<Option<Arc<crate::peer_tracker::PeerDb>>>>,
    pub(crate) peer_db_gen: Arc<std::sync::atomic::AtomicU64>,
}

#[cfg(test)]
pub(crate) struct DirectUnderlayUpgrade {
    #[allow(dead_code)]
    pub(crate) id: UnderlayTransportId,
    #[allow(dead_code)]
    pub(crate) sock: Arc<ts_magicsock::MagicSock>,
    #[allow(dead_code)]
    pub(crate) peer_db: Arc<std::sync::RwLock<Option<Arc<crate::peer_tracker::PeerDb>>>>,
    #[allow(dead_code)]
    pub(crate) peer_db_gen: Arc<std::sync::atomic::AtomicU64>,
}

#[cfg(feature = "tun")]
pub(crate) use ts_packet::pool::PlaintextBatch;

#[cfg(feature = "tun")]
pub(crate) type DirectOverlayDownLanes = Vec<mpsc::Sender<PlaintextBatch>>;

#[cfg(feature = "tun")]
#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
#[derive(Clone)]
pub(crate) enum WeakDirectOverlayTarget {
    SingleQueue {
        tun: std::sync::Weak<ts_transport::tun::AsyncTunTransport>,
        idle_trim_armed: std::sync::Weak<std::sync::atomic::AtomicBool>,
        idle_trim_notify: std::sync::Weak<tokio::sync::Notify>,
    },
    MultiQueue {
        tun: Option<std::sync::Weak<ts_transport::tun::AsyncTunTransport>>,
        lanes: std::sync::Weak<DirectOverlayDownLanes>,
    },
}

#[cfg(feature = "tun")]
impl WeakDirectOverlayTarget {
    #[inline]
    pub(crate) fn is_alive(&self) -> bool {
        match self {
            Self::SingleQueue { tun, .. } => tun.strong_count() > 0,
            Self::MultiQueue { tun, lanes } => {
                lanes.strong_count() > 0 && tun.as_ref().is_none_or(|w| w.strong_count() > 0)
            }
        }
    }
}

#[cfg(feature = "tun")]
#[derive(Clone)]
pub(crate) struct WeakDirectOverlayEntry {
    pub(crate) id: OverlayTransportId,
    pub(crate) target: WeakDirectOverlayTarget,
}

/// Zero-hop inline datapath registry bridging `TunActor` (`AsyncTunTransport`), `DataplaneActor`
/// (`ts_dataplane::async_tokio::DataPlane`), and `DirectManager` (`MagicSock`) exclusively through
/// [`std::sync::Weak`] handles so no device, socket, or channel lifetime is ever extended past
/// its owning actor's teardown.
pub(crate) struct DirectDatapathBridge {
    tx_inline_enabled: std::sync::atomic::AtomicBool,
    rx_inline_enabled: std::sync::atomic::AtomicBool,
    #[cfg_attr(not(any(feature = "tun", test)), allow(dead_code))]
    single_queue_inline_default: bool,
    #[cfg_attr(not(any(feature = "tun", test)), allow(dead_code))]
    multiqueue_rx_inline_default: bool,
    dataplane: std::sync::RwLock<Option<std::sync::Weak<ts_dataplane::async_tokio::DataPlane>>>,
    underlay: std::sync::RwLock<Option<WeakDirectUnderlayEntry>>,
    underlay_gen: std::sync::atomic::AtomicU64,
    #[cfg(feature = "tun")]
    overlay: std::sync::RwLock<(u64, Option<WeakDirectOverlayEntry>)>,
    #[cfg(feature = "tun")]
    overlay_gen: std::sync::atomic::AtomicU64,
    #[cfg(feature = "tun")]
    dead_overlay_gen: std::sync::atomic::AtomicU64,
}

#[inline]
fn env_flag_enabled(name: &str) -> bool {
    std::env::var(name).is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
}

impl Default for DirectDatapathBridge {
    fn default() -> Self {
        let inline_single = env_flag_enabled("KEEL_INLINE_SINGLE_QUEUE");
        let multiqueue_rx = cfg!(any(target_os = "linux", target_os = "macos"))
            && !env_flag_enabled("KEEL_DISABLE_MULTIQUEUE_INLINE_RX");
        Self::new_with_defaults(inline_single, multiqueue_rx)
    }
}

impl core::fmt::Debug for DirectDatapathBridge {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DirectDatapathBridge")
            .finish_non_exhaustive()
    }
}

impl DirectDatapathBridge {
    pub(crate) fn new_with_defaults(
        single_queue_inline_default: bool,
        multiqueue_rx_inline_default: bool,
    ) -> Self {
        Self {
            tx_inline_enabled: std::sync::atomic::AtomicBool::new(single_queue_inline_default),
            rx_inline_enabled: std::sync::atomic::AtomicBool::new(single_queue_inline_default),
            single_queue_inline_default,
            multiqueue_rx_inline_default,
            dataplane: std::sync::RwLock::new(None),
            underlay: std::sync::RwLock::new(None),
            underlay_gen: std::sync::atomic::AtomicU64::new(0),
            #[cfg(feature = "tun")]
            overlay: std::sync::RwLock::new((0, None)),
            #[cfg(feature = "tun")]
            overlay_gen: std::sync::atomic::AtomicU64::new(0),
            #[cfg(feature = "tun")]
            dead_overlay_gen: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// Report whether single-queue outbound inline zero-channel-hop execution is active (off by
    /// default on single-queue TUN/UDP so 3-stage multi-core pipelining and 128-packet stage
    /// coalescing stay active; opt-in via `KEEL_INLINE_SINGLE_QUEUE=1`; multi-queue
    /// `tx_lane_worker` lanes bypass this flag via `force_inline = true` and keep single-queue TX
    /// inline disabled on the shared bridge).
    #[inline]
    #[cfg_attr(not(any(feature = "tun", test)), allow(dead_code))]
    pub(crate) fn is_inline_enabled(&self) -> bool {
        self.tx_inline_enabled
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// Report whether inbound direct/PeerRelay UDP receive workers execute
    /// `DataPlane::process_inbound_inline` directly (enabled by default on multi-queue TUN so all
    /// `SO_REUSEPORT` UDP queues decrypt in parallel directly into flow-hashed `down_queue_worker`
    /// lanes unless `KEEL_DISABLE_MULTIQUEUE_INLINE_RX=1` is set; follows
    /// `KEEL_INLINE_SINGLE_QUEUE=1` on single-queue TUN).
    #[inline]
    #[cfg_attr(not(any(feature = "tun", test)), allow(dead_code))]
    pub(crate) fn is_rx_inline_enabled(&self) -> bool {
        self.rx_inline_enabled
            .load(std::sync::atomic::Ordering::Acquire)
    }

    #[inline]
    #[cfg_attr(not(any(feature = "tun", test)), allow(dead_code))]
    pub(crate) fn multiqueue_rx_inline_default(&self) -> bool {
        self.multiqueue_rx_inline_default
    }

    /// Configure single-queue outbound inline execution at transport startup before worker pumps
    /// begin (toggling live during active traffic could reorder one transition burst across paths).
    #[inline]
    #[cfg_attr(not(any(feature = "tun", test)), allow(dead_code))]
    pub(crate) fn set_inline_enabled(&self, enabled: bool) {
        self.tx_inline_enabled
            .store(enabled, std::sync::atomic::Ordering::Release);
    }

    /// Configure inbound inline execution at transport startup once overlay downlink lanes (or
    /// single-queue TUN handles) are registered (toggling live during active traffic could reorder
    /// one transition burst across paths).
    #[inline]
    #[cfg_attr(not(any(feature = "tun", test)), allow(dead_code))]
    pub(crate) fn set_rx_inline_enabled(&self, enabled: bool) {
        self.rx_inline_enabled
            .store(enabled, std::sync::atomic::Ordering::Release);
    }

    /// Synchronize decoupled TX and RX inline bridge flags with the active TUN device's
    /// `n_tun_queues` (`tx_inline_enabled = false` and `rx_inline_enabled =
    /// multiqueue_rx_inline_default` whenever `n_tun_queues > 1`, restoring both to
    /// `single_queue_inline_default` when `n_tun_queues <= 1`).
    #[inline]
    #[cfg_attr(not(any(feature = "tun", test)), allow(dead_code))]
    pub(crate) fn configure_for_tun_queues(&self, n_tun_queues: usize) {
        if n_tun_queues > 1 {
            self.set_inline_enabled(false);
            self.set_rx_inline_enabled(self.multiqueue_rx_inline_default);
        } else {
            self.set_inline_enabled(self.single_queue_inline_default);
            self.set_rx_inline_enabled(self.single_queue_inline_default);
        }
    }

    pub(crate) fn register_dataplane(&self, dp: &Arc<ts_dataplane::async_tokio::DataPlane>) {
        *self
            .dataplane
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Arc::downgrade(dp));
    }

    #[cfg(test)]
    pub(crate) fn dataplane(&self) -> Option<Arc<ts_dataplane::async_tokio::DataPlane>> {
        self.dataplane_weak().and_then(|w| w.upgrade())
    }

    pub(crate) fn dataplane_weak(
        &self,
    ) -> Option<std::sync::Weak<ts_dataplane::async_tokio::DataPlane>> {
        self.dataplane
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn register_underlay(
        &self,
        id: UnderlayTransportId,
        sock: &Arc<ts_magicsock::MagicSock>,
        peer_db: Arc<std::sync::RwLock<Option<Arc<crate::peer_tracker::PeerDb>>>>,
        peer_db_gen: Arc<std::sync::atomic::AtomicU64>,
    ) {
        *self
            .underlay
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(WeakDirectUnderlayEntry {
            id,
            sock: Arc::downgrade(sock),
            peer_db,
            peer_db_gen,
        });
        self.underlay_gen
            .fetch_add(1, std::sync::atomic::Ordering::Release);
    }

    #[inline]
    #[cfg_attr(not(feature = "tun"), allow(dead_code))]
    pub(crate) fn underlay_gen(&self) -> u64 {
        self.underlay_gen.load(std::sync::atomic::Ordering::Acquire)
    }

    #[cfg_attr(not(any(feature = "tun", test)), allow(dead_code))]
    pub(crate) fn weak_underlay(&self) -> Option<WeakDirectUnderlayEntry> {
        self.underlay
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    #[cfg(test)]
    pub(crate) fn upgrade_underlay(&self) -> Option<DirectUnderlayUpgrade> {
        let entry = self.weak_underlay()?;
        let sock = entry.sock.upgrade()?;
        Some(DirectUnderlayUpgrade {
            id: entry.id,
            sock,
            peer_db: entry.peer_db,
            peer_db_gen: entry.peer_db_gen,
        })
    }

    #[cfg(feature = "tun")]
    #[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
    pub(crate) fn register_overlay(
        &self,
        id: OverlayTransportId,
        tun: &Arc<ts_transport::tun::AsyncTunTransport>,
        down_lanes: Option<&Arc<DirectOverlayDownLanes>>,
        idle_trim_armed: &Arc<std::sync::atomic::AtomicBool>,
        idle_trim_notify: &Arc<tokio::sync::Notify>,
    ) {
        let target = match down_lanes {
            Some(lanes) => WeakDirectOverlayTarget::MultiQueue {
                tun: Some(Arc::downgrade(tun)),
                lanes: Arc::downgrade(lanes),
            },
            None => WeakDirectOverlayTarget::SingleQueue {
                tun: Arc::downgrade(tun),
                idle_trim_armed: Arc::downgrade(idle_trim_armed),
                idle_trim_notify: Arc::downgrade(idle_trim_notify),
            },
        };
        let mut guard = self
            .overlay
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let next_gen = guard.0.wrapping_add(1).max(1);
        *guard = (next_gen, Some(WeakDirectOverlayEntry { id, target }));
        self.overlay_gen
            .store(next_gen, std::sync::atomic::Ordering::Release);
    }

    #[cfg(all(test, feature = "tun"))]
    pub(crate) fn register_multiqueue_overlay_for_test(
        &self,
        id: OverlayTransportId,
        lanes: &Arc<DirectOverlayDownLanes>,
    ) {
        let mut guard = self
            .overlay
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let next_gen = guard.0.wrapping_add(1).max(1);
        *guard = (
            next_gen,
            Some(WeakDirectOverlayEntry {
                id,
                target: WeakDirectOverlayTarget::MultiQueue {
                    tun: None,
                    lanes: Arc::downgrade(lanes),
                },
            }),
        );
        self.overlay_gen
            .store(next_gen, std::sync::atomic::Ordering::Release);
    }

    #[cfg(feature = "tun")]
    #[inline]
    pub(crate) fn overlay_gen(&self) -> u64 {
        self.overlay_gen.load(std::sync::atomic::Ordering::Acquire)
    }

    #[cfg(feature = "tun")]
    #[inline]
    pub(crate) fn mark_overlay_gen_dead(&self, ov_gen: u64) {
        if ov_gen != 0 {
            self.dead_overlay_gen
                .fetch_max(ov_gen, std::sync::atomic::Ordering::AcqRel);
        }
    }

    #[cfg(feature = "tun")]
    #[inline]
    pub(crate) fn is_overlay_gen_dead(&self, ov_gen: u64) -> bool {
        ov_gen != 0
            && ov_gen
                <= self
                    .dead_overlay_gen
                    .load(std::sync::atomic::Ordering::Acquire)
    }

    #[cfg(feature = "tun")]
    pub(crate) fn overlay_snapshot(&self) -> (u64, Option<WeakDirectOverlayEntry>) {
        self.overlay
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    #[cfg(all(test, feature = "tun"))]
    pub(crate) fn weak_overlay(&self) -> Option<WeakDirectOverlayEntry> {
        self.overlay_snapshot().1
    }
}

/// Queue for packets sent from the overlay to the dataplane.
///
/// A newtype around the raw channel rather than an alias for it, because this is the one seam every
/// overlay transport's outbound packets cross: wrapping it makes recording datapath activity
/// (see [`DatapathActivity`]) structural — a future overlay transport gets it by construction rather
/// than by remembering to call something.
#[derive(Clone)]
pub struct OverlayToDataplane {
    tx: mpsc::Sender<Vec<PacketMut>>,
    activity: DatapathActivity,
    #[cfg_attr(
        not(any(all(feature = "tun", any(target_os = "linux", target_os = "macos")), test)),
        allow(dead_code)
    )]
    id: Option<OverlayTransportId>,
    direct_bridge: Option<Arc<DirectDatapathBridge>>,
}

impl OverlayToDataplane {
    #[inline]
    #[cfg_attr(
        not(any(all(feature = "tun", any(target_os = "linux", target_os = "macos")), test)),
        allow(dead_code)
    )]
    pub(crate) fn overlay_id(&self) -> Option<OverlayTransportId> {
        self.id
    }

    #[inline]
    #[cfg_attr(not(any(feature = "tun", test)), allow(dead_code))]
    pub(crate) fn direct_bridge(&self) -> Option<&Arc<DirectDatapathBridge>> {
        self.direct_bridge.as_ref()
    }

    #[inline]
    #[cfg_attr(not(feature = "tun"), allow(dead_code))]
    pub(crate) fn note_activity(&self) {
        self.activity.note_send();
    }

    /// Whether the dataplane end has gone away.
    #[inline]
    #[cfg_attr(not(feature = "tun"), allow(dead_code))]
    pub fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }

    /// Hand a batch of packets to the dataplane, noting the datapath activity.
    ///
    /// Uses non-blocking `try_send` so a transient burst tail-drops cleanly when the dataplane queue
    /// reaches [`ts_dataplane::async_tokio::DATAPLANE_CHANNEL_CAP`] instead of blocking TUN/timer pumps or growing RSS without
    /// bound; only a closed dataplane returns `Err`.
    pub fn send(
        &self,
        packets: Vec<PacketMut>,
    ) -> Result<(), mpsc::error::SendError<Vec<PacketMut>>> {
        match self.tx.try_send(packets) {
            Ok(()) => {
                self.activity.note_send();
                Ok(())
            }
            Err(mpsc::error::TrySendError::Full(dropped)) => {
                tracing::trace!(
                    n_packets = dropped.len(),
                    "overlay->dataplane queue full; tail-dropping batch"
                );
                ts_packet::pool::zeroize_and_recycle_packet_vec(dropped);
                self.activity.note_send();
                Ok(())
            }
            Err(mpsc::error::TrySendError::Closed(packets)) => Err(mpsc::error::SendError(packets)),
        }
    }

    /// A send half feeding `activity`, paired with its receiver, so a test can drive the real
    /// [`send`](Self::send) path (and thus the real activity recording) without standing up the
    /// dataplane actor.
    #[cfg(test)]
    pub(crate) fn for_test(activity: DatapathActivity) -> (Self, mpsc::Receiver<Vec<PacketMut>>) {
        let (tx, rx) = mpsc::channel(DATAPLANE_CHANNEL_CAP);
        (
            Self {
                tx,
                activity,
                id: None,
                direct_bridge: None,
            },
            rx,
        )
    }
}

/// Queue for decrypted plaintext packets entering the overlay from the dataplane.
pub type OverlayFromDataplane = mpsc::Receiver<ts_packet::pool::PlaintextBatch>;

/// Which peers have had WireGuard traffic lately — the input to Go magicsock's per-endpoint
/// `lastSendExt`, which `endpoint.send` stamps for every packet WireGuard hands it.
///
/// Recorded where every underlay crosses the dataplane: [`UnderlayFromDataplane::recv`] for
/// packets leaving towards a peer and [`UnderlayToDataplane::send`] for packets arriving from one,
/// over DERP or a direct path alike. Upstream only stamps sends, but wireguard-go answers received
/// data with data or a keepalive of its own, so in Go received data keeps a session active too.
/// This tree's tunnel does not always answer, so received data is counted directly.
///
/// Only transport data with a payload counts. Go stamps `lastSendExt` for every packet
/// wireguard-go sends, handshakes included (wgengine/magicsock/endpoint.go:1072, v1.102.4), but
/// upstream (v1.102.4) sets no WireGuard persistent keepalive on any peer: wgcfg.Config carries no
/// peers (wgengine/wgcfg/config.go:16-25) and SetPeerConfigFunc supplies only allowed IPs
/// (wgengine/userspace.go:689), so an idle Go session exchanges nothing and never rekeys. This
/// fork sends a persistent keepalive to every peer with a session
/// ([`Env::persistent_keepalive_interval`]), and the initiator rekeys the keypair on the first
/// packet received after it is 165 s old (ts_tunnel `keep_key_fresh_receiving`), so counting
/// keepalives, or the handshakes they cause, would restart discovery for every idle session every
/// few minutes. The cost is that discovery for a fresh session starts on its first data packet,
/// one handshake round trip over DERP later than in Go.
///
/// The direct manager takes the peers with new traffic ([`next_batch`](Self::next_batch)) and marks
/// them active on the magicsock, which starts discovery for a peer that was idle. A peer is reported
/// at most once per [`PEER_ACTIVITY_REPORT_INTERVAL`], which bounds the hot-path cost to one lock and
/// one map lookup per batch; the activity window it feeds is 45s.
///
/// One exception to "handshakes are not traffic": when this node *answers* an inbound handshake
/// initiation ([`note_probes`](Self::note_probes), wired to
/// [`DataPlane::install_handshake_response_hook`](ts_dataplane::async_tokio::DataPlane::install_handshake_response_hook)
/// before `ur_out` routing drops unroutable peers), the initiator is reported separately as a
/// [`probe`](PeerActivityBatch::probe). If this node has never pinged the initiator, it holds no
/// trusted direct path, so without a reachable DERP the response is dropped in `ur_out` (or
/// stalled in a dead DERP queue). Go never hits this because its `endpoint.send` runs discovery for
/// every packet sent without a trusted direct path, handshake responses included. A probe pings the
/// peer's candidates once without marking it active, so an idle session that merely rekeys costs at
/// most one ping per candidate instead of a 45 s discovery window.
#[derive(Debug, Clone, Default)]
pub struct PeerActivity(Arc<PeerActivityInner>);

/// Non-owning weak handle to [`PeerActivity`] for scrape-time path-health gauge snapshots.
#[derive(Debug, Clone, Default)]
pub struct WeakPeerActivity(std::sync::Weak<PeerActivityInner>);

impl WeakPeerActivity {
    #[inline]
    pub fn upgrade(&self) -> Option<PeerActivity> {
        self.0.upgrade().map(PeerActivity)
    }
}

#[derive(Debug, Default)]
struct PeerActivityInner {
    state: std::sync::Mutex<PeerActivityState>,
    /// Wakes [`PeerActivity::next`]. `notify_one` stores a permit when nobody is waiting, so a
    /// report made between the consumer's check and its wait is not lost.
    notify: tokio::sync::Notify,
    /// Per-instance epoch for lock-free 1-entry hot-path debounce (`tokio::time::pause()` safe).
    epoch: std::sync::OnceLock<tokio::time::Instant>,
    /// Packed `(peer_id: u32) << 32 | (reported_ms: u32)` (`0` = invalid) so single-peer bursts
    /// within the 950 ms fast-path window (< `PEER_ACTIVITY_REPORT_INTERVAL`) skip the mutex and
    /// `HashMap` lookup completely.
    last_single: std::sync::atomic::AtomicU64,
}

#[derive(Debug, Default)]
struct PeerActivityState {
    /// When each peer's traffic was last reported.
    reported: HashMap<PeerId, tokio::time::Instant>,
    /// Peers reported but not yet taken by [`PeerActivity::next_batch`].
    pending: Vec<PeerId>,
    /// When each peer was last reported for a handshake-response probe.
    probe_reported: HashMap<PeerId, tokio::time::Instant>,
    /// Peers this node answered a handshake for, not yet taken by [`PeerActivity::next_batch`].
    probe_pending: Vec<PeerId>,
}

/// What [`PeerActivity::next_batch`] hands the direct manager.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PeerActivityBatch {
    /// Peers with WireGuard data traffic: mark them active and start discovery if they were idle.
    pub active: Vec<PeerId>,
    /// Peers this node just sent a handshake response to: ping them once if there is no trusted
    /// direct path, without marking them active (see [`PeerActivity`]).
    pub probe: Vec<PeerId>,
}

/// The least time between two reports of the same peer's traffic.
const PEER_ACTIVITY_REPORT_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);

impl PeerActivity {
    /// Record WireGuard traffic with `peer`. Ignored unless `packets` holds transport data with a
    /// payload: keepalives and handshakes are not traffic.
    pub fn note(&self, peer: PeerId, packets: &[PacketMut]) {
        if !packets.iter().any(|p| is_wireguard_data(p.as_ref())) {
            return;
        }
        self.note_peers(&[peer]);
    }

    /// When this node answers a handshake initiation before `ur_out` routing runs, report those
    /// `peers` as one-shot probes so candidates are pinged once without marking them active. Each
    /// peer is reported at most once per [`PEER_ACTIVITY_REPORT_INTERVAL`].
    pub fn note_probes(&self, peers: &[PeerId]) {
        if peers.is_empty() {
            return;
        }
        let now = tokio::time::Instant::now();
        let recorded = {
            let mut state = self.lock();
            let mut any = false;
            for &peer in peers {
                if state.probe_reported.get(&peer).is_some_and(|t| {
                    now.saturating_duration_since(*t) < PEER_ACTIVITY_REPORT_INTERVAL
                }) {
                    continue;
                }
                state.probe_reported.insert(peer, now);
                if !state.probe_pending.contains(&peer) {
                    state.probe_pending.push(peer);
                }
                any = true;
            }
            any
        };
        if recorded {
            self.0.notify.notify_one();
        }
    }

    /// Record outbound overlay traffic toward `peers` (even before a WireGuard session is
    /// established, so cold-start discovery starts immediately rather than deadlocking on an
    /// unreachable DERP region).
    pub fn note_peers(&self, peers: &[PeerId]) {
        if peers.is_empty() {
            return;
        }
        let now = tokio::time::Instant::now();
        let epoch = *self.0.epoch.get_or_init(|| now);
        let elapsed_ms = now.saturating_duration_since(epoch).as_millis();
        let packed_now_ms: Option<u32> = u32::try_from(elapsed_ms)
            .ok()
            .and_then(|ms| ms.checked_add(1))
            .filter(|&ms| ms < u32::MAX - 2_000);
        if peers.len() == 1
            && let Some(now_ms) = packed_now_ms
        {
            let packed = self
                .0
                .last_single
                .load(std::sync::atomic::Ordering::Acquire);
            if packed != 0 {
                let cached_peer = (packed >> 32) as u32;
                let cached_ms = (packed & 0xffff_ffff) as u32;
                if cached_peer == peers[0].0 && now_ms >= cached_ms && now_ms - cached_ms < 950 {
                    return;
                }
            }
        }
        let mut recorded = false;
        {
            let mut state = self.lock();
            for &peer in peers {
                if state.reported.get(&peer).is_some_and(|t| {
                    now.saturating_duration_since(*t) < PEER_ACTIVITY_REPORT_INTERVAL
                }) {
                    continue;
                }
                state.reported.insert(peer, now);
                if !state.pending.contains(&peer) {
                    state.pending.push(peer);
                }
                recorded = true;
            }
            if peers.len() == 1
                && let Some(now_ms) = packed_now_ms
                && let Some(&reported_at) = state.reported.get(&peers[0])
                && let Some(rep_dur) = reported_at.checked_duration_since(epoch)
                && let Ok(rep_ms) = u32::try_from(rep_dur.as_millis())
                && let Some(rep_ms) = rep_ms.checked_add(1).filter(|&ms| ms < u32::MAX - 2_000)
                && now_ms >= rep_ms
            {
                let packed = (u64::from(peers[0].0) << 32) | u64::from(rep_ms);
                self.0
                    .last_single
                    .store(packed, std::sync::atomic::Ordering::Release);
            }
        }
        if recorded {
            self.0.notify.notify_one();
        }
    }

    /// Wait until there is traffic or a probe to report, then take everything reported since the
    /// last call.
    pub async fn next_batch(&self) -> PeerActivityBatch {
        loop {
            {
                let mut state = self.lock();
                if !state.pending.is_empty() || !state.probe_pending.is_empty() {
                    return PeerActivityBatch {
                        active: core::mem::take(&mut state.pending),
                        probe: core::mem::take(&mut state.probe_pending),
                    };
                }
            }
            self.0.notify.notified().await;
        }
    }

    /// Wait for traffic, then take every peer reported since the last call. Probes are left for
    /// [`next_batch`](Self::next_batch).
    #[cfg(test)]
    pub async fn next(&self) -> Vec<PeerId> {
        loop {
            {
                let mut state = self.lock();
                if !state.pending.is_empty() {
                    return core::mem::take(&mut state.pending);
                }
            }
            self.0.notify.notified().await;
        }
    }

    /// Create a non-owning weak handle to this [`PeerActivity`] tracker.
    #[inline]
    pub fn downgrade(&self) -> WeakPeerActivity {
        WeakPeerActivity(Arc::downgrade(&self.0))
    }

    /// Snapshot peers with recorded application/WireGuard data traffic within `window`.
    pub fn active_peers_within(
        &self,
        window: std::time::Duration,
    ) -> std::collections::HashSet<PeerId> {
        let now = tokio::time::Instant::now();
        let state = self.lock();
        state
            .reported
            .iter()
            .filter_map(|(&peer, &at)| {
                (now.saturating_duration_since(at) <= window).then_some(peer)
            })
            .collect()
    }

    /// Forget peers for which `live` is false, so a departed peer's entry does not linger.
    pub fn retain(&self, live: impl Fn(PeerId) -> bool) {
        let mut state = self.lock();
        state.reported.retain(|peer, _| live(*peer));
        state.pending.retain(|peer| live(*peer));
        state.probe_reported.retain(|peer, _| live(*peer));
        state.probe_pending.retain(|peer| live(*peer));
        self.0
            .last_single
            .store(0, std::sync::atomic::Ordering::Release);
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, PeerActivityState> {
        // The state is two independent collections with no invariant a panicking writer could
        // break, so a poisoned lock is safe to keep using.
        self.0
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// Whether `packet` is WireGuard transport data with a payload: a transport-data message (type 4)
/// longer than a keepalive, which is its 16-byte header plus the 16-byte AEAD tag around an empty
/// payload (WireGuard §5.4.6 and §6.5). Handshake messages (types 1-3) are not data.
fn is_wireguard_data(packet: &[u8]) -> bool {
    packet.len() > 32 && packet[0] == 4
}

/// Queue for packets leaving the underlay to the dataplane.
///
/// A newtype around the raw channel, like [`OverlayToDataplane`], so recording per-peer traffic
/// ([`PeerActivity`]) is structural: every underlay transport records it by construction.
#[derive(Debug, Clone)]
pub struct UnderlayToDataplane {
    tx: mpsc::Sender<(PeerId, Vec<PacketMut>)>,
    activity: PeerActivity,
    direct_bridge: Option<Arc<DirectDatapathBridge>>,
}

impl UnderlayToDataplane {
    #[inline]
    pub(crate) fn direct_bridge(&self) -> Option<&Arc<DirectDatapathBridge>> {
        self.direct_bridge.as_ref()
    }

    #[inline]
    pub(crate) fn note_activity(&self, peer: PeerId, packets: &[PacketMut]) {
        self.activity.note(peer, packets);
    }

    /// Hand packets received from `peer` to the dataplane, noting the peer's traffic.
    ///
    /// Tail-drops on a full queue (`TrySendError::Full`) so bursts shed load without blocking the
    /// underlay pump or growing userspace queues unboundedly.
    pub fn send(
        &self,
        (peer, packets): (PeerId, Vec<PacketMut>),
    ) -> Result<(), mpsc::error::SendError<(PeerId, Vec<PacketMut>)>> {
        if self.tx.is_closed() {
            return Err(mpsc::error::SendError((peer, packets)));
        }
        self.activity.note(peer, &packets);
        match self.tx.try_send((peer, packets)) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full((_, dropped))) => {
                tracing::trace!(
                    %peer,
                    n_packets = dropped.len(),
                    "underlay->dataplane queue full; tail-dropping batch"
                );
                ts_packet::pool::recycle_packet_vec(dropped);
                Ok(())
            }
            Err(mpsc::error::TrySendError::Closed(v)) => Err(mpsc::error::SendError(v)),
        }
    }

    /// Whether the dataplane end has gone away.
    pub fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }

    /// A send half recording into `activity`, paired with its receiver, for tests.
    #[cfg(test)]
    pub(crate) fn for_test(
        activity: PeerActivity,
    ) -> (Self, mpsc::Receiver<(PeerId, Vec<PacketMut>)>) {
        let (tx, rx) = mpsc::channel(DATAPLANE_CHANNEL_CAP);
        (
            Self {
                tx,
                activity,
                direct_bridge: None,
            },
            rx,
        )
    }

    #[cfg(all(test, feature = "tun"))]
    pub(crate) fn for_test_with_bridge(
        activity: PeerActivity,
        direct_bridge: Arc<DirectDatapathBridge>,
    ) -> (Self, mpsc::Receiver<(PeerId, Vec<PacketMut>)>) {
        let (tx, rx) = mpsc::channel(DATAPLANE_CHANNEL_CAP);
        (
            Self {
                tx,
                activity,
                direct_bridge: Some(direct_bridge),
            },
            rx,
        )
    }
}

/// Queue for packets entering an underlay from the dataplane, noting per-peer traffic as each
/// batch is taken (see [`PeerActivity`]).
#[derive(Debug)]
pub struct UnderlayFromDataplane {
    rx: mpsc::Receiver<(PeerId, Vec<PacketMut>)>,
    activity: PeerActivity,
}

impl UnderlayFromDataplane {
    /// The next batch of packets to send to a peer, or `None` once the dataplane has gone away.
    /// Cancel-safe, like the channel it wraps.
    pub async fn recv(&mut self) -> Option<(PeerId, Vec<PacketMut>)> {
        let (peer, packets) = self.rx.recv().await?;
        self.activity.note(peer, &packets);
        Some((peer, packets))
    }

    /// Non-blocking drain of the next batch from the dataplane, noting per-peer traffic as each
    /// batch is taken (see [`PeerActivity`]).
    pub fn try_recv(&mut self) -> Result<(PeerId, Vec<PacketMut>), mpsc::error::TryRecvError> {
        let (peer, packets) = self.rx.try_recv()?;
        self.activity.note(peer, &packets);
        Ok((peer, packets))
    }

    /// Whether the dataplane end has gone away.
    pub fn is_closed(&self) -> bool {
        self.rx.is_closed()
    }

    /// A receiver recording into `activity`, paired with its send half, for tests.
    #[cfg(test)]
    pub(crate) fn for_test(
        activity: PeerActivity,
    ) -> (Self, mpsc::Sender<(PeerId, Vec<PacketMut>)>) {
        let (tx, rx) = mpsc::channel(DATAPLANE_CHANNEL_CAP);
        (Self { rx, activity }, tx)
    }
}

/// A peer's disco public key, learned from a TSMP disco-key advertisement it sent us inside the
/// WireGuard tunnel (Go `packet.TSMPDiscoKeyAdvertisement`, upstream capability version 144).
///
/// Published on the bus by [`DataplaneActor`] and consumed by the peer tracker, which applies it to
/// the peer. This is the Rust shape of Go's `events.PeerDiscoKeyUpdate`, which `wgengine` turns
/// into a `magicsock.Conn.HandleDiscoKeyAdvertisement` call.
///
/// `peer` is the WireGuard peer whose session decrypted the advertisement — the dataplane's source
/// filter has already bound that peer's source addresses — so a peer can only ever advertise a key
/// for itself. Go arrives at the same peer by looking the advertisement's source IP up in the
/// netmap (`wgengine.userspaceEngine.peerForIP`).
#[derive(Debug, Clone, Copy)]
pub struct PeerDiscoKeyAdvertisement {
    /// The peer that advertised the key.
    pub peer: PeerId,
    /// The disco public key it advertised. Never the zero key: the dataplane drops those, as Go
    /// does, before they get this far.
    pub key: ts_keys::DiscoPublicKey,
}

pub struct DataplaneActor {
    dataplane: Arc<ts_dataplane::async_tokio::DataPlane>,
    task: tokio::task::JoinHandle<()>,
    /// Forwards TSMP-learned peer disco keys from the dataplane onto the bus.
    disco_key_task: tokio::task::JoinHandle<()>,
    /// Refreshes the WireGuard static keypair in-place when control confirms a rotated node key.
    node_key_task: tokio::task::JoinHandle<()>,
    /// Live confirmed node keypair for rejecting peer keys sharing our X25519 cofactor.
    active_node_key_rx: tokio::sync::watch::Receiver<ts_keys::NodeKeyPair>,
    /// Persistent-keepalive interval applied to every upserted peer (or `None` to disable). Snapshot
    /// of [`Env::persistent_keepalive_interval`] taken at actor start. See the peer-upsert handler.
    persistent_keepalive_interval: Option<std::time::Duration>,
    /// Live snapshot receiver of locally configured `--advertise-routes`.
    forward_routes_rx: tokio::sync::watch::Receiver<Arc<Vec<ipnet::IpNet>>>,
    /// Whether IPv6 overlay traffic is enabled on this node (`[M-07]`).
    enable_ipv6: bool,
    /// Most recent self-node control state (re-read when local advertised routes change).
    last_self_node: Option<Arc<ts_control::Node>>,
    /// Working copy of the netmap state the dataplane needs to send a TSMP disco-key advertisement
    /// when a WireGuard session comes up (Go capability version 144). Two independent sources feed
    /// it — the self node (our own tailnet addresses) and the peer set (each peer's destination
    /// address) — so it is assembled here and pushed into the dataplane whole on every change.
    disco_advertisement: DiscoAdvertisementState,
    /// The shared datapath-idleness clock (the same handle as `Env::datapath_activity`), stamped
    /// into every [`OverlayToDataplane`] this actor hands out so each overlay transport's sends feed
    /// it. Read by the direct manager's periodic STUN gate.
    datapath_activity: DatapathActivity,
    /// The shared per-peer traffic record (the same handle as `Env::peer_activity`), stamped into
    /// every underlay channel this actor hands out. Read by the direct manager.
    peer_activity: PeerActivity,
    /// Shared Weak-only inline bridge for zero-channel-hop `TUN <-> DataPlane <-> MagicSock`.
    direct_bridge: Arc<DirectDatapathBridge>,
}

impl Drop for DataplaneActor {
    fn drop(&mut self) {
        self.dataplane.halt();
        self.task.abort();
        self.disco_key_task.abort();
        self.node_key_task.abort();
    }
}

/// Synchronous fail-closed abort handle stopping both [`DataplaneActor`]'s background pump tasks
/// and any zero-channel-hop inline `TUN <-> DataPlane <-> MagicSock` callers immediately.
#[derive(Clone, Debug)]
pub struct PacketPumpAbort {
    task: tokio::task::AbortHandle,
    dataplane: std::sync::Weak<ts_dataplane::async_tokio::DataPlane>,
}

impl PacketPumpAbort {
    pub fn abort(&self) {
        if let Some(dp) = self.dataplane.upgrade() {
            dp.halt();
        }
        self.task.abort();
    }

    #[cfg(test)]
    pub(crate) fn is_finished(&self) -> bool {
        self.task.is_finished()
    }
}

#[derive(Debug, Clone, Copy)]
pub struct PacketPumpAbortHandle;

#[derive(Debug, Clone, Copy)]
pub struct NewOverlayTransport;

#[derive(Debug, Clone, Copy)]
pub struct NewUnderlayTransport;

#[derive(Debug, Clone, Copy)]
pub struct NewAuthenticatedUnderlayTransport;

#[derive(Debug, Clone, Copy)]
pub struct RemoveUnderlayTransport(pub UnderlayTransportId);

pub struct InstallCapture {
    pub hook: Option<ts_dataplane::CaptureHook>,
}

#[derive(Debug, Clone, Copy)]
pub struct AclDropsHandle;

#[derive(Debug, Clone, Copy)]
pub struct AclDropLogHandle;

impl DataplaneActor {
    /// Stop packet processing independently of this actor's mailbox or core-state lock.
    pub async fn packet_pump_abort_handle(&self) -> PacketPumpAbort {
        PacketPumpAbort {
            task: self.task.abort_handle(),
            dataplane: Arc::downgrade(&self.dataplane),
        }
    }

    pub async fn new_overlay_transport(
        &self,
    ) -> (OverlayTransportId, OverlayToDataplane, OverlayFromDataplane) {
        let (id, tx, rx) = self.dataplane.new_overlay_transport().await;
        (
            id,
            OverlayToDataplane {
                tx,
                activity: self.datapath_activity.clone(),
                id: Some(id),
                direct_bridge: Some(self.direct_bridge.clone()),
            },
            rx,
        )
    }

    pub async fn new_underlay_transport(
        &self,
    ) -> (
        UnderlayTransportId,
        UnderlayFromDataplane,
        UnderlayToDataplane,
    ) {
        let (id, rx, tx) = self.dataplane.new_underlay_transport().await;
        (
            id,
            UnderlayFromDataplane {
                rx,
                activity: self.peer_activity.clone(),
            },
            UnderlayToDataplane {
                tx,
                activity: self.peer_activity.clone(),
                direct_bridge: Some(self.direct_bridge.clone()),
            },
        )
    }

    pub async fn new_authenticated_underlay_transport(
        &self,
    ) -> (
        UnderlayTransportId,
        UnderlayFromDataplane,
        UnderlayToDataplane,
    ) {
        let (id, rx, tx) = self.dataplane.new_authenticated_underlay_transport().await;
        (
            id,
            UnderlayFromDataplane {
                rx,
                activity: self.peer_activity.clone(),
            },
            UnderlayToDataplane {
                tx,
                activity: self.peer_activity.clone(),
                direct_bridge: None,
            },
        )
    }

    /// Install (`Some`) or clear (`None`) the debug packet-capture hook on the running dataplane.
    /// `Some(hook)` begins teeing every plaintext packet crossing the datapath to `hook`; `None`
    /// stops capture. Mirrors Go `tstun.Wrapper.InstallCaptureHook` / `ClearCaptureSink`.
    pub async fn install_capture(&self, hook: Option<ts_dataplane::CaptureHook>) {
        let dp = &mut *self.dataplane.inner().await;
        dp.capture = hook;
    }

    /// Lock-free handle to the total inbound ACL drop counter.
    pub fn acl_drops_handle(&self) -> Arc<std::sync::atomic::AtomicU64> {
        self.dataplane.acl_drops_handle()
    }

    /// Shared handle to the bounded recent inbound ACL drop ring buffer.
    pub fn acl_drop_log_handle(&self) -> Arc<ts_dataplane::AclDropLog> {
        self.dataplane.acl_drop_log_handle()
    }
}

impl Message<PacketPumpAbortHandle> for DataplaneActor {
    type Reply = PacketPumpAbort;

    async fn handle(
        &mut self,
        _: PacketPumpAbortHandle,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.packet_pump_abort_handle().await
    }
}

impl Message<NewOverlayTransport> for DataplaneActor {
    type Reply = (OverlayTransportId, OverlayToDataplane, OverlayFromDataplane);

    async fn handle(
        &mut self,
        _: NewOverlayTransport,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.new_overlay_transport().await
    }
}

impl Message<NewUnderlayTransport> for DataplaneActor {
    type Reply = (
        UnderlayTransportId,
        UnderlayFromDataplane,
        UnderlayToDataplane,
    );

    async fn handle(
        &mut self,
        _: NewUnderlayTransport,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.new_underlay_transport().await
    }
}

impl Message<NewAuthenticatedUnderlayTransport> for DataplaneActor {
    type Reply = (
        UnderlayTransportId,
        UnderlayFromDataplane,
        UnderlayToDataplane,
    );

    async fn handle(
        &mut self,
        _: NewAuthenticatedUnderlayTransport,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.new_authenticated_underlay_transport().await
    }
}

impl Message<RemoveUnderlayTransport> for DataplaneActor {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: RemoveUnderlayTransport,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        self.dataplane.remove_underlay_transport(msg.0).await;
    }
}

/// Install (`Some`) or clear (`None`) the multi-exit [`ts_split_route::SplitRouteRuntime`] on
/// the dataplane's outbound overlay router.
pub(crate) struct SetSplitRoute(pub Option<Arc<ts_split_route::SplitRouteRuntime>>);

impl Message<SetSplitRoute> for DataplaneActor {
    type Reply = ();

    async fn handle(&mut self, msg: SetSplitRoute, _ctx: &mut Context<Self, Self::Reply>) {
        self.dataplane.set_split_route(msg.0).await;
    }
}

impl Message<InstallCapture> for DataplaneActor {
    type Reply = ();

    async fn handle(&mut self, msg: InstallCapture, _ctx: &mut Context<Self, Self::Reply>) {
        self.install_capture(msg.hook).await;
    }
}

impl Message<AclDropsHandle> for DataplaneActor {
    type Reply = Arc<std::sync::atomic::AtomicU64>;

    async fn handle(
        &mut self,
        _: AclDropsHandle,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.acl_drops_handle()
    }
}

impl Message<AclDropLogHandle> for DataplaneActor {
    type Reply = Arc<ts_dataplane::AclDropLog>;

    async fn handle(
        &mut self,
        _: AclDropLogHandle,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.acl_drop_log_handle()
    }
}

impl Actor for DataplaneActor {
    type Args = Env;
    type Error = Error;

    async fn on_start(env: Self::Args, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        let mut node_key_rx = env.watch_node_keys();
        let initial_node_keys = node_key_rx.borrow_and_update().clone();
        let dataplane = Arc::new(ts_dataplane::async_tokio::DataPlane::new(initial_node_keys));

        let persistent_keepalive_interval = env.persistent_keepalive_interval;
        let forward_routes_rx = env.forward_routes_rx.clone();
        let enable_ipv6 = env.enable_ipv6;
        let datapath_activity = env.datapath_activity.clone();
        let peer_activity = env.peer_activity.clone();

        // Go `tstun.Wrapper.PeerAPIPort`. The dataplane reads it for one thing: an inbound SYN to
        // the peerAPI port that the ACL drops must not be answered with a TSMP rejected-connection
        // message, because upstream's peerAPI carve-out has already admitted it by that point. It
        // is fixed for the life of the node (`Config::peerapi_port`), so it is set once here rather
        // than refreshed from the netmap.
        dataplane.inner().await.peerapi_port = env.peerapi_port;

        // Peers advertise their disco key over TSMP immediately after an eligible WireGuard
        // session is established, so the sink must be installed before the dataplane starts
        // running or the first advertisement is lost.
        let (disco_key_tx, mut disco_key_rx) = ts_dataplane::async_tokio::disco_key_channel(
            ts_dataplane::async_tokio::DEFAULT_DISCO_KEY_SINK_CAP,
        );
        dataplane.install_disco_key_sink(Some(disco_key_tx)).await;

        let outbound_activity = peer_activity.clone();
        dataplane
            .install_outbound_activity_hook(Some(Arc::new(move |peers| {
                outbound_activity.note_peers(peers);
            })))
            .await;

        let probe_activity = peer_activity.clone();
        dataplane
            .install_handshake_response_hook(Some(Arc::new(move |peers| {
                probe_activity.note_probes(peers);
            })))
            .await;

        let auth_udp_rx_hook = env.auth_udp_rx_hook.clone();
        dataplane
            .install_authenticated_udp_rx_hook(Some(Arc::new(move |peers| {
                let cb = auth_udp_rx_hook
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone();
                if let Some(cb) = cb {
                    cb(peers);
                }
            })))
            .await;

        let disco_key_env = env.clone();
        let disco_key_task = tokio::task::spawn(async move {
            while let Some((peer, advert)) = disco_key_rx.recv().await {
                let key = ts_keys::DiscoPublicKey::from(advert.key);

                tracing::debug!(?peer, %key, "publishing TSMP-advertised peer disco key");

                if let Err(e) = disco_key_env
                    .publish(PeerDiscoKeyAdvertisement { peer, key })
                    .await
                {
                    tracing::error!(error = %e, "publishing TSMP disco-key advertisement");
                }
            }
        });

        env.subscribe::<PeerRouteUpdate>(&slf).await?;
        env.subscribe::<SelfRouteUpdate>(&slf).await?;
        env.subscribe::<PacketFilterState>(&slf).await?;
        env.subscribe::<SourceFilterState>(&slf).await?;
        env.subscribe::<Arc<PeerState>>(&slf).await?;
        // The self node, for the source address of our own TSMP disco-key advertisements. Peers
        // arrive via `PeerState`; this is the other half of `disco_advertisement`.
        env.subscribe::<Arc<ts_control::StateUpdate>>(&slf).await?;

        let direct_bridge = env.direct_bridge.clone();
        direct_bridge.register_dataplane(&dataplane);
        let run_fut = dataplane.clone().run_arc();

        let task = tokio::task::spawn(async move {
            let _ = run_fut.await;
        });

        let active_node_key_rx = node_key_rx.clone();
        let mut node_key_shutdown = env.shutdown.clone();
        let node_key_dp = dataplane.clone();
        let node_key_task = tokio::task::spawn(async move {
            while !*node_key_shutdown.borrow() {
                tokio::select! {
                    _ = node_key_shutdown.changed() => break,
                    res = node_key_rx.changed() => {
                        if res.is_err() {
                            break;
                        }
                        let next_key = node_key_rx.borrow_and_update().clone();
                        if node_key_dp.set_node_key(next_key).await {
                            tracing::info!("updated WireGuard dataplane static node key after reauth");
                        }
                    }
                }
            }
        });

        tracing::trace!("dataplane running");

        Ok(Self {
            dataplane,
            task,
            disco_key_task,
            node_key_task,
            active_node_key_rx,
            persistent_keepalive_interval,
            forward_routes_rx,
            enable_ipv6,
            last_self_node: None,
            datapath_activity,
            peer_activity,
            direct_bridge,
            // Our disco key is generated once per run and never rotates (unlike the node key), so
            // it is snapshotted here rather than re-read per advertisement. Go reads it per call
            // (`Conn.DiscoPublicKey()`) because its disco key *can* be regenerated on rebind.
            disco_advertisement: DiscoAdvertisementState {
                disco_key: env.keys.disco_keys.public.to_bytes(),
                ..Default::default()
            },
        })
    }
}

impl Message<PeerRouteUpdate> for DataplaneActor {
    type Reply = ();

    async fn handle(&mut self, msg: PeerRouteUpdate, _ctx: &mut Context<Self, Self::Reply>) {
        tracing::trace!("applying peer route update");

        self.dataplane
            .apply_peer_routes_with_fallback(
                msg.inner.overlay_out_routes.clone(),
                msg.inner.underlay_routes.clone(),
                msg.inner.fallback_underlay_routes.clone(),
            )
            .await;
    }
}

impl Message<SelfRouteUpdate> for DataplaneActor {
    type Reply = ();

    async fn handle(&mut self, msg: SelfRouteUpdate, _ctx: &mut Context<Self, Self::Reply>) {
        {
            let dp = &mut *self.dataplane.inner().await;
            dp.or_in.replace(msg.overlay_in_routes.as_ref().clone());
        }

        tracing::trace!("applied self route update");
    }
}

impl Message<PacketFilterState> for DataplaneActor {
    type Reply = ();

    async fn handle(&mut self, msg: PacketFilterState, _ctx: &mut Context<Self, Self::Reply>) {
        {
            let dp = &mut *self.dataplane.inner().await;
            dp.set_packet_filter(msg.0);
        }

        tracing::trace!("applied new packet filter and cleared flow cache");
    }
}

impl Message<SourceFilterState> for DataplaneActor {
    type Reply = ();

    async fn handle(&mut self, msg: SourceFilterState, _ctx: &mut Context<Self, Self::Reply>) {
        {
            let dp = &mut *self.dataplane.inner().await;
            dp.src_filter_in = msg.table;
            dp.peer_caps = msg.peer_caps;
        }

        tracing::trace!("applied new source filter and peer capabilities");
    }
}

/// This node's own tailnet addresses, in the order Go's `self.Addresses()` presents them and
/// narrowed to the single-IP prefixes `magicsock.selfIPMatchingFamily` accepts.
///
/// Control lists a node's IPv4 address first, so that is the order kept here. The unspecified
/// placeholder [`ts_control::TailnetAddress`] synthesizes for a family the tailnet does not assign
/// (`0.0.0.0/32` / `::/128`) is not an address and is skipped — advertising it as our source would
/// name an address no peer can answer.
fn advertisement_self_addrs(node: &ts_control::Node) -> Vec<IpAddr> {
    let v4 = node.tailnet_address.ipv4.addr();
    let v6 = node.tailnet_address.ipv6.addr();

    let mut addrs = Vec::with_capacity(2);
    if !v4.is_unspecified() {
        addrs.push(IpAddr::from(v4));
    }
    if !v6.is_unspecified() {
        addrs.push(IpAddr::from(v6));
    }
    addrs
}

/// Where to send `node` a TSMP disco-key advertisement, or `None` if it has no usable tailnet
/// address at all.
///
/// The destination is Go's `endpoint.nodeAddr`, "the node's first tailscale address" — IPv4 on a
/// dual-stack tailnet, falling back to IPv6 for a tailnet that assigns no IPv4. `wireguard_only`
/// carries Go's `endpoint.isWireguardOnly` through to the refusal in
/// [`DiscoAdvertisementState::advertisement_for`].
fn advertisement_target(node: &ts_control::Node) -> Option<AdvertisementTarget> {
    if node.expired || node.unsigned_peer_api_only {
        return None;
    }
    let v4 = node.tailnet_address.ipv4.addr();
    let v6 = node.tailnet_address.ipv6.addr();

    let node_addr = if !v4.is_unspecified() {
        IpAddr::from(v4)
    } else if !v6.is_unspecified() {
        IpAddr::from(v6)
    } else {
        return None;
    };

    Some(AdvertisementTarget {
        node_addr,
        wireguard_only: node.is_wireguard_only,
    })
}

/// Rebuild the per-peer advertisement destinations from a peer snapshot.
///
/// Rebuilt wholesale rather than patched from the upsert/deletion sets: the snapshot is the
/// authoritative peer set, so a peer that left the netmap stops being advertised to without any
/// separate bookkeeping.
fn advertisement_targets(
    peers: &crate::peer_tracker::PeerDb,
) -> HashMap<PeerId, AdvertisementTarget> {
    peers
        .peers()
        .iter()
        .filter(|(id, _)| peers.is_tunnel_peer_owner(**id))
        .filter_map(|(&id, node)| Some((id, advertisement_target(node)?)))
        .collect()
}

/// Ask [`DataplaneActor`] to rebuild its outbound source filter after `--advertise-routes` /
/// `--advertise-exit-node` changes.
#[derive(Clone)]
pub(crate) struct RefreshAdvertisedRoutes;

pub(crate) fn build_outbound_src_filter_for_family(
    node: &ts_control::Node,
    advertised_routes: &[ipnet::IpNet],
    enable_ipv6: bool,
) -> Option<Arc<ts_bart::Table<()>>> {
    use ts_bart::RoutingTable as _;

    if node.expired || node.unsigned_peer_api_only {
        return Some(Arc::new(ts_bart::Table::default()));
    }

    let has_approved_exit_v4 = node.advertises_exit_v4()
        && advertised_routes
            .iter()
            .any(|a| matches!(a, ipnet::IpNet::V4(v4) if v4.prefix_len() == 0));
    let has_approved_exit_v6 = node.advertises_exit_v6()
        && advertised_routes
            .iter()
            .any(|a| matches!(a, ipnet::IpNet::V6(v6) if v6.prefix_len() == 0));
    if has_approved_exit_v4 && has_approved_exit_v6 && enable_ipv6 {
        // When BOTH address families are approved as exit routes and IPv6 is enabled, answer peer
        // flows from the forwarder any-IP netstack using arbitrary remote source IPs in both
        // families.
        return None;
    }

    let mut src_out = ts_bart::Table::default();
    if has_approved_exit_v4 {
        // Gate only IPv4 open; IPv6 sources remain strictly restricted to allowed IPv6 prefixes.
        src_out.insert(ipnet::IpNet::V4(ipnet::Ipv4Net::default()), ());
    }
    if has_approved_exit_v6 {
        // Still allow outbound `::/0` when IPv6 exit is approved so `ForwarderActor`'s stateless
        // `reject_ipv6` TCP RST / ICMPv6 replies can egress even when `!enable_ipv6` (`[M-07]`).
        src_out.insert(ipnet::IpNet::V6(ipnet::Ipv6Net::default()), ());
    }
    for raw in &node.accepted_routes {
        let r = raw.trunc();
        if !enable_ipv6 && matches!(r, ipnet::IpNet::V6(_)) {
            continue;
        }
        let unspec = match r {
            ipnet::IpNet::V4(v4) => v4.addr().is_unspecified(),
            ipnet::IpNet::V6(v6) => v6.addr().is_unspecified(),
        };
        if unspec || ts_control::is_forbidden_non_exit_prefix(&r) {
            continue;
        }
        if node.is_self_address(&r)
            || (!crate::route_updater::is_forbidden_tun_route(&r)
                && crate::route_updater::is_locally_advertised_subnet(&r, advertised_routes))
        {
            src_out.insert(r, ());
        }
    }
    Some(Arc::new(src_out))
}

#[cfg(test)]
pub(crate) fn build_outbound_src_filter(
    node: &ts_control::Node,
    advertised_routes: &[ipnet::IpNet],
) -> Option<Arc<ts_bart::Table<()>>> {
    build_outbound_src_filter_for_family(node, advertised_routes, true)
}

impl Message<Arc<ts_control::StateUpdate>> for DataplaneActor {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: Arc<ts_control::StateUpdate>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        // Only a response that carried a self node says anything about our own addresses; a
        // keep-alive or a peers-only update leaves the previous snapshot in place.
        let Some(node) = msg.node.as_ref() else {
            return;
        };

        self.last_self_node = Some(Arc::new(node.clone()));
        let advertised = self.forward_routes_rx.borrow().clone();
        let src_filter_out =
            build_outbound_src_filter_for_family(node, &advertised, self.enable_ipv6);

        let self_addrs = advertisement_self_addrs(node);
        let mut local_flow_self_addrs = self_addrs.clone();
        // Exclude `100.100.100.100` so spoofed `ExitDnsDialer` replies for exit clients use
        // `FlowCache::transit_pool` instead of evicting host `ShieldsUp` entries (`[H-17]`).
        for vip in node.service_addresses() {
            if !vip.is_unspecified() && !local_flow_self_addrs.contains(&vip) {
                local_flow_self_addrs.push(vip);
            }
        }
        let mut dp = self.dataplane.inner().await;
        dp.src_filter_out = src_filter_out;
        dp.local_flow_self_addrs = local_flow_self_addrs;
        if self_addrs != self.disco_advertisement.self_addrs {
            self.disco_advertisement.self_addrs = self_addrs;
            dp.disco_advertisement = Some(Arc::new(self.disco_advertisement.clone()));
            tracing::trace!("applied self addresses for TSMP disco-key advertisement");
        }
    }
}

impl Message<RefreshAdvertisedRoutes> for DataplaneActor {
    type Reply = ();

    async fn handle(
        &mut self,
        _msg: RefreshAdvertisedRoutes,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        let Some(node) = self.last_self_node.clone() else {
            return;
        };
        let advertised = self.forward_routes_rx.borrow().clone();
        let src_filter_out =
            build_outbound_src_filter_for_family(&node, &advertised, self.enable_ipv6);
        let mut dp = self.dataplane.inner().await;
        dp.src_filter_out = src_filter_out;
    }
}

impl Message<Arc<PeerState>> for DataplaneActor {
    type Reply = ();

    async fn handle(&mut self, msg: Arc<PeerState>, _ctx: &mut Context<Self, Self::Reply>) {
        if msg.liveness_only && msg.upserts.is_empty() && msg.deletions.is_empty() {
            return;
        }
        self.disco_advertisement.peers = advertisement_targets(&msg.peers);

        {
            let mut dp = self.dataplane.inner().await;
            dp.disco_advertisement = Some(Arc::new(self.disco_advertisement.clone()));
            let wg = &mut dp.wireguard;

            let self_pub_bytes = self.active_node_key_rx.borrow().public.to_bytes();
            let self_cid = ts_keys::x25519_cofactor_id(&self_pub_bytes);
            let mut vacated_cofactors: std::collections::HashSet<[u8; 32]> =
                std::collections::HashSet::new();
            for delete in &msg.deletions {
                let ts_id = ts_tunnel::PeerId(delete.0);
                if let Some(old_key) = wg.peer_key(ts_id)
                    && let Some(cid) = msg
                        .peers
                        .cached_node_key_cofactor(&old_key)
                        .or_else(|| ts_keys::x25519_cofactor_id(&old_key.to_bytes()))
                {
                    vacated_cofactors.insert(cid);
                }
                wg.remove_peer(ts_id);
            }

            let local_tn = msg.peers.local_tailnet();
            let mut sorted_upserts: Vec<PeerId> = msg.upserts.iter().copied().collect();
            sorted_upserts.sort_by_key(|p| {
                let is_foreign = !msg
                    .peers
                    .get(p)
                    .is_some_and(|(_, n)| n.in_local_tailnet(local_tn));
                (is_foreign, p.0)
            });

            // Pass 1: remove expired, unsigned, invalid, non-owner, or key-changed peers before
            // installing any live peers so swapped node keys never collide transiently.
            for &upsert in &sorted_upserts {
                let ts_id = ts_tunnel::PeerId(upsert.0);
                let Some((_, node)) = msg.peers.get(&upsert) else {
                    if let Some(old_key) = wg.peer_key(ts_id)
                        && let Some(cid) = msg
                            .peers
                            .cached_node_key_cofactor(&old_key)
                            .or_else(|| ts_keys::x25519_cofactor_id(&old_key.to_bytes()))
                    {
                        vacated_cofactors.insert(cid);
                    }
                    wg.remove_peer(ts_id);
                    continue;
                };
                let peer_cid = msg.peers.cached_node_key_cofactor(&node.node_key);
                let shares_self = node.node_key.to_bytes() == self_pub_bytes
                    || (peer_cid.is_some() && peer_cid == self_cid);
                let invalid = !msg.peers.is_tunnel_peer_owner(upsert)
                    || node.expired
                    || node.unsigned_peer_api_only
                    || peer_cid.is_none()
                    || shares_self;
                if invalid || wg.peer_key(ts_id).is_some_and(|k| k != node.node_key) {
                    if let Some(old_key) = wg.peer_key(ts_id)
                        && let Some(cid) = msg
                            .peers
                            .cached_node_key_cofactor(&old_key)
                            .or_else(|| ts_keys::x25519_cofactor_id(&old_key.to_bytes()))
                    {
                        vacated_cofactors.insert(cid);
                    }
                    wg.remove_peer(ts_id);
                }
            }

            // If removing a displaced or deleted peer vacated its X25519 cofactor slot, re-upsert
            // the surviving authoritative owner even when it wasn't listed in `msg.upserts`.
            let mut added_survivor = false;
            for cid in vacated_cofactors {
                if let Some(survivor) = msg.peers.cofactor_owner(&cid)
                    && msg.peers.is_tunnel_peer_owner(survivor)
                    && !sorted_upserts.contains(&survivor)
                {
                    sorted_upserts.push(survivor);
                    added_survivor = true;
                }
            }
            if added_survivor {
                sorted_upserts.sort_by_key(|p| {
                    let is_foreign = !msg
                        .peers
                        .get(p)
                        .is_some_and(|(_, n)| n.in_local_tailnet(local_tn));
                    (is_foreign, p.0)
                });
            }

            // Pass 2: clear any stale owner holding `node.node_key` under a different `PeerId`,
            // then install the live peer deterministically by ascending `PeerId`.
            for &upsert in &sorted_upserts {
                let Some((_, node)) = msg.peers.get(&upsert) else {
                    tracing::error!(
                        ?upsert,
                        "dataplane: upsert id missing from peer snapshot; skipping"
                    );
                    continue;
                };
                if !msg.peers.is_tunnel_peer_owner(upsert) {
                    continue;
                }
                let Some(cid) = msg.peers.cached_node_key_cofactor(&node.node_key) else {
                    wg.remove_peer(ts_tunnel::PeerId(upsert.0));
                    continue;
                };
                if node.node_key.to_bytes() == self_pub_bytes || Some(cid) == self_cid {
                    wg.remove_peer(ts_tunnel::PeerId(upsert.0));
                    continue;
                }
                if let Some(cof_owner) = wg.peer_id_by_cofactor(&cid)
                    && cof_owner != ts_tunnel::PeerId(upsert.0)
                {
                    let owner_pid = PeerId(cof_owner.0);
                    let evict_existing = match msg.peers.get(&owner_pid) {
                        None => true,
                        Some((_, onode)) => {
                            onode.expired
                                || onode.unsigned_peer_api_only
                                || !msg.peers.is_tunnel_peer_owner(owner_pid)
                                || (node.in_local_tailnet(local_tn)
                                    && !onode.in_local_tailnet(local_tn))
                        }
                    };
                    if evict_existing {
                        wg.remove_peer(cof_owner);
                    } else {
                        wg.remove_peer(ts_tunnel::PeerId(upsert.0));
                        continue;
                    }
                }

                apply_tunnel_peer_verified(
                    wg,
                    ts_tunnel::PeerId(upsert.0),
                    node.node_key,
                    self.persistent_keepalive_interval,
                );
            }
        }

        tracing::trace!("applied new peer state");
    }
}

/// Keep expired peers in the control snapshot for status, but remove all tunnel authority.
#[cfg(test)]
fn apply_tunnel_peer(
    wg: &mut ts_tunnel::Endpoint,
    id: PeerId,
    node: &ts_control::Node,
    persistent_keepalive_interval: Option<std::time::Duration>,
) {
    let id = ts_tunnel::PeerId(id.0);
    let key_bytes = node.node_key.to_bytes();
    if node.expired
        || node.unsigned_peer_api_only
        || !ts_keys::is_canonical_x25519_public(&key_bytes)
        || !ts_keys::is_contributory_x25519_public(&key_bytes)
    {
        wg.remove_peer(id);
        return;
    }
    apply_tunnel_peer_verified(wg, id, node.node_key, persistent_keepalive_interval);
}

fn apply_tunnel_peer_verified(
    wg: &mut ts_tunnel::Endpoint,
    id: ts_tunnel::PeerId,
    node_key: ts_keys::NodePublicKey,
    persistent_keepalive_interval: Option<std::time::Duration>,
) {
    if let Some(owner) = wg.peer_id(node_key)
        && owner != id
    {
        wg.remove_peer(owner);
    }
    wg.upsert_peer(
        id,
        ts_tunnel::PeerConfig {
            key: node_key,
            psk: [0u8; 32].into(),
            // Keep the peer's path warm; None is the embedder's opt-out.
            persistent_keepalive_interval,
        },
    );
}

#[cfg(test)]
mod tests;
