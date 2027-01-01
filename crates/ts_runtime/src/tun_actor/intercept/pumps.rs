use super::*;

/// Global ceiling on concurrent in-flight MagicDNS forward tasks across all TUN queues.
pub(in super::super) const MAX_INFLIGHT_FORWARDS: usize = 256;

/// Divide [`ts_dataplane::async_tokio::DATAPLANE_CHANNEL_CAP`] (`512`) across `n_queues` for
/// full-budget multi-queue uplink lanes (and downlink lanes when inline RX is disabled via
/// `KEEL_DISABLE_MULTIQUEUE_INLINE_RX=1`).
#[inline]
pub(in super::super) const fn per_queue_lane_cap(n_queues: usize) -> usize {
    let q = if n_queues == 0 { 1 } else { n_queues };
    let div = ts_dataplane::async_tokio::DATAPLANE_CHANNEL_CAP / q;
    if div < 16 { 16 } else { div }
}

/// Divide `DATAPLANE_CHANNEL_CAP - 64` (`448`) across `n_queues` for inline multi-queue direct RX
/// lanes so combined `priority + direct` downlink capacity across all `N` queues never exceeds
/// `512` batches (`<= 512` for all `1..=MAX_TUN_QUEUES`).
#[inline]
pub(in super::super) const fn per_queue_direct_down_lane_cap(n_queues: usize) -> usize {
    let q = if n_queues == 0 { 1 } else { n_queues };
    let budget = ts_dataplane::async_tokio::DATAPLANE_CHANNEL_CAP - 64;
    let div = budget / q;
    if div < 16 { 16 } else { div }
}

/// Reserved per-queue downlink channel capacity exclusively for [`down_dispatcher`] (authenticated
/// DERP and fallback frames), isolating DERP flows from direct-UDP batch-slot exhaustion (`<= 64`
/// aggregate batches across `1..=8` queues).
#[inline]
pub(in super::super) const fn per_queue_priority_lane_cap(n_queues: usize) -> usize {
    let q = if n_queues == 0 { 1 } else { n_queues };
    let div = 64 / q;
    if div < 8 { 8 } else { div }
}

/// Divide [`MAX_INFLIGHT_FORWARDS`] across `n_queues` so multi-queue TUN uplink pumps never
/// multiply total concurrent DNS forward tasks by `N`.
#[inline]
pub(in super::super) const fn per_queue_max_forwards(n_queues: usize) -> usize {
    let q = if n_queues == 0 { 1 } else { n_queues };
    let div = MAX_INFLIGHT_FORWARDS / q;
    if div < 16 { 16 } else { div }
}

/// Encrypted `(PeerId, Vec<PacketMut>)` batch handed from stage-2 [`tx_lane_worker`] to stage-3
/// [`udp_tx_worker`] so WireGuard AEAD encryption pipelines concurrently with kernel `sendmmsg`.
pub(in super::super) type EncryptedPeerBatch = (ts_transport::PeerId, Vec<ts_packet::PacketMut>);

/// Per-queue bounded encrypted batch channel depth (`<= 64` aggregate batches across `1..=8` queues).
#[inline]
pub(in super::super) const fn per_queue_udp_tx_cap(n_queues: usize) -> usize {
    let q = if n_queues == 0 { 1 } else { n_queues };
    let div = 64 / q;
    if div < 8 { 8 } else { div }
}

/// Non-blocking handoff onto a bounded plaintext lane channel: tail-drops and zeroizes on `Full`
/// (returning `true` so the producer stays live without growing RSS), and zeroizes + returns
/// `false` when the consumer has closed.
#[inline]
pub(in super::super) fn try_send_plaintext_lane(
    tx: &tokio::sync::mpsc::Sender<crate::dataplane::PlaintextBatch>,
    batch: Vec<ts_packet::PacketMut>,
) -> bool {
    match tx.try_send(crate::dataplane::PlaintextBatch::new(batch)) {
        Ok(()) => true,
        Err(tokio::sync::mpsc::error::TrySendError::Full(dropped)) => {
            drop(dropped);
            true
        }
        Err(tokio::sync::mpsc::error::TrySendError::Closed(dropped)) => {
            drop(dropped);
            false
        }
    }
}

/// Close, drain, and zeroize any queued plaintext batches remaining in a shutting-down lane receiver.
pub(in super::super) fn drain_and_zeroize_lane_rx(
    rx: &mut tokio::sync::mpsc::Receiver<crate::dataplane::PlaintextBatch>,
) {
    rx.close();
    while let Ok(rem) = rx.try_recv() {
        drop(rem);
    }
}

/// RAII guard for multi-queue plaintext uplink lane workers (`tx_lane_worker`):
/// guarantees that any in-hand `active` batch, overflow `pending` batch, and unread `lane_rx`
/// channel batches are drained and zeroized before returning to `ts_packet::pool` even when the
/// worker task is aborted (`JoinSet::abort_all`) or panics across an `.await` point.
pub(in super::super) struct LaneWorkerGuard {
    active: Option<Vec<ts_packet::PacketMut>>,
    pending: Option<Vec<ts_packet::PacketMut>>,
    lane_rx: tokio::sync::mpsc::Receiver<crate::dataplane::PlaintextBatch>,
}

impl LaneWorkerGuard {
    pub(in super::super) fn new(
        lane_rx: tokio::sync::mpsc::Receiver<crate::dataplane::PlaintextBatch>,
    ) -> Self {
        Self {
            active: None,
            pending: None,
            lane_rx,
        }
    }

    #[inline]
    pub(in super::super) fn set_pending(&mut self, batch: Vec<ts_packet::PacketMut>) {
        if let Some(prev) = self.pending.replace(batch) {
            ts_packet::pool::zeroize_and_recycle_packet_vec(prev);
        }
    }

    #[inline]
    fn take_pending(&mut self) -> Option<Vec<ts_packet::PacketMut>> {
        self.pending.take()
    }

    #[inline]
    fn set_active(&mut self, batch: Vec<ts_packet::PacketMut>) {
        if let Some(prev) = self.active.replace(batch) {
            ts_packet::pool::zeroize_and_recycle_packet_vec(prev);
        }
    }

    #[inline]
    fn take_active(&mut self) -> Option<Vec<ts_packet::PacketMut>> {
        self.active.take()
    }

    #[inline]
    fn rx_mut(&mut self) -> &mut tokio::sync::mpsc::Receiver<crate::dataplane::PlaintextBatch> {
        &mut self.lane_rx
    }
}

impl Drop for LaneWorkerGuard {
    fn drop(&mut self) {
        if let Some(active) = self.active.take() {
            ts_packet::pool::zeroize_and_recycle_packet_vec(active);
        }
        if let Some(pending) = self.pending.take() {
            ts_packet::pool::zeroize_and_recycle_packet_vec(pending);
        }
        drain_and_zeroize_lane_rx(&mut self.lane_rx);
    }
}

/// Fair two-lane RAII guard for [`down_queue_worker`]: alternates `1:1` between `priority_rx`
/// (authenticated DERP / fallback frames from [`down_dispatcher`]) and `direct_rx` (inline
/// multi-queue direct/PeerRelay UDP workers), preventing uncoalesced direct-UDP bursts from
/// exhausting DERP batch slots or starving DERP service, while closing, draining, and zeroizing
/// all in-hand and queued plaintext batches on `Drop`.
pub(in super::super) struct DownQueueWorkerGuard {
    active: Option<Vec<ts_packet::PacketMut>>,
    pending_priority: Option<Vec<ts_packet::PacketMut>>,
    pending_direct: Option<Vec<ts_packet::PacketMut>>,
    priority_rx: tokio::sync::mpsc::Receiver<crate::dataplane::PlaintextBatch>,
    direct_rx: Option<tokio::sync::mpsc::Receiver<crate::dataplane::PlaintextBatch>>,
    priority_closed: bool,
    direct_closed: bool,
    prefer_priority: bool,
}

impl DownQueueWorkerGuard {
    pub(in super::super) fn new(
        priority_rx: tokio::sync::mpsc::Receiver<crate::dataplane::PlaintextBatch>,
        direct_rx: Option<tokio::sync::mpsc::Receiver<crate::dataplane::PlaintextBatch>>,
    ) -> Self {
        let direct_closed = direct_rx.is_none();
        Self {
            active: None,
            pending_priority: None,
            pending_direct: None,
            priority_rx,
            direct_rx,
            priority_closed: false,
            direct_closed,
            prefer_priority: true,
        }
    }

    #[inline]
    fn set_active(&mut self, batch: Vec<ts_packet::PacketMut>) {
        if let Some(prev) = self.active.replace(batch) {
            ts_packet::pool::zeroize_and_recycle_packet_vec(prev);
        }
    }

    #[inline]
    fn take_active(&mut self) -> Option<Vec<ts_packet::PacketMut>> {
        self.active.take()
    }

    #[inline]
    fn try_pop_priority(&mut self) -> Option<Vec<ts_packet::PacketMut>> {
        if let Some(p) = self.pending_priority.take() {
            self.prefer_priority = false;
            return Some(p);
        }
        if self.priority_closed {
            return None;
        }
        match self.priority_rx.try_recv() {
            Ok(b) => {
                self.prefer_priority = false;
                Some(b.into_vec())
            }
            Err(tokio::sync::mpsc::error::TryRecvError::Empty) => None,
            Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => {
                self.priority_closed = true;
                None
            }
        }
    }

    #[inline]
    fn try_pop_direct(&mut self) -> Option<Vec<ts_packet::PacketMut>> {
        if let Some(p) = self.pending_direct.take() {
            self.prefer_priority = true;
            return Some(p);
        }
        if self.direct_closed {
            return None;
        }
        let Some(ref mut direct_rx) = self.direct_rx else {
            self.direct_closed = true;
            return None;
        };
        match direct_rx.try_recv() {
            Ok(b) => {
                self.prefer_priority = true;
                Some(b.into_vec())
            }
            Err(tokio::sync::mpsc::error::TryRecvError::Empty) => None,
            Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => {
                self.direct_closed = true;
                None
            }
        }
    }

    /// Non-blocking fair poll returning `Ok(Some((from_priority, batch)))`, `Ok(None)` when both
    /// lanes are currently empty, or `Err(())` once both lanes have disconnected.
    pub(in super::super) fn try_take_next(
        &mut self,
    ) -> Result<Option<(bool, Vec<ts_packet::PacketMut>)>, ()> {
        let picked = if self.prefer_priority {
            self.try_pop_priority()
                .map(|b| (true, b))
                .or_else(|| self.try_pop_direct().map(|b| (false, b)))
        } else {
            self.try_pop_direct()
                .map(|b| (false, b))
                .or_else(|| self.try_pop_priority().map(|b| (true, b)))
        };
        if picked.is_none() && self.priority_closed && self.direct_closed {
            Err(())
        } else {
            Ok(picked)
        }
    }

    pub(in super::super) fn coalesce_same_source(
        &mut self,
        from_priority: bool,
        bufs: &mut Vec<ts_packet::PacketMut>,
        max_pkts: usize,
    ) {
        let (rx, pending, closed) = if from_priority {
            (
                &mut self.priority_rx,
                &mut self.pending_priority,
                &mut self.priority_closed,
            )
        } else {
            let Some(ref mut direct_rx) = self.direct_rx else {
                self.direct_closed = true;
                return;
            };
            (direct_rx, &mut self.pending_direct, &mut self.direct_closed)
        };
        while bufs.len() < max_pkts && !*closed {
            match rx.try_recv() {
                Ok(more) => {
                    let mut more = more.into_vec();
                    let room = max_pkts - bufs.len();
                    if more.len() <= room {
                        bufs.append(&mut more);
                        ts_packet::pool::recycle_packet_vec(more);
                    } else {
                        bufs.extend(more.drain(..room));
                        if let Some(prev) = pending.replace(more) {
                            ts_packet::pool::zeroize_and_recycle_packet_vec(prev);
                        }
                        break;
                    }
                }
                Err(tokio::sync::mpsc::error::TryRecvError::Empty) => break,
                Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => {
                    *closed = true;
                    break;
                }
            }
        }
    }

    async fn recv_next(
        &mut self,
        shutdown: &mut watch::Receiver<bool>,
    ) -> Option<(bool, Vec<ts_packet::PacketMut>)> {
        loop {
            if self.priority_closed && self.direct_closed {
                return None;
            }
            tokio::select! {
                biased;
                _ = shutdown.changed() => return None,
                res = self.priority_rx.recv(), if !self.priority_closed => match res {
                    Some(b) => {
                        self.prefer_priority = false;
                        return Some((true, b.into_vec()));
                    }
                    None => self.priority_closed = true,
                },
                res = async {
                    match self.direct_rx.as_mut() {
                        Some(rx) => rx.recv().await,
                        None => None,
                    }
                }, if !self.direct_closed => match res {
                    Some(b) => {
                        self.prefer_priority = true;
                        return Some((false, b.into_vec()));
                    }
                    None => self.direct_closed = true,
                },
            }
        }
    }
}

impl Drop for DownQueueWorkerGuard {
    fn drop(&mut self) {
        if let Some(active) = self.active.take() {
            ts_packet::pool::zeroize_and_recycle_packet_vec(active);
        }
        if let Some(p) = self.pending_priority.take() {
            ts_packet::pool::zeroize_and_recycle_packet_vec(p);
        }
        if let Some(d) = self.pending_direct.take() {
            ts_packet::pool::zeroize_and_recycle_packet_vec(d);
        }
        drain_and_zeroize_lane_rx(&mut self.priority_rx);
        if let Some(ref mut direct_rx) = self.direct_rx {
            drain_and_zeroize_lane_rx(direct_rx);
        }
    }
}

/// Iterator adapter that zeroizes and recycles every unyielded [`ts_packet::PacketMut`] on `Drop`,
/// ensuring decrypted plaintext passed into an `async fn` (such as `dev_down.send_queue(...)`) is
/// wiped even if the returned future is dropped by a `biased` `tokio::select!` before its first poll.
pub(crate) struct ZeroizingIter<I: Iterator<Item = ts_packet::PacketMut>>(I);

impl<I: Iterator<Item = ts_packet::PacketMut>> ZeroizingIter<I> {
    #[inline]
    pub(crate) fn new(iter: I) -> Self {
        Self(iter)
    }
}

impl<I: Iterator<Item = ts_packet::PacketMut>> Iterator for ZeroizingIter<I> {
    type Item = ts_packet::PacketMut;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next()
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
}

impl<I: Iterator<Item = ts_packet::PacketMut>> Drop for ZeroizingIter<I> {
    fn drop(&mut self) {
        for pkt in self.0.by_ref() {
            ts_packet::pool::zeroize_and_recycle_packet(pkt);
        }
    }
}

/// RAII wrapper around a plaintext `Vec<PacketMut>` ensuring every remaining packet is zeroized
/// and returned to `ts_packet::pool` on early return, task cancellation, or panic.
struct PlaintextVecGuard(Vec<ts_packet::PacketMut>);

impl PlaintextVecGuard {
    #[inline]
    fn new(vec: Vec<ts_packet::PacketMut>) -> Self {
        Self(vec)
    }

    #[inline]
    fn replace(&mut self, next: Vec<ts_packet::PacketMut>) -> Vec<ts_packet::PacketMut> {
        core::mem::replace(&mut self.0, next)
    }
}

impl Drop for PlaintextVecGuard {
    fn drop(&mut self) {
        let vec = core::mem::take(&mut self.0);
        if !vec.is_empty() || vec.capacity() > 0 {
            ts_packet::pool::zeroize_and_recycle_packet_vec(vec);
        }
    }
}

/// RAII wrapper for [`down_dispatcher`]'s and single-queue `down`'s inbound plaintext channel,
/// active batch, and split overflow `pending` batch so task cancellation (`JoinSet::abort_all`) or
/// early shutdown always closes, drains, and zeroizes remaining decrypted plaintext batches.
pub(in super::super) struct DownDispatcherGuard {
    pub(in super::super) active: Option<Vec<ts_packet::PacketMut>>,
    pub(in super::super) pending: Option<Vec<ts_packet::PacketMut>>,
    pub(in super::super) down: OverlayFromDataplane,
}

impl DownDispatcherGuard {
    pub(in super::super) fn new(down: OverlayFromDataplane) -> Self {
        Self {
            active: None,
            pending: None,
            down,
        }
    }

    #[inline]
    pub(in super::super) fn set_pending(&mut self, batch: Vec<ts_packet::PacketMut>) {
        if let Some(prev) = self.pending.replace(batch) {
            ts_packet::pool::zeroize_and_recycle_packet_vec(prev);
        }
    }
}

impl Drop for DownDispatcherGuard {
    fn drop(&mut self) {
        if let Some(active) = self.active.take() {
            ts_packet::pool::zeroize_and_recycle_packet_vec(active);
        }
        if let Some(pending) = self.pending.take() {
            ts_packet::pool::zeroize_and_recycle_packet_vec(pending);
        }
        self.down.close();
        while let Ok(rem) = self.down.try_recv() {
            drop(rem);
        }
    }
}

#[inline]
fn bridge_dataplane_halted(
    bridge: Option<&Arc<crate::dataplane::DirectDatapathBridge>>,
    cached_dp: &mut Option<std::sync::Weak<ts_dataplane::async_tokio::DataPlane>>,
) -> bool {
    let Some(bridge) = bridge else {
        return false;
    };
    let mut dp = cached_dp.as_ref().and_then(std::sync::Weak::upgrade);
    if dp.is_none() {
        *cached_dp = bridge.dataplane_weak();
        dp = cached_dp.as_ref().and_then(std::sync::Weak::upgrade);
    }
    dp.is_some_and(|dp| dp.is_halted())
}

/// Run the SLOW [`Decision::Forward`] overlay round-trip and write the synthesized DNS reply back
/// into the TUN. Spawned onto the pump's `JoinSet` so it never blocks the uplink (see
/// [`plan_intercept`] / the UP pump). Mirrors the spawned forward in the netstack serve loop
/// (`magic_dns.rs:614-627`): forward over the overlay (anti-leak: never a host socket), falling back
/// to the pre-built `servfail` on failure (a soft failure for an off-tailnet name we couldn't
/// forward), then write the reply packet into the TUN.
/// The upstreams are carried in `plan` (from `decide`/`recursive_plan`, already v4-only filtered);
/// this fn never constructs an upstream `SocketAddr`, so the IPv4-only egress invariant is inherited.
/// The TUN uplink pump: the highest-traffic datapath, run as a task spawned onto the actor's
/// [`JoinSet`] when the device is built (see the StateUpdate handler). It moves application
/// packets `device -> {in-datapath MagicDNS responder | dataplane}`:
///
/// - For every received packet it runs the PURE [`plan_intercept`] against the latest MagicDNS
///   [`DnsView`] (read fresh per packet; the borrow guard is never held across an `await`):
///   - [`Intercept::NotIntercepted`] — forward the original packet to the overlay (`up`) unchanged.
///   - [`Intercept::Absorbed`] — a quad-100 packet that is not a DNS query: consumed by the service
///     IP whatever its port or protocol, never forwarded; a TCP segment gets a RST written back.
///   - [`Intercept::DnsStream`] — a quad-100 TCP/53 segment: injected into the service netstack
///     (`dns_tcp_tx`), which terminates the connection and answers it over DNS-over-TCP.
///   - [`Intercept::Dropped`] — a malformed quad-100 query: consumed, never forwarded.
///   - [`Intercept::Reply`] — an authoritative reply written straight back into the TUN INLINE
///     (the fast path — no overlay round-trip, no host socket; anti-leak).
///   - [`Intercept::Forward`] — the SLOW recursive / split-DNS overlay round-trip is SPAWNED onto
///     a local `JoinSet` ([`run_forward`]) so one slow upstream never head-of-line-blocks the
///     ENTIRE TUN uplink (all application traffic, not just DNS).
///
/// BACKPRESSURE: in-flight forwards are capped at `MAX_INFLIGHT_FORWARDS` to avoid trading
/// HOL-blocking for unbounded task growth under a DNS flood; at the cap one completed forward is
/// reaped synchronously (`join_next`) before spawning the next. This back-pressures *new DNS
/// forwards only* — the non-DNS uplink and the inline fast paths are never blocked. Returns when
/// the overlay send half (`up`) is closed (the dataplane went away).
struct CachedDirectUnderlay {
    id: ts_transport::UnderlayTransportId,
    sock: std::sync::Weak<ts_magicsock::MagicSock>,
    lookup: crate::direct::CachedPeerToDisco,
}

#[derive(Default)]
struct InlineTxState {
    dp_weak: Option<std::sync::Weak<ts_dataplane::async_tokio::DataPlane>>,
    scratch: ts_dataplane::async_tokio::TxInlineScratch,
    snap_cache: ts_dataplane::async_tokio::SnapCache,
    underlay_gen: u64,
    underlay: Option<CachedDirectUnderlay>,
}

async fn send_one_direct_peer_on_queue(
    sock: &ts_magicsock::MagicSock,
    queue_hint: Option<usize>,
    underlay: &mut CachedDirectUnderlay,
    shutdown: &mut watch::Receiver<bool>,
    peer_id: ts_transport::PeerId,
    pkts: Vec<ts_packet::PacketMut>,
) {
    if !*shutdown.borrow() {
        if let Some(disco_key) = underlay.lookup.resolve(peer_id) {
            let send_fut = async {
                match queue_hint {
                    Some(q) => {
                        sock.send_wireguard_batch_on_queue(q, &disco_key, &pkts)
                            .await
                    }
                    None => sock.send_wireguard_batch(&disco_key, &pkts).await,
                }
            };
            tokio::select! {
                biased;
                res = send_fut => {
                    if let Err(e) = res {
                        tracing::trace!(error = %e, "sending direct packet inline");
                    }
                }
                _ = shutdown.changed() => {}
            }
        } else {
            tracing::trace!(%peer_id, "dropping direct packet for peer without disco key");
        }
    }
    ts_packet::pool::recycle_packet_vec(pkts);
}

#[inline]
pub(crate) fn arm_idle_trim(
    idle_trim_armed: &std::sync::atomic::AtomicBool,
    idle_trim_notify: &tokio::sync::Notify,
) {
    use std::sync::atomic::Ordering;
    if !idle_trim_armed.load(Ordering::SeqCst) && !idle_trim_armed.swap(true, Ordering::SeqCst) {
        idle_trim_notify.notify_one();
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_inline_outbound_batch(
    batch: Vec<ts_packet::PacketMut>,
    queue_hint: Option<usize>,
    udp_tx: Option<&tokio::sync::mpsc::Sender<EncryptedPeerBatch>>,
    force_inline: bool,
    up: &OverlayToDataplane,
    inline_tx: &mut InlineTxState,
    shutdown: &mut watch::Receiver<bool>,
    idle_trim_armed: &std::sync::atomic::AtomicBool,
    idle_trim_notify: &tokio::sync::Notify,
) -> bool {
    let send_via_channel = |batch: Vec<ts_packet::PacketMut>| match up.send(batch) {
        Ok(()) => {
            arm_idle_trim(idle_trim_armed, idle_trim_notify);
            true
        }
        Err(tokio::sync::mpsc::error::SendError(dropped)) => {
            ts_packet::pool::zeroize_and_recycle_packet_vec(dropped);
            false
        }
    };

    let Some(bridge) = up
        .direct_bridge()
        .filter(|b| force_inline || b.is_inline_enabled())
    else {
        return send_via_channel(batch);
    };
    if up.is_closed() {
        ts_packet::pool::zeroize_and_recycle_packet_vec(batch);
        return false;
    }
    let mut dp = inline_tx
        .dp_weak
        .as_ref()
        .and_then(std::sync::Weak::upgrade);
    if dp.is_none() {
        inline_tx.dp_weak = bridge.dataplane_weak();
        dp = inline_tx
            .dp_weak
            .as_ref()
            .and_then(std::sync::Weak::upgrade);
    }
    let Some(dp) = dp else {
        return send_via_channel(batch);
    };

    let cur_ur_gen = bridge.underlay_gen();
    if inline_tx.underlay_gen != cur_ur_gen {
        inline_tx.underlay_gen = cur_ur_gen;
        inline_tx.underlay = bridge.weak_underlay().map(|entry| CachedDirectUnderlay {
            id: entry.id,
            sock: entry.sock,
            lookup: crate::direct::CachedPeerToDisco::new(entry.peer_db, entry.peer_db_gen),
        });
    }

    // Check liveness without holding a strong `Arc<MagicSock>` across `process_outbound_inline`.
    let direct_tid = inline_tx
        .underlay
        .as_ref()
        .filter(|u| u.sock.strong_count() > 0)
        .map(|u| u.id);

    up.note_activity();
    let Ok(direct_out) = dp
        .process_outbound_inline(
            &mut inline_tx.scratch,
            &mut inline_tx.snap_cache,
            batch,
            direct_tid,
        )
        .await
    else {
        return false;
    };

    if let Some(udp_tx) = udp_tx {
        async fn enqueue_encrypted(
            udp_tx: &tokio::sync::mpsc::Sender<EncryptedPeerBatch>,
            shutdown: &mut watch::Receiver<bool>,
            item: EncryptedPeerBatch,
        ) -> bool {
            match udp_tx.try_send(item) {
                Ok(()) => true,
                Err(tokio::sync::mpsc::error::TrySendError::Full(item)) => {
                    tokio::select! {
                        biased;
                        _ = shutdown.changed() => {
                            ts_packet::pool::recycle_packet_vec(item.1);
                            false
                        }
                        res = udp_tx.reserve() => match res {
                            Ok(permit) => {
                                permit.send(item);
                                true
                            }
                            Err(_) => {
                                ts_packet::pool::recycle_packet_vec(item.1);
                                false
                            }
                        },
                    }
                }
                Err(tokio::sync::mpsc::error::TrySendError::Closed(dropped)) => {
                    ts_packet::pool::recycle_packet_vec(dropped.1);
                    false
                }
            }
        }

        match direct_out {
            ts_dataplane::async_tokio::DirectPeerBatches::Empty => {}
            ts_dataplane::async_tokio::DirectPeerBatches::Single(peer_id, pkts) => {
                if dp.is_halted() || *shutdown.borrow() {
                    ts_packet::pool::recycle_packet_vec(pkts);
                    return false;
                }
                if !enqueue_encrypted(udp_tx, shutdown, (peer_id, pkts)).await {
                    return false;
                }
            }
            ts_dataplane::async_tokio::DirectPeerBatches::Many(mut peer_batches) => {
                if dp.is_halted() || *shutdown.borrow() {
                    for (_, pkts) in peer_batches.drain(..) {
                        ts_packet::pool::recycle_packet_vec(pkts);
                    }
                    inline_tx.scratch.reclaim_direct_peers(peer_batches);
                    return false;
                }
                let mut failed = false;
                {
                    let mut iter = peer_batches.drain(..);
                    while let Some((peer_id, pkts)) = iter.next() {
                        if dp.is_halted() || *shutdown.borrow() {
                            ts_packet::pool::recycle_packet_vec(pkts);
                            for (_, rem) in iter {
                                ts_packet::pool::recycle_packet_vec(rem);
                            }
                            failed = true;
                            break;
                        }
                        if !enqueue_encrypted(udp_tx, shutdown, (peer_id, pkts)).await {
                            for (_, rem) in iter {
                                ts_packet::pool::recycle_packet_vec(rem);
                            }
                            failed = true;
                            break;
                        }
                    }
                }
                inline_tx.scratch.reclaim_direct_peers(peer_batches);
                if failed {
                    return false;
                }
            }
        }
        arm_idle_trim(idle_trim_armed, idle_trim_notify);
        return true;
    }

    match direct_out {
        ts_dataplane::async_tokio::DirectPeerBatches::Empty => {}
        ts_dataplane::async_tokio::DirectPeerBatches::Single(peer_id, pkts) => {
            if dp.is_halted() {
                ts_packet::pool::recycle_packet_vec(pkts);
                return false;
            }
            if let Some(u) = inline_tx.underlay.as_mut()
                && let Some(sock) = u.sock.upgrade()
            {
                send_one_direct_peer_on_queue(&sock, queue_hint, u, shutdown, peer_id, pkts).await;
            } else {
                ts_packet::pool::recycle_packet_vec(pkts);
            }
        }
        ts_dataplane::async_tokio::DirectPeerBatches::Many(mut peer_batches) => {
            if dp.is_halted() {
                for (_, pkts) in peer_batches.drain(..) {
                    ts_packet::pool::recycle_packet_vec(pkts);
                }
                inline_tx.scratch.reclaim_direct_peers(peer_batches);
                return false;
            }
            let mut halted_mid_send = false;
            if let Some(u) = inline_tx.underlay.as_mut()
                && let Some(sock) = u.sock.upgrade()
            {
                let mut iter = peer_batches.drain(..);
                while let Some((peer_id, pkts)) = iter.next() {
                    if dp.is_halted() {
                        ts_packet::pool::recycle_packet_vec(pkts);
                        for (_, rem) in iter {
                            ts_packet::pool::recycle_packet_vec(rem);
                        }
                        halted_mid_send = true;
                        break;
                    }
                    send_one_direct_peer_on_queue(&sock, queue_hint, u, shutdown, peer_id, pkts)
                        .await;
                }
            } else {
                for (_, pkts) in peer_batches.drain(..) {
                    ts_packet::pool::recycle_packet_vec(pkts);
                }
            }
            inline_tx.scratch.reclaim_direct_peers(peer_batches);
            if halted_mid_send {
                return false;
            }
        }
    }
    arm_idle_trim(idle_trim_armed, idle_trim_notify);
    true
}

pub(in super::super) enum OutboundHandoff {
    SingleQueue,
    MultiQueueLane(tokio::sync::mpsc::Sender<crate::dataplane::PlaintextBatch>),
}

#[allow(clippy::too_many_arguments)]
async fn flush_outbound_batch(
    mtu: u16,
    outbound: &mut Vec<ts_packet::PacketMut>,
    handoff: &OutboundHandoff,
    up: &OverlayToDataplane,
    outbound_track: &Option<std::sync::Arc<std::sync::Mutex<PeerApiOutboundTable>>>,
    inline_tx: &mut InlineTxState,
    shutdown: &mut watch::Receiver<bool>,
    idle_trim_armed: &std::sync::atomic::AtomicBool,
    idle_trim_notify: &tokio::sync::Notify,
) -> bool {
    if outbound.is_empty() {
        return true;
    }
    for pkt in outbound.iter_mut() {
        clamp_tcp_syn_mss_in_place(pkt.as_mut(), mtu);
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let _ = outbound_track;
    // Record locally-originated ephemeral flows so the PeerAPI datapath can reject spoofed
    // stale SYNs targeting them ([3B-3], [RT3-4]). A poisoned table must never wedge the
    // TUN uplink: packets still forward.
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    if let Some(outbound_track) = outbound_track.as_ref()
        && let Ok(mut track) = outbound_track.lock()
    {
        let now = std::time::Instant::now();
        for pkt in outbound.iter() {
            track.record(pkt.as_ref(), now);
        }
    }
    let batch = core::mem::replace(outbound, ts_packet::pool::acquire_packet_vec(64));

    match handoff {
        OutboundHandoff::SingleQueue => {
            execute_inline_outbound_batch(
                batch,
                None,
                None,
                false,
                up,
                inline_tx,
                shutdown,
                idle_trim_armed,
                idle_trim_notify,
            )
            .await
        }
        OutboundHandoff::MultiQueueLane(lane_tx) => {
            if up.is_closed() {
                ts_packet::pool::zeroize_and_recycle_packet_vec(batch);
                return false;
            }
            if try_send_plaintext_lane(lane_tx, batch) {
                arm_idle_trim(idle_trim_armed, idle_trim_notify);
                true
            } else {
                false
            }
        }
    }
}

/// Parallel stage-2 TX worker for multi-queue TUN queue `queue_idx`: coalesces up to 128
/// packets in strict FIFO order from `lane_rx`, runs lock-split `DataPlane::process_outbound_inline`,
/// and pipelines encrypted batches onto stage-3 [`udp_tx_worker`] (`MagicSock` queue `queue_idx`).
pub(in super::super) async fn tx_lane_worker(
    queue_idx: usize,
    lane_rx: tokio::sync::mpsc::Receiver<crate::dataplane::PlaintextBatch>,
    udp_tx: tokio::sync::mpsc::Sender<EncryptedPeerBatch>,
    up: OverlayToDataplane,
    mut shutdown: watch::Receiver<bool>,
    idle_trim_armed: Arc<std::sync::atomic::AtomicBool>,
    idle_trim_notify: Arc<tokio::sync::Notify>,
) {
    const MAX_LANE_COALESCE: usize = 128;
    let mut guard = LaneWorkerGuard::new(lane_rx);
    let mut inline_tx = InlineTxState::default();
    let mut fast_turns: u8 = 0;

    loop {
        if *shutdown.borrow() || up.is_closed() {
            break;
        }
        let mut batch = if let Some(p) = guard.take_pending() {
            fast_turns = fast_turns.saturating_add(1);
            if fast_turns >= 16 {
                fast_turns = 0;
                guard.set_active(p);
                tokio::task::yield_now().await;
                if *shutdown.borrow() || up.is_closed() {
                    break;
                }
                guard.take_active().unwrap_or_default()
            } else {
                p
            }
        } else {
            match guard.rx_mut().try_recv() {
                Ok(b) => {
                    let b = b.into_vec();
                    fast_turns = fast_turns.saturating_add(1);
                    if fast_turns >= 16 {
                        fast_turns = 0;
                        guard.set_active(b);
                        tokio::task::yield_now().await;
                        if *shutdown.borrow() || up.is_closed() {
                            break;
                        }
                        guard.take_active().unwrap_or_default()
                    } else {
                        b
                    }
                }
                Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => break,
                Err(tokio::sync::mpsc::error::TryRecvError::Empty) => {
                    fast_turns = 0;
                    tokio::select! {
                        biased;
                        _ = shutdown.changed() => break,
                        res = guard.rx_mut().recv() => match res {
                            Some(b) => b.into_vec(),
                            None => break,
                        },
                    }
                }
            }
        };
        if *shutdown.borrow() || up.is_closed() {
            ts_packet::pool::zeroize_and_recycle_packet_vec(batch);
            break;
        }

        while batch.len() < MAX_LANE_COALESCE {
            match guard.rx_mut().try_recv() {
                Ok(more) => {
                    let mut more = more.into_vec();
                    let room = MAX_LANE_COALESCE - batch.len();
                    if more.len() <= room {
                        batch.append(&mut more);
                        ts_packet::pool::recycle_packet_vec(more);
                    } else {
                        batch.extend(more.drain(..room));
                        guard.set_pending(more);
                        break;
                    }
                }
                Err(_) => break,
            }
        }

        if !execute_inline_outbound_batch(
            batch,
            Some(queue_idx),
            Some(&udp_tx),
            true,
            &up,
            &mut inline_tx,
            &mut shutdown,
            &idle_trim_armed,
            &idle_trim_notify,
        )
        .await
        {
            break;
        }
    }
}

/// Dedicated stage-3 encrypted UDP TX worker for multi-queue lane `queue_idx`: pipelines kernel
/// `sendmmsg` / veth softirq execution concurrently with stage-2 WireGuard AEAD in
/// [`tx_lane_worker`] while preserving strict per-queue FIFO order and `Weak`-only lifetimes.
pub(in super::super) async fn udp_tx_worker(
    queue_idx: usize,
    udp_rx: tokio::sync::mpsc::Receiver<EncryptedPeerBatch>,
    direct_bridge: Arc<crate::dataplane::DirectDatapathBridge>,
    mut shutdown: watch::Receiver<bool>,
) {
    struct UdpTxGuard {
        active: Option<EncryptedPeerBatch>,
        pending: Option<EncryptedPeerBatch>,
        rx: tokio::sync::mpsc::Receiver<EncryptedPeerBatch>,
    }
    impl Drop for UdpTxGuard {
        fn drop(&mut self) {
            if let Some((_, pkts)) = self.active.take() {
                ts_packet::pool::recycle_packet_vec(pkts);
            }
            if let Some((_, pkts)) = self.pending.take() {
                ts_packet::pool::recycle_packet_vec(pkts);
            }
            while let Ok((_, pkts)) = self.rx.try_recv() {
                ts_packet::pool::recycle_packet_vec(pkts);
            }
        }
    }

    let mut guard = UdpTxGuard {
        active: None,
        pending: None,
        rx: udp_rx,
    };
    let mut cached_dp: Option<std::sync::Weak<ts_dataplane::async_tokio::DataPlane>> = None;
    let mut underlay_gen: u64 = 0;
    let mut underlay: Option<CachedDirectUnderlay> = None;
    let mut fast_turns: u8 = 0;

    loop {
        if *shutdown.borrow() || bridge_dataplane_halted(Some(&direct_bridge), &mut cached_dp) {
            break;
        }
        let (peer_id, mut pkts) = if let Some(p) = guard.pending.take() {
            guard.active = Some(p);
            fast_turns = fast_turns.saturating_add(1);
            if fast_turns >= 16 {
                fast_turns = 0;
                tokio::task::yield_now().await;
                if *shutdown.borrow()
                    || bridge_dataplane_halted(Some(&direct_bridge), &mut cached_dp)
                {
                    break;
                }
            }
            let Some(item) = guard.active.take() else {
                break;
            };
            item
        } else {
            match guard.rx.try_recv() {
                Ok(item) => {
                    guard.active = Some(item);
                    fast_turns = fast_turns.saturating_add(1);
                    if fast_turns >= 16 {
                        fast_turns = 0;
                        tokio::task::yield_now().await;
                        if *shutdown.borrow()
                            || bridge_dataplane_halted(Some(&direct_bridge), &mut cached_dp)
                        {
                            break;
                        }
                    }
                    let Some(item) = guard.active.take() else {
                        break;
                    };
                    item
                }
                Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => break,
                Err(tokio::sync::mpsc::error::TryRecvError::Empty) => {
                    fast_turns = 0;
                    tokio::select! {
                        biased;
                        _ = shutdown.changed() => break,
                        res = guard.rx.recv() => match res {
                            Some(item) => item,
                            None => break,
                        },
                    }
                }
            }
        };
        if *shutdown.borrow() || bridge_dataplane_halted(Some(&direct_bridge), &mut cached_dp) {
            ts_packet::pool::recycle_packet_vec(pkts);
            break;
        }

        while pkts.len() < 128 {
            match guard.rx.try_recv() {
                Ok((next_peer, mut more))
                    if next_peer == peer_id && pkts.len() + more.len() <= 128 =>
                {
                    pkts.append(&mut more);
                    ts_packet::pool::recycle_packet_vec(more);
                }
                Ok(other) => {
                    guard.pending = Some(other);
                    break;
                }
                Err(_) => break,
            }
        }

        let cur_ur_gen = direct_bridge.underlay_gen();
        if underlay_gen != cur_ur_gen {
            underlay_gen = cur_ur_gen;
            underlay = direct_bridge
                .weak_underlay()
                .map(|entry| CachedDirectUnderlay {
                    id: entry.id,
                    sock: entry.sock,
                    lookup: crate::direct::CachedPeerToDisco::new(entry.peer_db, entry.peer_db_gen),
                });
        }

        if let Some(u) = underlay.as_mut()
            && let Some(sock) = u.sock.upgrade()
        {
            send_one_direct_peer_on_queue(&sock, Some(queue_idx), u, &mut shutdown, peer_id, pkts)
                .await;
        } else {
            ts_packet::pool::recycle_packet_vec(pkts);
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(in super::super) async fn up_pump(
    dev_up: Arc<AsyncTunTransport>,
    up: OverlayToDataplane,
    dns_view_rx: watch::Receiver<Arc<DnsView>>,
    dns_channel: LazyForwarderChannel,
    mtu: u16,
    self_v4_rx: watch::Receiver<Vec<Ipv4Addr>>,
    outbound_track: Option<std::sync::Arc<std::sync::Mutex<PeerApiOutboundTable>>>,
    shutdown: watch::Receiver<bool>,
    idle_trim_armed: Arc<std::sync::atomic::AtomicBool>,
    idle_trim_notify: Arc<tokio::sync::Notify>,
) {
    up_pump_queue(
        0,
        OutboundHandoff::SingleQueue,
        SharedDnsTcpService::new(),
        dev_up,
        up,
        dns_view_rx,
        dns_channel,
        mtu,
        self_v4_rx,
        outbound_track,
        shutdown,
        idle_trim_armed,
        idle_trim_notify,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
pub(in super::super) async fn up_pump_queue(
    queue_idx: usize,
    handoff: OutboundHandoff,
    shared_dns_tcp: Arc<SharedDnsTcpService>,
    dev_up: Arc<AsyncTunTransport>,
    up: OverlayToDataplane,
    dns_view_rx: watch::Receiver<Arc<DnsView>>,
    dns_channel: LazyForwarderChannel,
    mtu: u16,
    self_v4_rx: watch::Receiver<Vec<Ipv4Addr>>,
    outbound_track: Option<std::sync::Arc<std::sync::Mutex<PeerApiOutboundTable>>>,
    mut shutdown: watch::Receiver<bool>,
    idle_trim_armed: Arc<std::sync::atomic::AtomicBool>,
    idle_trim_notify: Arc<tokio::sync::Notify>,
) {
    let max_forwards = per_queue_max_forwards(dev_up.queue_count());
    let mut forwards: JoinSet<()> = JoinSet::new();
    let mut inline_tx = InlineTxState::default();
    let mut outbound = PlaintextVecGuard::new(ts_packet::pool::acquire_packet_vec(64));
    loop {
        if *shutdown.borrow() {
            return;
        }
        let recv_res = tokio::select! {
            biased;
            _ = shutdown.changed() => return,
            res = dev_up.recv_batch_queue_into(queue_idx, &mut outbound.0) => res,
        };
        if let Err(e) = recv_res {
            tracing::warn!(error = %e, queue = queue_idx, "tun recv error");
        }
        if !outbound
            .0
            .iter()
            .any(|p| is_ipv4_service_ip(p.as_ref()) || is_ipv6_service_ip(p.as_ref()))
        {
            if !flush_outbound_batch(
                mtu,
                &mut outbound.0,
                &handoff,
                &up,
                &outbound_track,
                &mut inline_tx,
                &mut shutdown,
                &idle_trim_armed,
                &idle_trim_notify,
            )
            .await
            {
                return;
            }
            while forwards.try_join_next().is_some() {}
            continue;
        }
        let mut slow_vec = outbound.replace(ts_packet::pool::acquire_packet_vec(64));
        // Reverse in place so `pop()` yields packets in FIFO order while `PlaintextVecGuard`
        // retains ownership of every unprocessed packet across all `.await` points.
        slow_vec.reverse();
        let mut slow_batch = PlaintextVecGuard::new(slow_vec);
        let mut closed = false;
        while let Some(p) = slow_batch.0.pop() {
            if !is_ipv4_service_ip(p.as_ref()) && !is_ipv6_service_ip(p.as_ref()) {
                outbound.0.push(p);
                continue;
            }
            let plan = {
                let allowed_src_v4 = self_v4_rx.borrow();
                plan_intercept_for(
                    &dns_view_rx.borrow(),
                    p.as_ref(),
                    Some(allowed_src_v4.as_slice()),
                )
            };
            match plan {
                Intercept::NotIntercepted => {
                    outbound.0.push(p);
                }
                Intercept::Dropped => {
                    ts_packet::pool::zeroize_and_recycle_packet(p);
                }
                Intercept::Absorbed { reset } => {
                    ts_packet::pool::zeroize_and_recycle_packet(p);
                    if let Some(reset) = reset {
                        if !flush_outbound_batch(
                            mtu,
                            &mut outbound.0,
                            &handoff,
                            &up,
                            &outbound_track,
                            &mut inline_tx,
                            &mut shutdown,
                            &idle_trim_armed,
                            &idle_trim_notify,
                        )
                        .await
                        {
                            closed = true;
                            break;
                        }
                        send_local_reply_on_queue(
                            &dev_up,
                            queue_idx,
                            reset,
                            "service ip tcp reset",
                        )
                        .await;
                    }
                }
                Intercept::DnsStream => {
                    let p_guard = PlaintextVecGuard::new(vec![p]);
                    if !flush_outbound_batch(
                        mtu,
                        &mut outbound.0,
                        &handoff,
                        &up,
                        &outbound_track,
                        &mut inline_tx,
                        &mut shutdown,
                        &idle_trim_armed,
                        &idle_trim_notify,
                    )
                    .await
                    {
                        drop(p_guard);
                        closed = true;
                        break;
                    }
                    let dev_for_dns = dev_up.clone();
                    let view_for_dns = dns_view_rx.clone();
                    let chan_for_dns = dns_channel.clone();
                    shared_dns_tcp
                        .send_with_init(p_guard.0[0].as_ref(), async move || {
                            let mut tasks = JoinSet::new();
                            let tx = spawn_dns_tcp_service(
                                &mut tasks,
                                dev_for_dns,
                                mtu,
                                view_for_dns,
                                chan_for_dns,
                            )
                            .await;
                            (tx, tasks)
                        })
                        .await;
                    drop(p_guard);
                }
                Intercept::Reply { response, src } => {
                    ts_packet::pool::zeroize_and_recycle_packet(p);
                    if !flush_outbound_batch(
                        mtu,
                        &mut outbound.0,
                        &handoff,
                        &up,
                        &outbound_track,
                        &mut inline_tx,
                        &mut shutdown,
                        &idle_trim_armed,
                        &idle_trim_notify,
                    )
                    .await
                    {
                        closed = true;
                        break;
                    }
                    send_dns_reply_on_queue(&dev_up, queue_idx, src, &response).await;
                }
                Intercept::Forward {
                    plan,
                    overlay_bind_v4,
                    query,
                    servfail,
                    retry,
                    recursive,
                    split_route,
                    src,
                } => {
                    ts_packet::pool::zeroize_and_recycle_packet(p);
                    if !flush_outbound_batch(
                        mtu,
                        &mut outbound.0,
                        &handoff,
                        &up,
                        &outbound_track,
                        &mut inline_tx,
                        &mut shutdown,
                        &idle_trim_armed,
                        &idle_trim_notify,
                    )
                    .await
                    {
                        closed = true;
                        break;
                    }
                    while forwards.try_join_next().is_some() {}
                    if forwards.len() >= max_forwards {
                        tracing::debug!(
                            max = max_forwards,
                            queue = queue_idx,
                            "magic dns tun drop: at max in-flight forwards"
                        );
                        continue;
                    }
                    forwards.spawn(run_forward(
                        dev_up.clone(),
                        overlay_bind_v4,
                        plan,
                        query,
                        servfail,
                        retry,
                        recursive,
                        split_route,
                        src,
                    ));
                }
            }
        }
        drop(slow_batch);
        if closed
            || !flush_outbound_batch(
                mtu,
                &mut outbound.0,
                &handoff,
                &up,
                &outbound_track,
                &mut inline_tx,
                &mut shutdown,
                &idle_trim_armed,
                &idle_trim_notify,
            )
            .await
        {
            return;
        }
        while forwards.try_join_next().is_some() {}
    }
}

/// Dedicated per-queue TUN TX worker (`0..device.queue_count()`): alternates fairly between
/// `priority_rx` (authenticated DERP / fallback frames from [`down_dispatcher`]) and `direct_rx`
/// (inline multi-queue direct/PeerRelay UDP decryption workers), coalescing up to 128 flow-hashed
/// packets in FIFO order and writing them to `TUN[queue_idx]` using its private `GroTable`.
pub(in super::super) async fn down_queue_worker(
    queue_idx: usize,
    dev_down: Arc<AsyncTunTransport>,
    priority_rx: tokio::sync::mpsc::Receiver<crate::dataplane::PlaintextBatch>,
    lane_rx: Option<tokio::sync::mpsc::Receiver<crate::dataplane::PlaintextBatch>>,
    direct_bridge: Option<Arc<crate::dataplane::DirectDatapathBridge>>,
    mut shutdown: watch::Receiver<bool>,
    idle_trim_armed: Arc<std::sync::atomic::AtomicBool>,
    idle_trim_notify: Arc<tokio::sync::Notify>,
) {
    const MAX_DOWN_COALESCED_PKTS: usize = 128;
    let mut guard = DownQueueWorkerGuard::new(priority_rx, lane_rx);
    let mut cached_dp: Option<std::sync::Weak<ts_dataplane::async_tokio::DataPlane>> = None;
    let mut fast_turns: u8 = 0;

    loop {
        if *shutdown.borrow() || bridge_dataplane_halted(direct_bridge.as_ref(), &mut cached_dp) {
            break;
        }
        let (from_priority, mut bufs) = match guard.try_take_next() {
            Ok(Some((from_prio, b))) => {
                fast_turns = fast_turns.saturating_add(1);
                if fast_turns >= 16 {
                    fast_turns = 0;
                    guard.set_active(b);
                    tokio::task::yield_now().await;
                    if *shutdown.borrow()
                        || bridge_dataplane_halted(direct_bridge.as_ref(), &mut cached_dp)
                    {
                        break;
                    }
                    (from_prio, guard.take_active().unwrap_or_default())
                } else {
                    (from_prio, b)
                }
            }
            Err(()) => break,
            Ok(None) => {
                fast_turns = 0;
                let Some(next) = guard.recv_next(&mut shutdown).await else {
                    break;
                };
                next
            }
        };
        if *shutdown.borrow() || bridge_dataplane_halted(direct_bridge.as_ref(), &mut cached_dp) {
            ts_packet::pool::zeroize_and_recycle_packet_vec(bufs);
            break;
        }

        guard.coalesce_same_source(from_priority, &mut bufs, MAX_DOWN_COALESCED_PKTS);

        if *shutdown.borrow() || bridge_dataplane_halted(direct_bridge.as_ref(), &mut cached_dp) {
            ts_packet::pool::zeroize_and_recycle_packet_vec(bufs);
            break;
        }
        let tun_mtu = dev_down.mtu();
        for pkt in bufs.iter_mut() {
            clamp_tcp_syn_mss_in_place(pkt.as_mut(), tun_mtu);
        }
        let z_drain = ZeroizingIter::new(bufs.drain(..));
        let send_res = tokio::select! {
            biased;
            _ = shutdown.changed() => {
                ts_packet::pool::recycle_packet_vec(bufs);
                break;
            }
            res = dev_down.send_queue(queue_idx, z_drain) => res,
        };
        ts_packet::pool::recycle_packet_vec(bufs);
        arm_idle_trim(&idle_trim_armed, &idle_trim_notify);
        if let Err(e) = send_res {
            tracing::warn!(error = %e, queue = queue_idx, "tun multiqueue send error");
        }
    }
}

/// Fan out a decrypted inbound plaintext batch across `1..=MAX_TUN_QUEUES` inner-flow-hashed TUN
/// downlink lanes in a single pass.
///
/// When every packet in `bufs` hashes to the same queue `q0` (the common case for single-flow UDP
/// GRO or per-peer bursts), `bufs` is handed directly to `lane_txs[q0]` with zero intermediate
/// `Vec` allocations or element moves. Mixed-flow batches partition packets into per-queue pooled
/// `Vec<PacketMut>` buckets preserving per-flow FIFO order. Overloaded (`Full`) lanes tail-drop
/// and zeroize only their own batch while returning `true`; returns `false` if `lane_txs` is empty
/// or any target lane has closed.
pub(crate) fn dispatch_plaintext_to_tun_lanes(
    lane_txs: &[tokio::sync::mpsc::Sender<crate::dataplane::PlaintextBatch>],
    mut bufs: Vec<ts_packet::PacketMut>,
) -> bool {
    if bufs.is_empty() {
        ts_packet::pool::recycle_packet_vec(bufs);
        return true;
    }
    if lane_txs.is_empty() {
        ts_packet::pool::zeroize_and_recycle_packet_vec(bufs);
        return false;
    }
    let n_queues = lane_txs.len().min(ts_transport::tun::MAX_TUN_QUEUES);
    if n_queues == 1 {
        return try_send_plaintext_lane(&lane_txs[0], bufs);
    }

    let q0 = ts_transport::tun::select_tun_tx_queue(bufs[0].as_ref(), n_queues);
    let mut first_mismatch: Option<(usize, usize)> = None;
    for (offset, pkt) in bufs[1..].iter().enumerate() {
        let q = ts_transport::tun::select_tun_tx_queue(pkt.as_ref(), n_queues);
        if q != q0 {
            first_mismatch = Some((offset + 1, q));
            break;
        }
    }
    let Some((mismatch_idx, q_mismatch)) = first_mismatch else {
        return try_send_plaintext_lane(&lane_txs[q0], bufs);
    };

    struct PlaintextBucketsGuard([Vec<ts_packet::PacketMut>; ts_transport::tun::MAX_TUN_QUEUES]);
    impl Drop for PlaintextBucketsGuard {
        fn drop(&mut self) {
            for slot in &mut self.0 {
                let batch = core::mem::take(slot);
                if !batch.is_empty() || batch.capacity() > 0 {
                    ts_packet::pool::zeroize_and_recycle_packet_vec(batch);
                }
            }
        }
    }

    let mut buckets = PlaintextBucketsGuard(core::array::from_fn(|_| Vec::new()));
    let mut z_drain = ZeroizingIter::new(bufs.drain(..));
    buckets.0[q0] = ts_packet::pool::acquire_packet_vec(mismatch_idx.max(16));
    for _ in 0..mismatch_idx {
        if let Some(pkt) = z_drain.next() {
            buckets.0[q0].push(pkt);
        }
    }

    if let Some(pkt) = z_drain.next() {
        buckets.0[q_mismatch] = ts_packet::pool::acquire_packet_vec(16);
        buckets.0[q_mismatch].push(pkt);
    }

    for pkt in z_drain {
        let q = ts_transport::tun::select_tun_tx_queue(pkt.as_ref(), n_queues);
        if buckets.0[q].is_empty() {
            buckets.0[q] = ts_packet::pool::acquire_packet_vec(16);
        }
        buckets.0[q].push(pkt);
    }
    ts_packet::pool::recycle_packet_vec(bufs);

    let mut any_closed = false;
    for (tx, slot) in lane_txs[..n_queues]
        .iter()
        .zip(buckets.0[..n_queues].iter_mut())
    {
        if !slot.is_empty() {
            let batch = core::mem::take(slot);
            if !try_send_plaintext_lane(tx, batch) {
                any_closed = true;
            }
        }
    }
    !any_closed
}

/// Demultiplex decrypted inbound batches from `OverlayFromDataplane` across `N` inner-flow-hashed
/// TUN TX queues while driving periodic idle buffer trimming across all queues.
pub(in super::super) async fn down_dispatcher(
    dev_down: Arc<AsyncTunTransport>,
    down: OverlayFromDataplane,
    lane_txs: Vec<tokio::sync::mpsc::Sender<crate::dataplane::PlaintextBatch>>,
    _direct_lanes_keepalive: Option<Arc<crate::dataplane::DirectOverlayDownLanes>>,
    direct_bridge: Option<Arc<crate::dataplane::DirectDatapathBridge>>,
    mut shutdown: watch::Receiver<bool>,
    idle_trim_armed: Arc<std::sync::atomic::AtomicBool>,
    idle_trim_notify: Arc<tokio::sync::Notify>,
) {
    const MAX_DOWN_COALESCED_PKTS: usize = 128;
    const IDLE_TRIM_AFTER: std::time::Duration = ts_packet::pool::POOL_IDLE_TRIM;
    let mut guard = DownDispatcherGuard::new(down);
    let mut cached_dp: Option<std::sync::Weak<ts_dataplane::async_tokio::DataPlane>> = None;
    let mut idle_wait: Option<std::time::Duration> = None;
    let mut fast_turns: u8 = 0;

    loop {
        if *shutdown.borrow() || bridge_dataplane_halted(direct_bridge.as_ref(), &mut cached_dp) {
            break;
        }
        let mut bufs = if let Some(p) = guard.pending.take() {
            fast_turns = fast_turns.saturating_add(1);
            if fast_turns >= 16 {
                fast_turns = 0;
                guard.active = Some(p);
                tokio::task::yield_now().await;
                if *shutdown.borrow()
                    || bridge_dataplane_halted(direct_bridge.as_ref(), &mut cached_dp)
                {
                    break;
                }
                guard.active.take().unwrap_or_default()
            } else {
                p
            }
        } else {
            match guard.down.try_recv() {
                Ok(bufs) => {
                    let bufs = bufs.into_vec();
                    fast_turns = fast_turns.saturating_add(1);
                    if fast_turns >= 16 {
                        fast_turns = 0;
                        guard.active = Some(bufs);
                        tokio::task::yield_now().await;
                        if *shutdown.borrow()
                            || bridge_dataplane_halted(direct_bridge.as_ref(), &mut cached_dp)
                        {
                            break;
                        }
                        guard.active.take().unwrap_or_default()
                    } else {
                        bufs
                    }
                }
                Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => break,
                Err(tokio::sync::mpsc::error::TryRecvError::Empty) => {
                    fast_turns = 0;
                    if let Some(wait) = idle_wait {
                        tokio::select! {
                            biased;
                            _ = shutdown.changed() => break,
                            res = tokio::time::timeout(wait, guard.down.recv()) => match res {
                                Ok(Some(bufs)) => bufs.into_vec(),
                                Ok(None) => break,
                                Err(_elapsed) => {
                                    idle_trim_armed.store(false, std::sync::atomic::Ordering::SeqCst);
                                    idle_wait = dev_down.trim_idle_buffers().await;
                                    continue;
                                }
                            }
                        }
                    } else if idle_trim_armed.load(std::sync::atomic::Ordering::SeqCst) {
                        idle_wait = Some(IDLE_TRIM_AFTER);
                        continue;
                    } else {
                        tokio::select! {
                            biased;
                            _ = shutdown.changed() => break,
                            res = guard.down.recv() => {
                                let Some(bufs) = res else {
                                    break;
                                };
                                bufs.into_vec()
                            }
                            () = idle_trim_notify.notified() => {
                                idle_wait = Some(IDLE_TRIM_AFTER);
                                continue;
                            }
                        }
                    }
                }
            }
        };
        if *shutdown.borrow() || bridge_dataplane_halted(direct_bridge.as_ref(), &mut cached_dp) {
            ts_packet::pool::zeroize_and_recycle_packet_vec(bufs);
            break;
        }

        while bufs.len() < MAX_DOWN_COALESCED_PKTS {
            match guard.down.try_recv() {
                Ok(more) => {
                    let mut more = more.into_vec();
                    let room = MAX_DOWN_COALESCED_PKTS - bufs.len();
                    if more.len() <= room {
                        bufs.append(&mut more);
                        ts_packet::pool::recycle_packet_vec(more);
                    } else {
                        bufs.extend(more.drain(..room));
                        guard.set_pending(more);
                        break;
                    }
                }
                Err(_) => break,
            }
        }

        if bufs.is_empty() {
            ts_packet::pool::recycle_packet_vec(bufs);
            continue;
        }

        if !dispatch_plaintext_to_tun_lanes(&lane_txs, bufs) {
            break;
        }
        idle_wait = Some(IDLE_TRIM_AFTER);
    }

    tracing::warn!("tun multiqueue downlink dispatcher shut down!");
}

#[allow(clippy::too_many_arguments)]
pub(in super::super) async fn run_forward(
    device: Arc<AsyncTunTransport>,
    overlay_bind_v4: Option<Ipv4Addr>,
    plan: TunForwardPlan,
    query: Vec<u8>,
    servfail: Vec<u8>,
    retry: TcpRetry,
    recursive: bool,
    split_route: Option<Arc<ts_split_route::SplitRouteRuntime>>,
    src: SocketAddrV4,
) {
    let response = match plan {
        TunForwardPlan::Upstreams(hops) => {
            // Never inject ECS on split-DNS or plain-UDP local/underlay paths.
            forward_query_tun(
                overlay_bind_v4,
                &hops,
                &query,
                servfail,
                ClientTransport::Udp,
                retry,
            )
            .await
        }
        TunForwardPlan::Doh(addr) => {
            let wire_query = if recursive {
                crate::magic_dns::maybe_inject_ecs_query(split_route.as_deref(), &query)
            } else {
                std::borrow::Cow::Borrowed(query.as_slice())
            };
            crate::peerapi_doh::forward_doh_tun_host_with_wire_query(
                overlay_bind_v4,
                addr,
                &query,
                &wire_query,
                servfail,
                ClientTransport::Udp,
            )
            .await
        }
    };
    crate::magic_dns::record_forwarded_dns_response(split_route.as_deref(), &query, &response);
    if let Some(pkt) = build_dns_response(src, &response) {
        send_local_reply(&device, pkt, "magic dns tun forwarded reply").await;
    }
}
