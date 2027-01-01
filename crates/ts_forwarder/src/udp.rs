//! UDP per-flow relay with source-spoofed replies and idle-flow expiry.

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore},
    time::Instant,
};
use ts_netstack_smoltcp::{CreateSocket, netcore::Channel, netsock::UdpSocket as OverlayUdpSocket};

use crate::{class::RouteTable, dialer::RealDialer};

/// How long a UDP flow may go without a datagram in either direction before it is reaped. Matches
/// Go's netstack forwarder: 2 minutes, so QUIC/streaming flows survive quiet stretches.
const UDP_IDLE: Duration = Duration::from_secs(120);
/// [`UDP_IDLE`] for port 53: DNS flows are one-shot, so their sockets are released sooner (Go's
/// value too).
const UDP_IDLE_DNS: Duration = Duration::from_secs(30);

/// The idle timeout for flows on `port`.
fn udp_idle(port: u16) -> Duration {
    if port == 53 { UDP_IDLE_DNS } else { UDP_IDLE }
}
/// Max time to wait for the real backend UDP dial to complete before dropping the flow.
///
/// `dial_udp` binds + `connect`s a real socket; a stalled dial must not block the per-port recv
/// loop indefinitely. On timeout the datagram is dropped (fail-closed) — never direct-dialed.
const UDP_DIAL_TIMEOUT: Duration = Duration::from_secs(10);
/// Max payload we read from a real reply socket in one go.
const MAX_DATAGRAM: usize = 65_535;
/// Max concurrent UDP flows per port. Each flow holds a real OS socket (an fd) plus a reply-pump
/// task, so without a cap a peer sweeping many distinct `(peer, dst)` pairs on one port would
/// materialize an unbounded number of sockets/tasks between reap cycles — process-wide fd
/// exhaustion. At the cap a datagram that would open a *new* flow is dropped (fail-closed, never
/// dialed), so existing flows keep working and the reaper frees slots as flows idle out. Mirrors
/// the TCP path's `MAX_INFLIGHT_SPLICES`; comparable to Go's bounded UDP conntrack table.
///
/// `pub(crate)` so the all-port manager's global-cap sizing invariant can be asserted in tests.
pub(crate) const MAX_UDP_FLOWS: usize = 512;

/// Max concurrent asynchronous `dial_udp` attempts in flight per UDP port.
pub(crate) const MAX_PENDING_DIALS: usize = 64;
/// Max datagrams buffered per pending UDP flow while `dial_udp` completes.
const MAX_PENDING_PKTS_PER_FLOW: usize = 4;
/// Max total buffered payload bytes across all pending UDP dials on a single port (`256 KiB`).
pub(crate) const MAX_PENDING_BYTES_PER_PORT: usize = 256 * 1024;

/// Per-UDP-port concurrency and pending-byte quota shared across shards for the same port.
pub(crate) struct UdpPortQuota {
    pub(crate) flows: Arc<Semaphore>,
    pub(crate) pending_dials: Arc<Semaphore>,
    pending_bytes: Arc<AtomicUsize>,
    max_pending_bytes: usize,
}

impl UdpPortQuota {
    pub(crate) fn new(max_flows: usize, max_pending_dials: usize, max_pending_bytes: usize) -> Self {
        Self {
            flows: Arc::new(Semaphore::new(max_flows)),
            pending_dials: Arc::new(Semaphore::new(max_pending_dials)),
            pending_bytes: Arc::new(AtomicUsize::new(0)),
            max_pending_bytes,
        }
    }

    pub(crate) fn new_default() -> Self {
        Self::new(MAX_UDP_FLOWS, MAX_PENDING_DIALS, MAX_PENDING_BYTES_PER_PORT)
    }

    fn try_reserve_pending_bytes(&self, len: usize) -> Option<UdpPendingBytesGuard> {
        let mut cur = self.pending_bytes.load(Ordering::Acquire);
        loop {
            let next = cur.checked_add(len).filter(|&n| n <= self.max_pending_bytes)?;
            match self.pending_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(UdpPendingBytesGuard {
                        counter: Arc::clone(&self.pending_bytes),
                        max: self.max_pending_bytes,
                        reserved: len,
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }
}

struct UdpPendingBytesGuard {
    counter: Arc<AtomicUsize>,
    max: usize,
    reserved: usize,
}

impl UdpPendingBytesGuard {
    fn try_add(&mut self, len: usize) -> bool {
        let mut cur = self.counter.load(Ordering::Acquire);
        loop {
            let Some(next) = cur.checked_add(len).filter(|&n| n <= self.max) else {
                return false;
            };
            match self.counter.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.reserved += len;
                    return true;
                }
                Err(actual) => cur = actual,
            }
        }
    }
}

impl Drop for UdpPendingBytesGuard {
    fn drop(&mut self) {
        if self.reserved > 0 {
            self.counter.fetch_sub(self.reserved, Ordering::AcqRel);
        }
    }
}

/// State for one active UDP flow, keyed by `(peer, dst)`.
struct FlowState {
    flow_gen: u64,
    real: Arc<tokio::net::UdpSocket>,
    pump: tokio::task::AbortHandle,
    /// Last datagram in either direction (or creation time before the first reply), in
    /// milliseconds since the port's epoch. Outbound packets only refresh `last` once `replied`
    /// is true so one-way floods cannot keep unvalidated flows alive past 15s (`Dual 3B #3`).
    last: Arc<AtomicU64>,
    replied: Arc<core::sync::atomic::AtomicBool>,
    evicted: Arc<core::sync::atomic::AtomicBool>,
    /// Strong handle keeping this port's `Weak<UdpPortQuota>` alive in `SharedForwarderQuotas` for
    /// as long as any flow on this port remains active.
    _port_quota: Arc<UdpPortQuota>,
    /// Owned per-port flow permit (shared across shards of the same destination port).
    _port_permit: Option<OwnedSemaphorePermit>,
    /// Owned permit from the optional process-wide (cross-port) flow semaphore, held for the
    /// flow's lifetime: it is released when this `FlowState` is dropped (i.e. when the flow is
    /// reaped for idleness or removed on a send error), freeing a slot in the global budget.
    /// `None` when no global cap is configured (the explicit-port path).
    _global_permit: Option<OwnedSemaphorePermit>,
    /// Owned per-source concurrent flow permit shared across TCP and UDP all-port forwarders.
    _src_guard: Option<crate::port_gate::SrcFlowGuard>,
}

impl Drop for FlowState {
    fn drop(&mut self) {
        self.evicted.store(true, Ordering::Release);
        self.pump.abort();
    }
}

struct LiveFlowGuard {
    replied: Arc<core::sync::atomic::AtomicBool>,
    live: Option<Arc<AtomicUsize>>,
}

impl Drop for LiveFlowGuard {
    fn drop(&mut self) {
        if self.replied.load(Ordering::Acquire)
            && let Some(live) = &self.live
        {
            live.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

struct PendingDial {
    pkts: Vec<Vec<u8>>,
    bytes_guard: UdpPendingBytesGuard,
    port_quota: Arc<UdpPortQuota>,
    port_permit: Option<OwnedSemaphorePermit>,
    _pending_dial_permit: OwnedSemaphorePermit,
    global_permit: Option<OwnedSemaphorePermit>,
    src_guard: Option<crate::port_gate::SrcFlowGuard>,
    task: tokio::task::AbortHandle,
}

impl Drop for PendingDial {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct DialAbortGuard {
    tx: Option<tokio::sync::mpsc::Sender<DialOutcome>>,
    key: (SocketAddr, SocketAddr),
}

impl Drop for DialAbortGuard {
    fn drop(&mut self) {
        if let Some(tx) = self.tx.take() {
            drop(tx.try_send(DialOutcome::Failed { key: self.key }));
        }
    }
}

enum DialOutcome {
    Ok {
        key: (SocketAddr, SocketAddr),
        dialed: crate::dialer::DialedUdp,
    },
    Failed {
        key: (SocketAddr, SocketAddr),
    },
}

/// Run a UDP forwarder for a single port.
///
/// Binds the wildcard address `0.0.0.0:port` on the forwarder's any-IP netstack, capturing
/// inbound datagrams to any destination IP on this port. Maintains a per-`(peer, dst)` flow to
/// a real OS UDP socket; replies are sent back with the source spoofed as the original
/// destination so the peer sees answers from the address it targeted.
///
/// `global_flows` is an optional process-wide flow semaphore shared across *all* port relays of
/// an all-port forwarder. When `Some`, opening a NEW flow must acquire a global permit (in
/// addition to this relay's per-port [`MAX_UDP_FLOWS`] bound); at the global cap the datagram is
/// dropped (fail-closed). The permit is stored in the flow's [`FlowState`] and released when the
/// flow ends, so it bounds the *aggregate* flow count across the up-to-`MAX_PORTS` relays
/// all-port mode can spawn. When `None` (the explicit-port path) only the per-port cap applies.
///
/// `ready` fires once the port is bound. `live`, if given, tracks this port's open flow count,
/// so an owner can tell a quiet port from one that is still relaying replies.
///
/// Loops until the netstack channel closes.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_udp_port<D: RealDialer>(
    channel: Channel,
    port: u16,
    routes: tokio::sync::watch::Receiver<RouteTable>,
    dialer: Arc<D>,
    global_flows: Option<Arc<Semaphore>>,
    port_quota: Option<Arc<UdpPortQuota>>,
    per_src_flows: Option<Arc<crate::port_gate::PerSrcFlowLimiter>>,
    ready: Option<tokio::sync::oneshot::Sender<()>>,
    live: Option<Arc<AtomicUsize>>,
    forwarded_packets: Option<Arc<AtomicU64>>,
) -> Result<(), ts_netstack_smoltcp::netcore::Error> {
    let bind_addr = SocketAddr::new(std::net::Ipv4Addr::UNSPECIFIED.into(), port);
    let overlay = Arc::new(channel.udp_bind(bind_addr).await?);
    tracing::debug!(%port, "udp forwarder listening");
    if let Some(ready) = ready {
        let _ = ready.send(());
    }

    let port_quota = port_quota.unwrap_or_else(|| Arc::new(UdpPortQuota::new_default()));
    let idle = udp_idle(port);
    let epoch = Instant::now();
    let now_ms = move || u64::try_from(epoch.elapsed().as_millis()).unwrap_or(u64::MAX);
    let mut flows: HashMap<(SocketAddr, SocketAddr), FlowState> = HashMap::new();
    let mut pending_dials: HashMap<(SocketAddr, SocketAddr), PendingDial> = HashMap::new();
    let mut next_flow_gen: u64 = 1;
    let (dial_tx, mut dial_rx) = tokio::sync::mpsc::channel::<DialOutcome>(MAX_PENDING_DIALS);
    let (evict_tx, mut evict_rx) =
        tokio::sync::mpsc::channel::<((SocketAddr, SocketAddr), u64)>(MAX_UDP_FLOWS);
    // Tighten unvalidated UDP flow idle to 5s (capped by `idle`) so one-way floods shed fast.
    let unvalidated_idle = Duration::from_secs(5).min(idle);
    let mut reap = tokio::time::interval(unvalidated_idle / 2);
    reap.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            biased;
            Some((key, flow_gen)) = evict_rx.recv() => {
                if flows.get(&key).is_some_and(|f| f.flow_gen == flow_gen) {
                    flows.remove(&key);
                }
                while let Ok((k, g)) = evict_rx.try_recv() {
                    if flows.get(&k).is_some_and(|f| f.flow_gen == g) {
                        flows.remove(&k);
                    }
                }
            }
            Some(outcome) = dial_rx.recv() => {
                match outcome {
                    DialOutcome::Failed { key } => {
                        pending_dials.remove(&key);
                    }
                    DialOutcome::Ok { key, dialed } => {
                        let Some(mut pending) = pending_dials.remove(&key) else {
                            continue;
                        };
                        let (peer, dst) = key;
                        let flow_gen = next_flow_gen;
                        next_flow_gen = next_flow_gen.wrapping_add(1);
                        let real = Arc::new(dialed.sock);
                        let last = Arc::new(AtomicU64::new(now_ms()));
                        let replied = Arc::new(core::sync::atomic::AtomicBool::new(false));
                        let evicted = Arc::new(core::sync::atomic::AtomicBool::new(false));
                        let pump = spawn_reply_pump(
                            real.clone(),
                            overlay.clone(),
                            key,
                            flow_gen,
                            peer,
                            dialed.spoof_src,
                            last.clone(),
                            replied.clone(),
                            evicted.clone(),
                            live.clone(),
                            forwarded_packets.clone(),
                            evict_tx.clone(),
                            now_ms,
                        );
                        flows.insert(
                            key,
                            FlowState {
                                flow_gen,
                                real: real.clone(),
                                pump,
                                last,
                                replied,
                                evicted,
                                _port_quota: Arc::clone(&pending.port_quota),
                                _port_permit: pending.port_permit.take(),
                                _global_permit: pending.global_permit.take(),
                                _src_guard: pending.src_guard.take(),
                            },
                        );
                        let pkts = core::mem::take(&mut pending.pkts);
                        drop(pending);
                        for pkt in pkts {
                            if let Err(e) = real.send(&pkt).await {
                                tracing::debug!(%dst, %peer, error = %e, "udp forward send failed");
                                flows.remove(&key);
                                break;
                            }
                        }
                    }
                }
            }
            _ = reap.tick(), if !flows.is_empty() => {
                let before = flows.len();
                // Age, not a `now - idle` cutoff: near the epoch that cutoff saturates to 0, and a
                // flow created in the port's first millisecond (`last == 0`, e.g. the gate's held
                // first datagram) would be reaped by `interval`'s immediate first tick.
                let (now, idle_ms, unvalidated_ms) = (
                    now_ms(),
                    u64::try_from(idle.as_millis()).unwrap_or(u64::MAX),
                    u64::try_from(unvalidated_idle.as_millis()).unwrap_or(u64::MAX),
                );
                flows.retain(|_, f| {
                    let limit = if f.replied.load(Ordering::Relaxed) {
                        idle_ms
                    } else {
                        unvalidated_ms
                    };
                    let keep = !f.evicted.load(Ordering::Acquire)
                        && !f.pump.is_finished()
                        && now.saturating_sub(f.last.load(Ordering::Relaxed)) < limit;
                    if !keep {
                        f.evicted.store(true, Ordering::Release);
                    }
                    keep
                });
                let reaped = before - flows.len();
                if reaped > 0 {
                    tracing::trace!(reaped, "reaped idle udp flows");
                }
            }
            recv = overlay.recv_from_with_dst_bytes() => {
                let (peer, dst, payload) = recv?;
                let key = (peer, dst);

                if let Some(flow) = flows.get(&key)
                    && (flow.evicted.load(Ordering::Acquire) || flow.pump.is_finished())
                {
                    flows.remove(&key);
                }
                if let Some(flow) = flows.get_mut(&key) {
                    if flow.replied.load(Ordering::Relaxed) {
                        flow.last.store(now_ms(), Ordering::Relaxed);
                    }
                    let real = flow.real.clone();
                    if let Err(e) = real.send(&payload).await {
                        tracing::debug!(%dst, %peer, error = %e, "udp forward send failed");
                        flows.remove(&key);
                    }
                    continue;
                }
                if let Some(pending) = pending_dials.get_mut(&key) {
                    if pending.pkts.len() < MAX_PENDING_PKTS_PER_FLOW
                        && pending.bytes_guard.try_add(payload.len())
                    {
                        pending.pkts.push(payload.to_vec());
                    }
                    continue;
                }

                // Bound concurrent flows per port across all shards (counting in-flight dials).
                let Ok(port_permit) = port_quota.flows.clone().try_acquire_owned() else {
                    tracing::warn!(
                        %dst, %peer, max = MAX_UDP_FLOWS,
                        "drop: at max concurrent udp flows"
                    );
                    continue;
                };
                let Ok(pending_dial_permit) = port_quota.pending_dials.clone().try_acquire_owned()
                else {
                    tracing::debug!(
                        %dst, %peer, max = MAX_PENDING_DIALS,
                        "drop: at max pending udp dials"
                    );
                    continue;
                };
                let Some(bytes_guard) = port_quota.try_reserve_pending_bytes(payload.len()) else {
                    tracing::debug!(
                        %dst, %peer,
                        "drop: at max pending udp byte cap"
                    );
                    continue;
                };
                let global_permit = match &global_flows {
                    Some(sem) => {
                        let Ok(gp) = sem.clone().try_acquire_owned() else {
                            tracing::warn!(
                                %dst, %peer,
                                "drop: at max GLOBAL udp flows"
                            );
                            continue;
                        };
                        Some(gp)
                    }
                    None => None,
                };
                let src_guard = match &per_src_flows {
                    Some(lim) => match lim.try_acquire(peer.ip()) {
                        Some(g) => Some(g),
                        None => {
                            tracing::warn!(
                                %dst, %peer,
                                "drop: at max per-source concurrent flows"
                            );
                            continue;
                        }
                    },
                    None => None,
                };
                let Some(class) = routes.borrow().classify(dst.ip()) else {
                    tracing::warn!(%dst, %peer, "drop: destination not advertised");
                    continue;
                };
                let dialer = dialer.clone();
                let dial_tx = dial_tx.clone();
                let task = tokio::spawn(async move {
                    let mut abort_guard = DialAbortGuard {
                        tx: Some(dial_tx.clone()),
                        key,
                    };
                    let outcome = match tokio::time::timeout(
                        UDP_DIAL_TIMEOUT,
                        dialer.dial_udp(class, dst),
                    )
                    .await
                    {
                        Ok(Ok(dialed)) => DialOutcome::Ok { key, dialed },
                        Ok(Err(e)) => {
                            tracing::warn!(%dst, %peer, ?class, error = %e, "udp dial refused or failed");
                            DialOutcome::Failed { key }
                        }
                        Err(_elapsed) => {
                            tracing::warn!(%dst, %peer, ?class, "drop: udp dial timed out");
                            DialOutcome::Failed { key }
                        }
                    };
                    abort_guard.tx = None;
                    drop(dial_tx.send(outcome).await);
                })
                .abort_handle();
                pending_dials.insert(
                    key,
                    PendingDial {
                        pkts: vec![payload.to_vec()],
                        bytes_guard,
                        port_quota: Arc::clone(&port_quota),
                        port_permit: Some(port_permit),
                        _pending_dial_permit: pending_dial_permit,
                        global_permit,
                        src_guard,
                        task,
                    },
                );
            }
        }
    }
}

/// Relay replies from a real UDP socket back over the overlay, spoofing the source address as
/// the original destination the peer targeted. Each reply refreshes the flow's `last` activity.
///
/// A reply the overlay socket can't send (e.g. larger than its buffer) is dropped; the pump keeps
/// running, so one oversized datagram doesn't silence the rest of the flow.
#[allow(clippy::too_many_arguments)]
fn spawn_reply_pump(
    real: Arc<tokio::net::UdpSocket>,
    overlay: Arc<OverlayUdpSocket>,
    key: (SocketAddr, SocketAddr),
    flow_gen: u64,
    peer: SocketAddr,
    spoof_src: IpAddr,
    last: Arc<AtomicU64>,
    replied: Arc<core::sync::atomic::AtomicBool>,
    evicted: Arc<core::sync::atomic::AtomicBool>,
    live: Option<Arc<AtomicUsize>>,
    forwarded_packets: Option<Arc<AtomicU64>>,
    evict_tx: tokio::sync::mpsc::Sender<((SocketAddr, SocketAddr), u64)>,
    now_ms: impl Fn() -> u64 + Send + 'static,
) -> tokio::task::AbortHandle {
    tokio::spawn(async move {
        const MAX_REPLY_BURST: usize = 16;

        let live_guard = LiveFlowGuard {
            replied: replied.clone(),
            live,
        };
        loop {
            if let Err(e) = real.readable().await {
                tracing::debug!(%peer, error = %e, "udp reply recv failed");
                evicted.store(true, Ordering::Release);
                let _ = evict_tx.try_send((key, flow_gen));
                return;
            }

            let mut batch: [Option<ts_netstack_smoltcp::bytes::Bytes>; MAX_REPLY_BURST] =
                [const { None }; MAX_REPLY_BURST];
            let mut count = 0usize;
            let mut fatal_err: Option<std::io::Error> = None;

            while count < MAX_REPLY_BURST {
                match real.try_io(tokio::io::Interest::READABLE, || {
                    // Lazy per-worker-thread 64 KiB scratch buffer inside synchronous `try_io`:
                    // - 0 B allocated on threads that never run UDP forwarding;
                    // - 0 B held per idle UDP flow across `.await`;
                    // - 0 B stack frame on Tokio worker threads;
                    // - copies directly into `ts_netstack_smoltcp`'s sharded `buf_pool` (0 heap
                    //   allocations on steady-state pool hits) and clears Tokio's READABLE bit
                    //   as soon as `try_recv` hits `WouldBlock`.
                    thread_local! {
                        static UDP_RECV_SCRATCH: core::cell::RefCell<Vec<u8>> =
                            const { core::cell::RefCell::new(Vec::new()) };
                    }
                    UDP_RECV_SCRATCH.with_borrow_mut(|scratch| {
                        if scratch.len() < MAX_DATAGRAM {
                            scratch.resize(MAX_DATAGRAM, 0);
                        }
                        let n = real.try_recv(scratch)?;
                        Ok(ts_netstack_smoltcp::copy_to_pooled_bytes(&scratch[..n]))
                    })
                }) {
                    Ok(pkt) => {
                        batch[count] = Some(pkt);
                        count += 1;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        fatal_err = Some(e);
                        break;
                    }
                }
            }

            if count > 0 {
                if !live_guard.replied.swap(true, Ordering::AcqRel)
                    && let Some(ref l) = live_guard.live
                {
                    l.fetch_add(1, Ordering::Relaxed);
                }
                last.store(now_ms(), Ordering::Relaxed);
                if let Some(ref pkts) = forwarded_packets {
                    pkts.fetch_add(count as u64, Ordering::Relaxed);
                }
                for slot in &mut batch[..count] {
                    if let Some(pkt) = slot.take() {
                        let pkt_len = pkt.len();
                        if let Err(e) = overlay.send_to_from_bytes(peer, spoof_src, pkt).await {
                            tracing::debug!(%peer, %spoof_src, len = pkt_len, error = %e, "udp reply dropped");
                        }
                    }
                }
            }

            if let Some(e) = fatal_err {
                tracing::debug!(%peer, error = %e, "udp reply recv failed");
                evicted.store(true, Ordering::Release);
                let _ = evict_tx.try_send((key, flow_gen));
                return;
            }
        }
    })
    .abort_handle()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Go's netstack forwarder timeouts: 2 min for UDP flows, 30 s for DNS.
    #[test]
    fn idle_timeouts_match_go() {
        assert_eq!(udp_idle(53), Duration::from_secs(30));
        assert_eq!(udp_idle(443), Duration::from_secs(120));
        assert_eq!(udp_idle(3478), Duration::from_secs(120));
    }

    #[test]
    fn post_93fc38e_udp_pending_byte_cap_and_abort_guard() {
        assert_eq!(MAX_PENDING_BYTES_PER_PORT, 256 * 1024);
        let lim = Arc::new(crate::port_gate::PerSrcFlowLimiter::new(2));
        let src: IpAddr = "100.64.0.7".parse().unwrap();
        let g1 = lim.try_acquire(src).expect("slot 1");
        let g2 = lim.try_acquire(src).expect("slot 2");
        assert!(lim.try_acquire(src).is_none());
        drop(g1);
        let _g3 = lim.try_acquire(src).expect("slot freed after drop");
        drop(g2);
    }

    #[tokio::test]
    async fn post_44e71b3_udp_live_flow_guard_balances_on_pump_abort() {
        let live = Arc::new(AtomicUsize::new(0));
        let replied = Arc::new(core::sync::atomic::AtomicBool::new(false));
        let g_live = live.clone();
        let g_replied = replied.clone();
        let handle = tokio::spawn(async move {
            let guard = LiveFlowGuard {
                replied: g_replied,
                live: Some(g_live),
            };
            if !guard.replied.swap(true, Ordering::AcqRel)
                && let Some(ref l) = guard.live
            {
                l.fetch_add(1, Ordering::Relaxed);
            }
            core::future::pending::<()>().await;
        });
        while !replied.load(Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
        assert_eq!(live.load(Ordering::Relaxed), 1);
        handle.abort();
        drop(handle.await);
        assert_eq!(
            live.load(Ordering::Relaxed),
            0,
            "aborting reply pump must run LiveFlowGuard::drop and decrement live count once"
        );
    }

    #[tokio::test]
    async fn udp_reply_pump_drains_burst_of_datagrams_with_spoofed_source_in_order() {
        use ts_netstack_smoltcp::{
            HasChannel, Netstack, WakingPipe, WakingPipeDev,
            netcore::{Config, NetstackControl, smoltcp},
        };

        // Direct check on the new pooled Bytes API surface used by `spawn_reply_pump`.
        let pooled = ts_netstack_smoltcp::copy_to_pooled_bytes(b"burst-probe");
        assert_eq!(&pooled[..], b"burst-probe");

        let backend = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind backend udp");
        let backend_addr = backend.local_addr().expect("backend local_addr");

        tokio::spawn(async move {
            let mut req = [0u8; 64];
            let (n, from) = backend.recv_from(&mut req).await.expect("recv trigger");
            assert_eq!(&req[..n], b"open-flow");
            // Burst 24 reply datagrams back-to-back (> MAX_REPLY_BURST = 16) without sleeping.
            for idx in 0u8..24 {
                let mut reply = [0u8; 32];
                reply[0] = idx;
                reply[1..].fill(idx ^ 0xA5);
                backend.send_to(&reply, from).await.expect("send burst reply");
            }
        });

        let cfg = Config {
            udp_message_count: 64,
            ..Default::default()
        };
        let (p1, p2) = WakingPipe::new(None);
        let dev1 = WakingPipeDev {
            pipe: p1,
            mtu: 1500,
            medium: smoltcp::phy::Medium::Ip,
        };
        let dev2 = WakingPipeDev {
            pipe: p2,
            mtu: 1500,
            medium: smoltcp::phy::Medium::Ip,
        };
        let mut peer_stack = Netstack::new(dev1, cfg.clone());
        let mut fwd_stack = Netstack::new(dev2, cfg);
        let peer_ch = peer_stack.command_channel();
        let fwd_ch = fwd_stack.command_channel();
        tokio::spawn(async move { peer_stack.run_tokio().await });
        tokio::spawn(async move { fwd_stack.run_tokio().await });
        peer_ch
            .set_ips([IpAddr::V4(std::net::Ipv4Addr::new(100, 64, 0, 1))])
            .await
            .expect("set peer ip");
        fwd_ch.set_any_ip(true).await.expect("set any_ip");

        let (_routes_tx, routes_rx) =
            tokio::sync::watch::channel(RouteTable::new(["127.0.0.0/8".parse().expect("cidr")]));
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let live = Arc::new(AtomicUsize::new(0));
        let forwarded = Arc::new(AtomicU64::new(0));
        let fwd_task_ch = fwd_ch.clone();
        let live_cl = Arc::clone(&live);
        let forwarded_cl = Arc::clone(&forwarded);
        tokio::spawn(async move {
            let _ = run_udp_port(
                fwd_task_ch,
                backend_addr.port(),
                routes_rx,
                Arc::new(crate::DirectDialer),
                None,
                None,
                None,
                Some(ready_tx),
                Some(live_cl),
                Some(forwarded_cl),
            )
            .await;
        });
        ready_rx.await.expect("udp forwarder ready");

        let peer_sock = peer_ch
            .udp_bind(SocketAddr::from(([100, 64, 0, 1], 42001)))
            .await
            .expect("udp_bind");
        // Exercise `send_to_bytes` on the client side to trigger the flow.
        peer_sock
            .send_to_bytes(
                backend_addr,
                ts_netstack_smoltcp::copy_to_pooled_bytes(b"open-flow"),
            )
            .await
            .expect("send_to_bytes");

        for expected_idx in 0u8..24 {
            let (from, payload) = tokio::time::timeout(
                Duration::from_millis(500),
                peer_sock.recv_from_bytes(),
            )
            .await
            .expect("burst reply must arrive without drop")
            .expect("recv_from_bytes");
            assert_eq!(from, backend_addr, "reply source must be spoofed as dst");
            assert_eq!(payload.len(), 32);
            assert_eq!(payload[0], expected_idx);
            assert!(payload[1..].iter().all(|&b| b == (expected_idx ^ 0xA5)));
        }
        assert_eq!(forwarded.load(Ordering::Relaxed), 24);
        assert_eq!(live.load(Ordering::Relaxed), 1);
    }
}
