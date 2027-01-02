//! Underlay socket binding, buffer tuning, receive batch state, and socket helper utilities.

use ts_packet::PacketMut;

use super::*;

/// Maximum UDP datagram we will read. Tailscale uses 1280-byte WireGuard MTU; round up for
/// disco and headers.
pub(super) const RECV_BUF: usize = crate::receive_batch::BUFFER_LEN;

/// A WireGuard datagram received from a peer over a confirmed direct path, tagged with the
/// disco key of the peer it came from (resolved to a [`NodePublicKey`] by the caller).
#[derive(Debug)]
pub struct ReceivedData {
    /// The disco key of the sender (the magicsock identity; the route layer maps this to a
    /// node/peer id).
    pub from_disco: DiscoPublicKey,
    /// The source address the datagram arrived from.
    pub from_addr: SocketAddr,
    /// The WireGuard datagram payload.
    pub data: PacketMut,
}

pub(super) type LastActivityRing = (
    [Option<(DiscoPublicKey, SocketAddr, Option<IpAddr>, Instant)>; 16],
    usize,
);

pub(super) struct ReceiveState {
    pub(super) connected: Option<mpsc::Receiver<crate::connected::Received>>,
    pub(super) pending: VecDeque<crate::receive_batch::Datagram>,
    /// Reusable flat buffer populated directly by non-blocking kernel `recvmmsg` burst drains,
    /// avoiding `Vec<Datagram>` -> `VecDeque<Datagram>` double-copying on the steady-state hot path.
    pub(super) batch_scratch: Vec<crate::receive_batch::Datagram>,
    pub(super) ready: VecDeque<ReceivedData>,
    /// Control-frame demux error encountered after `ready` items and BEFORE remaining `pending` items.
    pub(super) pending_error: Option<Error>,
    /// Kernel recv syscall error encountered AFTER datagrams already staged into `batch_scratch`.
    pub(super) pending_recv_error: Option<Error>,
    pub(super) receiver: Option<crate::receive_batch::Receiver>,
    /// Reused watch subscription for this queue's `UdpSocket` (avoids per-batch `watch::subscribe()`
    /// while never retaining a cloned `Arc<UdpSocket>` across calls, preserving rebind semantics).
    pub(super) rebound: tokio::sync::watch::Receiver<Option<Arc<UdpSocket>>>,
    /// 16-slot ring throttling `record_pending_udp_rx_with_local_ip` (`self.paths` lock) to once
    /// per 250 ms per `(peer, from, local_ip)` while silent-disco is active without multi-peer thrashing.
    pub(super) last_activity: LastActivityRing,
    /// Bounds consecutive `connected` channel drains so a flooding connected-socket peer cannot
    /// starve the shared UDP socket (STUN, Disco, and non-connected peers).
    #[cfg_attr(
        not(any(target_vendor = "apple", target_os = "linux")),
        allow(dead_code)
    )]
    pub(super) connected_streak: u8,
    pub(super) sock_gro: Arc<AtomicBool>,
    pub(super) udp_gro: bool,
    pub(super) ordinary_buffer: Vec<u8>,
}

impl ReceiveState {
    pub(super) fn new_with_gro_budget(
        connected: Option<mpsc::Receiver<crate::connected::Received>>,
        rebound: tokio::sync::watch::Receiver<Option<Arc<UdpSocket>>>,
        sock_gro: Arc<AtomicBool>,
        udp_gro: bool,
        queue_count: usize,
        gro_budget: Option<Arc<crate::receive_batch::GroSlotBudget>>,
    ) -> Self {
        Self {
            connected,
            pending: VecDeque::new(),
            batch_scratch: Vec::new(),
            ready: VecDeque::new(),
            pending_error: None,
            pending_recv_error: None,
            udp_gro,
            ordinary_buffer: Vec::new(),
            receiver: crate::receive_batch::enabled().then(|| {
                crate::receive_batch::Receiver::with_gro_budget(udp_gro, queue_count, gro_budget)
            }),
            rebound,
            last_activity: ([None; 16], 0),
            connected_streak: 0,
            sock_gro,
        }
    }
}

pub(super) const SILENT_DISCO_ACTIVITY_THROTTLE: Duration = Duration::from_millis(250);
#[cfg_attr(
    not(any(target_vendor = "apple", target_os = "linux")),
    allow(dead_code)
)]
pub(super) const MAX_CONNECTED_STREAK: u8 = 4;

#[derive(Default)]
pub(super) struct BatchDemuxCache {
    pub(super) last_peer: Option<(SocketAddr, DiscoPublicKey)>,
    pub(super) deferred_activity: Option<(DiscoPublicKey, SocketAddr, Option<IpAddr>)>,
    pub(super) last_activity: LastActivityRing,
    pub(super) extra_ready: std::collections::VecDeque<ReceivedData>,
}

pub(super) trait ExtraReadyQueue {
    fn drain_extra_into(&mut self, dst: &mut std::collections::VecDeque<ReceivedData>);
}

impl ExtraReadyQueue for () {
    #[inline]
    fn drain_extra_into(&mut self, _dst: &mut std::collections::VecDeque<ReceivedData>) {}
}

impl ExtraReadyQueue for BatchDemuxCache {
    #[inline]
    fn drain_extra_into(&mut self, dst: &mut std::collections::VecDeque<ReceivedData>) {
        if !self.extra_ready.is_empty() {
            dst.append(&mut self.extra_ready);
        }
    }
}

pub(super) const MAX_DEMUX_BATCH: usize = 128;

pub(super) async fn demux_receive_batch_into_with<
    C: ExtraReadyQueue + Send,
    F: core::future::Future<Output = (Result<Option<ReceivedData>, Error>, C)> + Send,
>(
    state: &mut ReceiveState,
    out: &mut Vec<ReceivedData>,
    mut ctx: C,
    mut demux: impl FnMut(crate::receive_batch::Datagram, C) -> F + Send,
) -> (Result<(), Error>, C) {
    for _ in 0..MAX_DEMUX_BATCH {
        let Some(datagram) = state.pending.pop_front() else {
            break;
        };
        let (res, next_ctx) = demux(datagram, ctx).await;
        ctx = next_ctx;
        match res {
            Ok(Some(data)) => {
                state.ready.push_back(data);
                ctx.drain_extra_into(&mut state.ready);
            }
            Ok(None) => {
                ctx.drain_extra_into(&mut state.ready);
            }
            Err(error) if !state.ready.is_empty() => {
                // Deliver data preceding a failing control frame before reporting its error.
                state.pending_error = Some(error);
                break;
            }
            Err(error) => return (Err(error), ctx),
        }
    }
    out.reserve(state.ready.len());
    out.extend(state.ready.drain(..));
    (Ok(()), ctx)
}

#[cfg(test)]
pub(super) async fn demux_receive_batch<
    F: core::future::Future<Output = Result<Option<ReceivedData>, Error>> + Send,
>(
    state: &mut ReceiveState,
    mut demux: impl FnMut(crate::receive_batch::Datagram) -> F + Send,
) -> Result<Vec<ReceivedData>, Error> {
    let mut out = Vec::new();
    demux_receive_batch_into_with(state, &mut out, (), move |d, ()| {
        let fut = demux(d);
        async move { (fut.await, ()) }
    })
    .await
    .0?;
    Ok(out)
}

/// Per-peer path map paired with O(1) `inactive_disco -> active_disco`,
/// `candidate_addr -> active_discos` reverse indices, and an O(1)
/// `pending_udp_rx_count` tracker so pre-AEAD checks, anti-squatting, and silent-disco confirmations
/// never scan all peers under `self.paths`.
#[derive(Default)]
pub(super) struct PathTable {
    by_active: HashMap<DiscoPublicKey, PeerPaths>,
    inactive_to_active: HashMap<DiscoPublicKey, DiscoPublicKey>,
    candidate_owners: HashMap<SocketAddr, std::collections::HashSet<DiscoPublicKey>>,
    peer_candidate_cache: HashMap<DiscoPublicKey, Vec<SocketAddr>>,
    pending_udp_rx_count: usize,
}

impl core::ops::Deref for PathTable {
    type Target = HashMap<DiscoPublicKey, PeerPaths>;

    fn deref(&self) -> &Self::Target {
        &self.by_active
    }
}

impl PathTable {
    pub(super) fn get_mut(&mut self, key: &DiscoPublicKey) -> Option<&mut PeerPaths> {
        self.by_active.get_mut(key)
    }

    pub(super) fn entry_or_insert_with(
        &mut self,
        key: DiscoPublicKey,
        f: impl FnOnce() -> PeerPaths,
    ) -> &mut PeerPaths {
        self.by_active.entry(key).or_insert_with(f)
    }

    pub(super) fn iter_mut(
        &mut self,
    ) -> std::collections::hash_map::IterMut<'_, DiscoPublicKey, PeerPaths> {
        self.by_active.iter_mut()
    }

    pub(super) fn values_mut(
        &mut self,
    ) -> std::collections::hash_map::ValuesMut<'_, DiscoPublicKey, PeerPaths> {
        self.by_active.values_mut()
    }

    pub(super) fn inactive_owner(&self, key: &DiscoPublicKey) -> Option<&PeerPaths> {
        let active = self.inactive_to_active.get(key)?;
        self.by_active.get(active)
    }

    pub(super) fn inactive_owner_key(&self, key: &DiscoPublicKey) -> Option<DiscoPublicKey> {
        let &active = self.inactive_to_active.get(key)?;
        self.by_active.contains_key(&active).then_some(active)
    }

    pub(super) fn inactive_owner_mut_with_key(
        &mut self,
        key: &DiscoPublicKey,
    ) -> Option<(DiscoPublicKey, &mut PeerPaths)> {
        let &active = self.inactive_to_active.get(key)?;
        let pp = self.by_active.get_mut(&active)?;
        Some((active, pp))
    }

    pub(super) fn contains_inactive(&self, key: &DiscoPublicKey) -> bool {
        self.inactive_to_active.contains_key(key)
    }

    pub(super) fn set_inactive_for(
        &mut self,
        active: DiscoPublicKey,
        inactive: Option<DiscoPublicKey>,
    ) {
        if !self.by_active.contains_key(&active) {
            return;
        }
        if let Some(prev) = self
            .by_active
            .get(&active)
            .and_then(PeerPaths::inactive_disco)
            && self.inactive_to_active.get(&prev) == Some(&active)
        {
            self.inactive_to_active.remove(&prev);
        }
        if let Some(inact) = inactive
            && let Some(prev_active) = self.inactive_to_active.insert(inact, active)
            && prev_active != active
            && let Some(prev_pp) = self.by_active.get_mut(&prev_active)
            && prev_pp.inactive_disco() == Some(inact)
        {
            prev_pp.set_inactive_disco(None);
        }
        if let Some(pp) = self.by_active.get_mut(&active) {
            pp.set_inactive_disco(inactive);
        }
    }

    pub(super) fn candidate_owners_for(
        &self,
        addr: &SocketAddr,
    ) -> Option<&std::collections::HashSet<DiscoPublicKey>> {
        self.candidate_owners.get(addr)
    }

    pub(super) fn has_any_pending_udp_rx(&self) -> bool {
        self.pending_udp_rx_count > 0
    }

    pub(super) fn has_any_unanswered_direct_tx(&self) -> bool {
        self.by_active
            .values()
            .any(PeerPaths::has_unanswered_direct_tx)
    }

    pub(super) fn has_any_probe_maintenance(
        &self,
        now: Instant,
        allow_degraded_verify: bool,
    ) -> bool {
        self.by_active
            .values()
            .any(|pp| pp.has_probe_maintenance(now, allow_degraded_verify))
    }

    pub(super) fn set_pending_udp_rx_count(&mut self, count: usize) {
        self.pending_udp_rx_count = count;
    }

    pub(super) fn note_pending_udp_rx_delta(&mut self, had_before: bool, has_after: bool) {
        match (had_before, has_after) {
            (false, true) => {
                self.pending_udp_rx_count = self.pending_udp_rx_count.saturating_add(1);
            }
            (true, false) => {
                self.pending_udp_rx_count = self.pending_udp_rx_count.saturating_sub(1);
            }
            _ => {}
        }
    }

    pub(super) fn invalidate_all_best(&mut self) -> bool {
        let mut had_any = false;
        for pp in self.by_active.values_mut() {
            if pp.invalidate_best() {
                had_any = true;
            }
        }
        self.pending_udp_rx_count = 0;
        had_any
    }

    pub(super) fn disarm_all_transient_probe_state(&mut self) {
        for pp in self.by_active.values_mut() {
            pp.disarm_transient_probe_state();
        }
    }

    pub(super) fn set_all_heartbeat_disabled(&mut self, disabled: bool) {
        for pp in self.by_active.values_mut() {
            pp.set_heartbeat_disabled(disabled);
        }
        if !disabled {
            self.pending_udp_rx_count = 0;
        }
    }

    pub(super) fn sync_peer_candidates(&mut self, active: DiscoPublicKey) {
        let old = self
            .peer_candidate_cache
            .remove(&active)
            .unwrap_or_default();
        for addr in old {
            if let Some(owners) = self.candidate_owners.get_mut(&addr) {
                owners.remove(&active);
                if owners.is_empty() {
                    self.candidate_owners.remove(&addr);
                }
            }
        }
        if let Some(pp) = self.by_active.get(&active) {
            let cur = pp.candidate_addrs();
            for &addr in &cur {
                self.candidate_owners
                    .entry(addr)
                    .or_default()
                    .insert(active);
            }
            if !cur.is_empty() {
                self.peer_candidate_cache.insert(active, cur);
            }
        }
    }

    pub(super) fn detach_transferred_inactive_disco(
        &mut self,
        transferred: &std::collections::HashSet<DiscoPublicKey>,
    ) {
        let mut delta_removed = 0usize;
        for (active, pp) in &mut self.by_active {
            if let Some(inact) = pp.inactive_disco()
                && transferred.contains(&inact)
            {
                pp.set_inactive_disco(None);
                if self.inactive_to_active.get(&inact) == Some(active) {
                    self.inactive_to_active.remove(&inact);
                }
            }
            if pp
                .confirmed_by()
                .is_some_and(|cb| transferred.contains(&cb))
            {
                let had_before = pp.has_pending_udp_rx();
                pp.invalidate_disco_path();
                if had_before && !pp.has_pending_udp_rx() {
                    delta_removed = delta_removed.saturating_add(1);
                }
            }
        }
        self.pending_udp_rx_count = self.pending_udp_rx_count.saturating_sub(delta_removed);
        self.inactive_to_active
            .retain(|inact, _| !transferred.contains(inact));
    }

    pub(super) fn insert_active(&mut self, active: DiscoPublicKey, mut pp: PeerPaths) {
        if let Some(old_pp) = self.by_active.get(&active) {
            if old_pp.has_pending_udp_rx() {
                self.pending_udp_rx_count = self.pending_udp_rx_count.saturating_sub(1);
            }
            if let Some(old) = old_pp.inactive_disco()
                && self.inactive_to_active.get(&old) == Some(&active)
            {
                self.inactive_to_active.remove(&old);
            }
        }
        if pp.has_pending_udp_rx() {
            self.pending_udp_rx_count = self.pending_udp_rx_count.saturating_add(1);
        }
        if let Some(inact) = pp.inactive_disco() {
            pp.set_inactive_disco(Some(inact));
            if let Some(prev_active) = self.inactive_to_active.insert(inact, active)
                && prev_active != active
                && let Some(prev_pp) = self.by_active.get_mut(&prev_active)
                && prev_pp.inactive_disco() == Some(inact)
            {
                prev_pp.set_inactive_disco(None);
            }
        }
        self.by_active.insert(active, pp);
        self.sync_peer_candidates(active);
    }

    pub(super) fn remove_active(&mut self, active: &DiscoPublicKey) -> Option<PeerPaths> {
        let removed = self.by_active.remove(active)?;
        if removed.has_pending_udp_rx() {
            self.pending_udp_rx_count = self.pending_udp_rx_count.saturating_sub(1);
        }
        if let Some(prev) = removed.inactive_disco()
            && self.inactive_to_active.get(&prev) == Some(active)
        {
            self.inactive_to_active.remove(&prev);
        }
        self.sync_peer_candidates(*active);
        Some(removed)
    }

    pub(super) fn retain_active(
        &mut self,
        mut keep: impl FnMut(&DiscoPublicKey, &mut PeerPaths) -> bool,
    ) {
        let inactive_idx = &mut self.inactive_to_active;
        let candidate_owners = &mut self.candidate_owners;
        let peer_candidate_cache = &mut self.peer_candidate_cache;
        let pending_count = &mut self.pending_udp_rx_count;
        self.by_active.retain(|k, v| {
            let kept = keep(k, v);
            if !kept {
                if v.has_pending_udp_rx() {
                    *pending_count = pending_count.saturating_sub(1);
                }
                if let Some(prev) = v.inactive_disco()
                    && inactive_idx.get(&prev) == Some(k)
                {
                    inactive_idx.remove(&prev);
                }
                if let Some(old_addrs) = peer_candidate_cache.remove(k) {
                    for addr in old_addrs {
                        if let Some(owners) = candidate_owners.get_mut(&addr) {
                            owners.remove(k);
                            if owners.is_empty() {
                                candidate_owners.remove(&addr);
                            }
                        }
                    }
                }
            }
            kept
        });
        let by_active = &self.by_active;
        self.inactive_to_active.retain(|inact, active| {
            by_active.get(active).and_then(PeerPaths::inactive_disco) == Some(*inact)
        });
    }
}

/// Shared, per-peer path state keyed by the peer's disco key.
pub(super) type Paths = Arc<Mutex<PathTable>>;

/// Cap on the number of outstanding (unanswered) STUN Binding Requests we track at once.
///
/// Each in-flight request holds a transaction id we will accept a response for; bounding the set
/// stops an attacker who can make us probe (or a misbehaving prober loop) from growing the map
/// without limit. When the cap is reached after pruning expired entries, a new request is dropped
/// fail-safe (we keep the ones already in flight) rather than evicting a live one.
///
/// Sharing the value 16 with [`MAX_REFLEXIVE_ADDRS`](crate::reflexive::MAX_REFLEXIVE_ADDRS) is a coincidence, not a relation — they bound
/// independent sets (outstanding requests vs. learned reflexive addresses); do not unify them.
pub(super) const MAX_STUN_IN_FLIGHT: usize = 16;

/// Re-ping a confirmed peer-relay path once it is within this much of its trust expiring.
///
/// Same lead, and the same reasoning, as the direct path's `REFRESH_BEFORE_EXPIRY`: the relay path
/// is trusted for [`TRUST_DURATION`][crate::TRUST_DURATION] (6.5s) after a relayed pong, and the
/// prober runs on `ts_runtime::direct::PING_INTERVAL` (2s), so a 3.5s lead leaves room for a ping
/// *and* its pong to land before trust lapses. Without it the path would flap peer-relay↔DERP every
/// trust window.
pub(super) const RELAY_REFRESH_LEAD: Duration = Duration::from_millis(3500);

/// How long an outstanding STUN transaction id stays valid. A response arriving after this is
/// treated as stale/spoofed (its txid is pruned before lookup) and learns nothing. Bounds how
/// long a transaction id is a usable injection target.
pub(super) const STUN_TX_TTL: Duration = Duration::from_secs(5);

/// At most one warning per this window for disco pongs that failed to send; the rest go to debug
/// and are counted in the next warning. A peer pings an unreachable candidate every few seconds,
/// so a line per failure would flood the log. This throttle is ours, not Go's: Go logs every
/// failure (`sendDiscoMessage`, `wgengine/magicsock/magicsock.go:2076-2078`) and tailscaled's
/// `RateLimitedFn` (`cmd/tailscaled/tailscaled.go:509`) exempts every `"magicsock: disco: "`
/// line (`types/logger/logger.go:142`); tsnet applies no limiter at all. Go also skips the log
/// while `networkDown()`; the engine has no link-monitor signal, so it does not.
pub(super) const PONG_SEND_FAILURE_LOG_WINDOW: Duration = Duration::from_secs(60);

/// Time-based budget for one repeated warning: the first failure warns, later ones inside
/// [`PONG_SEND_FAILURE_LOG_WINDOW`] are only counted.
#[derive(Debug, Default)]
pub(super) struct WarnBudget {
    pub(super) last_warned: Option<Instant>,
    pub(super) suppressed: u64,
}

impl WarnBudget {
    /// Record one failure at `now`. Returns `Some(suppressed)` (failures since the last warning)
    /// when this one should be logged as a warning, `None` when it is inside the window.
    pub(super) fn admit(&mut self, now: Instant, window: Duration) -> Option<u64> {
        if self
            .last_warned
            .is_some_and(|t| now.saturating_duration_since(t) < window)
        {
            self.suppressed += 1;
            return None;
        }
        self.last_warned = Some(now);
        Some(core::mem::take(&mut self.suppressed))
    }
}

/// Acquire a [`Mutex`] guard, recovering from poisoning instead of propagating the panic.
///
/// These locks guard plain maps/sets with no cross-field invariant that a mid-update panic could
/// leave half-applied, so recovering the inner data is safe. Recovering (rather than `.unwrap()`)
/// is the anti-leak-safe choice: a single panic while a guard is held must not poison the lock and
/// cascade-kill every other task that touches it (the pinger, the DERP relay demux, the route
/// query) — that would take the whole dataplane down instead of failing closed to DERP.
pub(super) fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Netns-scoped exclusive advisory lock held for the lifetime of a Linux multi-queue
/// `SO_REUSEPORT` socket group so two concurrent [`MagicSock`] / `keelscaled` instances can never
/// pass `probe_exclusive_udp_port` in lockstep (TOCTOU) and share an `SO_REUSEPORT` group.
pub(super) struct PortLockGuard {
    #[cfg(target_os = "linux")]
    _sock: std::os::unix::net::UnixDatagram,
}

impl Drop for PortLockGuard {
    fn drop(&mut self) {}
}

#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub(super) fn linux_port_lock_name(euid: u32, port: u16) -> String {
    format!("keelscale-udp-port:{euid}:{port}")
}

#[cfg(target_os = "linux")]
fn acquire_linux_port_lock(port: u16) -> std::io::Result<Option<PortLockGuard>> {
    use std::os::{
        linux::net::SocketAddrExt as _,
        unix::net::{SocketAddr as UnixSocketAddr, UnixDatagram},
    };

    if port == 0 {
        return Ok(None);
    }
    // SAFETY: `geteuid(2)` is thread-safe, takes no arguments, and always succeeds. Scoping the
    // abstract `AF_UNIX` lock by effective UID mirrors Linux `SO_REUSEPORT`'s `uid_eq` boundary
    // 1:1 so an unprivileged different-UID local user cannot squat another UID's port lock.
    let euid = unsafe { libc::geteuid() };
    let name = linux_port_lock_name(euid, port);
    let addr = UnixSocketAddr::from_abstract_name(name.as_bytes())?;
    match UnixDatagram::bind_addr(&addr) {
        Ok(sock) => Ok(Some(PortLockGuard { _sock: sock })),
        Err(err) if err.kind() == std::io::ErrorKind::AddrInUse => Err(err),
        Err(err) => {
            tracing::debug!(error = %err, port, "magicsock: abstract AF_UNIX bind skipped; continuing");
            Ok(None)
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn acquire_linux_port_lock(_port: u16) -> std::io::Result<Option<PortLockGuard>> {
    Ok(None)
}

pub(super) type BoundUnderlayGroup = (Vec<(UdpSocket, bool)>, Option<PortLockGuard>);

/// Bind a fresh underlay UDP socket group (`1..=MAX_UDP_QUEUES`) for [`MagicSock::rebind`],
/// preferring `prefer_port` (so the advertised endpoint stays stable across a link change) and
/// falling back to an ephemeral port if it's taken. Honors the same family rule as the original
/// bind: IPv4-only `0.0.0.0` by default (the sacred privacy-proxy invariant), or dual-stack `[::]`
/// with an inert IPv4 fallback when `want_v6`.
pub(super) async fn rebind_socket_group(
    prefer_port: u16,
    want_v6: bool,
    connected_reuse_port: bool,
    queues: usize,
) -> std::io::Result<BoundUnderlayGroup> {
    use core::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
    let bind = |a| bind_underlay_group(a, connected_reuse_port, queues);

    // IPv4-only default — byte-for-byte the historical family.
    if !want_v6 {
        let v4 = |port| SocketAddr::from((Ipv4Addr::UNSPECIFIED, port));
        return match bind(v4(prefer_port)).await {
            Ok(s) => Ok(s),
            // Same port taken (or otherwise unbindable): fall back to an ephemeral port.
            Err(_) if prefer_port != 0 => bind(v4(0)).await,
            Err(e) => Err(e),
        };
    }

    // Dual-stack: try `[::]:prefer_port`, then `[::]:0`, then the inert IPv4 fallback (a host with
    // IPv6 disabled at the kernel) — mirroring `direct.rs::bind_underlay_addr`'s posture.
    let v6 = |port| SocketAddr::from((Ipv6Addr::UNSPECIFIED, port));
    if let Ok(s) = bind(v6(prefer_port)).await {
        return Ok(s);
    }
    if prefer_port != 0
        && let Ok(s) = bind(v6(0)).await
    {
        return Ok(s);
    }
    let v4 = |port| SocketAddr::from((Ipv4Addr::UNSPECIFIED, port));
    if prefer_port != 0
        && let Ok(s) = bind(v4(prefer_port)).await
    {
        return Ok(s);
    }
    bind(v4(0)).await
}

/// Canonicalize IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) back into plain `SocketAddr::V4`
/// so kernel dual-stack `[::]` sockets match `addr_to_disco` / SSRF filters / Disco pong src keys.
pub(crate) fn canonical_socket_addr(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

/// Apply `SO_MARK = 0x90000` on Linux underlay sockets so kernel RPDB rules (`fwmark 0x90000/0xff0000`)
/// bypass `table 5280`. Best-effort so unprivileged environments continue cleanly.
#[cfg(target_os = "linux")]
pub(crate) fn try_set_so_mark(s: &socket2::Socket) {
    const UNDERLAY_FWMARK: u32 = 0x90000;
    if let Err(err) = s.set_mark(UNDERLAY_FWMARK) {
        tracing::debug!(error = %err, mark = UNDERLAY_FWMARK, "magicsock: SO_MARK skipped");
    }
}

/// Apply `SO_USER_COOKIE = 0x90000` (for `pf`/`ipfw` `sockarg` matching) and optional
/// `KEEL_UNDERLAY_FIB` (`SO_SETFIB`) on FreeBSD underlay sockets.
#[cfg(target_os = "freebsd")]
pub(crate) fn try_set_so_mark(s: &socket2::Socket) {
    use std::os::fd::AsRawFd as _;

    let cookie: u32 = 0x90000;
    // SAFETY: `s` is a valid open socket fd and `cookie` is a stack `uint32_t`.
    let rc = unsafe {
        libc::setsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_USER_COOKIE,
            (&raw const cookie).cast(),
            core::mem::size_of::<u32>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        tracing::debug!(error = %err, cookie, "magicsock: SO_USER_COOKIE skipped");
    }

    static UNDERLAY_FIB: std::sync::OnceLock<Option<u32>> = std::sync::OnceLock::new();
    let fib = *UNDERLAY_FIB.get_or_init(|| {
        std::env::var("KEEL_UNDERLAY_FIB")
            .ok()
            .and_then(|v| v.trim().parse::<u32>().ok())
    });
    if let Some(fib) = fib
        && let Err(err) = s.set_fib(fib)
    {
        tracing::debug!(error = %err, fib, "magicsock: SO_SETFIB skipped");
    }
}

#[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
pub(crate) fn try_set_so_mark(_s: &socket2::Socket) {}

/// Verify that an explicit non-zero `addr` is not already occupied by ANY socket (including an
/// existing same-UID `SO_REUSEPORT` group) before opening a new multi-queue `SO_REUSEPORT` group.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn probe_exclusive_udp_port(addr: SocketAddr) -> std::io::Result<()> {
    if addr.port() == 0 {
        return Ok(());
    }
    let domain = socket2::Domain::for_address(addr);
    let s = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    if addr.is_ipv6() {
        s.set_only_v6(false)?;
    }
    s.set_nonblocking(true)?;
    s.bind(&addr.into())?;
    Ok(())
}

/// Bind an underlay socket; with `reuse_port` (connected sockets enabled) it is created
/// `SO_REUSEPORT` so connected per-path sockets can share its port. Returns `(socket, udp_gro)`.
pub(super) fn bind_underlay_sync(
    addr: SocketAddr,
    reuse_port: bool,
) -> std::io::Result<(UdpSocket, bool)> {
    let udp = if reuse_port {
        UdpSocket::from_std(crate::connected::reuse_port_socket(addr)?.into())?
    } else {
        let domain = socket2::Domain::for_address(addr);
        let s = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
        if addr.is_ipv6() {
            // Explicitly enable dual-stack even if host sets `net.ipv6.bindv6only=1`.
            s.set_only_v6(false)?;
        }
        try_set_so_mark(&s);
        s.set_nonblocking(true)?;
        s.bind(&addr.into())?;
        UdpSocket::from_std(s.into())?
    };
    crate::pktinfo::enable_pktinfo(&udp, addr.is_ipv6());
    let udp_gro =
        !reuse_port && crate::receive_batch::enabled() && crate::pktinfo::enable_udp_gro(&udp);
    Ok((udp, udp_gro))
}

#[allow(dead_code)]
pub(super) async fn bind_underlay(
    addr: SocketAddr,
    reuse_port: bool,
) -> std::io::Result<(UdpSocket, bool)> {
    bind_underlay_sync(addr, reuse_port)
}

/// Create a Linux `SO_REUSEPORT` UDP socket WITHOUT `SO_REUSEADDR` (avoiding address-stealing
/// semantics while allowing sibling sockets of this process's multi-queue group to share the port).
///
/// Security boundary note: Linux `SO_REUSEPORT` restricts subsequent binds on the port to
/// processes sharing the same effective UID (`uid_eq`). [`acquire_linux_port_lock`] prevents
/// concurrent `keelscaled` instances from accidentally sharing a port; deployments running
/// untrusted third-party code under the same non-root UID as `keelscaled` can set
/// `KEEL_UDP_QUEUES=1` to force a single non-`SO_REUSEPORT` socket.
#[cfg(target_os = "linux")]
fn linux_reuseport_udp_socket(addr: SocketAddr) -> std::io::Result<socket2::Socket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let s = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    if addr.is_ipv6() {
        s.set_only_v6(false)?;
    }
    s.set_reuse_port(true)?;
    try_set_so_mark(&s);
    s.set_nonblocking(true)?;
    s.bind(&addr.into())?;
    Ok(s)
}

#[cfg(not(target_os = "linux"))]
fn linux_reuseport_udp_socket(addr: SocketAddr) -> std::io::Result<socket2::Socket> {
    crate::connected::reuse_port_socket(addr)
}

fn is_reuseport_unsupported_err(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::Unsupported | std::io::ErrorKind::PermissionDenied
    ) || matches!(
        err.raw_os_error(),
        Some(
            libc::ENOPROTOOPT
                | libc::EOPNOTSUPP
                | libc::EINVAL
                | libc::EPERM
                | libc::ENOSYS
        )
    )
}

/// Bind `1..=MAX_UDP_QUEUES` underlay UDP sockets sharing a single `(IP, port)` via Linux
/// `SO_REUSEPORT` (falling back gracefully to a single socket on non-Linux, when
/// `connected_reuse_port` is active, or if the kernel/sandbox rejects `SO_REUSEPORT`).
/// Every socket in the group receives `SO_MARK`, `IP_PKTINFO`/`IPV6_PKTINFO`, `UDP_GRO`, and
/// queue-partitioned [`per_socket_buffer_size`] tuning.
pub(super) fn bind_underlay_group_sync(
    addr: SocketAddr,
    connected_reuse_port: bool,
    requested_queues: usize,
) -> std::io::Result<BoundUnderlayGroup> {
    let effective_queues = if cfg!(target_os = "linux") && !connected_reuse_port {
        requested_queues.clamp(1, MAX_UDP_QUEUES)
    } else {
        1
    };
    if effective_queues <= 1 {
        let (sock, gro) = bind_underlay_sync(addr, connected_reuse_port)?;
        tune_socket_buffers_for_queues(&sock, 1);
        return Ok((vec![(sock, gro)], None));
    }

    // Atomically lock `addr.port()` across all processes in this Linux netns BEFORE probing and
    // binding `SO_REUSEPORT`, eliminating TOCTOU port-sharing races (`[A-I1]`, `[RT-I1]`).
    let mut port_lock = acquire_linux_port_lock(addr.port())?;
    if addr.port() != 0 {
        probe_exclusive_udp_port(addr)?;
    }

    let mut ephemeral_attempts = 0u8;
    let (primary, bound_addr) = loop {
        let primary =
            match linux_reuseport_udp_socket(addr).and_then(|s| UdpSocket::from_std(s.into())) {
                Ok(s) => s,
                Err(err) if is_reuseport_unsupported_err(&err) => {
                    drop(port_lock);
                    tracing::warn!(
                        %addr,
                        requested_queues = effective_queues,
                        error = %err,
                        "magicsock: SO_REUSEPORT unavailable; falling back to single underlay UDP socket"
                    );
                    let (sock, gro) = bind_underlay_sync(addr, false)?;
                    tune_socket_buffers_for_queues(&sock, 1);
                    return Ok((vec![(sock, gro)], None));
                }
                Err(err) => return Err(err),
            };
        let bound_addr = primary.local_addr()?;
        if addr.port() == 0 && port_lock.is_none() {
            // Ephemeral `:0` resolved to `bound_addr.port()`: hold the netns+euid port lock for
            // its lifetime (retrying `:0` up to 3 times on collision, then falling back cleanly
            // to a single non-`SO_REUSEPORT` socket rather than failing bring-up).
            match acquire_linux_port_lock(bound_addr.port()) {
                Ok(guard) => {
                    port_lock = guard;
                    break (primary, bound_addr);
                }
                Err(err)
                    if err.kind() == std::io::ErrorKind::AddrInUse && ephemeral_attempts < 3 =>
                {
                    ephemeral_attempts += 1;
                    drop(primary);
                    continue;
                }
                Err(err) => {
                    drop(primary);
                    tracing::warn!(
                        %addr,
                        error = %err,
                        "magicsock: ephemeral port lock contested; falling back to single underlay UDP socket"
                    );
                    let (sock, gro) = bind_underlay_sync(addr, false)?;
                    tune_socket_buffers_for_queues(&sock, 1);
                    return Ok((vec![(sock, gro)], None));
                }
            }
        } else {
            break (primary, bound_addr);
        }
    };
    crate::pktinfo::enable_pktinfo(&primary, bound_addr.is_ipv6());
    let batch_on = crate::receive_batch::enabled();
    let gro0 = batch_on && crate::pktinfo::enable_udp_gro(&primary);

    let mut raw_socks = Vec::with_capacity(effective_queues);
    raw_socks.push((primary, gro0));

    for _ in 1..effective_queues {
        let sib_res =
            linux_reuseport_udp_socket(bound_addr).and_then(|s| UdpSocket::from_std(s.into()));
        match sib_res {
            Ok(sib) => {
                if sib.local_addr().ok() != Some(bound_addr) {
                    tracing::warn!(
                        %bound_addr,
                        "magicsock: sibling SO_REUSEPORT socket bound unexpected address; dropping sibling"
                    );
                    break;
                }
                crate::pktinfo::enable_pktinfo(&sib, bound_addr.is_ipv6());
                let gro = batch_on && crate::pktinfo::enable_udp_gro(&sib);
                raw_socks.push((sib, gro));
            }
            Err(err) => {
                tracing::warn!(
                    %bound_addr,
                    attached_queues = raw_socks.len(),
                    requested_queues = effective_queues,
                    error = %err,
                    "magicsock: attaching additional SO_REUSEPORT queue failed; continuing with attached sockets"
                );
                break;
            }
        }
    }
    let actual_queues = raw_socks.len();
    for (sock, _) in &raw_socks {
        tune_socket_buffers_for_queues(sock, actual_queues);
    }
    Ok((raw_socks, port_lock))
}

pub(super) async fn bind_underlay_group(
    addr: SocketAddr,
    connected_reuse_port: bool,
    requested_queues: usize,
) -> std::io::Result<BoundUnderlayGroup> {
    bind_underlay_group_sync(addr, connected_reuse_port, requested_queues)
}

/// Synchronously bind a fresh ephemeral socket group (`port = 0`) matching `old_addr`'s family/IP,
/// retrying up to 2 times (3 attempts total) while holding rejected same-port sockets open if the
/// OS hands back `old_addr.port()`.
pub(super) fn bind_ephemeral_hop_group(
    old_addr: SocketAddr,
    connected_reuse_port: bool,
    queues: usize,
) -> std::io::Result<Option<(BoundUnderlayGroup, SocketAddr)>> {
    let target = SocketAddr::new(old_addr.ip(), 0);
    let mut held_same_port: Vec<BoundUnderlayGroup> = Vec::new();
    for _ in 0..3 {
        let group = match bind_underlay_group_sync(target, connected_reuse_port, queues) {
            Ok(g) => g,
            Err(_) if old_addr.is_ipv6() && old_addr.ip().is_unspecified() => {
                bind_underlay_group_sync(
                    SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
                    connected_reuse_port,
                    queues,
                )?
            }
            Err(e) => return Err(e),
        };
        let bound_addr = group.0[0].0.local_addr()?;
        if bound_addr.port() != 0 && bound_addr.port() != old_addr.port() {
            drop(held_same_port);
            return Ok(Some((group, bound_addr)));
        }
        held_same_port.push(group);
    }
    drop(held_same_port);
    Ok(None)
}

impl MagicSock {
    /// Re-bind the underlay UDP socket after a network/link change (Wi-Fi switch, sleep/wake), and
    /// invalidate the now-stale local NAT mapping. Mirrors Go magicsock's
    /// `Conn.Rebind()` + `resetEndpointStates`.
    pub async fn rebind(&self) -> Result<(), Error> {
        let _one_at_a_time = self.rebinding.lock().await;
        // Abort any in-flight make-before-break retiring socket drains before closing/rebinding.
        self.abort_retiring_drains();
        let current_port = lock(&self.bound_addr).port();
        let want_v6 = self.enable_ipv6;
        let reuse_port = lock(&self.connected).enabled();
        let desired_queues = self.udp_queue_count();
        struct RebindGapGuard<'a>(&'a MagicSock);
        impl Drop for RebindGapGuard<'_> {
            fn drop(&mut self) {
                self.0.rebind_gap.send_replace(false);
            }
        }
        let mut gap_guard: Option<RebindGapGuard<'_>> = None;
        let (mut new_group, new_port_lock) = if reuse_port {
            match rebind_socket_group(current_port, want_v6, true, 1).await {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!(error = %e, "rebind: re-bind failed, keeping existing socket");
                    return Err(e.into());
                }
            }
        } else {
            self.rebind_gap.send_replace(true);
            gap_guard = Some(RebindGapGuard(self));
            let mut old_socks = Vec::with_capacity(desired_queues);
            if let Some(old0) = self.sock.send_replace(None) {
                old_socks.push(old0);
            }
            for tx in &self.extra_socks {
                if let Some(old_q) = tx.send_replace(None) {
                    old_socks.push(old_q);
                }
            }
            let old_lock = lock(&self.port_lock).take();
            self.wait_for_release_all(old_socks).await;
            drop(old_lock);
            match rebind_socket_group(current_port, want_v6, false, desired_queues).await {
                Ok(s) => s,
                Err(e) => {
                    self.invalidate_on_rebind();
                    tracing::warn!(
                        error = %e,
                        "rebind: re-bind failed; nothing is bound until the next rebind succeeds"
                    );
                    return Err(e.into());
                }
            }
        };

        let (new_sock, udp_gro) = new_group.remove(0);

        // Invalidate stale pre-rebind NAT/path/`local_ip` state BEFORE publishing any socket in
        // the new group (`[RT-M1]`), and publish the new group BEFORE clearing `rebind_gap` (`[D-H02]`).
        *lock(&self.port_lock) = new_port_lock;
        if let Ok(addr) = new_sock.local_addr() {
            *lock(&self.bound_addr) = addr;
        }
        self.invalidate_on_rebind();
        self.udp_gro_active.store(udp_gro, Ordering::Release);
        let mut sib_iter = new_group.into_iter();
        for (idx, tx) in self.extra_socks.iter().enumerate() {
            if let Some((sib_sock, sib_gro)) = sib_iter.next() {
                self.extra_gro_active[idx].store(sib_gro, Ordering::Release);
                tx.send_replace(Some(Arc::new(sib_sock)));
            } else {
                self.extra_gro_active[idx].store(false, Ordering::Release);
                tx.send_replace(None);
            }
        }
        self.sock.send_replace(Some(Arc::new(new_sock)));
        drop(gap_guard);

        tracing::info!("magicsock rebound underlay socket (link change)");
        Ok(())
    }

    fn invalidate_on_rebind(&self) {
        self.abort_retiring_drains();
        self.reset_port_hop_cooldown_at(Self::clock_now());
        lock(&self.connected).clear();
        lock(&self.reflexive).clear();
        *lock(&self.portmapped) = None;
        *lock(&self.cached_dynamic_relay_ips) = None;
        let had_direct = {
            let mut paths = lock(&self.paths);
            let had = paths.invalidate_all_best();
            self.has_pending_udp_rx.store(false, Ordering::Release);
            self.has_unanswered_direct_tx.store(false, Ordering::Release);
            self.has_probe_maintenance.store(false, Ordering::Release);
            had
        };
        // Symmetric with `hop_ephemeral_port_at`: drop stale pre-rebind direct RX attributions
        // (`DM-25`).
        self.clear_direct_rx_cache();
        lock(&self.stun_in_flight).clear();
        let had_relay = {
            let mut relay = lock(&self.relay_paths);
            let had = relay.clear_on_rebind();
            self.has_unanswered_relay_tx.store(false, Ordering::Release);
            self.clear_relay_rx_cache();
            had
        };
        self.fast_idle_notify.notify_one();
        lock(&self.relay_ping_waiters).clear();
        self.leg_memory_epoch.fetch_add(1, Ordering::AcqRel);
        let had_selected_leg = {
            let mut legs = lock(&self.udp_legs);
            let non_empty = !legs.active.is_empty();
            legs.active.clear();
            legs.remembered.clear();
            non_empty
        };
        self.refresh_cached_self_ips_from_ifaces(None, &[]);
        if had_direct || had_relay || had_selected_leg {
            self.path_confirmed_notify.notify_one();
        }
        if had_relay {
            self.relay_standby_notify.notify_one();
        }
    }

    async fn wait_for_release_all(&self, mut old_socks: Vec<Arc<UdpSocket>>) {
        if old_socks.is_empty() {
            return;
        }
        let deadline = Instant::now() + REBIND_RELEASE_WAIT;
        loop {
            old_socks.retain(|s| Arc::strong_count(s) > 1);
            if old_socks.is_empty() {
                return;
            }
            if Instant::now() >= deadline {
                tracing::warn!(
                    remaining = old_socks.len(),
                    "rebind: old socket(s) still in use after {REBIND_RELEASE_WAIT:?}; port cannot be kept"
                );
                return;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }
}

/// Underlay socket buffer size, both directions (Go magicsock's `socketBufferSize`).
pub(super) const SOCKET_BUFFER_SIZE: usize = 7 << 20;
/// Aggregate multi-queue kernel buffer ceiling across `2..=MAX_UDP_QUEUES` sockets (`14 MiB` per
/// direction instead of `56 MiB` uncapped, while preserving `3.5 MiB` per socket on 4-queue nodes
/// so single-peer high-BDP bursts never suffer UDP `sk_rcvbuf` tail-drops).
pub(super) const MULTI_QUEUE_AGGREGATE_BUFFER_CAP: usize = 2 * SOCKET_BUFFER_SIZE;
/// Minimum adaptive kernel socket buffer floor (`512 KiB`) on memory-constrained routers/cgroups.
pub(super) const MIN_SOCKET_BUFFER_FLOOR: usize = 512 << 10;

#[cfg(test)]
#[inline]
pub(super) const fn per_socket_buffer_size(queue_count: usize) -> usize {
    if queue_count <= 1 {
        return SOCKET_BUFFER_SIZE;
    }
    let div = MULTI_QUEUE_AGGREGATE_BUFFER_CAP / queue_count;
    if div > SOCKET_BUFFER_SIZE {
        SOCKET_BUFFER_SIZE
    } else if div < (1 << 20) {
        1 << 20
    } else {
        div
    }
}

/// Scale `base_cap` to `min(mem_total, cgroup_max) / 32`, clamped into
/// `[MIN_SOCKET_BUFFER_FLOOR, base_cap]`.
#[inline]
pub(super) fn effective_socket_buffer_cap_bytes(
    mem_total_opt: Option<u64>,
    cgroup_max_opt: Option<u64>,
    base_cap: usize,
) -> usize {
    let eff_ram = match (mem_total_opt, cgroup_max_opt) {
        (Some(m), Some(c)) => Some(m.min(c)),
        (Some(m), None) => Some(m),
        (None, Some(c)) => Some(c),
        (None, None) => None,
    };
    let Some(ram) = eff_ram else {
        return base_cap;
    };
    let scaled = usize::try_from(ram / 32).unwrap_or(usize::MAX);
    scaled.max(MIN_SOCKET_BUFFER_FLOOR).min(base_cap)
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_cgroup_limit(raw: &str) -> Option<u64> {
    let t = raw.trim();
    if t.is_empty() || t == "max" {
        return None;
    }
    let val = t.parse::<u64>().ok()?;
    // Linux cgroup v1 uses `PAGE_COUNTER_MAX * PAGE_SIZE` (~`0x7FFF_FFFF_FFFF_F000`) when unlimited.
    (val > 0 && val < (1u64 << 60)).then_some(val)
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn detect_cgroup_memory_max_with(
    proc_self_cgroup: Option<&str>,
    read_file: impl Fn(&str) -> Option<String>,
) -> Option<u64> {
    let fold_min = |acc: &mut Option<u64>, path: &str| {
        if let Some(val) = read_file(path).and_then(|s| parse_cgroup_limit(&s)) {
            *acc = Some(acc.map_or(val, |cur| cur.min(val)));
        }
    };
    let walk_ancestors = |acc: &mut Option<u64>, mount_root: &str, file_name: &str, raw_rel: &str| {
        let trimmed = raw_rel.trim().strip_suffix(" (deleted)").unwrap_or(raw_rel.trim());
        let rel = trimmed.trim_matches('/');
        if rel.is_empty() {
            return;
        }
        let mut segs = Vec::new();
        for seg in rel.split('/') {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                return;
            }
            segs.push(seg);
        }
        let mut prefix = String::from(mount_root);
        for seg in segs {
            prefix.push('/');
            prefix.push_str(seg);
            let candidate = format!("{prefix}/{file_name}");
            fold_min(acc, &candidate);
        }
    };

    let mut min_limit = None;
    fold_min(&mut min_limit, "/sys/fs/cgroup/memory.max");
    fold_min(
        &mut min_limit,
        "/sys/fs/cgroup/memory/memory.limit_in_bytes",
    );

    if let Some(cgroup_text) = proc_self_cgroup {
        for line in cgroup_text.lines() {
            let mut parts = line.splitn(3, ':');
            let Some(_hier_id) = parts.next() else {
                continue;
            };
            let Some(controllers) = parts.next() else {
                continue;
            };
            let Some(rel_path) = parts.next() else {
                continue;
            };
            if controllers.is_empty() {
                walk_ancestors(&mut min_limit, "/sys/fs/cgroup", "memory.max", rel_path);
            } else if controllers.split(',').any(|c| c == "memory") {
                walk_ancestors(
                    &mut min_limit,
                    "/sys/fs/cgroup/memory",
                    "memory.limit_in_bytes",
                    rel_path,
                );
            }
        }
    }
    min_limit
}

#[cfg(target_os = "linux")]
fn detect_linux_mem_limits() -> (Option<u64>, Option<u64>) {
    static CACHE: std::sync::OnceLock<(Option<u64>, Option<u64>)> = std::sync::OnceLock::new();
    *CACHE.get_or_init(|| {
        let mem_total = std::fs::read_to_string("/proc/meminfo")
            .ok()
            .and_then(|s| {
                s.lines().find_map(|line| {
                    let rest = line.strip_prefix("MemTotal:")?;
                    let kb_str = rest.split_whitespace().next()?;
                    kb_str.parse::<u64>().ok()?.checked_mul(1024)
                })
            });
        let proc_cgroup = std::fs::read_to_string("/proc/self/cgroup").ok();
        let cgroup_max = detect_cgroup_memory_max_with(proc_cgroup.as_deref(), |p| {
            std::fs::read_to_string(p).ok()
        });
        (mem_total, cgroup_max)
    })
}

#[cfg(not(target_os = "linux"))]
#[inline]
fn detect_linux_mem_limits() -> (Option<u64>, Option<u64>) {
    (None, None)
}

#[inline]
fn per_socket_buffer_size_for_limits(
    queue_count: usize,
    mem_total: Option<u64>,
    cgroup_max: Option<u64>,
) -> usize {
    if queue_count <= 1 {
        return effective_socket_buffer_cap_bytes(mem_total, cgroup_max, SOCKET_BUFFER_SIZE);
    }
    let agg = effective_socket_buffer_cap_bytes(
        mem_total,
        cgroup_max,
        MULTI_QUEUE_AGGREGATE_BUFFER_CAP,
    );
    let per_q = (agg / queue_count).min(SOCKET_BUFFER_SIZE);
    let floor = if agg >= queue_count.saturating_mul(1 << 20) {
        1 << 20
    } else {
        (agg / queue_count).min(MIN_SOCKET_BUFFER_FLOOR)
    };
    per_q.max(floor).max(16 << 10)
}

#[inline]
fn effective_per_socket_buffer_size(queue_count: usize) -> usize {
    let (mem_total, cgroup_max) = detect_linux_mem_limits();
    per_socket_buffer_size_for_limits(queue_count, mem_total, cgroup_max)
}

/// How long a default-mode [`MagicSock::rebind`] waits for the old socket's last clone to be
/// released before it gives up on keeping the port (see [`MagicSock::wait_for_release_all`]).
pub(super) const REBIND_RELEASE_WAIT: Duration = Duration::from_millis(500);

/// Raise a single underlay socket's send and receive buffers to [`SOCKET_BUFFER_SIZE`] (scaled by
/// host RAM / cgroup memory ceiling on Linux).
#[cfg(test)]
pub(crate) fn tune_socket_buffers(sock: &UdpSocket) {
    tune_socket_buffers_for_queues(sock, 1);
}

/// Tune a per-peer connected UDP socket using standard non-force `SO_SNDBUF`/`SO_RCVBUF` capped at
/// [`MIN_SOCKET_BUFFER_FLOOR`] (`512 KiB`) so N connected sockets never bypass `rmem_max` via
/// `SO_*BUFFORCE` to pin `N * 14 MiB` of unswappable kernel `sk_buff` memory.
pub(crate) fn tune_connected_socket_buffers(sock: &UdpSocket) {
    let s = socket2::SockRef::from(sock);
    drop(s.set_send_buffer_size(MIN_SOCKET_BUFFER_FLOOR));
    drop(s.set_recv_buffer_size(MIN_SOCKET_BUFFER_FLOOR));
}

pub(crate) fn tune_socket_buffers_for_queues(sock: &UdpSocket, queue_count: usize) {
    let target_bytes = effective_per_socket_buffer_size(queue_count);
    let s = socket2::SockRef::from(sock);
    #[cfg(target_os = "linux")]
    let (send_forced, recv_forced) = (
        force_buffer_size(sock, libc::SO_SNDBUFFORCE, target_bytes),
        force_buffer_size(sock, libc::SO_RCVBUFFORCE, target_bytes),
    );
    #[cfg(not(target_os = "linux"))]
    let (send_forced, recv_forced) = (false, false);
    if !send_forced && let Err(e) = s.set_send_buffer_size(target_bytes) {
        tracing::debug!(error = %e, "magicsock: could not raise UDP send buffer");
    }
    if !recv_forced && let Err(e) = s.set_recv_buffer_size(target_bytes) {
        tracing::debug!(error = %e, "magicsock: could not raise UDP receive buffer");
    }
}

/// Set a socket buffer with a Linux `*BUFFORCE` option; `false` if the kernel refused it.
#[cfg(target_os = "linux")]
fn force_buffer_size(sock: &UdpSocket, option: libc::c_int, bytes: usize) -> bool {
    use std::os::fd::AsRawFd;
    let size = bytes.min(libc::c_int::MAX as usize) as libc::c_int;
    // SAFETY: `sock` is an open socket for the duration of the call; the option value points at a
    // live `c_int` and its exact size is passed.
    let r = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            option,
            (&raw const size).cast(),
            core::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    r == 0
}

#[cfg(test)]
mod bind_cap_tests {
    use super::*;

    #[test]
    fn socket_buffer_cap_scales_with_ram_and_cgroup() {
        // 128 MiB OpenWrt router -> aggregate cap 128 MiB / 32 = 4 MiB (>= 512 KiB floor).
        assert_eq!(
            effective_socket_buffer_cap_bytes(Some(128 << 20), None, SOCKET_BUFFER_SIZE),
            4 << 20
        );
        // 64 GiB host running a 256 MiB cgroup v2 container -> capped by cgroup 256 MiB / 32 = 8 MiB.
        assert_eq!(
            effective_socket_buffer_cap_bytes(
                Some(64 << 30),
                Some(256 << 20),
                MULTI_QUEUE_AGGREGATE_BUFFER_CAP
            ),
            8 << 20
        );
        // Very small 8 MiB cgroup -> clamped to 512 KiB floor.
        assert_eq!(
            effective_socket_buffer_cap_bytes(Some(1 << 30), Some(8 << 20), SOCKET_BUFFER_SIZE),
            512 << 10
        );
        // >= 1 GiB server -> keeps full 7 MiB / 14 MiB base cap.
        assert_eq!(
            effective_socket_buffer_cap_bytes(Some(2 << 30), None, SOCKET_BUFFER_SIZE),
            SOCKET_BUFFER_SIZE
        );
    }

    #[test]
    fn per_socket_buffer_size_respects_aggregate_ram_cap_across_queues() {
        // 16 MiB cgroup -> aggregate cap = 512 KiB; across 8 queues, total must stay <= 512 KiB.
        let per_16m = per_socket_buffer_size_for_limits(8, Some(1 << 30), Some(16 << 20));
        assert!(
            per_16m * 8 <= (512 << 10),
            "8 queues in 16 MiB cgroup must not exceed 512 KiB aggregate cap (got {per_16m} B/sock)"
        );
        // 64 MiB router -> aggregate cap = 2 MiB; across 8 queues/ports, total must stay <= 2 MiB.
        let per_64m = per_socket_buffer_size_for_limits(8, Some(64 << 20), None);
        assert!(
            per_64m * 8 <= (2 << 20),
            "8 queues on 64 MiB router must not exceed 2 MiB aggregate cap (got {per_64m} B/sock)"
        );
    }

    #[test]
    fn cgroup_memory_max_resolves_proc_self_cgroup_slice_for_host_cgroupns() {
        // 1. cgroup v2 `cgroupns=host` / systemd service unit with `MemoryMax=128M`:
        // root `/sys/fs/cgroup/memory.max` is `"max"`, actual limit is in leaf slice.
        let v2_host = detect_cgroup_memory_max_with(
            Some("0::/system.slice/keelscaled.service\n"),
            |path| match path {
                "/sys/fs/cgroup/memory.max" => Some("max\n".to_string()),
                "/sys/fs/cgroup/system.slice/memory.max" => Some("max\n".to_string()),
                "/sys/fs/cgroup/system.slice/keelscaled.service/memory.max" => {
                    Some("134217728\n".to_string())
                }
                _ => None,
            },
        );
        assert_eq!(v2_host, Some(128 << 20));

        // 2. cgroup v2 hierarchical parent slice limit (`system.slice` capped at 256 MiB, leaf `"max"`).
        let v2_parent = detect_cgroup_memory_max_with(
            Some("0::/system.slice/keelscaled.service\n"),
            |path| match path {
                "/sys/fs/cgroup/memory.max" => Some("max\n".to_string()),
                "/sys/fs/cgroup/system.slice/memory.max" => Some("268435456\n".to_string()),
                "/sys/fs/cgroup/system.slice/keelscaled.service/memory.max" => {
                    Some("max\n".to_string())
                }
                _ => None,
            },
        );
        assert_eq!(v2_parent, Some(256 << 20));

        // 3. cgroup v1 `cgroupns=host`: `5:cpu,memory:/docker/ctr1`.
        let v1_host = detect_cgroup_memory_max_with(
            Some("11:pids:/docker/ctr1\n5:cpu,memory:/docker/ctr1\n"),
            |path| match path {
                "/sys/fs/cgroup/memory/memory.limit_in_bytes" => {
                    Some("9223372036854771712\n".to_string())
                }
                "/sys/fs/cgroup/memory/docker/ctr1/memory.limit_in_bytes" => {
                    Some("67108864\n".to_string())
                }
                _ => None,
            },
        );
        assert_eq!(v1_host, Some(64 << 20));

        // 4. `cgroupns=private` container where `/sys/fs/cgroup/memory.max` itself holds the limit.
        let v2_private = detect_cgroup_memory_max_with(
            Some("0::/docker/ctr1\n"),
            |path| match path {
                "/sys/fs/cgroup/memory.max" => Some("67108864\n".to_string()),
                _ => None,
            },
        );
        assert_eq!(v2_private, Some(64 << 20));
    }
}
