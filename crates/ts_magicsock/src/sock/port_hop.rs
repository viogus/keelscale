//! Make-before-break ephemeral client UDP source-port hopping (`5s` retiring inbound drain pump,
//! bounded `<= 2` retiring socket groups, immediate post-hop Direct Disco + `PeerRelay` `0x04`
//! refresh, and `60s` automatic degradation cooldown).

use core::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use std::{
    sync::{Arc, atomic::Ordering},
    time::Instant,
};

use tokio::{net::UdpSocket, sync::mpsc};
use ts_keys::DiscoPublicKey;
use ts_packet::PacketMut;

use super::*;

/// Duration (`5s`) during which a retiring UDP socket group stays open strictly for inbound data
/// reception after [`MagicSock::hop_ephemeral_port`] swaps the primary outbound socket group.
pub(crate) const PORT_HOP_DRAIN_WINDOW: Duration = Duration::from_secs(5);

/// Minimum cooldown (`60s`, enforced from startup and after every hop) between automatic
/// degradation-triggered source-port hops.
pub(crate) const PORT_HOP_COOLDOWN: Duration = Duration::from_secs(60);

/// Recent outbound data window (`15s`) required before probe degradation on a peer triggers an
/// automatic source-port hop.
pub(super) const PORT_HOP_ACTIVE_DATA_WINDOW: Duration = Duration::from_secs(15);

/// Hard cap (`2`) on concurrent active `5s` retiring socket groups so repeated manual
/// `keel debug port-hop` calls keep open fds and tasks strictly `O(1)` bounded.
const MAX_RETIRING_SOCKET_GROUPS: usize = 2;

pub(super) struct RetiringDrainGroup {
    id: u64,
    aborts: Vec<tokio::task::AbortHandle>,
}

struct PreparedHopSend {
    dst: SocketAddr,
    local_ip: Option<IpAddr>,
    wire: Vec<u8>,
    is_disco_ping: bool,
}

#[inline]
fn is_retiring_data_payload(bytes: &[u8]) -> bool {
    if crate::stun::looks_like_stun_success(bytes) || disco::looks_like_disco(bytes) {
        return false;
    }
    !matches!(
        disco::geneve_prefix(bytes),
        Some((_, GeneveKind::Disco { .. }, _))
    )
}

impl MagicSock {
    /// Configure whether make-before-break ephemeral source-port hopping is permitted (`true` iff
    /// the user did not pin an explicit fixed non-zero `--port`).
    pub fn set_ephemeral_port_hopping_allowed(&self, allowed: bool) {
        self.ephemeral_port_hopping_allowed
            .store(allowed, Ordering::Release);
    }

    /// Whether make-before-break ephemeral source-port hopping is permitted on this socket.
    #[inline]
    pub fn ephemeral_port_hopping_allowed(&self) -> bool {
        self.ephemeral_port_hopping_allowed.load(Ordering::Acquire)
    }

    /// Notifier signalled whenever [`Self::hop_ephemeral_port`] transitions `(old_port, new_port)`.
    pub fn port_hopped_notify(&self) -> Arc<Notify> {
        Arc::clone(&self.port_hopped_notify)
    }

    /// Whether any tracked peer has had session or data activity within `SESSION_ACTIVE_TIMEOUT`.
    pub fn has_any_active_peer(&self, now: Instant) -> bool {
        let direct_active = lock(&self.paths)
            .values()
            .any(|pp| pp.is_active(now) || pp.has_recent_data_tx_within(now, crate::path::SESSION_ACTIVE_TIMEOUT));
        if direct_active {
            return true;
        }
        lock(&self.relay_paths).by_peer.values().any(|slots| {
            slots.iter().any(|s| {
                s.has_recent_data_tx_within(now, crate::path::SESSION_ACTIVE_TIMEOUT)
            })
        })
    }

    /// Immediately abort all active `5s` retiring socket drain tasks and release their fds.
    pub(super) fn abort_retiring_drains(&self) {
        let drained: Vec<RetiringDrainGroup> = {
            let mut groups = lock(&self.retiring_drains);
            self.has_retiring_drain.store(false, Ordering::Release);
            groups.drain(..).collect()
        };
        for group in drained {
            for handle in group.aborts {
                handle.abort();
            }
        }
    }

    #[inline]
    pub(in crate::sock) fn reset_port_hop_cooldown_at(&self, now: Instant) {
        *lock(&self.port_hop_cooldown_until) = now + PORT_HOP_COOLDOWN;
    }

    fn clear_direct_rx_cache(&self) {
        for set in &self.direct_rx_slots {
            set[0].store(0, Ordering::Relaxed);
            set[1].store(0, Ordering::Relaxed);
        }
    }

    fn spawn_retiring_drain_group(
        &self,
        old_socks: Vec<(Arc<UdpSocket>, bool)>,
        old_port_lock: Option<PortLockGuard>,
    ) {
        if old_socks.is_empty() {
            return;
        }
        let to_demux = lock(&self.connected).demux_sender();
        let group_id = self.next_retiring_group_id.fetch_add(1, Ordering::Relaxed);
        let deadline = tokio::time::Instant::now() + PORT_HOP_DRAIN_WINDOW;

        let mut evicted = Vec::new();
        {
            let mut groups = lock(&self.retiring_drains);
            while groups.len() >= MAX_RETIRING_SOCKET_GROUPS {
                if let Some(oldest) = groups.pop_front() {
                    evicted.push(oldest);
                }
            }
            self.has_retiring_drain.store(true, Ordering::Release);
        }
        for old in evicted {
            for handle in old.aborts {
                handle.abort();
            }
        }

        let mut port_lock_holder = old_port_lock;
        let mut aborts = Vec::with_capacity(old_socks.len());
        let total_socks = old_socks.len();
        let remaining = Arc::new(std::sync::atomic::AtomicUsize::new(total_socks));
        for (idx, (sock, udp_gro)) in old_socks.into_iter().enumerate() {
            let tx = to_demux.clone();
            let held_lock = if idx + 1 == total_socks {
                port_lock_holder.take()
            } else {
                None
            };
            let rem = Arc::clone(&remaining);
            let drains = Arc::clone(&self.retiring_drains);
            let flag = Arc::clone(&self.has_retiring_drain);
            let join = tokio::spawn(async move {
                let _port_lock = held_lock;
                run_retiring_socket_drain(sock, udp_gro, tx, deadline).await;
                if rem.fetch_sub(1, Ordering::AcqRel) == 1 {
                    let mut groups = lock(&drains);
                    groups.retain(|g| g.id != group_id);
                    if groups.is_empty() {
                        flag.store(false, Ordering::Release);
                    }
                }
            });
            aborts.push(join.abort_handle());
        }

        let mut groups = lock(&self.retiring_drains);
        if self.only_tcp_443() {
            self.has_retiring_drain.store(false, Ordering::Release);
            drop(groups);
            for handle in aborts {
                handle.abort();
            }
            return;
        }
        groups.push_back(RetiringDrainGroup {
            id: group_id,
            aborts,
        });
        self.has_retiring_drain.store(true, Ordering::Release);
    }

    /// Perform a Make-Before-Break ephemeral client UDP source-port hop.
    ///
    /// Returns `Ok(None)` when `only_tcp_443()` or `!ephemeral_port_hopping_allowed()`. Otherwise
    /// binds a fresh ephemeral socket group (`port = 0`, retrying up to 2 times if the OS hands
    /// back `old_port`), spawns a `5s` inbound-only drain pump on the retiring sockets, atomically
    /// swaps the primary outbound socket group to `new_socks` **without** clearing
    /// `PeerPaths::best` or `RelayPath` confirmed slots, resets the `60s` automatic degradation
    /// cooldown, and immediately emits refresh Disco `Ping`s + `PeerRelay` `0x04` re-binds from
    /// `new_port`.
    pub fn hop_ephemeral_port(&self) -> Result<Option<(u16, u16)>, Error> {
        self.hop_ephemeral_port_at(Self::clock_now())
    }

    pub(in crate::sock) fn hop_ephemeral_port_at(
        &self,
        now: Instant,
    ) -> Result<Option<(u16, u16)>, Error> {
        if self.only_tcp_443() || !self.ephemeral_port_hopping_allowed() {
            return Ok(None);
        }
        let Ok(_rebind_guard) = self.rebinding.try_lock() else {
            return Ok(None);
        };
        if self.only_tcp_443() || !self.ephemeral_port_hopping_allowed() || !self.is_bound() {
            return Ok(None);
        }
        let _rt = tokio::runtime::Handle::try_current().map_err(|_| {
            Error::Io(std::io::Error::other(
                "hop_ephemeral_port requires an active Tokio runtime",
            ))
        })?;

        let old_addr = *lock(&self.bound_addr);
        let old_port = old_addr.port();
        let reuse_port = lock(&self.connected).enabled();
        let desired_queues = self.udp_queue_count();

        let Some(((mut new_group, new_port_lock), new_addr)) =
            bind::bind_ephemeral_hop_group(old_addr, reuse_port, desired_queues)?
        else {
            return Ok(None);
        };
        let new_port = new_addr.port();
        let (new_sock0_raw, new_gro0) = new_group.remove(0);
        let new_sock0 = Arc::new(new_sock0_raw);

        // Collect retiring sockets and swap primary outbound sockets atomically without touching
        // `PeerPaths::best`, `RelayPaths`, or `udp_legs`.
        let mut old_socks = Vec::with_capacity(desired_queues);
        let old_gro0 = self.udp_gro_active.swap(new_gro0, Ordering::AcqRel);
        let old_port_lock = core::mem::replace(&mut *lock(&self.port_lock), new_port_lock);
        *lock(&self.bound_addr) = new_addr;

        let mut sib_iter = new_group.into_iter();
        for (idx, tx) in self.extra_socks.iter().enumerate() {
            let prev_gro = if let Some((sib_sock, sib_gro)) = sib_iter.next() {
                let prev = self.extra_gro_active[idx].swap(sib_gro, Ordering::AcqRel);
                tx.send_replace(Some(Arc::new(sib_sock)))
                    .map(|s| (s, prev))
            } else {
                let prev = self.extra_gro_active[idx].swap(false, Ordering::AcqRel);
                tx.send_replace(None).map(|s| (s, prev))
            };
            if let Some(pair) = prev_gro {
                old_socks.push(pair);
            }
        }
        if let Some(old0) = self.sock.send_replace(Some(Arc::clone(&new_sock0))) {
            old_socks.insert(0, (old0, old_gro0));
        }

        // Clear only local-port-bound artifacts (`connected`, `reflexive`, `portmapped`,
        // `stun_in_flight`, and `50ms` RX caches) while keeping confirmed peer paths intact.
        lock(&self.connected).clear();
        lock(&self.reflexive).clear();
        *lock(&self.portmapped) = None;
        *lock(&self.cached_dynamic_relay_ips) = None;
        lock(&self.stun_in_flight).clear();
        self.clear_direct_rx_cache();
        self.clear_relay_rx_cache();
        self.refresh_cached_self_ips_from_ifaces(None, &[]);
        self.reset_port_hop_cooldown_at(now);

        self.spawn_retiring_drain_group(old_socks, old_port_lock);
        self.emit_post_hop_refreshes(&new_sock0, new_addr, now);
        self.port_hopped_notify.notify_one();

        tracing::info!(
            old_port,
            new_port,
            "magicsock: completed make-before-break ephemeral UDP source-port hop"
        );
        Ok(Some((old_port, new_port)))
    }

    fn emit_post_hop_refreshes(&self, new_sock: &Arc<UdpSocket>, bound_addr: SocketAddr, now: Instant) {
        if self.only_tcp_443() {
            return;
        }
        let mut outgoing: Vec<PreparedHopSend> = Vec::new();
        let our_node_key = self.node_key();

        // (a) Immediate Direct Disco refresh `Ping`s for active/confirmed direct peers.
        if self.path_policy().allows_direct() {
            let mut direct_targets = Vec::new();
            let mut wake_maint = false;
            {
                let mut paths = lock(&self.paths);
                for (&peer, pp) in paths.iter_mut() {
                    if let Some(best) = pp.best_addr(now) {
                        let local_ip = pp.candidate_local_ip(best);
                        let tx_id = disco::random_tx_id();
                        pp.note_ping_sent(tx_id, best, now);
                        wake_maint = true;
                        direct_targets.push((peer, best, local_ip, tx_id));
                    } else if pp.is_active(now) {
                        for addr in pp.candidates_to_ping(now) {
                            let tx_id = disco::random_tx_id();
                            pp.note_ping_sent(tx_id, addr, now);
                            direct_targets.push((peer, addr, None, tx_id));
                        }
                    }
                }
                if wake_maint {
                    self.has_probe_maintenance.store(true, Ordering::Release);
                }
            }
            if wake_maint {
                self.fast_failover_notify.notify_one();
            }
            for (peer, dst, local_ip, tx_id) in direct_targets {
                let Some(bx) = self.get_or_cache_disco_box(peer, false, None) else {
                    self.cancel_inflight_for_peer(peer, tx_id, true);
                    continue;
                };
                let Ok(wire) =
                    disco::seal_ping_with_box(self.our_disco_pub, our_node_key, &bx, tx_id)
                else {
                    self.cancel_inflight_for_peer(peer, tx_id, true);
                    continue;
                };
                outgoing.push(PreparedHopSend {
                    dst,
                    local_ip,
                    wire,
                    is_disco_ping: true,
                });
            }
        }

        // (b) Immediate `0x04` `BindUdpRelayEndpoint` in-place re-binds for live `RelayPath` slots
        //     so `UdpRelayServer` cryptographically updates `BoundPeer.addr` to `new_port` in 1 RTT.
        let mut relay_binds: Vec<(DiscoPublicKey, SocketAddr, RelayHandshakeCommon)> = Vec::new();
        {
            let mut relay = lock(&self.relay_paths);
            for slots in relay.by_peer.values_mut() {
                for slot in slots.iter_mut() {
                    slot.server_bound_addr = None;
                    slot.last_relay_rx_at = None;
                    if let Some(c) = slot.confirmed {
                        if (c.trust_until > now || slot.is_warm_standby(now))
                            && self.relay_addr_allowed(&c.addr)
                        {
                            let g = self.next_handshake_generation();
                            slot.begin_rebind(g, c.addr);
                            relay_binds.push((
                                slot.endpoint.server_disco,
                                c.addr,
                                RelayHandshakeCommon {
                                    vni: slot.endpoint.vni,
                                    generation: g,
                                    remote_key: slot.peer_disco,
                                    challenge: [0u8;
                                        ts_disco_protocol::BIND_UDP_RELAY_CHALLENGE_LEN],
                                },
                            ));
                        }
                    } else {
                        let bind_cap = slot
                            .endpoint
                            .bind_lifetime
                            .min(crate::relay::MAX_RELAY_BIND_LIFETIME);
                        if slot.age(now) < bind_cap {
                            let g = self.next_handshake_generation();
                            slot.generation = g;
                            slot.state = HandshakeState::BindSent;
                            slot.rebind_pending = None;
                            slot.rebind_cached_answer = None;
                            slot.answered_addr = None;
                            slot.clear_cached_bind_answer();
                            let common = RelayHandshakeCommon {
                                vni: slot.endpoint.vni,
                                generation: g,
                                remote_key: slot.peer_disco,
                                challenge: [0u8; ts_disco_protocol::BIND_UDP_RELAY_CHALLENGE_LEN],
                            };
                            for &addr in &slot.endpoint.addr_ports {
                                if self.relay_addr_allowed(&addr) {
                                    relay_binds.push((slot.endpoint.server_disco, addr, common));
                                }
                            }
                        }
                    }
                }
            }
        }
        #[cfg(test)]
        let tap = lock(&self.relay_send_tap).clone();
        for (server_disco, dst, common) in relay_binds {
            let Some(bx) = self.get_or_cache_disco_box(server_disco, false, None) else {
                continue;
            };
            let Ok(frame) = disco::seal_relay_bind_with_box(self.our_disco_pub, &bx, common) else {
                continue;
            };
            let wire = disco::geneve_encap_disco(common.vni, true, &frame);
            #[cfg(test)]
            if let Some(ref tap_tx) = tap {
                drop(tap_tx.send((dst, wire.clone())));
            }
            outgoing.push(PreparedHopSend {
                dst,
                local_ip: None,
                wire,
                is_disco_ping: false,
            });
        }

        if outgoing.is_empty() {
            return;
        }

        let m = crate::metrics::metrics();
        let mut deferred = Vec::new();
        for pkt in outgoing {
            #[cfg(test)]
            if lock(&self.unreachable).contains(&pkt.dst) {
                continue;
            }
            if pkt.local_ip.is_none() {
                let wire_dst = crate::pktinfo::map_dst_for_socket(pkt.dst, bound_addr.is_ipv6());
                match new_sock.try_send_to(&pkt.wire, wire_dst) {
                    Ok(_) => {
                        if pkt.is_disco_ping {
                            m.disco_ping_sent.inc();
                        }
                        continue;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(_) => continue,
                }
            }
            deferred.push(pkt);
        }

        if !deferred.is_empty() {
            let sock = Arc::clone(new_sock);
            tokio::spawn(async move {
                let m = crate::metrics::metrics();
                for pkt in deferred {
                    if crate::pktinfo::send_to_from(
                        &sock,
                        &pkt.wire,
                        pkt.dst,
                        pkt.local_ip,
                        bound_addr,
                    )
                    .await
                    .is_ok()
                        && pkt.is_disco_ping
                    {
                        m.disco_ping_sent.inc();
                    }
                }
            });
        }
    }

    /// Evaluate whether active-flow probe degradation (`last_data_tx_at` within `15s` AND `>= 2`
    /// consecutive probe timeouts or transition into `is_degraded()`) warrants an automatic
    /// Make-Before-Break source-port hop past the `60s` cooldown.
    pub(in crate::sock) fn maybe_hop_on_degradation_at(
        &self,
        direct_degraded_peers: &[DiscoPublicKey],
        relay_degraded_peers: &[DiscoPublicKey],
        now: Instant,
    ) {
        if !self.ephemeral_port_hopping_allowed() || self.only_tcp_443() {
            return;
        }
        if now < *lock(&self.port_hop_cooldown_until) {
            return;
        }

        let mut active_data_peers = Vec::new();
        let direct_trigger = {
            let paths = lock(&self.paths);
            let mut hit = false;
            for (&peer, pp) in paths.iter() {
                if pp.has_recent_data_tx_within(now, PORT_HOP_ACTIVE_DATA_WINDOW) {
                    active_data_peers.push(peer);
                    if direct_degraded_peers.contains(&peer)
                        || relay_degraded_peers.contains(&peer)
                        || pp.best_has_consecutive_probe_losses(now, 2)
                    {
                        hit = true;
                        break;
                    }
                }
            }
            hit
        };

        let should_hop = direct_trigger || {
            let relay = lock(&self.relay_paths);
            relay.by_peer.iter().any(|(&peer, slots)| {
                let peer_active = active_data_peers.contains(&peer)
                    || slots
                        .iter()
                        .any(|s| s.has_recent_data_tx_within(now, PORT_HOP_ACTIVE_DATA_WINDOW));
                peer_active
                    && (relay_degraded_peers.contains(&peer)
                        || slots
                            .iter()
                            .any(|s| s.confirmed_consecutive_losses() >= 2))
            })
        };

        if should_hop
            && let Err(e) = self.hop_ephemeral_port_at(now)
        {
            tracing::debug!(
                error = %e,
                "magicsock: automatic degradation-triggered source-port hop failed"
            );
        }
    }
}

impl Drop for MagicSock {
    fn drop(&mut self) {
        self.abort_retiring_drains();
    }
}

async fn run_retiring_socket_drain(
    sock: Arc<UdpSocket>,
    udp_gro: bool,
    to_demux: mpsc::Sender<crate::connected::Received>,
    deadline: tokio::time::Instant,
) {
    let buf_len = if udp_gro {
        crate::receive_batch::GRO_BUFFER_LEN
    } else {
        RECV_BUF + 1
    };
    let mut buf = vec![0u8; buf_len];
    let mut turns: u8 = 0;

    loop {
        if tokio::time::Instant::now() >= deadline || to_demux.is_closed() {
            break;
        }
        let recv_res = tokio::select! {
            biased;
            () = tokio::time::sleep_until(deadline) => break,
            () = to_demux.closed() => break,
            r = crate::pktinfo::recv_from_info_flags(&sock, &mut buf) => r,
        };

        match recv_res {
            Ok((n, from, info, cmsg_truncated, payload_truncated)) => {
                if cmsg_truncated
                    || payload_truncated
                    || (info.gro_stride.is_none() && n > RECV_BUF)
                {
                    continue;
                }
                let batch = if info.gro_stride.is_some() {
                    let mut raw_dgrams = Vec::with_capacity(4);
                    let mut scratch = Vec::new();
                    crate::receive_batch::push_received_slice_bounded(
                        &buf[..n],
                        info.gro_stride,
                        RECV_BUF,
                        from,
                        info.local_ip,
                        &mut scratch,
                        &mut raw_dgrams,
                    );
                    let mut kept = Vec::with_capacity(raw_dgrams.len());
                    for mut d in raw_dgrams {
                        if is_retiring_data_payload(d.data.as_ref()) {
                            d.from_retiring = true;
                            kept.push(d);
                        } else {
                            ts_packet::pool::recycle_packet(d.data);
                        }
                    }
                    if kept.is_empty() {
                        continue;
                    }
                    crate::receive_batch::Received::Batch(kept)
                } else {
                    let slice = &buf[..n];
                    if !is_retiring_data_payload(slice) {
                        continue;
                    }
                    let pkt = if n <= crate::receive_batch::INPLACE_COPY_THRESHOLD {
                        PacketMut::from(slice)
                    } else {
                        ts_packet::pool::acquire_from_slice(slice)
                    };
                    crate::receive_batch::Received::One(
                        crate::receive_batch::Datagram::new_retiring(pkt, from, info.local_ip),
                    )
                };

                tokio::select! {
                    biased;
                    () = tokio::time::sleep_until(deadline) => break,
                    res = to_demux.send(batch) => {
                        if res.is_err() {
                            break;
                        }
                    }
                }
                turns = turns.saturating_add(1);
                if turns >= 4 {
                    turns = 0;
                    tokio::task::yield_now().await;
                }
            }
            Err(_) => {
                tokio::select! {
                    biased;
                    () = tokio::time::sleep_until(deadline) => break,
                    () = tokio::time::sleep(Duration::from_millis(10)) => {}
                }
            }
        }
    }
}
