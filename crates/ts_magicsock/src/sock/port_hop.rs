//! Make-before-break ephemeral client UDP source-port hopping (`5s` retiring inbound drain pump,
//! bounded `<= 2` retiring socket groups, immediate post-hop Direct Disco + `PeerRelay` `0x04`
//! refresh, and `60s` automatic degradation cooldown).

use core::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use std::{
    collections::VecDeque,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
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

/// Bounded grace window (`250 ms`) after a port hop awaiting a fresh STUN/portmap observation on
/// `new_port` before publishing an `EndpointAdvertisement` (`T4-F5`).
const PORT_HOP_STUN_GRACE: Duration = Duration::from_millis(250);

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
    direct_ping: Option<(DiscoPublicKey, disco::TxId)>,
}

struct DeferredHopRefreshGuard {
    paths: Paths,
    path_policy: Arc<std::sync::atomic::AtomicU8>,
    only_tcp_443: Arc<AtomicBool>,
    has_unanswered_direct_tx: Arc<AtomicBool>,
    has_probe_maintenance: Arc<AtomicBool>,
    fast_idle_notify: Arc<Notify>,
    current: Option<(DiscoPublicKey, disco::TxId)>,
    remaining: VecDeque<PreparedHopSend>,
}

impl DeferredHopRefreshGuard {
    fn cancel_one(&self, peer: DiscoPublicKey, tx_id: disco::TxId) {
        let now = MagicSock::clock_now();
        let allow_degraded_verify = crate::quality::PathPolicy::from_u8(
            self.path_policy.load(Ordering::Relaxed),
        ) == crate::quality::PathPolicy::Auto;
        let notify_idle = {
            let mut paths = lock(&self.paths);
            if let Some(pp) = paths.get_mut(&peer) {
                pp.cancel_inflight_ping(&tx_id, true);
            } else if let Some((_, pp)) = paths.inactive_owner_mut_with_key(&peer) {
                pp.cancel_inflight_ping(&tx_id, true);
            }
            let any_urgent = paths.has_any_unanswered_direct_tx();
            let any_maint = paths
                .values()
                .any(|p| p.has_probe_maintenance(now, allow_degraded_verify));
            let had_u = self
                .has_unanswered_direct_tx
                .swap(any_urgent, Ordering::AcqRel);
            let had_m = self
                .has_probe_maintenance
                .swap(any_maint, Ordering::AcqRel);
            ((had_u && !any_urgent) || (had_m && !any_maint)) && !any_urgent && !any_maint
        };
        if notify_idle {
            self.fast_idle_notify.notify_one();
        }
    }

    fn clear_sticky_local_ip(&self, peer: DiscoPublicKey, dst: SocketAddr) {
        let mut paths = lock(&self.paths);
        if let Some(pp) = paths.get_mut(&peer) {
            pp.set_candidate_local_ip(dst, None);
        } else if let Some((_, pp)) = paths.inactive_owner_mut_with_key(&peer) {
            pp.set_candidate_local_ip(dst, None);
        }
    }
}

impl Drop for DeferredHopRefreshGuard {
    fn drop(&mut self) {
        if let Some((peer, tx_id)) = self.current.take() {
            self.cancel_one(peer, tx_id);
        }
        while let Some(pkt) = self.remaining.pop_front() {
            if let Some((peer, tx_id)) = pkt.direct_ping {
                self.cancel_one(peer, tx_id);
            }
        }
    }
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

    /// Notifier signalled whenever `Self::note_reflexive_at` or [`Self::set_portmapped`] learns
    /// a reflexive or port-mapped endpoint on the active socket.
    pub fn reflexive_notify(&self) -> Arc<Notify> {
        Arc::clone(&self.reflexive_notify)
    }

    /// Whether [`Self::hop_ephemeral_port`] is still within its bounded `250 ms` post-hop STUN
    /// grace window awaiting a fresh reflexive/portmapped endpoint before advertising.
    #[inline]
    pub fn is_awaiting_post_hop_stun(&self, now: Instant) -> bool {
        !self.only_tcp_443()
            && lock(&self.post_hop_stun_grace_until).is_some_and(|until| now < until)
    }

    /// Clear any active post-hop STUN advertisement grace window.
    #[inline]
    pub fn clear_post_hop_stun_grace(&self) {
        *lock(&self.post_hop_stun_grace_until) = None;
    }

    /// Whether any tracked peer has had session or data activity within `SESSION_ACTIVE_TIMEOUT`.
    pub fn has_any_active_peer(&self, now: Instant) -> bool {
        let direct_active = lock(&self.paths).values().any(|pp| {
            pp.is_active(now)
                || pp.has_recent_data_tx_within(now, crate::path::SESSION_ACTIVE_TIMEOUT)
        });
        if direct_active {
            return true;
        }
        lock(&self.relay_paths).by_peer.values().any(|slots| {
            slots
                .iter()
                .any(|s| s.has_recent_data_tx_within(now, crate::path::SESSION_ACTIVE_TIMEOUT))
        })
    }

    #[inline]
    pub(in crate::sock) fn peer_has_recent_data_tx(
        &self,
        peer: &DiscoPublicKey,
        now: Instant,
    ) -> bool {
        if lock(&self.paths)
            .get(peer)
            .is_some_and(|pp| pp.has_recent_data_tx_within(now, PORT_HOP_ACTIVE_DATA_WINDOW))
        {
            return true;
        }
        lock(&self.relay_paths)
            .by_peer
            .get(peer)
            .is_some_and(|slots| {
                slots
                    .iter()
                    .any(|s| s.has_recent_data_tx_within(now, PORT_HOP_ACTIVE_DATA_WINDOW))
            })
    }

    /// Immediately abort all active `5s` retiring socket drain tasks, cancel any deferred post-hop
    /// refresh task, and release their fds.
    pub(super) fn abort_retiring_drains(&self) {
        let deferred_abort = lock(&self.post_hop_refresh_abort).take();
        if let Some(handle) = deferred_abort {
            handle.abort();
        }
        *lock(&self.post_hop_stun_grace_until) = None;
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

    pub(in crate::sock) fn clear_direct_rx_cache(&self) {
        for set in &self.direct_rx_slots {
            set[0].store(0, Ordering::Relaxed);
            set[1].store(0, Ordering::Relaxed);
        }
    }

    fn spawn_retiring_drain_group(
        &self,
        old_socks: Vec<(Arc<UdpSocket>, bool)>,
        retired_connected: Vec<(Arc<UdpSocket>, SocketAddr)>,
        old_port_lock: Option<PortLockGuard>,
    ) {
        let total_tasks = old_socks.len() + retired_connected.len();
        if total_tasks == 0 {
            return;
        }
        let to_demux = lock(&self.connected).demux_sender();
        let group_id = self.next_retiring_group_id.fetch_add(1, Ordering::Relaxed);
        let deadline = tokio::time::Instant::now() + PORT_HOP_DRAIN_WINDOW;

        let mut evicted = Vec::new();
        {
            let mut groups = lock(&self.retiring_drains);
            if self.only_tcp_443() {
                self.has_retiring_drain
                    .store(!groups.is_empty(), Ordering::Release);
                return;
            }
            while groups.len() >= MAX_RETIRING_SOCKET_GROUPS {
                if let Some(oldest) = groups.pop_front() {
                    evicted.push(oldest);
                }
            }

            let mut port_lock_holder = old_port_lock;
            let mut aborts = Vec::with_capacity(total_tasks);
            let remaining = Arc::new(std::sync::atomic::AtomicUsize::new(total_tasks));
            let mut spawned = 0usize;

            for (sock, udp_gro) in old_socks {
                spawned += 1;
                let tx = to_demux.clone();
                let held_lock = if spawned == total_tasks {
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
                        let mut g = lock(&drains);
                        g.retain(|entry| entry.id != group_id);
                        if g.is_empty() {
                            flag.store(false, Ordering::Release);
                        }
                    }
                });
                aborts.push(join.abort_handle());
            }

            for (conn_sock, remote) in retired_connected {
                spawned += 1;
                let tx = to_demux.clone();
                let held_lock = if spawned == total_tasks {
                    port_lock_holder.take()
                } else {
                    None
                };
                let rem = Arc::clone(&remaining);
                let drains = Arc::clone(&self.retiring_drains);
                let flag = Arc::clone(&self.has_retiring_drain);
                let join = tokio::spawn(async move {
                    let _port_lock = held_lock;
                    run_retiring_connected_socket_drain(conn_sock, remote, tx, deadline).await;
                    if rem.fetch_sub(1, Ordering::AcqRel) == 1 {
                        let mut g = lock(&drains);
                        g.retain(|entry| entry.id != group_id);
                        if g.is_empty() {
                            flag.store(false, Ordering::Release);
                        }
                    }
                });
                aborts.push(join.abort_handle());
            }

            if remaining.load(Ordering::Acquire) > 0 {
                groups.push_back(RetiringDrainGroup {
                    id: group_id,
                    aborts,
                });
            }
            self.has_retiring_drain
                .store(!groups.is_empty(), Ordering::Release);
        }

        for old in evicted {
            for handle in old.aborts {
                handle.abort();
            }
        }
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

        // Retire connected per-peer sockets into the 5s inbound drain (`T4-F7`) and clear only
        // local-port-bound artifacts (`reflexive`, `portmapped`, `stun_in_flight`, RX caches)
        // while keeping confirmed peer paths intact.
        let retired_connected = lock(&self.connected).take_ready_sockets();
        lock(&self.reflexive).clear();
        *lock(&self.portmapped) = None;
        *lock(&self.post_hop_stun_grace_until) =
            (!self.only_tcp_443()).then_some(now + PORT_HOP_STUN_GRACE);
        *lock(&self.cached_dynamic_relay_ips) = None;
        lock(&self.stun_in_flight).clear();
        self.clear_direct_rx_cache();
        self.clear_relay_rx_cache();
        self.refresh_cached_self_ips_from_ifaces(None, &[]);
        self.reset_port_hop_cooldown_at(now);

        self.spawn_retiring_drain_group(old_socks, retired_connected, old_port_lock);
        self.emit_post_hop_refreshes(&new_sock0, new_addr, now);
        self.port_hopped_notify.notify_one();

        tracing::info!(
            old_port,
            new_port,
            "magicsock: completed make-before-break ephemeral UDP source-port hop"
        );
        Ok(Some((old_port, new_port)))
    }

    fn emit_post_hop_refreshes(
        &self,
        new_sock: &Arc<UdpSocket>,
        bound_addr: SocketAddr,
        now: Instant,
    ) {
        if let Some(prev_abort) = lock(&self.post_hop_refresh_abort).take() {
            prev_abort.abort();
        }
        if self.only_tcp_443() {
            return;
        }
        let mut outgoing: Vec<PreparedHopSend> = Vec::new();
        let our_node_key = self.node_key();
        let allow_direct = self.path_policy().allows_direct();
        let allow_degraded_verify = self.path_policy() == crate::quality::PathPolicy::Auto;

        // (a) Reset pre-hop probe loss / MTU transient state across ALL `PeerPaths`, and emit
        //     immediate Direct Disco refresh `Ping`s when `allows_direct()`.
        let mut direct_targets = Vec::new();
        let mut wake_fast = false;
        let mut notify_idle = false;
        {
            let mut paths = lock(&self.paths);
            for (&peer, pp) in paths.iter_mut() {
                pp.reset_pre_hop_probe_state(now);
                if allow_direct {
                    if let Some(best) = pp.best_addr(now) {
                        let local_ip = pp.candidate_local_ip(best);
                        let tx_id = disco::random_tx_id();
                        pp.note_ping_sent(tx_id, best, now);
                        wake_fast = true;
                        direct_targets.push((peer, best, local_ip, tx_id));
                    } else if pp.is_active(now) {
                        for addr in pp.candidates_to_ping(now) {
                            let tx_id = disco::random_tx_id();
                            pp.note_ping_sent(tx_id, addr, now);
                            direct_targets.push((peer, addr, None, tx_id));
                        }
                    }
                }
            }
            let any_urgent = paths.has_any_unanswered_direct_tx();
            let any_maint = paths
                .values()
                .any(|p| p.has_probe_maintenance(now, allow_degraded_verify));
            let had_u = self
                .has_unanswered_direct_tx
                .swap(any_urgent, Ordering::AcqRel);
            let had_m = self
                .has_probe_maintenance
                .swap(any_maint, Ordering::AcqRel);
            if any_urgent || any_maint {
                wake_fast = true;
            } else if had_u || had_m {
                notify_idle = !self.has_unanswered_relay_tx.load(Ordering::Acquire);
            }
        }
        if notify_idle {
            self.fast_idle_notify.notify_one();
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
                direct_ping: Some((peer, tx_id)),
            });
        }

        // (b) Reset pre-hop loss/fast-probe state across ALL `RelayPath` slots, and initiate
        //     immediate `0x04` `BindUdpRelayEndpoint` client-port re-binds (`T4-F3`).
        let mut relay_binds: Vec<(DiscoPublicKey, SocketAddr, RelayHandshakeCommon)> = Vec::new();
        let silent_disco = self.is_silent_disco();
        {
            let mut relay = lock(&self.relay_paths);
            let relay_peers: Vec<DiscoPublicKey> = relay.by_peer.keys().copied().collect();
            let mut any_relay_armed = false;
            for peer in relay_peers {
                let best_key = relay.best_usable(&peer, now).map(crate::relay::RelayPath::slot_key);
                let Some(slots) = relay.by_peer.get_mut(&peer) else {
                    continue;
                };
                for slot in slots.iter_mut() {
                    slot.reset_pre_hop_probe_state();
                    slot.server_bound_addr = None;
                    slot.last_relay_rx_at = None;
                    if let Some(c) = slot.confirmed {
                        if (c.trust_until > now || slot.is_warm_standby(now))
                            && self.relay_addr_allowed(&c.addr)
                        {
                            let g = self.next_handshake_generation();
                            slot.begin_client_port_rebind(g, c.addr);
                            if !silent_disco
                                && c.trust_until > now
                                && best_key == Some(slot.slot_key())
                            {
                                slot.unanswered_relay_tx_since = Some(now);
                                slot.fast_probes_sent = 0;
                                slot.last_fast_probe_at = Some(now);
                                any_relay_armed = true;
                            } else {
                                slot.clear_fast_failover_state();
                            }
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
                        } else {
                            slot.clear_fast_failover_state();
                        }
                    } else {
                        let bind_cap = slot
                            .endpoint
                            .bind_lifetime
                            .min(crate::relay::MAX_RELAY_BIND_LIFETIME);
                        if slot.age(now) < bind_cap {
                            let g = self.next_handshake_generation();
                            slot.reset_unconfirmed_for_port_hop(g);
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
                        } else {
                            // DM-15: draw from the global counter (under the `relay_paths`
                            // lock) rather than a slot-local `+1`.
                            slot.reset_unconfirmed_for_port_hop(self.next_handshake_generation());
                        }
                    }
                }
            }
            if any_relay_armed {
                self.has_unanswered_relay_tx.store(true, Ordering::Release);
                wake_fast = true;
            } else {
                self.has_unanswered_relay_tx.store(false, Ordering::Release);
            }
        }
        if wake_fast {
            self.fast_failover_notify.notify_one();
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
                direct_ping: None,
            });
        }

        if outgoing.is_empty() {
            return;
        }

        let m = crate::metrics::metrics();
        let mut deferred = VecDeque::new();
        for pkt in outgoing {
            if self.only_tcp_443() {
                if let Some((peer, tx_id)) = pkt.direct_ping {
                    self.cancel_inflight_for_peer(peer, tx_id, true);
                }
                continue;
            }
            #[cfg(test)]
            if lock(&self.unreachable).contains(&pkt.dst) {
                if let Some((peer, tx_id)) = pkt.direct_ping {
                    self.cancel_inflight_for_peer(peer, tx_id, true);
                }
                continue;
            }
            if pkt.local_ip.is_none() {
                let wire_dst = crate::pktinfo::map_dst_for_socket(pkt.dst, bound_addr.is_ipv6());
                match new_sock.try_send_to(&pkt.wire, wire_dst) {
                    Ok(_) => {
                        if pkt.direct_ping.is_some() {
                            m.disco_ping_sent.inc();
                        }
                        continue;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(_) => {
                        if let Some((peer, tx_id)) = pkt.direct_ping {
                            self.cancel_inflight_for_peer(peer, tx_id, true);
                        }
                        continue;
                    }
                }
            }
            deferred.push_back(pkt);
        }

        if !deferred.is_empty() {
            let sock = Arc::clone(new_sock);
            let path_policy_cell = Arc::new(std::sync::atomic::AtomicU8::new(
                self.path_policy.load(Ordering::Relaxed),
            ));
            let mut guard = DeferredHopRefreshGuard {
                paths: Arc::clone(&self.paths),
                path_policy: path_policy_cell,
                only_tcp_443: Arc::clone(&self.only_tcp_443),
                has_unanswered_direct_tx: Arc::clone(&self.has_unanswered_direct_tx),
                has_probe_maintenance: Arc::clone(&self.has_probe_maintenance),
                fast_idle_notify: Arc::clone(&self.fast_idle_notify),
                current: None,
                remaining: deferred,
            };
            let handle = tokio::spawn(async move {
                let m = crate::metrics::metrics();
                while let Some(pkt) = guard.remaining.pop_front() {
                    guard.current = pkt.direct_ping;
                    if guard.only_tcp_443.load(Ordering::Acquire) {
                        if let Some((peer, tx_id)) = guard.current.take() {
                            guard.cancel_one(peer, tx_id);
                        }
                        continue;
                    }
                    match crate::pktinfo::send_to_from(
                        &sock,
                        &pkt.wire,
                        pkt.dst,
                        pkt.local_ip,
                        bound_addr,
                    )
                    .await
                    {
                        Ok(cleared_local_ip) => {
                            let sent_ping = guard.current.take();
                            if cleared_local_ip
                                && let Some((peer, _)) = sent_ping
                            {
                                guard.clear_sticky_local_ip(peer, pkt.dst);
                            }
                            if sent_ping.is_some() {
                                m.disco_ping_sent.inc();
                            }
                        }
                        Err(_) => {
                            if let Some((peer, tx_id)) = guard.current.take() {
                                guard.cancel_one(peer, tx_id);
                            }
                        }
                    }
                }
            })
            .abort_handle();
            if self.only_tcp_443() {
                handle.abort();
            } else {
                if let Some(prev) = lock(&self.post_hop_refresh_abort).replace(handle) {
                    prev.abort();
                }
            }
        }
    }

    /// Immediately emit a rate-limited reverse Direct Disco `Ping` when an authenticated
    /// uncontested `Inbound::Ping` arrives from a newly learned / never-probed non-`best` port
    /// (`T4-F2`), allowing remote peers to confirm a make-before-break port hop in `1 RTT`.
    pub(super) async fn maybe_probe_unbest_inbound_ping_source(
        &self,
        path_owner: DiscoPublicKey,
        sender: DiscoPublicKey,
        canon_from: SocketAddr,
        local_ip: Option<IpAddr>,
    ) {
        if self.only_tcp_443() || !self.path_policy().allows_direct() {
            return;
        }
        let probe_now = Self::clock_now();
        let should_consider = {
            let paths = lock(&self.paths);
            paths.get(&path_owner).is_some_and(|pp| {
                pp.best_addr(probe_now)
                    .is_some_and(|cur_best| cur_best != canon_from)
                    && pp.candidate_needs_inbound_ping_probe(canon_from, probe_now)
            })
        };
        if !should_consider || !self.allow_derp_peer_signal(path_owner, 5) {
            return;
        }

        let allow_degraded_verify = self.path_policy() == crate::quality::PathPolicy::Auto;
        let (targets, mtu_changed, wake_maint) = {
            let mut paths = lock(&self.paths);
            if self.only_tcp_443() || !self.path_policy().allows_direct() {
                return;
            }
            let Some(pp) = paths.get_mut(&path_owner) else {
                return;
            };
            pp.prune_expired_pings(probe_now);
            let Some(cur_best) = pp.best_addr(probe_now) else {
                return;
            };
            if cur_best == canon_from
                || !pp.candidate_needs_inbound_ping_probe(canon_from, probe_now)
            {
                return;
            }
            let mut targets = Vec::with_capacity(2);
            let probe_tx = disco::random_tx_id();
            pp.disarm_small_inflight_loss_to(canon_from);
            pp.note_ping_sent(probe_tx, canon_from, probe_now);
            targets.push((canon_from, local_ip, probe_tx));

            if cur_best.ip().to_canonical() != canon_from.ip().to_canonical()
                && !pp.has_small_inflight_to(cur_best)
            {
                let best_lip = pp.candidate_local_ip(cur_best);
                let best_tx = disco::random_tx_id();
                pp.note_ping_sent(best_tx, cur_best, probe_now);
                targets.push((cur_best, best_lip, best_tx));
            }
            let mtu_changed = pp.take_mtu_state_changed();
            let maint = pp.has_probe_maintenance(probe_now, allow_degraded_verify);
            if maint {
                self.has_probe_maintenance.store(true, Ordering::Release);
            }
            (targets, mtu_changed, maint)
        };

        if mtu_changed {
            self.path_confirmed_notify.notify_one();
            self.relay_standby_notify.notify_one();
        }
        if wake_maint {
            self.fast_failover_notify.notify_one();
        }

        let Some(bx) = self.get_or_cache_disco_box(sender, false, None) else {
            for (_, _, tx_id) in targets {
                self.cancel_inflight_for_peer(path_owner, tx_id, true);
            }
            return;
        };
        let our_node_key = self.node_key();
        let m = crate::metrics::metrics();
        for (dst, lip, tx_id) in targets {
            let Ok(wire) =
                disco::seal_ping_with_box(self.our_disco_pub, our_node_key, &bx, tx_id)
            else {
                self.cancel_inflight_for_peer(path_owner, tx_id, true);
                continue;
            };
            match self.send_udp_for_peer(&sender, &wire, dst, lip).await {
                Ok(true) => {
                    m.disco_ping_sent.inc();
                }
                Ok(false) => {
                    self.cancel_inflight_for_peer(path_owner, tx_id, true);
                }
                Err(e) => {
                    if !Self::is_local_emsgsize(&e) {
                        self.cancel_inflight_for_peer(path_owner, tx_id, true);
                    }
                }
            }
        }
    }

    pub(in crate::sock) fn post_hop_direct_fast_wait(&self, now: Instant) -> Option<Duration> {
        let allow_degraded_verify = self.path_policy() == crate::quality::PathPolicy::Auto;
        let mut next_wait: Option<Duration> = None;
        let paths = lock(&self.paths);
        for pp in paths.values() {
            if pp.best_addr(now).is_some()
                && let Some(exp_wait) = pp.next_small_probe_expiry(now)
            {
                let wait = exp_wait.max(Duration::from_millis(1));
                next_wait = Some(next_wait.map_or(wait, |cur| cur.min(wait)));
            }
            if allow_degraded_verify
                && let Some(verify_wait) = pp.next_degraded_verify_wait(now)
            {
                let wait = verify_wait.max(Duration::from_millis(1));
                next_wait = Some(next_wait.map_or(wait, |cur| cur.min(wait)));
            }
        }
        next_wait
    }

    pub(in crate::sock) fn post_hop_relay_fast_wait(&self, now: Instant) -> Option<Duration> {
        let mut next_wait: Option<Duration> = None;
        let relay = lock(&self.relay_paths);
        for slots in relay.by_peer.values() {
            for slot in slots {
                if slot.has_unanswered_relay_tx() && slot.usable(now).is_some() {
                    let (_, spacing) = slot.fast_failover_timings(now);
                    let wait = spacing.max(Duration::from_millis(1));
                    next_wait = Some(next_wait.map_or(wait, |cur| cur.min(wait)));
                }
            }
        }
        next_wait
    }

    /// Evaluate whether active-flow probe degradation (`last_data_tx_at` within `15s` AND `>= 2`
    /// consecutive probe timeouts or transition into `is_degraded()`) on the **currently selected
    /// active UDP leg** (`T4-F4`) warrants an automatic Make-Before-Break source-port hop past the
    /// `60s` cooldown. Returns `true` iff a port hop executed.
    pub(in crate::sock) fn maybe_hop_on_degradation_at(
        &self,
        direct_degraded_peers: &[DiscoPublicKey],
        relay_degraded_peers: &[DiscoPublicKey],
        now: Instant,
    ) -> bool {
        if !self.ephemeral_port_hopping_allowed() || self.only_tcp_443() {
            return false;
        }
        if now < *lock(&self.port_hop_cooldown_until) {
            return false;
        }

        let mut active_data_peers: Vec<DiscoPublicKey> = Vec::new();
        {
            let paths = lock(&self.paths);
            for (&peer, pp) in paths.iter() {
                if pp.has_recent_data_tx_within(now, PORT_HOP_ACTIVE_DATA_WINDOW) {
                    active_data_peers.push(peer);
                }
            }
        }
        {
            let relay = lock(&self.relay_paths);
            for (&peer, slots) in &relay.by_peer {
                if !active_data_peers.contains(&peer)
                    && slots
                        .iter()
                        .any(|s| s.has_recent_data_tx_within(now, PORT_HOP_ACTIVE_DATA_WINDOW))
                {
                    active_data_peers.push(peer);
                }
            }
        }
        if active_data_peers.is_empty() {
            return false;
        }

        let mut should_hop = false;
        for peer in active_data_peers {
            match self.peek_udp_leg(&peer, now) {
                Some(SelectedUdpLeg::Direct { .. }) => {
                    let degraded = direct_degraded_peers.contains(&peer)
                        || lock(&self.paths)
                            .get(&peer)
                            .is_some_and(|pp| pp.best_has_consecutive_probe_losses(now, 2));
                    if degraded {
                        should_hop = true;
                        break;
                    }
                }
                Some(SelectedUdpLeg::PeerRelay { .. }) => {
                    let degraded = relay_degraded_peers.contains(&peer)
                        || lock(&self.relay_paths)
                            .periodic_winner_eligible_for_port_hop(&peer, now);
                    if degraded {
                        should_hop = true;
                        break;
                    }
                }
                None => {}
            }
        }

        if !should_hop {
            return false;
        }
        match self.hop_ephemeral_port_at(now) {
            Ok(Some(_)) => true,
            Ok(None) => false,
            Err(e) => {
                tracing::debug!(
                    error = %e,
                    "magicsock: automatic degradation-triggered source-port hop failed"
                );
                false
            }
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

async fn run_retiring_connected_socket_drain(
    sock: Arc<UdpSocket>,
    remote: SocketAddr,
    to_demux: mpsc::Sender<crate::connected::Received>,
    deadline: tokio::time::Instant,
) {
    let fallback_lip = sock
        .local_addr()
        .ok()
        .map(|a| a.ip().to_canonical())
        .filter(|&ip| crate::pktinfo::usable_local_ip(ip));
    let mut buf = vec![0u8; RECV_BUF + 1];
    let mut turns: u8 = 0;

    loop {
        if tokio::time::Instant::now() >= deadline || to_demux.is_closed() {
            break;
        }
        let recv_res = tokio::select! {
            biased;
            () = tokio::time::sleep_until(deadline) => break,
            () = to_demux.closed() => break,
            r = crate::pktinfo::recv_connected_cmsg_flags(&sock, &mut buf) => r,
        };

        match recv_res {
            Ok((n, info, cmsg_truncated, payload_truncated)) => {
                if cmsg_truncated || payload_truncated || n > RECV_BUF {
                    continue;
                }
                let slice = &buf[..n];
                if !is_retiring_data_payload(slice) {
                    continue;
                }
                let local_ip = info.local_ip.or(fallback_lip);
                let pkt = if n <= crate::receive_batch::INPLACE_COPY_THRESHOLD {
                    PacketMut::from(slice)
                } else {
                    ts_packet::pool::acquire_from_slice(slice)
                };
                let batch = crate::receive_batch::Received::One(
                    crate::receive_batch::Datagram::new_retiring(pkt, remote, local_ip),
                );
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
