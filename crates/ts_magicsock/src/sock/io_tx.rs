//! WireGuard TX batching, FEC/header-mask encoding, and TCP-TLS `:443` fallback helpers.

use super::*;

#[inline]
fn is_non_keepalive_wg_transport(pkt: &[u8]) -> bool {
    pkt.len() > 32 && pkt.first() == Some(&4)
}

#[inline]
fn peer_queue_hint(peer: &DiscoPublicKey) -> usize {
    let b = peer.to_bytes();
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]) as usize
}

/// RAII recycle guard returning a pooled [`ts_packet::PacketMut`] to `ts_packet::pool` on drop
/// (including async future cancellation across `.await`).
struct PooledPktGuard(Option<ts_packet::PacketMut>);

impl PooledPktGuard {
    #[inline]
    const fn new(pkt: ts_packet::PacketMut) -> Self {
        Self(Some(pkt))
    }

    #[inline]
    fn as_slice(&self) -> &[u8] {
        self.0.as_ref().map_or(&[], ts_packet::PacketMut::as_ref)
    }
}

impl Drop for PooledPktGuard {
    fn drop(&mut self) {
        if let Some(pkt) = self.0.take() {
            ts_packet::pool::recycle_packet(pkt);
        }
    }
}

/// RAII recycle guard for `1..=3` encoded FEC shards held across `.await`.
struct PooledShardsGuard([Option<ts_packet::PacketMut>; crate::fec::MAX_SHARDS_PER_ENCODE]);

impl Drop for PooledShardsGuard {
    fn drop(&mut self) {
        for slot in &mut self.0 {
            if let Some(pkt) = slot.take() {
                ts_packet::pool::recycle_packet(pkt);
            }
        }
    }
}

enum PreparedSingleTx {
    Direct {
        addr: SocketAddr,
        local_ip: Option<IpAddr>,
        masked: Option<PooledPktGuard>,
    },
    DirectFec {
        addr: SocketAddr,
        local_ip: Option<IpAddr>,
        shards: Box<PooledShardsGuard>,
        count: usize,
    },
    Relay {
        addr: SocketAddr,
        wire: PooledPktGuard,
        payload_len: i64,
    },
    RelayFec {
        addr: SocketAddr,
        shards: Box<(
            PooledShardsGuard,
            [i64; crate::fec::MAX_SHARDS_PER_ENCODE],
        )>,
        count: usize,
    },
}

impl MagicSock {
    /// Pins `local_ip` via `IP_PKTINFO` / `IPV6_PKTINFO` on wildcard-bound sockets, returning
    /// `(sent, local_ip_invalidated)`. Attempts non-blocking `try_send` / `try_sendmsg` first so
    /// 99.999% of sends complete synchronously without inflating caller `Future` state machines.
    pub(super) async fn send_udp_from_on_queue(
        &self,
        queue_hint: usize,
        buf: &[u8],
        addr: SocketAddr,
        local_ip: Option<IpAddr>,
    ) -> Result<(bool, bool), Error> {
        if self.only_tcp_443() {
            return Ok((false, false));
        }
        #[cfg(test)]
        if lock(&self.unreachable).contains(&addr) {
            return Err(Error::Io(std::io::ErrorKind::HostUnreachable.into()));
        }
        let mut retry_connected_in_slow = true;
        if let Some(sock) = self.fast_sock_for_queue(queue_hint) {
            let connected = {
                let mut c = lock(&self.connected);
                if c.enabled() {
                    c.socket_for(addr, local_ip)
                } else {
                    None
                }
            };
            let mut need_slow = false;
            if let Some(c) = connected {
                if buf.len() > crate::pktinfo::max_udp_payload_for(addr) {
                    let err = crate::pktinfo::emsgsize_error();
                    lock(&self.connected).note_send_result(addr, &c, false);
                    retry_connected_in_slow = false;
                    tracing::trace!(%addr, error = %err, "connected send failed; using shared socket");
                } else {
                    match c.try_send(buf) {
                        Ok(_) => {
                            lock(&self.connected).note_send_result(addr, &c, true);
                            return Ok((true, false));
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            need_slow = true;
                        }
                        Err(e) => {
                            lock(&self.connected).note_send_result(addr, &c, false);
                            retry_connected_in_slow = false;
                            tracing::trace!(%addr, error = %e, "connected send failed; using shared socket");
                        }
                    }
                }
            } else {
                retry_connected_in_slow = false;
            }
            if !need_slow {
                let bound_addr = *lock(&self.bound_addr);
                match crate::pktinfo::try_send_to_from(&sock, buf, addr, local_ip, bound_addr) {
                    Ok(invalidated) => {
                        if invalidated {
                            lock(&self.connected).remove(addr);
                        }
                        self.note_shared_sent(addr, buf.len(), &sock, local_ip);
                        return Ok((true, invalidated));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e.into()),
                }
            }
        }
        Box::pin(self.send_udp_from_on_queue_slow(
            queue_hint,
            buf,
            addr,
            local_ip,
            retry_connected_in_slow,
        ))
        .await
    }

    async fn send_udp_from_on_queue_slow(
        &self,
        queue_hint: usize,
        buf: &[u8],
        addr: SocketAddr,
        local_ip: Option<IpAddr>,
        retry_connected: bool,
    ) -> Result<(bool, bool), Error> {
        let sock = match self.fast_sock_for_queue(queue_hint) {
            Some(s) => s,
            None => Box::pin(self.wait_sock_rebind()).await?,
        };
        if self.only_tcp_443() {
            return Ok((false, false));
        }
        let connected = if retry_connected {
            let mut c = lock(&self.connected);
            if c.enabled() {
                c.socket_for(addr, local_ip)
            } else {
                None
            }
        } else {
            None
        };
        if let Some(c) = connected {
            let sent = if buf.len() > crate::pktinfo::max_udp_payload_for(addr) {
                Err(crate::pktinfo::emsgsize_error())
            } else {
                c.send(buf).await
            };
            lock(&self.connected).note_send_result(addr, &c, sent.is_ok());
            match sent {
                Ok(_) => return Ok((true, false)),
                Err(e) => {
                    tracing::trace!(%addr, error = %e, "connected send failed; using shared socket")
                }
            }
        }
        let bound_addr = *lock(&self.bound_addr);
        let invalidated =
            crate::pktinfo::send_to_from(&sock, buf, addr, local_ip, bound_addr).await?;
        if invalidated {
            lock(&self.connected).remove(addr);
        }
        self.note_shared_sent(addr, buf.len(), &sock, local_ip);
        Ok((true, invalidated))
    }

    /// Send to `addr` for `peer` with optional sticky `local_ip`, clearing `addr`'s cached
    /// `local_ip` if `sendmsg` reported it unusable and fell back to plain `send_to`.
    pub(super) async fn send_udp_for_peer_on_queue(
        &self,
        queue_hint: usize,
        peer: &DiscoPublicKey,
        buf: &[u8],
        addr: SocketAddr,
        local_ip: Option<IpAddr>,
    ) -> Result<bool, Error> {
        let (sent, invalidated) = self
            .send_udp_from_on_queue(queue_hint, buf, addr, local_ip)
            .await?;
        if invalidated {
            let mut paths = lock(&self.paths);
            if let Some(pp) = paths.get_mut(peer) {
                pp.set_candidate_local_ip(addr, None);
            }
            if let Some((_, pp)) = paths.inactive_owner_mut_with_key(peer) {
                pp.set_candidate_local_ip(addr, None);
            }
        }
        Ok(sent)
    }

    pub(super) async fn send_udp_for_peer(
        &self,
        peer: &DiscoPublicKey,
        buf: &[u8],
        addr: SocketAddr,
        local_ip: Option<IpAddr>,
    ) -> Result<bool, Error> {
        let masked_guard = if buf.len() <= 2048
            && let Some(key) = self.peer_header_mask_key(peer)
        {
            let mut pkt = ts_packet::pool::acquire_from_slice(buf);
            key.mask_disco_in_place(pkt.as_mut());
            Some(PooledPktGuard::new(pkt))
        } else {
            None
        };
        let wire = masked_guard.as_ref().map_or(buf, PooledPktGuard::as_slice);
        self.send_udp_for_peer_on_queue(0, peer, wire, addr, local_ip)
            .await
    }

    /// Record authenticated UDP RX (direct or PeerRelay) to immediately clear any active
    /// TCP-TLS `:443` fast-fallback state and reset bounded UDP recovery backoff.
    pub(super) fn record_udp_rx_for_tcp443_recovery(
        &self,
        peer: &DiscoPublicKey,
        now: Instant,
    ) {
        let mut recovered = false;
        {
            let mut paths = lock(&self.paths);
            if let Some(pp) = paths.get_mut(peer) {
                recovered = pp.tcp_fallback().is_active();
                pp.tcp_fallback_mut().record_udp_rx(now);
            }
            if recovered
                && !paths
                    .iter_mut()
                    .any(|(_, pp)| pp.tcp_fallback().is_active())
            {
                self.has_tcp443_fallback.store(false, Ordering::Release);
            }
        }
        if recovered {
            self.path_confirmed_notify.notify_one();
        }
    }

    /// Whether `peer` is currently latched in `1.5–2.5s` all-UDP blackhole TCP-TLS `:443` (DERP)
    /// fast fallback.
    pub fn is_peer_in_tcp443_fallback(&self, peer: &DiscoPublicKey) -> bool {
        if !self.has_tcp443_fallback.load(Ordering::Acquire) {
            return false;
        }
        lock(&self.paths)
            .get(peer)
            .is_some_and(|pp| pp.tcp_fallback().is_active())
    }

    /// Rotate to the next available DERP region when the active TCP-TLS `:443` stream for `peer`
    /// stalls during fast fallback.
    pub fn rotate_peer_tcp443_derp_region(
        &self,
        peer: &DiscoPublicKey,
        available_regions: &[u16],
    ) -> Option<u16> {
        let rotated = {
            let mut paths = lock(&self.paths);
            paths
                .get_mut(peer)
                .and_then(|pp| pp.tcp_fallback_mut().rotate_derp_region(available_regions))
        };
        if rotated.is_some() {
            self.path_confirmed_notify.notify_one();
        }
        rotated
    }

    /// Poll whether a bounded UDP recovery probe (`15s -> 30s -> 60s` backoff) is due for `peer`
    /// while in TCP-TLS `:443` fast fallback.
    pub fn poll_peer_tcp443_recovery_probe(&self, peer: &DiscoPublicKey, now: Instant) -> bool {
        if !self.has_tcp443_fallback.load(Ordering::Acquire) {
            return false;
        }
        let mut paths = lock(&self.paths);
        paths
            .get_mut(peer)
            .is_some_and(|pp| pp.tcp_fallback_mut().next_recovery_probe_due(now))
    }

    /// Send a WireGuard datagram to a peer over its confirmed direct path, else over a confirmed
    /// **peer-relay** path.
    ///
    /// The order is upstream's: "Direct connections, e.g. `CallMeMaybe`-signaled, take priority
    /// over `CallMeMaybeVia` paths" (`disco.CallMeMaybeVia`). A relay leg still beats DERP — it is
    /// one UDP hop through a relay a peer named and we handshook with, rather than a round trip
    /// through a DERP region — so it is tried before giving up.
    ///
    /// Fails with [`Error::NoPath`] when neither exists. This is deliberately a hard error: the
    /// caller keeps the peer on DERP rather than leaking via a host dial. Both legs go out of the
    /// one bound socket, so neither is a second egress.
    pub async fn send_wireguard(&self, peer: &DiscoPublicKey, data: &[u8]) -> Result<(), Error> {
        self.send_wireguard_on_queue(peer_queue_hint(peer), peer, data)
            .await
    }

    fn prepare_single_wireguard_tx(
        &self,
        peer: &DiscoPublicKey,
        data: &[u8],
    ) -> Result<PreparedSingleTx, Error> {
        let leg = self
            .select_udp_leg_for_data_send(
                peer,
                Self::clock_now(),
                is_non_keepalive_wg_transport(data),
            )
            .ok_or(Error::NoPath)?;
        match leg {
            SelectedUdpLeg::Direct { addr, local_ip, .. } => {
                let peer_mask_key = self.peer_header_mask_key(peer);
                let masked_pkt = peer_mask_key
                    .as_ref()
                    .and_then(|key| crate::header_mask::mask_wireguard_into_pooled(key, data))
                    .map(PooledPktGuard::new);
                let wire = masked_pkt.as_ref().map_or(data, PooledPktGuard::as_slice);
                if let Some((shards, count)) =
                    self.encode_peer_fec(peer, wire, peer_mask_key.as_ref())
                {
                    return Ok(PreparedSingleTx::DirectFec {
                        addr,
                        local_ip,
                        shards: Box::new(PooledShardsGuard(shards)),
                        count,
                    });
                }
                Ok(PreparedSingleTx::Direct {
                    addr,
                    local_ip,
                    masked: masked_pkt,
                })
            }
            SelectedUdpLeg::PeerRelay { addr, vni } => {
                // Relayed data carries the Geneve WireGuard protocol and never the control bit: the
                // relay server forwards it to the peer rather than terminating it.
                let wg_key = self.peer_header_mask_key(peer);
                let relay_key = if self.local_header_mask()
                    && self.header_mask_peers_active.load(Ordering::Relaxed) > 0
                {
                    lock(&self.relay_paths)
                        .server_disco_for_addr_vni(addr, vni)
                        .and_then(|srv| self.peer_header_mask_key(&srv))
                } else {
                    None
                };
                if self.is_peer_fec_encoding(peer) {
                    let fec_shards = {
                        let inner_pkt = wg_key
                            .as_ref()
                            .and_then(|key| {
                                crate::header_mask::mask_wireguard_into_pooled(key, data)
                            })
                            .map(PooledPktGuard::new);
                        let inner = inner_pkt.as_ref().map_or(data, PooledPktGuard::as_slice);
                        self.encode_peer_fec(peer, inner, wg_key.as_ref())
                    };
                    if let Some((mut shards, count)) = fec_shards {
                        let mut inner_lens = [0i64; crate::fec::MAX_SHARDS_PER_ENCODE];
                        let hdr_len = ts_packet::geneve::GENEVE_FIXED_HEADER_LEN;
                        for idx in 0..count {
                            if let Some(mut pkt) = shards[idx].take() {
                                inner_lens[idx] = pkt.len() as i64;
                                if hdr_len + pkt.len() <= 2048 {
                                    let mut hdr = ts_packet::geneve::GeneveHeader {
                                        control: false,
                                        protocol: ts_packet::geneve::GENEVE_PROTOCOL_WIREGUARD,
                                        vni,
                                    }
                                    .encode();
                                    if let Some(ref rkey) = relay_key {
                                        rkey.mask_geneve_in_place(&mut hdr, pkt.as_ref());
                                    }
                                    pkt.extend_front_from_slice(&hdr);
                                    shards[idx] = Some(pkt);
                                } else {
                                    ts_packet::pool::recycle_packet(pkt);
                                }
                            }
                        }
                        return Ok(PreparedSingleTx::RelayFec {
                            addr,
                            shards: Box::new((PooledShardsGuard(shards), inner_lens)),
                            count,
                        });
                    }
                }
                let wire = PooledPktGuard::new(
                    crate::header_mask::encap_geneve_wireguard_into_pooled(
                        wg_key.as_ref(),
                        relay_key.as_ref(),
                        vni,
                        data,
                    ),
                );
                Ok(PreparedSingleTx::Relay {
                    addr,
                    wire,
                    payload_len: data.len() as i64,
                })
            }
        }
    }

    async fn send_fec_prepared_on_queue(
        &self,
        queue_hint: usize,
        peer: &DiscoPublicKey,
        tx: PreparedSingleTx,
    ) -> Result<(), Error> {
        let m = crate::metrics::metrics();
        match tx {
            PreparedSingleTx::DirectFec {
                addr,
                local_ip,
                mut shards,
                count,
            } => {
                for slot in &mut shards.0[..count] {
                    if let Some(pkt) = slot.take() {
                        let pkt_guard = PooledPktGuard::new(pkt);
                        let wire_slice = pkt_guard.as_slice();
                        let len = wire_slice.len() as i64;
                        let res = self
                            .send_udp_for_peer_on_queue(
                                queue_hint, peer, wire_slice, addr, local_ip,
                            )
                            .await;
                        drop(pkt_guard);
                        match res {
                            Ok(true) => {
                                m.send_udp.inc();
                                m.send_udp_bytes.add(len);
                            }
                            Ok(false) => {}
                            Err(e) => {
                                m.send_udp_error.inc();
                                return Err(e);
                            }
                        }
                    }
                }
                Ok(())
            }
            PreparedSingleTx::RelayFec {
                addr,
                mut shards,
                count,
            } => {
                for idx in 0..count {
                    if let Some(pkt) = shards.0.0[idx].take() {
                        let inner_len = shards.1[idx];
                        let pkt_guard = PooledPktGuard::new(pkt);
                        let res = self
                            .send_relay_datagram_on_queue(queue_hint, pkt_guard.as_slice(), addr)
                            .await;
                        drop(pkt_guard);
                        match res {
                            Ok(true) => {
                                m.send_peer_relay.inc();
                                m.send_peer_relay_bytes.add(inner_len);
                            }
                            Ok(false) => {}
                            Err(e) => {
                                m.send_udp_error.inc();
                                return Err(e);
                            }
                        }
                    }
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    async fn send_wireguard_on_queue(
        &self,
        queue_hint: usize,
        peer: &DiscoPublicKey,
        data: &[u8],
    ) -> Result<(), Error> {
        if self.only_tcp_443() {
            return Ok(());
        }
        let m = crate::metrics::metrics();
        // All HeaderMaskKey material is zeroized on drop inside `prepare_single_wireguard_tx`
        // strictly before entering any `.await` suspension point.
        let prep = self.prepare_single_wireguard_tx(peer, data)?;
        if matches!(
            prep,
            PreparedSingleTx::DirectFec { .. } | PreparedSingleTx::RelayFec { .. }
        ) {
            return Box::pin(self.send_fec_prepared_on_queue(queue_hint, peer, prep)).await;
        }
        let (is_relay, addr, local_ip, pkt_guard, metric_bytes) = match prep {
            PreparedSingleTx::Direct {
                addr,
                local_ip,
                masked,
            } => {
                let wire_len = masked
                    .as_ref()
                    .map_or(data.len(), |g| g.as_slice().len()) as i64;
                (false, addr, local_ip, masked, wire_len)
            }
            PreparedSingleTx::Relay {
                addr,
                wire,
                payload_len,
            } => {
                #[cfg(test)]
                if !self.only_tcp_443() {
                    let tap = lock(&self.relay_send_tap).clone();
                    if let Some(tap) = tap {
                        drop(tap.send((addr, wire.as_slice().to_vec())));
                    }
                }
                (true, addr, None, Some(wire), payload_len)
            }
            PreparedSingleTx::DirectFec { .. } | PreparedSingleTx::RelayFec { .. } => {
                unreachable!()
            }
        };
        let wire = pkt_guard.as_ref().map_or(data, PooledPktGuard::as_slice);
        let res = self
            .send_udp_from_on_queue(queue_hint, wire, addr, local_ip)
            .await;
        drop(pkt_guard);
        match res {
            Ok((sent, invalidated)) => {
                if !is_relay && invalidated {
                    let mut paths = lock(&self.paths);
                    if let Some(pp) = paths.get_mut(peer) {
                        pp.set_candidate_local_ip(addr, None);
                    }
                    if let Some((_, pp)) = paths.inactive_owner_mut_with_key(peer) {
                        pp.set_candidate_local_ip(addr, None);
                    }
                }
                if sent {
                    if is_relay {
                        m.send_peer_relay.inc();
                        m.send_peer_relay_bytes.add(metric_bytes);
                    } else {
                        m.send_udp.inc();
                        m.send_udp_bytes.add(metric_bytes);
                    }
                }
                Ok(())
            }
            Err(e) => {
                m.send_udp_error.inc();
                Err(e)
            }
        }
    }

    /// Send a batch of WireGuard datagrams to `peer`: [`send_wireguard`](Self::send_wireguard) for
    /// each, except that on a direct path with a connected socket and batched I/O enabled they go
    /// out in as few `sendmsg_x` calls as possible. A packet the batch path couldn't send falls back
    /// to the per-packet path. Errors are as for `send_wireguard`, with [`Error::NoPath`] already
    /// handled (the batch is dropped, the peer stays on DERP).
    pub async fn send_wireguard_batch<P: AsRef<[u8]>>(
        &self,
        peer: &DiscoPublicKey,
        pkts: &[P],
    ) -> Result<(), Error> {
        self.send_wireguard_batch_on_queue(peer_queue_hint(peer), peer, pkts)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_direct_batch_slice<Q: AsRef<[u8]>>(
        &self,
        queue_hint: usize,
        peer: &DiscoPublicKey,
        wire_pkts: &[Q],
        addr: SocketAddr,
        local_ip: Option<IpAddr>,
        allow_gso: bool,
        max_gso_payload: usize,
    ) -> Result<usize, Error> {
        let connected = {
            let mut c = lock(&self.connected);
            if c.batched_io() {
                c.socket_for_batch(addr, local_ip)
            } else {
                None
            }
        };
        if let Some((c, needs_prime)) = connected {
            let max_payload = crate::pktinfo::max_udp_payload_for(addr);
            let mut sent = 0;
            if needs_prime && let Some(first) = wire_pkts.first() {
                if self.only_tcp_443() {
                    return Ok(wire_pkts.len());
                }
                let first_bytes = first.as_ref();
                if first_bytes.len() <= max_payload && c.send(first_bytes).await.is_ok() {
                    sent = 1;
                }
            }
            if (!needs_prime || sent == 1) && sent < wire_pkts.len() {
                if self.only_tcp_443() {
                    return Ok(wire_pkts.len());
                }
                sent += crate::batch::send(
                    &c,
                    &wire_pkts[sent..],
                    max_payload,
                    &self.only_tcp_443,
                )
                .await;
            }
            if sent > 0 {
                lock(&self.connected).note_send_result(addr, &c, true);
            }
            let m = crate::metrics::metrics();
            for p in &wire_pkts[..sent] {
                m.send_udp.inc();
                m.send_udp_bytes.add(p.as_ref().len() as i64);
            }
            Ok(sent)
        } else if crate::batch::unconnected_usable() {
            let sock = self.try_sock_for_queue(queue_hint).await?;
            if self.only_tcp_443() {
                return Ok(wire_pkts.len());
            }
            let bound_addr = *lock(&self.bound_addr);
            let (sent, invalidated, gso_disabled, gso_bytes_sent) =
                crate::batch::send_to_from_batch(
                    &sock,
                    wire_pkts,
                    addr,
                    local_ip,
                    bound_addr,
                    allow_gso,
                    max_gso_payload,
                    &self.only_tcp_443,
                )
                .await;
            if invalidated || gso_disabled || gso_bytes_sent > 0 {
                let now = Self::clock_now();
                let mut paths = lock(&self.paths);
                if invalidated {
                    if let Some(pp) = paths.get_mut(peer) {
                        pp.set_candidate_local_ip(addr, None);
                    }
                    if let Some((_, pp)) = paths.inactive_owner_mut_with_key(peer) {
                        pp.set_candidate_local_ip(addr, None);
                    }
                }
                if gso_disabled {
                    if let Some(pp) = paths.get_mut(peer) {
                        pp.set_candidate_gso_disabled(addr, true);
                    }
                    if let Some((_, pp)) = paths.inactive_owner_mut_with_key(peer) {
                        pp.set_candidate_gso_disabled(addr, true);
                    }
                }
                if gso_bytes_sent > 0 {
                    if let Some(pp) = paths.get_mut(peer) {
                        pp.record_gso_tx(addr, gso_bytes_sent, now);
                    }
                    if let Some((_, pp)) = paths.inactive_owner_mut_with_key(peer) {
                        pp.record_gso_tx(addr, gso_bytes_sent, now);
                    }
                }
            }
            if sent > 0 {
                let m = crate::metrics::metrics();
                m.send_udp.add(sent as i64);
                let mut total_bytes = 0usize;
                for p in &wire_pkts[..sent] {
                    total_bytes += p.as_ref().len();
                }
                m.send_udp_bytes.add(total_bytes as i64);
                if self.connected_sockets {
                    self.note_shared_sent(addr, total_bytes, &sock, local_ip);
                }
            }
            Ok(sent)
        } else {
            Ok(0)
        }
    }

    /// Send a batch of WireGuard datagrams to `peer` using queue socket `queue_hint % udp_queue_count()`
    /// (all sockets in the `SO_REUSEPORT` group share the exact same bound local `(IP, port)` and
    /// `SO_MARK`, avoiding kernel `sk_lock` contention across concurrent multi-queue TX lanes).
    pub async fn send_wireguard_batch_on_queue<P: AsRef<[u8]>>(
        &self,
        queue_hint: usize,
        peer: &DiscoPublicKey,
        pkts: &[P],
    ) -> Result<(), Error> {
        if self.only_tcp_443() || pkts.is_empty() {
            return Ok(());
        }
        let has_data_payload = pkts
            .iter()
            .any(|p| is_non_keepalive_wg_transport(p.as_ref()));
        let mut rest = pkts;
        let fec_active = self.is_peer_fec_encoding(peer);
        let peer_mask_key = self.peer_header_mask_key(peer);
        let batchable = !fec_active
            && (peer_mask_key.is_none()
                || pkts
                    .iter()
                    .all(|p| crate::header_mask::is_batch_maskable_wg(p.as_ref())));
        if batchable {
            match self.select_udp_leg_for_send_with_gso(peer, Self::clock_now(), has_data_payload) {
                Some((
                    SelectedUdpLeg::Direct {
                        addr,
                        local_ip,
                        allow_gso,
                    },
                    max_gso_payload,
                )) if pkts.len() > 1 => {
                    let sent = if let Some(key) = peer_mask_key {
                        let masked = crate::header_mask::mask_wg_batch_into_pooled(&key, pkts);
                        let res = self
                            .send_direct_batch_slice(
                                queue_hint,
                                peer,
                                &masked,
                                addr,
                                local_ip,
                                allow_gso,
                                max_gso_payload,
                            )
                            .await;
                        ts_packet::pool::recycle_packet_vec(masked);
                        res?
                    } else {
                        self.send_direct_batch_slice(
                            queue_hint,
                            peer,
                            pkts,
                            addr,
                            local_ip,
                            allow_gso,
                            max_gso_payload,
                        )
                        .await?
                    };
                    if self.only_tcp_443() {
                        return Ok(());
                    }
                    rest = &pkts[sent..];
                }
                Some((SelectedUdpLeg::PeerRelay { addr, vni }, max_gso_payload))
                    if crate::batch::unconnected_usable() =>
                {
                    #[cfg(test)]
                    let test_bypass = lock(&self.relay_send_tap).is_some()
                        || lock(&self.unreachable).contains(&addr);
                    #[cfg(not(test))]
                    let test_bypass = false;

                    let relay_key = if self.local_header_mask()
                        && self.header_mask_peers_active.load(Ordering::Relaxed) > 0
                        && self.has_relay_addrs.load(Ordering::Relaxed)
                    {
                        lock(&self.relay_paths)
                            .server_disco_for_addr_vni(addr, vni)
                            .and_then(|srv| self.peer_header_mask_key(&srv))
                    } else {
                        None
                    };

                    if !test_bypass {
                        let sock = self.try_sock_for_queue(queue_hint).await?;
                        if self.only_tcp_443() {
                            return Ok(());
                        }
                        let bound_addr = *lock(&self.bound_addr);
                        let geneve_hdr = ts_packet::geneve::GeneveHeader {
                            control: false,
                            protocol: ts_packet::geneve::GENEVE_PROTOCOL_WIREGUARD,
                            vni,
                        }
                        .encode();
                        let (sent, gso_disabled) = if let Some(key) = peer_mask_key {
                            let masked = crate::header_mask::mask_wg_batch_into_pooled(&key, pkts);
                            let r = if let Some(ref rkey) = relay_key {
                                (
                                    crate::batch::send_masked_geneve_batch(
                                        &sock,
                                        geneve_hdr,
                                        rkey,
                                        &masked,
                                        addr,
                                        bound_addr,
                                        &self.only_tcp_443,
                                    )
                                    .await,
                                    false,
                                )
                            } else {
                                crate::batch::send_prefixed_to_batch(
                                    &sock,
                                    &geneve_hdr,
                                    &masked,
                                    addr,
                                    bound_addr,
                                    max_gso_payload > 0,
                                    max_gso_payload,
                                    &self.only_tcp_443,
                                )
                                .await
                            };
                            ts_packet::pool::recycle_packet_vec(masked);
                            r
                        } else if let Some(ref rkey) = relay_key {
                            (
                                crate::batch::send_masked_geneve_batch(
                                    &sock,
                                    geneve_hdr,
                                    rkey,
                                    pkts,
                                    addr,
                                    bound_addr,
                                    &self.only_tcp_443,
                                )
                                .await,
                                false,
                            )
                        } else {
                            crate::batch::send_prefixed_to_batch(
                                &sock,
                                &geneve_hdr,
                                pkts,
                                addr,
                                bound_addr,
                                max_gso_payload > 0,
                                max_gso_payload,
                                &self.only_tcp_443,
                            )
                            .await
                        };
                        if gso_disabled {
                            lock(&self.relay_paths).set_relay_gso_disabled(peer, vni, addr, true);
                        }
                        if sent > 0 {
                            let m = crate::metrics::metrics();
                            m.send_peer_relay.add(sent as i64);
                            let mut total_bytes = 0usize;
                            for p in &pkts[..sent] {
                                total_bytes += p.as_ref().len();
                            }
                            m.send_peer_relay_bytes.add(total_bytes as i64);
                            if self.connected_sockets {
                                self.note_shared_sent(
                                    addr,
                                    total_bytes
                                        + sent * ts_packet::geneve::GENEVE_FIXED_HEADER_LEN,
                                    &sock,
                                    None,
                                );
                            }
                        }
                        rest = &pkts[sent..];
                    }
                }
                None => {
                    tracing::trace!(%peer, "no direct path, dropping (peer stays on DERP)");
                    return Ok(());
                }
                _ => {}
            }
        }
        for p in rest {
            match self
                .send_wireguard_on_queue(queue_hint, peer, p.as_ref())
                .await
            {
                Ok(()) => {}
                // No direct path: drop, fail-closed; the route layer keeps the peer on DERP.
                Err(Error::NoPath) => {
                    tracing::trace!(%peer, "no direct path, dropping (peer stays on DERP)");
                    return Ok(());
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tx_future_size_tests {
    use super::*;

    #[tokio::test]
    async fn send_wireguard_future_stays_under_1kib_without_embedded_2kib_stack_arrays() {
        let sk = DiscoPrivateKey::random();
        let peer = DiscoPrivateKey::random().public_key();
        let ms = MagicSock::bind(
            "127.0.0.1:0".parse().unwrap(),
            sk,
            NodePublicKey::from([0x11u8; 32]),
        )
        .await
        .unwrap();
        let payload = [4u8; 128];
        let fut = ms.send_wireguard_on_queue(0, &peer, &payload);
        let sz = core::mem::size_of_val(&fut);
        assert!(
            sz < 1024,
            "send_wireguard_on_queue future must be < 1024 B (no [u8; 2048] across .await), got {sz} B"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn slow_path_skips_retrying_connected_socket_after_fast_non_wouldblock_error() {
        let sk = DiscoPrivateKey::random();
        let ms = MagicSock::bind_with(
            "127.0.0.1:0".parse().unwrap(),
            sk,
            NodePublicKey::from([0x22u8; 32]),
            crate::connected::Settings {
                connected_sockets: true,
                dont_fragment: false,
                batched_io: false,
            },
        )
        .await
        .unwrap();
        let peer_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer_sock.local_addr().unwrap();
        let shared = ms.sock().await;
        lock(&ms.connected).note_sent(
            peer_addr,
            crate::connected::CONNECT_AFTER_BYTES as usize,
            &shared,
        );
        assert_eq!(lock(&ms.connected).ready_count(), 1);
        // Before any successful connected send, `socket_for_batch` reports `needs_prime = true` (`!warmed`).
        assert_eq!(
            lock(&ms.connected)
                .socket_for_batch(peer_addr, None)
                .map(|(_, needs_prime)| needs_prime),
            Some(true)
        );

        // When entering `send_udp_from_on_queue_slow` after a fast-path non-`WouldBlock` connected
        // error (`retry_connected = false`), it must send straight over the shared socket without
        // retrying `connected.send().await` (so `needs_prime` remains `true`).
        let (sent, invalidated) = ms
            .send_udp_from_on_queue_slow(0, b"shared-only", peer_addr, None, false)
            .await
            .unwrap();
        assert!(sent);
        assert!(!invalidated);
        let mut recv_buf = [0u8; 32];
        let (n, from) = peer_sock.recv_from(&mut recv_buf).await.unwrap();
        assert_eq!(&recv_buf[..n], b"shared-only");
        assert_eq!(from, ms.local_addr().unwrap());
        assert_eq!(
            lock(&ms.connected)
                .socket_for_batch(peer_addr, None)
                .map(|(_, needs_prime)| needs_prime),
            Some(true),
            "slow path must not retry connected.send() when retry_connected is false"
        );
    }
}
