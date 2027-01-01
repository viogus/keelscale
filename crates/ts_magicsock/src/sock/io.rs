//! WireGuard TX/RX batching, datagram demuxing, and the `DirectTransport` pump.

use ts_packet::PacketMut;
use ts_transport::{BatchRecvIter, BatchSendIter, UnderlayTransport};

use super::*;

#[inline]
async fn recv_opt_connected(
    rx: &mut Option<mpsc::Receiver<crate::connected::Received>>,
) -> Option<crate::connected::Received> {
    match rx.as_mut() {
        Some(r) => r.recv().await,
        None => core::future::pending().await,
    }
}

#[inline]
fn is_non_keepalive_wg_transport(pkt: &[u8]) -> bool {
    pkt.len() > 32 && pkt.first() == Some(&4)
}

#[inline]
fn peer_queue_hint(peer: &DiscoPublicKey) -> usize {
    let b = peer.to_bytes();
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]) as usize
}

impl MagicSock {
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
        let mut paths = lock(&self.paths);
        paths
            .get_mut(peer)
            .and_then(|pp| pp.tcp_fallback_mut().rotate_derp_region(available_regions))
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
                let mut stack_buf = [0u8; 2048];
                let wire = if let Some(key) = peer_mask_key
                    && let Some(n) =
                        crate::header_mask::mask_wireguard_into_stack(&key, data, &mut stack_buf)
                {
                    &stack_buf[..n]
                } else {
                    data
                };
                if let Some((mut shards, count)) =
                    self.encode_peer_fec(peer, wire, peer_mask_key.as_ref())
                {
                    for slot in &mut shards[..count] {
                        if let Some(pkt) = slot.take() {
                            let res = self
                                .send_udp_for_peer_on_queue(
                                    queue_hint,
                                    peer,
                                    pkt.as_ref(),
                                    addr,
                                    local_ip,
                                )
                                .await;
                            let len = pkt.len() as i64;
                            ts_packet::pool::recycle_packet(pkt);
                            match res {
                                Ok(true) => {
                                    m.send_udp.inc();
                                    m.send_udp_bytes.add(len);
                                }
                                Ok(false) => {}
                                Err(e) => {
                                    for rem in &mut shards[..count] {
                                        if let Some(p) = rem.take() {
                                            ts_packet::pool::recycle_packet(p);
                                        }
                                    }
                                    m.send_udp_error.inc();
                                    return Err(e);
                                }
                            }
                        }
                    }
                    return Ok(());
                }
                match self
                    .send_udp_for_peer_on_queue(queue_hint, peer, wire, addr, local_ip)
                    .await
                {
                    Ok(true) => {
                        m.send_udp.inc();
                        m.send_udp_bytes.add(wire.len() as i64);
                        Ok(())
                    }
                    // Refused by the TCP-443-only gate. Report success-with-nothing-sent, exactly as
                    // Go does (`sendUDPStd` returns `(false, nil)` and `endpoint.send` returns nil
                    // with it).
                    Ok(false) => Ok(()),
                    Err(e) => {
                        m.send_udp_error.inc();
                        Err(e)
                    }
                }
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
                    let mut inner_buf = [0u8; 2048];
                    let inner = if let Some(ref key) = wg_key
                        && let Some(n) =
                            crate::header_mask::mask_wireguard_into_stack(key, data, &mut inner_buf)
                    {
                        &inner_buf[..n]
                    } else {
                        data
                    };
                    if let Some((mut shards, count)) =
                        self.encode_peer_fec(peer, inner, wg_key.as_ref())
                    {
                        let mut wire_buf = [0u8; 2048];
                        for slot in &mut shards[..count] {
                            if let Some(pkt) = slot.take() {
                                let hdr_len = ts_packet::geneve::GENEVE_FIXED_HEADER_LEN;
                                let wire_len = hdr_len + pkt.len();
                                let res = if wire_len <= wire_buf.len() {
                                    let mut hdr = ts_packet::geneve::GeneveHeader {
                                        control: false,
                                        protocol: ts_packet::geneve::GENEVE_PROTOCOL_WIREGUARD,
                                        vni,
                                    }
                                    .encode();
                                    if let Some(ref rkey) = relay_key {
                                        rkey.mask_geneve_in_place(&mut hdr, pkt.as_ref());
                                    }
                                    wire_buf[..hdr_len].copy_from_slice(&hdr);
                                    wire_buf[hdr_len..wire_len].copy_from_slice(pkt.as_ref());
                                    self.send_relay_datagram_on_queue(
                                        queue_hint,
                                        &wire_buf[..wire_len],
                                        addr,
                                    )
                                    .await
                                } else {
                                    Ok(false)
                                };
                                let len = pkt.len() as i64;
                                ts_packet::pool::recycle_packet(pkt);
                                match res {
                                    Ok(true) => {
                                        m.send_peer_relay.inc();
                                        m.send_peer_relay_bytes.add(len);
                                    }
                                    Ok(false) => {}
                                    Err(e) => {
                                        for rem in &mut shards[..count] {
                                            if let Some(p) = rem.take() {
                                                ts_packet::pool::recycle_packet(p);
                                            }
                                        }
                                        m.send_udp_error.inc();
                                        return Err(e);
                                    }
                                }
                            }
                        }
                        return Ok(());
                    }
                }
                let mut stack_buf = [0u8; 2048];
                let send_res = if (wg_key.is_some() || relay_key.is_some())
                    && let Some(n) = crate::header_mask::mask_geneve_wireguard_into_stack(
                        wg_key.as_ref(),
                        relay_key.as_ref(),
                        vni,
                        data,
                        &mut stack_buf,
                    ) {
                    self.send_relay_datagram_on_queue(queue_hint, &stack_buf[..n], addr)
                        .await
                } else {
                    let wire = disco::geneve_encap_wireguard(vni, data);
                    self.send_relay_datagram_on_queue(queue_hint, &wire, addr)
                        .await
                };
                match send_res {
                    Ok(true) => {
                        m.send_peer_relay.inc();
                        m.send_peer_relay_bytes.add(data.len() as i64);
                        Ok(())
                    }
                    Ok(false) => Ok(()),
                    Err(e) => {
                        m.send_udp_error.inc();
                        Err(e)
                    }
                }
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
                        let mut masked = ts_packet::pool::acquire_packet_vec(pkts.len());
                        for p in pkts {
                            let mut pm = ts_packet::pool::acquire_from_slice(p.as_ref());
                            let _ = key.mask_wireguard_header_in_place(pm.as_mut());
                            masked.push(pm);
                        }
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

                    if !test_bypass && relay_key.is_none() {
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
                            let mut masked = ts_packet::pool::acquire_packet_vec(pkts.len());
                            for p in pkts {
                                let mut pm = ts_packet::pool::acquire_from_slice(p.as_ref());
                                let _ = key.mask_wireguard_header_in_place(pm.as_mut());
                                masked.push(pm);
                            }
                            let r = crate::batch::send_prefixed_to_batch(
                                &sock,
                                &geneve_hdr,
                                &masked,
                                addr,
                                bound_addr,
                                max_gso_payload > 0,
                                max_gso_payload,
                                &self.only_tcp_443,
                            )
                            .await;
                            ts_packet::pool::recycle_packet_vec(masked);
                            r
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

    /// Receive the next WireGuard datagram on queue `0`, handling any disco traffic inline.
    ///
    /// This loops internally: disco pings are answered with pongs, disco pongs update path
    /// state, and the first non-disco (WireGuard) datagram is returned. Returns `Ok(None)`
    /// only if the socket is closed.
    pub async fn recv_data(&self) -> Result<Option<ReceivedData>, Error> {
        self.recv_data_on_queue(0).await
    }

    /// Receive the next WireGuard datagram on `queue_idx` (`0..self.udp_queue_count()`), handling
    /// any disco traffic inline without cross-queue `ReceiveState` lock contention.
    pub async fn recv_data_on_queue(&self, queue_idx: usize) -> Result<Option<ReceivedData>, Error> {
        let q = queue_idx % self.udp_queue_count();
        let mut state = if q == 0 {
            self.connected_rx.lock().await
        } else {
            self.extra_rx[q - 1].lock().await
        };
        loop {
            if let Some(data) = state.ready.pop_front() {
                return Ok(Some(data));
            }
            if let Some(error) = state.pending_error.take() {
                return Err(error);
            }
            if state.pending.is_empty() && state.batch_scratch.is_empty() {
                if let Some(error) = state.pending_recv_error.take() {
                    return Err(error);
                }
                if let Some(deadline) = self.next_fec_reorder_deadline() {
                    let timed_out = tokio::select! {
                        r = self.fill_receive(&mut state) => { r?; false }
                        () = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => true,
                    };
                    if timed_out {
                        let mut flushed = Vec::new();
                        self.flush_expired_fec_reorders_received(Self::clock_now(), &mut flushed);
                        state.ready.extend(flushed);
                        continue;
                    }
                } else {
                    self.fill_receive(&mut state).await?;
                }
            } else {
                self.fill_receive(&mut state).await?;
            }
            let ReceiveState {
                pending,
                ready,
                last_activity,
                ..
            } = &mut *state;
            if let Some(datagram) = pending.pop_front()
                && let Some(data) = self
                    .demux_datagram_with_activity(datagram, Some(last_activity), Some(ready))
                    .await?
            {
                return Ok(Some(data));
            }
        }
    }

    /// Receive at most one kernel/pump batch. Empty results mean control traffic was consumed.
    /// Unprocessed datagrams live in the socket, so cancelling this future retains the tail.
    pub async fn recv_data_batch(&self) -> Result<Vec<ReceivedData>, Error> {
        let mut out = Vec::new();
        self.recv_data_batch_into(&mut out).await?;
        Ok(out)
    }

    /// Receive at most one kernel/pump batch directly into caller-owned `out` (cleared on entry),
    /// avoiding a ~20 KiB `Vec<ReceivedData>` `mmap`/`munmap` round-trip on every burst wakeup.
    pub async fn recv_data_batch_into(&self, out: &mut Vec<ReceivedData>) -> Result<(), Error> {
        self.recv_data_batch_queue_into(0, out).await
    }

    /// Receive at most one kernel/pump batch on `queue_idx` (`0..self.udp_queue_count()`) directly
    /// into caller-owned `out` (cleared on entry) without cross-queue `ReceiveState` contention.
    pub async fn recv_data_batch_queue_into(
        &self,
        queue_idx: usize,
        out: &mut Vec<ReceivedData>,
    ) -> Result<(), Error> {
        out.clear();
        let q = queue_idx % self.udp_queue_count();
        let mut state = if q == 0 {
            self.connected_rx.lock().await
        } else {
            self.extra_rx[q - 1].lock().await
        };
        if state.ready.is_empty()
            && let Some(error) = state.pending_error.take()
        {
            return Err(error);
        }
        if state.ready.is_empty() && state.pending.is_empty() && state.batch_scratch.is_empty() {
            if let Some(error) = state.pending_recv_error.take() {
                return Err(error);
            }
            if let Some(deadline) = self.next_fec_reorder_deadline() {
                let timed_out = tokio::select! {
                    r = self.fill_receive_burst(&mut state) => { r?; false }
                    () = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => true,
                };
                if timed_out {
                    self.flush_expired_fec_reorders_received(Self::clock_now(), out);
                    return Ok(());
                }
            } else {
                self.fill_receive_burst(&mut state).await?;
            }
        }
        // Fast path: when all queued datagrams sit in `batch_scratch` (no leftover `pending` or
        // `ready`), demux pure WireGuard traffic synchronously without `async` future polling per
        // packet, without `VecDeque` double-copying, and with one batched metrics update.
        if state.ready.is_empty() && state.pending.is_empty() && !state.batch_scratch.is_empty() {
            let ReceiveState {
                pending,
                batch_scratch,
                last_activity,
                ..
            } = &mut *state;
            let take = batch_scratch.len().min(MAX_DEMUX_BATCH);
            out.reserve(take);
            let mut last_peer: Option<(
                SocketAddr,
                DiscoPublicKey,
                Option<crate::header_mask::HeaderMaskKey>,
            )> = None;
            let mut last_relay_peer: Option<(
                SocketAddr,
                u32,
                DiscoPublicKey,
                Option<crate::header_mask::HeaderMaskKey>,
            )> = None;
            let mut deferred_activity: Option<(DiscoPublicKey, SocketAddr, Option<IpAddr>)> = None;
            let mut udp_pkts: i64 = 0;
            let mut udp_bytes: i64 = 0;
            let mut relay_pkts: i64 = 0;
            let mut relay_bytes: i64 = 0;
            let mut hit_control = false;
            let mask_active = self.header_mask_peers_active.load(Ordering::Relaxed) > 0;
            let fec_active = self.fec_mode() != crate::fec::FecMode::Off
                && self.fec_peers_capable.load(Ordering::Relaxed) > 0;

            {
                let mut drain = batch_scratch.drain(..);
                let mut processed = 0usize;
                while processed < take {
                    let Some(mut dgram) = drain.next() else {
                        break;
                    };
                    processed += 1;
                    if dgram.cmsg_truncated {
                        ts_packet::pool::recycle_packet(dgram.data);
                        continue;
                    }
                    dgram.data.truncate(RECV_BUF);
                    let from_retiring = dgram.from_retiring;
                    let mut already_unmasked_wg = false;
                    // When both `fec_active` and `mask_active` are set, try authenticated direct
                    // FEC decode BEFORE speculative WireGuard unmasking. Otherwise every inbound
                    // direct FEC packet wastes a SHA-256 + 2-3 Mutex locks (and risks a 2^-32
                    // false-positive WG unmask collision on masked FEC headers).
                    if fec_active {
                        let bytes0 = dgram.data.as_ref();
                        if !crate::stun::looks_like_stun_success(bytes0)
                            && disco::geneve_prefix(bytes0).is_none()
                            && !disco::looks_like_disco(bytes0)
                            && self.path_policy().allows_direct()
                            && !self.only_tcp_443()
                        {
                            let from = dgram.from;
                            let peer_entry = if let Some((cached_from, cached_peer, cached_key)) =
                                last_peer
                                && cached_from == from
                            {
                                Some((cached_peer, cached_key))
                            } else {
                                let found = lock(&self.addr_to_disco).get(&from).copied();
                                found.map(|peer| {
                                    let key = self.rx_header_mask_key(&peer);
                                    last_peer = Some((from, peer, key));
                                    (peer, key)
                                })
                            };
                            if let Some((from_disco, peer_mask_key)) = peer_entry {
                                let canon_from = canonical_socket_addr(from);
                                let canonical_rx_ip = self.sanitize_local_ip(dgram.local_ip);
                                let consumed = self
                                    .try_decode_peer_fec(
                                        &from_disco,
                                        peer_mask_key.as_ref(),
                                        dgram.data.as_ref(),
                                        (from, canonical_rx_ip, false),
                                        Self::clock_now(),
                                        |inner| {
                                            let mut pkt =
                                                ts_packet::pool::acquire_from_slice(inner);
                                            if let Some(key) = peer_mask_key
                                                && let Some(unpadded) =
                                                    key.unmask_wireguard_in_place(pkt.as_mut())
                                            {
                                                pkt.truncate(unpadded);
                                            }
                                            let pkt_len = pkt.len();
                                            let is_wg = !from_retiring
                                                && looks_like_wireguard_datagram(pkt.as_ref());
                                            if is_wg {
                                                pkt.set_udp_rx_src(Some((
                                                    canon_from,
                                                    canonical_rx_ip,
                                                    false,
                                                )));
                                                let activity =
                                                    (from_disco, canon_from, canonical_rx_ip);
                                                if deferred_activity != Some(activity)
                                                    && let Some((prev_peer, prev_from, prev_ip)) =
                                                        deferred_activity.replace(activity)
                                                {
                                                    self.record_pending_udp_rx_throttled(
                                                        last_activity,
                                                        &prev_peer,
                                                        prev_from,
                                                        prev_ip,
                                                    );
                                                }
                                            }
                                            udp_pkts += 1;
                                            udp_bytes += pkt_len as i64;
                                            out.push(ReceivedData {
                                                from_disco,
                                                from_addr: from,
                                                data: pkt,
                                            });
                                        },
                                    )
                                    .unwrap_or(false);
                                if consumed {
                                    ts_packet::pool::recycle_packet(dgram.data);
                                    continue;
                                }
                            }
                        }
                    }
                    if mask_active {
                        let bytes0 = dgram.data.as_ref();
                        if !crate::stun::looks_like_stun_success(bytes0)
                            && disco::geneve_prefix(bytes0).is_none()
                            && !disco::looks_like_disco(bytes0)
                        {
                            let from = dgram.from;
                            let cached_key = if let Some((cached_from, _, cached_key)) = last_peer
                                && cached_from == from
                            {
                                Some(cached_key)
                            } else if let Some(peer) =
                                lock(&self.addr_to_disco).get(&from).copied()
                            {
                                let key = self.rx_header_mask_key(&peer);
                                last_peer = Some((from, peer, key));
                                Some(key)
                            } else {
                                None
                            };
                            if let Some(Some(key)) = cached_key
                                && let Some(unpadded) =
                                    key.unmask_wireguard_in_place(dgram.data.as_mut())
                            {
                                dgram.data.truncate(unpadded);
                                already_unmasked_wg = true;
                            }
                            if !already_unmasked_wg {
                                self.try_unmask_inbound_frame(from, dgram.data.as_mut());
                            }
                        } else if matches!(
                            disco::geneve_prefix(bytes0),
                            Some((_, GeneveKind::Disco { .. }, offset))
                                if !disco::looks_like_disco(&bytes0[offset..])
                        ) {
                            self.try_unmask_inbound_frame(dgram.from, dgram.data.as_mut());
                        }
                    }
                    let bytes = dgram.data.as_ref();
                    if crate::stun::looks_like_stun_success(bytes) {
                        if from_retiring {
                            ts_packet::pool::recycle_packet(dgram.data);
                            continue;
                        }
                        pending.reserve(1 + drain.len());
                        pending.push_back(dgram);
                        hit_control = true;
                        break;
                    }
                    if let Some((vni, kind, offset)) = disco::geneve_prefix(bytes) {
                        match kind {
                            GeneveKind::Disco { .. } => {
                                if from_retiring {
                                    ts_packet::pool::recycle_packet(dgram.data);
                                    continue;
                                }
                                pending.reserve(1 + drain.len());
                                pending.push_back(dgram);
                                hit_control = true;
                                break;
                            }
                            GeneveKind::WireGuard => {
                                if self.only_tcp_443() {
                                    ts_packet::pool::recycle_packet(dgram.data);
                                    continue;
                                }
                                let from = dgram.from;
                                let relay_entry = if let Some((
                                    cached_from,
                                    cached_vni,
                                    cached_peer,
                                    cached_key,
                                )) = last_relay_peer
                                    && cached_from == from
                                    && cached_vni == vni
                                {
                                    Some((cached_peer, cached_key))
                                } else {
                                    let found = lock(&self.relay_paths).peer_for_addr(from, vni);
                                    found.map(|peer| {
                                        let key = self.rx_header_mask_key(&peer);
                                        last_relay_peer = Some((from, vni, peer, key));
                                        (peer, key)
                                    })
                                };
                                let Some((from_disco, relay_wg_key)) = relay_entry else {
                                    tracing::trace!(
                                        %from,
                                        vni,
                                        "dropping relayed data from an unknown relay endpoint"
                                    );
                                    ts_packet::pool::recycle_packet(dgram.data);
                                    continue;
                                };
                                dgram.data.truncate_front(offset);
                                if fec_active {
                                    let canon_from = canonical_socket_addr(from);
                                    let canonical_rx_ip = self.sanitize_local_ip(dgram.local_ip);
                                    let consumed = self
                                        .try_decode_peer_fec(
                                            &from_disco,
                                            relay_wg_key.as_ref(),
                                            dgram.data.as_ref(),
                                            (from, canonical_rx_ip, true),
                                            Self::clock_now(),
                                            |inner| {
                                                let mut pkt =
                                                    ts_packet::pool::acquire_from_slice(inner);
                                                if let Some(key) = relay_wg_key
                                                    && let Some(unpadded) =
                                                        key.unmask_wireguard_in_place(pkt.as_mut())
                                                {
                                                    pkt.truncate(unpadded);
                                                }
                                                if !from_retiring
                                                    && looks_like_wireguard_datagram(pkt.as_ref())
                                                {
                                                    pkt.set_udp_rx_src(Some((
                                                        canon_from,
                                                        canonical_rx_ip,
                                                        true,
                                                    )));
                                                }
                                                relay_pkts += 1;
                                                relay_bytes += pkt.len() as i64;
                                                out.push(ReceivedData {
                                                    from_disco,
                                                    from_addr: from,
                                                    data: pkt,
                                                });
                                            },
                                        )
                                        .unwrap_or(false);
                                    if consumed {
                                        ts_packet::pool::recycle_packet(dgram.data);
                                        continue;
                                    }
                                }
                                if let Some(key) = relay_wg_key
                                    && let Some(unpadded) =
                                        key.unmask_wireguard_in_place(dgram.data.as_mut())
                                {
                                    dgram.data.truncate(unpadded);
                                }
                                if !from_retiring
                                    && looks_like_wireguard_datagram(dgram.data.as_ref())
                                {
                                    let canon_from = canonical_socket_addr(from);
                                    let canonical_rx_ip = self.sanitize_local_ip(dgram.local_ip);
                                    dgram
                                        .data
                                        .set_udp_rx_src(Some((canon_from, canonical_rx_ip, true)));
                                }
                                relay_pkts += 1;
                                relay_bytes += dgram.data.len() as i64;
                                out.push(ReceivedData {
                                    from_disco,
                                    from_addr: from,
                                    data: dgram.data,
                                });
                                continue;
                            }
                        }
                    }
                    if disco::looks_like_disco(bytes) {
                        if from_retiring {
                            ts_packet::pool::recycle_packet(dgram.data);
                            continue;
                        }
                        // Control frame: stage this frame and the remaining tail into
                        // `pending` in exact FIFO order without exceeding `MAX_DEMUX_BATCH`.
                        pending.reserve(1 + drain.len());
                        pending.push_back(dgram);
                        hit_control = true;
                        break;
                    }

                    let allows_direct = self.path_policy().allows_direct() && !self.only_tcp_443();
                    if !allows_direct {
                        ts_packet::pool::recycle_packet(dgram.data);
                        continue;
                    }

                    let from = dgram.from;
                    let peer_entry = if let Some((cached_from, cached_peer, cached_key)) = last_peer
                        && cached_from == from
                    {
                        Some((cached_peer, cached_key))
                    } else {
                        let found = lock(&self.addr_to_disco).get(&from).copied();
                        found.map(|peer| {
                            let key = self.rx_header_mask_key(&peer);
                            last_peer = Some((from, peer, key));
                            (peer, key)
                        })
                    };

                    let Some((from_disco, peer_mask_key)) = peer_entry else {
                        tracing::trace!(%from, "dropping data from unknown source address");
                        ts_packet::pool::recycle_packet(dgram.data);
                        continue;
                    };

                    if !already_unmasked_wg
                        && let Some(key) = peer_mask_key
                        && let Some(unpadded) = key.unmask_wireguard_in_place(dgram.data.as_mut())
                    {
                        dgram.data.truncate(unpadded);
                    }
                    let bytes = dgram.data.as_ref();
                    let bytes_len = bytes.len();
                    let is_wg = !from_retiring && looks_like_wireguard_datagram(bytes);
                    if is_wg {
                        let canon_from = canonical_socket_addr(from);
                        let canonical_rx_ip = self.sanitize_local_ip(dgram.local_ip);
                        dgram
                            .data
                            .set_udp_rx_src(Some((canon_from, canonical_rx_ip, false)));
                        let activity = (from_disco, canon_from, canonical_rx_ip);
                        if deferred_activity != Some(activity)
                            && let Some((prev_peer, prev_from, prev_ip)) =
                                deferred_activity.replace(activity)
                        {
                            self.record_pending_udp_rx_throttled(
                                last_activity,
                                &prev_peer,
                                prev_from,
                                prev_ip,
                            );
                        }
                    }

                    udp_pkts += 1;
                    udp_bytes += bytes_len as i64;
                    out.push(ReceivedData {
                        from_disco,
                        from_addr: from,
                        data: dgram.data,
                    });
                }
                // Preserve any remaining tail (control-frame tail or overflow past
                // `MAX_DEMUX_BATCH`) in exact FIFO order for the next demux pass.
                pending.extend(drain);
            }

            if batch_scratch.capacity() > MAX_DEMUX_BATCH * 2 {
                batch_scratch.shrink_to(MAX_DEMUX_BATCH * 2);
            }
            if udp_pkts > 0 || relay_pkts > 0 {
                let m = crate::metrics::metrics();
                if udp_pkts > 0 {
                    m.recv_data_udp.add(udp_pkts);
                    m.recv_data_bytes_udp.add(udp_bytes);
                }
                if relay_pkts > 0 {
                    m.recv_data_peer_relay.add(relay_pkts);
                    m.recv_data_peer_relay_bytes.add(relay_bytes);
                }
            }
            if let Some((peer, from, local_ip)) = deferred_activity {
                self.record_pending_udp_rx_throttled(last_activity, &peer, from, local_ip);
            }
            // If no control frame was hit, OR we already demuxed preceding WireGuard packets before
            // the control frame (now queued at the head of `pending`), return `out` immediately so
            // batch size stays strictly `<= MAX_DEMUX_BATCH` and exact FIFO is preserved.
            if !hit_control || !out.is_empty() {
                return Ok(());
            }
        }

        if !state.batch_scratch.is_empty() {
            let ReceiveState {
                pending,
                batch_scratch,
                ..
            } = &mut *state;
            pending.extend(batch_scratch.drain(..));
        }
        let cache = BatchDemuxCache {
            last_peer: None,
            deferred_activity: None,
            last_activity: state.last_activity,
            extra_ready: std::collections::VecDeque::new(),
        };
        let (result, mut cached) =
            demux_receive_batch_into_with(&mut state, out, cache, |datagram, cache| {
                self.demux_datagram_cached(datagram, cache)
            })
            .await;
        if let Some((peer, from, local_ip)) = cached.deferred_activity {
            self.record_pending_udp_rx_throttled(&mut cached.last_activity, &peer, from, local_ip);
        }
        state.last_activity = cached.last_activity;
        result
    }

    #[inline]
    pub(super) fn record_pending_udp_rx_throttled(
        &self,
        last_activity: &mut LastActivityRing,
        peer: &DiscoPublicKey,
        from: SocketAddr,
        local_ip: Option<IpAddr>,
    ) {
        if !self.silent_disco.load(Ordering::Relaxed) || self.only_tcp_443() {
            return;
        }
        let now = Instant::now();
        for slot in &mut last_activity.0 {
            if let Some((prev_peer, prev_from, prev_ip, prev_at)) = *slot
                && prev_peer == *peer
                && prev_from == from
                && prev_ip == local_ip
            {
                if now.saturating_duration_since(prev_at) < SILENT_DISCO_ACTIVITY_THROTTLE {
                    return;
                }
                *slot = Some((*peer, from, local_ip, now));
                self.record_pending_udp_rx_with_local_ip(peer, from, local_ip);
                return;
            }
        }
        let idx = last_activity.1 & 15;
        last_activity.0[idx] = Some((*peer, from, local_ip, now));
        last_activity.1 = last_activity.1.wrapping_add(1);
        self.record_pending_udp_rx_with_local_ip(peer, from, local_ip);
    }

    /// Burst-oriented fill used by [`recv_data_batch`](Self::recv_data_batch): drains up to
    /// `MAX_DEMUX_BATCH` datagrams via non-blocking `try_recv_into` loops before ever entering
    /// `tokio::select!`, eliminating per-call `watch::subscribe()`, `select!` waiter churn, and
    /// `VecDeque` double-copying while keeping `rebind` strictly lock/pin-free.
    pub(super) async fn fill_receive_burst(&self, state: &mut ReceiveState) -> Result<(), Error> {
        if !state.pending.is_empty() || !state.batch_scratch.is_empty() {
            return Ok(());
        }
        #[cfg(any(target_vendor = "apple", target_os = "linux"))]
        if state.receiver.is_some() {
            loop {
                let check_aux_rx = self.connected_sockets
                    || self.has_retiring_drain.load(Ordering::Relaxed)
                    || state
                        .connected
                        .as_ref()
                        .is_some_and(|rx| !rx.is_empty());
                if check_aux_rx
                    && state.connected_streak < MAX_CONNECTED_STREAK
                    && let Some(conn_rx) = state.connected.as_mut()
                    && let Ok(batch) = conn_rx.try_recv()
                {
                    state.connected_streak = state.connected_streak.saturating_add(1);
                    state.pending.extend(batch);
                    return Ok(());
                }
                let sock = Self::bound_socket(&mut state.rebound).await;
                let want_gro = state.sock_gro.load(Ordering::Acquire);
                state.udp_gro = want_gro;
                let Some(receiver) = state.receiver.as_mut() else {
                    unreachable!();
                };
                receiver.set_gro(want_gro);

                const MAX_NONBLOCK_RECVMMSG: usize = 4;
                let mut hit_would_block = false;
                for _ in 0..MAX_NONBLOCK_RECVMMSG {
                    if state.batch_scratch.len() >= MAX_DEMUX_BATCH
                        || state.rebound.has_changed().unwrap_or(true)
                    {
                        break;
                    }
                    match sock.try_io(tokio::io::Interest::READABLE, || {
                        receiver.try_recv_into(&sock, None, &mut state.batch_scratch)
                    }) {
                        Ok(0) => break,
                        Ok(_) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            hit_would_block = true;
                            break;
                        }
                        Err(e) => {
                            if state.batch_scratch.is_empty() {
                                return Err(e.into());
                            }
                            state.pending_recv_error = Some(e.into());
                            break;
                        }
                    }
                }
                if !state.batch_scratch.is_empty() {
                    state.connected_streak = 0;
                    self.note_shared_recv_slice(&state.batch_scratch);
                    return Ok(());
                }
                if !hit_would_block {
                    // Rebind landed or empty read; let caller loop and re-acquire new socket.
                    state.connected_streak = 0;
                    return Ok(());
                }
                if (self.connected_sockets
                    || self.has_retiring_drain.load(Ordering::Relaxed)
                    || state
                        .connected
                        .as_ref()
                        .is_some_and(|rx| !rx.is_empty()))
                    && let Some(conn_rx) = state.connected.as_mut()
                    && let Ok(batch) = conn_rx.try_recv()
                {
                    state.connected_streak = 1;
                    state.pending.extend(batch);
                    return Ok(());
                }
                if state.rebound.has_changed().unwrap_or(true) {
                    return Ok(());
                }
                // Both shared socket and connected queue are empty: park cleanly with fair
                // selection between connected sockets and shared socket readability.
                tokio::select! {
                    _ = state.rebound.changed() => return Ok(()),
                    Some(batch) = recv_opt_connected(&mut state.connected) => {
                        state.connected_streak = 1;
                        state.pending.extend(batch);
                        return Ok(());
                    }
                    r = sock.readable() => {
                        state.connected_streak = 0;
                        r?;
                    }
                }
            }
        }
        self.fill_receive(state).await
    }

    /// Wait for the next kernel batch (or connected-socket batch) and queue it in `pending`.
    /// Returns with nothing queued when a [`rebind`](Self::rebind) takes the socket away while
    /// this is parked on it: the clone is dropped on the way out (so the socket can close and its
    /// port be bound again), the caller loops, and the next call waits for the new socket to be
    /// published and then on it. The socket is read through the same receiver the select watches,
    /// so a rebind that lands between the read and the select is a wake-up, never missed.
    pub(super) async fn fill_receive(&self, state: &mut ReceiveState) -> Result<(), Error> {
        if !state.batch_scratch.is_empty() {
            state.pending.extend(state.batch_scratch.drain(..));
        }
        if !state.pending.is_empty() {
            return Ok(());
        }
        let sock = Self::bound_socket(&mut state.rebound).await;
        let want_gro = state.sock_gro.load(Ordering::Acquire);
        state.udp_gro = want_gro;
        if let Some(receiver) = &mut state.receiver {
            receiver.set_gro(want_gro);
        }
        if let Some(receiver) = &mut state.receiver {
            let (batch, shared) = tokio::select! {
                r = receiver.recv(&sock, None) => (crate::receive_batch::Received::Batch(r?), true),
                Some(batch) = recv_opt_connected(&mut state.connected) => (batch, false),
                _ = state.rebound.changed() => return Ok(()),
            };
            if shared {
                self.note_shared_recv(&batch);
            }
            // No await between consuming the kernel/channel batch and saving its tail.
            state.pending.extend(batch);
        } else {
            let need = if state.udp_gro {
                crate::receive_batch::GRO_BUFFER_LEN
            } else {
                RECV_BUF + 1
            };
            if state.ordinary_buffer.len() < need {
                state.ordinary_buffer.resize(need, 0);
            }
            let buf = &mut state.ordinary_buffer[..need];
            let (batch, shared) = tokio::select! {
                r = crate::pktinfo::recv_from_info_flags(&sock, buf) => {
                    let (n, from, info, cmsg_truncated, payload_truncated) = r?;
                    if cmsg_truncated
                        || payload_truncated
                        || (info.gro_stride.is_none() && n > RECV_BUF)
                    {
                        return Ok(());
                    }
                    let rx = if info.gro_stride.is_some() {
                        let mut dgrams = Vec::with_capacity(1);
                        let mut scratch = Vec::new();
                        crate::receive_batch::push_received_slice_bounded(
                            &buf[..n],
                            info.gro_stride,
                            RECV_BUF,
                            from,
                            info.local_ip,
                            &mut scratch,
                            &mut dgrams,
                        );
                        crate::receive_batch::Received::Batch(dgrams)
                    } else {
                        let pkt = if n <= crate::receive_batch::INPLACE_COPY_THRESHOLD {
                            PacketMut::from(&buf[..n])
                        } else {
                            ts_packet::pool::acquire_from_slice(&buf[..n])
                        };
                        crate::receive_batch::Received::One(
                            crate::receive_batch::Datagram::new(pkt, from, info.local_ip),
                        )
                    };
                    (rx, true)
                },
                Some(batch) = recv_opt_connected(&mut state.connected) => (batch, false),
                _ = state.rebound.changed() => return Ok(()),
            };
            if shared {
                self.note_shared_recv(&batch);
            }
            state.pending.extend(batch);
        }
        Ok(())
    }

    #[cfg(any(target_vendor = "apple", target_os = "linux"))]
    pub(super) fn note_shared_recv_slice(&self, datagrams: &[crate::receive_batch::Datagram]) {
        if !self.connected_sockets {
            return;
        }
        let mut c = lock(&self.connected);
        if !c.any_ready() {
            return;
        }
        let now = Instant::now();
        for dgram in datagrams {
            if !dgram.cmsg_truncated {
                c.note_shared_recv(dgram.from, now);
            }
        }
    }

    /// Tell the connected sockets which addresses the shared socket heard from, so one that
    /// receives nothing while its peer is heard here goes back to the shared socket.
    pub(super) fn note_shared_recv(
        &self,
        batch: &crate::receive_batch::Received<crate::receive_batch::Datagram>,
    ) {
        if !self.connected_sockets {
            return;
        }
        let mut c = lock(&self.connected);
        if !c.any_ready() {
            return;
        }
        let now = Instant::now();
        match batch {
            crate::receive_batch::Received::One(dgram) => {
                if !dgram.cmsg_truncated {
                    c.note_shared_recv(dgram.from, now);
                }
            }
            crate::receive_batch::Received::Batch(datagrams) => {
                for dgram in datagrams {
                    if !dgram.cmsg_truncated {
                        c.note_shared_recv(dgram.from, now);
                    }
                }
            }
        }
    }

    #[cfg(test)]
    pub(crate) async fn demux_datagram(
        &self,
        datagram: crate::receive_batch::Datagram,
    ) -> Result<Option<ReceivedData>, Error> {
        let mut last_peer = None;
        self.demux_datagram_inner(datagram, &mut last_peer, None, None, None)
            .await
    }

    pub(super) async fn demux_datagram_with_activity(
        &self,
        datagram: crate::receive_batch::Datagram,
        last_activity: Option<&mut LastActivityRing>,
        extra_ready: Option<&mut std::collections::VecDeque<ReceivedData>>,
    ) -> Result<Option<ReceivedData>, Error> {
        let mut last_peer = None;
        self.demux_datagram_inner(datagram, &mut last_peer, None, last_activity, extra_ready)
            .await
    }

    pub(super) async fn demux_datagram_cached(
        &self,
        datagram: crate::receive_batch::Datagram,
        mut cache: BatchDemuxCache,
    ) -> (Result<Option<ReceivedData>, Error>, BatchDemuxCache) {
        let res = self
            .demux_datagram_inner(
                datagram,
                &mut cache.last_peer,
                Some(&mut cache.deferred_activity),
                Some(&mut cache.last_activity),
                Some(&mut cache.extra_ready),
            )
            .await;
        (res, cache)
    }

    pub(super) async fn demux_datagram_inner(
        &self,
        crate::receive_batch::Datagram {
            data: mut buf,
            from,
            local_ip,
            cmsg_truncated,
            from_retiring,
        }: crate::receive_batch::Datagram,
        last_peer: &mut Option<(SocketAddr, DiscoPublicKey)>,
        deferred_activity: Option<&mut Option<(DiscoPublicKey, SocketAddr, Option<IpAddr>)>>,
        last_activity: Option<&mut LastActivityRing>,
        mut extra_ready: Option<&mut std::collections::VecDeque<ReceivedData>>,
    ) -> Result<Option<ReceivedData>, Error> {
        if cmsg_truncated {
            ts_packet::pool::recycle_packet(buf);
            return Ok(None);
        }
        buf.truncate(RECV_BUF);
        self.try_unmask_inbound_frame(from, buf.as_mut());
        let datagram = &mut buf[..];
        if from_retiring
            && (crate::stun::looks_like_stun_success(datagram)
                || disco::looks_like_disco(datagram)
                || matches!(
                    disco::geneve_prefix(datagram),
                    Some((_, GeneveKind::Disco { .. }, _))
                ))
        {
            ts_packet::pool::recycle_packet(buf);
            return Ok(None);
        }
        // Active-STUN demux: a Binding Success Response to a request we sent on this same
        // socket. Checked before the disco demux because STUN and disco share this one socket;
        // only a response matching an in-flight transaction id is consumed here (fail-closed),
        // anything else falls through to the disco/data demux below.
        if crate::stun::looks_like_stun_success(datagram)
            && self.handle_stun_response(from, datagram)
        {
            *last_peer = None;
            ts_packet::pool::recycle_packet(buf);
            return Ok(None);
        }

        // Peer-relay demux, before the naked-disco check: a Geneve header means this
        // datagram arrived over a UDP relay leg. Mirrors Go's `packetLooksLike` ordering
        // (STUN, then Geneve, then naked disco, then naked WireGuard) — `geneve_prefix`
        // returns `None` for anything that could still be a naked frame, so a naked
        // datagram falls through to the checks below exactly as before.
        if let Some((vni, kind, offset)) = disco::geneve_prefix(datagram) {
            match kind {
                GeneveKind::Disco { control } => {
                    *last_peer = None;
                    if let Some(slot) = deferred_activity
                        && let Some((prev_peer, prev_from, prev_ip)) = slot.take()
                    {
                        if let Some(la) = last_activity {
                            self.record_pending_udp_rx_throttled(
                                la, &prev_peer, prev_from, prev_ip,
                            );
                        } else {
                            self.record_pending_udp_rx_with_local_ip(
                                &prev_peer, prev_from, prev_ip,
                            );
                        }
                    }
                    self.handle_relay_disco(&mut datagram[offset..], from, vni, control)
                        .await;
                    ts_packet::pool::recycle_packet(buf);
                    return Ok(None);
                }
                GeneveKind::WireGuard => {
                    if self.only_tcp_443() {
                        *last_peer = None;
                        ts_packet::pool::recycle_packet(buf);
                        return Ok(None);
                    }
                    // Attribute by (relay address, VNI): a relay endpoint is only ever
                    // confirmed for one peer, and an unrecognized pair is dropped rather than
                    // guessed at.
                    let from_disco = lock(&self.relay_paths).peer_for_addr(from, vni);
                    let Some(from_disco) = from_disco else {
                        tracing::trace!(
                            %from,
                            vni,
                            "dropping relayed data from an unknown relay endpoint"
                        );
                        ts_packet::pool::recycle_packet(buf);
                        return Ok(None);
                    };
                    let m = crate::metrics::metrics();
                    buf.truncate_front(offset);
                    if self.fec_mode() != crate::fec::FecMode::Off
                        && self.fec_peers_capable.load(Ordering::Relaxed) > 0
                    {
                        let relay_wg_key = self.rx_header_mask_key(&from_disco);
                        let canon_from = canonical_socket_addr(from);
                        let canonical_rx_ip = self.sanitize_local_ip(local_ip);
                        let mut first: Option<ReceivedData> = None;
                        let consumed = self
                            .try_decode_peer_fec(
                                &from_disco,
                                relay_wg_key.as_ref(),
                                buf.as_ref(),
                                (from, canonical_rx_ip, true),
                                Self::clock_now(),
                                |inner| {
                                    let mut pkt = ts_packet::pool::acquire_from_slice(inner);
                                    if let Some(key) = relay_wg_key
                                        && let Some(unpadded) =
                                            key.unmask_wireguard_in_place(pkt.as_mut())
                                    {
                                        pkt.truncate(unpadded);
                                    }
                                    m.recv_data_peer_relay.inc();
                                    m.recv_data_peer_relay_bytes.add(pkt.len() as i64);
                                    if !from_retiring
                                        && looks_like_wireguard_datagram(pkt.as_ref())
                                    {
                                        pkt.set_udp_rx_src(Some((
                                            canon_from,
                                            canonical_rx_ip,
                                            true,
                                        )));
                                    }
                                    let rd = ReceivedData {
                                        from_disco,
                                        from_addr: from,
                                        data: pkt,
                                    };
                                    if first.is_none() {
                                        first = Some(rd);
                                    } else if let Some(ref mut q) = extra_ready {
                                        q.push_back(rd);
                                    }
                                },
                            )
                            .unwrap_or(false);
                        if consumed {
                            ts_packet::pool::recycle_packet(buf);
                            return Ok(first);
                        }
                    }
                    m.recv_data_peer_relay.inc();
                    if let Some(key) = self.rx_header_mask_key(&from_disco)
                        && let Some(unpadded) = key.unmask_wireguard_in_place(buf.as_mut())
                    {
                        buf.truncate(unpadded);
                    }
                    m.recv_data_peer_relay_bytes.add(buf.len() as i64);
                    if !from_retiring && looks_like_wireguard_datagram(buf.as_ref()) {
                        let canon_from = canonical_socket_addr(from);
                        let canonical_rx_ip = self.sanitize_local_ip(local_ip);
                        buf.set_udp_rx_src(Some((canon_from, canonical_rx_ip, true)));
                    }
                    return Ok(Some(ReceivedData {
                        from_disco,
                        from_addr: from,
                        data: buf,
                    }));
                }
            }
        }

        // Under `--path-policy=relay-only`, STUN (above) and Geneve PeerRelay (above) remain active,
        // while naked direct peer-to-peer UDP datagrams (both Disco and WireGuard) are dropped so
        // this host neither confirms nor answers on a direct P2P UDP leg.
        if !self.path_policy().allows_direct() || self.only_tcp_443() {
            *last_peer = None;
            ts_packet::pool::recycle_packet(buf);
            return Ok(None);
        }

        if !disco::looks_like_disco(datagram) {
            // WireGuard data: attribute it to the peer that owns this source address, reusing
            // the batch's single-entry `(from, from_disco)` cache to skip repeated locks.
            let from_disco = if let Some((cached_from, cached_peer)) = *last_peer
                && cached_from == from
            {
                Some(cached_peer)
            } else {
                let found = {
                    let a2d = lock(&self.addr_to_disco);
                    a2d.get(&from).copied()
                };
                if let Some(peer) = found {
                    *last_peer = Some((from, peer));
                }
                found
            };

            let Some(from_disco) = from_disco else {
                tracing::trace!(%from, "dropping data from unknown source address");
                ts_packet::pool::recycle_packet(buf);
                return Ok(None);
            };

            if self.fec_mode() != crate::fec::FecMode::Off
                && self.fec_peers_capable.load(Ordering::Relaxed) > 0
            {
                let peer_mask_key = self.rx_header_mask_key(&from_disco);
                let canon_from = canonical_socket_addr(from);
                let canonical_rx_ip = self.sanitize_local_ip(local_ip);
                let m = crate::metrics::metrics();
                let mut first: Option<ReceivedData> = None;
                let mut any_wg = false;
                let consumed = self
                    .try_decode_peer_fec(
                        &from_disco,
                        peer_mask_key.as_ref(),
                        buf.as_ref(),
                        (from, canonical_rx_ip, false),
                        Self::clock_now(),
                        |inner| {
                            let mut pkt = ts_packet::pool::acquire_from_slice(inner);
                            if let Some(key) = peer_mask_key
                                && let Some(unpadded) =
                                    key.unmask_wireguard_in_place(pkt.as_mut())
                            {
                                pkt.truncate(unpadded);
                            }
                            let pkt_len = pkt.len();
                            let is_wg =
                                !from_retiring && looks_like_wireguard_datagram(pkt.as_ref());
                            if is_wg {
                                any_wg = true;
                                pkt.set_udp_rx_src(Some((canon_from, canonical_rx_ip, false)));
                            }
                            m.recv_data_udp.inc();
                            m.recv_data_bytes_udp.add(pkt_len as i64);
                            let rd = ReceivedData {
                                from_disco,
                                from_addr: from,
                                data: pkt,
                            };
                            if first.is_none() {
                                first = Some(rd);
                            } else if let Some(ref mut q) = extra_ready {
                                q.push_back(rd);
                            }
                        },
                    )
                    .unwrap_or(false);
                if consumed {
                    if any_wg {
                        let activity = (from_disco, canon_from, canonical_rx_ip);
                        match deferred_activity {
                            Some(slot) => {
                                if *slot != Some(activity)
                                    && let Some((prev_peer, prev_from, prev_ip)) =
                                        slot.replace(activity)
                                {
                                    if let Some(la) = last_activity {
                                        self.record_pending_udp_rx_throttled(
                                            la, &prev_peer, prev_from, prev_ip,
                                        );
                                    } else {
                                        self.record_pending_udp_rx_with_local_ip(
                                            &prev_peer, prev_from, prev_ip,
                                        );
                                    }
                                }
                            }
                            None => {
                                if let Some(la) = last_activity {
                                    self.record_pending_udp_rx_throttled(
                                        la,
                                        &from_disco,
                                        canon_from,
                                        canonical_rx_ip,
                                    );
                                } else {
                                    self.record_pending_udp_rx_with_local_ip(
                                        &from_disco,
                                        canon_from,
                                        canonical_rx_ip,
                                    );
                                }
                            }
                        }
                    }
                    ts_packet::pool::recycle_packet(buf);
                    return Ok(first);
                }
            }

            if let Some(key) = self.rx_header_mask_key(&from_disco)
                && let Some(unpadded) = key.unmask_wireguard_in_place(buf.as_mut())
            {
                buf.truncate(unpadded);
            }
            let datagram = &buf[..];
            // Silent disco's compensating half: this datagram is evidence the best path is
            // alive, and with the heartbeat suppressed it is the only such evidence there is.
            // Gate on exact WireGuard packet framing and canonical `local_ip` match so
            // short/malformed UDP datagrams and wrong-WAN packets cannot pin a dead path.
            let datagram_len = datagram.len();
            let is_wg = !from_retiring && looks_like_wireguard_datagram(datagram);
            let canon_from = canonical_socket_addr(from);
            let canonical_rx_ip = if is_wg {
                self.sanitize_local_ip(local_ip)
            } else {
                None
            };
            if is_wg {
                let activity = (from_disco, canon_from, canonical_rx_ip);
                match deferred_activity {
                    Some(slot) => {
                        if *slot != Some(activity)
                            && let Some((prev_peer, prev_from, prev_ip)) = slot.replace(activity)
                        {
                            if let Some(la) = last_activity {
                                self.record_pending_udp_rx_throttled(
                                    la, &prev_peer, prev_from, prev_ip,
                                );
                            } else {
                                self.record_pending_udp_rx_with_local_ip(
                                    &prev_peer, prev_from, prev_ip,
                                );
                            }
                        }
                    }
                    None => {
                        if let Some(la) = last_activity {
                            self.record_pending_udp_rx_throttled(
                                la,
                                &from_disco,
                                canon_from,
                                canonical_rx_ip,
                            );
                        } else {
                            self.record_pending_udp_rx_with_local_ip(
                                &from_disco,
                                canon_from,
                                canonical_rx_ip,
                            );
                        }
                    }
                }
            }

            if is_wg {
                buf.set_udp_rx_src(Some((canon_from, canonical_rx_ip, false)));
            }
            let m = crate::metrics::metrics();
            m.recv_data_udp.inc();
            m.recv_data_bytes_udp.add(datagram_len as i64);

            return Ok(Some(ReceivedData {
                from_disco,
                from_addr: from,
                data: buf,
            }));
        }

        // Disco control traffic: verify cleartext `sender_pub` membership + pre-DH token bucket
        // and reuse cached `SalsaBox` (`[M-10]`) BEFORE running X25519 scalar multiplication.
        *last_peer = None;
        if let Some(slot) = deferred_activity
            && let Some((prev_peer, prev_from, prev_ip)) = slot.take()
        {
            if let Some(la) = last_activity {
                self.record_pending_udp_rx_throttled(la, &prev_peer, prev_from, prev_ip);
            } else {
                self.record_pending_udp_rx_with_local_ip(&prev_peer, prev_from, prev_ip);
            }
        }
        let opened = self.open_udp_disco_prechecked_with_nonce(datagram, from);
        ts_packet::pool::recycle_packet(buf);
        if let Some((msg, rx_nonce)) = opened {
            self.handle_disco_with_nonce(msg, from, local_ip, Some(rx_nonce))
                .await?;
        }
        Ok(None)
    }

    /// Handle a disco frame relayed to us over DERP (not received on the UDP socket).
    ///
    /// A DERP-relayed frame has **no real UDP source address**, so it must never reach the parts
    /// of `MagicSock::handle_disco` that learn a source address from `from` or send to it — doing
    /// so would emit a host-sourced probe to a bogus/unsanitized address. It does have an
    /// authenticated source *node key* (the DERP server only delivers frames from a client that
    /// proved it holds that key) and the region it arrived on, carried in `src`. We act on three
    /// messages — two of which, upstream, may arrive *no other* way (which is why `handle_disco`
    /// drops both call-me-maybes on the UDP socket):
    ///
    /// - [`Inbound::CallMeMaybe`] is handled by [`add_peer_endpoints`](Self::add_peer_endpoints)
    ///   (peer-supplied candidate endpoints, each sanitized by `is_learnable_candidate` before it
    ///   can become a ping target) followed by an immediate
    ///   [`send_pings_to_peer_now`](Self::send_pings_to_peer_now) — those pings go to the sanitized
    ///   candidate set over the real UDP socket (the proper hole-punch target), never to the
    ///   nonexistent relay source.
    /// - [`Inbound::CallMeMaybeVia`] starts a peer-relay bind handshake against the relay server
    ///   the peer named, whose relay addresses go through the same sanitizer.
    /// - [`Inbound::Ping`] is answered with a pong addressed to `src.node_key` over DERP (upstream
    ///   `Conn.handlePingLocked` with a non-zero `derpNodeSrc`); see
    ///   `MagicSock::answer_derp_ping`. Nothing is learned from it.
    ///
    /// Everything else is dropped: a Pong has no meaning without a matching ping we sent on this
    /// path, and the bind-handshake messages are only meaningful inside the Geneve framing of a
    /// real relay leg.
    ///
    /// `frame` is decrypted in place. The frame is always consumed (a frame carrying the disco
    /// magic is never WireGuard data), so the caller must not forward it to the dataplane; a
    /// [`RelayedDisco::Reply`] additionally asks the caller to send a frame back over DERP.
    ///
    /// `src.node_key` is the **node key of the DERP connection the frame was delivered on** — Go's
    /// `derpNodeSrc`, taken from the relay server's `recvPacket` source, not from anything inside
    /// the frame. Go's zero `derpNodeSrc` — a sender we cannot name, e.g. one absent from the
    /// current netmap — has no representation here: the caller cannot build a [`DerpSource`]
    /// without a node key, so such a batch never reaches this function at all (see
    /// `ts_runtime::multiderp::run_derp_once`). Three upstream admission checks are built on it:
    ///
    /// - **Sender binding.** The disco key that sealed the message must be one of the *sending
    ///   node's* known disco keys, which is what the binding verifier answers when it is given a
    ///   node key (Go `endpoint.checkAndUpdateDiscoKey`, reached after `endpointForNodeKey`;
    ///   "from peer via DERP whose netmap discokey != disco source"). Membership alone is not
    ///   enough: without the binding, anyone holding a peer's DERP connection could replay a
    ///   CallMeMaybe sealed by *another* member and steer this node's host socket at endpoints that
    ///   member never advertised. The Ping arm requires the same binding before it pongs; see
    ///   `MagicSock::answer_derp_ping`.
    /// - **Relay capability**, for `CallMeMaybeVia` only: the sending node's netmap capability
    ///   version must clear Go's peer-relay floor
    ///   ([`CapabilityVersion::is_relay_capable`], `magicsock.capVerIsRelayCapable`), else the
    ///   message is ignored ("is not known to be relay capable"). See
    ///   `MagicSock::derp_sender_is_relay_capable`.
    ///
    /// Together these close an amplification/poisoning vector: without them, anyone who learns a
    /// victim disco key could relay a CallMeMaybe over DERP and steer the victim's host socket to
    /// disco-ping attacker-chosen public addresses every cadence. With no verifier (or no
    /// capability lookup) installed we fail closed (drop), mirroring `MagicSock::handle_disco`.
    pub async fn handle_relayed_disco(&self, frame: &mut [u8], src: DerpSource) -> RelayedDisco {
        // Go's `derpNodeSrc`, the one identity a CallMeMaybe{Via} can be bound to.
        let derp_node_src = &src.node_key;
        match self.open_derp_disco_cached(frame, derp_node_src) {
            Ok((Inbound::Ping { sender, tx_id, .. }, rx_nonce)) => {
                self.answer_derp_ping(sender, tx_id, src, Some(rx_nonce))
            }
            Ok((Inbound::CallMeMaybe { sender, endpoints }, rx_nonce)) => {
                if self.only_tcp_443() {
                    return RelayedDisco::Consumed;
                }
                let m = crate::metrics::metrics();
                let path_owner = lock(&self.paths)
                    .inactive_owner_key(&sender)
                    .unwrap_or(sender);
                // Replay and rate gates first, then the binding verifier, and only then the
                // commit: the verifier EMITS `DiscoKeyObserved` into the observer stream and must
                // never observe a packet the replay/target/rate gates reject, while a packet the
                // binding rejects must never commit replay state either — a wrong-sender DERP
                // delivery would otherwise poison the nonce replay state and block the legitimate
                // redelivery (`Dual 2B-1`).
                if self.has_seen_derp_disco_nonce(sender, rx_nonce)
                    || !self.allow_derp_peer_signal(path_owner, 0)
                {
                    return RelayedDisco::Consumed;
                }
                if !self.call_me_maybe_sender_allowed(&sender, derp_node_src) {
                    m.disco_call_me_maybe_recv_rejected.inc();
                    return RelayedDisco::Consumed;
                }
                if self.record_derp_disco_nonce(sender, rx_nonce) {
                    return RelayedDisco::Consumed;
                }
                {
                    m.disco_call_me_maybe_recv.inc();
                    // Force an immediate ping of every candidate, bypassing the 5s discovery
                    // floor, subject to the per-peer token bucket (`burst = 6`, `1/sec`
                    // sustained) checked above before committing the nonce or mutating candidate
                    // tables (`[M-03]`). Skip the ping sweep entirely when the member
                    // revalidation inside `add_call_me_maybe_endpoints` refused the sender
                    // (`RT3`/Slice-3 item 8).
                    if self.add_call_me_maybe_endpoints(path_owner, endpoints)
                        && let Err(e) = self.send_pings_to_owner_now(&path_owner, &sender).await
                    {
                        tracing::debug!(error = %e, "relayed call-me-maybe immediate ping failed");
                    }
                }
                RelayedDisco::Consumed
            }
            Ok((Inbound::CallMeMaybeVia { sender, endpoint }, rx_nonce)) => {
                if self.only_tcp_443() {
                    return RelayedDisco::Consumed;
                }
                // Both gates, in Go's order within the Via arm: relay capability first (it does
                // not emit into the observer stream), then the replay/rate gates, then the disco
                // binding, which EMITS `DiscoKeyObserved` (`Dual 2B-1`), and only then the
                // commit, so a binding-rejected delivery never poisons the nonce replay state.
                if !self.derp_sender_is_relay_capable(derp_node_src) {
                    crate::metrics::metrics()
                        .disco_call_me_maybe_via_recv_rejected
                        .inc();
                    return RelayedDisco::Consumed;
                }
                let path_owner = lock(&self.paths)
                    .inactive_owner_key(&sender)
                    .unwrap_or(sender);
                if self.has_seen_derp_disco_nonce(sender, rx_nonce)
                    || !self.allow_derp_peer_signal(path_owner, 1)
                {
                    return RelayedDisco::Consumed;
                }
                if !self.call_me_maybe_sender_allowed(&sender, derp_node_src) {
                    crate::metrics::metrics()
                        .disco_call_me_maybe_via_recv_rejected
                        .inc();
                    return RelayedDisco::Consumed;
                }
                if self.record_derp_disco_nonce(sender, rx_nonce) {
                    return RelayedDisco::Consumed;
                }
                self.start_relay_handshake(path_owner, sender, endpoint, false)
                    .await;
                RelayedDisco::Consumed
            }
            Ok((
                Inbound::AllocateUdpRelayEndpointsRequest {
                    sender,
                    client_disco,
                    generation,
                },
                rx_nonce,
            )) => {
                if self.only_tcp_443() {
                    return RelayedDisco::Consumed;
                }
                self.handle_allocate_relay_request(sender, client_disco, generation, src, rx_nonce)
            }
            Ok((
                Inbound::AllocateUdpRelayEndpointsResponse {
                    sender,
                    generation,
                    endpoint,
                },
                rx_nonce,
            )) => {
                if self.only_tcp_443() {
                    return RelayedDisco::Consumed;
                }
                self.handle_allocate_relay_response(sender, generation, endpoint, src, rx_nonce)
                    .await;
                RelayedDisco::Consumed
            }
            Ok((other, _)) => {
                // A relayed Pong or a bind-handshake message: deliberately dropped (see the method
                // docs). It was still a valid disco frame, so report it consumed and keep it off
                // the dataplane.
                tracing::trace!(
                    ?other,
                    "dropping disco frame relayed over DERP that is not a ping or call-me-maybe"
                );
                RelayedDisco::Consumed
            }
            Err(e) => {
                tracing::trace!(error = %e, "ignoring undecodable relayed disco frame");
                // Looked like disco but did not open: drop it (do not forward as data). A frame
                // carrying the disco magic prefix is not WireGuard data.
                RelayedDisco::Consumed
            }
        }
    }

    /// Answer a disco ping that arrived over DERP (upstream `Conn.handlePingLocked`,
    /// `wgengine/magicsock/magicsock.go`, reached from `processDERPReadResult` with `derpNodeSrc`
    /// set to the frame's source node key).
    ///
    /// This is how a peer's `tailscale ping` gets its "pong from … via DERP(region)" while the two
    /// nodes have no direct path. Upstream sends `Pong{TxID, Src: 127.3.3.40:<region>}` to
    /// `derpNodeSrc` over that DERP region, and so do we: the reply is returned to the region
    /// runner that delivered the ping, which sends it on the same connection.
    ///
    /// Admission is the same disco<->node-key binding the direct arm requires, checked against the
    /// **DERP source node key** rather than the key the ping claims. That source key is
    /// authenticated by the DERP server and is the one upstream's `unambiguousNodeKeyOfPingLocked`
    /// trusts first; upstream then pongs only when `derpNodeSrc` is a known peer. Asking the
    /// verifier whether the netmap binds the sender's disco key to that node key covers both: a
    /// node key that is not a current peer, or a peer relaying a ping sealed under another peer's
    /// disco key, gets no pong. The ping's own `claimed_node_key` is not consulted — the DERP
    /// source is stronger evidence of the same fact. With no verifier installed we fail closed.
    ///
    /// No candidate path is learned: a DERP frame has no UDP source, and the pong goes to a node
    /// key, never to an address. A Geneve-encapsulated ping over DERP (which upstream refuses)
    /// never gets here, because the DERP demux only hands over frames that start with the disco
    /// magic; see `ts_runtime::multiderp::demux_relayed_disco`.
    pub(super) fn answer_derp_ping(
        &self,
        sender: DiscoPublicKey,
        tx_id: disco::TxId,
        src: DerpSource,
        rx_nonce: Option<[u8; 24]>,
    ) -> RelayedDisco {
        let m = crate::metrics::metrics();
        if self.has_seen_ping(sender, tx_id)
            || rx_nonce.is_some_and(|n| self.has_seen_derp_disco_nonce(sender, n))
        {
            return RelayedDisco::Consumed;
        }
        let path_owner = lock(&self.paths)
            .inactive_owner_key(&sender)
            .unwrap_or(sender);
        if !self.allow_derp_peer_signal(path_owner, 4) {
            return RelayedDisco::Consumed;
        }
        // Consult the binding verifier before committing any replay state: the verifier EMITS
        // `DiscoKeyObserved` into the observer stream and must never observe a packet the
        // replay/target/rate gates rejected, while a packet the binding rejects must never commit
        // replay state either — a wrong-sender DERP delivery would otherwise poison the nonce
        // replay state and block the legitimate redelivery (`Dual 2B-1`).
        let bound = match self.binding_verifier.as_ref() {
            Some(verify) => verify(&sender, Some(&src.node_key)),
            None => {
                self.warn_no_verifier_once();
                false
            }
        };
        if !bound {
            tracing::debug!(
                node_key = %src.node_key,
                region_id = src.region_id,
                "dropping disco ping over DERP: source node key not bound to sender disco key"
            );
            m.disco_ping_recv_rejected.inc();
            return RelayedDisco::Consumed;
        }
        if self.is_replayed_ping(sender, tx_id) {
            return RelayedDisco::Consumed;
        }
        if let Some(n) = rx_nonce
            && self.record_derp_disco_nonce(sender, n)
        {
            return RelayedDisco::Consumed;
        }

        let Some(bx) = self.get_or_cache_disco_box(sender, false, None) else {
            return RelayedDisco::Consumed;
        };
        m.disco_ping_recv.inc();
        // Upstream builds the DERP source as `netip.AddrPortFrom(DerpMagicIPAddr,
        // uint16(regionID))`, truncating the region id to the port width; so do we.
        let pong_src = SocketAddr::from((DERP_MAGIC_IP, src.region_id as u16));
        match disco::seal_pong_with_box(self.our_disco_pub, &bx, tx_id, pong_src) {
            Ok(frame) => RelayedDisco::Reply {
                to: src.node_key,
                frame,
            },
            Err(e) => {
                tracing::debug!(error = %e, "sealing pong for disco ping over DERP failed");
                RelayedDisco::Consumed
            }
        }
    }
}

impl AsRef<MagicSock> for MagicSock {
    fn as_ref(&self) -> &MagicSock {
        self
    }
}

/// One receive-pump turn: a datagram or kernel batch, or `None` once the socket is closed.
pub(super) type PumpReceived = Result<Option<crate::receive_batch::Received<ReceivedData>>, Error>;

/// Longest wait between receive attempts while the underlay keeps returning errors.
pub(super) const RECV_PUMP_MAX_BACKOFF: Duration = Duration::from_secs(1);

/// The wait before the next receive attempt after `consecutive` errors in a row: none after the
/// first, then 1 ms doubling up to [`RECV_PUMP_MAX_BACKOFF`].
pub(super) fn recv_pump_backoff(consecutive: u32) -> Option<Duration> {
    let doublings = consecutive.checked_sub(2)?.min(10);
    Some(Duration::from_millis(1 << doublings).min(RECV_PUMP_MAX_BACKOFF))
}

/// Forward everything `recv` yields to `tx`, the loop behind [`DirectTransport`]'s receive pump.
///
/// A receive error is not fatal. An ICMP-induced `EHOSTUNREACH`, a failed disco pong send or any
/// other error from the receive path is logged and retried, backing off per
/// [`recv_pump_backoff`] while errors repeat, so one error cannot stop direct receive for the
/// life of the socket and a persistently failing socket cannot spin. The loop ends only when the
/// receiving side of `tx` is gone or `recv` reports the socket closed (`Ok(None)`).
///
/// `yield_between_batches` yields to the scheduler after every four forwarded batches, so a
/// kernel batch receive that is always ready cannot starve other tasks on the worker.
pub(super) const DIRECT_INBOX_CAP: usize = 256;

/// Fast syntactic pre-filter for WireGuard UDP datagrams (messages `1..=4`) used to gate
/// silent-disco activity updates without breaking non-WireGuard test fixtures downstream.
pub(super) fn looks_like_wireguard_datagram(d: &[u8]) -> bool {
    if d.len() < 32 || d[1..4] != [0, 0, 0] {
        return false;
    }
    match d[0] {
        1 => d.len() == 148 && d[4..8] != [0; 4],
        2 => d.len() == 92 && d[4..8] != [0; 4] && d[8..12] != [0; 4],
        3 => d.len() == 64 && d[4..8] != [0; 4],
        4 => (d.len() - 16).is_multiple_of(16) && d[4..8] != [0; 4],
        _ => false,
    }
}

pub(super) async fn receive_pump(
    mut recv: impl AsyncFnMut() -> PumpReceived,
    tx: mpsc::Sender<crate::receive_batch::Received<ReceivedData>>,
    yield_between_batches: bool,
) {
    let mut turns = 0;
    let mut errors: u32 = 0;
    loop {
        match recv().await {
            Ok(Some(data)) => {
                if errors > 0 {
                    tracing::debug!(errors, "magicsock recv pump recovered");
                    errors = 0;
                }
                if !data.is_empty() {
                    match tx.try_send(data) {
                        Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => {}
                        Err(mpsc::error::TrySendError::Closed(_)) => break,
                    }
                }
                turns += 1;
                if yield_between_batches && turns == 4 {
                    tokio::task::yield_now().await;
                    turns = 0;
                }
            }
            Ok(None) => break,
            Err(e) => {
                errors = errors.saturating_add(1);
                if errors.is_power_of_two() {
                    tracing::warn!(error = %e, consecutive = errors, "magicsock recv pump error");
                }
                if let Some(wait) = recv_pump_backoff(errors) {
                    tokio::select! {
                        () = tokio::time::sleep(wait) => {}
                        () = tx.closed() => break,
                    }
                } else if tx.is_closed() {
                    break;
                }
            }
        }
    }
}

/// A [`MagicSock`]-backed [`UnderlayTransport`] whose peer key is the peer's disco key.
///
/// `send` dispatches each datagram over the peer's confirmed direct path (or drops it with a
/// trace if there is no path — the data plane will retransmit, and the route layer keeps the
/// peer on DERP). `recv` yields one batch of WireGuard datagrams.
pub struct DirectTransport {
    pub(super) receive_batching: bool,
    pub(super) kernel_receive_batching: bool,
    pub(super) inner: Arc<MagicSock>,
    /// Buffers data received via the background pump so `recv` can hand it to the runtime.
    pub(super) inbox:
        tokio::sync::Mutex<mpsc::Receiver<crate::receive_batch::Received<ReceivedData>>>,
    pub(super) _pump: tokio::task::JoinHandle<()>,
}

impl DirectTransport {
    /// Wrap a [`MagicSock`] and spawn the receive pump that feeds [`UnderlayTransport::recv`].
    pub fn new(inner: Arc<MagicSock>) -> Self {
        let (tx, rx) = mpsc::channel(DIRECT_INBOX_CAP);
        let kernel_receive_batching = crate::receive_batch::enabled();
        let pump_sock = inner.clone();
        let pump = tokio::spawn(receive_pump(
            async move || {
                if kernel_receive_batching {
                    pump_sock
                        .recv_data_batch()
                        .await
                        .map(|batch| Some(crate::receive_batch::Received::Batch(batch)))
                } else {
                    pump_sock
                        .recv_data()
                        .await
                        .map(|data| data.map(crate::receive_batch::Received::One))
                }
            },
            tx,
            kernel_receive_batching,
        ));

        Self {
            receive_batching: kernel_receive_batching,
            kernel_receive_batching,
            inner,
            inbox: tokio::sync::Mutex::new(rx),
            _pump: pump,
        }
    }

    /// Drain already queued packets as peer batches, without waiting to fill a batch.
    pub fn with_receive_batching(mut self, enabled: bool) -> Self {
        self.receive_batching = enabled || self.kernel_receive_batching;
        self
    }

    /// Access the underlying socket (to register endpoints, send pings, etc).
    pub fn sock(&self) -> &Arc<MagicSock> {
        &self.inner
    }
}

impl Drop for DirectTransport {
    fn drop(&mut self) {
        self._pump.abort();
    }
}

enum ReceivedPackets {
    One(core::array::IntoIter<ts_packet::PacketMut, 1>),
    Many(std::vec::IntoIter<ts_packet::PacketMut>),
}
impl Iterator for ReceivedPackets {
    type Item = ts_packet::PacketMut;
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::One(i) => i.next(),
            Self::Many(i) => i.next(),
        }
    }
}

impl UnderlayTransport for DirectTransport {
    type PeerKey = DiscoPublicKey;
    type Error = Error;

    async fn send(
        &self,
        packet_batch: impl BatchSendIter<Self::PeerKey>,
    ) -> Result<(), Self::Error> {
        for (peer, pkts) in packet_batch.batch_iter() {
            // No direct path drops the batch here (fail-closed); the route layer keeps this peer on
            // DERP and we never dial the host network directly.
            let pkts: Vec<_> = pkts.into_iter().collect();
            let res = self.inner.send_wireguard_batch(&peer, &pkts).await;
            ts_packet::pool::recycle_batch(pkts);
            res?;
        }
        Ok(())
    }

    async fn recv(&self) -> impl BatchRecvIter<Self::PeerKey, Error = Self::Error> {
        let mut inbox = self.inbox.lock().await;
        let Some(first) = inbox.recv().await else {
            return Vec::new();
        };
        if !self.receive_batching {
            return first
                .into_iter()
                .map(|data| {
                    Ok((
                        data.from_disco,
                        ReceivedPackets::One([data.data].into_iter()),
                    ))
                })
                .collect::<Vec<_>>();
        }

        // Fast path: most high-throughput batches come from a single peer, avoiding `HashMap`
        // allocation and hashing until a second distinct peer appears.
        enum PeerBuckets {
            Empty,
            Single(ts_keys::DiscoPublicKey, Vec<PacketMut>),
            Many(HashMap<ts_keys::DiscoPublicKey, Vec<PacketMut>>),
        }
        impl PeerBuckets {
            fn push(&mut self, peer: ts_keys::DiscoPublicKey, pkt: PacketMut) {
                match self {
                    Self::Empty => {
                        let mut v = Vec::with_capacity(16);
                        v.push(pkt);
                        *self = Self::Single(peer, v);
                    }
                    Self::Single(existing, v) if *existing == peer => {
                        v.push(pkt);
                    }
                    Self::Single(_, _) => {
                        let Self::Single(existing, v) = core::mem::replace(self, Self::Empty)
                        else {
                            unreachable!()
                        };
                        let mut map = HashMap::with_capacity(4);
                        map.insert(existing, v);
                        map.entry(peer).or_default().push(pkt);
                        *self = Self::Many(map);
                    }
                    Self::Many(map) => {
                        map.entry(peer).or_default().push(pkt);
                    }
                }
            }
        }

        let mut buckets = PeerBuckets::Empty;
        let mut total_pkts = 0usize;
        for data in first {
            buckets.push(data.from_disco, data.data);
            total_pkts += 1;
        }
        if !self.kernel_receive_batching {
            for _ in 1..64 {
                let Ok(batch) = inbox.try_recv() else {
                    break;
                };
                for data in batch {
                    buckets.push(data.from_disco, data.data);
                }
            }
        } else {
            const MAX_KERNEL_COALESCED_PKTS: usize = 128;
            while total_pkts < MAX_KERNEL_COALESCED_PKTS {
                let Ok(batch) = inbox.try_recv() else {
                    break;
                };
                for data in batch {
                    buckets.push(data.from_disco, data.data);
                    total_pkts += 1;
                }
            }
        }
        match buckets {
            PeerBuckets::Empty => Vec::new(),
            PeerBuckets::Single(peer, packets) => {
                vec![Ok((peer, ReceivedPackets::Many(packets.into_iter())))]
            }
            PeerBuckets::Many(groups) => groups
                .into_iter()
                .map(|(peer, packets)| Ok((peer, ReceivedPackets::Many(packets.into_iter()))))
                .collect::<Vec<_>>(),
        }
    }
}
