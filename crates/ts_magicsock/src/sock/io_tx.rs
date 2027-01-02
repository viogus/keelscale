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
                let wire = if let Some(ref key) = peer_mask_key
                    && let Some(n) =
                        crate::header_mask::mask_wireguard_into_stack(key, data, &mut stack_buf)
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
