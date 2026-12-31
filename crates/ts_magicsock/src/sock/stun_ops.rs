//! Active STUN Binding Request / Response and reflexive endpoint harvesting for [`MagicSock`].

use super::*;

impl MagicSock {
    /// Record that `source` observed this socket's traffic arriving from `addr`, a reflexive
    /// endpoint we may advertise, bounded by
    /// [`MAX_REFLEXIVE_ADDRS`](crate::reflexive::MAX_REFLEXIVE_ADDRS) and aged per [`ReflexiveSet`].
    ///
    /// This is the single insertion point shared by the disco pong-harvest path (the peer echoes
    /// the `src` it saw our ping arrive from) and the active-STUN path
    /// ([`MagicSock::handle_stun_response`]). Locked disjointly from every other map.
    pub(super) fn note_reflexive(&self, addr: SocketAddr, source: ReflexiveSource) {
        self.note_reflexive_at(addr, source, Instant::now());
    }

    /// [`note_reflexive`](Self::note_reflexive) at `now`.
    pub(super) fn note_reflexive_at(
        &self,
        addr: SocketAddr,
        source: ReflexiveSource,
        now: Instant,
    ) {
        if self.only_tcp_443() {
            return;
        }
        let addr = canonical_socket_addr(addr);
        if addr.port() == 0 {
            return;
        }
        match source {
            ReflexiveSource::PeerPong => {
                if !self.is_global_peer_observation(&addr) {
                    tracing::debug!(
                        %addr,
                        "not advertising a pong-observed address that is not global"
                    );
                    return;
                }
            }
            ReflexiveSource::Stun => {
                // Reject spoofed/malformed STUN XOR-MAPPED-ADDRESS classes (`[M-12]`): loopback
                // (unless the socket itself is bound to loopback in localhost unit tests), all
                // link-local/IMDS (`169.254.0.0/16`, `fe80::/10`), multicast, broadcast,
                // unspecified, `0.0.0.0/8`, `240.0.0.0/4`, NAT64 well-known, and Tailscale overlay IPs.
                let is_link_local = match addr.ip() {
                    IpAddr::V4(v4) => v4.is_link_local(),
                    IpAddr::V6(v6) => v6.is_unicast_link_local(),
                };
                if is_link_local
                    || !crate::local_addrs::is_advertisable(addr.ip(), self.is_bound_to_loopback())
                {
                    tracing::debug!(
                        %addr,
                        "rejecting STUN reflexive address in non-advertisable address class"
                    );
                    return;
                }
                if addr.is_ipv6() && (!self.enable_ipv6 || !self.sends_ipv6()) {
                    return;
                }
            }
        }
        let mut refl = lock(&self.reflexive);
        if self.only_tcp_443() {
            return;
        }
        let inserted = refl.note(addr, source, now);
        let has_any = !refl.is_empty();
        drop(refl);
        if has_any {
            *lock(&self.post_hop_stun_grace_until) = None;
            self.reflexive_notify.notify_waiters();
        }
        if inserted {
            crate::metrics::metrics().reflexive_learned.inc();
        }
    }

    /// Send a STUN Binding Request to `server` from the one bound underlay socket, recording its
    /// transaction id so the matching response (demuxed on the same socket) can be attributed.
    pub async fn send_stun_request(&self, server: SocketAddr) -> Result<(), Error> {
        if self.only_tcp_443() {
            return Err(Error::OnlyTcp443);
        }

        if server.is_ipv6() && (!self.enable_ipv6 || !self.sends_ipv6()) {
            tracing::debug!(%server, "refusing STUN request to IPv6 server");
            return Ok(());
        }

        let mut tx_id: crate::stun::StunTxId = [0u8; 12];
        rand::rng().fill_bytes(&mut tx_id);

        {
            let now = Instant::now();
            let mut in_flight = lock(&self.stun_in_flight);
            if self.only_tcp_443() {
                return Err(Error::OnlyTcp443);
            }
            in_flight.retain(|_, sent| now.duration_since(*sent) < STUN_TX_TTL);
            if in_flight.len() >= MAX_STUN_IN_FLIGHT {
                tracing::debug!(
                    %server,
                    "STUN in-flight set full, dropping new request (fail-safe)"
                );
                return Ok(());
            }
            in_flight.insert(tx_id, now);
        }

        let req = crate::stun::encode_binding_request(tx_id);
        let sock = self.try_sock().await?;
        if self.only_tcp_443() {
            lock(&self.stun_in_flight).remove(&tx_id);
            return Err(Error::OnlyTcp443);
        }
        let bound_addr = *lock(&self.bound_addr);
        crate::pktinfo::send_to_dual_stack(&sock, &req, server, bound_addr).await?;
        Ok(())
    }

    /// How many further STUN Binding Requests [`send_stun_request`][Self::send_stun_request] will
    /// admit right now, i.e. `MAX_STUN_IN_FLIGHT` minus the live in-flight transactions.
    pub fn stun_in_flight_remaining(&self) -> usize {
        let now = Instant::now();
        let mut in_flight = lock(&self.stun_in_flight);
        in_flight.retain(|_, sent| now.duration_since(*sent) < STUN_TX_TTL);
        MAX_STUN_IN_FLIGHT.saturating_sub(in_flight.len())
    }

    /// Demux a datagram that [`crate::stun::looks_like_stun_success`] flagged as a STUN Binding
    /// Success Response.
    pub(super) fn handle_stun_response(&self, src: SocketAddr, buf: &[u8]) -> bool {
        let src_ip = src.ip().to_canonical();
        let src_link_local = match src_ip {
            IpAddr::V4(v4) => v4.is_link_local(),
            IpAddr::V6(v6) => v6.is_unicast_link_local(),
        };
        if buf.len() < 20
            || src.port() == 0
            || src_link_local
            || !crate::local_addrs::is_advertisable(src_ip, self.is_bound_to_loopback())
        {
            return false;
        }
        let mut tx_id = [0u8; 12];
        tx_id.copy_from_slice(&buf[8..20]);

        let now = Instant::now();
        let known = {
            let mut in_flight = lock(&self.stun_in_flight);
            in_flight
                .remove(&tx_id)
                .is_some_and(|sent| now.saturating_duration_since(sent) < STUN_TX_TTL)
        };
        if !known {
            return false;
        }

        crate::metrics::metrics().stun_recv.inc();
        match crate::stun::parse_binding_response(buf, tx_id) {
            Some(addr) if addr.is_ipv6() && !self.enable_ipv6 => true,
            Some(_) if self.only_tcp_443() => true,
            Some(addr) => {
                self.note_reflexive(addr, ReflexiveSource::Stun);
                true
            }
            None => true,
        }
    }
}
