//! Peer-relay handshakes/pings, STUN probes, and inbound DISCO handling.

#[cfg(test)]
use super::RelaySendTapRx;
use super::*;

impl MagicSock {
    // -------------------------------------------------------------------------------------
    // Peer relay (upstream `net/udprelay` + `wgengine/magicsock/relaymanager.go`).
    // -------------------------------------------------------------------------------------

    /// Act on a `CallMeMaybeVia`: validate the relay endpoint the peer named, then open the bind
    /// handshake by sending a [`BindUdpRelayEndpoint`][ts_disco_protocol::BindUdpRelayEndpoint] to
    /// every acceptable relay address.
    ///
    /// The message is authenticated (sealed with the peer's disco key) but its *contents* are
    /// entirely peer-chosen, so three gates run before a single packet leaves the host socket:
    ///
    /// 1. **The endpoint must be for this pair.** `client_disco` must be exactly {our disco key,
    ///    the sender's}. A relay server only carries traffic for the two keys it was told about,
    ///    so any other pair is a peer trying to make us handshake against an endpoint that is not
    ///    ours.
    /// 2. **Every relay address must pass [`is_pingable_candidate`](Self::is_pingable_candidate)**
    ///    — stricter than the filter a `CallMeMaybe` endpoint goes through. Without it a peer
    ///    could name `127.0.0.1:*` or an RFC 1918 address and have us emit host-sourced probes into
    ///    the local network. If nothing survives, we do nothing and the peer stays on DERP. This
    ///    gate is **deliberately stricter than upstream**, which sends a bind message to every
    ///    advertised `AddrPort` that is merely non-zero; see
    ///    [`relay_addr_allowed`](Self::relay_addr_allowed) for why it is kept, and for what it
    ///    costs in interop. Because it is a divergence with a real interop cost, it is counted
    ///    (`magicsock_peer_relay_addr_refused`, and
    ///    `magicsock_peer_relay_endpoint_all_addrs_refused` when nothing survived) and warned about
    ///    once per socket, rather than dropping the endpoint silently.
    /// 3. **The allocation must supersede what we have.** Upstream orders competing allocations for
    ///    a peer pair by the relay server's Lamport id; an older or equal id is stale.
    ///
    /// A failure at any gate is silent to the peer and costs only a relay path we would have had.
    pub(super) async fn start_relay_handshake(
        &self,
        peer: DiscoPublicKey,
        endpoint: RelayServerEndpoint,
    ) -> bool {
        if self.only_tcp_443() {
            return false;
        }
        let m = crate::metrics::metrics();
        if !ts_keys::is_contributory_x25519_public(&endpoint.server_disco.to_bytes())
            || endpoint.server_disco == self.our_disco.public_key()
            || !endpoint.is_for_pair(&self.our_disco.public_key(), &peer)
        {
            tracing::debug!(
                %peer,
                "dropping call-me-maybe-via: relay endpoint was not allocated for this pair"
            );
            m.disco_call_me_maybe_via_recv_rejected.inc();
            return false;
        }

        let mut refused: Vec<SocketAddr> = Vec::new();
        let mut addrs: Vec<SocketAddr> = Vec::new();
        for &addr in &endpoint.addr_ports {
            let ok = self.relay_addr_allowed(&addr);
            if !ok {
                tracing::debug!(%addr, "dropping non-pingable relay candidate address");
                refused.push(addr);
                continue;
            }
            let canon = canonical_socket_addr(addr);
            if !addrs.contains(&canon) {
                addrs.push(canon);
            }
        }
        if !refused.is_empty() {
            m.peer_relay_addr_refused.add(refused.len() as i64);
        }
        if addrs.is_empty() {
            if !refused.is_empty() {
                m.peer_relay_endpoint_all_addrs_refused.inc();
                self.warn_relay_addrs_all_refused_once(&peer, &refused);
            }
            m.disco_call_me_maybe_via_recv_rejected.inc();
            return false;
        }

        let vni = endpoint.vni;
        let server = endpoint.server_disco;
        let generation = self.next_handshake_generation();
        let endpoint = RelayServerEndpoint {
            addr_ports: addrs.clone(),
            ..endpoint
        };
        {
            let mut relay = lock(&self.relay_paths);
            if self.only_tcp_443() {
                return false;
            }
            if !relay.insert_at(peer, endpoint, generation, Instant::now()) {
                tracing::trace!(%peer, "ignoring superseded relay endpoint allocation");
                m.disco_call_me_maybe_via_recv_rejected.inc();
                return false;
            }
        }
        m.disco_call_me_maybe_via_recv.inc();

        let common = RelayHandshakeCommon {
            vni,
            generation,
            remote_key: peer,
            challenge: [0u8; ts_disco_protocol::BIND_UDP_RELAY_CHALLENGE_LEN],
        };
        for addr in addrs {
            let frame = match disco::seal_relay_bind(&self.our_disco, &server, common) {
                Ok(frame) => frame,
                Err(e) => {
                    tracing::debug!(error = %e, "sealing relay bind message");
                    continue;
                }
            };
            let wire = disco::geneve_encap_disco(vni, true, &frame);
            if let Err(e) = self.send_relay_datagram(&wire, addr).await {
                tracing::debug!(error = %e, %addr, "sending relay bind message");
            }
        }
        true
    }

    /// Handle a Geneve-encapsulated disco frame arriving on the underlay socket — the peer-relay
    /// leg.
    ///
    /// `control` is the Geneve control bit and is load-bearing, not advisory: upstream sets it
    /// only on the bind-handshake messages, so it is what tells a relayed ping/pong apart from a
    /// message the relay server itself terminated. A challenge without it, or a ping with it, is
    /// framing that no upstream sender produces, and is dropped rather than guessed at.
    ///
    /// `frame` is the inner disco frame (the Geneve header already stripped) and is decrypted in
    /// place. `from` is taken as given, exactly as upstream's `relayManager.handleRxDiscoMsg`
    /// takes `src.ap`; the one restriction this fork adds is on the *reply*, not on the datagram
    /// — see [`relay_reply_target_allowed`](Self::relay_reply_target_allowed).
    ///
    /// Errors are logged and swallowed rather than returned: the reply this handler emits goes to
    /// a *peer-supplied* relay address, so a transient send failure there must not propagate out of
    /// `recv_data` and take the whole receive pump — and with it every peer's direct path — down.
    pub(super) async fn handle_relay_disco(
        &self,
        frame: &mut [u8],
        from: SocketAddr,
        vni: u32,
        control: bool,
    ) {
        if self.only_tcp_443() {
            return;
        }
        if frame.len() > Self::MAX_UDP_DISCO_FRAME_LEN {
            return;
        }
        let Some(claimed_sender) = disco::peek_sender_pub(frame) else {
            return;
        };
        if frame.len() < 62 {
            return;
        }
        let mut rx_nonce = [0u8; 24];
        rx_nonce.copy_from_slice(&frame[38..62]);
        // Pre-DH check (`[M-10]`): reject Geneve disco frames targeting a VNI/sender with no
        // matching active relay slot before running X25519 scalar multiplication.
        let (expects, known_ip) = lock(&self.relay_paths).expects_disco_sender_from(
            vni,
            control,
            &claimed_sender,
            from.ip(),
        );
        if !expects {
            if !control {
                crate::metrics::metrics().disco_ping_recv_rejected.inc();
            }
            return;
        }
        if !self.try_take_udp_pre_aead_disco_token(from.ip(), claimed_sender, known_ip) {
            return;
        }
        let Some(bx) = self.get_or_cache_disco_box(claimed_sender, true) else {
            return;
        };
        let msg = match disco::open_with_box(&bx, frame) {
            Ok(msg) => msg,
            Err(e) => {
                tracing::trace!(error = %e, %from, "ignoring undecodable relayed disco datagram");
                return;
            }
        };
        if self.has_seen_disco_nonce(claimed_sender, rx_nonce) {
            return;
        }
        // Charge `try_take_udp_disco_token_for` and commit `record_disco_nonce` strictly AFTER
        // outer source/VNI/state checks pass inside each arm (`[H-06]`, `[H-08]`).
        let handled = match msg {
            Inbound::BindUdpRelayEndpointChallenge { sender, common } if control => {
                if !self.relay_reply_target_allowed(&from) {
                    return;
                }
                self.handle_relay_challenge(sender, common, from, vni, rx_nonce)
                    .await
            }
            Inbound::Ping {
                sender,
                claimed_node_key,
                tx_id,
            } if !control => {
                if !self.relay_reply_target_allowed(&from) {
                    return;
                }
                self.handle_relay_ping(sender, claimed_node_key, tx_id, from, vni, rx_nonce)
                    .await
            }
            Inbound::Pong { sender, tx_id, .. } if !control => {
                self.handle_relay_pong(sender, tx_id, from, vni, rx_nonce);
                Ok(())
            }
            other => {
                tracing::trace!(
                    ?other,
                    %from,
                    control,
                    "dropping unexpected message on the peer-relay leg"
                );
                Ok(())
            }
        };
        if let Err(e) = handled {
            tracing::debug!(error = %e, %from, "handling a peer-relay disco message");
        }
    }

    /// Answer a relay server's [`BindUdpRelayEndpointChallenge`][ts_disco_protocol::BindUdpRelayEndpointChallenge]
    /// and immediately ping the peer through the endpoint.
    ///
    /// Two checks before we answer, both upstream's (`relayManager`'s `validateVNIAndRemoteKey`):
    /// the VNI sealed inside the challenge must equal the one in the cleartext Geneve header — they
    /// can only differ if that header was tampered with or mangled — and the challenge's
    /// `remote_key` must name the peer whose handshake this is. A repeat challenge after we have
    /// already answered is ignored, so a server that retransmits cannot make us re-ping.
    ///
    /// The answer echoes the server's challenge but otherwise carries **our** handshake fields
    /// (our generation, our VNI, the peer's key), exactly as upstream builds it. The ping that
    /// follows is sealed to the *peer*, not the server — the server cannot open it; it forwards it.
    pub(super) async fn handle_relay_challenge(
        &self,
        server: DiscoPublicKey,
        challenge: RelayHandshakeCommon,
        from: SocketAddr,
        vni: u32,
        rx_nonce: [u8; 24],
    ) -> Result<(), Error> {
        if challenge.vni != vni {
            tracing::debug!(
                %from,
                "dropping relay challenge: sealed VNI does not match the Geneve header"
            );
            return Ok(());
        }

        let candidate = {
            let relay = lock(&self.relay_paths);
            let peer = challenge.remote_key;
            if peer == self.our_disco.public_key() {
                tracing::debug!(%from, "dropping relay challenge naming self as remote_key");
                return Ok(());
            }
            let Some(owner_peer) = relay.resolve_challenge_owner(&peer, &server, vni) else {
                tracing::trace!(%from, "dropping relay challenge for an unknown handshake");
                return Ok(());
            };
            if owner_peer == self.our_disco.public_key() {
                return Ok(());
            }
            let Some(path) = relay.get_slot(&owner_peer, &server, vni) else {
                tracing::trace!(%from, "dropping relay challenge for an unknown handshake");
                return Ok(());
            };
            if challenge.generation != path.generation {
                tracing::debug!(
                    %from,
                    got = challenge.generation,
                    expected = path.generation,
                    "dropping relay challenge with stale/mismatched generation"
                );
                return Ok(());
            }
            if path.state >= HandshakeState::AnswerSent {
                return Ok(());
            }
            (
                owner_peer,
                peer,
                RelayHandshakeCommon {
                    vni,
                    generation: path.generation,
                    remote_key: peer,
                    challenge: challenge.challenge,
                },
            )
        };
        let (owner_peer, _peer, common) = candidate;
        if !self.try_take_udp_disco_token_for(server) {
            return Ok(());
        }
        if self.record_disco_nonce(server, rx_nonce) {
            return Ok(());
        }

        let frame = disco::seal_relay_bind_answer(&self.our_disco, &server, common)?;
        let wire = disco::geneve_encap_disco(vni, true, &frame);
        {
            let mut relay = lock(&self.relay_paths);
            if self.only_tcp_443() {
                return Ok(());
            }
            let Some(path) = relay.get_slot_mut(&owner_peer, &server, vni) else {
                return Ok(());
            };
            if path.generation != common.generation || path.state >= HandshakeState::AnswerSent {
                return Ok(());
            }
            path.note_answered_with_wire(from, wire.clone());
        }
        self.send_relay_datagram(&wire, from).await?;

        // Pass `owner_peer` (post-rotation active disco key), NOT pre-rotation `challenge.remote_key`
        // (`[M-04]`).
        self.send_relay_ping_for_slot(owner_peer, server, from, vni)
            .await?;
        Ok(())
    }

    /// Handle a disco ping that arrived through a relay endpoint.
    ///
    /// Same disco<->node-key binding check as a direct ping — a peer must not open a path under a
    /// node key that is not its own — plus one extra gate: the sender must be a peer we already
    /// have a relay handshake with on this VNI. Without that, anyone able to reach our socket could
    /// make us emit a Geneve-framed pong to an address of their choosing.
    ///
    /// Unlike the direct path this deliberately does **not** learn `from` as a candidate endpoint:
    /// `from` is the *relay server's* address, and adding it to [`PeerPaths`] would make us send
    /// naked disco and naked WireGuard to a relay that only understands the Geneve framing.
    ///
    /// The pong goes back to `from` whatever state the endpoint is in — upstream's
    /// `relayManager.handleRxDiscoMsgRunLoop` pongs a relayed ping at its own source
    /// unconditionally (`relaymanager.go:648`) — subject only to
    /// [`relay_reply_target_allowed`](Self::relay_reply_target_allowed), this fork's own
    /// restriction on reply targets, applied by the caller. The **ping back** is the outstanding
    /// handshake's, which upstream reaches only under its `addrPortVNI` key (`:653-657`), and so
    /// goes out only when `from` is the address that handshake is bound to. See [`RelayBinding`]
    /// for the rule and [`handle_relay_pong`](Self::handle_relay_pong) for its other half.
    pub(super) async fn handle_relay_ping(
        &self,
        sender: DiscoPublicKey,
        claimed_node_key: Option<NodePublicKey>,
        tx_id: disco::TxId,
        from: SocketAddr,
        vni: u32,
        rx_nonce: [u8; 24],
    ) -> Result<(), Error> {
        let m = crate::metrics::metrics();
        let binding = {
            let relay = lock(&self.relay_paths);
            relay
                .get_for_inbound_ping(&sender, from, vni)
                .map(|(path, srv)| (path.binding(), srv))
        };
        let Some((binding, server_disco)) = binding else {
            tracing::trace!(%from, "dropping relayed ping: no handshake with this peer on this VNI");
            m.disco_ping_recv_rejected.inc();
            return Ok(());
        };
        let Some(claimed_node_key) = claimed_node_key else {
            m.disco_ping_recv_rejected.inc();
            return Ok(());
        };
        let bound = match self.binding_verifier.as_ref() {
            Some(verify) => verify(&sender, Some(&claimed_node_key)),
            None => {
                self.warn_no_verifier_once();
                false
            }
        };
        if !bound {
            tracing::debug!(%from, "dropping relayed ping: node key not bound to sender disco key");
            m.disco_ping_recv_rejected.inc();
            return Ok(());
        }
        if self.has_seen_ping(sender, tx_id) {
            tracing::trace!(%sender, %from, ?tx_id, vni, "dropping replayed relayed disco ping");
            m.disco_ping_recv_rejected.inc();
            return Ok(());
        }
        if !self.try_take_udp_disco_token_for(sender) {
            return Ok(());
        }
        if self.is_replayed_ping(sender, tx_id) {
            tracing::trace!(%sender, %from, ?tx_id, vni, "dropping replayed relayed disco ping");
            m.disco_ping_recv_rejected.inc();
            return Ok(());
        }
        if self.record_disco_nonce(sender, rx_nonce) {
            return Ok(());
        }

        m.disco_ping_recv.inc();
        let pong = match self.get_or_cache_disco_box(sender, false) {
            Some(bx) => disco::seal_pong_with_box(self.our_disco.public_key(), &bx, tx_id, from)?,
            None => disco::seal_pong(&self.our_disco, &sender, tx_id, from)?,
        };
        let wire = disco::geneve_encap_disco(vni, false, &pong);
        // Refused under only-tcp-443 like every other UDP send, and then `disco_pong_sent` — which
        // means "a datagram left the socket" — must not move.
        if self.send_relay_datagram(&wire, from).await? {
            m.disco_pong_sent.inc();
        }

        // An inbound relayed ping on the address our outstanding handshake is bound to means our
        // answer reached the server and the peer is live on the endpoint; ours may have been
        // dropped while the peer's side was still handshaking. Ping back so we can measure the
        // round trip and confirm the path from our side too (upstream's handshake does the same,
        // and the in-flight cap is what keeps this from becoming a ping storm).
        //
        // Anywhere else, no ping goes out. Upstream reaches its handshake only under the
        // `addrPortVNI` key the challenge it answered was recorded under: before that key exists
        // the handshake ignores a relayed ping outright, and once the handshake is done there is
        // no outstanding work for a relayed ping to reach at all — a confirmed path is kept alive
        // by this node's own refresh pings, not by the peer's. Pinging an address that never
        // challenged us would put an in-flight ping on it, and the pong answering that ping would
        // then confirm a path there.
        if binding == RelayBinding::Handshake(from) {
            self.send_relay_ping_for_slot(sender, server_disco, from, vni)
                .await?;
        } else {
            tracing::trace!(
                %from,
                vni,
                ?binding,
                "relayed ping ponged but not pinged back: no handshake bound to this source"
            );
        }
        Ok(())
    }

    /// Consume a disco pong that arrived through a relay endpoint, confirming the relay path.
    ///
    /// The pong's `src` field — the address the peer saw our ping arrive from — is deliberately
    /// **not** harvested as a reflexive address here, unlike the direct path: what the peer
    /// observed is the *relay server's* view, not ours, so learning it would advertise an address
    /// that is not ours to control and to every other peer.
    ///
    /// While the bind handshake is still outstanding, `from` must be the address whose challenge
    /// this node answered: that is the `addrPortVNI` key upstream records the handshake under, and
    /// a pong arriving under any other key is discarded there with "No outstanding work tied to
    /// this addrPortVNI". Upstream's usable path is that challenge's own source by construction,
    /// so nothing else may complete the handshake here either — a pong that merely carried a valid
    /// transaction id would otherwise confirm a path at an address that never challenged us.
    ///
    /// Once a path is confirmed the handshake is over and `from` is taken as given, upstream's
    /// behaviour for its refresh pongs — `endpoint.handlePongConnLocked` matches those by
    /// transaction id alone — and for upstream's reason: nothing is ever sent to it. It is recorded
    /// only in the `(addr, VNI) → peer` map that attributes inbound relayed WireGuard, and only
    /// once `note_pong` has matched a transaction id from a ping this node sent to an address that
    /// already passed the relay-address filter. See
    /// [`relay_reply_target_allowed`](Self::relay_reply_target_allowed) for why the address-class
    /// filter stops short of this branch, and `set_confirmed_addrs` for why a differing source is
    /// attributed at all.
    pub(super) fn handle_relay_pong(
        &self,
        sender: DiscoPublicKey,
        tx_id: disco::TxId,
        from: SocketAddr,
        vni: u32,
        rx_nonce: [u8; 24],
    ) {
        if self.only_tcp_443() {
            return;
        }
        let m = crate::metrics::metrics();
        m.disco_pong_recv.inc();
        if !lock(&self.relay_paths).has_solicited_pong(&sender, &tx_id, from, vni) {
            return;
        }
        if !self.try_take_udp_disco_token_for(sender) {
            return;
        }
        let now = Instant::now();
        let mut relay = lock(&self.relay_paths);
        if self.only_tcp_443() {
            return;
        }
        let Some(path) = relay.get_for_inbound_pong_mut(&sender, &tx_id, from, vni) else {
            return;
        };
        let server_disco = path.endpoint.server_disco;
        // Gate on the source before the transaction id, not after: a pong that is not this
        // handshake's must not consume the in-flight record of a ping that is still waiting for
        // its real answer.
        if !path.accepts_pong_from(from) {
            tracing::debug!(
                %from,
                vni,
                "dropping relayed pong: no outstanding handshake bound to this source"
            );
            return;
        }
        if self.record_disco_nonce(sender, rx_nonce) {
            return;
        }
        // Take the match and the usability separately. Whether the pong was *solicited* is
        // decided by `note_pong` alone — the transaction id matched a ping we sent through this
        // endpoint — and folding `usable` into that match would silently reclassify a solicited
        // pong as an unknown one whenever the endpoint happens to hold no trusted address.
        let had_usable = path.usable(now).is_some();
        let matched = path
            .note_pong(tx_id, now)
            .map(|(to, latency)| (to, latency, path.usable(now)));
        let Some((to, latency, usable)) = matched else {
            return;
        };
        // Solicited: we sent this ping and this is its answer. Counted before anything is asked
        // about the endpoint's state, exactly like the direct path counts it — the counter feeds
        // the direct-vs-relay-vs-DERP ratio, so a pong that arrives and matches must appear in it
        // whether or not it changes which address is in use.
        m.disco_pong_recv_solicited.inc();
        let Some((addr, _)) = usable else {
            // Matched, but the endpoint has no trusted address to attribute it to: the incumbent's
            // trust lapsed and `note_pong` kept it anyway because this rival was no faster. The
            // same rule as the losing rival below applies — the pong's source describes the
            // rival's leg, which carries no data — and there is not even an incumbent mapping to
            // leave alone, so nothing is written.
            tracing::trace!(
                rival = %to,
                vni,
                latency_ms = latency.as_millis(),
                "relayed pong matched no trusted address; attribution unchanged"
            );
            return;
        };
        if to != addr {
            // A rival address of the same endpoint answered, and lost: `addr` is still the
            // incumbent this pong says nothing about, and `from` is the rival's source, which
            // carries no data. Rewriting the attribution here would evict the *incumbent's* own
            // observed source, so relayed WireGuard arriving on the path actually in use would go
            // unattributed until its next refresh pong restored the mapping.
            tracing::trace!(
                rival = %to,
                confirmed = %addr,
                vni,
                "relayed pong from a rival relay address that did not win; attribution unchanged"
            );
            return;
        }
        // Attribute both the address we send to and the source we actually observed: a relay may
        // legitimately answer from a different port than it listens on, and inbound relayed
        // WireGuard data is attributed by observed source. Set, not add — this runs on every
        // refresh pong for as long as the path lives, so accumulating would let one peer's relay
        // grow the attribution map without bound by varying its source port.
        relay.set_confirmed_addrs(sender, server_disco, [addr, from], vni);
        drop(relay);
        m.peer_relay_bound.inc();
        if !had_usable {
            self.path_confirmed_notify.notify_one();
        }
        tracing::debug!(
            %addr,
            vni,
            latency_ms = latency.as_millis(),
            "peer-relay path confirmed"
        );
    }

    /// Seal and send one disco ping to `peer` through the relay endpoint at `addr`/`vni`.
    ///
    /// Returns `false` without sending when the endpoint already has the maximum number of pings
    /// outstanding — the anti-amplification bound, since an inbound relayed ping makes us send one.
    pub(super) async fn send_relay_ping_for_slot(
        &self,
        peer: DiscoPublicKey,
        server_disco: DiscoPublicKey,
        addr: SocketAddr,
        vni: u32,
    ) -> Result<bool, Error> {
        if self.only_tcp_443() {
            return Ok(false);
        }
        let tx_id = disco::random_tx_id();
        let recorded = {
            let mut relay = lock(&self.relay_paths);
            match relay.get_slot_mut(&peer, &server_disco, vni) {
                Some(path) => path.note_ping_sent(tx_id, addr, Instant::now()),
                None => false,
            }
        };
        if !recorded {
            return Ok(false);
        }
        let ping = disco::seal_ping(&self.our_disco, self.node_key(), &peer, tx_id)?;
        let wire = disco::geneve_encap_disco(vni, false, &ping);
        if !self.send_relay_datagram(&wire, addr).await? {
            // Refused by the TCP-443-only gate: nothing went out, so this is "not sent" — the same
            // answer the anti-amplification bound above gives — and `disco_ping_sent` must not move.
            return Ok(false);
        }
        crate::metrics::metrics().disco_ping_sent.inc();
        Ok(true)
    }

    #[cfg(test)]
    pub(super) async fn send_relay_ping(
        &self,
        peer: DiscoPublicKey,
        addr: SocketAddr,
        vni: u32,
    ) -> Result<bool, Error> {
        let srv = {
            let relay = lock(&self.relay_paths);
            relay
                .get_for_inbound_ping(&peer, addr, vni)
                .map(|(_, srv)| srv)
        };
        let Some(server_disco) = srv else {
            return Ok(false);
        };
        self.send_relay_ping_for_slot(peer, server_disco, addr, vni)
            .await
    }

    /// Re-ping every relay path that is due, keeping a confirmed one's trust from lapsing and
    /// retrying one whose handshake completed but whose ping or pong was lost.
    ///
    /// Re-ping every relay path that is due, keeping a confirmed one's trust from lapsing while
    /// the peer session is active (`SESSION_ACTIVE_TIMEOUT`) and retrying one whose handshake
    /// completed (`AnswerSent`) but whose initial ping or pong was lost.
    ///
    /// Called from [`send_pings`](Self::send_pings) on the same cadence as the direct prober:
    /// confirmed relay paths quiet down symmetrically with direct paths once traffic stops for
    /// `SESSION_ACTIVE_TIMEOUT`, allowing idle server VNIs to expire cleanly.
    pub(super) async fn send_relay_pings_at(&self, now: Instant) -> Result<usize, Error> {
        if self.only_tcp_443() {
            return Ok(0);
        }
        let candidates = {
            let mut relay = lock(&self.relay_paths);
            relay.prune_stale_slots(now);
            relay.wanting_ping(now, RELAY_REFRESH_LEAD)
        };
        let mut due = Vec::with_capacity(candidates.len());
        for (peer, srv, addr, vni, is_confirmed) in candidates {
            if !is_confirmed || self.is_peer_active(&peer, now) {
                due.push((peer, srv, addr, vni));
            }
        }
        let mut sent = 0;
        for (peer, srv, addr, vni) in due {
            // While the slot is in `AnswerSent` and not yet confirmed by a peer `Pong`, re-emit
            // the cached `0x06` `BindUdpRelayEndpointAnswer` packet ahead of the retry `Ping` so a
            // single dropped UDP answer datagram never strands the relay slot for `bind_lifetime`
            // (`[M-12]`).
            let cached_answer = {
                let relay = lock(&self.relay_paths);
                relay
                    .get_slot(&peer, &srv, vni)
                    .and_then(crate::relay::RelayPath::unconfirmed_bind_answer)
                    .map(<[u8]>::to_vec)
            };
            if let Some(answer_wire) = cached_answer {
                drop(self.send_relay_datagram(&answer_wire, addr).await);
            }
            match self.send_relay_ping_for_slot(peer, srv, addr, vni).await {
                Ok(true) => sent += 1,
                Ok(false) => {}
                Err(e) => tracing::debug!(error = %e, %addr, "relay refresh ping failed"),
            }
        }
        Ok(sent)
    }

    /// The confirmed peer-relay path for `peer` — the relay `addr:port` to send through and the
    /// Geneve VNI to stamp on it — or `None` if there is no confirmed relay path or its trust has
    /// lapsed.
    ///
    /// A direct path always wins over this (upstream: "Direct connections, e.g.
    /// CallMeMaybe-signaled, take priority over CallMeMaybeVia paths"), so
    /// [`send_wireguard`](Self::send_wireguard) consults [`best_addr`](Self::best_addr) first.
    pub fn relay_path(&self, peer: &DiscoPublicKey) -> Option<(SocketAddr, u32)> {
        if self.only_tcp_443() {
            return None;
        }
        let now = Instant::now();
        lock(&self.relay_paths).best_usable(peer, now)?.usable(now)
    }

    /// The last measured round-trip latency over `peer`\'s confirmed relay path, if any.
    pub fn relay_latency(&self, peer: &DiscoPublicKey) -> Option<Duration> {
        if self.only_tcp_443() {
            return None;
        }
        let now = Instant::now();
        let relay = lock(&self.relay_paths);
        let path = relay.best_usable(peer, now)?;
        path.usable(now)?;
        path.latency()
    }

    /// Forget `peer`\'s relay path (it left the netmap, or the caller is tearing it down).
    pub fn forget_relay_path(&self, peer: &DiscoPublicKey) {
        lock(&self.relay_paths).remove(peer);
    }

    /// The one place the peer-relay leg writes to the socket.
    ///
    /// Funnelling all four relay sends (bind, answer, relayed ping, relayed pong) plus the relayed
    /// data send through here keeps the Geneve framing decision in one place — and gives the
    /// end-to-end test a point at which to observe the exact bytes this node emits, which is
    /// otherwise invisible without a second host to receive them.
    ///
    /// Returns whether the datagram was actually written: it goes out through
    /// [`send_udp`](Self::send_udp), so a node control has put in TCP-443-only mode refuses it
    /// silently like every other UDP send.
    pub(super) async fn send_relay_datagram(
        &self,
        wire: &[u8],
        addr: SocketAddr,
    ) -> Result<bool, Error> {
        #[cfg(test)]
        // Not tapped when the TCP-443-only gate will refuse it: the tap exists to show what this
        // node puts on the wire, and a refused datagram is not on it.
        if !self.only_tcp_443() {
            let tap = lock(&self.relay_send_tap).clone();
            if let Some(tap) = tap {
                // A closed receiver just means the test stopped looking; the send still happens.
                drop(tap.send((addr, wire.to_vec())));
            }
        }
        self.send_udp(wire, addr).await
    }

    /// Test-only: start copying every peer-relay datagram this socket emits to the returned
    /// channel. See [`relay_send_tap`](Self::relay_send_tap).
    #[cfg(test)]
    pub(super) fn tap_relay_sends(&self) -> RelaySendTapRx {
        let (tx, rx) = mpsc::unbounded_channel();
        *lock(&self.relay_send_tap) = Some(tx);
        rx
    }

    /// Test-only: accept loopback relay addresses, which the production filter rejects (see
    /// [`allow_loopback_relay`](Self::allow_loopback_relay)).
    #[cfg(test)]
    pub(crate) fn allow_loopback_relay(&self) {
        self.allow_loopback_relay.store(true, Ordering::Relaxed);
    }

    /// Whether a relay `addr:port` may be handshaked with.
    ///
    /// The production rule is exactly [`is_pingable_candidate`](Self::is_pingable_candidate) — a
    /// relay address is peer-supplied and becomes a host-sourced send target. It is stricter than
    /// [`is_learnable_candidate`](Self::is_learnable_candidate), which a `CallMeMaybe` endpoint
    /// goes through: that one admits private addresses so a peer on the same LAN or behind the
    /// same router can be reached directly, as in Go.
    ///
    /// # Deliberately stricter than upstream
    ///
    /// Upstream [`relayManager.handshakeServerEndpoint`] walks the `UDPRelayEndpoint`'s
    /// `AddrPorts` and fires a bind message at each one that satisfies `addrPort.IsValid()` —
    /// netip's "this is not the zero value" test, which a Rust [`SocketAddr`] cannot fail, and
    /// nothing further. No address *class* is refused there: a Go client handshakes with a peer
    /// relay on `10.0.0.0/8`, on a ULA, or on a link-local address exactly as it does with one on
    /// a public IP. Every clause below is therefore this fork's own.
    ///
    /// It is kept because of the threat model, not because the upstream loop was missed. The disco
    /// datagram this gate authorizes leaves the node's single real host socket, and the "relay
    /// server" is named by a peer in a `CallMeMaybeVia` whose contents are wholly peer-chosen. On
    /// the deployment this fork targets — a cloud VPS exit node — "the LAN" is the provider's
    /// network: the metadata service on `169.254.169.254`, this host's own loopback services, and
    /// neighbouring tenants. Handshaking with whatever the endpoint advertises would let any
    /// authenticated tailnet peer aim host-sourced UDP at all of it, one bind message per
    /// advertised address, which is the scanner the anti-leak rules exist to prevent.
    /// [`relay_reply_target_allowed`](Self::relay_reply_target_allowed) applies this same rule to
    /// the *source* address of an inbound relay message that would be replied to, for the same
    /// reason.
    ///
    /// # What it costs, and the one relaxation there is
    ///
    /// A self-hosted `net/udprelay` server reachable only on an RFC 1918 address — an ordinary
    /// deployment of the upstream feature on a home or office LAN — advertises addresses that all
    /// fail this gate, so no bind message is sent, no relay path forms, and the peer falls back to
    /// DERP: the very outcome the peer-relay client exists to avoid. That interop cost is accepted
    /// here, not overlooked, and
    /// `a_relay_server_on_a_private_lan_address_is_refused_and_the_peer_stays_on_derp` pins it so
    /// it reads as the invariant it is rather than as a bug to be rediscovered.
    ///
    /// It is also *observable*, which is the difference between an accepted cost and a silent one.
    /// Each refused address increments `magicsock_peer_relay_addr_refused`; an endpoint whose
    /// whole advertised set was refused increments `magicsock_peer_relay_endpoint_all_addrs_refused`
    /// — separately from the shared `CallMeMaybeVia` reject counter, so "my relay server is being
    /// turned away" is distinguishable from "that endpoint was not for this pair" — and emits a
    /// one-shot warning naming the cause and the addresses
    /// ([`warn_relay_addrs_all_refused_once`](Self::warn_relay_addrs_all_refused_once)). An
    /// operator meeting this in the field is told what happened rather than left to infer it from
    /// peers that never leave DERP.
    ///
    /// The one relaxation available is IPv6: with [`with_enable_ipv6`](Self::with_enable_ipv6)
    /// set, a relay server on a global-unicast IPv6 address is handshaked with normally (ULA and
    /// link-local stay refused, mirroring the IPv4 clauses). There is deliberately no knob that
    /// admits a *private IPv4* relay address. A peer on the same LAN is reached directly, through
    /// a learned private candidate, and needs no relay.
    ///
    /// [`relayManager.handshakeServerEndpoint`]: https://github.com/tailscale/tailscale/blob/49e148c4a30b4f8098f69468fd27a7021d85ea02/wgengine/magicsock/relaymanager.go
    pub(super) fn is_own_bound_endpoint(&self, addr: &SocketAddr) -> bool {
        let addr = canonical_socket_addr(*addr);
        let bound = canonical_socket_addr(*lock(&self.bound_addr));
        if bound.port() == 0 || addr.port() != bound.port() {
            return false;
        }
        if !bound.ip().is_unspecified() {
            return addr.ip() == bound.ip();
        }
        lock(&self.cached_self_ips).contains(&addr.ip())
    }

    pub(super) fn relay_addr_allowed(&self, addr: &SocketAddr) -> bool {
        if self.is_own_bound_endpoint(addr) {
            return false;
        }
        #[cfg(test)]
        if self.allow_loopback_relay.load(Ordering::Relaxed) && addr.ip().is_loopback() {
            return true;
        }
        self.is_pingable_candidate(addr) || self.is_allowed_private_relay_addr(addr)
    }

    const MAX_DISCO_AUX_ENTRIES: usize = 4096;
    const MAX_DISCO_FRAME_LEN: usize = 4096;
    const MAX_UDP_DISCO_FRAME_LEN: usize = 512;

    /// Populate `cached_self_ips` from ALL up host interface IPs (unfiltered) plus any advertised
    /// endpoints so wildcard-bound `is_own_bound_endpoint` blocks self-hairpinning immediately at
    /// `bind`/`rebind` and across bridge/ULA addresses (`[L-02]`).
    pub(super) fn refresh_cached_self_ips_from_ifaces(
        &self,
        ifaces: Option<&[crate::local_addrs::InterfaceAddr]>,
        extra: &[SelfEndpoint],
    ) {
        let mut next = std::collections::HashSet::new();
        let bound = canonical_socket_addr(*lock(&self.bound_addr));
        if !bound.ip().is_unspecified() {
            next.insert(bound.ip());
        } else if let Some(list) = ifaces {
            for iface in list {
                if iface.up {
                    next.insert(iface.ip.to_canonical());
                }
            }
        } else if let Ok(list) = (self.interface_addrs)() {
            for iface in list {
                if iface.up {
                    next.insert(iface.ip.to_canonical());
                }
            }
        }
        for e in extra {
            next.insert(e.addr.ip().to_canonical());
        }
        for r in lock(&self.reflexive).addrs() {
            next.insert(r.ip().to_canonical());
        }
        if let Some((pm, _)) = *lock(&self.portmapped) {
            next.insert(pm.ip().to_canonical());
        }
        *lock(&self.cached_self_ips) = next;
    }

    /// Record unverified peer-claimed DERP `CallMeMaybe` endpoints for active UDP probing WITHOUT
    /// inserting them into `addr_to_disco` (`[H-07]`).
    pub(super) fn add_call_me_maybe_endpoints(
        &self,
        peer: DiscoPublicKey,
        endpoints: impl IntoIterator<Item = SocketAddr>,
    ) {
        let eps: Vec<SocketAddr> = endpoints
            .into_iter()
            .map(canonical_socket_addr)
            .filter(|ep| self.is_learnable_candidate(ep))
            .collect();
        if eps.is_empty() {
            return;
        }
        let _owners = lock(&self.endpoint_owners);
        let evicted = {
            let now = Instant::now();
            let mut paths = lock(&self.paths);
            self.peer_paths_entry(&mut paths, peer)
                .add_call_me_maybe_candidates_at(eps, now)
                .evicted
        };
        if evicted.is_empty() {
            return;
        }
        let fallback_owners = self.find_fallback_owners(&evicted, Some(&peer));
        let mut a2d = lock(&self.addr_to_disco);
        let mut released = Vec::with_capacity(evicted.len());
        for ep in &evicted {
            match a2d.get(ep) {
                Some(owner) if *owner != peer => {}
                _ => {
                    if let Some(&fallback) = fallback_owners.get(ep) {
                        a2d.insert(*ep, fallback);
                    } else {
                        a2d.remove(ep);
                        released.push(*ep);
                    }
                }
            }
        }
        drop(a2d);
        if !released.is_empty() {
            let mut connected = lock(&self.connected);
            for ep in released {
                connected.remove(ep);
            }
        }
    }

    fn disco_src_slot(&self, ip: IpAddr) -> usize {
        use std::hash::BuildHasher as _;
        let key = match ip.to_canonical() {
            IpAddr::V4(v4) => (0u8, {
                let mut b = [0u8; 6];
                b[..4].copy_from_slice(&v4.octets());
                b
            }),
            IpAddr::V6(v6) => {
                let o = v6.octets();
                (1u8, [o[0], o[1], o[2], o[3], o[4], o[5]])
            }
        };
        (self.disco_src_hasher.hash_one(key) as usize) % 1024
    }

    fn collect_protected_disco_keys(&self) -> std::collections::HashSet<DiscoPublicKey> {
        let mut p = std::collections::HashSet::new();
        {
            let paths = lock(&self.paths);
            for (&k, pp) in paths.iter() {
                p.insert(k);
                if let Some(inact) = pp.inactive_disco() {
                    p.insert(inact);
                }
            }
        }
        {
            let rp = lock(&self.relay_paths);
            for k in rp.active_server_disco_keys() {
                p.insert(k);
            }
            for k in rp.peers() {
                p.insert(k);
            }
        }
        p
    }

    /// Look up or populate an LRU-cached X25519 [`ts_disco_protocol::SalsaBox`] for `peer`
    /// (capped at `4096` entries, protecting active `paths`, `inactive_disco`, and `relay_paths`
    /// `server_disco` keys, and throttling uncached UDP DH misses) (`[M-10]`, `[H-13]`, `[M-07]`).
    pub(super) fn get_or_cache_disco_box(
        &self,
        peer: DiscoPublicKey,
        rate_limit_uncached_udp: bool,
    ) -> Option<Arc<ts_disco_protocol::SalsaBox>> {
        if !ts_keys::is_contributory_x25519_public(&peer.to_bytes())
            || peer == self.our_disco.public_key()
            || ts_keys::is_same_x25519_shared_secret_as_self(
                &self.our_disco.to_bytes(),
                &peer.to_bytes(),
            )
        {
            return None;
        }
        let stamp = self.disco_box_clock.fetch_add(1, Ordering::Relaxed);
        {
            let mut boxes = lock(&self.disco_boxes);
            if let Some((bx, ts)) = boxes.get_mut(&peer) {
                *ts = stamp;
                return Some(Arc::clone(bx));
            }
        }
        if rate_limit_uncached_udp {
            let now = Instant::now();
            let mut dh = lock(&self.udp_uncached_dh_bucket);
            if !Self::refill_and_take_mt(&mut dh, now, 128_000, 64) {
                return None;
            }
        }
        let computed = Arc::new(disco::precompute_box(&self.our_disco, &peer));
        let mut protected = if lock(&self.disco_boxes).len() >= Self::MAX_DISCO_AUX_ENTRIES {
            Some(self.collect_protected_disco_keys())
        } else {
            None
        };
        let mut boxes = lock(&self.disco_boxes);
        // Re-check after reacquiring `disco_boxes` so a concurrent insert crossing `4095 -> 4096`
        // never evicts without protecting active `paths` / `inactive_disco` / `relay_paths` (`[L-04]`).
        if boxes.len() >= Self::MAX_DISCO_AUX_ENTRIES
            && !boxes.contains_key(&peer)
            && protected.is_none()
        {
            drop(boxes);
            protected = Some(self.collect_protected_disco_keys());
            boxes = lock(&self.disco_boxes);
        }
        if boxes.len() >= Self::MAX_DISCO_AUX_ENTRIES && !boxes.contains_key(&peer) {
            let evict = protected
                .as_ref()
                .and_then(|prot| {
                    boxes
                        .iter()
                        .filter(|(k, _)| **k != peer && !prot.contains(*k))
                        .min_by_key(|(_, (_, ts))| *ts)
                        .map(|(&k, _)| k)
                })
                .or_else(|| {
                    boxes
                        .iter()
                        .filter(|(k, _)| **k != peer)
                        .min_by_key(|(_, (_, ts))| *ts)
                        .map(|(&k, _)| k)
                });
            if let Some(ev) = evict {
                boxes.remove(&ev);
            }
        }
        Some(Arc::clone(
            &boxes.entry(peer).or_insert((computed, stamp)).0,
        ))
    }

    pub(super) fn try_take_udp_pre_verifier_token(&self, from_ip: IpAddr) -> bool {
        let now = Instant::now();
        let slot = self.disco_src_slot(from_ip);
        let mut buckets = lock(&self.udp_pre_verifier_src_buckets);
        Self::refill_and_take_mt(&mut buckets[slot], now, 128_000, 64)
    }

    pub(super) fn clear_udp_state_for_only_tcp_443(&self) {
        lock(&self.reflexive).clear();
        *lock(&self.portmapped) = None;
        lock(&self.relay_alloc).clear();
        *lock(&self.cached_dynamic_relay_ips) = None;
        lock(&self.stun_in_flight).clear();
        lock(&self.relay_paths).clear();
        lock(&self.active_udp_legs).clear();
        lock(&self.connected).clear();
        lock(&self.ping_waiters).clear();
    }

    pub(super) fn has_seen_ping(&self, sender: DiscoPublicKey, tx_id: disco::TxId) -> bool {
        let now = Instant::now();
        lock(&self.recent_ping_txids)
            .get_mut(&sender)
            .is_some_and(|set| set.contains(&tx_id, now))
    }

    /// Record `(sender, tx_id)` in a two-generation 60s window; returns `true` if already seen
    /// or saturated within the active window (`[H-06]`).
    pub(super) fn is_replayed_ping(&self, sender: DiscoPublicKey, tx_id: disco::TxId) -> bool {
        const MAX_RECENT_PING_PEERS: usize = 1024;
        let now = Instant::now();
        let mut recent = lock(&self.recent_ping_txids);
        if !recent.contains_key(&sender)
            && recent.len() >= MAX_RECENT_PING_PEERS
            && let Some(oldest) = recent
                .iter()
                .min_by_key(|(_, set)| set.last_seen)
                .map(|(&k, _)| k)
        {
            recent.remove(&oldest);
        }
        recent
            .entry(sender)
            .or_insert_with(|| TimedReplaySet::new(now))
            .insert(tx_id, now)
    }

    /// Read-only check against the sender's two-generation 60s Disco box-nonce filter (`[H-06]`).
    pub(super) fn has_seen_disco_nonce(&self, sender: DiscoPublicKey, nonce: [u8; 24]) -> bool {
        let now = Instant::now();
        lock(&self.recent_disco_nonces)
            .get_mut(&sender)
            .is_some_and(|set| set.contains(&nonce, now))
    }

    /// Read-only check against the sender's DERP Disco box-nonce filter (`[M-03]`).
    pub(super) fn has_seen_derp_disco_nonce(
        &self,
        sender: DiscoPublicKey,
        nonce: [u8; 24],
    ) -> bool {
        let now = Instant::now();
        lock(&self.recent_derp_disco_nonces)
            .get_mut(&sender)
            .is_some_and(|set| set.contains(&nonce, now))
    }

    /// Commit `nonce` into the sender's isolated DERP Disco box-nonce filter (`[M-03]`).
    pub(super) fn record_derp_disco_nonce(&self, sender: DiscoPublicKey, nonce: [u8; 24]) -> bool {
        let now = Instant::now();
        let mut recent = lock(&self.recent_derp_disco_nonces);
        if !recent.contains_key(&sender)
            && recent.len() >= Self::MAX_DISCO_AUX_ENTRIES
            && let Some(oldest) = recent
                .iter()
                .min_by_key(|(_, set)| set.last_seen)
                .map(|(&k, _)| k)
        {
            recent.remove(&oldest);
        }
        recent
            .entry(sender)
            .or_insert_with(|| TimedReplaySet::new(now))
            .insert(nonce, now)
    }

    /// Commit `nonce` into the sender's two-generation 60s Disco box-nonce filter strictly after
    /// per-arm source/VNI/state validation passes; returns `true` on replay/saturation (`[H-06]`).
    pub(super) fn record_disco_nonce(&self, sender: DiscoPublicKey, nonce: [u8; 24]) -> bool {
        let now = Instant::now();
        let mut recent = lock(&self.recent_disco_nonces);
        if !recent.contains_key(&sender)
            && recent.len() >= Self::MAX_DISCO_AUX_ENTRIES
            && let Some(oldest) = recent
                .iter()
                .min_by_key(|(_, set)| set.last_seen)
                .map(|(&k, _)| k)
        {
            recent.remove(&oldest);
        }
        recent
            .entry(sender)
            .or_insert_with(|| TimedReplaySet::new(now))
            .insert(nonce, now)
    }

    pub(super) fn try_take_udp_pre_aead_disco_token(
        &self,
        from_ip: IpAddr,
        claimed_sender: DiscoPublicKey,
        known_ip_for_sender: bool,
    ) -> bool {
        const SRC_BURST_MT: u64 = 256_000;
        const SRC_REFILL_PER_SEC: u64 = 128;
        const KNOWN_BURST_MT: u64 = 1_024_000;
        const KNOWN_REFILL_PER_SEC: u64 = 512;
        const SENDER_BURST_MT: u64 = 2_048_000;
        const SENDER_REFILL_PER_SEC: u64 = 1_024;
        const PRE_AEAD_BURST_MT: u64 = 65_536_000;
        const PRE_AEAD_REFILL_PER_SEC: u64 = 32_768;
        let now = Instant::now();
        let slot = self.disco_src_slot(from_ip);
        if known_ip_for_sender {
            let mut known_buckets = lock(&self.udp_pre_aead_known_buckets);
            if !Self::refill_and_take_mt(
                &mut known_buckets[slot],
                now,
                KNOWN_BURST_MT,
                KNOWN_REFILL_PER_SEC,
            ) {
                return false;
            }
        } else {
            let mut src_buckets = lock(&self.udp_pre_aead_src_buckets);
            if !Self::refill_and_take_mt(
                &mut src_buckets[slot],
                now,
                SRC_BURST_MT,
                SRC_REFILL_PER_SEC,
            ) {
                return false;
            }
            drop(src_buckets);
            let sender_slot = {
                use std::hash::BuildHasher as _;
                (self.disco_src_hasher.hash_one(claimed_sender.to_bytes()) as usize) % 256
            };
            let mut sender_buckets = lock(&self.udp_pre_aead_sender_buckets);
            if !Self::refill_and_take_mt(
                &mut sender_buckets[sender_slot],
                now,
                SENDER_BURST_MT,
                SENDER_REFILL_PER_SEC,
            ) {
                return false;
            }
        }
        let mut bucket = lock(&self.udp_pre_aead_disco_bucket);
        Self::refill_and_take_mt(&mut bucket, now, PRE_AEAD_BURST_MT, PRE_AEAD_REFILL_PER_SEC)
    }

    fn refill_and_take_mt(
        entry: &mut (u64, Instant),
        now: Instant,
        burst_mt: u64,
        refill_per_sec: u64,
    ) -> bool {
        let (ref mut mt, ref mut last) = *entry;
        let raw_ms = now.saturating_duration_since(*last).as_millis();
        let elapsed_ms = raw_ms.min(60_000) as u64;
        if elapsed_ms > 0 {
            let added = elapsed_ms.saturating_mul(refill_per_sec);
            *mt = (*mt).saturating_add(added).min(burst_mt);
            if *mt >= burst_mt || raw_ms >= 60_000 {
                *last = now;
            } else {
                *last += Duration::from_millis(elapsed_ms);
            }
        }
        if *mt < 1_000 {
            return false;
        }
        *mt -= 1_000;
        true
    }

    /// Per-sender (`burst = 64`, `refill = 32/s`) + global (`burst = 2048`, `refill = 1024/s`)
    /// post-precheck UDP/Geneve disco token bucket (`[M-10]`, `[D-H01]`).
    ///
    /// Executed strictly AFTER `allowed_pre_dh` / `expects_disco_sender` so unauthenticated
    /// off-tailnet floods never debit any bucket, and per-sender isolation stops a noisy peer from
    /// starving other peers' direct or Geneve relay Disco frames.
    pub(super) fn try_take_udp_disco_token_for(&self, sender: DiscoPublicKey) -> bool {
        const SENDER_BURST_MT: u64 = 64_000;
        const SENDER_REFILL_PER_SEC: u64 = 32;
        const GLOBAL_BURST_MT: u64 = 2_048_000;
        const GLOBAL_REFILL_PER_SEC: u64 = 1024;
        let now = Instant::now();
        {
            let mut senders = lock(&self.udp_disco_sender_buckets);
            if senders.len() >= Self::MAX_DISCO_AUX_ENTRIES
                && !senders.contains_key(&sender)
                && let Some(evict) = senders
                    .iter()
                    .min_by_key(|(_, (_, ts))| *ts)
                    .map(|(&k, _)| k)
            {
                senders.remove(&evict);
            }
            let entry = senders.entry(sender).or_insert((SENDER_BURST_MT, now));
            if !Self::refill_and_take_mt(entry, now, SENDER_BURST_MT, SENDER_REFILL_PER_SEC) {
                return false;
            }
        }
        let mut global = lock(&self.udp_disco_bucket);
        Self::refill_and_take_mt(&mut global, now, GLOBAL_BURST_MT, GLOBAL_REFILL_PER_SEC)
    }

    /// Pre-DH check + cached-box decryption for naked UDP disco frames (`[M-10]`, `[D-H01]`, `[H-13]`, `[H-06]`).
    #[cfg(test)]
    pub(super) fn open_udp_disco_prechecked(
        &self,
        datagram: &mut [u8],
        from_ip: IpAddr,
    ) -> Option<Inbound> {
        self.open_udp_disco_prechecked_with_nonce(datagram, from_ip)
            .map(|(msg, _)| msg)
    }

    pub(super) fn open_udp_disco_prechecked_with_nonce(
        &self,
        datagram: &mut [u8],
        from_ip: IpAddr,
    ) -> Option<(Inbound, [u8; 24])> {
        if datagram.len() > Self::MAX_UDP_DISCO_FRAME_LEN || datagram.len() < 62 {
            return None;
        }
        let claimed_sender = disco::peek_sender_pub(datagram)?;
        if claimed_sender == self.our_disco.public_key()
            || !ts_keys::is_contributory_x25519_public(&claimed_sender.to_bytes())
        {
            return None;
        }
        let mut rx_nonce = [0u8; 24];
        rx_nonce.copy_from_slice(&datagram[38..62]);
        let (known_in_paths, known_ip) = {
            let paths = lock(&self.paths);
            let known_in_paths = paths.contains_key(&claimed_sender)
                || paths
                    .values()
                    .any(|pp| pp.inactive_disco() == Some(claimed_sender));
            let known_ip = paths
                .get(&claimed_sender)
                .is_some_and(|pp| pp.has_verified_or_netmap_ip(from_ip))
                || paths.values().any(|pp| {
                    pp.inactive_disco() == Some(claimed_sender)
                        && pp.has_verified_or_netmap_ip(from_ip)
                });
            (known_in_paths, known_ip)
        };
        let allowed_pre_dh = if known_in_paths {
            true
        } else {
            if !self.try_take_udp_pre_verifier_token(from_ip) {
                return None;
            }
            self.disco_key_is_known_member(&claimed_sender)
        };
        if !allowed_pre_dh {
            crate::metrics::metrics().disco_ping_recv_rejected.inc();
            return None;
        }
        if !self.try_take_udp_pre_aead_disco_token(from_ip, claimed_sender, known_ip) {
            return None;
        }
        // Verify XSalsa20-Poly1305 AEAD authenticity via the cached `SalsaBox` strictly BEFORE
        // debiting per-sender or global token buckets (`[H-02]`, `[H-13]`).
        let bx = self.get_or_cache_disco_box(claimed_sender, true)?;
        let msg = match disco::open_with_box(&bx, datagram) {
            Ok(msg) => msg,
            Err(e) => {
                tracing::trace!(error = %e, "ignoring undecodable disco datagram");
                return None;
            }
        };
        if self.has_seen_disco_nonce(claimed_sender, rx_nonce) {
            return None;
        }
        Some((msg, rx_nonce))
    }

    /// Open a DERP-relayed disco frame, reusing a cached `SalsaBox` if one already exists for
    /// `claimed_sender` without invoking `binding_verifier` ahead of capability checks (`[M-10]`),
    /// rate-limiting uncached X25519 DH misses per DERP source node (`[D-L02]`), and checking the
    /// two-generation nonce filter read-only (`[H-06]`).
    pub(super) fn open_derp_disco_cached(
        &self,
        frame: &mut [u8],
        derp_src: &NodePublicKey,
    ) -> Result<(Inbound, [u8; 24]), crate::error::DiscoError> {
        const DERP_UNCACHED_DH_BURST_MT: u64 = 32_000;
        const DERP_UNCACHED_DH_REFILL_PER_SEC: u64 = 8;
        if frame.len() > Self::MAX_DISCO_FRAME_LEN || frame.len() < 62 {
            return Err(crate::error::DiscoError::Malformed);
        }
        let Some(claimed_sender) = disco::peek_sender_pub(frame) else {
            return Err(crate::error::DiscoError::Malformed);
        };
        if claimed_sender == self.our_disco.public_key()
            || !ts_keys::is_contributory_x25519_public(&claimed_sender.to_bytes())
        {
            return Err(crate::error::DiscoError::Malformed);
        }
        let mut rx_nonce = [0u8; 24];
        rx_nonce.copy_from_slice(&frame[38..62]);
        let existing = {
            let mut boxes = lock(&self.disco_boxes);
            boxes.get_mut(&claimed_sender).map(|(bx, ts)| {
                *ts = self.disco_box_clock.fetch_add(1, Ordering::Relaxed);
                Arc::clone(bx)
            })
        };
        let msg = if let Some(bx) = existing {
            disco::open_with_box(&bx, frame)?
        } else if lock(&self.paths).contains_key(&claimed_sender) {
            let Some(bx) = self.get_or_cache_disco_box(claimed_sender, false) else {
                return Err(crate::error::DiscoError::Malformed);
            };
            disco::open_with_box(&bx, frame)?
        } else {
            let now = Instant::now();
            let allowed = {
                let mut buckets = lock(&self.derp_uncached_dh_buckets);
                if buckets.len() >= Self::MAX_DISCO_AUX_ENTRIES
                    && !buckets.contains_key(derp_src)
                    && let Some(evict) = buckets
                        .iter()
                        .min_by_key(|(_, (_, ts))| *ts)
                        .map(|(&k, _)| k)
                {
                    buckets.remove(&evict);
                }
                let entry = buckets
                    .entry(*derp_src)
                    .or_insert((DERP_UNCACHED_DH_BURST_MT, now));
                Self::refill_and_take_mt(
                    entry,
                    now,
                    DERP_UNCACHED_DH_BURST_MT,
                    DERP_UNCACHED_DH_REFILL_PER_SEC,
                )
            };
            if !allowed {
                return Err(crate::error::DiscoError::Malformed);
            }
            disco::open(&self.our_disco, frame)?
        };
        Ok((msg, rx_nonce))
    }

    /// Whether an inbound peer-relay message sourced from `from` may be **replied to**.
    ///
    /// Upstream takes the source of a peer-relay datagram as given:
    /// [`relayManager.handleRxDiscoMsg`] hands `src.ap` straight to the run loop, which keys
    /// handshake work by `(server disco, VNI)` and tests the address against no class at all. This
    /// fork does the same — with one exception, which is this function.
    ///
    /// A `BindUdpRelayEndpointChallenge` is answered and then pinged at its own source address, and
    /// a relayed `Ping` is ponged at its own source address. On those two branches the source field
    /// of an inbound datagram *is* a host-sourced send target, chosen by whoever wrote it, and a UDP
    /// source address is forgeable. Without this gate the sanitizer
    /// [`relay_addr_allowed`](Self::relay_addr_allowed) applies to the addresses a `CallMeMaybeVia`
    /// advertises is bypassed outright: put a challenge on this node's socket with the source set to
    /// loopback, to `169.254.169.254`, or to a LAN host, and the node emits a bind answer and a disco
    /// ping at it. That is the scanner the anti-leak rules exist to prevent, so the same class filter
    /// runs here.
    ///
    /// It is scoped to those two branches and no further. A relayed `Pong` replies to nothing: it
    /// only records the source in the `(addr, VNI) → peer` map that attributes *inbound* relayed
    /// WireGuard, and only after `note_pong` matched a transaction id from a ping this node itself
    /// sent to an already-sanitized address. Nothing this node emits is aimed at a pong's source —
    /// [`relay_path`](Self::relay_path) returns the confirmed address the ping went *to* — so
    /// filtering a pong by *address class* would cost upstream parity and buy nothing. A relay
    /// server that answers a refresh ping from an address in a refused class therefore still
    /// confirms the path, exactly as it does against a Go client.
    ///
    /// That is the class filter, and it is a separate question from *which handshake* an inbound
    /// relay message belongs to. While a bind handshake is still outstanding, both the pong branch
    /// and the ping-back half of the ping branch are keyed on the address whose challenge this node
    /// answered, which is upstream's own rule rather than this fork's — see
    /// [`RelayBinding`] and [`handle_relay_pong`](Self::handle_relay_pong).
    ///
    /// The interop cost of what is kept is nil in practice: the handshake only exists because a bind
    /// message already went to a routable address that passed `relay_addr_allowed`, so a real relay
    /// server answers from a routable address too. This does not require it to be one the server
    /// advertised — a relay may answer from another port, or another address of the same host.
    ///
    /// [`relayManager.handleRxDiscoMsg`]: https://github.com/tailscale/tailscale/blob/49e148c4a30b4f8098f69468fd27a7021d85ea02/wgengine/magicsock/relaymanager.go
    pub(super) fn relay_reply_target_allowed(&self, from: &SocketAddr) -> bool {
        if self.relay_addr_allowed(from) {
            return true;
        }
        tracing::debug!(%from, "dropping peer-relay disco that would reply to a forbidden source");
        false
    }

    /// Per-peer token-bucket gate (`burst = 6`, `refill = 1/sec`, `<= 512` buckets) protecting the
    /// host socket against DERP `CallMeMaybe` (`kind = 0`) and `CallMeMaybeVia` (`kind = 1`)
    /// amplification floods from a compromised peer while admitting instant multi-endpoint bursts.
    pub(super) fn allow_derp_peer_signal(&self, peer: DiscoPublicKey, kind: u8) -> bool {
        const BURST_MT: u32 = 6_000;
        const REFILL_PER_SEC_MT: u64 = 1_000;
        const MAX_BUCKETS: usize = 512;

        let now = Instant::now();
        let mut map = lock(&self.derp_signal_buckets);
        if !map.contains_key(&(peer, kind))
            && map.len() >= MAX_BUCKETS
            && let Some(oldest_key) = map.iter().min_by_key(|(_, (_, ts))| *ts).map(|(k, _)| *k)
        {
            map.remove(&oldest_key);
        }
        let (mt, last) = map.entry((peer, kind)).or_insert((BURST_MT, now));
        let elapsed_ms = now.saturating_duration_since(*last).as_millis() as u64;
        if elapsed_ms > 0 {
            let added = (elapsed_ms.saturating_mul(REFILL_PER_SEC_MT) / 1_000)
                .min(u64::from(BURST_MT)) as u32;
            if added > 0 || elapsed_ms >= 60_000 {
                *mt = mt.saturating_add(added).min(BURST_MT);
                *last = now;
            }
        }
        if *mt >= 1_000 {
            *mt -= 1_000;
            true
        } else {
            false
        }
    }

    /// The next bind-handshake generation: monotonic and never zero, as upstream requires
    /// ("clients must set a new, nonzero value at the start of every handshake").
    pub(super) fn next_handshake_generation(&self) -> u32 {
        loop {
            let g = self
                .handshake_generation
                .fetch_add(1, Ordering::Relaxed)
                .wrapping_add(1);
            if g != 0 {
                return g;
            }
        }
    }

    /// Whether a `CallMeMaybe`/`CallMeMaybeVia` sealed by `sender` and delivered on
    /// `derp_node_src`'s DERP connection may be acted on.
    ///
    /// Neither message carries a node key of its own, so upstream takes the sender's identity from
    /// the *transport*: `derpNodeSrc` names the node whose DERP connection delivered the frame, and
    /// Go then requires the sealing disco key to be one of that node's known disco keys
    /// (`endpointForNodeKey` followed by `endpoint.checkAndUpdateDiscoKey`). That conjunction is
    /// exactly what the binding verifier answers when it is handed a node key, so this is the same
    /// call the Ping path makes — the claimed node key just comes from the relay rather than from
    /// the frame.
    ///
    /// Go's zero `derpNodeSrc` — no nameable sender — cannot reach here: [`DerpSource`] has no way
    /// to spell it, and `ts_runtime::multiderp` skips the magicsock for such a batch. With no
    /// verifier installed we fail closed (`false`) — see the
    /// [`binding_verifier`](Self::binding_verifier) field doc — and emit the one-shot no-verifier
    /// warning so a misconfiguration is observable.
    pub(super) fn call_me_maybe_sender_allowed(
        &self,
        sender: &DiscoPublicKey,
        node: &NodePublicKey,
    ) -> bool {
        match self.binding_verifier.as_ref() {
            Some(verify) => {
                let bound = verify(sender, Some(node));
                if !bound {
                    tracing::debug!(
                        %sender,
                        %node,
                        "[unexpected] call-me-maybe from peer via DERP whose netmap discokey != \
                         disco source"
                    );
                }
                bound
            }
            None => {
                self.warn_no_verifier_once();
                false
            }
        }
    }

    /// Whether the node whose DERP connection delivered a `CallMeMaybeVia` is known to be
    /// peer-relay capable — Go's `endpoint.relayCapable`, i.e.
    /// `capVerIsRelayCapable(n.Cap())` over the peer's netmap
    /// [`Node.Cap`][ts_capability::CapabilityVersion].
    ///
    /// Upstream refuses the message outright from a peer below the floor ("is not known to be relay
    /// capable"), because a peer that does not implement peer relay cannot have legitimately
    /// allocated the endpoint it is naming — so the endpoint is somebody else's, and handshaking
    /// against it puts host-sourced packets on the wire for an allocation this node was never part
    /// of.
    ///
    /// Fails closed: an unknown node key, or no
    /// [`peer_cap_version`](Self::peer_cap_version) lookup installed, is not relay capable. The
    /// lookup is the only way a peer's capability version reaches this crate — `MagicSock` holds no
    /// netmap — so its absence is a misconfiguration and is warned about once per socket.
    pub(super) fn derp_sender_is_relay_capable(&self, node: &NodePublicKey) -> bool {
        let Some(lookup) = self.peer_cap_version.as_ref() else {
            self.warn_no_cap_lookup_once();
            return false;
        };
        let capable = lookup(node).is_some_and(CapabilityVersion::is_relay_capable);
        if !capable {
            tracing::debug!(
                %node,
                "ignoring call-me-maybe-via: sender is not known to be relay capable"
            );
        }
        capable
    }

    /// Whether `sender`'s disco key is a current netmap member.
    ///
    /// A disco frame carrying no node key and no DERP sender to bind it to (a Pong) cannot be
    /// checked for the exact disco<->node-key binding, so the verifier is queried with `None`: it
    /// returns `true` only if the sender's disco key is a current netmap member. With no verifier
    /// installed we fail closed (`false`) — see the [`binding_verifier`](Self::binding_verifier)
    /// field doc. Emits the one-shot no-verifier warning so a misconfiguration is observable.
    ///
    /// Backs the Pong reflexive-harvest gate in [`handle_disco`](Self::handle_disco): a non-member
    /// must not be able to make us learn (and then advertise) a reflexive `src`.
    pub(super) fn disco_key_is_known_member(&self, sender: &DiscoPublicKey) -> bool {
        match self.member_verifier.as_ref() {
            Some(verify) => verify(sender),
            None => self.disco_sender_is_member(sender),
        }
    }

    pub(super) fn disco_sender_is_member(&self, sender: &DiscoPublicKey) -> bool {
        match self.binding_verifier.as_ref() {
            Some(verify) => verify(sender, None),
            None => {
                self.warn_no_verifier_once();
                false
            }
        }
    }

    /// Emit the "every advertised relay address was refused" warning at most once per socket.
    ///
    /// This is the field-facing half of the divergence documented on
    /// [`relay_addr_allowed`](Self::relay_addr_allowed). Without it the refusal is invisible at the
    /// default log level: the per-address drops are `debug!`, and the endpoint-level drop shares
    /// one counter with four unrelated `CallMeMaybeVia` rejections, so an operator whose
    /// self-hosted relay server sits on an RFC 1918 address sees only that peers keep using DERP
    /// and has nothing to search for. The message names the cause and the fix, and lists the
    /// addresses that were turned away (at most [`MAX_RELAY_ADDR_PORTS`][crate::relay::MAX_RELAY_ADDR_PORTS]
    /// of them) so the operator can recognise their own server.
    ///
    /// Warn-level is safe here despite the trigger being a peer-supplied message: the one-shot flag
    /// bounds it to a single line for the socket's lifetime, and the counters carry the rest. Same
    /// shape, and the same reason, as [`warn_no_verifier_once`](Self::warn_no_verifier_once).
    pub(super) fn warn_relay_addrs_all_refused_once(
        &self,
        peer: &DiscoPublicKey,
        refused: &[SocketAddr],
    ) {
        if !self
            .warned_relay_addrs_all_refused
            .swap(true, Ordering::Relaxed)
        {
            tracing::warn!(
                %peer,
                ?refused,
                "no peer-relay path: every relay address advertised for this peer was refused by \
                 the relay-address filter, so the peer stays on DERP. A relay server is only \
                 handshaked with on a routable address — loopback, RFC 1918, link-local and \
                 multicast are refused, as is every IPv6 address unless IPv6 is enabled. Give the \
                 relay server a routable address. Logged once per socket; see the \
                 magicsock_peer_relay_addr_refused and \
                 magicsock_peer_relay_endpoint_all_addrs_refused counters for the rest."
            );
        }
    }

    /// Log a disco pong that failed to send (e.g. `EHOSTUNREACH` to an on-link host the OS will
    /// not let us reach): a warning at most once per [`PONG_SEND_FAILURE_LOG_WINDOW`], carrying
    /// how many were suppressed since the last one, and debug otherwise.
    pub(super) fn note_pong_send_failure(
        &self,
        sender: &DiscoPublicKey,
        to: SocketAddr,
        error: &Error,
    ) {
        let admitted =
            lock(&self.pong_send_failures).admit(Instant::now(), PONG_SEND_FAILURE_LOG_WINDOW);
        match admitted {
            Some(suppressed) => tracing::warn!(
                %sender,
                %to,
                %error,
                suppressed,
                "magicsock: disco pong failed to send; still receiving"
            ),
            None => tracing::debug!(%sender, %to, %error, "magicsock: disco pong failed to send"),
        }
    }

    /// Emit the "no binding verifier installed" warning at most once.
    pub(super) fn warn_no_verifier_once(&self) {
        if !self.warned_no_verifier.swap(true, Ordering::Relaxed) {
            tracing::warn!(
                "disco frames dropped: no binding verifier installed; the route layer must call \
                 with_binding_verifier or the socket fails closed (DERP-only)"
            );
        }
    }

    /// Emit the "no peer capability lookup installed" warning at most once.
    pub(super) fn warn_no_cap_lookup_once(&self) {
        if !self.warned_no_cap_lookup.swap(true, Ordering::Relaxed) {
            tracing::warn!(
                "call-me-maybe-via dropped: no peer capability-version lookup installed; the route \
                 layer must call with_peer_cap_version or no peer-relay path is ever accepted"
            );
        }
    }

    /// Record that `source` observed this socket's traffic arriving from `addr`, a reflexive
    /// endpoint we may advertise, bounded by
    /// [`MAX_REFLEXIVE_ADDRS`](crate::reflexive::MAX_REFLEXIVE_ADDRS) and aged per [`ReflexiveSet`].
    ///
    /// This is the single insertion point shared by the disco pong-harvest path (the peer echoes
    /// the `src` it saw our ping arrive from) and the active-STUN path
    /// ([`MagicSock::handle_stun_response`]). Locked disjointly from every other map.
    ///
    /// A pong's `src` is recorded only when it is an address a remote peer would accept as a
    /// candidate ([`is_pingable_candidate`](Self::is_pingable_candidate)) and not in the shared
    /// `100.64.0.0/10` space. A pong that hairpinned through our own router (the peer is on our
    /// LAN, or reached us at our public address from behind the same NAT) reports a LAN-side
    /// address such as `192.168.1.1:1024`; advertising it to every peer is wrong, and it is no
    /// evidence of how the NAT maps traffic to the internet. Go advertises no pong `src` at all
    /// (see [`crate::reflexive`]).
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
        drop(refl);
        if inserted {
            crate::metrics::metrics().reflexive_learned.inc();
        }
    }

    /// Send a STUN Binding Request to `server` from the one bound underlay socket, recording its
    /// transaction id so the matching response (demuxed on the same socket) can be attributed.
    ///
    /// Leak-safe by construction: the request is emitted from the single bound socket — never a
    /// second socket and never IPv6 — so the reflexive address the response reports is the mapping
    /// of the only egress path. A non-IPv4 `server` is refused (debug log + `Ok` no-op), mirroring
    /// the IPv4-only check in `MagicSock::is_pingable_candidate`; the underlay is IPv4-only in
    /// this deployment, so an IPv6 STUN server can only be noise or a leak attempt.
    ///
    /// STUN stays IPv4-only even when the IPv6 candidate gate is enabled: IPv6 reflexive discovery
    /// is out of scope. Globally-routable IPv6 GUA candidates need no STUN — they arrive from
    /// local-address enumeration and peer `CallMeMaybe` advertisements, not from a STUN exchange.
    ///
    /// Before recording the transaction we prune transactions older than `STUN_TX_TTL`; if the
    /// in-flight set is still at `MAX_STUN_IN_FLIGHT` we drop this request fail-safe (return
    /// `Ok`) rather than evict a live transaction. A caller with a *list* of servers to sweep
    /// should size its round with [`MagicSock::stun_in_flight_remaining`] first — the drop here is
    /// silent, so a blind fan-out longer than the cap probes only its head.
    ///
    /// This is the fork's netcheck-shaped UDP send, so it carries Go `sendUDPNetcheck`'s refusal
    /// rather than `sendUDPStd`'s: with control's `only-tcp-443` attribute set it returns
    /// [`Error::OnlyTcp443`] — an **explicit** error, so the sweep records the probe as *skipped*
    /// rather than as one it attempted and lost. Nothing is mutated on that path: no transaction id
    /// is minted and none is entered in the in-flight set, so the refusal cannot consume a slot of
    /// the budget [`stun_in_flight_remaining`](Self::stun_in_flight_remaining) hands out, and a
    /// later netmap that withdraws the attribute resumes STUN with a clean in-flight set.
    pub async fn send_stun_request(&self, server: SocketAddr) -> Result<(), Error> {
        if self.only_tcp_443() {
            return Err(Error::OnlyTcp443);
        }

        if server.is_ipv6() && (!self.enable_ipv6 || !self.sends_ipv6()) {
            // IPv6 underlay is disabled (or the socket fell back to v4-only); skip IPv6 STUN.
            tracing::debug!(%server, "refusing STUN request to IPv6 server");
            return Ok(());
        }

        // Random 12-byte transaction id, matching disco's `random_tx_id` pattern.
        let mut tx_id: crate::stun::StunTxId = [0u8; 12];
        rand::rng().fill_bytes(&mut tx_id);

        {
            let now = Instant::now();
            let mut in_flight = lock(&self.stun_in_flight);
            if self.only_tcp_443() {
                return Err(Error::OnlyTcp443);
            }
            // Drop transactions whose responses can no longer be trusted. Note the count cap below
            // — not this TTL — is the hard memory bound: we only insert on our own sends, so a
            // bursty caller can fill the map within one TTL window and the cap is what stops it.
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
    ///
    /// Exists so a caller sweeping a *list* of STUN servers can size the round to what the socket
    /// will actually accept. `send_stun_request` drops silently once the set is full, so a sweep
    /// that fans out blindly over a server list longer than the cap emits nothing for every entry
    /// past the cap — and, because the list order is stable, starves the same tail every round. The
    /// budget lets the caller stop at the cap and resume there next round instead.
    ///
    /// Prunes expired transactions first (same `STUN_TX_TTL` sweep `send_stun_request` does), so the
    /// answer counts only transactions whose responses we would still trust. It is a *lower bound*
    /// for a caller that keeps its own rounds serialized: with one round in flight nothing else
    /// inserts, so between this call and the sends the budget can only grow (a response arriving
    /// frees a slot), and sizing a round by it never trips the fail-safe drop. Two rounds running
    /// concurrently break that premise — they read the same budget and then both spend it, so the
    /// later sends hit the silent drop. A caller with more than one sweep path must serialize them
    /// across the query *and* the sends it sizes.
    pub fn stun_in_flight_remaining(&self) -> usize {
        let now = Instant::now();
        let mut in_flight = lock(&self.stun_in_flight);
        in_flight.retain(|_, sent| now.duration_since(*sent) < STUN_TX_TTL);
        MAX_STUN_IN_FLIGHT.saturating_sub(in_flight.len())
    }

    /// Demux a datagram that [`crate::stun::looks_like_stun_success`] flagged as a STUN Binding
    /// Success Response.
    ///
    /// Returns `true` if the datagram was a response to a request we actually sent (so the caller
    /// must not forward it onward), and `false` if its transaction id is unknown — a stale or
    /// spoofed response — in which case it falls through to the normal demux (and is dropped there
    /// as undecodable). Fail-closed: an unknown transaction id inserts **nothing** into the
    /// reflexive set; only a known transaction whose response parses into a valid IPv4 reflexive
    /// address is recorded via [`MagicSock::note_reflexive`].
    ///
    /// `_src` (the datagram's source address) is intentionally not matched against the request
    /// target: the 96-bit transaction id is the authoritative anti-spoof check, and a STUN reply
    /// can legitimately arrive from a different source under some NAT/hairpin configurations, so
    /// pinning to the server address would reject valid responses without adding real security.
    pub(super) fn handle_stun_response(&self, src: SocketAddr, buf: &[u8]) -> bool {
        // The transaction id occupies bytes[8..20] of every STUN message.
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

        // Remove the transaction: a response is single-use, must arrive within `STUN_TX_TTL`
        // (`[L-07]`), and an unknown/expired txid means we never sent (or already timed out) this
        // request — let it fall through, learning nothing.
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

        // A response matched to a transaction we sent (the txid was in flight). Count it as a
        // processed STUN binding response regardless of whether its mapped address is usable —
        // `stun_recv` measures matched responses we consumed, mirroring the `true` return.
        crate::metrics::metrics().stun_recv.inc();
        match crate::stun::parse_binding_response(buf, tx_id) {
            Some(addr) if addr.is_ipv6() && !self.enable_ipv6 => {
                // Consume the matched txid response, but withhold IPv6 reflexive addresses when
                // overlay/underlay IPv6 is disabled.
                true
            }
            Some(_) if self.only_tcp_443() => true,
            Some(addr) => {
                self.note_reflexive(addr, ReflexiveSource::Stun);
                true
            }
            None => true,
        }
    }

    #[cfg(test)]
    pub(super) async fn handle_disco(
        &self,
        msg: Inbound,
        from: SocketAddr,
        local_ip: Option<IpAddr>,
    ) -> Result<(), Error> {
        self.handle_disco_with_nonce(msg, from, local_ip, None)
            .await
    }

    pub(super) async fn handle_disco_with_nonce(
        &self,
        msg: Inbound,
        from: SocketAddr,
        local_ip: Option<IpAddr>,
        rx_nonce: Option<[u8; 24]>,
    ) -> Result<(), Error> {
        match msg {
            Inbound::Ping {
                sender,
                tx_id,
                claimed_node_key,
            } => {
                // The ping carries a `claimed_node_key` to be cross-checked against the control
                // netmap (does this disco key really belong to this node key?). We fail closed: if
                // the claimed node key is not the one control advertised for the sender's disco key
                // — or the disco key is unknown to the netmap, or no verifier is installed at all —
                // we drop the ping without ponging and without learning the source as a candidate
                // path. A peer not bound in our netmap must not be able to open a direct path.
                let m = crate::metrics::metrics();
                // A pre-1.16 peer can send a node-key-less Ping (`claimed_node_key == None`). Drop it
                // fail-closed: with no claimed node key there is nothing to bind to the sender's disco
                // key, so it cannot satisfy the exact disco<->node-key check below. Real (>=1.16) peers
                // — the only ones the fork dials — always embed the key, so this never drops a
                // legitimate ping; it keeps the fork at least as strict as Go (which would pong on
                // disco membership alone). See the `claimed_node_key` doc on `disco::Inbound::Ping`.
                let Some(claimed_node_key) = claimed_node_key else {
                    tracing::debug!(
                        %from,
                        "dropping disco ping: no claimed node key (pre-1.16 peer); nothing to bind"
                    );
                    m.disco_ping_recv_rejected.inc();
                    return Ok(());
                };
                match self.binding_verifier.as_ref() {
                    Some(verify) => {
                        if !verify(&sender, Some(&claimed_node_key)) {
                            tracing::debug!(
                                %from,
                                "dropping disco ping: claimed node key not bound to sender disco key in netmap"
                            );
                            m.disco_ping_recv_rejected.inc();
                            return Ok(());
                        }
                    }
                    None => {
                        // Fail closed: with no verifier we cannot confirm the disco<->node-key
                        // binding, so we drop the ping rather than answer a potentially spoofed
                        // peer. Warn once so a deployment that forgot `with_binding_verifier` sees
                        // why direct paths never open (it stays DERP-only, which is leak-safe).
                        self.warn_no_verifier_once();
                        m.disco_ping_recv_rejected.inc();
                        return Ok(());
                    }
                }

                if !self.pong_reply_target_allowed(&from) {
                    tracing::debug!(%from, "dropping disco ping with disallowed reply target");
                    m.disco_ping_recv_rejected.inc();
                    return Ok(());
                }
                if self.has_seen_ping(sender, tx_id) {
                    tracing::trace!(%sender, %from, ?tx_id, "dropping replayed disco ping");
                    m.disco_ping_recv_rejected.inc();
                    return Ok(());
                }
                if !self.try_take_udp_disco_token_for(sender) {
                    return Ok(());
                }
                if self.is_replayed_ping(sender, tx_id) {
                    tracing::trace!(%sender, %from, ?tx_id, "dropping replayed disco ping");
                    m.disco_ping_recv_rejected.inc();
                    return Ok(());
                }
                if let Some(n) = rx_nonce
                    && self.record_disco_nonce(sender, n)
                {
                    return Ok(());
                }

                let local_ip = self.sanitize_local_ip(local_ip);
                // The ping passed the binding, target, and replay checks; account for it, then
                // skip candidate learning, probing, and pong emission under only-tcp-443 (matching
                // `Inbound::Pong` below).
                m.disco_ping_recv.inc();
                if self.only_tcp_443() {
                    return Ok(());
                }
                // Learn this source as a candidate path for the sender and answer the ping.
                self.add_peer_endpoints(sender, [from]);
                let canon_from = canonical_socket_addr(from);
                let contested = matches!(
                    lock(&self.addr_to_disco).get(&canon_from).copied(),
                    Some(other) if other != sender
                );
                if let Some(ip) = local_ip {
                    let mut paths = lock(&self.paths);
                    if let Some(pp) = paths.get_mut(&sender) {
                        // Do not let an unbest/cross-interface Ping clobber a trusted best path's
                        // validated `local_ip` (prevents sticky RFC1918 LAN IP poisoning on WAN).
                        let protect_best = pp.best_addr(Instant::now()) == Some(canon_from)
                            && pp
                                .candidate_local_ip(canon_from)
                                .is_some_and(|cur| cur != ip.to_canonical());
                        if !protect_best {
                            pp.set_candidate_local_ip(canon_from, Some(ip));
                        }
                    }
                }
                if contested && self.allow_derp_peer_signal(sender, 5) {
                    let probe_tx: disco::TxId = rand::random();
                    let probe_now = Instant::now();
                    let armed = {
                        let mut paths = lock(&self.paths);
                        if let Some(pp) = paths.get_mut(&sender)
                            && pp.has_candidate(canon_from)
                        {
                            pp.note_ping_sent_tracked(probe_tx, canon_from, probe_now, false);
                            true
                        } else {
                            false
                        }
                    };
                    if armed
                        && let Ok(probe_wire) =
                            disco::seal_ping(&self.our_disco, self.node_key(), &sender, probe_tx)
                    {
                        drop(
                            self.send_udp_for_peer(&sender, &probe_wire, canon_from, local_ip)
                                .await,
                        );
                    }
                }
                let pong = match self.get_or_cache_disco_box(sender, false) {
                    Some(bx) => {
                        disco::seal_pong_with_box(self.our_disco.public_key(), &bx, tx_id, from)?
                    }
                    None => disco::seal_pong(&self.our_disco, &sender, tx_id, from)?,
                };
                // A pong is UDP like any other disco frame, so the TCP-443-only gate refuses it —
                // silently, and without moving `disco_pong_sent`. The peer that pinged us falls
                // back to DERP for us exactly as it would for a node it cannot reach directly.
                // A failed send is the reply's failure, not the receive's: it is logged and the receive
                // goes on. Go isolates it by sending the pong on its own goroutine (`handlePingLocked`,
                // `wgengine/magicsock/magicsock.go:2640`) and only logging `sendDiscoMessage`'s error
                // (`magicsock.go:2076-2078`). Here the send still runs inline, so only the error is
                // detached from the receive, not the send's latency.
                match self.send_udp_for_peer(&sender, &pong, from, local_ip).await {
                    Ok(true) => {
                        tracing::trace!(%sender, %from, ?local_ip, ?tx_id, "magicsock: disco pong sent");
                        m.disco_pong_sent.inc();
                    }
                    Ok(false) => {}
                    Err(e) => self.note_pong_send_failure(&sender, from, &e),
                }
            }
            Inbound::Pong { sender, tx_id, src } => {
                // Count every inbound pong, solicited or not, before classifying it.
                crate::metrics::metrics().disco_pong_recv.inc();
                if self.only_tcp_443() {
                    return Ok(());
                }
                let is_solicited = {
                    let paths = lock(&self.paths);
                    paths
                        .get(&sender)
                        .is_some_and(|pp| pp.in_flight_target(&tx_id).is_some())
                        || paths.values().any(|pp| {
                            pp.inactive_disco() == Some(sender)
                                && pp.in_flight_target(&tx_id).is_some()
                        })
                };
                if !is_solicited {
                    return Ok(());
                }
                if !self.try_take_udp_disco_token_for(sender) {
                    return Ok(());
                }
                if let Some(n) = rx_nonce
                    && self.record_disco_nonce(sender, n)
                {
                    return Ok(());
                }
                let local_ip = self.sanitize_local_ip(local_ip);
                let (latency, newly_confirmed, confirmed_target) = {
                    let now = Instant::now();
                    let mut paths = lock(&self.paths);
                    let direct_hit = if let Some(pp) = paths.get_mut(&sender) {
                        let target = pp.in_flight_target(&tx_id);
                        let had_best = pp.best_addr(now).is_some();
                        pp.note_pong_from_with_local_ip(tx_id, from, local_ip, now, sender)
                            .map(|rtt| (rtt, !had_best, target.map(|t| (sender, t))))
                    } else {
                        None
                    };
                    match direct_hit {
                        Some((rtt, newly, tgt)) => (Some(rtt), newly, tgt),
                        // Also check entries carrying `sender` in their inactive slot: before a
                        // promoted key moves `PeerPaths`, outbound probes to `inactive_disco`
                        // live on the active key's `PeerPaths`.
                        None => paths
                            .iter_mut()
                            .find_map(|(&active, pp)| {
                                if pp.inactive_disco() != Some(sender) {
                                    return None;
                                }
                                let target = pp.in_flight_target(&tx_id);
                                let had_best = pp.best_addr(now).is_some();
                                pp.note_pong_from_with_local_ip(tx_id, from, local_ip, now, sender)
                                    .map(|rtt| (Some(rtt), !had_best, target.map(|t| (active, t))))
                            })
                            .unwrap_or((None, false, None)),
                    }
                };
                let solicited = latency.is_some();
                tracing::trace!(%sender, %from, ?tx_id, ?latency, solicited,
                    "magicsock: disco pong received");
                // Wake any on-demand `ping_now` waiter for this tx_id with the answering endpoint
                // and fresh RTT. Gated on `solicited` (a genuine match) and locked disjointly from
                // `paths` above.
                if let Some(rtt) = latency
                    && let Some((addr, waiter)) = lock(&self.ping_waiters).remove(&tx_id)
                {
                    let _ = waiter.send((addr, rtt));
                }
                // The peer echoed the address it saw our ping arrive from: that is our reflexive
                // (STUN-equivalent) endpoint on this path. Harvesting it advertises it to control
                // and offers it in every `CallMeMaybe`, so an attacker who knows our disco pubkey
                // could otherwise seal a pong with an arbitrary `src` and pollute the reflexive
                // set (now also amplified into a `Stun4LocalPort` guess). Gate the harvest on BOTH:
                //   1. netmap membership — the pong's sender disco key must be a current netmap
                //      member (a Pong carries no node key, so the verifier is queried with `None`,
                //      exactly like CallMeMaybe). A non-member's `src` is never learned.
                //   2. solicited — the pong matched an outstanding ping we actually sent for this
                //      `tx_id` (`note_pong` returned `Some(_)`). An unsolicited pong (unknown/replayed
                //      tx_id) learns nothing even from a member. (Source is not part of this gate:
                //      `src` is the peer-claimed reflexive field and is independent of the pong's UDP
                //      source, so a `from == to` check never protected it — the member gate does.)
                // A real peer's solicited pong from a netmap member still harvests its reflexive
                // `src` — this is how the fork learns its public address when STUN cannot — but
                // `note_reflexive` keeps only a global address, recorded as a peer observation
                // that ages out. Locked disjointly from `paths` above (never nested).
                if solicited {
                    // A solicited pong matched an outstanding ping we sent — this confirms a direct
                    // path and feeds the direct-vs-DERP ratio.
                    crate::metrics::metrics().disco_pong_recv_solicited.inc();
                    // Reclaim `addr_to_disco` on the confirmed candidate address if an unconfirmed
                    // peer squatted it via `MapRequest.Endpoints` (`[H-02]`).
                    {
                        let _owners = lock(&self.endpoint_owners);
                        let now = Instant::now();
                        let reclaim = {
                            let paths = lock(&self.paths);
                            let owner_and_best = paths
                                .get(&sender)
                                .and_then(|pp| {
                                    pp.best_addr(now)
                                        .filter(|&b| pp.has_verified_or_netmap_candidate(b))
                                        .map(|b| (sender, b))
                                })
                                .or_else(|| {
                                    paths.iter().find_map(|(&active, pp)| {
                                        (pp.inactive_disco() == Some(sender))
                                            .then(|| {
                                                pp.best_addr(now)
                                                    .filter(|&b| {
                                                        pp.has_verified_or_netmap_candidate(b)
                                                    })
                                                    .map(|b| (active, b))
                                            })
                                            .flatten()
                                    })
                                });
                            owner_and_best.filter(|&(owner, best)| {
                                let from_matches = canonical_socket_addr(from) == best;
                                !paths.iter().any(|(&other, pp)| {
                                    other != owner
                                        && (pp.has_verified_best_addr(best, now)
                                            || (!from_matches
                                                && pp.has_verified_or_netmap_candidate(best)))
                                })
                            })
                        };
                        let mut to_reclaim = Vec::with_capacity(2);
                        if let Some((owner, best)) = reclaim {
                            to_reclaim.push((best, owner));
                        }
                        if let Some((owner, confirmed_ep)) = confirmed_target
                            && !to_reclaim.iter().any(|(a, _)| *a == confirmed_ep)
                        {
                            let from_matches = canonical_socket_addr(from) == confirmed_ep;
                            let paths = lock(&self.paths);
                            let owner_verified = paths.get(&owner).is_some_and(|pp| {
                                pp.has_verified_or_netmap_candidate(confirmed_ep)
                            });
                            let other_holds = paths.iter().any(|(&other, pp)| {
                                other != owner
                                    && (pp.has_verified_best_addr(confirmed_ep, now)
                                        || (!from_matches
                                            && pp.has_verified_or_netmap_candidate(confirmed_ep)))
                            });
                            if owner_verified && !other_holds {
                                to_reclaim.push((confirmed_ep, owner));
                            }
                        }
                        if !to_reclaim.is_empty() {
                            let mut a2d = lock(&self.addr_to_disco);
                            for (ep, owner) in to_reclaim {
                                a2d.insert(ep, owner);
                            }
                        }
                    }
                    if newly_confirmed {
                        self.path_confirmed_notify.notify_one();
                    }
                    if self.disco_sender_is_member(&sender) {
                        self.note_reflexive(src, ReflexiveSource::PeerPong);
                    }
                }
            }
            Inbound::CallMeMaybe { sender, .. } => {
                // A CallMeMaybe that arrived on the UDP socket is dropped, unread. Upstream's
                // `Conn.handleDiscoMessage` takes `derpNodeSrc` as the sender's identity for this
                // message, and the UDP receive path calls it with a zero one, so the very first
                // check in the CallMeMaybe arm — "CallMeMaybe{Via} packets should only come via
                // DERP" — refuses every UDP-borne one before a single endpoint is read.
                //
                // The refusal has teeth here, not just parity: the message carries no node key, so
                // off the DERP path there is nothing to bind the sealing disco key to. Acting on it
                // would mean learning peer-chosen candidate endpoints — and host-probing them —
                // on the say-so of a disco key alone, from any source address that can reach this
                // socket. A real Tailscale peer only ever sends CallMeMaybe over DERP, so nothing
                // legitimate is lost.
                crate::metrics::metrics()
                    .disco_call_me_maybe_recv_rejected
                    .inc();
                tracing::debug!(
                    %sender,
                    %from,
                    "[unexpected] call-me-maybe packets should only come via DERP"
                );
            }
            // Every peer-relay message is Geneve-encapsulated on the wire (upstream
            // `sendDiscoMessage` sets a Geneve header whenever the destination carries a VNI), so
            // one arriving *naked* on this socket did not come from the relay leg it claims. Drop
            // it: acting on an unframed relay message would let a peer drive our handshake state
            // without a relay endpoint ever having existed. The Geneve-framed ones are handled by
            // `handle_relay_disco`, and `CallMeMaybeVia` arrives over DERP.
            other @ (Inbound::CallMeMaybeVia { .. }
            | Inbound::BindUdpRelayEndpoint { .. }
            | Inbound::BindUdpRelayEndpointChallenge { .. }
            | Inbound::BindUdpRelayEndpointAnswer { .. }
            | Inbound::AllocateUdpRelayEndpointsRequest { .. }
            | Inbound::AllocateUdpRelayEndpointsResponse { .. }) => {
                tracing::trace!(?other, %from, "dropping un-encapsulated peer-relay disco message");
            }
        }
        Ok(())
    }

    pub(super) fn note_data_recv_activity_with_local_ip(
        &self,
        peer: &DiscoPublicKey,
        from: SocketAddr,
        local_ip: Option<IpAddr>,
    ) {
        if !self.silent_disco.load(Ordering::Relaxed) || self.only_tcp_443() {
            return;
        }
        let canonical_from = canonical_socket_addr(from);
        let mut paths = lock(&self.paths);
        if let Some(pp) = paths.get_mut(peer) {
            let ip_matches = match (pp.candidate_local_ip(canonical_from), local_ip) {
                (Some(pinned), Some(rx_ip)) => rx_ip.to_canonical() == pinned,
                _ => true,
            };
            if ip_matches {
                pp.note_recv_activity(canonical_from, Instant::now());
            }
        }
    }

    #[cfg(test)]
    pub(super) fn note_data_recv_activity(&self, peer: &DiscoPublicKey, from: SocketAddr) {
        self.note_data_recv_activity_with_local_ip(peer, from, None);
    }

    /// Seal a disco `CallMeMaybe` addressed to `receiver`, carrying our candidate endpoints so the
    /// peer will disco-ping us and open a direct path. Sent over DERP by the caller.
    ///
    /// The endpoint set is exactly [`MagicSock::self_endpoints`] — the same addresses already
    /// advertised to control (Go builds its CallMeMaybe from the same `lastEndpoints`,
    /// magicsock.go:2683-2687). No address beyond what control already receives is disclosed.
    pub fn seal_call_me_maybe(&self, receiver: &DiscoPublicKey) -> Result<Vec<u8>, Error> {
        if self.only_tcp_443() {
            return Err(Error::NoPath);
        }
        let endpoints: Vec<SocketAddr> =
            self.self_endpoints().into_iter().map(|e| e.addr).collect();
        let frame = disco::seal_call_me_maybe(&self.our_disco, receiver, &endpoints)?;
        // We only seal here; the DERP send happens in ts_runtime (multiderp). Count the seal as the
        // closest magicsock-owned signal (see the field doc).
        crate::metrics::metrics().disco_call_me_maybe_sealed.inc();
        Ok(frame)
    }

    /// The current best confirmed direct address for a peer, or `None` if there is no
    /// trusted direct path (caller must use DERP — never the host network).
    pub fn best_addr(&self, peer: &DiscoPublicKey) -> Option<SocketAddr> {
        if self.only_tcp_443() {
            return None;
        }
        let paths = lock(&self.paths);
        paths.get(peer)?.best_addr(Instant::now())
    }

    /// The current best confirmed direct address for a peer **and its last-measured RTT**, or `None`
    /// if there is no trusted direct path. The latency is from the most recent confirming pong (up
    /// to one probe interval stale). Used to report per-peer direct-path latency.
    pub fn best_addr_and_latency(
        &self,
        peer: &DiscoPublicKey,
    ) -> Option<(SocketAddr, core::time::Duration)> {
        if self.only_tcp_443() {
            return None;
        }
        let paths = lock(&self.paths);
        paths.get(peer)?.best_addr_and_latency(Instant::now())
    }

    /// Drop all path state for peers absent from `live`.
    ///
    /// Called after a netmap update so peers removed from the tailnet stop being ping targets and
    /// release their `addr -> disco` attributions, bounding the growth of both maps.
    pub fn retain_peers(&self, live: &std::collections::HashSet<DiscoPublicKey>) {
        let _owners = lock(&self.endpoint_owners);
        let mut paths = lock(&self.paths);
        paths.retain(|peer, _| live.contains(peer));
        let live_inactive: std::collections::HashSet<DiscoPublicKey> = paths
            .values()
            .filter_map(|pp| pp.inactive_disco())
            .collect();
        drop(paths);

        let dead_addrs: Vec<SocketAddr> = {
            let a2d = lock(&self.addr_to_disco);
            a2d.iter()
                .filter_map(|(&addr, peer)| (!live.contains(peer)).then_some(addr))
                .collect()
        };
        let fallback_owners = self.find_fallback_owners(&dead_addrs, None);
        let mut released = Vec::new();
        {
            let mut a2d = lock(&self.addr_to_disco);
            for addr in dead_addrs {
                if a2d.get(&addr).is_some_and(|p| !live.contains(p)) {
                    if let Some(&fallback) = fallback_owners.get(&addr) {
                        a2d.insert(addr, fallback);
                    } else {
                        a2d.remove(&addr);
                        released.push(addr);
                    }
                }
            }
        }
        if !released.is_empty() {
            let mut connected = lock(&self.connected);
            for addr in released {
                connected.remove(addr);
            }
        }

        let mut active_legs = lock(&self.active_udp_legs);
        active_legs.retain(|peer, _| live.contains(peer));
        drop(active_legs);

        let mut live_relay_servers = std::collections::HashSet::new();
        let mut relay = lock(&self.relay_paths);
        let dead_relay: Vec<DiscoPublicKey> = relay
            .peers()
            .into_iter()
            .filter(|peer| !live.contains(peer))
            .collect();
        for peer in dead_relay {
            relay.remove(&peer);
        }
        for peer in relay.peers() {
            for slot in relay.slots(&peer) {
                live_relay_servers.insert(slot.endpoint.server_disco);
            }
        }
        drop(relay);

        let keep_aux = |k: &DiscoPublicKey| {
            live.contains(k) || live_inactive.contains(k) || live_relay_servers.contains(k)
        };
        {
            let mut boxes = lock(&self.disco_boxes);
            boxes.retain(|k, _| keep_aux(k));
        }
        {
            let mut sb = lock(&self.udp_disco_sender_buckets);
            sb.retain(|k, _| keep_aux(k));
        }
        {
            let mut rp = lock(&self.recent_ping_txids);
            rp.retain(|k, _| keep_aux(k));
        }
        {
            let mut rn = lock(&self.recent_disco_nonces);
            rn.retain(|k, _| keep_aux(k));
        }
        {
            let mut drn = lock(&self.recent_derp_disco_nonces);
            drn.retain(|k, _| keep_aux(k));
        }

        if let Some(srv) = self.relay_server() {
            srv.retain_sessions(|[a, b]| live.contains(&a) && live.contains(&b));
        }
    }
}

pub(super) use super::replay::TimedReplaySet;
