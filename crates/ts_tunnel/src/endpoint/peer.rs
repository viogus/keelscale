use core::time::Duration;
use std::time::Instant;

use ts_keys::NodePublicKey;
use ts_packet::PacketMut;
use zerocopy::IntoBytes;

use super::{
    EndpointState, Event, EventResult, HANDSHAKE_RETRANSMIT_COALESCE, KEEPALIVE_TIMEOUT,
    MAX_PRIORITY_MESSAGE_CONTENT_SIZE, MAX_TIMER_HANDSHAKES, Queue, QueueToPeer, RecvResult,
    RecvSink, SessionState,
    load::{OriginPreDhBuckets, refill_mt},
    new_handshake_delay, rekey_retransmit_delay,
};
use crate::{
    config::{PeerConfig, PeerId},
    handshake::{ArcSessionPair, Handshake, ReceivedHandshake, initiate_handshake},
    macs::MACSender,
    messages::{HandshakeResponse, SessionId},
    scheduler::{Handle, Scheduler, TimeRange},
    time::TAI64N,
};

pub(super) struct Peer {
    pub(super) id: PeerId,
    pub(super) config: PeerConfig,
    pub(super) session: SessionState,
    pub(super) handshake: Handshake,
    pub(super) last_seen_timestamp: Option<TAI64N>,
    pub(super) cookie_sender: MACSender,
    pub(super) keepalive: Option<Handle<Event>>,
    pub(super) parked_keepalive: Option<Handle<Event>>,
    pub(super) keepalive_rearm_at: Option<Instant>,
    pub(super) send_another_keepalive: bool,
    /// Pending persistent-keepalive timer, if a persistent keepalive is configured and a session is
    /// (or was) active. Distinct from `keepalive` (the reactive WireGuard §6.5 keepalive): this one
    /// re-arms unconditionally and fires on a totally idle tunnel. See
    /// [`PeerConfig::persistent_keepalive_interval`].
    pub(super) persistent_keepalive: Option<Handle<Event>>,
    pub(super) persistent_keepalive_rearm_at: Option<Instant>,
    /// Pending "stopped hearing back" handshake timer (wireguard-go `peer.timers.newHandshake`, armed
    /// by `timersDataSent`). After we send an authenticated data packet we expect to hear *something*
    /// authenticated back within `KEEPALIVE_TIMEOUT + REKEY_TIMEOUT` (~15s); if not, the path has
    /// silently broken (peer reboot / NAT remap / route flap) and we re-initiate a handshake rather
    /// than waiting out `REJECT_AFTER_TIME` (180s). Cancelled on ANY authenticated packet received
    /// (the Go `timersAnyAuthenticatedPacketReceived` `Del()`). Distinct from `keepalive` (reactive,
    /// inbound-armed) and the handshake-retransmit timer (`HandshakeTimeout`, retransmits an
    /// *in-flight* initiation): this one covers a send-active / receive-silent session that neither
    /// of those recovers promptly. See [`new_handshake_delay`].
    pub(super) new_handshake: Option<Handle<Event>>,
    pub(super) parked_new_handshake: Option<Handle<Event>>,
    pub(super) new_handshake_rearm_at: Option<Instant>,
    /// Consecutive failed handshake-initiation retransmits for the current attempt (Go wireguard-go
    /// `peer.timers.handshakeAttempts`). Incremented each time `REKEY_TIMEOUT` fires with no
    /// response; reset to 0 when a *fresh* (non-retry) handshake is started or a handshake completes.
    /// Once it exceeds [`MAX_TIMER_HANDSHAKES`] the peer gives up retransmitting (see
    /// [`Peer::handshake_timeout`]) rather than re-initiating every `REKEY_TIMEOUT` forever.
    pub(super) handshake_attempts: u32,
    /// Precomputed static-static X25519 shared secret (`ss = DH(S_our, S_peer)`) enabling
    /// symmetric verification of `timestamp_sealed` before classifying a peer as
    /// `PeerThrottled` (`[H-05]`).
    pub(super) static_shared: Option<zeroize::Zeroizing<[u8; 32]>>,
    /// Per-peer responder handshake-initiation millitoken bucket (`burst = 8`, `refill = 5/s`)
    /// throttling sustained initiation floods even when the sender holds a valid `mac2` cookie (`[M-11]`).
    pub(super) handshake_recv_tokens_mt: u32,
    pub(super) last_handshake_recv_refill: Option<Instant>,
    /// Per-transport-origin pre-DH, `mac2`-verified, and `CookieReply` gates (`[H-06]`, `[M-04]`):
    /// `[0]` unauthenticated UDP, `[1]` authenticated relay/DERP.
    pub(super) origins: [OriginPreDhBuckets; 2],
}

pub(super) fn compute_static_shared(
    my_private: &ts_keys::NodePrivateKey,
    peer_public: &NodePublicKey,
) -> Option<zeroize::Zeroizing<[u8; 32]>> {
    let ss = x25519_dalek::StaticSecret::from(my_private)
        .diffie_hellman(&x25519_dalek::PublicKey::from(peer_public.to_bytes()));
    ss.was_contributory()
        .then(|| zeroize::Zeroizing::new(*ss.as_bytes()))
}

impl Peer {
    pub(super) fn new(
        id: PeerId,
        config: PeerConfig,
        my_private: &ts_keys::NodePrivateKey,
    ) -> Self {
        let macs = MACSender::new(&config.key);
        let static_shared = compute_static_shared(my_private, &config.key);
        Self {
            id,
            config,
            session: SessionState::None(Queue::default()),
            handshake: Handshake::none(),
            last_seen_timestamp: None,
            cookie_sender: macs,
            keepalive: None,
            parked_keepalive: None,
            keepalive_rearm_at: None,
            send_another_keepalive: false,
            persistent_keepalive: None,
            persistent_keepalive_rearm_at: None,
            new_handshake: None,
            parked_new_handshake: None,
            new_handshake_rearm_at: None,
            handshake_attempts: 0,
            static_shared,
            handshake_recv_tokens_mt: 8_000,
            last_handshake_recv_refill: None,
            origins: [OriginPreDhBuckets::default(); 2],
        }
    }

    pub(super) fn has_bad_init_token(
        &mut self,
        verified_mac2: bool,
        authenticated_origin: bool,
        now: Instant,
    ) -> bool {
        self.origins[usize::from(authenticated_origin)].has_bad_init_token(verified_mac2, now)
    }

    pub(super) fn take_bad_init_token(&mut self, verified_mac2: bool, authenticated_origin: bool) {
        self.origins[usize::from(authenticated_origin)].take_bad_init_token(verified_mac2);
    }

    pub(super) fn has_replay_init_token(
        &mut self,
        verified_mac2: bool,
        authenticated_origin: bool,
        now: Instant,
    ) -> bool {
        self.origins[usize::from(authenticated_origin)].has_replay_init_token(verified_mac2, now)
    }

    pub(super) fn take_replay_init_token(
        &mut self,
        verified_mac2: bool,
        authenticated_origin: bool,
    ) {
        self.origins[usize::from(authenticated_origin)].take_replay_init_token(verified_mac2);
    }

    pub(super) fn has_bad_resp_token(
        &mut self,
        verified_mac2: bool,
        authenticated_origin: bool,
        now: Instant,
    ) -> bool {
        self.origins[usize::from(authenticated_origin)].has_bad_resp_token(verified_mac2, now)
    }

    pub(super) fn take_bad_resp_token(&mut self, verified_mac2: bool, authenticated_origin: bool) {
        self.origins[usize::from(authenticated_origin)].take_bad_resp_token(verified_mac2);
    }

    pub(super) fn try_take_cookie_reply_token(
        &mut self,
        authenticated_origin: bool,
        now: Instant,
    ) -> bool {
        self.origins[usize::from(authenticated_origin)].try_take_cookie_reply_token(now)
    }

    /// Non-consuming check whether the per-peer initiation bucket currently holds a token (`[H-08]`).
    pub(super) fn has_handshake_tokens(&mut self, now: Instant) -> bool {
        refill_mt(
            &mut self.handshake_recv_tokens_mt,
            &mut self.last_handshake_recv_refill,
            now,
            8_000,
            5,
        );
        self.handshake_recv_tokens_mt >= 1_000
    }

    fn allow_handshake_initiation(&mut self, now: Instant) -> bool {
        refill_mt(
            &mut self.handshake_recv_tokens_mt,
            &mut self.last_handshake_recv_refill,
            now,
            8_000,
            5,
        );
        if self.handshake_recv_tokens_mt < 1_000 {
            return false;
        }
        self.handshake_recv_tokens_mt -= 1_000;
        true
    }

    /// Arm the "stopped hearing back" timer (wireguard-go `timersDataSent`): after an authenticated
    /// data send, re-initiate a handshake `KEEPALIVE_TIMEOUT + REKEY_TIMEOUT` (+ upward jitter) later
    /// if no authenticated packet has been received in the meantime. Armed only if NOT already
    /// pending (Go's `!peer.timers.newHandshake.IsPending()`), so a burst of sends does not keep
    /// pushing the deadline out. Cancelled by [`Self::cancel_new_handshake`] on any authenticated
    /// receive.
    pub(super) fn arm_new_handshake(&mut self, scheduler: &mut Scheduler<Event>) {
        if self.new_handshake.is_some() {
            return; // already pending — don't re-arm (Go !IsPending guard)
        }
        if let Some(parked) = self.parked_new_handshake.take()
            && parked.is_pending()
        {
            self.new_handshake = Some(parked);
            self.new_handshake_rearm_at = Some(Instant::now());
            return;
        }
        self.new_handshake_rearm_at = None;
        // Forward-only window like the retransmit timer: never fire before the jittered target.
        let target = Instant::now() + new_handshake_delay();
        let tr = TimeRange::new(target, target + HANDSHAKE_RETRANSMIT_COALESCE);
        self.new_handshake = Some(scheduler.add(tr, Event::NewHandshakeTimeout(self.id)));
    }

    /// Cancel the pending "stopped hearing back" timer (wireguard-go
    /// `timersAnyAuthenticatedPacketReceived` → `newHandshake.Del()`): any authenticated packet
    /// received — data, keepalive, or a completed handshake — proves the peer is still reachable on
    /// this path, so the re-initiate is no longer needed.
    ///
    /// Parks the scheduled handle without locking or mutating `Scheduler` so rapid bidirectional
    /// `send` ↔ `recv` batches reuse the existing slot allocation-free.
    fn cancel_new_handshake(&mut self) {
        self.new_handshake_rearm_at = None;
        if let Some(handle) = self.new_handshake.take()
            && let Some(old) = self.parked_new_handshake.replace(handle)
        {
            old.cancel();
        }
    }

    fn cancel_new_handshake_eager(&mut self) {
        self.new_handshake_rearm_at = None;
        if let Some(handle) = self.new_handshake.take() {
            handle.cancel();
        }
        if let Some(handle) = self.parked_new_handshake.take() {
            handle.cancel();
        }
    }

    pub(super) fn cancel_keepalive(&mut self) {
        self.send_another_keepalive = false;
        self.keepalive_rearm_at = None;
        if let Some(handle) = self.keepalive.take()
            && let Some(old) = self.parked_keepalive.replace(handle)
        {
            old.cancel();
        }
    }

    fn cancel_keepalive_eager(&mut self) {
        self.send_another_keepalive = false;
        self.keepalive_rearm_at = None;
        if let Some(handle) = self.keepalive.take() {
            handle.cancel();
        }
        if let Some(handle) = self.parked_keepalive.take() {
            handle.cancel();
        }
    }

    fn schedule_keepalive(&mut self, scheduler: &mut Scheduler<Event>) {
        if self.keepalive.is_some() {
            self.send_another_keepalive = true;
            return;
        }
        if let Some(parked) = self.parked_keepalive.take()
            && parked.is_pending()
        {
            self.keepalive = Some(parked);
            self.keepalive_rearm_at = Some(Instant::now());
            return;
        }
        self.keepalive_rearm_at = None;
        let tr = TimeRange::new_around(Instant::now() + KEEPALIVE_TIMEOUT, Duration::from_secs(1));
        self.keepalive = Some(scheduler.add(tr, Event::MaybeSendKeepalive(self.id)));
    }

    #[inline]
    fn jitter_keepalive_delay(interval: Duration) -> (Duration, Duration) {
        let nanos = interval.as_nanos();
        let min_ns = nanos.saturating_mul(4) / 5;
        let max_ns = nanos.saturating_mul(6) / 5;
        // `Duration::MAX * 6 / 5` exceeds `Duration::MAX`: saturate instead of splicing a clamped
        // seconds field onto an unrelated sub-second remainder.
        let from_ns = |ns: u128| -> Duration {
            let Ok(secs) = u64::try_from(ns / 1_000_000_000) else {
                return Duration::MAX;
            };
            let sub = (ns % 1_000_000_000) as u32;
            Duration::new(secs, sub)
        };
        let min_d = from_ns(min_ns);
        let max_d = from_ns(max_ns);
        if min_d >= max_d {
            return (min_d, min_d);
        }
        (min_d, rand::random_range(min_d..max_d))
    }

    #[inline]
    fn persistent_keepalive_range(arm_at: Instant, interval: Duration) -> TimeRange {
        let (min_delay, delay) = Self::jitter_keepalive_delay(interval);
        let (Some(min_target), Some(deadline)) =
            (arm_at.checked_add(min_delay), arm_at.checked_add(delay))
        else {
            return Self::far_future_range(arm_at, delay);
        };
        let coalesce = HANDSHAKE_RETRANSMIT_COALESCE.min(interval / 20);
        let start = deadline
            .checked_sub(coalesce)
            .unwrap_or(min_target)
            .max(min_target);
        TimeRange::new(start, deadline)
    }

    /// An embedder-supplied keepalive so large that `arm_at + delay` overflows [`Instant`] is
    /// effectively "never": schedule at the latest representable instant reachable by halving.
    #[cold]
    fn far_future_range(arm_at: Instant, mut delay: Duration) -> TimeRange {
        let far = loop {
            if let Some(t) = arm_at.checked_add(delay) {
                break t;
            }
            delay /= 2;
        };
        TimeRange::new(far, far)
    }

    /// (Re)arm the persistent-keepalive timer for this peer's configured interval, deferring
    /// scheduler mutation while an existing handle is still pending so active outbound traffic
    /// incurs zero per-batch `Arc` allocations or scheduler mutex locks.
    pub(super) fn arm_persistent_keepalive(&mut self, scheduler: &mut Scheduler<Event>) {
        let Some(interval) = self.config.effective_persistent_keepalive() else {
            return;
        };
        let now = Instant::now();
        if self
            .persistent_keepalive
            .as_ref()
            .is_some_and(Handle::is_pending)
        {
            self.persistent_keepalive_rearm_at = Some(now);
            return;
        }
        self.persistent_keepalive_rearm_at = None;
        let tr = Self::persistent_keepalive_range(now, interval);
        let handle = scheduler.add(tr, Event::PersistentKeepalive(self.id));
        if let Some(prev) = self.persistent_keepalive.replace(handle) {
            prev.cancel();
        }
    }

    pub(super) fn send(
        &mut self,
        endpoint: &mut EndpointState,
        packets: Vec<PacketMut>,
        out: &mut impl QueueToPeer,
    ) {
        self.send_at(endpoint, Instant::now(), packets, out);
    }

    pub(super) fn send_at(
        &mut self,
        endpoint: &mut EndpointState,
        now: Instant,
        packets: Vec<PacketMut>,
        out: &mut impl QueueToPeer,
    ) {
        if let Some(packets) = self.session.encrypt_or_queue_at(endpoint, packets, now) {
            tracing::trace!("enqueueing packets to peer");
            // Outgoing authenticated traffic resets the persistent-keepalive timer: we only need to
            // emit a persistent keepalive once the tunnel has gone silent for a full interval. It
            // also arms the "stopped hearing back" timer (Go `timersDataSent`): if no authenticated
            // packet comes back within ~15s, re-initiate rather than wait out REJECT_AFTER_TIME.
            if !packets.is_empty() {
                self.cancel_keepalive();
                self.arm_persistent_keepalive(&mut endpoint.scheduler);
                self.arm_new_handshake(&mut endpoint.scheduler);
            }
            out.push_to_peer_vec(self.id, packets);
            // Fall through to check if the session is in need of rotation.
        }

        if self.handshake.is_active() {
            tracing::trace!("handshake is already in-flight, bail");
            return;
        }

        if !self.session.needs_rotation_at(now) {
            tracing::trace!("session does not need rotation");
            return;
        }

        // Outbound-traffic-triggered: a fresh handshake (resets the give-up counter).
        self.start_handshake(endpoint, out, false);
    }

    /// Send one priority message on this peer's current keypair, if it has one.
    ///
    /// wireguard-go `Peer.SendPriorityMessage` (`device/send.go`), called by the device the moment a
    /// keypair becomes current for forward transmission. Returns whether a packet was queued.
    ///
    /// Go's refusals, all of them silent drops:
    ///
    /// - an empty message (`len(msg) == 0`) — the callback's way of saying "nothing to send";
    /// - a message over [`MAX_PRIORITY_MESSAGE_CONTENT_SIZE`], which wireguard-go logs and discards
    ///   rather than truncating;
    /// - no current keypair, or one too old or too far through its nonces to send on — see
    ///   [`SessionState::encrypt_priority`]. In particular this **never starts a handshake**, which
    ///   is what separates it from [`Self::send`].
    ///
    /// A queued priority message is ordinary authenticated outbound traffic once encrypted, so it
    /// arms the same timers a data send does (Go runs it through the same outbound queue, and so
    /// through `timersAnyAuthenticatedPacketTraversal` / `timersDataSent`).
    pub(super) fn send_priority_message(
        &mut self,
        endpoint: &mut EndpointState,
        msg: &[u8],
        out: &mut impl QueueToPeer,
    ) -> bool {
        if msg.is_empty() {
            return false;
        }
        if msg.len() > MAX_PRIORITY_MESSAGE_CONTENT_SIZE {
            tracing::debug!(
                peer_id = ?self.id,
                len = msg.len(),
                "priority message exceeds the maximum content size; dropping"
            );
            return false;
        }

        let Some(packet) = self.session.encrypt_priority(msg) else {
            tracing::debug!(
                peer_id = ?self.id,
                "no keypair available for a priority message; dropping"
            );
            return false;
        };

        self.cancel_keepalive();
        self.arm_persistent_keepalive(&mut endpoint.scheduler);
        self.arm_new_handshake(&mut endpoint.scheduler);
        out.queue_to_peer(self.id).push(packet);
        true
    }

    pub(super) fn finish_handshake_response(
        &mut self,
        endpoint: &mut EndpointState,
        packet: &HandshakeResponse,
        now: Instant,
        out: &mut RecvResult,
    ) -> bool {
        let Some(session) =
            self.handshake
                .finish(packet, &self.config.psk, &endpoint.my_cookie, now)
        else {
            tracing::debug!("handshake response failed to complete");
            return false;
        };

        // Handshake completed: reset the give-up retransmit counter (Go wireguard-go
        // `timersHandshakeComplete` → `handshakeAttempts.Store(0)`), so a future rekey starts a fresh
        // give-up window. (Only the initiator role runs the retransmit timer/counter; the responder
        // `confirm` path never started one.)
        self.handshake_attempts = 0;

        // A completed handshake is an authenticated packet from the peer — cancel any pending
        // "stopped hearing back" timer (Go `timersAnyAuthenticatedPacketReceived`).
        self.cancel_new_handshake();

        // We sent the initiation and finished on the response: we are the INITIATOR of this keypair.
        let mut packets = self
            .session
            .activate(endpoint, session, /* is_initiator = */ true);
        if packets.is_empty() {
            // Upon completing a handshake, the initiator must send at least one packet to confirm
            // the session. Usually that can be a queued packet, but if we happen to complete a
            // handshake with no queued packets available, we have to send an empty packet explicitly.
            packets.push(PacketMut::new(0));
            // Session was just activated, therefore it can encrypt.
            packets = self
                .session
                .encrypt_or_queue_at(endpoint, packets, now)
                .unwrap_or_default();
        }
        // Any outbound packet satisfies a pending reactive keepalive (`[M-17]`).
        self.cancel_keepalive();
        self.arm_persistent_keepalive(&mut endpoint.scheduler);
        out.push_to_peer_vec(self.id, packets);

        // The keypair is now current for forward transmission: this is where wireguard-go calls
        // `peer.SendPriorityMessage()` on the initiator (`device/receive.go`, after
        // `BeginSymmetricSession` / `timersHandshakeComplete` for a received handshake response).
        // The caller turns this into the actual send — see [`Endpoint::send_priority_message`].
        out.note_session_established(self.id);
        true
    }

    pub(super) fn recv_transport_data(
        &mut self,
        endpoint: &mut EndpointState,
        session_id: SessionId,
        packets: Vec<PacketMut>,
        out: &mut impl RecvSink,
    ) {
        self.recv_transport_data_at(endpoint, session_id, packets, Instant::now(), out);
    }

    pub(super) fn finish_authenticated_transport_recv(
        &mut self,
        endpoint: &mut EndpointState,
        packets: Vec<PacketMut>,
        now: Instant,
        out: &mut impl RecvSink,
    ) {
        // Any authenticated packet (data OR keepalive — both decrypt non-empty here, a
        // keepalive's empty *payload* still arrives as a verified, header-stripped packet)
        // proves the peer is reachable on this path, so cancel the "stopped hearing back"
        // re-initiate timer (Go `timersAnyAuthenticatedPacketReceived`).
        self.cancel_new_handshake();
        // Distinguish *data* packets from keepalives: only a real data packet arms the
        // reactive keepalive (`device/receive.go` skips `len==0` before `timersDataReceived`).
        let data_received = packets.iter().any(|p| !p.as_ref().is_empty());

        // CROSS-CRATE INVARIANT: a delivered buffer may carry trailing AEAD zero-padding;
        // consumers bound the real packet by the inner IP header's total-length field.
        for p in &packets {
            out.note_authenticated_peer(self.id, p.udp_rx_src());
        }
        out.push_to_local_vec(self.id, packets);

        if data_received {
            self.schedule_keepalive(&mut endpoint.scheduler);
        }

        // Receive-triggered rekey (Go `keepKeyFreshReceiving`), gated on any authenticated
        // packet when we initiated the keypair and no handshake is already in flight.
        if !self.handshake.is_active() && self.session.keep_key_fresh_receiving(now) {
            self.start_handshake(endpoint, out, false);
        }
    }

    pub(super) fn finish_confirmed_responder_recv(
        &mut self,
        endpoint: &mut EndpointState,
        tentative: ArcSessionPair,
        packets: Vec<PacketMut>,
        out: &mut impl RecvSink,
    ) {
        self.cancel_new_handshake();

        let data_received = packets.iter().any(|p| !p.as_ref().is_empty());
        for p in &packets {
            out.note_authenticated_peer(self.id, p.udp_rx_src());
        }
        out.push_to_local_vec(self.id, packets);

        // The peer initiated and we responded; this transport packet confirms the tentative
        // responder session: we are the RESPONDER of this keypair (must not receive-rekey it).
        let packets_for_peer = self.session.activate_arcs(
            endpoint,
            tentative.send,
            tentative.recv,
            /* is_initiator = */ false,
        );
        // A fresh send session is live (responder side): start the persistent-keepalive clock.
        self.arm_persistent_keepalive(&mut endpoint.scheduler);
        if !packets_for_peer.is_empty() {
            self.cancel_keepalive();
            self.arm_new_handshake(&mut endpoint.scheduler);
            out.push_to_peer_vec(self.id, packets_for_peer);
        } else if data_received {
            self.schedule_keepalive(&mut endpoint.scheduler);
        }

        out.note_session_established(self.id);
    }

    pub(super) fn recv_transport_data_at(
        &mut self,
        endpoint: &mut EndpointState,
        session_id: SessionId,
        mut packets: Vec<PacketMut>,
        now: Instant,
        out: &mut impl RecvSink,
    ) {
        if let Some(session) = self.session.get_recv_arc_at(session_id, now) {
            packets = session.decrypt_shared(packets);
            if packets.is_empty() {
                ts_packet::pool::recycle_packet_vec(packets);
                return;
            }
            self.finish_authenticated_transport_recv(endpoint, packets, now, out);
            return;
        }

        let Some((session, packets)) = self.handshake.confirm(session_id, packets, now) else {
            return;
        };
        self.finish_confirmed_responder_recv(endpoint, session, packets, out);
    }

    pub(super) fn respond_to_handshake(
        &mut self,
        endpoint: &mut EndpointState,
        handshake: ReceivedHandshake,
        now: Instant,
        out: &mut RecvResult,
    ) -> bool {
        if let Some(timestamp) = self.last_seen_timestamp
            && handshake.timestamp <= timestamp
        {
            // Replayed handshake initiation. Mirror wireguard-go `consumeMessageInitiation`, which
            // accepts only `timestamp.After(lastTimestamp)` (strictly greater) — an initiation whose
            // TAI64N timestamp is **equal to or below** the last accepted one is a replay and is
            // dropped. Signal `true` so callers debit dedicated replay DH buckets (`[H-10]`).
            tracing::warn!("handshake replay detected, bailing out");
            return true;
        }
        // Debit the per-peer responder initiation token bucket ONLY after the TAI64N replay check
        // succeeds, so an on-path/relay observer replaying a captured `HandshakeInitiation` cannot
        // drain the victim peer's responder bucket before a legitimate rekey arrives.
        if !self.allow_handshake_initiation(now) {
            tracing::debug!(
                peer_id = ?self.id,
                "throttling excessive handshake initiations from peer"
            );
            return false;
        }
        self.last_seen_timestamp = Some(handshake.timestamp);

        // An authenticated handshake INITIATION from the peer is "hearing back" too (Go
        // `timersAnyAuthenticatedPacketReceived` fires on a verified initiation, not only data /
        // keepalive / response): the peer is clearly reachable, so cancel any pending "stopped
        // hearing back" re-initiate. Without this, our timer could fire and start a second
        // (redundant) handshake racing the one this initiation is establishing.
        self.cancel_new_handshake();

        let session_id = endpoint.ids.allocate_session(self.id);

        let (packet, displaced) = self.handshake.respond(
            session_id,
            handshake,
            &self.config.psk,
            &self.cookie_sender,
            now,
        );
        // A previous tentative responder session was replaced (e.g. the peer retransmitted its
        // initiation, or rekeyed): free its now-orphaned receive id so it doesn't leak.
        if let Some(old_id) = displaced {
            endpoint.ids.remove_session(old_id);
        }
        out.queue_to_peer(self.id).push(packet);
        false
    }

    /// Expiry of the "stopped hearing back" timer (wireguard-go `expiredNewHandshake`): we sent data
    /// and heard nothing authenticated back within `KEEPALIVE_TIMEOUT + REKEY_TIMEOUT`, so the path
    /// has likely broken silently. Re-initiate a *fresh* handshake (resets the give-up counter, Go's
    /// `SendHandshakeInitiation(false)`). The handle has already fired, so clear it. Skip if a
    /// handshake is already in flight (a retransmit is already driving recovery) — mirrors Go, where
    /// `SendHandshakeInitiation` early-returns while one is pending.
    pub(super) fn new_handshake_timeout(
        &mut self,
        now: Instant,
        endpoint: &mut EndpointState,
        out: &mut EventResult,
    ) {
        if self.new_handshake.take().is_none() {
            // Cancelled (parked) prior to firing.
            self.parked_new_handshake = None;
            self.new_handshake_rearm_at = None;
            return;
        }
        if let Some(rearm_at) = self.new_handshake_rearm_at.take() {
            let target = rearm_at + new_handshake_delay();
            let tr_true = TimeRange::new(target, target + HANDSHAKE_RETRANSMIT_COALESCE);
            if now < tr_true.start() {
                self.new_handshake = Some(
                    endpoint
                        .scheduler
                        .add(tr_true, Event::NewHandshakeTimeout(self.id)),
                );
                return;
            }
        }
        if self.handshake.is_active() {
            // A handshake is already in flight (its retransmit timer is recovering the path); don't
            // start a second one.
            return;
        }
        self.start_handshake(endpoint, out, false);
    }

    pub(super) fn handshake_timeout(
        &mut self,
        endpoint: &mut EndpointState,
        out: &mut EventResult,
    ) {
        if !self.handshake.is_active() {
            // Handshake completed prior to timeout firing.
            return;
        }

        // The in-flight initiation went unanswered. Free ONLY its initiator session id and clear
        // the initiator slot, leaving any simultaneous-initiation tentative responder session intact.
        if let Some(id) = self.handshake.clear_initiated() {
            endpoint.ids.remove_session(id);
        }

        // Give-up bound (Go wireguard-go `expiredRetransmitHandshake`): after
        // `MAX_TIMER_HANDSHAKES` consecutive failed retransmits stop retransmitting rather than
        // re-initiating every `REKEY_TIMEOUT` forever to an unreachable peer. On give-up, tear
        // the session down: `deactivate` frees the recv ids of any live keypair AND drops the staged
        // outbound queue (a peer with no reachable path shouldn't accumulate a queue indefinitely) —
        // Go's `FlushStagedPackets`. We do NOT re-arm: the next outbound packet re-triggers a fresh
        // handshake via `Peer::send` (`needs_rotation()` is true once the session is torn down),
        // which resets the counter.
        //
        // The session may be `Active` here, not just `None`: a *receive-triggered rekey*
        // (`keep_key_fresh_receiving`) arms a fresh handshake while the converged keypair is still
        // live, so an unanswered rekey can reach give-up with the old keypair still `Active`. Using
        // `deactivate` (not a bare `take`, which would drop the keypair WITHOUT freeing its recv ids
        // — a leak) frees those ids in that case and is a clean no-op for the `None` initial-handshake
        // case.
        if self.handshake_attempts >= MAX_TIMER_HANDSHAKES {
            tracing::debug!(
                peer_id = ?self.id,
                attempts = self.handshake_attempts,
                "handshake did not complete after max attempts; giving up (next outbound packet retries)"
            );
            self.session.deactivate(endpoint);
            self.handshake_attempts = 0;
            // Clear the "stopped hearing back" timer too: having just decided to STOP retrying this
            // unreachable peer, we must not let a still-pending re-initiate fire and start another
            // handshake to it (which would partially defeat the give-up bound). The next outbound
            // packet re-arms it after a fresh send, as intended.
            self.cancel_new_handshake_eager();
            return;
        }

        self.handshake_attempts += 1;
        self.start_handshake(endpoint, out, true);
    }

    pub(super) fn send_keepalive(
        &mut self,
        now: Instant,
        scheduler: &mut Scheduler<Event>,
        out: &mut EventResult,
    ) {
        if self.keepalive.take().is_none() {
            // Cancelled (parked) prior to firing.
            self.parked_keepalive = None;
            self.keepalive_rearm_at = None;
            self.send_another_keepalive = false;
            return;
        }
        if let Some(rearm_at) = self.keepalive_rearm_at.take() {
            let tr_true =
                TimeRange::new_around(rearm_at + KEEPALIVE_TIMEOUT, Duration::from_secs(1));
            if now < tr_true.start() {
                self.keepalive = Some(scheduler.add(tr_true, Event::MaybeSendKeepalive(self.id)));
                return;
            }
        }

        let Some(packet) = self.session.encrypt_keepalive() else {
            self.send_another_keepalive = false;
            tracing::trace!("send keepalive: session expired, skipping");
            return;
        };
        out.queue_to_peer(self.id).push(packet);

        if self.send_another_keepalive {
            self.schedule_keepalive(scheduler);
            self.send_another_keepalive = false;
        }
    }

    /// Fire a *persistent* keepalive: emit one empty authenticated packet and unconditionally re-arm
    /// the timer for the next interval.
    ///
    /// This is the load-bearing difference from [`send_keepalive`](Self::send_keepalive) (the
    /// reactive WireGuard §6.5 keepalive, which only re-arms when more inbound traffic arrived): a
    /// persistent keepalive keeps firing on a fully idle tunnel, so the NAT/relay path stays warm and
    /// the session timers keep ticking.
    ///
    /// The emitted packet is empty, so it does **not** advance the send session's rotation/expiry
    /// timers (those are keyed on session age from the handshake) — a genuinely dead peer is still
    /// detected and rekey still fires. If the session has expired or gone away, we do **not** re-arm:
    /// `encrypt_keepalive` returns `None`, the timer lapses, and the peer falls back to handshake on
    /// the next outbound packet (rather than busy-looping keepalives on a dead session).
    pub(super) fn send_persistent_keepalive(
        &mut self,
        now: Instant,
        endpoint: &mut EndpointState,
        out: &mut EventResult,
    ) {
        // This timer has fired; drop the stale handle before deciding whether to re-arm.
        self.persistent_keepalive = None;
        if let Some(rearm_at) = self.persistent_keepalive_rearm_at.take()
            && let Some(interval) = self.config.effective_persistent_keepalive()
        {
            let tr_true = Self::persistent_keepalive_range(rearm_at, interval);
            if now < tr_true.start() {
                self.persistent_keepalive = Some(
                    endpoint
                        .scheduler
                        .add(tr_true, Event::PersistentKeepalive(self.id)),
                );
                return;
            }
        }

        let Some(packet) = self.session.encrypt_keepalive() else {
            // If persistent keepalive is still configured and no handshake is in flight, start a
            // fresh handshake (bounded by `MAX_TIMER_HANDSHAKES` on give-up) so an expired 180s
            // session against an idle/upstream peer recovers instead of going permanently dark (`[H-13]`).
            if self.config.effective_persistent_keepalive().is_some() && !self.handshake.is_active()
            {
                tracing::trace!(
                    "persistent keepalive: session expired, initiating rekey handshake"
                );
                self.start_handshake(endpoint, out, false);
            } else {
                tracing::trace!("persistent keepalive: no usable session, not re-arming");
            }
            return;
        };
        self.cancel_keepalive();
        out.queue_to_peer(self.id).push(packet);

        // Re-arm unconditionally for the next interval — this is what keeps an idle tunnel alive.
        self.arm_persistent_keepalive(&mut endpoint.scheduler);

        // Trigger proactive send-side session rotation past `REKEY_AFTER_TIME` (`120s`) before the
        // session hard-expires at `REJECT_AFTER_TIME` (`180s`) (`[H-13]`).
        if !self.handshake.is_active() && self.session.needs_rotation() {
            self.start_handshake(endpoint, out, false);
        }
    }

    fn cancel_all_timers(&mut self) {
        self.cancel_keepalive_eager();
        self.persistent_keepalive_rearm_at = None;
        if let Some(handle) = self.persistent_keepalive.take() {
            handle.cancel();
        }
        self.cancel_new_handshake_eager();
    }

    pub(super) fn shutdown(&mut self, endpoint: &mut EndpointState) {
        self.session.deactivate(endpoint);

        endpoint.ids.remove_handshake_session(&self.handshake);
        core::mem::replace(&mut self.handshake, Handshake::none()).cancel();

        // Stop every timer for a removed peer: a stale event would otherwise fire on this peer id
        // later (spurious if the id is reused). Mirrors Go `timersStop` on peer removal.
        self.cancel_all_timers();
    }

    /// (Soft) precondition: `self.handshake == HandshakeState::None` (previous handshake is lost, but
    /// that shouldn't cause anything terrible to happen).
    ///
    /// `is_retry` distinguishes a fresh handshake (a new outbound packet or receive-triggered rekey)
    /// from a retransmit of the current one (driven by [`handshake_timeout`](Self::handshake_timeout)).
    /// A fresh handshake resets the [`handshake_attempts`](Self::handshake_attempts) give-up counter
    /// to 0 — mirroring Go wireguard-go's `SendHandshakeInitiation(isRetry)`, where only `isRetry ==
    /// false` zeroes the counter. The retransmit path increments the counter itself before calling
    /// this, so it must pass `true` to avoid resetting its own progress.
    pub(super) fn start_handshake(
        &mut self,
        endpoint: &mut EndpointState,
        out: &mut impl QueueToPeer,
        is_retry: bool,
    ) {
        if !x25519_dalek::StaticSecret::from(&endpoint.my_key.private)
            .diffie_hellman(&self.config.key.into())
            .was_contributory()
        {
            tracing::warn!(
                peer_id = ?self.id,
                "refusing WireGuard handshake initiation to non-contributory peer public key"
            );
            return;
        }

        if !is_retry {
            self.handshake_attempts = 0;
        }
        // TODO most of this logic might be better in the `handshake` module.
        let session_id = endpoint.ids.allocate_session(self.id);
        let (handshake, packet) = initiate_handshake(
            // `.clone()`: `initiate_handshake` takes the private key by value (it stores it in the
            // returned `SentHandshake`), and the key is no longer `Copy`. The endpoint keeps its
            // own long-lived copy in `endpoint.my_key.private`; this clones it for the new session.
            endpoint.my_key.private.clone(),
            self.config.key,
            session_id,
            endpoint.timestamps.now(),
        );

        let mut packet = PacketMut::from(packet.as_bytes());
        let mac = self.cookie_sender.write_macs(packet.as_mut());

        tracing::debug!(peer_id = ?self.id, ?session_id, "enqueue handshake start");

        out.queue_to_peer(self.id).push(packet);
        // Arm the retransmit timer at REKEY_TIMEOUT + upward jitter (wireguard-go
        // `timersHandshakeInitiated`). The range is anchored at the jittered target and only extends
        // *forward* (a small coalescing tail), so the timer never fires before Go's 5s floor — a
        // symmetric `new_around` window would let it fire early and erase the jitter's desync/anti-
        // fingerprint effect.
        let target = Instant::now() + rekey_retransmit_delay();
        let tr = TimeRange::new(target, target + HANDSHAKE_RETRANSMIT_COALESCE);

        let timeout = endpoint.scheduler.add(tr, Event::HandshakeTimeout(self.id));
        // Set (not replace) the initiator slot: a tentative responder session from a simultaneous
        // initiation may coexist and must be preserved (it owns an allocated id).
        if let Some(displaced_id) = self.handshake.set_initiated(handshake, timeout, mac) {
            endpoint.ids.remove_session(displaced_id);
        }
    }
}

#[cfg(test)]
mod keepalive_overflow_tests {
    use super::*;

    #[test]
    fn jitter_keepalive_delay_saturates_near_duration_max() {
        for interval in [
            Duration::MAX,
            Duration::MAX - Duration::from_secs(1),
            Duration::from_secs(u64::MAX / 2),
        ] {
            let (min_d, delay) = Peer::jitter_keepalive_delay(interval);
            assert!(min_d <= delay, "{interval:?}: {min_d:?} > {delay:?}");
            assert!(min_d <= interval, "{interval:?}: min {min_d:?}");
            // 4/5 lower bound (to the nanosecond) is preserved even at the extreme.
            let expected_min = interval.as_nanos() * 4 / 5;
            assert_eq!(min_d.as_nanos(), expected_min, "{interval:?}");
        }
    }

    #[test]
    fn persistent_keepalive_range_never_panics_for_huge_intervals() {
        let now = Instant::now();
        for interval in [
            Duration::MAX,
            Duration::MAX - Duration::from_nanos(1),
            Duration::from_secs(u64::MAX / 2),
            Duration::from_secs(1 << 40),
        ] {
            let tr = Peer::persistent_keepalive_range(now, interval);
            assert!(tr.start() <= tr.end());
            assert!(
                tr.start() > now + Duration::from_secs(86_400 * 365),
                "{interval:?}: an effectively-infinite keepalive must not fire soon"
            );
        }
        // Normal intervals keep the existing `[0.8T, 1.2T)` window.
        let tr = Peer::persistent_keepalive_range(now, Duration::from_secs(25));
        assert!(tr.start() >= now + Duration::from_secs(20));
        assert!(tr.end() < now + Duration::from_secs(30));
    }
}
