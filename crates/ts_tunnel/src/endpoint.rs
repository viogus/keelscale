use core::time::Duration;
use std::{
    cmp::min,
    collections::{HashMap, VecDeque, vec_deque},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};

use crate::scheduler::{Handle, Scheduler, TimeRange};
use ts_keys::{NodeKeyPair, NodePublicKey};
use ts_packet::PacketMut;
use zerocopy::IntoBytes;

mod load;
use self::load::{HandshakeLoad, OriginPreDhBuckets, cookie_binding, refill_mt};
use crate::{
    config::{PeerConfig, PeerId},
    handshake::{
        ArcSessionPair, Handshake, HandshakeParseError, PreSsLookup, ReceivedHandshake,
        SessionPair, initiate_handshake,
    },
    macs::{CookieGenerator, MACReceiver, MACSender},
    messages::{HandshakeResponse, Message, SessionId},
    parallel_aead::{CryptoPool, PARALLEL_AEAD_THRESHOLD},
    session::{
        PackedSlotState, ReceiveSession, TransmitSession, batch_effective_work, compact_sealed,
    },
    time::{TAI64N, TAI64NClock},
};

const MAX_QUEUED_PER_PEER: usize = 32;
const MAX_COOKIE_REPLIES_PER_RECV_BATCH: usize = 16;

/// If an endpoint hasn't sent any packets to a peer for `KEEPALIVE_TIMEOUT` after receiving a
/// packet from that peer, it must send an empty keepalive message so that the peer can distinguish
/// lack of activity from loss of session.
/// See: WireGuard spec, section 6.5
const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);

/// A bounded packet queue that drops oldest packets when full.
#[derive(Default)]
struct Queue(VecDeque<PacketMut>);

impl Queue {
    /// Shorthand for Queue::default then Queue::append.
    fn new_with(packets: Vec<PacketMut>) -> Self {
        let mut queue = Self::default();
        queue.append(packets);
        queue
    }

    fn append(&mut self, packets: Vec<PacketMut>) {
        let new_packets = min(packets.len(), MAX_QUEUED_PER_PEER);
        let drop_incoming = packets.len() - new_packets;
        let keep_queued = MAX_QUEUED_PER_PEER - new_packets;
        let drop_queued = self.0.len().saturating_sub(keep_queued);
        self.0.drain(..drop_queued);
        packets
            .into_iter()
            .skip(drop_incoming)
            .for_each(|packet| self.0.push_back(packet));
    }

    fn append_drain(&mut self, packets: &mut Vec<PacketMut>) {
        let new_packets = min(packets.len(), MAX_QUEUED_PER_PEER);
        let drop_incoming = packets.len() - new_packets;
        let keep_queued = MAX_QUEUED_PER_PEER - new_packets;
        let drop_queued = self.0.len().saturating_sub(keep_queued);
        self.0.drain(..drop_queued);
        packets
            .drain(..)
            .skip(drop_incoming)
            .for_each(|packet| self.0.push_back(packet));
    }
}

impl From<Queue> for Vec<PacketMut> {
    fn from(queue: Queue) -> Self {
        queue.0.into()
    }
}

impl IntoIterator for Queue {
    type Item = PacketMut;
    type IntoIter = vec_deque::IntoIter<PacketMut>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

/// State of a peer's session.
enum SessionState {
    /// No active session, packets may be queued for future transmission.
    None(Queue),
    /// Active session available.
    Active {
        recv: Arc<ReceiveSession>,
        recv_prev: Option<Arc<ReceiveSession>>,
        send: Arc<TransmitSession>,
        send_prev: Option<Arc<TransmitSession>>,
        /// Whether *we* were the initiator of the handshake that produced this keypair. Only the
        /// original initiator may trigger a receive-path rekey (Go `keepKeyFreshReceiving` checks
        /// `keypair.isInitiator`); the responder must not, or both sides would initiate
        /// simultaneously (the hazard #20 fixed). Send-path rekey (`needs_rotation`) is unaffected
        /// by this — either side rekeys when *it* sends on a stale keypair.
        is_initiator: bool,
        /// One-shot guard for the receive-path "last minute" rekey, mirroring Go's
        /// `sentLastMinuteHandshake`: set once `keep_key_fresh_receiving` fires for this keypair so a
        /// stream of inbound packets enqueues exactly one handshake, not one per packet. Reset on the
        /// next `activate` (a new keypair).
        last_minute_handshake_sent: bool,
    },
}

impl SessionState {
    /// Take the session state, leaving SessionState::None in its place.
    fn take(&mut self) -> SessionState {
        std::mem::replace(self, SessionState::None(Queue::default()))
    }

    /// Activate the session using the provided send/receive sessions.
    ///
    /// Existing sessions are rotated appropriately. Returns encrypted packets to send to the
    /// peer, if any were queued.
    fn activate(
        &mut self,
        endpoint: &mut EndpointState,
        next: SessionPair,
        is_initiator: bool,
    ) -> Vec<PacketMut> {
        self.activate_arcs(
            endpoint,
            Arc::new(next.send),
            Arc::new(next.recv),
            is_initiator,
        )
    }

    fn activate_arcs(
        &mut self,
        endpoint: &mut EndpointState,
        next_send: Arc<TransmitSession>,
        next_recv: Arc<ReceiveSession>,
        is_initiator: bool,
    ) -> Vec<PacketMut> {
        tracing::trace!(recv_id = ?next_recv.id(), is_initiator, "activating new session");

        match self.take() {
            SessionState::None(queue) => {
                let mut ret: Vec<PacketMut> = queue.into();
                let sealed = next_send.encrypt_slice(&mut ret);
                ret.truncate(sealed);
                *self = SessionState::Active {
                    send: next_send,
                    send_prev: None,
                    recv: next_recv,
                    recv_prev: None,
                    is_initiator,
                    last_minute_handshake_sent: false,
                };
                ret
            }
            SessionState::Active {
                recv,
                mut recv_prev,
                send,
                mut send_prev,
                ..
            } => {
                if let Some(evicted_send) = send_prev.take() {
                    evicted_send.revoke();
                }
                recv_prev.take().inspect(|recv_prev| {
                    recv_prev.revoke();
                    endpoint.ids.remove_session(recv_prev.id());
                });
                *self = SessionState::Active {
                    send: next_send,
                    send_prev: Some(send),
                    recv: next_recv,
                    recv_prev: Some(recv),
                    is_initiator,
                    last_minute_handshake_sent: false,
                };
                vec![]
            }
        }
    }

    /// Whether a receive-path rekey should fire now (Go `keepKeyFreshReceiving`): we were the
    /// handshake **initiator** for this keypair, the keypair is older than the receive rekey
    /// threshold, and we haven't already fired for it. Returns false for a non-initiator (the
    /// responder must never initiate a rekey) or when there is no active session. On a `true`
    /// return it also arms the one-shot guard, so the caller enqueues exactly one handshake.
    fn keep_key_fresh_receiving(&mut self, now: Instant) -> bool {
        if let SessionState::Active {
            send,
            is_initiator: true,
            last_minute_handshake_sent: fired @ false,
            ..
        } = self
            && send.needs_receive_rekey(now)
        {
            *fired = true;
            return true;
        }
        false
    }

    /// Deactivate the session, releasing any active session IDs and revoking shared session arcs.
    fn deactivate(&mut self, endpoint: &mut EndpointState) {
        if let SessionState::Active {
            recv,
            mut recv_prev,
            send,
            mut send_prev,
            ..
        } = self.take()
        {
            send.revoke();
            if let Some(send_prev) = send_prev.take() {
                send_prev.revoke();
            }
            recv.revoke();
            endpoint.ids.remove_session(recv.id());
            recv_prev.as_mut().inspect(|recv_prev| {
                recv_prev.revoke();
                endpoint.ids.remove_session(recv_prev.id());
            });
        }
    }

    /// Encrypt a keepalive packet for transmission.
    ///
    /// Returns None if the session cannot currently transmit.
    fn encrypt_keepalive(&mut self) -> Option<PacketMut> {
        if let SessionState::Active { send, .. } = self
            && !send.expired(Instant::now())
        {
            let mut pkt = ts_packet::pool::acquire_with_headroom_from_slice(16, &[], 16);
            if send.encrypt_slice(core::slice::from_mut(&mut pkt)) == 1 {
                Some(pkt)
            } else {
                None
            }
        } else {
            None
        }
    }

    /// Encrypt one *priority* message for transmission on the CURRENT keypair, or `None` if there
    /// is no keypair that may still send.
    ///
    /// wireguard-go `Peer.SendPriorityMessage` (`device/send.go`), which bails on
    /// `keypair == nil || keypair.sendNonce >= RejectAfterMessages || time.Since(keypair.created) >=
    /// RejectAfterTime` — [`TransmitSession::expired`] is exactly that nonce-or-age pair. Unlike
    /// [`Self::encrypt_or_queue_at`] this never queues and never tears the session down: Go is explicit
    /// that a priority message "is only intended to flow around symmetric session establishment, but
    /// it should never trigger a new session", so a missing or spent keypair simply drops it.
    fn encrypt_priority(&mut self, msg: &[u8]) -> Option<PacketMut> {
        if let SessionState::Active { send, .. } = self
            && !send.expired(Instant::now())
        {
            let mut pkt = ts_packet::pool::acquire_with_headroom_from_slice(16, msg, 32);
            if send.encrypt_slice(core::slice::from_mut(&mut pkt)) == 1 {
                Some(pkt)
            } else {
                None
            }
        } else {
            None
        }
    }

    /// Encrypt packets for transmission.
    ///
    /// Returns the encrypted packets if a session is available, otherwise queues the packets and
    /// returns None to signal that the caller needs to establish a session.
    #[cfg(test)]
    fn encrypt_or_queue(
        &mut self,
        endpoint: &mut EndpointState,
        packets: Vec<PacketMut>,
    ) -> Option<Vec<PacketMut>> {
        self.encrypt_or_queue_at(endpoint, packets, Instant::now())
    }

    fn encrypt_or_queue_at(
        &mut self,
        endpoint: &mut EndpointState,
        mut packets: Vec<PacketMut>,
        now: Instant,
    ) -> Option<Vec<PacketMut>> {
        match self {
            SessionState::None(queue) => {
                queue.append(packets);
                None
            }
            SessionState::Active { send, .. } => {
                if send.expired(now) {
                    // The transmit session has expired. Due to the semantics of session rotation,
                    // if the transmit session has expired, both receive sessions have also expired,
                    // so this tears the whole session down. Route the teardown through
                    // `deactivate()` so the receive session ids are freed from the id map — a plain
                    // `*self = None(..)` would drop the `ReceiveSession`s without reclaiming their
                    // ids, leaking them for the lifetime of the endpoint.
                    self.deactivate(endpoint);
                    *self = SessionState::None(Queue::new_with(packets));
                    return None;
                }
                let sealed = send.encrypt_slice(&mut packets);
                packets.truncate(sealed);
                Some(packets)
            }
        }
    }

    /// Get the receive session matching the given ID, if any (checked at `now`).
    #[cfg(test)]
    fn get_recv(&self, id: SessionId) -> Option<&ReceiveSession> {
        self.get_recv_ref_at(id, Instant::now())
    }

    #[inline]
    fn get_recv_arc_at(&self, id: SessionId, now: Instant) -> Option<Arc<ReceiveSession>> {
        match self {
            SessionState::None(_) => None,
            SessionState::Active {
                recv, recv_prev, ..
            } => {
                if recv.id() == id && !recv.expired(now) && !recv.is_revoked() {
                    Some(Arc::clone(recv))
                } else if let Some(recv_prev) = recv_prev.as_ref()
                    && recv_prev.id() == id
                    && !recv_prev.expired(now)
                    && !recv_prev.is_revoked()
                {
                    Some(Arc::clone(recv_prev))
                } else {
                    None
                }
            }
        }
    }

    #[inline]
    fn has_live_send_arc(&self, target: &Arc<TransmitSession>, now: Instant) -> bool {
        if target.is_revoked() || target.expired(now) {
            return false;
        }
        match self {
            SessionState::None(_) => false,
            SessionState::Active {
                send, send_prev, ..
            } => {
                Arc::ptr_eq(send, target)
                    || send_prev
                        .as_ref()
                        .is_some_and(|prev| Arc::ptr_eq(prev, target) && !prev.expired(now))
            }
        }
    }

    #[inline]
    fn has_live_recv_arc(&self, target: &Arc<ReceiveSession>, now: Instant) -> bool {
        match self {
            SessionState::None(_) => false,
            SessionState::Active {
                recv, recv_prev, ..
            } => {
                (Arc::ptr_eq(recv, target) && !recv.expired(now) && !recv.is_revoked())
                    || recv_prev.as_ref().is_some_and(|prev| {
                        Arc::ptr_eq(prev, target) && !prev.expired(now) && !prev.is_revoked()
                    })
            }
        }
    }

    #[inline]
    fn get_recv_ref_at(&self, id: SessionId, now: Instant) -> Option<&ReceiveSession> {
        match self {
            SessionState::None(_) => None,
            SessionState::Active {
                recv, recv_prev, ..
            } => {
                if recv.id() == id && !recv.expired(now) {
                    Some(recv)
                } else if let Some(recv_prev) = recv_prev.as_ref()
                    && recv_prev.id() == id
                    && !recv_prev.expired(now)
                {
                    Some(recv_prev)
                } else {
                    None
                }
            }
        }
    }

    /// Report whether the transmit side of the session is stale and in need of key rotation.
    ///
    /// Returns true if no session exists.
    fn needs_rotation(&self) -> bool {
        self.needs_rotation_at(Instant::now())
    }

    fn needs_rotation_at(&self, now: Instant) -> bool {
        match self {
            SessionState::None(_) => true,
            SessionState::Active { send, .. } => send.stale(now),
        }
    }
}

/// Tracks and allocates session IDs for peer sessions.
#[derive(Default)]
struct IdMap {
    sessions: HashMap<SessionId, PeerId>,
    // TODO: track recently abandoned session IDs, avoid reusing them for
    // one or two session lifetimes to avoid confusion with reordered packets.
    node_keys: HashMap<NodePublicKey, PeerId>,
    cofactor_ids: HashMap<[u8; 32], PeerId>,
}

impl IdMap {
    /// Return the peer handle for a node public key, if any.
    fn get_by_nodekey(&self, key: &NodePublicKey) -> Option<PeerId> {
        self.node_keys.get(key).copied()
    }

    fn get_by_cofactor(&self, cid: &[u8; 32]) -> Option<PeerId> {
        self.cofactor_ids.get(cid).copied()
    }

    /// Return the peer handle for a session, if any.
    fn get_by_session_id(&self, key: &SessionId) -> Option<&PeerId> {
        self.sessions.get(key)
    }

    /// Add a peer handle for communicating with the given peer pubkey.
    ///
    /// Returns `false` if a peer already exists for the key.
    fn add_peer(&mut self, id: PeerId, key: &NodePublicKey) -> bool {
        if self.node_keys.contains_key(key) {
            return false;
        }

        self.node_keys.insert(*key, id);
        if let Some(cid) = ts_keys::x25519_cofactor_id(&key.to_bytes()) {
            self.cofactor_ids.insert(cid, id);
        }
        true
    }

    /// Allocate a new session ID for communication with the given peer.
    ///
    /// Note that due to key rotation, a peer can have multiple session IDs in use at once.
    fn allocate_session(&mut self, peer: PeerId) -> SessionId {
        loop {
            let ret = SessionId::random();
            if let std::collections::hash_map::Entry::Vacant(e) = self.sessions.entry(ret) {
                e.insert(peer);
                return ret;
            }
        }
    }

    /// Abandon the given session ID.
    ///
    /// Panics in debug builds if the session ID isn't currently in use.
    fn remove_session(&mut self, id: SessionId) {
        let existed = self.sessions.remove(&id).is_some();
        debug_assert!(existed, "session id {id:?} was not in use");
    }

    /// Free both session ids a handshake may own: the in-flight initiator's allocated recv id and
    /// the tentative responder's recv id. A handshake can hold either, both (simultaneous
    /// initiation), or neither, so each slot is freed independently.
    fn remove_handshake_session(&mut self, handshake: &Handshake) {
        if let Some(id) = handshake.initiated_session_id() {
            self.remove_session(id);
        }
        if let Some(id) = handshake.responded_session_id() {
            self.remove_session(id);
        }
    }

    /// Delete the peer handle for the given key.
    ///
    /// Panics in debug builds if there is no peer currently using that key.
    fn remove_peer(&mut self, key: &NodePublicKey) {
        let existed = self.node_keys.remove(key).is_some();
        if let Some(cid) = ts_keys::x25519_cofactor_id(&key.to_bytes()) {
            self.cofactor_ids.remove(&cid);
        }
        debug_assert!(existed, "peer key {key:?} was not in use");
    }
}

struct Peer {
    id: PeerId,
    config: PeerConfig,
    session: SessionState,
    handshake: Handshake,
    last_seen_timestamp: Option<TAI64N>,
    cookie_sender: MACSender,
    keepalive: Option<Handle<Event>>,
    parked_keepalive: Option<Handle<Event>>,
    keepalive_rearm_at: Option<Instant>,
    send_another_keepalive: bool,
    /// Pending persistent-keepalive timer, if a persistent keepalive is configured and a session is
    /// (or was) active. Distinct from `keepalive` (the reactive WireGuard §6.5 keepalive): this one
    /// re-arms unconditionally and fires on a totally idle tunnel. See
    /// [`PeerConfig::persistent_keepalive_interval`].
    persistent_keepalive: Option<Handle<Event>>,
    persistent_keepalive_rearm_at: Option<Instant>,
    /// Pending "stopped hearing back" handshake timer (wireguard-go `peer.timers.newHandshake`, armed
    /// by `timersDataSent`). After we send an authenticated data packet we expect to hear *something*
    /// authenticated back within `KEEPALIVE_TIMEOUT + REKEY_TIMEOUT` (~15s); if not, the path has
    /// silently broken (peer reboot / NAT remap / route flap) and we re-initiate a handshake rather
    /// than waiting out `REJECT_AFTER_TIME` (180s). Cancelled on ANY authenticated packet received
    /// (the Go `timersAnyAuthenticatedPacketReceived` `Del()`). Distinct from `keepalive` (reactive,
    /// inbound-armed) and the handshake-retransmit timer (`HandshakeTimeout`, retransmits an
    /// *in-flight* initiation): this one covers a send-active / receive-silent session that neither
    /// of those recovers promptly. See [`new_handshake_delay`].
    new_handshake: Option<Handle<Event>>,
    parked_new_handshake: Option<Handle<Event>>,
    new_handshake_rearm_at: Option<Instant>,
    /// Consecutive failed handshake-initiation retransmits for the current attempt (Go wireguard-go
    /// `peer.timers.handshakeAttempts`). Incremented each time `REKEY_TIMEOUT` fires with no
    /// response; reset to 0 when a *fresh* (non-retry) handshake is started or a handshake completes.
    /// Once it exceeds [`MAX_TIMER_HANDSHAKES`] the peer gives up retransmitting (see
    /// [`Peer::handshake_timeout`]) rather than re-initiating every `REKEY_TIMEOUT` forever.
    handshake_attempts: u32,
    /// Precomputed static-static X25519 shared secret (`ss = DH(S_our, S_peer)`) enabling
    /// symmetric verification of `timestamp_sealed` before classifying a peer as
    /// `PeerThrottled` (`[H-05]`).
    static_shared: Option<zeroize::Zeroizing<[u8; 32]>>,
    /// Per-peer responder handshake-initiation millitoken bucket (`burst = 8`, `refill = 5/s`)
    /// throttling sustained initiation floods even when the sender holds a valid `mac2` cookie (`[M-11]`).
    handshake_recv_tokens_mt: u32,
    last_handshake_recv_refill: Option<Instant>,
    /// Per-transport-origin pre-DH, `mac2`-verified, and `CookieReply` gates (`[H-06]`, `[M-04]`):
    /// `[0]` unauthenticated UDP, `[1]` authenticated relay/DERP.
    origins: [OriginPreDhBuckets; 2],
}

fn compute_static_shared(
    my_private: &ts_keys::NodePrivateKey,
    peer_public: &NodePublicKey,
) -> Option<zeroize::Zeroizing<[u8; 32]>> {
    let ss = x25519_dalek::StaticSecret::from(my_private)
        .diffie_hellman(&x25519_dalek::PublicKey::from(peer_public.to_bytes()));
    ss.was_contributory()
        .then(|| zeroize::Zeroizing::new(*ss.as_bytes()))
}

impl Peer {
    fn new(id: PeerId, config: PeerConfig, my_private: &ts_keys::NodePrivateKey) -> Self {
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

    fn has_bad_init_token(
        &mut self,
        verified_mac2: bool,
        authenticated_origin: bool,
        now: Instant,
    ) -> bool {
        self.origins[usize::from(authenticated_origin)].has_bad_init_token(verified_mac2, now)
    }

    fn take_bad_init_token(&mut self, verified_mac2: bool, authenticated_origin: bool) {
        self.origins[usize::from(authenticated_origin)].take_bad_init_token(verified_mac2);
    }

    fn has_replay_init_token(
        &mut self,
        verified_mac2: bool,
        authenticated_origin: bool,
        now: Instant,
    ) -> bool {
        self.origins[usize::from(authenticated_origin)].has_replay_init_token(verified_mac2, now)
    }

    fn take_replay_init_token(&mut self, verified_mac2: bool, authenticated_origin: bool) {
        self.origins[usize::from(authenticated_origin)].take_replay_init_token(verified_mac2);
    }

    fn has_bad_resp_token(
        &mut self,
        verified_mac2: bool,
        authenticated_origin: bool,
        now: Instant,
    ) -> bool {
        self.origins[usize::from(authenticated_origin)].has_bad_resp_token(verified_mac2, now)
    }

    fn take_bad_resp_token(&mut self, verified_mac2: bool, authenticated_origin: bool) {
        self.origins[usize::from(authenticated_origin)].take_bad_resp_token(verified_mac2);
    }

    fn try_take_cookie_reply_token(&mut self, authenticated_origin: bool, now: Instant) -> bool {
        self.origins[usize::from(authenticated_origin)].try_take_cookie_reply_token(now)
    }

    /// Non-consuming check whether the per-peer initiation bucket currently holds a token (`[H-08]`).
    fn has_handshake_tokens(&mut self, now: Instant) -> bool {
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
    fn arm_new_handshake(&mut self, scheduler: &mut Scheduler<Event>) {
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

    fn cancel_keepalive(&mut self) {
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
    fn persistent_keepalive_range(arm_at: Instant, interval: Duration) -> TimeRange {
        let deadline = arm_at + interval;
        let lead = Duration::from_secs(1).min(interval / 4);
        TimeRange::new(
            deadline.checked_sub(lead).unwrap_or(arm_at).max(arm_at),
            deadline,
        )
    }

    /// (Re)arm the persistent-keepalive timer for this peer's configured interval, deferring
    /// scheduler mutation while an existing handle is still pending so active outbound traffic
    /// incurs zero per-batch `Arc` allocations or scheduler mutex locks.
    fn arm_persistent_keepalive(&mut self, scheduler: &mut Scheduler<Event>) {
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

    fn send(
        &mut self,
        endpoint: &mut EndpointState,
        packets: Vec<PacketMut>,
        out: &mut impl QueueToPeer,
    ) {
        self.send_at(endpoint, Instant::now(), packets, out);
    }

    fn send_at(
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
    fn send_priority_message(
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

    fn finish_handshake_response(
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

    fn recv_transport_data(
        &mut self,
        endpoint: &mut EndpointState,
        session_id: SessionId,
        packets: Vec<PacketMut>,
        out: &mut impl RecvSink,
    ) {
        self.recv_transport_data_at(endpoint, session_id, packets, Instant::now(), out);
    }

    fn finish_authenticated_transport_recv(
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
            out.note_authenticated_peer(self.id, p.direct_udp_src());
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

    fn finish_confirmed_responder_recv(
        &mut self,
        endpoint: &mut EndpointState,
        tentative: ArcSessionPair,
        packets: Vec<PacketMut>,
        out: &mut impl RecvSink,
    ) {
        self.cancel_new_handshake();

        let data_received = packets.iter().any(|p| !p.as_ref().is_empty());
        for p in &packets {
            out.note_authenticated_peer(self.id, p.direct_udp_src());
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

    fn recv_transport_data_at(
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

    fn respond_to_handshake(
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
    fn new_handshake_timeout(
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

    fn handshake_timeout(&mut self, endpoint: &mut EndpointState, out: &mut EventResult) {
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

    fn send_keepalive(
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
    fn send_persistent_keepalive(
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

    fn shutdown(&mut self, endpoint: &mut EndpointState) {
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
    fn start_handshake(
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

#[derive(Clone, Copy)]
struct SendBatchJob {
    peer_id: PeerId,
    batch_idx: usize,
    start_nonce: u64,
    count: usize,
}

/// Two-phase single-peer outbound preparation result allowing AEAD sealing outside the
/// [`Endpoint`] lock.
pub enum PreparedSendSingle {
    /// Active, non-expired transmit session ready for lock-free [`TransmitSession::seal_prepared_slice`].
    Ready {
        session: Arc<TransmitSession>,
        start_nonce: u64,
        count: usize,
        packets: Vec<PacketMut>,
    },
    /// Cold-start peer accepted/queued `packets` synchronously under lock (returning any emitted handshake).
    Immediate(Vec<PacketMut>),
    /// Unknown peer: `packets` were zeroized and dropped without queueing.
    Dropped,
}

/// Per-peer nonce reservation and [`TransmitSession`] handle for lock-free multi-peer sealing.
#[derive(Clone)]
pub struct PreparedBatchJob {
    pub peer_id: PeerId,
    pub batch_idx: usize,
    pub session: Arc<TransmitSession>,
    pub start_nonce: u64,
    pub count: usize,
}

/// Two-phase single-session inbound preparation result allowing AEAD decryption and
/// [`ReceiveSession`] replay-window updates outside the [`Endpoint`] lock.
pub enum PreparedRecvSingle {
    /// Active or tentative non-expired receive session ready for [`ReceiveSession::decrypt_shared`].
    Active {
        target_peer_id: PeerId,
        session: Arc<ReceiveSession>,
        tentative: bool,
        packets: Vec<PacketMut>,
    },
    /// Completed synchronously under lock (unknown/cross-peer/expired drop).
    Completed(FastRecvResult),
}

/// Validated per-session transport-data batch ready for unlocked [`ReceiveSession::decrypt_shared`].
pub struct PreparedRecvBucket {
    pub target_peer_id: PeerId,
    pub session: Arc<ReceiveSession>,
    pub tentative: bool,
    pub packets: Vec<PacketMut>,
}

/// Maximum `CookieReply` (`type == 3`, 64 bytes) frames processed in a single mixed inbound batch
/// so forged 64-byte type-3 floods cannot burn 128 XChaCha20-Poly1305 opens under `Endpoint`.
const MAX_COOKIE_REPLIES_PER_BATCH: usize = 2;

/// Maximum matching `HandshakeResponse` (`type == 2`, 92 bytes) frames processed per mixed batch.
const MAX_HANDSHAKE_RESPONSES_PER_BATCH: usize = 4;

/// Maximum non-replayed `HandshakeInitiation` (`type == 1`, 148 bytes) frames processed per mixed batch.
const MAX_HANDSHAKE_INITS_PER_BATCH: usize = 16;

/// Minimum wire length of a WireGuard `TransportData` packet (`16 B` header + `16 B` Poly1305 tag).
const MIN_TRANSPORT_DATA_WIRE_LEN: usize = 32;

/// Lock-free wire classification of an inbound WireGuard datagram before acquiring [`Endpoint`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InboundFrameKind {
    /// Transport data frame (`type == 4`, `len >= 32`) carrying its 32-bit `receiver_id`.
    TransportData(u32),
    /// `HandshakeInitiation` (`type == 1`, `148 B`) passing `mac1` verification.
    HandshakeInitiation,
    /// `HandshakeResponse` (`type == 2`, `92 B`) passing `mac1` verification, with its `receiver_id`.
    HandshakeResponse(u32),
    /// Well-formed `CookieReply` (`type == 3`, `64 B`, `_reserved == [0, 0, 0]`) with its `receiver_id`.
    CookieReply(u32),
    /// Malformed WireGuard frame or `HandshakeInitiation` / `HandshakeResponse` failing `mac1`.
    Drop,
}

/// Classify and `mac1`-prefilter an inbound WireGuard datagram outside the [`Endpoint`] lock so
/// malformed or blind spoofed handshake floods never contend with outbound encryption.
#[inline]
pub fn prefilter_inbound_packet(mac_receiver: &MACReceiver, pkt: &[u8]) -> InboundFrameKind {
    match Message::try_from(pkt) {
        Ok(Message::TransportDataHeader(hdr)) => {
            if pkt.len() < MIN_TRANSPORT_DATA_WIRE_LEN {
                InboundFrameKind::Drop
            } else {
                InboundFrameKind::TransportData(hdr.receiver_id.into())
            }
        }
        Ok(Message::HandshakeInitiation(init)) => {
            if mac_receiver.verify_macs(init.as_bytes()) {
                InboundFrameKind::HandshakeInitiation
            } else {
                InboundFrameKind::Drop
            }
        }
        Ok(Message::HandshakeResponse(resp)) => {
            if mac_receiver.verify_macs(resp.as_bytes()) {
                InboundFrameKind::HandshakeResponse(resp.receiver_id.into())
            } else {
                InboundFrameKind::Drop
            }
        }
        Ok(Message::CookieReply(cookie)) => {
            if cookie._reserved == [0, 0, 0] {
                InboundFrameKind::CookieReply(cookie.receiver_id.into())
            } else {
                InboundFrameKind::Drop
            }
        }
        Err(()) => InboundFrameKind::Drop,
    }
}

#[derive(Clone, Copy)]
enum RecvBucketPlan {
    Skip,
    NeedsConfirm {
        target_peer_id: PeerId,
    },
    Active {
        target_peer_id: PeerId,
        state_offset: usize,
        pkt_count: usize,
        candidate_count: usize,
        candidate_bytes: usize,
    },
}

const INLINE_PARALLEL_ITEMS: usize = 256;
const MAX_RETAINED_BATCH_JOBS: usize = 256;
const MAX_RETAINED_SESSION_BUCKETS: usize = 128;
const MAX_RETAINED_RECV_STATES: usize = 1024;

/// A WireGuard endpoint capable of communicating with multiple remote peers.
pub struct Endpoint {
    state: EndpointState,
    peers: HashMap<PeerId, Peer>,
}

struct EndpointState {
    my_key: NodeKeyPair,
    my_cofactor_id: Option<[u8; 32]>,

    my_cookie: MACReceiver,
    /// Responder-side cookie issuance, consulted only while [`HandshakeLoad`] says we are under
    /// load. Idle (and holding no secret at all) on a normally-loaded node.
    cookies: CookieGenerator,
    /// Arrival counter for inbound handshake initiations: the under-load signal that decides
    /// whether an initiation has to carry a valid `mac2`.
    /// Per-origin initiation rate monitors (`[0]` unauthenticated UDP, `[1]` authenticated
    /// relay/DERP) so UDP floods never force authenticated DERP handshakes into `under_load`
    /// (`[M-04]`).
    loads: [HandshakeLoad; 2],
    /// Rate limiter for unattributed (`from == None`) handshakes when `under_load` (`[H-08]`, `[L-05]`).
    unattributed_under_load_mt: u32,
    unattributed_under_load_refill: Option<Instant>,
    /// Rate limiter for failed unattributed (`from == None`) initiation `es` DH attempts (`[H-05]`).
    unattributed_init_mt: u32,
    unattributed_init_refill: Option<Instant>,
    /// Rate limiter for replayed unattributed (`from == None`) initiation DH attempts (`[H-10]`).
    unattributed_replay_init_mt: u32,
    unattributed_replay_init_refill: Option<Instant>,
    /// Dedicated rate limiter for unverified cross-peer `HandshakeResponse` frames so cross-peer
    /// `Some(origin_id)` floods cannot starve genuinely unattributed `from == None` traffic.
    cross_peer_resp_mt: u32,
    cross_peer_resp_refill: Option<Instant>,
    /// Ring buffer of the last 512 accepted initiation BLAKE2s digests covering
    /// `(my_pub, ephemeral_pub, static_pub_sealed, timestamp_sealed)` — excluding malleable
    /// `sender_id` so exact replays with mutated `sender_id` are dropped pre-DH (`[H-06]`).
    recent_init_digests: Box<[[u8; 16]; 512]>,
    recent_init_set: std::collections::HashSet<[u8; 16]>,
    recent_init_digest_pos: usize,
    recent_init_digest_len: usize,
    ids: IdMap,
    timestamps: TAI64NClock,
    scheduler: Scheduler<Event>,
    send_jobs: Vec<SendBatchJob>,
    recv_session_buckets: Vec<(SessionId, Vec<PacketMut>)>,
    recv_bucket_plans: Vec<RecvBucketPlan>,
    recv_slot_states: Vec<PackedSlotState>,
    #[cfg(test)]
    multi_peer_parallel_sends: usize,
    #[cfg(test)]
    multi_session_parallel_recvs: usize,
    #[cfg(test)]
    single_bucket_parallel_recvs: usize,
}

impl EndpointState {
    fn allow_unattributed_under_load(&mut self, now: Instant) -> bool {
        refill_mt(
            &mut self.unattributed_under_load_mt,
            &mut self.unattributed_under_load_refill,
            now,
            16_000,
            8,
        );
        if self.unattributed_under_load_mt < 1_000 {
            return false;
        }
        self.unattributed_under_load_mt -= 1_000;
        true
    }

    fn has_unattributed_init_token(&mut self, now: Instant) -> bool {
        refill_mt(
            &mut self.unattributed_init_mt,
            &mut self.unattributed_init_refill,
            now,
            32_000,
            16,
        );
        self.unattributed_init_mt >= 1_000
    }

    fn take_unattributed_init_token(&mut self) {
        self.unattributed_init_mt = self.unattributed_init_mt.saturating_sub(1_000);
    }

    fn has_unattributed_replay_init_token(&mut self, now: Instant) -> bool {
        refill_mt(
            &mut self.unattributed_replay_init_mt,
            &mut self.unattributed_replay_init_refill,
            now,
            16_000,
            8,
        );
        self.unattributed_replay_init_mt >= 1_000
    }

    fn take_unattributed_replay_init_token(&mut self) {
        self.unattributed_replay_init_mt = self.unattributed_replay_init_mt.saturating_sub(1_000);
    }

    fn has_cross_peer_resp_token(&mut self, now: Instant) -> bool {
        refill_mt(
            &mut self.cross_peer_resp_mt,
            &mut self.cross_peer_resp_refill,
            now,
            32_000,
            16,
        );
        self.cross_peer_resp_mt >= 1_000
    }

    fn take_cross_peer_resp_token(&mut self) {
        self.cross_peer_resp_mt = self.cross_peer_resp_mt.saturating_sub(1_000);
    }

    fn init_replay_digest(&self, init: &crate::messages::HandshakeInitiation) -> [u8; 16] {
        use blake2::{Blake2s256, Digest};
        let mut h = Blake2s256::new();
        h.update(b"keelscale-wg-init-replay-v1");
        h.update(self.my_key.public.as_bytes());
        h.update(init.ephemeral_pub);
        h.update(init.static_pub_sealed);
        h.update(init.timestamp_sealed);
        let full = h.finalize();
        let mut out = [0u8; 16];
        out.copy_from_slice(&full[..16]);
        out
    }

    #[inline]
    fn seen_init_digest(&self, digest: &[u8; 16]) -> bool {
        self.recent_init_set.contains(digest)
    }

    fn record_init_digest(&mut self, digest: [u8; 16]) {
        if !self.recent_init_set.insert(digest) {
            return;
        }
        if self.recent_init_digest_len == self.recent_init_digests.len() {
            let evicted = self.recent_init_digests[self.recent_init_digest_pos];
            self.recent_init_set.remove(&evicted);
        }
        self.recent_init_digests[self.recent_init_digest_pos] = digest;
        self.recent_init_digest_pos =
            (self.recent_init_digest_pos + 1) % self.recent_init_digests.len();
        self.recent_init_digest_len =
            (self.recent_init_digest_len + 1).min(self.recent_init_digests.len());
    }

    fn clear_init_digests(&mut self) {
        self.recent_init_set.clear();
        self.recent_init_digest_pos = 0;
        self.recent_init_digest_len = 0;
    }
}

impl Endpoint {
    /// Construct a new endpoint with the given keypair.
    pub fn new(my_key: NodeKeyPair) -> Self {
        // Derive the cookie receiver from the public key BEFORE moving `my_key` into the state:
        // `NodeKeyPair` is no longer `Copy` (it holds a zeroize-on-drop private key), so the
        // field move would otherwise invalidate the `&my_key.public` borrow. The public key IS
        // `Copy`, so this just copies the 32 public bytes out.
        let my_cookie = MACReceiver::new(&my_key.public);
        let cookies = CookieGenerator::new(&my_key.public);
        let my_cofactor_id = ts_keys::x25519_cofactor_id(&my_key.public.to_bytes());
        Self {
            state: EndpointState {
                my_key,
                my_cofactor_id,
                my_cookie,
                cookies,
                loads: Default::default(),
                unattributed_under_load_mt: 16_000,
                unattributed_under_load_refill: None,
                unattributed_init_mt: 32_000,
                unattributed_init_refill: None,
                unattributed_replay_init_mt: 16_000,
                unattributed_replay_init_refill: None,
                cross_peer_resp_mt: 32_000,
                cross_peer_resp_refill: None,
                recent_init_digests: Box::new([[0u8; 16]; 512]),
                recent_init_set: std::collections::HashSet::with_capacity(512),
                recent_init_digest_pos: 0,
                recent_init_digest_len: 0,
                ids: Default::default(),
                timestamps: Default::default(),
                scheduler: Default::default(),
                send_jobs: Vec::new(),
                recv_session_buckets: Vec::new(),
                recv_bucket_plans: Vec::new(),
                recv_slot_states: Vec::new(),
                #[cfg(test)]
                multi_peer_parallel_sends: 0,
                #[cfg(test)]
                multi_session_parallel_recvs: 0,
                #[cfg(test)]
                single_bucket_parallel_recvs: 0,
            },
            peers: HashMap::new(),
        }
    }

    /// Return this endpoint's current static WireGuard public key.
    pub fn node_public_key(&self) -> NodePublicKey {
        self.state.my_key.public
    }

    /// Return a copy of this endpoint's current `mac1` verifier for lock-free inbound prefiltering.
    #[inline]
    pub fn mac_receiver(&self) -> MACReceiver {
        self.state.my_cookie
    }

    /// Phase 1 of lock-split single-peer TX: reserve nonces and clone the active
    /// [`TransmitSession`], or complete cold-start queueing/handshake initiation inline.
    pub fn prepare_send_single(
        &mut self,
        peer_id: PeerId,
        packets: Vec<PacketMut>,
        now: Instant,
    ) -> PreparedSendSingle {
        let Some(peer) = self.peers.get_mut(&peer_id) else {
            tracing::warn!(?peer_id, "no peer stored for id");
            crate::session::zeroize_and_recycle_vec(packets);
            return PreparedSendSingle::Dropped;
        };
        if let SessionState::Active { send, .. } = &peer.session
            && !send.expired(now)
            && !send.is_revoked()
        {
            let (start_nonce, count) = send.reserve_nonces(packets.len());
            return PreparedSendSingle::Ready {
                session: Arc::clone(send),
                start_nonce,
                count,
                packets,
            };
        }
        let mut single = SinglePeerOut {
            target: peer_id,
            packets: Vec::new(),
        };
        peer.send_at(&mut self.state, now, packets, &mut single);
        PreparedSendSingle::Immediate(single.packets)
    }

    /// Phase 3 of lock-split single-peer TX: enforce revocation & live-ownership fence, update
    /// keepalive / `new_handshake` timers, and append a rotation handshake initiation if stale.
    /// Returns `true` iff `session` was still live and accepted.
    pub fn commit_send_single(
        &mut self,
        peer_id: PeerId,
        session: &Arc<TransmitSession>,
        packets: &mut Vec<PacketMut>,
        now: Instant,
    ) -> bool {
        if session.is_revoked() {
            crate::session::zeroize_and_recycle_tail(packets, 0);
            return false;
        }
        let Some(peer) = self.peers.get_mut(&peer_id) else {
            crate::session::zeroize_and_recycle_tail(packets, 0);
            return false;
        };
        if !peer.session.has_live_send_arc(session, now) {
            crate::session::zeroize_and_recycle_tail(packets, 0);
            return false;
        }
        if !packets.is_empty() {
            peer.cancel_keepalive();
            peer.arm_persistent_keepalive(&mut self.state.scheduler);
            peer.arm_new_handshake(&mut self.state.scheduler);
        }
        if !peer.handshake.is_active() && peer.session.needs_rotation_at(now) {
            let mut out = PeerVecOut {
                target: peer_id,
                packets,
            };
            peer.start_handshake(&mut self.state, &mut out, false);
        }
        true
    }

    /// Phase 1 of lock-split multi-peer TX: reserve nonces across all active peers into caller-owned
    /// `jobs` (`Some((total_pkts, total_work))`), or complete inline (`None`) for `<= 1` / duplicate peers,
    /// recording peers whose packets were accepted/queued inline into `accepted_peers`.
    pub fn prepare_send_batch(
        &mut self,
        now: Instant,
        batches: &mut [(PeerId, Vec<PacketMut>)],
        jobs: &mut Vec<PreparedBatchJob>,
        accepted_peers: &mut Vec<PeerId>,
    ) -> Option<(usize, usize)> {
        jobs.clear();
        accepted_peers.clear();
        if batches.len() <= 1 {
            for (pid, _) in batches.iter() {
                if self.peers.contains_key(pid) {
                    accepted_peers.push(*pid);
                }
            }
            self.send_batch_at(now, batches);
            return None;
        }
        let has_dup_peers = batches
            .iter()
            .enumerate()
            .any(|(i, (pid, _))| batches[..i].iter().any(|(prev, _)| prev == pid));
        if has_dup_peers {
            for (pid, _) in batches.iter() {
                if self.peers.contains_key(pid) && !accepted_peers.contains(pid) {
                    accepted_peers.push(*pid);
                }
            }
            self.send_batch_at(now, batches);
            return None;
        }

        let mut total_pkts = 0usize;
        let mut total_work = 0usize;
        for (batch_idx, (peer_id, pkts)) in batches.iter_mut().enumerate() {
            let Some(peer) = self.peers.get_mut(peer_id) else {
                tracing::warn!(?peer_id, "no peer stored for id");
                crate::session::zeroize_and_recycle_tail(pkts, 0);
                continue;
            };
            match &mut peer.session {
                SessionState::None(queue) => {
                    accepted_peers.push(*peer_id);
                    queue.append_drain(pkts);
                    if !peer.handshake.is_active() && peer.session.needs_rotation_at(now) {
                        let mut out = PeerVecOut {
                            target: *peer_id,
                            packets: pkts,
                        };
                        peer.start_handshake(&mut self.state, &mut out, false);
                    }
                }
                SessionState::Active { send, .. } => {
                    if send.expired(now) || send.is_revoked() {
                        accepted_peers.push(*peer_id);
                        peer.session.deactivate(&mut self.state);
                        let mut queue = Queue::default();
                        queue.append_drain(pkts);
                        peer.session = SessionState::None(queue);
                        if !peer.handshake.is_active() && peer.session.needs_rotation_at(now) {
                            let mut out = PeerVecOut {
                                target: *peer_id,
                                packets: pkts,
                            };
                            peer.start_handshake(&mut self.state, &mut out, false);
                        }
                        continue;
                    }
                    let (start_nonce, count) = send.reserve_nonces(pkts.len());
                    if count < pkts.len() {
                        crate::session::zeroize_and_recycle_tail(pkts, count);
                    }
                    total_pkts = total_pkts.saturating_add(count);
                    total_work = total_work.saturating_add(batch_effective_work(&pkts[..count]));
                    jobs.push(PreparedBatchJob {
                        peer_id: *peer_id,
                        batch_idx,
                        session: Arc::clone(send),
                        start_nonce,
                        count,
                    });
                }
            }
        }
        if jobs.is_empty() {
            None
        } else {
            Some((total_pkts, total_work))
        }
    }

    /// Phase 2 of lock-split multi-peer TX: seal all prepared peer batches completely outside the
    /// [`Endpoint`] lock, flattening multi-peer AEAD work across [`CryptoPool`].
    pub fn seal_prepared_batch(
        batches: &mut [(PeerId, Vec<PacketMut>)],
        jobs: &[PreparedBatchJob],
        total_pkts: usize,
        total_work: usize,
    ) -> (bool, bool) {
        let mut parallel_ran = false;
        let mut any_err = false;
        if jobs.len() >= 2
            && total_pkts >= PARALLEL_AEAD_THRESHOLD
            && let Some(pool) = CryptoPool::get()
            && pool.should_parallelize(total_pkts, total_work)
        {
            parallel_ran = true;
            let err_flag = AtomicBool::new(false);
            if total_pkts <= INLINE_PARALLEL_ITEMS {
                let mut inline_items: [Option<(&TransmitSession, u64, &mut PacketMut)>;
                    INLINE_PARALLEL_ITEMS] = [const { None }; INLINE_PARALLEL_ITEMS];
                let mut item_count = 0usize;
                let mut job_cursor = 0usize;
                for (batch_idx, (_peer_id, pkts)) in batches.iter_mut().enumerate() {
                    if job_cursor >= jobs.len() || jobs[job_cursor].batch_idx != batch_idx {
                        continue;
                    }
                    let job = &jobs[job_cursor];
                    job_cursor += 1;
                    if job.session.is_revoked() {
                        crate::session::zeroize_and_recycle_tail(pkts, 0);
                        continue;
                    }
                    let send: &TransmitSession = &job.session;
                    let (active_pkts, _) = pkts.split_at_mut(job.count);
                    for (offset, pkt) in active_pkts.iter_mut().enumerate() {
                        inline_items[item_count] =
                            Some((send, job.start_nonce + offset as u64, pkt));
                        item_count += 1;
                    }
                }
                pool.for_each_mut_with_work(
                    &mut inline_items[..item_count],
                    total_work,
                    |_, slot| {
                        if let Some((send, counter, pkt)) = slot.as_mut()
                            && !send.seal_at(*counter, pkt)
                        {
                            err_flag.store(true, Ordering::Relaxed);
                        }
                    },
                );
            } else {
                let mut heap_items: Vec<(&TransmitSession, u64, &mut PacketMut)> =
                    Vec::with_capacity(total_pkts);
                let mut job_cursor = 0usize;
                for (batch_idx, (_peer_id, pkts)) in batches.iter_mut().enumerate() {
                    if job_cursor >= jobs.len() || jobs[job_cursor].batch_idx != batch_idx {
                        continue;
                    }
                    let job = &jobs[job_cursor];
                    job_cursor += 1;
                    if job.session.is_revoked() {
                        crate::session::zeroize_and_recycle_tail(pkts, 0);
                        continue;
                    }
                    let send: &TransmitSession = &job.session;
                    let (active_pkts, _) = pkts.split_at_mut(job.count);
                    for (offset, pkt) in active_pkts.iter_mut().enumerate() {
                        heap_items.push((send, job.start_nonce + offset as u64, pkt));
                    }
                }
                pool.for_each_mut_with_work(&mut heap_items, total_work, |_, (send, counter, pkt)| {
                    if !send.seal_at(*counter, pkt) {
                        err_flag.store(true, Ordering::Relaxed);
                    }
                });
            }
            any_err = err_flag.load(Ordering::Relaxed);
        }

        if !parallel_ran {
            for job in jobs {
                let pkts = &mut batches[job.batch_idx].1;
                if job.session.is_revoked() {
                    crate::session::zeroize_and_recycle_tail(pkts, 0);
                    continue;
                }
                let sealed = job
                    .session
                    .seal_reserved_slice(job.start_nonce, &mut pkts[..job.count]);
                pkts.truncate(sealed);
            }
        }
        (parallel_ran, any_err)
    }

    /// Phase 3 of lock-split multi-peer TX: enforce revocation & live-ownership fences, update
    /// timers, trigger stale session rotations, and clear `jobs` while preserving its capacity.
    pub fn commit_send_batch(
        &mut self,
        now: Instant,
        batches: &mut [(PeerId, Vec<PacketMut>)],
        jobs: &mut Vec<PreparedBatchJob>,
        accepted_peers: &mut Vec<PeerId>,
        parallel_ran: bool,
        any_err: bool,
    ) {
        #[cfg(test)]
        if parallel_ran {
            self.state.multi_peer_parallel_sends += 1;
        }
        for job in jobs.drain(..) {
            let pkts = &mut batches[job.batch_idx].1;
            if job.session.is_revoked() {
                crate::session::zeroize_and_recycle_tail(pkts, 0);
                continue;
            }
            if parallel_ran && any_err {
                let sealed = compact_sealed(&mut pkts[..job.count]);
                pkts.truncate(sealed);
            }
            let Some(peer) = self.peers.get_mut(&job.peer_id) else {
                crate::session::zeroize_and_recycle_tail(pkts, 0);
                continue;
            };
            if !peer.session.has_live_send_arc(&job.session, now) {
                crate::session::zeroize_and_recycle_tail(pkts, 0);
                continue;
            }
            accepted_peers.push(job.peer_id);
            if !pkts.is_empty() {
                peer.cancel_keepalive();
                peer.arm_persistent_keepalive(&mut self.state.scheduler);
                peer.arm_new_handshake(&mut self.state.scheduler);
            }
            if !peer.handshake.is_active() && peer.session.needs_rotation_at(now) {
                let mut out = PeerVecOut {
                    target: job.peer_id,
                    packets: pkts,
                };
                peer.start_handshake(&mut self.state, &mut out, false);
            }
        }
    }

    /// Phase 1 of lock-split single-session RX: resolve `raw_session_id` to an active
    /// [`ReceiveSession`] handle for unlocked AEAD decryption, or complete tentative confirmation
    /// / drops inline.
    pub fn prepare_recv_single_session(
        &mut self,
        from: Option<PeerId>,
        authenticated_origin: bool,
        raw_session_id: u32,
        packets: Vec<PacketMut>,
        now: Instant,
    ) -> PreparedRecvSingle {
        let session_id = SessionId::from(raw_session_id);
        let ret = FastRecvResult::default();
        let Some(&target_peer_id) = self.state.ids.get_by_session_id(&session_id) else {
            tracing::debug!(?session_id, "session not found");
            ts_packet::pool::recycle_packet_vec(packets);
            return PreparedRecvSingle::Completed(ret);
        };
        if authenticated_origin && from.is_some_and(|origin_id| origin_id != target_peer_id) {
            tracing::trace!(
                ?from,
                ?target_peer_id,
                "dropping cross-peer authenticated transport data"
            );
            ts_packet::pool::recycle_packet_vec(packets);
            return PreparedRecvSingle::Completed(ret);
        }
        let Some(peer) = self.peers.get_mut(&target_peer_id) else {
            tracing::warn!(?target_peer_id, "no peer found");
            ts_packet::pool::recycle_packet_vec(packets);
            return PreparedRecvSingle::Completed(ret);
        };
        if let Some(session) = peer.session.get_recv_arc_at(session_id, now) {
            return PreparedRecvSingle::Active {
                target_peer_id,
                session,
                tentative: false,
                packets,
            };
        }
        if let Some(session) = peer.handshake.tentative_recv_arc_at(session_id, now) {
            return PreparedRecvSingle::Active {
                target_peer_id,
                session,
                tentative: true,
                packets,
            };
        }
        ts_packet::pool::recycle_packet_vec(packets);
        PreparedRecvSingle::Completed(ret)
    }

    /// Phase 3 of lock-split single-session RX: enforce revocation & live-ownership fence, promote
    /// tentative responder handshakes if applicable, and update receive-side keepalive / rekey timers.
    pub fn commit_recv_single_session(
        &mut self,
        target_peer_id: PeerId,
        session: &Arc<ReceiveSession>,
        tentative: bool,
        decrypted: Vec<PacketMut>,
        now: Instant,
    ) -> FastRecvResult {
        let mut ret = FastRecvResult::default();
        if decrypted.is_empty() || session.is_revoked() {
            crate::session::zeroize_and_recycle_vec(decrypted);
            return ret;
        }
        let Some(peer) = self.peers.get_mut(&target_peer_id) else {
            crate::session::zeroize_and_recycle_vec(decrypted);
            return ret;
        };
        if tentative
            && let Some(confirmed) = peer.handshake.take_confirmed_tentative(session, now)
        {
            peer.finish_confirmed_responder_recv(&mut self.state, confirmed, decrypted, &mut ret);
            return ret;
        }
        if !peer.session.has_live_recv_arc(session, now) {
            crate::session::zeroize_and_recycle_vec(decrypted);
            return ret;
        }
        peer.finish_authenticated_transport_recv(&mut self.state, decrypted, now, &mut ret);
        ret
    }

    /// Phase 1 of lock-split mixed/multi-session RX: under a single [`Endpoint`] lock, cap
    /// `CookieReply` frames, run any `ControlAllowed` frames first (so a mid-batch
    /// `HandshakeResponse` activates its new session immediately), and validate/group only live
    /// transport-data sessions into [`PreparedRecvBucket`]s while recycling unknown/expired/forged
    /// `receiver_id` frames with zero bucket allocations.
    pub fn prepare_recv_mixed(
        &mut self,
        from: Option<PeerId>,
        authenticated_origin: bool,
        mut packets: Vec<PacketMut>,
        kinds: &[InboundFrameKind],
        now: Instant,
    ) -> (FastRecvResult, Vec<PreparedRecvBucket>) {
        const INLINE_DATA_SIDS: usize = 128;
        let surviving = packets.len().min(kinds.len());
        let mut control_pkts: Vec<PacketMut> = Vec::new();
        let mut cookie_replies = 0usize;
        let mut handshake_resps = 0usize;
        let mut handshake_inits = 0usize;
        let mut data_pkts: Vec<PacketMut> = Vec::new();
        let mut stack_sids = [0u32; INLINE_DATA_SIDS];
        let mut heap_sids: Vec<u32> = if surviving > INLINE_DATA_SIDS {
            Vec::with_capacity(surviving)
        } else {
            Vec::new()
        };
        let mut data_count = 0usize;

        for (pkt, &kind) in packets.drain(..surviving).zip(kinds[..surviving].iter()) {
            match kind {
                InboundFrameKind::CookieReply(raw_sid) => {
                    let sid = SessionId::from(raw_sid);
                    let valid_cookie_target = cookie_replies < MAX_COOKIE_REPLIES_PER_BATCH
                        && self
                            .state
                            .ids
                            .get_by_session_id(&sid)
                            .is_some_and(|&target_peer_id| {
                                !from.is_some_and(|origin_id| origin_id != target_peer_id)
                                    && self.peers.get(&target_peer_id).is_some_and(|p| {
                                        p.handshake.mac1_for_cookie_reply(sid).is_some()
                                    })
                            });
                    if !valid_cookie_target {
                        ts_packet::pool::recycle_packet(pkt);
                        continue;
                    }
                    cookie_replies += 1;
                    if control_pkts.is_empty() {
                        control_pkts = ts_packet::pool::acquire_packet_vec(4);
                    }
                    control_pkts.push(pkt);
                }
                InboundFrameKind::HandshakeResponse(raw_sid) => {
                    let sid = SessionId::from(raw_sid);
                    let valid_resp_target = handshake_resps < MAX_HANDSHAKE_RESPONSES_PER_BATCH
                        && self
                            .state
                            .ids
                            .get_by_session_id(&sid)
                            .is_some_and(|&target_peer_id| {
                                !(authenticated_origin
                                    && from.is_some_and(|origin_id| origin_id != target_peer_id))
                                    && self.peers.get(&target_peer_id).is_some_and(|p| {
                                        p.handshake.matches_initiated_id(sid)
                                    })
                            });
                    if !valid_resp_target {
                        ts_packet::pool::recycle_packet(pkt);
                        continue;
                    }
                    handshake_resps += 1;
                    if control_pkts.is_empty() {
                        control_pkts = ts_packet::pool::acquire_packet_vec(4);
                    }
                    control_pkts.push(pkt);
                }
                InboundFrameKind::HandshakeInitiation => {
                    if handshake_inits >= MAX_HANDSHAKE_INITS_PER_BATCH {
                        ts_packet::pool::recycle_packet(pkt);
                        continue;
                    }
                    if let Ok(Message::HandshakeInitiation(init)) = Message::try_from(pkt.as_ref())
                    {
                        let digest = self.state.init_replay_digest(init);
                        if self.state.seen_init_digest(&digest) {
                            ts_packet::pool::recycle_packet(pkt);
                            continue;
                        }
                        handshake_inits += 1;
                        if control_pkts.is_empty() {
                            control_pkts = ts_packet::pool::acquire_packet_vec(4);
                        }
                        control_pkts.push(pkt);
                    } else {
                        ts_packet::pool::recycle_packet(pkt);
                    }
                }
                InboundFrameKind::TransportData(raw_sid) => {
                    if data_pkts.is_empty() {
                        data_pkts = ts_packet::pool::acquire_packet_vec(surviving.min(64));
                    }
                    if surviving <= INLINE_DATA_SIDS {
                        stack_sids[data_count] = raw_sid;
                    } else {
                        heap_sids.push(raw_sid);
                    }
                    data_pkts.push(pkt);
                    data_count += 1;
                }
                InboundFrameKind::Drop => {
                    ts_packet::pool::recycle_packet(pkt);
                }
            }
        }
        if !packets.is_empty() {
            ts_packet::pool::recycle_batch(packets.drain(..));
        }
        ts_packet::pool::recycle_packet_vec(packets);

        let control_res = if !control_pkts.is_empty() {
            self.recv_from_origin_fast(from, authenticated_origin, control_pkts)
        } else {
            FastRecvResult::default()
        };

        if data_count == 0 {
            if !data_pkts.is_empty() {
                ts_packet::pool::recycle_packet_vec(data_pkts);
            }
            return (control_res, Vec::new());
        }

        let sids: &[u32] = if surviving <= INLINE_DATA_SIDS {
            &stack_sids[..data_count]
        } else {
            &heap_sids[..data_count]
        };

        let mut buckets: Vec<PreparedRecvBucket> = Vec::new();
        let mut sid_cache: [(u32, Option<usize>); 4] = [(0, None); 4];
        let mut sid_cache_valid = [false; 4];
        let mut sid_cache_pos = 0usize;

        for (pkt, &raw_sid) in data_pkts.drain(..).zip(sids.iter()) {
            let mut cached_res: Option<Option<usize>> = None;
            for i in 0..4 {
                if sid_cache_valid[i] && sid_cache[i].0 == raw_sid {
                    cached_res = Some(sid_cache[i].1);
                    break;
                }
            }
            let resolved_idx = match cached_res {
                Some(entry) => entry,
                None => {
                    let session_id = SessionId::from(raw_sid);
                    let idx = if let Some(existing_idx) =
                        buckets.iter().position(|b| b.session.id() == session_id)
                    {
                        Some(existing_idx)
                    } else if let Some(&target_peer_id) =
                        self.state.ids.get_by_session_id(&session_id)
                        && !(authenticated_origin
                            && from.is_some_and(|origin_id| origin_id != target_peer_id))
                        && let Some(peer) = self.peers.get_mut(&target_peer_id)
                    {
                        if let Some(session) = peer.session.get_recv_arc_at(session_id, now) {
                            let new_idx = buckets.len();
                            buckets.push(PreparedRecvBucket {
                                target_peer_id,
                                session,
                                tentative: false,
                                packets: ts_packet::pool::acquire_packet_vec(8),
                            });
                            Some(new_idx)
                        } else if let Some(session) =
                            peer.handshake.tentative_recv_arc_at(session_id, now)
                        {
                            let new_idx = buckets.len();
                            buckets.push(PreparedRecvBucket {
                                target_peer_id,
                                session,
                                tentative: true,
                                packets: ts_packet::pool::acquire_packet_vec(8),
                            });
                            Some(new_idx)
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    sid_cache[sid_cache_pos] = (raw_sid, idx);
                    sid_cache_valid[sid_cache_pos] = true;
                    sid_cache_pos = (sid_cache_pos + 1) & 3;
                    idx
                }
            };

            if let Some(bucket_idx) = resolved_idx {
                buckets[bucket_idx].packets.push(pkt);
            } else {
                ts_packet::pool::recycle_packet(pkt);
            }
        }
        ts_packet::pool::recycle_packet_vec(data_pkts);
        (control_res, buckets)
    }

    /// Phase 3 of lock-split mixed/multi-session RX: commit all decrypted transport-data buckets
    /// under a single [`Endpoint`] lock.
    pub fn commit_recv_mixed(
        &mut self,
        decrypted_buckets: Vec<(PeerId, Arc<ReceiveSession>, bool, Vec<PacketMut>)>,
        now: Instant,
    ) -> FastRecvResult {
        let mut merged = FastRecvResult::default();
        for (target_peer_id, session, tentative, decrypted) in decrypted_buckets {
            if decrypted.is_empty() {
                crate::session::zeroize_and_recycle_vec(decrypted);
                continue;
            }
            let part = self.commit_recv_single_session(
                target_peer_id,
                &session,
                tentative,
                decrypted,
                now,
            );
            merged.merge(part);
        }
        merged
    }

    /// Replace this endpoint's static WireGuard keypair in-place (mirroring `wireguard-go`
    /// `device.SetPrivateKey`).
    ///
    /// Returns `false` if `my_key.public` already matches the installed key (a strict no-op).
    /// When the key changes, recomputes the `mac1`/`mac2` receivers and cookie generator for the
    /// new public key, removes any peer entry that would collide with our new public key, and
    /// tears down all existing peer sessions, in-flight handshakes, replay timestamps, and
    /// per-peer timers while retaining configured peer entries so subsequent outbound traffic or
    /// inbound handshakes immediately establish fresh sessions under the rotated key.
    pub fn set_node_key(&mut self, my_key: NodeKeyPair) -> bool {
        if self.state.my_key.public == my_key.public {
            return false;
        }
        if let Some(colliding_id) = self.state.ids.get_by_nodekey(&my_key.public) {
            self.remove_peer(colliding_id);
        }
        let my_secret = my_key.private.to_bytes();
        let torsion_or_invalid: Vec<PeerId> = self
            .peers
            .iter()
            .filter_map(|(&pid, peer)| {
                let kb = peer.config.key.to_bytes();
                (!ts_keys::is_canonical_x25519_public(&kb)
                    || !ts_keys::is_contributory_x25519_public(&kb)
                    || peer.config.key == my_key.public
                    || ts_keys::is_same_x25519_shared_secret_as_self(&my_secret, &kb))
                .then_some(pid)
            })
            .collect();
        for pid in torsion_or_invalid {
            self.remove_peer(pid);
        }
        let my_cofactor_id = ts_keys::x25519_cofactor_id(&my_key.public.to_bytes());
        self.state.my_cookie = MACReceiver::new(&my_key.public);
        self.state.cookies = CookieGenerator::new(&my_key.public);
        self.state.my_cofactor_id = my_cofactor_id;
        self.state.my_key = my_key;
        self.state.clear_init_digests();
        for peer in self.peers.values_mut() {
            peer.static_shared =
                compute_static_shared(&self.state.my_key.private, &peer.config.key);
            peer.shutdown(&mut self.state);
            peer.last_seen_timestamp = None;
            peer.send_another_keepalive = false;
            peer.handshake_attempts = 0;
        }
        true
    }

    /// Insert a peer if it doesn't exist, otherwise update the peer with the given `id`
    /// with the given config.
    ///
    /// Returns the old [`PeerConfig`] if there was one.
    /// Changing the static key or PSK discards all sessions, pending handshakes, queued packets
    /// and timers. Other configuration updates preserve the peer's cryptographic state.
    ///
    /// # Panics
    ///
    /// If the [`NodePublicKey`] in the new [`PeerConfig`] collides with an existing key
    /// for a different [`PeerId`].
    pub fn upsert_peer(&mut self, id: PeerId, mut cfg: PeerConfig) -> Option<PeerConfig> {
        let key_bytes = cfg.key.to_bytes();
        // Fast-path exact match with our own public key or non-canonical/invalid keys.
        if cfg.key == self.state.my_key.public {
            tracing::warn!(?id, "ignoring peer upsert with self node key");
            self.remove_peer(id);
            return None;
        }
        // Check exact NodePublicKey collision before modifying existing peer per `# Panics`.
        assert!(
            self.state
                .ids
                .get_by_nodekey(&cfg.key)
                .is_none_or(|owner| owner == id),
            "nodekey collision"
        );
        // Short-circuit unchanged key to avoid repeated X25519 cofactor scalar mults on endpoint/
        // allowed-IP updates (`Dual 2A #2`).
        let key_unchanged = self
            .peers
            .get(&id)
            .is_some_and(|existing| existing.config.key == cfg.key);
        if !key_unchanged {
            let cand_cid = ts_keys::is_canonical_x25519_public(&key_bytes)
                .then(|| ts_keys::x25519_cofactor_id(&key_bytes))
                .flatten();
            let Some(cid) = cand_cid else {
                tracing::warn!(
                    ?id,
                    "ignoring peer upsert with non-canonical or low-order node key"
                );
                self.remove_peer(id);
                return None;
            };
            if self.state.my_cofactor_id == Some(cid) {
                tracing::warn!(
                    ?id,
                    "ignoring peer upsert with self-equivalent Curve25519 node key"
                );
                self.remove_peer(id);
                return None;
            }
            // Reject pairwise 8-torsion colliding NodePublicKeys across distinct PeerIds in O(1)
            // and drop any prior peer entry at `id` so stale keys cannot linger (`Dual 2B #2/#3`).
            if let Some(owner) = self.state.ids.get_by_cofactor(&cid)
                && owner != id
            {
                tracing::warn!(
                    ?id,
                    "ignoring peer upsert whose node key shares a Curve25519 cofactor with another peer"
                );
                self.remove_peer(id);
                return None;
            }
        }
        match self.peers.get_mut(&id) {
            Some(peer) => {
                if peer.config.key != cfg.key || peer.config.psk.as_ref() != cfg.psk.as_ref() {
                    let mut old =
                        core::mem::replace(peer, Peer::new(id, cfg, &self.state.my_key.private));
                    old.shutdown(&mut self.state);
                    self.state.ids.remove_peer(&old.config.key);
                    assert!(self.state.ids.add_peer(id, &peer.config.key));
                    return Some(old.config);
                }

                // Capture the OLD effective interval BEFORE swapping in the new config.
                let prev_interval = peer.config.effective_persistent_keepalive();
                core::mem::swap(&mut peer.config, &mut cfg);

                // Reconcile the persistent-keepalive timer if the *effective* interval changed (so a
                // `None` ↔ `Some(ZERO)` flip is correctly a no-op — both normalize to "off" — and a
                // zero/sub-minimum value cancels rather than arms). Only (re)arm when a session is
                // actually live; otherwise the timer is armed at the next session activation.
                let new_interval = peer.config.effective_persistent_keepalive();
                if new_interval != prev_interval {
                    peer.persistent_keepalive_rearm_at = None;
                    if let Some(handle) = peer.persistent_keepalive.take() {
                        handle.cancel();
                    }
                    if new_interval.is_some() && !matches!(peer.session, SessionState::None(_)) {
                        peer.arm_persistent_keepalive(&mut self.state.scheduler);
                    }
                }

                Some(cfg)
            }
            None => {
                if !self.state.ids.add_peer(id, &cfg.key) {
                    panic!("nodekey collision");
                }

                self.peers
                    .insert(id, Peer::new(id, cfg, &self.state.my_key.private));
                None
            }
        }
    }

    /// Remove the given peer.
    ///
    /// Returns whether the peer in question existed.
    pub fn remove_peer(&mut self, peer: PeerId) -> bool {
        match self.peers.remove(&peer) {
            None => false,
            Some(mut peer) => {
                peer.shutdown(&mut self.state);
                self.state.ids.remove_peer(&peer.config.key);
                true
            }
        }
    }

    /// Send packets to peers.
    pub fn send(
        &mut self,
        packets: impl IntoIterator<Item = (PeerId, Vec<PacketMut>)>,
    ) -> SendResult {
        self.send_at_inner(Instant::now(), packets)
    }

    fn send_at_inner(
        &mut self,
        now: Instant,
        packets: impl IntoIterator<Item = (PeerId, Vec<PacketMut>)>,
    ) -> SendResult {
        let mut batches: Vec<(PeerId, Vec<PacketMut>)> = packets.into_iter().collect();
        if batches.len() <= 1 {
            let mut ret = SendResult::default();
            if let Some((peer_id, pkts)) = batches.pop() {
                if let Some(peer) = self.peers.get_mut(&peer_id) {
                    peer.send_at(&mut self.state, now, pkts, &mut ret);
                } else {
                    tracing::warn!(?peer_id, "no peer stored for id");
                    crate::session::zeroize_and_recycle_vec(pkts);
                }
            }
            return ret;
        }
        self.send_batch_at(now, &mut batches);
        let mut ret = SendResult::default();
        for (peer_id, pkts) in batches {
            if pkts.is_empty() {
                ts_packet::pool::recycle_packet_vec(pkts);
            } else {
                insert_or_append_peer_vec(&mut ret.to_peers, peer_id, pkts);
            }
        }
        ret
    }

    /// Zero-`HashMap` multi-peer outbound path: encrypts each `(PeerId, Vec<PacketMut>)` batch in
    /// place (replacing queued/expired plaintexts with any emitted `HandshakeInitiation`),
    /// flattening multi-peer AEAD sealing across `CryptoPool` in a single parallel pass when
    /// total work across `>= 2` active peers meets `PARALLEL_AEAD_THRESHOLD`.
    pub fn send_batch(&mut self, batches: &mut [(PeerId, Vec<PacketMut>)]) {
        self.send_batch_at(Instant::now(), batches);
    }

    fn send_batch_at(&mut self, now: Instant, batches: &mut [(PeerId, Vec<PacketMut>)]) {
        if batches.is_empty() {
            return;
        }
        if batches.len() == 1 {
            let (peer_id, ref mut pkts) = batches[0];
            if let Some(peer) = self.peers.get_mut(&peer_id) {
                let input = core::mem::take(pkts);
                let mut out = PeerVecOut {
                    target: peer_id,
                    packets: pkts,
                };
                peer.send_at(&mut self.state, now, input, &mut out);
            } else {
                tracing::warn!(?peer_id, "no peer stored for id");
                crate::session::zeroize_and_recycle_tail(pkts, 0);
            }
            return;
        }

        // Preserve strict sequential rotation/expiry semantics if the caller supplied duplicate
        // `PeerId` entries in the same slice.
        let has_dup_peers = batches
            .iter()
            .enumerate()
            .any(|(i, (pid, _))| batches[..i].iter().any(|(prev, _)| prev == pid));
        if has_dup_peers {
            for (peer_id, pkts) in batches.iter_mut() {
                if let Some(peer) = self.peers.get_mut(peer_id) {
                    let input = core::mem::take(pkts);
                    let mut out = PeerVecOut {
                        target: *peer_id,
                        packets: pkts,
                    };
                    peer.send_at(&mut self.state, now, input, &mut out);
                } else {
                    tracing::warn!(?peer_id, "no peer stored for id");
                    crate::session::zeroize_and_recycle_tail(pkts, 0);
                }
            }
            return;
        }

        let mut send_jobs = core::mem::take(&mut self.state.send_jobs);
        send_jobs.clear();
        let mut total_pkts = 0usize;
        let mut total_work = 0usize;

        // Phase 1 (sequential): validate peers, handle queued/expired sessions, and reserve
        // monotonic per-peer nonces for active sessions.
        for (batch_idx, (peer_id, pkts)) in batches.iter_mut().enumerate() {
            let Some(peer) = self.peers.get_mut(peer_id) else {
                tracing::warn!(?peer_id, "no peer stored for id");
                crate::session::zeroize_and_recycle_tail(pkts, 0);
                continue;
            };
            tracing::debug!(
                ?peer_id,
                n_packets = pkts.len(),
                "processing send_batch packets"
            );

            match &mut peer.session {
                SessionState::None(queue) => {
                    queue.append_drain(pkts);
                    if !peer.handshake.is_active() && peer.session.needs_rotation_at(now) {
                        let mut out = PeerVecOut {
                            target: *peer_id,
                            packets: pkts,
                        };
                        peer.start_handshake(&mut self.state, &mut out, false);
                    }
                }
                SessionState::Active { send, .. } => {
                    if send.expired(now) {
                        peer.session.deactivate(&mut self.state);
                        let mut queue = Queue::default();
                        queue.append_drain(pkts);
                        peer.session = SessionState::None(queue);
                        if !peer.handshake.is_active() && peer.session.needs_rotation_at(now) {
                            let mut out = PeerVecOut {
                                target: *peer_id,
                                packets: pkts,
                            };
                            peer.start_handshake(&mut self.state, &mut out, false);
                        }
                        continue;
                    }
                    let (start_nonce, count) = send.reserve_nonces(pkts.len());
                    if count < pkts.len() {
                        crate::session::zeroize_and_recycle_tail(pkts, count);
                    }
                    total_pkts = total_pkts.saturating_add(count);
                    total_work = total_work.saturating_add(batch_effective_work(&pkts[..count]));
                    send_jobs.push(SendBatchJob {
                        peer_id: *peer_id,
                        batch_idx,
                        start_nonce,
                        count,
                    });
                }
            }
        }

        // Phase 2 (parallel across CryptoPool when >= 2 active peers meet batch thresholds).
        let mut parallel_ran = false;
        let mut any_err = false;
        if send_jobs.len() >= 2
            && total_pkts >= PARALLEL_AEAD_THRESHOLD
            && let Some(pool) = CryptoPool::get()
            && pool.should_parallelize(total_pkts, total_work)
        {
            parallel_ran = true;
            #[cfg(test)]
            {
                self.state.multi_peer_parallel_sends += 1;
            }
            let err_flag = AtomicBool::new(false);
            if total_pkts <= INLINE_PARALLEL_ITEMS {
                let mut inline_items: [Option<(&TransmitSession, u64, &mut PacketMut)>;
                    INLINE_PARALLEL_ITEMS] = [const { None }; INLINE_PARALLEL_ITEMS];
                let mut item_count = 0usize;
                let mut job_cursor = 0usize;
                for (batch_idx, (peer_id, pkts)) in batches.iter_mut().enumerate() {
                    if job_cursor >= send_jobs.len() || send_jobs[job_cursor].batch_idx != batch_idx
                    {
                        continue;
                    }
                    let job = send_jobs[job_cursor];
                    job_cursor += 1;
                    let Some(peer) = self.peers.get(peer_id) else {
                        continue;
                    };
                    let SessionState::Active { send, .. } = &peer.session else {
                        continue;
                    };
                    let (active_pkts, _) = pkts.split_at_mut(job.count);
                    for (offset, pkt) in active_pkts.iter_mut().enumerate() {
                        inline_items[item_count] =
                            Some((send, job.start_nonce + offset as u64, pkt));
                        item_count += 1;
                    }
                }
                pool.for_each_mut_with_work(
                    &mut inline_items[..item_count],
                    total_work,
                    |_, slot| {
                        if let Some((send, counter, pkt)) = slot.as_mut()
                            && !send.seal_at(*counter, pkt)
                        {
                            err_flag.store(true, Ordering::Relaxed);
                        }
                    },
                );
            } else {
                let mut heap_items: Vec<(&TransmitSession, u64, &mut PacketMut)> =
                    Vec::with_capacity(total_pkts);
                let mut job_cursor = 0usize;
                for (batch_idx, (peer_id, pkts)) in batches.iter_mut().enumerate() {
                    if job_cursor >= send_jobs.len() || send_jobs[job_cursor].batch_idx != batch_idx
                    {
                        continue;
                    }
                    let job = send_jobs[job_cursor];
                    job_cursor += 1;
                    let Some(peer) = self.peers.get(peer_id) else {
                        continue;
                    };
                    let SessionState::Active { send, .. } = &peer.session else {
                        continue;
                    };
                    let (active_pkts, _) = pkts.split_at_mut(job.count);
                    for (offset, pkt) in active_pkts.iter_mut().enumerate() {
                        heap_items.push((send, job.start_nonce + offset as u64, pkt));
                    }
                }
                pool.for_each_mut_with_work(&mut heap_items, total_work, |_, (send, counter, pkt)| {
                    if !send.seal_at(*counter, pkt) {
                        err_flag.store(true, Ordering::Relaxed);
                    }
                });
            }
            any_err = err_flag.load(Ordering::Relaxed);
        }

        if !parallel_ran {
            for &job in &send_jobs {
                let Some(peer) = self.peers.get(&job.peer_id) else {
                    continue;
                };
                let SessionState::Active { send, .. } = &peer.session else {
                    continue;
                };
                let pkts = &mut batches[job.batch_idx].1;
                let sealed = send.seal_reserved_slice(job.start_nonce, &mut pkts[..job.count]);
                pkts.truncate(sealed);
            }
        }

        // Phase 3 (sequential): compact any AEAD failure, update timers, and initiate rotation
        // handshakes for sessions that crossed time/volume stale thresholds.
        for &job in &send_jobs {
            let pkts = &mut batches[job.batch_idx].1;
            if parallel_ran && any_err {
                let sealed = compact_sealed(&mut pkts[..job.count]);
                pkts.truncate(sealed);
            }
            let Some(peer) = self.peers.get_mut(&job.peer_id) else {
                continue;
            };
            if !pkts.is_empty() {
                peer.cancel_keepalive();
                peer.arm_persistent_keepalive(&mut self.state.scheduler);
                peer.arm_new_handshake(&mut self.state.scheduler);
            }
            if !peer.handshake.is_active() && peer.session.needs_rotation_at(now) {
                let mut out = PeerVecOut {
                    target: job.peer_id,
                    packets: pkts,
                };
                peer.start_handshake(&mut self.state, &mut out, false);
            }
        }

        send_jobs.clear();
        if send_jobs.capacity() <= MAX_RETAINED_BATCH_JOBS {
            self.state.send_jobs = send_jobs;
        }
    }

    /// Zero-`HashMap` fast path for sending a single-peer packet batch in place.
    pub fn send_single(&mut self, peer_id: PeerId, packets: Vec<PacketMut>) -> Vec<PacketMut> {
        let Some(peer) = self.peers.get_mut(&peer_id) else {
            tracing::warn!(?peer_id, "no peer stored for id");
            crate::session::zeroize_and_recycle_vec(packets);
            return Vec::new();
        };

        tracing::debug!(
            ?peer_id,
            n_packets = packets.len(),
            "processing send_single packets"
        );

        let mut single = SinglePeerOut {
            target: peer_id,
            packets: Vec::new(),
        };
        peer.send(&mut self.state, packets, &mut single);
        single.packets
    }

    /// Send one *priority* message to `peer_id` on its current WireGuard keypair.
    ///
    /// This is the transmit half of wireguard-go's priority-message hook
    /// (`Device.SetPriorityMessageOnEstablishmentFunc` → `Peer.SendPriorityMessage`): the device
    /// invokes the embedder's callback whenever a peer's keypair becomes current for forward
    /// transmission, and sends the returned plaintext ahead of any staged traffic. Here the two
    /// halves are split — [`Endpoint::recv`] reports which peers just established a session in
    /// [`RecvResult::sessions_established`], and the caller feeds the message back through this
    /// method — so the tunnel layer stays free of the netmap state a message's *content* needs.
    ///
    /// `msg` is the plaintext to send. Per wireguard-go it must start with an IPv4 or IPv6 header
    /// (the far side runs it through the same allowed-IPs check as any other transport message) and
    /// must not exceed [`MAX_PRIORITY_MESSAGE_CONTENT_SIZE`].
    ///
    /// Nothing is sent — and no handshake is started — when the peer is unknown, the message is
    /// empty or oversized, or the peer has no keypair that may still send. A priority message
    /// rides an *existing* session or it does not ride at all.
    pub fn send_priority_message(&mut self, peer_id: PeerId, msg: &[u8]) -> SendResult {
        let mut ret = SendResult::default();

        let Some(peer) = self.peers.get_mut(&peer_id) else {
            tracing::warn!(?peer_id, "no peer stored for id");
            return ret;
        };

        peer.send_priority_message(&mut self.state, msg, &mut ret);

        ret
    }

    /// Re-emit a fresh handshake initiation for each peer in `peers` that has an unconfirmed
    /// initiation still in flight (initial or rekey on an active session), preserving staged
    /// outbound packets and any active or tentative responder session.
    pub fn retry_pending_handshakes(
        &mut self,
        peers: impl IntoIterator<Item = PeerId>,
    ) -> SendResult {
        let mut ret = SendResult::default();

        for peer_id in peers {
            let Some(peer) = self.peers.get_mut(&peer_id) else {
                continue;
            };
            if !peer.handshake.is_active() {
                continue;
            }
            if let Some(old_id) = peer.handshake.clear_initiated() {
                self.state.ids.remove_session(old_id);
            }
            peer.start_handshake(&mut self.state, &mut ret, false);
        }

        ret
    }

    /// Receive packets from peers, with no information about where they came from.
    ///
    /// Equivalent to [`Endpoint::recv_from`] with no attribution: see there for what the missing
    /// attribution costs (responder-side cookie issuance, and nothing else).
    pub fn recv(&mut self, packets: impl IntoIterator<Item = PacketMut>) -> RecvResult {
        self.recv_from(None, packets)
    }

    /// Receive packets that the underlay attributed to peer `from`.
    ///
    /// The attribution is what makes the WireGuard cookie mechanism (whitepaper §5.4.7) work here.
    /// A responder under load answers a handshake initiation that carries no valid `mac2` with a
    /// cookie reply *instead of* doing the initiation's X25519 work, and the reply has to go back
    /// to wherever the initiation came from — wireguard-go sends it to the datagram's source
    /// address (`device.SendHandshakeCookie`). This engine is sans-io and never sees a source
    /// address; the underlay hands it packets already attributed to a peer, so that peer is both
    /// the return path for the reply and the cookie's binding material.
    ///
    /// Passing `None` (what [`Endpoint::recv`] does) disables cookie issuance for the batch: with
    /// no return path there is nothing to challenge with, so demanding a `mac2` we can never issue
    /// would only deny service to ourselves. Everything else behaves identically.
    pub fn recv_from(
        &mut self,
        from: Option<PeerId>,
        packets: impl IntoIterator<Item = PacketMut>,
    ) -> RecvResult {
        self.recv_from_origin(from, false, packets)
    }

    /// Zero-`HashMap` single-session fast path for [`Endpoint::recv_from_origin`]: decrypts
    /// homogeneous single-session transport-data batches directly in place without allocating
    /// `RecvResult::to_local` (`HashMap`) or `RecvResult::authenticated_peers` (`Vec`).
    pub fn recv_from_origin_fast(
        &mut self,
        from: Option<PeerId>,
        authenticated_origin: bool,
        mut packets: Vec<PacketMut>,
    ) -> FastRecvResult {
        if packets.is_empty() {
            ts_packet::pool::recycle_packet_vec(packets);
            return FastRecvResult::default();
        }
        let first_sid = match Message::try_from(packets[0].as_ref()) {
            Ok(Message::TransportDataHeader(hdr)) => Some(hdr.receiver_id),
            _ => None,
        };
        if let Some(session_id) = first_sid
            && packets[1..].iter().all(|p| {
                matches!(
                    Message::try_from(p.as_ref()),
                    Ok(Message::TransportDataHeader(hdr)) if hdr.receiver_id == session_id
                )
            })
        {
            let mut ret = FastRecvResult::default();
            let Some(&target_peer_id) = self.state.ids.get_by_session_id(&session_id) else {
                tracing::debug!(?session_id, "session not found");
                ts_packet::pool::recycle_packet_vec(packets);
                return ret;
            };
            if authenticated_origin && from.is_some_and(|origin_id| origin_id != target_peer_id) {
                tracing::trace!(
                    ?from,
                    ?target_peer_id,
                    "dropping cross-peer authenticated transport data"
                );
                ts_packet::pool::recycle_packet_vec(packets);
                return ret;
            }
            if let Some(peer) = self.peers.get_mut(&target_peer_id) {
                peer.recv_transport_data(&mut self.state, session_id, packets, &mut ret);
            } else {
                tracing::warn!(?target_peer_id, "no peer found");
                ts_packet::pool::recycle_packet_vec(packets);
            }
            return ret;
        }
        let rest = self.recv_from_origin(from, authenticated_origin, packets.drain(..));
        ts_packet::pool::recycle_packet_vec(packets);
        FastRecvResult {
            single_local: None,
            single_auth_peer: None,
            rest,
        }
    }

    /// Vector-recycling fast path for [`Endpoint::recv_from_origin`]: decrypts homogeneous
    /// single-session transport-data batches directly in place without intermediate bucket/vector
    /// allocations, falling back to `recv_from_origin` and recycling `packets` otherwise.
    pub fn recv_from_origin_vec(
        &mut self,
        from: Option<PeerId>,
        authenticated_origin: bool,
        packets: Vec<PacketMut>,
    ) -> RecvResult {
        let mut fast = self.recv_from_origin_fast(from, authenticated_origin, packets);
        if let Some((peer, pkts)) = fast.single_local {
            fast.rest.push_to_local_vec(peer, pkts);
        }
        if let Some((peer, src, lip)) = fast.single_auth_peer {
            fast.rest.note_authenticated_peer(peer, Some((src, lip)));
        }
        fast.rest
    }

    /// Receive packets attributed to `from`, specifying whether the origin transport authenticated
    /// the sender (DERP/authenticated relay) versus an unauthenticated UDP source (`[H-06]`).
    pub fn recv_from_origin(
        &mut self,
        from: Option<PeerId>,
        authenticated_origin: bool,
        packets: impl IntoIterator<Item = PacketMut>,
    ) -> RecvResult {
        let mut ret = RecvResult::default();
        self.recv_from_origin_into(from, authenticated_origin, packets, &mut ret);
        ret
    }

    /// Allocation-reusing variant of [`Endpoint::recv_from_origin`] writing into `ret`.
    pub fn recv_from_origin_into(
        &mut self,
        from: Option<PeerId>,
        authenticated_origin: bool,
        packets: impl IntoIterator<Item = PacketMut>,
        ret: &mut RecvResult,
    ) {
        self.recv_from_origin_into_at(from, authenticated_origin, packets, Instant::now(), ret);
    }

    pub(crate) fn recv_from_origin_into_at(
        &mut self,
        from: Option<PeerId>,
        authenticated_origin: bool,
        packets: impl IntoIterator<Item = PacketMut>,
        now: Instant,
        ret: &mut RecvResult,
    ) {
        let mut handshakes: Vec<PacketMut> = Vec::new();
        let mut session_buckets = core::mem::take(&mut self.state.recv_session_buckets);
        session_buckets.clear();

        for packet in packets {
            match Message::try_from(packet.as_ref()) {
                Ok(Message::HandshakeInitiation(_)) => handshakes.push(packet),
                Ok(message) => {
                    if let Some(session_id) = message.receiver_id() {
                        if let Some((_, bucket)) = session_buckets
                            .iter_mut()
                            .find(|(sid, _)| *sid == session_id)
                        {
                            bucket.push(packet);
                        } else {
                            let mut v = ts_packet::pool::acquire_packet_vec(16);
                            v.push(packet);
                            session_buckets.push((session_id, v));
                        }
                    }
                }
                Err(()) => {
                    tracing::debug!(len = packet.len(), "dropping malformed wireguard message");
                    ts_packet::pool::recycle_packet(packet);
                }
            }
        }

        if !handshakes.is_empty() {
            tracing::trace!(n = handshakes.len(), "processing handshakes");
        }

        const MAX_HANDSHAKES_PER_RECV_BATCH: usize = 16;
        let mut handshakes_processed = 0usize;
        let mut cookie_replies_sent = 0usize;
        for packet in handshakes {
            let Ok(Message::HandshakeInitiation(init)) = Message::try_from(packet.as_ref()) else {
                tracing::debug!("message parsing failed");
                continue;
            };
            // Verify `mac1` BEFORE counting toward `MAX_HANDSHAKES_PER_RECV_BATCH` or bumping
            // `state.load` so forged packets without our public key cannot starve valid handshakes
            // or trigger permanent `under_load` cookie mode (`[M-12]`, `[M-07]`).
            if !self.state.my_cookie.verify_macs(init.as_bytes()) {
                tracing::trace!("dropping handshake initiation with an invalid mac1");
                continue;
            }
            let digest = self.state.init_replay_digest(init);
            if self.state.seen_init_digest(&digest) {
                tracing::trace!("dropping replayed handshake initiation matching recent digest");
                continue;
            }
            if handshakes_processed >= MAX_HANDSHAKES_PER_RECV_BATCH {
                continue;
            }
            self.process_one_handshake(
                from,
                authenticated_origin,
                packet,
                digest,
                now,
                &mut handshakes_processed,
                MAX_HANDSHAKES_PER_RECV_BATCH,
                &mut cookie_replies_sent,
                MAX_COOKIE_REPLIES_PER_RECV_BATCH,
                ret,
            );
        }

        match session_buckets.len() {
            0 => {}
            1 => {
                if let Some((session_id, pkts)) = session_buckets.pop() {
                    tracing::trace!(n = 1, "processing packets");
                    self.dispatch_session_packets(
                        session_id,
                        from,
                        authenticated_origin,
                        now,
                        &mut handshakes_processed,
                        MAX_HANDSHAKES_PER_RECV_BATCH,
                        &mut cookie_replies_sent,
                        MAX_COOKIE_REPLIES_PER_RECV_BATCH,
                        pkts,
                        ret,
                    );
                }
            }
            n => {
                tracing::trace!(n, "processing multi-session packets");
                self.dispatch_multi_session_packets(
                    &mut session_buckets,
                    from,
                    authenticated_origin,
                    now,
                    &mut handshakes_processed,
                    MAX_HANDSHAKES_PER_RECV_BATCH,
                    &mut cookie_replies_sent,
                    MAX_COOKIE_REPLIES_PER_RECV_BATCH,
                    ret,
                );
            }
        }

        for (_, vec) in session_buckets.drain(..) {
            ts_packet::pool::recycle_packet_vec(vec);
        }
        if session_buckets.capacity() <= MAX_RETAINED_SESSION_BUCKETS {
            self.state.recv_session_buckets = session_buckets;
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch_multi_session_packets(
        &mut self,
        buckets: &mut [(SessionId, Vec<PacketMut>)],
        from: Option<PeerId>,
        authenticated_origin: bool,
        now: Instant,
        handshakes_processed: &mut usize,
        max_handshakes: usize,
        cookie_replies_sent: &mut usize,
        max_cookie_replies: usize,
        out: &mut RecvResult,
    ) {
        let mut plans = core::mem::take(&mut self.state.recv_bucket_plans);
        plans.clear();
        let mut slot_states = core::mem::take(&mut self.state.recv_slot_states);
        slot_states.clear();

        let mut active_sessions = 0usize;
        let mut candidate_pkts = 0usize;
        let mut candidate_work = 0usize;

        // Phase A1 (sequential across all buckets): origin/control filtering, CookieReply, and
        // HandshakeResponse processing BEFORE transport session precheck so any mid-batch
        // HandshakeResponse activates its new session (and rotates/evicts older sessions) cleanly
        // ahead of Phase A2.
        for (session_id, packets) in buckets.iter_mut() {
            let Some(&target_peer_id) = self.state.ids.get_by_session_id(session_id) else {
                tracing::debug!(?session_id, "session not found");
                ts_packet::pool::recycle_batch(packets.drain(..));
                continue;
            };
            if !self.peers.contains_key(&target_peer_id) {
                tracing::warn!(?target_peer_id, "no peer found");
                ts_packet::pool::recycle_batch(packets.drain(..));
                continue;
            };

            let pre_len = packets.len();
            let mut resp_packets: Vec<PacketMut> = Vec::new();
            let mut write = 0usize;
            for read in 0..packets.len() {
                let keep = match Message::try_from(packets[read].as_ref()) {
                    Err(()) => {
                        tracing::trace!("dropping invalid packet");
                        false
                    }
                    Ok(Message::TransportDataHeader(_)) => {
                        if authenticated_origin
                            && from.is_some_and(|origin_id| origin_id != target_peer_id)
                        {
                            tracing::trace!(
                                ?from,
                                ?target_peer_id,
                                "dropping cross-peer authenticated transport data"
                            );
                            false
                        } else {
                            true
                        }
                    }
                    Ok(Message::HandshakeResponse(_)) => {
                        resp_packets.push(packets[read].clone());
                        false
                    }
                    Ok(Message::CookieReply(resp)) => {
                        if from.is_some_and(|origin_id| origin_id != target_peer_id) {
                            tracing::trace!(
                                ?from,
                                ?target_peer_id,
                                "dropping cross-peer cookie reply"
                            );
                        } else if let Some(peer) = self.peers.get_mut(&target_peer_id) {
                            if let Some(handshake_mac1) =
                                peer.handshake.mac1_for_cookie_reply(resp.receiver_id)
                            {
                                peer.cookie_sender.receive_cookie(resp, handshake_mac1);
                            } else {
                                tracing::trace!(
                                    "dropping cookie reply with no matching in-flight handshake mac1"
                                );
                            }
                        }
                        false
                    }
                    Ok(Message::HandshakeInitiation(_)) => {
                        debug_assert!(
                            false,
                            "handshake initiations should have been filtered out prior to calling recv"
                        );
                        tracing::warn!("unexpected handshake init in recv");
                        false
                    }
                };
                if keep {
                    if write != read {
                        packets.swap(write, read);
                    }
                    write += 1;
                }
            }
            if write < packets.len() {
                ts_packet::pool::recycle_batch(packets.drain(write..));
            }
            for pkt in resp_packets {
                let direct_udp_src = pkt.direct_udp_src();
                let Ok(Message::HandshakeResponse(resp)) = Message::try_from(pkt.as_ref()) else {
                    continue;
                };
                self.process_handshake_response(
                    target_peer_id,
                    from,
                    authenticated_origin,
                    direct_udp_src,
                    now,
                    handshakes_processed,
                    max_handshakes,
                    cookie_replies_sent,
                    max_cookie_replies,
                    resp,
                    out,
                );
            }
            let post_len = packets.len();
            if post_len != pre_len {
                tracing::trace!(n_dropped = pre_len - post_len, "dropped packets");
            }
        }

        // Phase A2 (sequential): resolve ReceiveSession by exact `SessionId` and pre-check
        // ReplayWindow without mutating it.
        for (session_id, packets) in buckets.iter_mut() {
            if packets.is_empty() {
                plans.push(RecvBucketPlan::Skip);
                continue;
            }
            let Some(&target_peer_id) = self.state.ids.get_by_session_id(session_id) else {
                ts_packet::pool::recycle_batch(packets.drain(..));
                plans.push(RecvBucketPlan::Skip);
                continue;
            };
            let Some(peer) = self.peers.get(&target_peer_id) else {
                ts_packet::pool::recycle_batch(packets.drain(..));
                plans.push(RecvBucketPlan::Skip);
                continue;
            };
            let Some(recv_sess) = peer.session.get_recv_ref_at(*session_id, now) else {
                plans.push(RecvBucketPlan::NeedsConfirm { target_peer_id });
                continue;
            };

            let state_offset = slot_states.len();
            let pkt_count = packets.len();
            active_sessions += 1;
            let (bucket_candidates, bucket_work) =
                recv_sess.precheck_bucket(packets.as_mut_slice(), &mut slot_states);
            candidate_pkts = candidate_pkts.saturating_add(bucket_candidates);
            candidate_work = candidate_work.saturating_add(bucket_work);
            plans.push(RecvBucketPlan::Active {
                target_peer_id,
                state_offset,
                pkt_count,
                candidate_count: bucket_candidates,
                candidate_bytes: bucket_work,
            });
        }

        // Phase B (parallel): stateless AEAD open across all active sessions in one CryptoPool pass,
        // resolving each session strictly by `SessionId`.
        if active_sessions >= 2
            && candidate_pkts >= PARALLEL_AEAD_THRESHOLD
            && let Some(pool) = CryptoPool::get()
            && pool.should_parallelize(candidate_pkts, candidate_work)
        {
            #[cfg(test)]
            {
                self.state.multi_session_parallel_recvs += 1;
            }
            if candidate_pkts <= INLINE_PARALLEL_ITEMS {
                let mut inline_items: [Option<(
                    &ReceiveSession,
                    &mut PackedSlotState,
                    &mut PacketMut,
                )>; INLINE_PARALLEL_ITEMS] = [const { None }; INLINE_PARALLEL_ITEMS];
                let mut item_count = 0usize;
                let mut rem_states = slot_states.as_mut_slice();
                for ((session_id, packets), plan) in buckets.iter_mut().zip(plans.iter()) {
                    let RecvBucketPlan::Active {
                        target_peer_id,
                        pkt_count,
                        ..
                    } = *plan
                    else {
                        continue;
                    };
                    let (bucket_states, next_states) = rem_states.split_at_mut(pkt_count);
                    rem_states = next_states;
                    let Some(recv_sess) = self
                        .peers
                        .get(&target_peer_id)
                        .and_then(|p| p.session.get_recv_ref_at(*session_id, now))
                    else {
                        bucket_states.fill(PackedSlotState::REJECT);
                        continue;
                    };
                    for (pkt, st) in packets.iter_mut().zip(bucket_states.iter_mut()) {
                        if st.is_candidate() {
                            inline_items[item_count] = Some((recv_sess, st, pkt));
                            item_count += 1;
                        }
                    }
                }
                pool.for_each_mut_with_work(
                    &mut inline_items[..item_count],
                    candidate_work,
                    |_, item| {
                        if let Some((recv_sess, st, pkt)) = item.as_mut() {
                            recv_sess.open_slot(st, pkt);
                        }
                    },
                );
            } else {
                let mut heap_items: Vec<(&ReceiveSession, &mut PackedSlotState, &mut PacketMut)> =
                    Vec::with_capacity(candidate_pkts);
                let mut rem_states = slot_states.as_mut_slice();
                for ((session_id, packets), plan) in buckets.iter_mut().zip(plans.iter()) {
                    let RecvBucketPlan::Active {
                        target_peer_id,
                        pkt_count,
                        ..
                    } = *plan
                    else {
                        continue;
                    };
                    let (bucket_states, next_states) = rem_states.split_at_mut(pkt_count);
                    rem_states = next_states;
                    let Some(recv_sess) = self
                        .peers
                        .get(&target_peer_id)
                        .and_then(|p| p.session.get_recv_ref_at(*session_id, now))
                    else {
                        bucket_states.fill(PackedSlotState::REJECT);
                        continue;
                    };
                    for (pkt, st) in packets.iter_mut().zip(bucket_states.iter_mut()) {
                        if st.is_candidate() {
                            heap_items.push((recv_sess, st, pkt));
                        }
                    }
                }
                pool.for_each_mut_with_work(
                    &mut heap_items,
                    candidate_work,
                    |_, (recv_sess, st, pkt)| {
                        recv_sess.open_slot(st, pkt);
                    },
                );
            }
        } else if candidate_pkts > 0 {
            let mut rem_states = slot_states.as_mut_slice();
            for ((session_id, packets), plan) in buckets.iter_mut().zip(plans.iter()) {
                let RecvBucketPlan::Active {
                    target_peer_id,
                    pkt_count,
                    candidate_count,
                    candidate_bytes,
                    ..
                } = *plan
                else {
                    continue;
                };
                let (bucket_states, next_states) = rem_states.split_at_mut(pkt_count);
                rem_states = next_states;
                let Some(recv_sess) = self
                    .peers
                    .get(&target_peer_id)
                    .and_then(|p| p.session.get_recv_ref_at(*session_id, now))
                else {
                    bucket_states.fill(PackedSlotState::REJECT);
                    continue;
                };
                if candidate_count >= PARALLEL_AEAD_THRESHOLD
                    && let Some(pool) = CryptoPool::get()
                    && pool.should_parallelize(candidate_count, candidate_bytes)
                {
                    #[cfg(test)]
                    {
                        self.state.single_bucket_parallel_recvs += 1;
                    }
                    pool.for_each_zip_mut_bytes(
                        packets,
                        bucket_states,
                        candidate_bytes,
                        |_, pkt, st| {
                            recv_sess.open_slot(st, pkt);
                        },
                    );
                    continue;
                }
                for (pkt, st) in packets.iter_mut().zip(bucket_states.iter_mut()) {
                    recv_sess.open_slot(st, pkt);
                }
            }
        }

        // Phase C (sequential): commit ReplayWindow in wire order strictly by `SessionId` (so an
        // earlier `NeedsConfirm` bucket rotating `recv -> recv_prev` still commits the tail
        // active bucket to its own `ReceiveSession`!), compact plaintexts, and deliver per peer.
        for ((session_id, packets), plan) in buckets.iter_mut().zip(plans.iter()) {
            match *plan {
                RecvBucketPlan::Skip => {}
                RecvBucketPlan::NeedsConfirm { target_peer_id } => {
                    if let Some(peer) = self.peers.get_mut(&target_peer_id) {
                        let confirm_pkts = core::mem::take(packets);
                        peer.recv_transport_data_at(
                            &mut self.state,
                            *session_id,
                            confirm_pkts,
                            now,
                            out,
                        );
                    } else {
                        ts_packet::pool::recycle_batch(packets.drain(..));
                    }
                }
                RecvBucketPlan::Active {
                    target_peer_id,
                    state_offset,
                    pkt_count,
                    ..
                } => {
                    let bucket_states = &slot_states[state_offset..state_offset + pkt_count];
                    let Some(peer) = self.peers.get_mut(&target_peer_id) else {
                        ts_packet::pool::recycle_batch(packets.drain(..));
                        continue;
                    };
                    if let Some(recv_sess) = peer.session.get_recv_arc_at(*session_id, now) {
                        recv_sess.accept_bucket(packets, bucket_states);
                    } else {
                        ts_packet::pool::recycle_batch(packets.drain(..));
                    }
                    if !packets.is_empty() {
                        let accepted = core::mem::take(packets);
                        peer.finish_authenticated_transport_recv(
                            &mut self.state,
                            accepted,
                            now,
                            out,
                        );
                    }
                }
            }
        }

        plans.clear();
        if plans.capacity() <= MAX_RETAINED_BATCH_JOBS {
            self.state.recv_bucket_plans = plans;
        }
        slot_states.clear();
        if slot_states.capacity() <= MAX_RETAINED_RECV_STATES {
            self.state.recv_slot_states = slot_states;
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch_session_packets(
        &mut self,
        session_id: SessionId,
        from: Option<PeerId>,
        authenticated_origin: bool,
        now: Instant,
        handshakes_processed: &mut usize,
        max_handshakes: usize,
        cookie_replies_sent: &mut usize,
        max_cookie_replies: usize,
        mut packets: Vec<PacketMut>,
        out: &mut RecvResult,
    ) {
        let Some(&target_peer_id) = self.state.ids.get_by_session_id(&session_id) else {
            tracing::debug!(?session_id, "session not found");
            ts_packet::pool::recycle_packet_vec(packets);
            return;
        };
        if !self.peers.contains_key(&target_peer_id) {
            tracing::warn!(?target_peer_id, "no peer found");
            ts_packet::pool::recycle_packet_vec(packets);
            return;
        }
        let pre_len = packets.len();
        let mut resp_packets = Vec::new();
        packets.retain_mut(|packet| match Message::try_from(packet.as_ref()) {
            Err(()) => {
                tracing::trace!("dropping invalid packet");
                false
            }
            Ok(Message::TransportDataHeader(_)) => {
                if authenticated_origin && from.is_some_and(|origin_id| origin_id != target_peer_id)
                {
                    tracing::trace!(
                        ?from,
                        ?target_peer_id,
                        "dropping cross-peer authenticated transport data"
                    );
                    return false;
                }
                true
            }
            Ok(Message::HandshakeResponse(_)) => {
                resp_packets.push(packet.clone());
                false
            }
            Ok(Message::CookieReply(resp)) => {
                if from.is_some_and(|origin_id| origin_id != target_peer_id) {
                    tracing::trace!(?from, ?target_peer_id, "dropping cross-peer cookie reply");
                    return false;
                }
                if let Some(peer) = self.peers.get_mut(&target_peer_id) {
                    let Some(handshake_mac1) =
                        peer.handshake.mac1_for_cookie_reply(resp.receiver_id)
                    else {
                        tracing::trace!(
                            "dropping cookie reply with no matching in-flight handshake mac1"
                        );
                        return false;
                    };
                    peer.cookie_sender.receive_cookie(resp, handshake_mac1);
                }
                false
            }
            Ok(Message::HandshakeInitiation(_)) => {
                debug_assert!(
                    false,
                    "handshake initiations should have been filtered out prior to calling recv"
                );
                tracing::warn!("unexpected handshake init in recv");
                false
            }
        });
        for pkt in resp_packets {
            let direct_udp_src = pkt.direct_udp_src();
            let Ok(Message::HandshakeResponse(resp)) = Message::try_from(pkt.as_ref()) else {
                continue;
            };
            self.process_handshake_response(
                target_peer_id,
                from,
                authenticated_origin,
                direct_udp_src,
                now,
                handshakes_processed,
                max_handshakes,
                cookie_replies_sent,
                max_cookie_replies,
                resp,
                out,
            );
        }
        let post_len = packets.len();
        if post_len != pre_len {
            tracing::trace!(n_dropped = pre_len - post_len, "dropped packets");
        }
        if let Some(peer) = self.peers.get_mut(&target_peer_id) {
            peer.recv_transport_data_at(&mut self.state, session_id, packets, now, out);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn process_handshake_response(
        &mut self,
        target_peer_id: PeerId,
        from: Option<PeerId>,
        authenticated_origin: bool,
        direct_udp_src: Option<(core::net::SocketAddr, Option<core::net::IpAddr>)>,
        now: Instant,
        handshakes_processed: &mut usize,
        max_handshakes: usize,
        cookie_replies_sent: &mut usize,
        max_cookie_replies: usize,
        packet: &HandshakeResponse,
        out: &mut RecvResult,
    ) {
        if let Some(origin_id) = from
            && !self.peers.contains_key(&origin_id)
        {
            return;
        }
        if let Some(origin_id) = from
            && origin_id != target_peer_id
            && authenticated_origin
        {
            tracing::trace!(
                ?origin_id,
                ?target_peer_id,
                "dropping cross-peer authenticated handshake response"
            );
            return;
        }
        let is_cross_peer = from.is_some_and(|origin_id| origin_id != target_peer_id);
        if !self.state.my_cookie.verify_macs(packet.as_bytes()) {
            tracing::trace!("dropping handshake response with an invalid mac1");
            return;
        }
        if !self
            .peers
            .get(&target_peer_id)
            .is_some_and(|p| p.handshake.matches_initiated_id(packet.receiver_id))
        {
            tracing::trace!("dropping unsolicited handshake response for unknown initiated id");
            return;
        }
        if *handshakes_processed >= max_handshakes {
            return;
        }
        // Query read-only `under_load` first and only record arrivals admitted past pre-DH
        // cookie/token gates (`[H-05]`).
        let under_load = self.state.loads[usize::from(authenticated_origin)].under_load(now);
        let mut verified_mac2 = false;
        if under_load {
            match from {
                Some(origin_id) => {
                    let binding = cookie_binding(origin_id, authenticated_origin);
                    if !self
                        .state
                        .cookies
                        .check_mac2(packet.as_bytes(), &binding, now)
                    {
                        if *cookie_replies_sent < max_cookie_replies
                            && self.peers.get_mut(&origin_id).is_some_and(|p| {
                                p.try_take_cookie_reply_token(authenticated_origin, now)
                            })
                        {
                            *cookie_replies_sent += 1;
                            if let Some(reply) = self.state.cookies.create_reply(
                                packet.as_bytes(),
                                packet.sender_id,
                                &binding,
                                now,
                            ) {
                                tracing::debug!(
                                    peer_id = ?origin_id,
                                    "under load: answering a handshake response with a cookie"
                                );
                                out.queue_to_peer(origin_id)
                                    .push(PacketMut::from(reply.as_bytes()));
                            }
                        }
                        return;
                    }
                    verified_mac2 = true;
                }
                None => {
                    if !self.state.allow_unattributed_under_load(now) {
                        return;
                    }
                }
            }
        }
        // Charge `bad_resp` strictly to `from` (`origin_id`), never to target victim `target_peer_id`
        // (`[H-03]`); unattributed (`from == None`) frames use only `unattributed_init_mt`.
        match from {
            Some(origin_id) => {
                if !self.peers.contains_key(&origin_id) {
                    return;
                }
                if !verified_mac2
                    && (!self
                        .peers
                        .get_mut(&origin_id)
                        .is_some_and(|p| p.has_bad_resp_token(false, authenticated_origin, now))
                        || (is_cross_peer && !self.state.has_cross_peer_resp_token(now)))
                {
                    let binding = cookie_binding(origin_id, authenticated_origin);
                    if !self
                        .state
                        .cookies
                        .check_mac2(packet.as_bytes(), &binding, now)
                    {
                        if *cookie_replies_sent < max_cookie_replies
                            && self.peers.get_mut(&origin_id).is_some_and(|p| {
                                p.try_take_cookie_reply_token(authenticated_origin, now)
                            })
                        {
                            *cookie_replies_sent += 1;
                            if let Some(reply) = self.state.cookies.create_reply(
                                packet.as_bytes(),
                                packet.sender_id,
                                &binding,
                                now,
                            ) {
                                out.queue_to_peer(origin_id)
                                    .push(PacketMut::from(reply.as_bytes()));
                            }
                        }
                        return;
                    }
                    verified_mac2 = true;
                }
                if verified_mac2
                    && !self
                        .peers
                        .get_mut(&origin_id)
                        .is_some_and(|p| p.has_bad_resp_token(true, authenticated_origin, now))
                {
                    return;
                }
            }
            None => {
                if !self.state.has_unattributed_init_token(now) {
                    return;
                }
            }
        }

        if !is_cross_peer || verified_mac2 {
            self.state.loads[usize::from(authenticated_origin)].record_initiation(now);
        }
        *handshakes_processed += 1;
        let completed = self
            .peers
            .get_mut(&target_peer_id)
            .is_some_and(|p| p.finish_handshake_response(&mut self.state, packet, now, out));
        if completed {
            out.note_authenticated_peer(target_peer_id, direct_udp_src);
        }
        if !completed {
            match from {
                Some(origin_id) => {
                    if let Some(origin) = self.peers.get_mut(&origin_id) {
                        origin.take_bad_resp_token(verified_mac2, authenticated_origin);
                    }
                    if is_cross_peer && !verified_mac2 {
                        self.state.take_cross_peer_resp_token();
                    }
                }
                None => {
                    self.state.take_unattributed_init_token();
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn process_one_handshake(
        &mut self,
        from: Option<PeerId>,
        authenticated_origin: bool,
        packet: PacketMut,
        init_digest: [u8; 16],
        now: Instant,
        handshakes_processed: &mut usize,
        max_handshakes: usize,
        cookie_replies_sent: &mut usize,
        max_cookie_replies: usize,
        out: &mut RecvResult,
    ) -> bool {
        if let Some(origin_id) = from
            && !self.peers.contains_key(&origin_id)
        {
            return false;
        }
        let direct_udp_src = packet.direct_udp_src();
        let Ok(Message::HandshakeInitiation(init)) = Message::try_from(packet.as_ref()) else {
            tracing::debug!("message parsing failed");
            return false;
        };
        if *handshakes_processed >= max_handshakes {
            return false;
        }
        // Query read-only `under_load` first and only record arrivals admitted past pre-DH
        // cookie/token gates (`[H-05]`).
        let under_load = self.state.loads[usize::from(authenticated_origin)].under_load(now);

        // Under load an initiation must prove return routability: it has to carry a `mac2`
        // derived from a cookie we issued to this same underlay peer. Anything else is answered
        // with a cookie reply and costs us one Blake2s plus one XChaCha20-Poly1305 seal, not the
        // two X25519 operations the initiation is asking for. A flood with a forged origin never
        // sees the reply, so it never gets past this point.
        if under_load {
            match from {
                Some(from) => {
                    if !self.peers.contains_key(&from) {
                        return false;
                    }
                    let binding = cookie_binding(from, authenticated_origin);
                    if !self
                        .state
                        .cookies
                        .check_mac2(init.as_bytes(), &binding, now)
                    {
                        if *cookie_replies_sent < max_cookie_replies
                            && self.peers.get_mut(&from).is_some_and(|p| {
                                p.try_take_cookie_reply_token(authenticated_origin, now)
                            })
                        {
                            *cookie_replies_sent += 1;
                            self.send_cookie_reply(from, init, &binding, now, out);
                        }
                        return false;
                    }
                }
                None => {
                    // Fail-closed rate cap when `from == None` under load (`[H-08]`): without an
                    // underlay origin to challenge with `mac2`, throttle strictly before X25519 DH.
                    if !self.state.allow_unattributed_under_load(now) {
                        return false;
                    }
                }
            }
        }

        let mut verified_mac2 = under_load && from.is_some();

        // Per-origin pre-DH initiation gate (`[H-05]`, `[H-10]`, `[H-11]`): when the unverified
        // bad-init or replay-init budget runs dry below global `under_load`, challenge the sender
        // with a per-peer `CookieReply` instead of dropping legitimate traffic pre-DH.
        match from {
            Some(origin_id) => {
                if !self.peers.contains_key(&origin_id) {
                    return false;
                }
                if !verified_mac2 {
                    let unverified_ok = self.peers.get_mut(&origin_id).is_some_and(|p| {
                        p.has_bad_init_token(false, authenticated_origin, now)
                            && p.has_replay_init_token(false, authenticated_origin, now)
                    });
                    if !unverified_ok {
                        let binding = cookie_binding(origin_id, authenticated_origin);
                        if !self
                            .state
                            .cookies
                            .check_mac2(init.as_bytes(), &binding, now)
                        {
                            if *cookie_replies_sent < max_cookie_replies
                                && self.peers.get_mut(&origin_id).is_some_and(|p| {
                                    p.try_take_cookie_reply_token(authenticated_origin, now)
                                })
                            {
                                *cookie_replies_sent += 1;
                                self.send_cookie_reply(origin_id, init, &binding, now, out);
                            }
                            return false;
                        }
                        verified_mac2 = true;
                    }
                }
                if verified_mac2
                    && !self.peers.get_mut(&origin_id).is_some_and(|p| {
                        p.has_bad_init_token(true, authenticated_origin, now)
                            && p.has_replay_init_token(true, authenticated_origin, now)
                    })
                {
                    tracing::trace!(
                        ?origin_id,
                        "dropping initiation: mac2 bad/replay-init DH gate throttled"
                    );
                    return false;
                }
            }
            None => {
                if !self.state.has_unattributed_init_token(now)
                    || !self.state.has_unattributed_replay_init_token(now)
                {
                    return false;
                }
            }
        }

        // Count against `MAX_HANDSHAKES_PER_RECV_BATCH` and `HandshakeLoad` only once pre-DH
        // cookie/token gates pass and we actually execute X25519 DH (`[M-06]`, `[H-05]`).
        self.state.loads[usize::from(authenticated_origin)].record_initiation(now);
        *handshakes_processed += 1;
        let ids = &self.state.ids;
        let peers = &mut self.peers;
        let handshake = match ReceivedHandshake::new_checked_result(
            init,
            &self.state.my_key,
            &self.state.my_cookie,
            |peer_static| {
                let Some(peer_id) = ids.get_by_nodekey(peer_static) else {
                    return PreSsLookup::UnknownOrInvalid;
                };
                if authenticated_origin && from.is_some_and(|origin_id| origin_id != peer_id) {
                    return PreSsLookup::UnknownOrInvalid;
                }
                let Some(peer) = peers.get_mut(&peer_id) else {
                    return PreSsLookup::UnknownOrInvalid;
                };
                let Some(ref ss) = peer.static_shared else {
                    return PreSsLookup::UnknownOrInvalid;
                };
                PreSsLookup::Known {
                    static_shared: **ss,
                    has_tokens: peer.has_handshake_tokens(now),
                }
            },
        ) {
            Ok(hs) => hs,
            Err(HandshakeParseError::PeerThrottled) => {
                // Authentic peer throttled pre-`ss`: record initiation digest AND debit the
                // origin's `replay_init` bucket so fresh-ephemeral replays cannot burn unbounded
                // `es` X25519 DH CPU (`[H-06]`).
                self.state.record_init_digest(init_digest);
                match from {
                    Some(origin_id) => {
                        if let Some(origin) = self.peers.get_mut(&origin_id) {
                            origin.take_replay_init_token(verified_mac2, authenticated_origin);
                        }
                    }
                    None => {
                        self.state.take_unattributed_replay_init_token();
                    }
                }
                tracing::trace!("peer throttled pre-ss-DH");
                return true;
            }
            Err(HandshakeParseError::BadCrypto) => {
                match from {
                    Some(origin_id) => {
                        if let Some(origin) = self.peers.get_mut(&origin_id) {
                            origin.take_bad_init_token(verified_mac2, authenticated_origin);
                        }
                    }
                    None => {
                        self.state.take_unattributed_init_token();
                    }
                }
                tracing::trace!("parsing received handshake failed");
                return true;
            }
        };
        self.state.record_init_digest(init_digest);

        let Some(peer_id) = self.state.ids.get_by_nodekey(&handshake.peer_static()) else {
            tracing::error!(peer_key = %handshake.peer_static(), "no peer id stored for peer's key");
            return true;
        };
        let Some(peer) = self.peers.get_mut(&peer_id) else {
            tracing::error!(?peer_id, "no peer entry for peer id");
            return true;
        };

        let was_replay = peer.respond_to_handshake(&mut self.state, handshake, now, out);
        if !was_replay {
            out.note_authenticated_peer(peer_id, direct_udp_src);
        }
        if was_replay {
            match from {
                Some(origin_id) => {
                    if let Some(origin) = self.peers.get_mut(&origin_id) {
                        origin.take_replay_init_token(verified_mac2, authenticated_origin);
                    }
                }
                None => {
                    self.state.take_unattributed_replay_init_token();
                }
            }
        }
        true
    }

    /// Queue a cookie reply to `from` in answer to `init` (wireguard-go
    /// `device.SendHandshakeCookie`, `device/send.go`).
    ///
    /// The reply is not itself MAC'd — it carries no `mac1`/`mac2` fields — and is authenticated
    /// only by the AEAD, whose associated data is the initiation's own `mac1`. That binds it to
    /// the exact initiation it answers, so it is useless to anyone who did not send that packet.
    fn send_cookie_reply(
        &mut self,
        from: PeerId,
        init: &crate::messages::HandshakeInitiation,
        binding: &[u8],
        now: Instant,
        out: &mut RecvResult,
    ) {
        let Some(reply) =
            self.state
                .cookies
                .create_reply(init.as_bytes(), init.sender_id, binding, now)
        else {
            tracing::warn!("could not build a cookie reply for a handshake initiation");
            return;
        };

        let pkt = PacketMut::from(reply.as_bytes());
        tracing::debug!(peer_id = ?from, "under load: answering a handshake initiation with a cookie");
        out.queue_to_peer(from).push(pkt);
    }

    /// Dispatch time-based events that are due to occur at or before the given instant.
    ///
    /// Use [`Endpoint::next_event`] to know when to call dispatch_events. It is inefficient but
    /// harmless to call it more frequently than specified by [`Endpoint::next_event`].
    pub fn dispatch_events(&mut self, now: Instant) -> EventResult {
        let mut out = EventResult::default();
        for event in self.state.scheduler.dispatch(now) {
            match event {
                Event::HandshakeTimeout(peer_id) => {
                    let Some(peer) = self.peers.get_mut(&peer_id) else {
                        continue;
                    };
                    peer.handshake_timeout(&mut self.state, &mut out);
                }
                Event::MaybeSendKeepalive(peer_id) => {
                    let Some(peer) = self.peers.get_mut(&peer_id) else {
                        continue;
                    };
                    peer.send_keepalive(now, &mut self.state.scheduler, &mut out);
                }
                Event::PersistentKeepalive(peer_id) => {
                    let Some(peer) = self.peers.get_mut(&peer_id) else {
                        continue;
                    };
                    peer.send_persistent_keepalive(now, &mut self.state, &mut out);
                }
                Event::NewHandshakeTimeout(peer_id) => {
                    let Some(peer) = self.peers.get_mut(&peer_id) else {
                        continue;
                    };
                    peer.new_handshake_timeout(now, &mut self.state, &mut out);
                }
            }
        }
        out
    }

    /// Monotonic generation of the internal WireGuard timer [`Scheduler`], enabling lock-free
    /// skip of `next_event()` checks when no timer state changed.
    #[inline]
    pub fn scheduler_generation(&self) -> u64 {
        self.state.scheduler.generation()
    }

    /// Unique `(instance_id, generation)` pair of the internal WireGuard timer [`Scheduler`].
    #[inline]
    pub fn scheduler_tag(&self) -> (u64, u64) {
        self.state.scheduler.tag()
    }

    /// Returns the next time range in which [`Endpoint::dispatch_events`] should next be called to
    /// dispatch events.
    ///
    /// [`Endpoint::dispatch_events`] should be called at some point in the returned [`TimeRange`]
    /// to keep the wireguard state machine functioning correctly.
    ///
    /// See [`Scheduler::next_dispatch_range`] for additional details.
    pub fn next_event(&self) -> Option<TimeRange> {
        self.state.scheduler.next_dispatch_range()
    }

    /// Return the node key for the selected peer.
    pub fn peer_key(&self, id: PeerId) -> Option<NodePublicKey> {
        let peer = self.peers.get(&id)?;
        Some(peer.config.key)
    }

    /// Return the peer id that has the selected node key.
    pub fn peer_id(&self, key: NodePublicKey) -> Option<PeerId> {
        self.state.ids.get_by_nodekey(&key)
    }

    pub fn peer_id_by_cofactor(&self, cid: &[u8; 32]) -> Option<PeerId> {
        self.state.ids.get_by_cofactor(cid)
    }

    /// Number of session ids currently allocated in the id map. Used by tests to assert there are
    /// no leaked or double-counted session ids after a handshake settles or a peer is torn down.
    #[cfg(test)]
    fn session_id_count(&self) -> usize {
        self.state.ids.sessions.len()
    }

    #[cfg(test)]
    pub(crate) fn multi_peer_parallel_send_count(&self) -> usize {
        self.state.multi_peer_parallel_sends
    }

    #[cfg(test)]
    pub(crate) fn multi_session_parallel_recv_count(&self) -> usize {
        self.state.multi_session_parallel_recvs
    }

    #[cfg(test)]
    pub(crate) fn single_bucket_parallel_recv_count(&self) -> usize {
        self.state.single_bucket_parallel_recvs
    }

    #[cfg(test)]
    pub(crate) fn recv_from_origin_at(
        &mut self,
        from: Option<PeerId>,
        authenticated_origin: bool,
        packets: impl IntoIterator<Item = PacketMut>,
        now: Instant,
    ) -> RecvResult {
        let mut ret = RecvResult::default();
        self.recv_from_origin_into_at(from, authenticated_origin, packets, now, &mut ret);
        ret
    }

    #[cfg(test)]
    pub(crate) fn send_at(
        &mut self,
        now: Instant,
        packets: impl IntoIterator<Item = (PeerId, Vec<PacketMut>)>,
    ) -> SendResult {
        self.send_at_inner(now, packets)
    }

    #[cfg(test)]
    pub(crate) fn send_single_at(
        &mut self,
        peer_id: PeerId,
        packets: Vec<PacketMut>,
        now: Instant,
    ) -> Vec<PacketMut> {
        let Some(peer) = self.peers.get_mut(&peer_id) else {
            ts_packet::pool::recycle_packet_vec(packets);
            return Vec::new();
        };
        let mut single = SinglePeerOut {
            target: peer_id,
            packets: Vec::new(),
        };
        peer.send_at(&mut self.state, now, packets, &mut single);
        single.packets
    }
}

fn insert_or_append_peer_vec(
    map: &mut HashMap<PeerId, Vec<PacketMut>>,
    peer: PeerId,
    mut packets: Vec<PacketMut>,
) {
    if packets.is_empty() {
        ts_packet::pool::recycle_packet_vec(packets);
        return;
    }
    match map.entry(peer) {
        std::collections::hash_map::Entry::Vacant(e) => {
            e.insert(packets);
        }
        std::collections::hash_map::Entry::Occupied(mut e) => {
            e.get_mut().append(&mut packets);
            ts_packet::pool::recycle_packet_vec(packets);
        }
    }
}

trait QueueToPeer {
    fn queue_to_peer(&mut self, peer: PeerId) -> &mut Vec<PacketMut>;

    fn push_to_peer_vec(&mut self, peer: PeerId, mut packets: Vec<PacketMut>) {
        if packets.is_empty() {
            ts_packet::pool::recycle_packet_vec(packets);
            return;
        }
        self.queue_to_peer(peer).append(&mut packets);
        ts_packet::pool::recycle_packet_vec(packets);
    }
}

struct SinglePeerOut {
    target: PeerId,
    packets: Vec<PacketMut>,
}

struct PeerVecOut<'a> {
    target: PeerId,
    packets: &'a mut Vec<PacketMut>,
}

impl QueueToPeer for PeerVecOut<'_> {
    fn queue_to_peer(&mut self, peer: PeerId) -> &mut Vec<PacketMut> {
        debug_assert_eq!(peer, self.target);
        self.packets
    }

    fn push_to_peer_vec(&mut self, peer: PeerId, mut packets: Vec<PacketMut>) {
        debug_assert_eq!(peer, self.target);
        if packets.is_empty() {
            ts_packet::pool::recycle_packet_vec(packets);
            return;
        }
        if self.packets.is_empty() {
            *self.packets = packets;
        } else {
            self.packets.append(&mut packets);
            ts_packet::pool::recycle_packet_vec(packets);
        }
    }
}

impl QueueToPeer for SinglePeerOut {
    fn queue_to_peer(&mut self, peer: PeerId) -> &mut Vec<PacketMut> {
        debug_assert_eq!(peer, self.target);
        &mut self.packets
    }

    fn push_to_peer_vec(&mut self, peer: PeerId, mut packets: Vec<PacketMut>) {
        debug_assert_eq!(peer, self.target);
        if packets.is_empty() {
            ts_packet::pool::recycle_packet_vec(packets);
            return;
        }
        if self.packets.is_empty() {
            self.packets = packets;
        } else {
            self.packets.append(&mut packets);
            ts_packet::pool::recycle_packet_vec(packets);
        }
    }
}

/// The outcome of attempting to send packets to peers.
#[derive(Debug, Default, Eq, PartialEq)]
pub struct SendResult {
    /// Packets to be sent to remote peers.
    pub to_peers: HashMap<PeerId, Vec<PacketMut>>,
}

impl QueueToPeer for SendResult {
    fn queue_to_peer(&mut self, peer: PeerId) -> &mut Vec<PacketMut> {
        self.to_peers.entry(peer).or_default()
    }

    fn push_to_peer_vec(&mut self, peer: PeerId, packets: Vec<PacketMut>) {
        insert_or_append_peer_vec(&mut self.to_peers, peer, packets);
    }
}

trait RecvSink: QueueToPeer {
    fn push_to_local_vec(&mut self, peer: PeerId, packets: Vec<PacketMut>);
    fn note_session_established(&mut self, peer: PeerId);
    fn note_authenticated_peer(
        &mut self,
        peer: PeerId,
        direct_udp_src: Option<(core::net::SocketAddr, Option<core::net::IpAddr>)>,
    );
}

/// Zero-`HashMap` single-peer fast-path receive outcome for [`Endpoint::recv_from_origin_fast`].
#[derive(Debug, Default)]
pub struct FastRecvResult {
    /// Single-peer decrypted local batch on the homogeneous transport-data fast path.
    pub single_local: Option<(PeerId, Vec<PacketMut>)>,
    /// Single direct-UDP `(peer, src, local_ip)` tuple when at most one distinct tuple was seen.
    pub single_auth_peer: Option<(PeerId, core::net::SocketAddr, Option<core::net::IpAddr>)>,
    /// Fallback/auxiliary multi-peer or control fields.
    pub rest: RecvResult,
}

impl FastRecvResult {
    /// Merge `other` into `self`, preserving the zero-`HashMap` `single_local` / `single_auth_peer`
    /// representation when all batches belong to the same peer.
    pub fn merge(&mut self, other: FastRecvResult) {
        let FastRecvResult {
            single_local,
            single_auth_peer,
            rest,
        } = other;
        if let Some((peer, pkts)) = single_local {
            self.push_to_local_vec(peer, pkts);
        }
        for (peer, pkts) in rest.to_local {
            self.push_to_local_vec(peer, pkts);
        }
        for (peer, pkts) in rest.to_peers {
            self.push_to_peer_vec(peer, pkts);
        }
        for peer in rest.sessions_established {
            self.note_session_established(peer);
        }
        if let Some((peer, src, lip)) = single_auth_peer {
            self.note_authenticated_peer(peer, Some((src, lip)));
        }
        for (peer, src, lip) in rest.authenticated_peers {
            self.note_authenticated_peer(peer, Some((src, lip)));
        }
    }
}

impl QueueToPeer for FastRecvResult {
    fn queue_to_peer(&mut self, peer: PeerId) -> &mut Vec<PacketMut> {
        self.rest.queue_to_peer(peer)
    }

    fn push_to_peer_vec(&mut self, peer: PeerId, packets: Vec<PacketMut>) {
        self.rest.push_to_peer_vec(peer, packets);
    }
}

impl RecvSink for FastRecvResult {
    fn push_to_local_vec(&mut self, peer: PeerId, mut packets: Vec<PacketMut>) {
        if packets.is_empty() {
            ts_packet::pool::recycle_packet_vec(packets);
            return;
        }
        if self.rest.to_local.is_empty() {
            match &mut self.single_local {
                None => {
                    self.single_local = Some((peer, packets));
                }
                Some((existing_peer, existing_pkts)) if *existing_peer == peer => {
                    existing_pkts.append(&mut packets);
                    ts_packet::pool::recycle_packet_vec(packets);
                }
                Some(_) => {
                    if let Some((p0, v0)) = self.single_local.take() {
                        self.rest.push_to_local_vec(p0, v0);
                    }
                    self.rest.push_to_local_vec(peer, packets);
                }
            }
        } else {
            self.rest.push_to_local_vec(peer, packets);
        }
    }

    fn note_session_established(&mut self, peer: PeerId) {
        self.rest.note_session_established(peer);
    }

    #[inline]
    fn note_authenticated_peer(
        &mut self,
        peer: PeerId,
        direct_udp_src: Option<(core::net::SocketAddr, Option<core::net::IpAddr>)>,
    ) {
        let Some((src, lip)) = direct_udp_src else {
            return;
        };
        let tuple = (peer, src, lip);
        if self.rest.authenticated_peers.is_empty() {
            match self.single_auth_peer {
                None => self.single_auth_peer = Some(tuple),
                Some(existing) if existing == tuple => {}
                Some(first) => {
                    self.single_auth_peer = None;
                    self.rest.authenticated_peers.push(first);
                    self.rest.authenticated_peers.push(tuple);
                }
            }
        } else if !self.rest.authenticated_peers.contains(&tuple) {
            self.rest.authenticated_peers.push(tuple);
        }
    }
}

/// The outcome of processing received packets.
#[derive(Debug, Default, Eq, PartialEq)]
pub struct RecvResult {
    /// Valid packets from peers to be delivered locally.
    pub to_local: HashMap<PeerId, Vec<PacketMut>>,
    /// Packets to be sent to remote peers.
    pub to_peers: HashMap<PeerId, Vec<PacketMut>>,
    /// Peers whose WireGuard keypair became current for forward transmission while processing this
    /// batch — the moment wireguard-go calls `peer.SendPriorityMessage()` (`device/receive.go`).
    ///
    /// Reported symmetrically: for the **initiator** when the handshake response completes the
    /// handshake, and for the **responder** when the first transport packet authenticates on the
    /// tentative keypair. A rekey establishes a new keypair and so reports again; a peer can appear
    /// more than once only if one batch establishes more than one keypair for it.
    ///
    /// Empty for the overwhelmingly common batch that establishes nothing. The caller decides what
    /// (if anything) to send on the fresh session — see [`Endpoint::send_priority_message`].
    pub sessions_established: Vec<PeerId>,
    /// Distinct `(peer, direct_udp_src, local_ip)` tuples authenticated via direct-UDP WireGuard.
    pub authenticated_peers: Vec<(PeerId, core::net::SocketAddr, Option<core::net::IpAddr>)>,
}

impl RecvSink for RecvResult {
    fn push_to_local_vec(&mut self, peer: PeerId, packets: Vec<PacketMut>) {
        insert_or_append_peer_vec(&mut self.to_local, peer, packets);
    }

    fn note_session_established(&mut self, peer: PeerId) {
        self.sessions_established.push(peer);
    }

    fn note_authenticated_peer(
        &mut self,
        peer: PeerId,
        direct_udp_src: Option<(core::net::SocketAddr, Option<core::net::IpAddr>)>,
    ) {
        if let Some((src, lip)) = direct_udp_src
            && !self.authenticated_peers.contains(&(peer, src, lip))
        {
            self.authenticated_peers.push((peer, src, lip));
        }
    }
}

impl QueueToPeer for RecvResult {
    fn queue_to_peer(&mut self, peer: PeerId) -> &mut Vec<PacketMut> {
        self.to_peers.entry(peer).or_default()
    }

    fn push_to_peer_vec(&mut self, peer: PeerId, packets: Vec<PacketMut>) {
        insert_or_append_peer_vec(&mut self.to_peers, peer, packets);
    }
}

/// The outcome of processing an Event.
#[derive(Debug, Default, Eq, PartialEq)]
pub struct EventResult {
    /// Packets to be sent to remote peers.
    pub to_peers: HashMap<PeerId, Vec<PacketMut>>,
}

impl QueueToPeer for EventResult {
    fn queue_to_peer(&mut self, peer: PeerId) -> &mut Vec<PacketMut> {
        self.to_peers.entry(peer).or_default()
    }

    fn push_to_peer_vec(&mut self, peer: PeerId, packets: Vec<PacketMut>) {
        insert_or_append_peer_vec(&mut self.to_peers, peer, packets);
    }
}

/// An event that Endpoint needs to know about.
#[derive(Debug, Eq, PartialEq, PartialOrd, Ord, Copy, Clone)]
pub enum Event {
    /// Didn't receive a response to a handshake initiation.
    HandshakeTimeout(PeerId),
    /// Send a keepalive packet, if there was no recent outgoing traffic.
    MaybeSendKeepalive(PeerId),
    /// Send a *persistent* keepalive and unconditionally re-arm: keeps a fully-idle tunnel's
    /// NAT/relay path warm (WireGuard `PersistentKeepalive`).
    PersistentKeepalive(PeerId),
    /// We sent data but heard nothing authenticated back within `KEEPALIVE_TIMEOUT + REKEY_TIMEOUT`;
    /// re-initiate the handshake (wireguard-go `newHandshake` / `expiredNewHandshake`).
    NewHandshakeTimeout(PeerId),
}

/// The largest plaintext a peer will carry as a *priority message* around session establishment
/// (wireguard-go `device.MaxPriorityMessageContentSize`, `device/device.go`). A longer message is
/// silently discarded rather than truncated, on the sending side here and in wireguard-go alike.
///
/// Upstream picked a power of two that "leaves significant space when accounting for all WireGuard
/// overhead and encapsulating network protocol headers"; the one message this fork sends — a TSMP
/// disco-key advertisement — is 53 bytes over IPv4 and 73 over IPv6, comfortably inside it.
pub const MAX_PRIORITY_MESSAGE_CONTENT_SIZE: usize = 512;

/// Base interval between handshake-initiation retransmits, `REKEY_TIMEOUT` from wireguard-go
/// `device/constants.go` (`RekeyTimeout = 5s`). The actual scheduled delay adds upward jitter — see
/// [`rekey_retransmit_delay`].
const REKEY_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum random jitter added to each handshake-retransmit interval, in milliseconds —
/// wireguard-go `device/constants.go` `RekeyTimeoutJitterMaxMs = 334`. Go arms the retransmit timer
/// at `RekeyTimeout + fastrandn(RekeyTimeoutJitterMaxMs) ms` (`device/timers.go`
/// `timersHandshakeInitiated`): the jitter is **upward-only** (never fires before `REKEY_TIMEOUT`)
/// and bounds the delay to `[5.000s, 5.334s)`. The jitter desynchronizes peers that lost
/// connectivity simultaneously (so they don't re-initiate in a 5s-periodic thundering herd) and
/// removes the perfectly-periodic 5.000s retransmit cadence that would otherwise fingerprint us
/// against real WireGuard.
const REKEY_TIMEOUT_JITTER_MAX_MS: u64 = 334;

/// The delay until the next handshake-initiation retransmit: `REKEY_TIMEOUT` plus uniform random
/// jitter in `[0, REKEY_TIMEOUT_JITTER_MAX_MS)` milliseconds, matching wireguard-go
/// `timersHandshakeInitiated` (`RekeyTimeout + fastrandn(RekeyTimeoutJitterMaxMs)`). Upward-only:
/// the result is always `>= REKEY_TIMEOUT`, so we never retransmit before Go's 5s floor.
///
/// The `% REKEY_TIMEOUT_JITTER_MAX_MS` introduces modulo bias of at most
/// `REKEY_TIMEOUT_JITTER_MAX_MS / 2^64 ≈ 1.8e-17` — sub-femtosecond skew over a 334 ms span,
/// physically irrelevant for a desync/anti-fingerprint timer. Go's `fastrandn` is itself a biased
/// multiply-shift, so a perfectly-uniform sample here would diverge from the parity target rather
/// than match it; the simple modulo is both faithful and sufficient.
fn rekey_retransmit_delay() -> Duration {
    let jitter_ms = rand::random::<u64>() % REKEY_TIMEOUT_JITTER_MAX_MS;
    REKEY_TIMEOUT + Duration::from_millis(jitter_ms)
}

/// The delay until the "stopped hearing back" re-initiate fires after an authenticated data send:
/// `KEEPALIVE_TIMEOUT + REKEY_TIMEOUT` plus uniform random jitter in
/// `[0, REKEY_TIMEOUT_JITTER_MAX_MS)` ms, byte-faithful to wireguard-go `timersDataSent`
/// (`newHandshake.Mod(KeepaliveTimeout + RekeyTimeout + fastrandn(RekeyTimeoutJitterMaxMs)*ms)`).
/// That is `[15.000s, 15.334s)`. The same upward-only jitter as the retransmit timer desynchronizes
/// peers that lost connectivity together and removes a perfectly-periodic 15s cadence that would
/// fingerprint us against real WireGuard.
fn new_handshake_delay() -> Duration {
    let jitter_ms = rand::random::<u64>() % REKEY_TIMEOUT_JITTER_MAX_MS;
    KEEPALIVE_TIMEOUT + REKEY_TIMEOUT + Duration::from_millis(jitter_ms)
}

/// Forward-only coalescing tail for the handshake-retransmit timer: the scheduler may fire the
/// event anywhere in `[target, target + this]` so it can batch nearby wakeups, but never *before*
/// `target` (which already carries Go's upward jitter). Kept small so the effective retransmit
/// window stays within a few tens of ms of Go's `[5.000s, 5.334s)`.
const HANDSHAKE_RETRANSMIT_COALESCE: Duration = Duration::from_millis(50);

/// Max consecutive handshake-initiation retransmits before giving up (Go wireguard-go
/// `MaxTimerHandshakes = RekeyAttemptTime / RekeyTimeout = 90s / 5s = 18`). After this many failed
/// retransmits, [`Peer::handshake_timeout`] stops retransmitting and tears the session down rather
/// than re-initiating forever; the next outbound packet re-triggers a fresh handshake. Count-based
/// (not a wall clock) to avoid drift from the per-retransmit jitter.
///
/// Total initiations before give-up = 1 (initial) + 18 retransmits = 19, ≈95s of trying. This is
/// one retransmit (~5s) shy of wireguard-go, which gives up on `attempts > 18` (20 initiations,
/// ≈100s); the gate here is `attempts >= 18` after the post-increment. The difference is immaterial
/// — both are within `REKEY_ATTEMPT_TIME`'s intent and the give-up→retry-on-next-packet behavior is
/// identical — but noting it so the count isn't mistaken for byte-exact Go parity.
const MAX_TIMER_HANDSHAKES: u32 = 18;

#[cfg(test)]
mod tests;
