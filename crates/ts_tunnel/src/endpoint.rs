use core::time::Duration;
use std::{
    cmp::min,
    collections::{HashMap, VecDeque, vec_deque},
    time::Instant,
};

use crate::scheduler::{Handle, Scheduler, TimeRange};
use ts_keys::{NodeKeyPair, NodePublicKey};
use ts_packet::PacketMut;
use zerocopy::IntoBytes;

use crate::{
    config::{PeerConfig, PeerId},
    handshake::{
        Handshake, HandshakeParseError, PreSsLookup, ReceivedHandshake, SessionPair,
        initiate_handshake,
    },
    macs::{CookieGenerator, MACReceiver, MACSender},
    messages::{HandshakeResponse, Message, SessionId},
    session::{ReceiveSession, TransmitSession},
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
        recv: Box<ReceiveSession>,
        recv_prev: Option<Box<ReceiveSession>>,
        send: TransmitSession,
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
        tracing::trace!(recv_id = ?next.recv.id(), is_initiator, "activating new session");

        match self.take() {
            SessionState::None(queue) => {
                let mut ret: Vec<PacketMut> = queue.into();
                let sealed = next.send.encrypt_slice(&mut ret);
                ret.truncate(sealed);
                *self = SessionState::Active {
                    send: next.send,
                    recv: Box::new(next.recv),
                    recv_prev: None,
                    is_initiator,
                    last_minute_handshake_sent: false,
                };
                ret
            }
            SessionState::Active {
                recv,
                mut recv_prev,
                ..
            } => {
                recv_prev
                    .take()
                    .inspect(|recv_prev| endpoint.ids.remove_session(recv_prev.id()));
                *self = SessionState::Active {
                    send: next.send,
                    recv: Box::new(next.recv),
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

    /// Deactivate the session, releasing any active session IDs.
    fn deactivate(&mut self, endpoint: &mut EndpointState) {
        if let SessionState::Active {
            recv,
            mut recv_prev,
            ..
        } = self.take()
        {
            endpoint.ids.remove_session(recv.id());
            recv_prev
                .as_mut()
                .inspect(|recv_prev| endpoint.ids.remove_session(recv_prev.id()));
        }
    }

    /// Encrypt a keepalive packet for transmission.
    ///
    /// Returns None if the session cannot currently transmit.
    fn encrypt_keepalive(&mut self) -> Option<PacketMut> {
        if let SessionState::Active { send, .. } = self
            && !send.expired(Instant::now())
        {
            let mut packet = vec![PacketMut::new(0)];
            if send.encrypt_slice(&mut packet) == 1 {
                packet.pop()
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
    /// [`Self::encrypt_or_queue`] this never queues and never tears the session down: Go is explicit
    /// that a priority message "is only intended to flow around symmetric session establishment, but
    /// it should never trigger a new session", so a missing or spent keypair simply drops it.
    fn encrypt_priority(&mut self, msg: &[u8]) -> Option<PacketMut> {
        if let SessionState::Active { send, .. } = self
            && !send.expired(Instant::now())
        {
            let mut packet = vec![PacketMut::from(msg)];
            if send.encrypt_slice(&mut packet) == 1 {
                packet.pop()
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
    fn encrypt_or_queue(
        &mut self,
        endpoint: &mut EndpointState,
        mut packets: Vec<PacketMut>,
    ) -> Option<Vec<PacketMut>> {
        match self {
            SessionState::None(queue) => {
                queue.append(packets);
                None
            }
            SessionState::Active { send, .. } => {
                if send.expired(Instant::now()) {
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
    fn get_recv(&mut self, id: SessionId) -> Option<&mut ReceiveSession> {
        self.get_recv_at(id, Instant::now())
    }

    fn get_recv_at(&mut self, id: SessionId, now: Instant) -> Option<&mut ReceiveSession> {
        match self {
            SessionState::None(_) => None,
            SessionState::Active {
                recv, recv_prev, ..
            } => {
                if recv.id() == id && !recv.expired(now) {
                    Some(recv)
                } else if let Some(recv_prev) = recv_prev.as_mut()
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
        match self {
            SessionState::None(_) => true,
            SessionState::Active { send, .. } => send.stale(Instant::now()),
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
}

impl IdMap {
    /// Return the peer handle for a node public key, if any.
    fn get_by_nodekey(&self, key: &NodePublicKey) -> Option<PeerId> {
        self.node_keys.get(key).copied()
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
    send_another_keepalive: bool,
    /// Pending persistent-keepalive timer, if a persistent keepalive is configured and a session is
    /// (or was) active. Distinct from `keepalive` (the reactive WireGuard §6.5 keepalive): this one
    /// re-arms unconditionally and fires on a totally idle tunnel. See
    /// [`PeerConfig::persistent_keepalive_interval`].
    persistent_keepalive: Option<Handle<Event>>,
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
    /// Per-attributed-origin failed initiation DH gates (`[H-05]`): debited strictly when
    /// `ReceivedHandshake::new_checked` returns `None`, so valid-AEAD replays and legitimate
    /// roaming never drain them, and uncookie'd spoof floods cannot exhaust the `mac2`-verified
    /// bucket needed for cookie challenge completion.
    unverified_bad_init_mt: u32,
    last_unverified_bad_init_refill: Option<Instant>,
    mac2_bad_init_mt: u32,
    last_mac2_bad_init_refill: Option<Instant>,
    /// Per-origin valid-AEAD replay initiation DH gates (`[H-10]`).
    unverified_replay_init_mt: u32,
    last_unverified_replay_init_refill: Option<Instant>,
    mac2_replay_init_mt: u32,
    last_mac2_replay_init_refill: Option<Instant>,
    /// Per-peer failed `HandshakeResponse` DH gates (`[H-12]`).
    unverified_bad_resp_mt: u32,
    last_unverified_bad_resp_refill: Option<Instant>,
    mac2_bad_resp_mt: u32,
    last_mac2_bad_resp_refill: Option<Instant>,
    /// Per-origin `CookieReply` emission cap so pre-DH floods cannot amplify `CookieReply` work (`[H-05]`).
    cookie_reply_mt: u32,
    last_cookie_reply_refill: Option<Instant>,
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
            send_another_keepalive: false,
            persistent_keepalive: None,
            new_handshake: None,
            handshake_attempts: 0,
            static_shared,
            handshake_recv_tokens_mt: 8_000,
            last_handshake_recv_refill: None,
            unverified_bad_init_mt: 16_000,
            last_unverified_bad_init_refill: None,
            mac2_bad_init_mt: 8_000,
            last_mac2_bad_init_refill: None,
            unverified_replay_init_mt: 8_000,
            last_unverified_replay_init_refill: None,
            mac2_replay_init_mt: 8_000,
            last_mac2_replay_init_refill: None,
            unverified_bad_resp_mt: 16_000,
            last_unverified_bad_resp_refill: None,
            mac2_bad_resp_mt: 8_000,
            last_mac2_bad_resp_refill: None,
            cookie_reply_mt: 256_000,
            last_cookie_reply_refill: None,
        }
    }

    fn refill_mt(
        mt: &mut u32,
        last_refill: &mut Option<Instant>,
        now: Instant,
        burst_mt: u32,
        refill_per_sec: u64,
    ) {
        if let Some(last) = *last_refill {
            let raw_ms = now.saturating_duration_since(last).as_millis();
            let elapsed_ms = raw_ms.min(60_000) as u64;
            if elapsed_ms > 0 {
                let added = (elapsed_ms * refill_per_sec).min(u64::from(burst_mt)) as u32;
                *mt = mt.saturating_add(added).min(burst_mt);
                if *mt >= burst_mt || raw_ms >= 60_000 {
                    *last_refill = Some(now);
                } else {
                    *last_refill = Some(last + Duration::from_millis(elapsed_ms));
                }
            }
        } else {
            *last_refill = Some(now);
        }
    }

    fn has_bad_init_token(&mut self, verified_mac2: bool, now: Instant) -> bool {
        if verified_mac2 {
            Self::refill_mt(
                &mut self.mac2_bad_init_mt,
                &mut self.last_mac2_bad_init_refill,
                now,
                8_000,
                4,
            );
            self.mac2_bad_init_mt >= 1_000
        } else {
            Self::refill_mt(
                &mut self.unverified_bad_init_mt,
                &mut self.last_unverified_bad_init_refill,
                now,
                16_000,
                8,
            );
            self.unverified_bad_init_mt >= 1_000
        }
    }

    fn take_bad_init_token(&mut self, verified_mac2: bool) {
        if verified_mac2 {
            self.mac2_bad_init_mt = self.mac2_bad_init_mt.saturating_sub(1_000);
        } else {
            self.unverified_bad_init_mt = self.unverified_bad_init_mt.saturating_sub(1_000);
        }
    }

    fn has_replay_init_token(&mut self, verified_mac2: bool, now: Instant) -> bool {
        if verified_mac2 {
            Self::refill_mt(
                &mut self.mac2_replay_init_mt,
                &mut self.last_mac2_replay_init_refill,
                now,
                8_000,
                4,
            );
            self.mac2_replay_init_mt >= 1_000
        } else {
            Self::refill_mt(
                &mut self.unverified_replay_init_mt,
                &mut self.last_unverified_replay_init_refill,
                now,
                8_000,
                4,
            );
            self.unverified_replay_init_mt >= 1_000
        }
    }

    fn take_replay_init_token(&mut self, verified_mac2: bool) {
        if verified_mac2 {
            self.mac2_replay_init_mt = self.mac2_replay_init_mt.saturating_sub(1_000);
        } else {
            self.unverified_replay_init_mt = self.unverified_replay_init_mt.saturating_sub(1_000);
        }
    }

    fn has_bad_resp_token(&mut self, verified_mac2: bool, now: Instant) -> bool {
        if verified_mac2 {
            Self::refill_mt(
                &mut self.mac2_bad_resp_mt,
                &mut self.last_mac2_bad_resp_refill,
                now,
                8_000,
                4,
            );
            self.mac2_bad_resp_mt >= 1_000
        } else {
            Self::refill_mt(
                &mut self.unverified_bad_resp_mt,
                &mut self.last_unverified_bad_resp_refill,
                now,
                16_000,
                8,
            );
            self.unverified_bad_resp_mt >= 1_000
        }
    }

    fn take_bad_resp_token(&mut self, verified_mac2: bool) {
        if verified_mac2 {
            self.mac2_bad_resp_mt = self.mac2_bad_resp_mt.saturating_sub(1_000);
        } else {
            self.unverified_bad_resp_mt = self.unverified_bad_resp_mt.saturating_sub(1_000);
        }
    }

    fn try_take_cookie_reply_token(&mut self, now: Instant) -> bool {
        Self::refill_mt(
            &mut self.cookie_reply_mt,
            &mut self.last_cookie_reply_refill,
            now,
            256_000,
            32,
        );
        if self.cookie_reply_mt >= 1_000 {
            self.cookie_reply_mt -= 1_000;
            true
        } else {
            false
        }
    }

    /// Non-consuming check whether the per-peer initiation bucket currently holds a token (`[H-08]`).
    fn has_handshake_tokens(&mut self, now: Instant) -> bool {
        Self::refill_mt(
            &mut self.handshake_recv_tokens_mt,
            &mut self.last_handshake_recv_refill,
            now,
            8_000,
            5,
        );
        self.handshake_recv_tokens_mt >= 1_000
    }

    fn allow_handshake_initiation(&mut self, now: Instant) -> bool {
        Self::refill_mt(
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
        // Forward-only window like the retransmit timer: never fire before the jittered target.
        let target = Instant::now() + new_handshake_delay();
        let tr = TimeRange::new(target, target + HANDSHAKE_RETRANSMIT_COALESCE);
        self.new_handshake = Some(scheduler.add(tr, Event::NewHandshakeTimeout(self.id)));
    }

    /// Cancel the pending "stopped hearing back" timer (wireguard-go
    /// `timersAnyAuthenticatedPacketReceived` → `newHandshake.Del()`): any authenticated packet
    /// received — data, keepalive, or a completed handshake — proves the peer is still reachable on
    /// this path, so the re-initiate is no longer needed.
    fn cancel_new_handshake(&mut self) {
        if let Some(handle) = self.new_handshake.take() {
            handle.cancel();
        }
    }

    fn cancel_keepalive(&mut self) {
        self.send_another_keepalive = false;
        if let Some(handle) = self.keepalive.take() {
            handle.cancel();
        }
    }

    fn schedule_keepalive(&mut self, scheduler: &mut Scheduler<Event>) {
        if self.keepalive.is_some() {
            self.send_another_keepalive = true;
            return;
        }
        let tr = TimeRange::new_around(Instant::now() + KEEPALIVE_TIMEOUT, Duration::from_secs(1));
        self.keepalive = Some(scheduler.add(tr, Event::MaybeSendKeepalive(self.id)));
    }

    /// (Re)arm the persistent-keepalive timer for this peer's configured interval, cancelling any
    /// previously-scheduled persistent keepalive.
    ///
    /// Called both when a session becomes active and after every *outgoing authenticated* packet, so
    /// the timer always measures the time since the last outbound traffic — a persistent keepalive
    /// only fires once the tunnel has been silent (outbound) for a full interval. No-op when the peer
    /// has no persistent keepalive configured. Note this is independent of the reactive `keepalive`
    /// timer (WireGuard §6.5), which is armed only by *inbound* traffic.
    fn arm_persistent_keepalive(&mut self, scheduler: &mut Scheduler<Event>) {
        // `effective_persistent_keepalive` normalizes a `Some(ZERO)` / sub-minimum interval to
        // `None` (WireGuard treats `PersistentKeepalive = 0` as "off"; a near-zero interval would
        // otherwise re-arm every tick — a send-flood). Reading it here is the single chokepoint that
        // arms the timer, so the guard applies everywhere the keepalive is (re)armed.
        let Some(interval) = self.config.effective_persistent_keepalive() else {
            return;
        };
        // Fire *at* the interval, never after it. The scheduler dispatches at the END of a
        // `TimeRange`, so the window must end at `now + interval`; we give it a small lead so a
        // batched dispatch can coalesce nearby peers' keepalives without ever pushing a keepalive
        // *past* the interval. Pushing it later would risk the NAT/relay mapping (≈30s UDP timeout,
        // which the 25s default sits under) expiring before the refresh — so, unlike the one-shot
        // reactive keepalive (WireGuard §6.5, which jitters ±1s around its deadline), a recurring
        // persistent keepalive must not jitter upward. Each peer's timer is anchored to its own
        // last-send instant, so peers are naturally desynchronized without added jitter.
        let now = Instant::now();
        let deadline = now + interval;
        // Lead = min(1s, interval/4), clamped so the window start never precedes `now`.
        let lead = Duration::from_secs(1).min(interval / 4);
        let tr = TimeRange::new(deadline.checked_sub(lead).unwrap_or(now).max(now), deadline);
        let handle = scheduler.add(tr, Event::PersistentKeepalive(self.id));
        if let Some(prev) = self.persistent_keepalive.replace(handle) {
            prev.cancel();
        }
    }

    // TODO: consider replacing outparam with plain SendResult that supports merging.
    fn send(
        &mut self,
        endpoint: &mut EndpointState,
        packets: Vec<PacketMut>,
        out: &mut SendResult,
    ) {
        if let Some(mut packets) = self.session.encrypt_or_queue(endpoint, packets) {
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
            out.queue_to_peer(self.id).append(&mut packets);
            // Fall through to check if the session is in need of rotation.
        }

        if self.handshake.is_active() {
            tracing::trace!("handshake is already in-flight, bail");
            return;
        }

        if !self.session.needs_rotation() {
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
                .encrypt_or_queue(endpoint, packets)
                .unwrap_or_default();
        }
        // Any outbound packet satisfies a pending reactive keepalive (`[M-17]`).
        self.cancel_keepalive();
        self.arm_persistent_keepalive(&mut endpoint.scheduler);
        out.queue_to_peer(self.id).append(&mut packets);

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
        out: &mut RecvResult,
    ) {
        self.recv_transport_data_at(endpoint, session_id, packets, Instant::now(), out);
    }

    fn recv_transport_data_at(
        &mut self,
        endpoint: &mut EndpointState,
        session_id: SessionId,
        mut packets: Vec<PacketMut>,
        now: Instant,
        out: &mut RecvResult,
    ) {
        if let Some(session) = self.session.get_recv_at(session_id, now) {
            packets = session.decrypt(packets);
            if !packets.is_empty() {
                // Any authenticated packet (data OR keepalive — both decrypt non-empty here, a
                // keepalive's empty *payload* still arrives as a verified, header-stripped packet)
                // proves the peer is reachable on this path, so cancel the "stopped hearing back"
                // re-initiate timer (Go `timersAnyAuthenticatedPacketReceived`).
                self.cancel_new_handshake();
                // A keepalive decrypts to an empty payload but is still retained here (AEAD verified,
                // header+tag stripped). Distinguish *data* packets from keepalives: only a real data
                // packet arms the reactive keepalive, mirroring wireguard-go's `dataPacketReceived`
                // gate (`device/receive.go` skips a `len==0` packet via `continue` before
                // `timersDataReceived`, which is what arms `sendKeepalive`). Without this, a received
                // keepalive would arm a keepalive in reply, and two peers settle into a perpetual
                // ~1-packet-per-`KEEPALIVE_TIMEOUT` idle ping-pong that real WireGuard lets go silent.
                let data_received = packets.iter().any(|p| !p.as_ref().is_empty());

                // CROSS-CRATE INVARIANT: a delivered buffer may carry trailing AEAD zero-padding (the
                // send side rounds each plaintext up to `PADDING_MULTIPLE` before sealing; the receiver
                // does NOT trim it). A consumer of these `to_local` buffers MUST bound the real packet
                // by the inner IP header's total-length field, never by `buf.len()` — reading the
                // buffer length as the packet length would mis-parse padded fork-to-fork traffic.
                // Today's consumers honor this (smoltcp reads the IP total-length; the fallback-TCP /
                // src-addr paths use fixed header offsets), so the trailing pad is inert.
                out.queue_to_local(self.id).append(&mut packets);

                if data_received {
                    self.schedule_keepalive(&mut endpoint.scheduler);
                }

                // Receive-triggered rekey (Go `keepKeyFreshReceiving`): a packet authenticated on
                // this keypair — a keepalive counts, since it proves the peer is live on this keypair
                // — so this is gated on any authenticated packet, NOT on `data_received`. If we
                // initiated the session and it is past the receive rekey threshold, enqueue a fresh
                // handshake (unless one is already in flight) so the keys refresh before they
                // hard-expire at REJECT_AFTER_TIME, keeping a mostly-inbound, send-idle session alive.
                if !self.handshake.is_active() && self.session.keep_key_fresh_receiving(now) {
                    // Receive-triggered rekey is a fresh handshake (resets the give-up counter).
                    self.start_handshake(endpoint, out, false);
                }
            }
            return;
        }

        let Some((session, mut packets)) = self.handshake.confirm(session_id, packets, now) else {
            // TODO: log
            return;
        };

        // An authenticated transport packet confirmed a tentative responder session — peer is
        // reachable, so cancel the "stopped hearing back" re-initiate timer (Go
        // `timersAnyAuthenticatedPacketReceived`).
        self.cancel_new_handshake();

        let data_received = packets.iter().any(|p| !p.as_ref().is_empty());
        out.queue_to_local(self.id).append(&mut packets);

        // The peer initiated and we responded; this transport packet confirms the tentative
        // responder session: we are the RESPONDER of this keypair (must not receive-rekey it).
        let mut packets_for_peer = self
            .session
            .activate(endpoint, session, /* is_initiator = */ false);
        // A fresh send session is live (responder side): start the persistent-keepalive clock.
        self.arm_persistent_keepalive(&mut endpoint.scheduler);
        if !packets_for_peer.is_empty() {
            self.cancel_keepalive();
            self.arm_new_handshake(&mut endpoint.scheduler);
            out.queue_to_peer(self.id).append(&mut packets_for_peer);
        } else if data_received {
            self.schedule_keepalive(&mut endpoint.scheduler);
        }

        // The responder's keypair becomes current the moment a transport packet authenticates on
        // it, which is where wireguard-go calls `peer.SendPriorityMessage()` on this side
        // (`device/receive.go`, inside the `peer.ReceivedWithKeypair(elem.keypair)` branch). The
        // advertisement is symmetric: both ends send one around the same session establishment.
        out.note_session_established(self.id);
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
            Instant::now(),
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
    fn new_handshake_timeout(&mut self, endpoint: &mut EndpointState, out: &mut EventResult) {
        self.new_handshake = None; // the timer fired; the handle is spent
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
            self.cancel_new_handshake();
            return;
        }

        self.handshake_attempts += 1;
        self.start_handshake(endpoint, out, true);
    }

    fn send_keepalive(&mut self, scheduler: &mut Scheduler<Event>, out: &mut EventResult) {
        // This timer has fired; clear the spent handle before deciding whether to re-arm.
        self.keepalive = None;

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
    fn send_persistent_keepalive(&mut self, endpoint: &mut EndpointState, out: &mut EventResult) {
        // This timer has fired; drop the stale handle before deciding whether to re-arm.
        self.persistent_keepalive = None;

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
        self.cancel_keepalive();
        if let Some(handle) = self.persistent_keepalive.take() {
            handle.cancel();
        }
        self.cancel_new_handshake();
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

/// A WireGuard endpoint capable of communicating with multiple remote peers.
pub struct Endpoint {
    state: EndpointState,
    peers: HashMap<PeerId, Peer>,
}

struct EndpointState {
    my_key: NodeKeyPair,

    my_cookie: MACReceiver,
    /// Responder-side cookie issuance, consulted only while [`HandshakeLoad`] says we are under
    /// load. Idle (and holding no secret at all) on a normally-loaded node.
    cookies: CookieGenerator,
    /// Arrival counter for inbound handshake initiations: the under-load signal that decides
    /// whether an initiation has to carry a valid `mac2`.
    load: HandshakeLoad,
    /// Rate limiter for unattributed (`from == None`) handshakes when `under_load` (`[H-08]`, `[L-05]`).
    unattributed_under_load_mt: u32,
    unattributed_under_load_refill: Option<Instant>,
    /// Rate limiter for failed unattributed (`from == None`) initiation `es` DH attempts (`[H-05]`).
    unattributed_init_mt: u32,
    unattributed_init_refill: Option<Instant>,
    /// Rate limiter for replayed unattributed (`from == None`) initiation DH attempts (`[H-10]`).
    unattributed_replay_init_mt: u32,
    unattributed_replay_init_refill: Option<Instant>,
    /// Ring buffer of the last 512 accepted initiation BLAKE2s digests covering
    /// `(my_pub, ephemeral_pub, static_pub_sealed, timestamp_sealed)` — excluding malleable
    /// `sender_id` so exact replays with mutated `sender_id` are dropped pre-DH (`[H-06]`).
    recent_init_digests: Box<[[u8; 16]; 512]>,
    recent_init_digest_pos: usize,
    recent_init_digest_len: usize,
    ids: IdMap,
    timestamps: TAI64NClock,
    scheduler: Scheduler<Event>,
}

impl EndpointState {
    fn allow_unattributed_under_load(&mut self, now: Instant) -> bool {
        Peer::refill_mt(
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
        Peer::refill_mt(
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
        Peer::refill_mt(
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

    fn seen_init_digest(&self, digest: &[u8; 16]) -> bool {
        self.recent_init_digests[..self.recent_init_digest_len].contains(digest)
    }

    fn record_init_digest(&mut self, digest: [u8; 16]) {
        if self.seen_init_digest(&digest) {
            return;
        }
        self.recent_init_digests[self.recent_init_digest_pos] = digest;
        self.recent_init_digest_pos =
            (self.recent_init_digest_pos + 1) % self.recent_init_digests.len();
        self.recent_init_digest_len =
            (self.recent_init_digest_len + 1).min(self.recent_init_digests.len());
    }

    fn clear_init_digests(&mut self) {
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
        Self {
            state: EndpointState {
                my_key,
                my_cookie,
                cookies,
                load: Default::default(),
                unattributed_under_load_mt: 16_000,
                unattributed_under_load_refill: None,
                unattributed_init_mt: 32_000,
                unattributed_init_refill: None,
                unattributed_replay_init_mt: 16_000,
                unattributed_replay_init_refill: None,
                recent_init_digests: Box::new([[0u8; 16]; 512]),
                recent_init_digest_pos: 0,
                recent_init_digest_len: 0,
                ids: Default::default(),
                timestamps: Default::default(),
                scheduler: Default::default(),
            },
            peers: HashMap::new(),
        }
    }

    /// Return this endpoint's current static WireGuard public key.
    pub fn node_public_key(&self) -> NodePublicKey {
        self.state.my_key.public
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
        self.state.my_cookie = MACReceiver::new(&my_key.public);
        self.state.cookies = CookieGenerator::new(&my_key.public);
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
        // Check before touching the old peer so a collision cannot leave its indexes inconsistent.
        assert!(
            self.state
                .ids
                .get_by_nodekey(&cfg.key)
                .is_none_or(|owner| owner == id),
            "nodekey collision"
        );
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
                    match new_interval {
                        Some(_) if !matches!(peer.session, SessionState::None(_)) => {
                            peer.arm_persistent_keepalive(&mut self.state.scheduler);
                        }
                        _ => {
                            if let Some(handle) = peer.persistent_keepalive.take() {
                                handle.cancel();
                            }
                        }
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
        let mut ret = SendResult::default();
        for (peer_id, packets) in packets {
            let Some(peer) = self.peers.get_mut(&peer_id) else {
                tracing::warn!(?peer_id, "no peer stored for id");
                continue;
            };

            tracing::debug!(
                ?peer_id,
                n_packets = packets.len(),
                "processing send packets"
            );

            peer.send(&mut self.state, packets, &mut ret);
        }
        ret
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
        let mut ret = RecvResult::default();
        let mut handshakes: Vec<PacketMut> = Vec::new();
        // Fast path: almost all high-throughput batches carry packets for a single WireGuard
        // `SessionId`, avoiding an extra `Vec` allocation until a second distinct session appears;
        // `Many` uses an insertion-ordered `Vec` rather than `HashMap` so multi-session batches
        // crossing a rekey activation never process the new session out of wire order and evict
        // `recv_prev` ahead of trailing packets on the retiring session (`[L-06]`).
        enum SessionBuckets {
            Empty,
            Single(SessionId, Vec<PacketMut>),
            Many(Vec<(SessionId, Vec<PacketMut>)>),
        }
        impl SessionBuckets {
            fn push(&mut self, id: SessionId, packet: PacketMut) {
                match self {
                    Self::Empty => {
                        let mut v = Vec::with_capacity(16);
                        v.push(packet);
                        *self = Self::Single(id, v);
                    }
                    Self::Single(existing, v) if *existing == id => {
                        v.push(packet);
                    }
                    Self::Single(_, _) => {
                        let Self::Single(existing, v) = std::mem::replace(self, Self::Empty) else {
                            unreachable!()
                        };
                        let mut list = Vec::with_capacity(4);
                        list.push((existing, v));
                        list.push((id, vec![packet]));
                        *self = Self::Many(list);
                    }
                    Self::Many(list) => {
                        if let Some((_, bucket)) = list.iter_mut().find(|(sid, _)| *sid == id) {
                            bucket.push(packet);
                        } else {
                            list.push((id, vec![packet]));
                        }
                    }
                }
            }
        }
        let mut packets_by_session = SessionBuckets::Empty;

        for packet in packets {
            match Message::try_from(packet.as_ref()) {
                Ok(Message::HandshakeInitiation(_)) => handshakes.push(packet),
                Ok(message) => {
                    if let Some(session_id) = message.receiver_id() {
                        packets_by_session.push(session_id, packet);
                    }
                }
                Err(()) => {
                    tracing::debug!(len = packet.len(), "dropping malformed wireguard message");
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
                packet,
                digest,
                &mut handshakes_processed,
                MAX_HANDSHAKES_PER_RECV_BATCH,
                &mut cookie_replies_sent,
                MAX_COOKIE_REPLIES_PER_RECV_BATCH,
                &mut ret,
            );
        }

        match packets_by_session {
            SessionBuckets::Empty => {}
            SessionBuckets::Single(session_id, packets) => {
                tracing::trace!(n = 1, "processing packets");
                self.dispatch_session_packets(
                    session_id,
                    from,
                    &mut handshakes_processed,
                    MAX_HANDSHAKES_PER_RECV_BATCH,
                    &mut cookie_replies_sent,
                    MAX_COOKIE_REPLIES_PER_RECV_BATCH,
                    packets,
                    &mut ret,
                );
            }
            SessionBuckets::Many(list) => {
                tracing::trace!(n = list.len(), "processing packets");
                for (session_id, packets) in list {
                    self.dispatch_session_packets(
                        session_id,
                        from,
                        &mut handshakes_processed,
                        MAX_HANDSHAKES_PER_RECV_BATCH,
                        &mut cookie_replies_sent,
                        MAX_COOKIE_REPLIES_PER_RECV_BATCH,
                        packets,
                        &mut ret,
                    );
                }
            }
        }

        ret
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch_session_packets(
        &mut self,
        session_id: SessionId,
        from: Option<PeerId>,
        handshakes_processed: &mut usize,
        max_handshakes: usize,
        cookie_replies_sent: &mut usize,
        max_cookie_replies: usize,
        mut packets: Vec<PacketMut>,
        out: &mut RecvResult,
    ) {
        let Some(&target_peer_id) = self.state.ids.get_by_session_id(&session_id) else {
            tracing::debug!(?session_id, "session not found");
            return;
        };
        if !self.peers.contains_key(&target_peer_id) {
            tracing::warn!(?target_peer_id, "no peer found");
            return;
        }
        let pre_len = packets.len();
        let mut resp_packets = Vec::new();
        packets.retain_mut(|packet| match Message::try_from(packet.as_ref()) {
            Err(()) => {
                tracing::trace!("dropping invalid packet");
                false
            }
            Ok(Message::TransportDataHeader(_)) => true,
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
            let Ok(Message::HandshakeResponse(resp)) = Message::try_from(pkt.as_ref()) else {
                continue;
            };
            self.process_handshake_response(
                target_peer_id,
                from,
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
            peer.recv_transport_data(&mut self.state, session_id, packets, out);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn process_handshake_response(
        &mut self,
        target_peer_id: PeerId,
        from: Option<PeerId>,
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
        let now = Instant::now();
        // Query read-only `under_load` first and only record arrivals admitted past pre-DH
        // cookie/token gates (`[H-05]`).
        let under_load = self.state.load.under_load(now);
        let mut verified_mac2 = false;
        if under_load {
            match from {
                Some(origin_id) => {
                    let binding = cookie_binding(origin_id);
                    if !self
                        .state
                        .cookies
                        .check_mac2(packet.as_bytes(), &binding, now)
                    {
                        if *cookie_replies_sent < max_cookie_replies
                            && self
                                .peers
                                .get_mut(&origin_id)
                                .is_some_and(|p| p.try_take_cookie_reply_token(now))
                        {
                            *cookie_replies_sent += 1;
                            if *handshakes_processed + *cookie_replies_sent <= max_handshakes {
                                self.state.load.record_initiation(now);
                            }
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
                    && !self
                        .peers
                        .get_mut(&origin_id)
                        .is_some_and(|p| p.has_bad_resp_token(false, now))
                {
                    let binding = cookie_binding(origin_id);
                    if !self
                        .state
                        .cookies
                        .check_mac2(packet.as_bytes(), &binding, now)
                    {
                        if *cookie_replies_sent < max_cookie_replies
                            && self
                                .peers
                                .get_mut(&origin_id)
                                .is_some_and(|p| p.try_take_cookie_reply_token(now))
                        {
                            *cookie_replies_sent += 1;
                            if *handshakes_processed + *cookie_replies_sent <= max_handshakes {
                                self.state.load.record_initiation(now);
                            }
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
                        .is_some_and(|p| p.has_bad_resp_token(true, now))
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

        self.state.load.record_initiation(now);
        *handshakes_processed += 1;
        let completed = self
            .peers
            .get_mut(&target_peer_id)
            .is_some_and(|p| p.finish_handshake_response(&mut self.state, packet, now, out));
        if !completed {
            match from {
                Some(origin_id) => {
                    if let Some(origin) = self.peers.get_mut(&origin_id) {
                        origin.take_bad_resp_token(verified_mac2);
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
        packet: PacketMut,
        init_digest: [u8; 16],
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
        let Ok(Message::HandshakeInitiation(init)) = Message::try_from(packet.as_ref()) else {
            tracing::debug!("message parsing failed");
            return false;
        };
        if *handshakes_processed >= max_handshakes {
            return false;
        }
        let now = Instant::now();
        // Query read-only `under_load` first and only record arrivals admitted past pre-DH
        // cookie/token gates (`[H-05]`).
        let under_load = self.state.load.under_load(now);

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
                    let binding = cookie_binding(from);
                    if !self
                        .state
                        .cookies
                        .check_mac2(init.as_bytes(), &binding, now)
                    {
                        if *cookie_replies_sent < max_cookie_replies
                            && self
                                .peers
                                .get_mut(&from)
                                .is_some_and(|p| p.try_take_cookie_reply_token(now))
                        {
                            *cookie_replies_sent += 1;
                            if *handshakes_processed + *cookie_replies_sent <= max_handshakes {
                                self.state.load.record_initiation(now);
                            }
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
                        p.has_bad_init_token(false, now) && p.has_replay_init_token(false, now)
                    });
                    if !unverified_ok {
                        let binding = cookie_binding(origin_id);
                        if !self
                            .state
                            .cookies
                            .check_mac2(init.as_bytes(), &binding, now)
                        {
                            if *cookie_replies_sent < max_cookie_replies
                                && self
                                    .peers
                                    .get_mut(&origin_id)
                                    .is_some_and(|p| p.try_take_cookie_reply_token(now))
                            {
                                *cookie_replies_sent += 1;
                                if *handshakes_processed + *cookie_replies_sent <= max_handshakes {
                                    self.state.load.record_initiation(now);
                                }
                                self.send_cookie_reply(origin_id, init, &binding, now, out);
                            }
                            return false;
                        }
                        verified_mac2 = true;
                    }
                }
                if verified_mac2
                    && !self.peers.get_mut(&origin_id).is_some_and(|p| {
                        p.has_bad_init_token(true, now) && p.has_replay_init_token(true, now)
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
        self.state.load.record_initiation(now);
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
                            origin.take_replay_init_token(verified_mac2);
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
                            origin.take_bad_init_token(verified_mac2);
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
        if was_replay {
            match from {
                Some(origin_id) => {
                    if let Some(origin) = self.peers.get_mut(&origin_id) {
                        origin.take_replay_init_token(verified_mac2);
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
                    peer.send_keepalive(&mut self.state.scheduler, &mut out);
                }
                Event::PersistentKeepalive(peer_id) => {
                    let Some(peer) = self.peers.get_mut(&peer_id) else {
                        continue;
                    };
                    peer.send_persistent_keepalive(&mut self.state, &mut out);
                }
                Event::NewHandshakeTimeout(peer_id) => {
                    let Some(peer) = self.peers.get_mut(&peer_id) else {
                        continue;
                    };
                    peer.new_handshake_timeout(&mut self.state, &mut out);
                }
            }
        }
        out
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

    /// Number of session ids currently allocated in the id map. Used by tests to assert there are
    /// no leaked or double-counted session ids after a handshake settles or a peer is torn down.
    #[cfg(test)]
    fn session_id_count(&self) -> usize {
        self.state.ids.sessions.len()
    }
}

trait QueueToPeer {
    fn queue_to_peer(&mut self, peer: PeerId) -> &mut Vec<PacketMut>;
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
}

impl RecvResult {
    fn queue_to_local(&mut self, peer: PeerId) -> &mut Vec<PacketMut> {
        self.to_local.entry(peer).or_default()
    }

    /// Record that `peer`'s keypair just became current for forward transmission.
    fn note_session_established(&mut self, peer: PeerId) {
        self.sessions_established.push(peer);
    }
}

impl QueueToPeer for RecvResult {
    fn queue_to_peer(&mut self, peer: PeerId) -> &mut Vec<PacketMut> {
        self.to_peers.entry(peer).or_default()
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

/// How many handshake initiations must arrive inside [`UNDER_LOAD_WINDOW`] before the endpoint
/// treats itself as under load and starts demanding cookies.
///
/// wireguard-go trips at `UnderLoadQueueSize` = `QueueHandshakeSize / 8` = 128 initiations *queued
/// at once* (`device.IsUnderLoad`, `device/device.go`). This engine is sans-io: it has no handshake
/// queue to measure, because the embedder hands packets straight to [`Endpoint::recv_from`]. The
/// same 128 is therefore applied as an arrival *rate* over one second, which is the closest
/// faithful analogue — and far above anything legitimate traffic produces, since a peer re-initiates
/// at most once per `REKEY_TIMEOUT` (5s), so 128/s implies hundreds of peers rekeying continuously.
const UNDER_LOAD_INITIATIONS: u32 = 128;

/// The window over which [`UNDER_LOAD_INITIATIONS`] is counted, and how long the under-load state
/// sticks once tripped — wireguard-go `UnderLoadAfterTime` (`device/constants.go`), which keeps a
/// device "under load" for one second after the last time its queue was full, so a bursty flood
/// does not flip the mitigation on and off between packets.
const UNDER_LOAD_WINDOW: Duration = Duration::from_secs(1);

/// The arrival counter behind [`Endpoint::recv_from`]'s under-load decision.
///
/// Deliberately not a rolling histogram: Go's signal is a single queue-depth comparison, and the
/// only thing either version has to get right is "many initiations arriving at once, recently".
#[derive(Default)]
struct HandshakeLoad {
    /// Start of the current counting window and how many initiations have arrived in it.
    window: Option<(Instant, u32)>,
    /// While set and in the future, the endpoint is under load (Go's `underLoadUntil`).
    under_load_until: Option<Instant>,
}

impl HandshakeLoad {
    /// Record one arriving handshake initiation and report whether the endpoint is under load.
    fn record_initiation(&mut self, now: Instant) -> bool {
        match &mut self.window {
            Some((start, count)) if now.saturating_duration_since(*start) < UNDER_LOAD_WINDOW => {
                *count += 1;
                if *count >= UNDER_LOAD_INITIATIONS {
                    self.under_load_until = Some(now + UNDER_LOAD_WINDOW);
                }
            }
            // First initiation, or the previous window has closed: start counting again.
            window => *window = Some((now, 1)),
        }
        self.under_load(now)
    }

    /// Whether the endpoint is (still) under load, without recording an arrival.
    fn under_load(&self, now: Instant) -> bool {
        self.under_load_until.is_some_and(|until| until > now)
    }
}

/// The cookie's return-routability binding for a peer (the `src` argument of wireguard-go's
/// `CookieChecker.CreateReply`/`CheckMAC2`).
///
/// Go binds the cookie to the datagram's source address so that a cookie issued to one origin is
/// worthless from another. The equivalent here is the underlay peer the datagram was attributed
/// to, because that — not a source address — is where this engine sends the reply, and it is the
/// underlay (magicsock's source-address-to-peer map, or a DERP frame's authenticated sender key)
/// that decides the attribution. The property that matters is preserved: an origin that cannot
/// receive the reply cannot compute the `mac2` we will demand.
fn cookie_binding(peer: PeerId) -> [u8; 4] {
    peer.0.to_le_bytes()
}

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
