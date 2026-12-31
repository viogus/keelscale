use core::time::Duration;
use std::{
    cmp::min,
    collections::{HashMap, VecDeque, vec_deque},
    sync::Arc,
    time::Instant,
};

use ts_keys::{NodeKeyPair, NodePublicKey};
use ts_packet::PacketMut;
use zerocopy::IntoBytes;

mod load;
mod peer;
mod recv_batch;
mod send_batch;

pub use recv_batch::{
    InboundFrameKind, PreparedRecvBucket, PreparedRecvSingle, prefilter_inbound_packet,
};
pub use send_batch::{PreparedBatchJob, PreparedSendSingle};

use self::{
    load::{HandshakeLoad, refill_mt},
    peer::{Peer, compute_static_shared},
    recv_batch::RecvBucketPlan,
    send_batch::SendBatchJob,
};
use crate::{
    config::{PeerConfig, PeerId},
    handshake::{Handshake, SessionPair},
    macs::{CookieGenerator, MACReceiver},
    messages::SessionId,
    scheduler::{Scheduler, TimeRange},
    session::{PackedSlotState, ReceiveSession, TransmitSession},
    time::TAI64NClock,
};

#[cfg(all(test, miri))]
use self::load::OriginPreDhBuckets;
#[cfg(test)]
use self::load::cookie_binding;
#[cfg(test)]
use crate::{
    handshake::initiate_handshake,
    macs::MACSender,
    messages::{HandshakeResponse, Message},
    time::TAI64N,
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
        udp_rx_src: Option<(core::net::SocketAddr, Option<core::net::IpAddr>, bool)>,
    );
}

/// Zero-`HashMap` single-peer fast-path receive outcome for [`Endpoint::recv_from_origin_fast`].
#[derive(Debug, Default)]
pub struct FastRecvResult {
    /// Single-peer decrypted local batch on the homogeneous transport-data fast path.
    pub single_local: Option<(PeerId, Vec<PacketMut>)>,
    /// Single UDP `(peer, src, local_ip, is_relay)` tuple when at most one distinct tuple was seen.
    pub single_auth_peer: Option<(PeerId, core::net::SocketAddr, Option<core::net::IpAddr>, bool)>,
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
        if let Some((peer, src, lip, is_relay)) = single_auth_peer {
            self.note_authenticated_peer(peer, Some((src, lip, is_relay)));
        }
        for (peer, src, lip, is_relay) in rest.authenticated_peers {
            self.note_authenticated_peer(peer, Some((src, lip, is_relay)));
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
        udp_rx_src: Option<(core::net::SocketAddr, Option<core::net::IpAddr>, bool)>,
    ) {
        let Some((src, lip, is_relay)) = udp_rx_src else {
            return;
        };
        let tuple = (peer, src, lip, is_relay);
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
    /// Distinct `(peer, udp_src, local_ip, is_relay)` tuples authenticated via UDP WireGuard.
    pub authenticated_peers: Vec<(PeerId, core::net::SocketAddr, Option<core::net::IpAddr>, bool)>,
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
        udp_rx_src: Option<(core::net::SocketAddr, Option<core::net::IpAddr>, bool)>,
    ) {
        if let Some((src, lip, is_relay)) = udp_rx_src
            && !self
                .authenticated_peers
                .contains(&(peer, src, lip, is_relay))
        {
            self.authenticated_peers.push((peer, src, lip, is_relay));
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
