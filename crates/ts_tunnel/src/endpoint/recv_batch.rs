use std::{sync::Arc, time::Instant};

use ts_packet::PacketMut;
use zerocopy::IntoBytes;

use super::{
    Endpoint, FastRecvResult, INLINE_PARALLEL_ITEMS, MAX_COOKIE_REPLIES_PER_RECV_BATCH,
    MAX_RETAINED_BATCH_JOBS, MAX_RETAINED_RECV_STATES, MAX_RETAINED_SESSION_BUCKETS, QueueToPeer,
    RecvResult, RecvSink, load::cookie_binding,
};
use crate::{
    config::PeerId,
    handshake::{HandshakeParseError, PreSsLookup, ReceivedHandshake},
    macs::MACReceiver,
    messages::{HandshakeResponse, Message, SessionId},
    parallel_aead::{CryptoPool, PARALLEL_AEAD_THRESHOLD},
    session::{PackedSlotState, ReceiveSession},
};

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
pub(super) enum RecvBucketPlan {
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

impl Endpoint {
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
        if tentative && let Some(confirmed) = peer.handshake.take_confirmed_tentative(session, now)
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
                    let valid_cookie_target =
                        cookie_replies < MAX_COOKIE_REPLIES_PER_BATCH
                            && self.state.ids.get_by_session_id(&sid).is_some_and(
                                |&target_peer_id| {
                                    !from.is_some_and(|origin_id| origin_id != target_peer_id)
                                        && self.peers.get(&target_peer_id).is_some_and(|p| {
                                            p.handshake.mac1_for_cookie_reply(sid).is_some()
                                        })
                                },
                            );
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
                                    && self
                                        .peers
                                        .get(&target_peer_id)
                                        .is_some_and(|p| p.handshake.matches_initiated_id(sid))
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
        if let Some((peer, src, lip, is_relay)) = fast.single_auth_peer {
            fast.rest
                .note_authenticated_peer(peer, Some((src, lip, is_relay)));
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
                let udp_rx_src = pkt.udp_rx_src();
                let Ok(Message::HandshakeResponse(resp)) = Message::try_from(pkt.as_ref()) else {
                    continue;
                };
                self.process_handshake_response(
                    target_peer_id,
                    from,
                    authenticated_origin,
                    udp_rx_src,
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
                    let bucket_states = &mut slot_states[state_offset..state_offset + pkt_count];
                    let Some(peer) = self.peers.get_mut(&target_peer_id) else {
                        crate::session::zeroize_and_recycle_tail_with_states(
                            packets,
                            bucket_states,
                            0,
                        );
                        continue;
                    };
                    if let Some(recv_sess) = peer.session.get_recv_arc_at(*session_id, now) {
                        recv_sess.accept_bucket(packets, bucket_states);
                    } else {
                        crate::session::zeroize_and_recycle_tail_with_states(
                            packets,
                            bucket_states,
                            0,
                        );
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
            let udp_rx_src = pkt.udp_rx_src();
            let Ok(Message::HandshakeResponse(resp)) = Message::try_from(pkt.as_ref()) else {
                continue;
            };
            self.process_handshake_response(
                target_peer_id,
                from,
                authenticated_origin,
                udp_rx_src,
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
        udp_rx_src: Option<(core::net::SocketAddr, Option<core::net::IpAddr>, bool)>,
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
            out.note_authenticated_peer(target_peer_id, udp_rx_src);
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
        let udp_rx_src = packet.udp_rx_src();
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
            out.note_authenticated_peer(peer_id, udp_rx_src);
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
}
