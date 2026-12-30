use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};

use ts_packet::PacketMut;

use super::{
    Endpoint, INLINE_PARALLEL_ITEMS, MAX_RETAINED_BATCH_JOBS, PeerVecOut, Queue, SendResult,
    SessionState, SinglePeerOut, insert_or_append_peer_vec,
};
#[cfg(doc)]
use super::{MAX_PRIORITY_MESSAGE_CONTENT_SIZE, RecvResult};
use crate::{
    config::PeerId,
    parallel_aead::{CryptoPool, PARALLEL_AEAD_THRESHOLD},
    session::{TransmitSession, batch_effective_work, compact_sealed},
};

#[derive(Clone, Copy)]
pub(super) struct SendBatchJob {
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

impl Endpoint {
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
    /// [`Endpoint`] lock, flattening multi-peer AEAD work across `CryptoPool`.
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
                pool.for_each_mut_with_work(
                    &mut heap_items,
                    total_work,
                    |_, (send, counter, pkt)| {
                        if !send.seal_at(*counter, pkt) {
                            err_flag.store(true, Ordering::Relaxed);
                        }
                    },
                );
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
                pool.for_each_mut_with_work(
                    &mut heap_items,
                    total_work,
                    |_, (send, counter, pkt)| {
                        if !send.seal_at(*counter, pkt) {
                            err_flag.store(true, Ordering::Relaxed);
                        }
                    },
                );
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
