use std::{
    collections::HashMap,
    sync::{Arc, atomic::Ordering},
    time::Instant,
};

use tokio::sync::mpsc;
use ts_packet::PacketMut;
use ts_router::overlay as or;
use ts_transport::{OverlayTransportId, PeerId, UnderlayTransportId};

use super::{
    AsyncDataplaneSnap, DataPlane, DataplaneFromUnderlay, DataplaneHalted, DirectPeerBatches,
    LearnedDiscoKey, MAX_COALESCED_PKTS, RxPollState, SnapCache, TxInlineScratch,
};
use crate::{
    DataplaneSnap, FastInboundResult, FastOutboundResult, FastOverlayIn, FastUnderlayOut,
    InlineAuthUdpPeers, InlinePeers,
};

pub(super) fn coalesce_same_peer_underlay(
    peer_id: PeerId,
    mut underlay_pkts: Vec<PacketMut>,
    from_underlay: &mut DataplaneFromUnderlay,
    pending_underlay: &mut Option<(PeerId, Vec<PacketMut>)>,
) -> Vec<PacketMut> {
    if underlay_pkts.len() > MAX_COALESCED_PKTS {
        let tail = underlay_pkts.split_off(MAX_COALESCED_PKTS);
        *pending_underlay = Some((peer_id, tail));
        return underlay_pkts;
    }
    while underlay_pkts.len() < MAX_COALESCED_PKTS {
        match from_underlay.try_recv() {
            Ok((next_peer, mut more)) if next_peer == peer_id => {
                let remaining = MAX_COALESCED_PKTS - underlay_pkts.len();
                if more.len() > remaining {
                    let tail = more.split_off(remaining);
                    underlay_pkts.append(&mut more);
                    ts_packet::pool::recycle_packet_vec(more);
                    *pending_underlay = Some((next_peer, tail));
                    break;
                }
                underlay_pkts.append(&mut more);
                ts_packet::pool::recycle_packet_vec(more);
            }
            Ok(other) => {
                *pending_underlay = Some(other);
                break;
            }
            Err(_) => break,
        }
    }
    underlay_pkts
}

pub(super) fn coalesce_overlay_batches(
    mut overlay_pkts: Vec<PacketMut>,
    from_overlay: &mut mpsc::Receiver<Vec<PacketMut>>,
    pending_overlay: &mut Option<Vec<PacketMut>>,
) -> Vec<PacketMut> {
    if overlay_pkts.len() > MAX_COALESCED_PKTS {
        *pending_overlay = Some(overlay_pkts.split_off(MAX_COALESCED_PKTS));
        return overlay_pkts;
    }
    while overlay_pkts.len() < MAX_COALESCED_PKTS {
        let Ok(mut more) = from_overlay.try_recv() else {
            break;
        };
        let remaining = MAX_COALESCED_PKTS - overlay_pkts.len();
        if more.len() > remaining {
            *pending_overlay = Some(more.split_off(remaining));
            overlay_pkts.append(&mut more);
            ts_packet::pool::recycle_packet_vec(more);
            break;
        }
        overlay_pkts.append(&mut more);
        ts_packet::pool::recycle_packet_vec(more);
    }
    overlay_pkts
}

/// RAII guard wiping and recycling an optional decrypted `Vec<PacketMut>` on task cancellation.
struct PlaintextOptionVecGuard(Option<Vec<PacketMut>>);

impl PlaintextOptionVecGuard {
    #[inline]
    fn take(&mut self) -> Vec<PacketMut> {
        self.0.take().unwrap_or_default()
    }

    #[inline]
    fn into_inner(mut self) -> Option<Vec<PacketMut>> {
        self.0.take()
    }
}

impl Drop for PlaintextOptionVecGuard {
    fn drop(&mut self) {
        if let Some(vec) = self.0.take() {
            ts_packet::pool::zeroize_and_recycle_packet_vec(vec);
        }
    }
}

type DecryptedSessionBucket = (
    ts_tunnel::PeerId,
    Arc<ts_tunnel::ReceiveSession>,
    bool,
    Vec<PacketMut>,
);

/// RAII guard wiping and recycling unlocked Phase-2 decrypted session buckets if cancelled before
/// Phase-3 `commit_recv_mixed` executes.
struct DecryptedBucketsGuard(Vec<DecryptedSessionBucket>);

impl Drop for DecryptedBucketsGuard {
    fn drop(&mut self) {
        for (_, _, _, dec) in self.0.drain(..) {
            ts_packet::pool::zeroize_and_recycle_packet_vec(dec);
        }
    }
}

/// RAII guard wiping decrypted `to_local` packets and recycling `to_peers` packets inside an
/// unconsumed [`ts_tunnel::FastRecvResult`] if cancelled while waiting on `control_lock`.
struct FastRecvResultGuard(Option<ts_tunnel::FastRecvResult>);

impl FastRecvResultGuard {
    #[inline]
    fn take(&mut self) -> ts_tunnel::FastRecvResult {
        self.0.take().unwrap_or_default()
    }

    #[inline]
    fn merge(&mut self, other: ts_tunnel::FastRecvResult) {
        match &mut self.0 {
            Some(existing) => existing.merge(other),
            None => self.0 = Some(other),
        }
    }
}

impl Drop for FastRecvResultGuard {
    fn drop(&mut self) {
        if let Some(res) = self.0.take() {
            if let Some((_, pkts)) = res.single_local {
                ts_packet::pool::zeroize_and_recycle_packet_vec(pkts);
            }
            for (_, pkts) in res.rest.to_local {
                ts_packet::pool::zeroize_and_recycle_packet_vec(pkts);
            }
            for (_, pkts) in res.rest.to_peers {
                ts_packet::pool::recycle_packet_vec(pkts);
            }
        }
    }
}

/// RAII guard wiping unencrypted outbound TSMP reject packets if cancelled before sealing.
struct DeferredTsmpGuard(Option<crate::DeferredInboundTsmp>);

impl Drop for DeferredTsmpGuard {
    fn drop(&mut self) {
        if let Some(def) = self.0.take() {
            for (_, pkt) in def.rejects_to_send {
                ts_packet::pool::zeroize_and_recycle_packet(pkt);
            }
        }
    }
}

/// RAII guard wiping routed inbound local plaintext (`to_local`), unsealed TSMP rejects, and
/// recycling `raw_to_peers` across post-filter `control_lock` / `with_dp_mut` `.await` points.
struct InboundOutputsGuard {
    active: bool,
    inbound_res: FastInboundResult,
    raw_to_peers: HashMap<ts_tunnel::PeerId, Vec<PacketMut>>,
    deferred_tsmp: Option<crate::DeferredInboundTsmp>,
}

impl InboundOutputsGuard {
    #[inline]
    fn new(
        inbound_res: FastInboundResult,
        raw_to_peers: HashMap<ts_tunnel::PeerId, Vec<PacketMut>>,
        deferred_tsmp: Option<crate::DeferredInboundTsmp>,
    ) -> Self {
        Self {
            active: true,
            inbound_res,
            raw_to_peers,
            deferred_tsmp,
        }
    }

    fn abort(&mut self) {
        drop_fast_overlay(
            core::mem::replace(&mut self.inbound_res.to_local, FastOverlayIn::Empty),
            None,
        );
        self.inbound_res.learned_disco_keys.clear();
        self.inbound_res.rejected_flows.clear();
        self.inbound_res.handshake_responded_peers.clear();
        self.inbound_res.authenticated_udp_peers = InlineAuthUdpPeers::Empty;
        for (_, pkts) in self.raw_to_peers.drain() {
            ts_packet::pool::recycle_packet_vec(pkts);
        }
        if let Some(def) = self.deferred_tsmp.take() {
            for (_, pkt) in def.rejects_to_send {
                ts_packet::pool::zeroize_and_recycle_packet(pkt);
            }
        }
    }

    #[inline]
    fn finish(mut self, dp_snap: &DataplaneSnap) -> FastInboundResult {
        let routed_peers =
            dp_snap.route_inbound_underlay_replies(core::mem::take(&mut self.raw_to_peers));
        self.active = false;
        let mut out = core::mem::replace(
            &mut self.inbound_res,
            FastInboundResult {
                to_local: FastOverlayIn::Empty,
                to_peers: FastUnderlayOut::Empty,
                learned_disco_keys: Vec::new(),
                rejected_flows: Vec::new(),
                handshake_responded_peers: Vec::new(),
                authenticated_udp_peers: InlineAuthUdpPeers::Empty,
            },
        );
        out.to_peers = routed_peers;
        out
    }
}

impl Drop for InboundOutputsGuard {
    fn drop(&mut self) {
        if self.active {
            self.abort();
        }
    }
}

impl DataPlane {
    pub(super) async fn execute_outbound_with_snap(
        &self,
        initial_snap: &Arc<AsyncDataplaneSnap>,
        scratch: &mut TxInlineScratch,
        mut packets: Vec<PacketMut>,
    ) -> (FastOutboundResult, Arc<AsyncDataplaneSnap>) {
        if packets.len() >= 2 {
            let promoted = super::express_lane::prioritize_outbound_batch(
                &mut packets,
                &mut scratch.express_lane,
            );
            if promoted > 0 {
                super::express_lane::record_promoted(promoted);
            }
        }
        // If `dp.inner().await` is currently checked out, wait for the control update to commit
        // and evaluate `filter_and_track_outbound` + `or_out` against the newly published snapshot.
        let mut snap = if self.is_checked_out() {
            let _gate = self.control_lock.lock().await;
            self.snapshot
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        } else {
            self.latest_snap_if_changed(initial_snap)
        };
        let policy_gen = snap.outbound_policy_gen;

        snap.dp.filter_outbound_src(&mut packets);
        DataplaneSnap::clear_pending_flows_bounded(&mut scratch.pending_flows);

        match snap
            .dp
            .or_out
            .route_vec_into(packets, &mut scratch.or_wg, &mut scratch.or_loopback)
        {
            or::outbound::FastVecResult::Empty => (
                FastOutboundResult {
                    to_peers: FastUnderlayOut::Empty,
                    loopback: FastOverlayIn::Empty,
                    active_peers: InlinePeers::Empty,
                },
                snap,
            ),
            or::outbound::FastVecResult::SingleWireguard(peer, pkts) => {
                let mut active_peers = if pkts.is_empty() {
                    InlinePeers::Empty
                } else {
                    InlinePeers::One(peer)
                };
                let wg_peer = ts_tunnel::PeerId(peer.0);
                snap.dp
                    .collect_outbound_flows(Some(wg_peer), &pkts, &mut scratch.pending_flows);
                let now = Instant::now();
                let (prepared, wake_imm) = self
                    .with_dp_mut(|dp| {
                        if self.outbound_policy_gen.load(Ordering::Acquire) != policy_gen {
                            ts_packet::pool::zeroize_and_recycle_packet_vec(pkts);
                            return (None, false);
                        }
                        let prep = dp.wireguard.prepare_send_single(wg_peer, pkts, now);
                        let wake = match &prep {
                            ts_tunnel::PreparedSendSingle::Immediate(_)
                            | ts_tunnel::PreparedSendSingle::Dropped => {
                                self.update_next_event_locked(dp)
                            }
                            ts_tunnel::PreparedSendSingle::Ready { .. } => false,
                        };
                        (Some(prep), wake)
                    })
                    .await;
                if wake_imm {
                    self.event_wake.notify_one();
                }
                let Some(prepared) = prepared else {
                    DataplaneSnap::clear_pending_flows_bounded(&mut scratch.pending_flows);
                    return (
                        FastOutboundResult {
                            to_peers: FastUnderlayOut::Empty,
                            loopback: FastOverlayIn::Empty,
                            active_peers: InlinePeers::Empty,
                        },
                        snap,
                    );
                };
                let (encrypted, commit_flows) = match prepared {
                    ts_tunnel::PreparedSendSingle::Dropped => {
                        active_peers = InlinePeers::Empty;
                        (Vec::new(), false)
                    }
                    ts_tunnel::PreparedSendSingle::Immediate(pkts) => {
                        let still_valid = !self.is_checked_out()
                            && self.outbound_policy_gen.load(Ordering::Acquire) == policy_gen;
                        if !still_valid {
                            active_peers = InlinePeers::Empty;
                            ts_packet::pool::recycle_packet_vec(pkts);
                            (Vec::new(), false)
                        } else {
                            (pkts, true)
                        }
                    }
                    ts_tunnel::PreparedSendSingle::Ready {
                        session,
                        start_nonce,
                        count,
                        mut packets,
                    } => {
                        // Phase 2: AEAD seal runs completely unlocked in parallel with RX!
                        session.seal_prepared_slice(start_nonce, count, &mut packets);
                        let commit_now = Instant::now();
                        let (committed_ok, wake_ev) = self
                            .with_dp_mut(|dp| {
                                if self.outbound_policy_gen.load(Ordering::Acquire) != policy_gen {
                                    ts_packet::pool::zeroize_and_recycle_tail(&mut packets, 0);
                                    return (false, false);
                                }
                                let live_ok = dp.wireguard.commit_send_single(
                                    wg_peer,
                                    &session,
                                    &mut packets,
                                    commit_now,
                                );
                                (live_ok, self.update_next_event_locked(dp))
                            })
                            .await;
                        if wake_ev {
                            self.event_wake.notify_one();
                        }
                        if !committed_ok {
                            active_peers = InlinePeers::Empty;
                        }
                        (packets, committed_ok)
                    }
                };
                if commit_flows {
                    snap.dp
                        .commit_outbound_flows(&mut scratch.pending_flows, None);
                } else {
                    DataplaneSnap::clear_pending_flows_bounded(&mut scratch.pending_flows);
                }
                self.refresh_snap_if_changed(&mut snap);
                let to_peers = if encrypted.is_empty() {
                    ts_packet::pool::recycle_packet_vec(encrypted);
                    FastUnderlayOut::Empty
                } else if let Some(&tid) = snap.dp.ur_out.table.get(&peer) {
                    FastUnderlayOut::Single((tid, peer), encrypted)
                } else {
                    ts_packet::pool::recycle_packet_vec(encrypted);
                    FastUnderlayOut::Empty
                };
                (
                    FastOutboundResult {
                        to_peers,
                        loopback: FastOverlayIn::Empty,
                        active_peers,
                    },
                    snap,
                )
            }
            or::outbound::FastVecResult::General => {
                let mut active_peers = InlinePeers::from_wg_batches(&scratch.or_wg);
                for (peer_id, pkts) in &scratch.or_wg {
                    snap.dp.collect_outbound_flows(
                        Some(ts_tunnel::PeerId(peer_id.0)),
                        pkts,
                        &mut scratch.pending_flows,
                    );
                }
                for (_, pkts) in &scratch.or_loopback {
                    snap.dp
                        .collect_outbound_flows(None, pkts, &mut scratch.pending_flows);
                }
                scratch.accepted_peers.clear();
                let mut policy_aborted = false;
                let to_peers = if scratch.or_wg.is_empty() {
                    if self.is_checked_out()
                        || self.outbound_policy_gen.load(Ordering::Acquire) != policy_gen
                    {
                        policy_aborted = true;
                    }
                    FastUnderlayOut::Empty
                } else {
                    scratch.wg_send.clear();
                    scratch.wg_send.extend(
                        scratch
                            .or_wg
                            .drain(..)
                            .map(|(k, v)| (ts_tunnel::PeerId(k.0), v)),
                    );
                    if scratch.or_wg.capacity() > 256 {
                        scratch.or_wg = Vec::new();
                    }
                    let now = Instant::now();
                    let wg_send = &mut scratch.wg_send;
                    let send_jobs = &mut scratch.send_jobs;
                    let accepted_peers = &mut scratch.accepted_peers;
                    let (prep_res, wake_prep) = self
                        .with_dp_mut(|dp| {
                            if self.outbound_policy_gen.load(Ordering::Acquire) != policy_gen {
                                for (_, pkts) in wg_send.iter_mut() {
                                    ts_packet::pool::zeroize_and_recycle_tail(pkts, 0);
                                }
                                return (Err(()), false);
                            }
                            let res = dp.wireguard.prepare_send_batch(
                                now,
                                wg_send,
                                send_jobs,
                                accepted_peers,
                            );
                            // Always sync `cached_next_event_ns` after Phase 1 so cancelling
                            // before Phase 3 can never leave a newly-armed handshake timer hidden.
                            let wake = self.update_next_event_locked(dp);
                            (Ok(res), wake)
                        })
                        .await;
                    if wake_prep {
                        self.event_wake.notify_one();
                    }
                    match prep_res {
                        Err(()) => {
                            policy_aborted = true;
                        }
                        Ok(prep) => {
                            if let Some((total_pkts, total_work)) = prep {
                                let (parallel_ran, any_err) =
                                    ts_tunnel::Endpoint::seal_prepared_batch(
                                        &mut scratch.wg_send,
                                        &scratch.send_jobs,
                                        total_pkts,
                                        total_work,
                                    );
                                let commit_now = Instant::now();
                                let wg_send = &mut scratch.wg_send;
                                let send_jobs = &mut scratch.send_jobs;
                                let accepted_peers = &mut scratch.accepted_peers;
                                let (commit_ok, wake_commit) = self
                                    .with_dp_mut(|dp| {
                                        if self.outbound_policy_gen.load(Ordering::Acquire)
                                            != policy_gen
                                        {
                                            send_jobs.clear();
                                            for (_, pkts) in wg_send.iter_mut() {
                                                ts_packet::pool::zeroize_and_recycle_tail(pkts, 0);
                                            }
                                            return (false, false);
                                        }
                                        dp.wireguard.commit_send_batch(
                                            commit_now,
                                            wg_send,
                                            send_jobs,
                                            accepted_peers,
                                            parallel_ran,
                                            any_err,
                                        );
                                        (true, self.update_next_event_locked(dp))
                                    })
                                    .await;
                                if wake_commit {
                                    self.event_wake.notify_one();
                                }
                                if !commit_ok {
                                    policy_aborted = true;
                                }
                            } else if self.is_checked_out()
                                || self.outbound_policy_gen.load(Ordering::Acquire) != policy_gen
                            {
                                policy_aborted = true;
                            }
                        }
                    }
                    if scratch.send_jobs.capacity() > 256 {
                        scratch.send_jobs = Vec::new();
                    }
                    if policy_aborted {
                        for (_, pkts) in scratch.wg_send.drain(..) {
                            ts_packet::pool::zeroize_and_recycle_packet_vec(pkts);
                        }
                        if scratch.wg_send.capacity() > 256 {
                            scratch.wg_send = Vec::new();
                        }
                        FastUnderlayOut::Empty
                    } else {
                        self.refresh_snap_if_changed(&mut snap);
                        let mut ur_batch = core::mem::take(&mut scratch.ur_out);
                        snap.dp.ur_out.route_into_vec(
                            scratch.wg_send.drain(..).map(|(k, v)| (PeerId(k.0), v)),
                            &mut ur_batch,
                        );
                        if scratch.wg_send.capacity() > 256 {
                            scratch.wg_send = Vec::new();
                        }
                        if ur_batch.is_empty() {
                            scratch.reclaim_ur_out(ur_batch);
                            FastUnderlayOut::Empty
                        } else if ur_batch.len() == 1
                            && let Some((key, pkts)) = ur_batch.pop()
                        {
                            scratch.reclaim_ur_out(ur_batch);
                            FastUnderlayOut::Single(key, pkts)
                        } else {
                            FastUnderlayOut::BatchVec(ur_batch)
                        }
                    }
                };
                if policy_aborted {
                    DataplaneSnap::clear_pending_flows_bounded(&mut scratch.pending_flows);
                    active_peers = InlinePeers::Empty;
                    for (_, pkts) in scratch.or_loopback.drain(..) {
                        ts_packet::pool::zeroize_and_recycle_packet_vec(pkts);
                    }
                    if scratch.or_loopback.capacity() > 256 {
                        scratch.or_loopback = Vec::new();
                    }
                } else {
                    snap.dp.commit_outbound_flows(
                        &mut scratch.pending_flows,
                        Some(&scratch.accepted_peers),
                    );
                }
                scratch.accepted_peers.clear();
                if scratch.accepted_peers.capacity() > 256 {
                    scratch.accepted_peers = Vec::new();
                }
                let loopback = if scratch.or_loopback.is_empty() {
                    FastOverlayIn::Empty
                } else if scratch.or_loopback.len() == 1
                    && let Some((id, pkts)) = scratch.or_loopback.pop()
                {
                    if scratch.or_loopback.capacity() > 256 {
                        scratch.or_loopback = Vec::new();
                    }
                    FastOverlayIn::Single(id, pkts)
                } else {
                    FastOverlayIn::BatchVec(core::mem::take(&mut scratch.or_loopback))
                };
                (
                    FastOutboundResult {
                        to_peers,
                        loopback,
                        active_peers,
                    },
                    snap,
                )
            }
        }
    }

    async fn recv_single_session_two_phase(
        &self,
        wg_from: Option<ts_tunnel::PeerId>,
        authenticated: bool,
        sid: u32,
        packets: Vec<PacketMut>,
    ) -> ts_tunnel::FastRecvResult {
        let now = Instant::now();
        let (prep, wake_imm) = self
            .with_dp_mut(|dp| {
                let p = dp.wireguard.prepare_recv_single_session(
                    wg_from,
                    authenticated,
                    sid,
                    packets,
                    now,
                );
                let wake = match &p {
                    ts_tunnel::PreparedRecvSingle::Completed(_) => {
                        self.update_next_event_locked(dp)
                    }
                    ts_tunnel::PreparedRecvSingle::Active { .. } => false,
                };
                (p, wake)
            })
            .await;
        if wake_imm {
            self.event_wake.notify_one();
        }
        match prep {
            ts_tunnel::PreparedRecvSingle::Completed(done) => done,
            ts_tunnel::PreparedRecvSingle::Active {
                target_peer_id,
                session,
                tentative,
                packets,
            } => {
                // Phase 2: 3-phase AEAD open runs completely outside `fast_dp`!
                let decrypted = session.decrypt_shared(packets);
                if decrypted.is_empty() {
                    ts_packet::pool::recycle_packet_vec(decrypted);
                    return ts_tunnel::FastRecvResult::default();
                }
                let mut dec_guard = PlaintextOptionVecGuard(Some(decrypted));
                #[cfg(test)]
                {
                    let pause = self
                        .post_decrypt_pause
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .clone();
                    if let Some((reached, resume)) = pause {
                        let resume_fut = resume.notified();
                        tokio::pin!(resume_fut);
                        resume_fut.as_mut().enable();
                        reached.notify_one();
                        resume_fut.await;
                    }
                }
                let commit_now = Instant::now();
                let (committed, wake_ev) = self
                    .with_dp_mut(|dp| {
                        let r = dp.wireguard.commit_recv_single_session(
                            target_peer_id,
                            &session,
                            tentative,
                            dec_guard.take(),
                            commit_now,
                        );
                        let wake = self.update_next_event_locked(dp);
                        (r, wake)
                    })
                    .await;
                if wake_ev {
                    self.event_wake.notify_one();
                }
                committed
            }
        }
    }

    pub(super) async fn execute_inbound_with_snap(
        &self,
        initial_snap: &Arc<AsyncDataplaneSnap>,
        peer_id: PeerId,
        authenticated: bool,
        from_inline_unauth: bool,
        mut packets: Vec<PacketMut>,
    ) -> (FastInboundResult, Arc<AsyncDataplaneSnap>) {
        if packets.is_empty() {
            ts_packet::pool::recycle_packet_vec(packets);
            return (
                FastInboundResult {
                    to_local: FastOverlayIn::Empty,
                    to_peers: FastUnderlayOut::Empty,
                    learned_disco_keys: Vec::new(),
                    rejected_flows: Vec::new(),
                    handshake_responded_peers: Vec::new(),
                    authenticated_udp_peers: InlineAuthUdpPeers::Empty,
                },
                Arc::clone(initial_snap),
            );
        }

        let mut snap = self.latest_snap_if_changed(initial_snap);

        // Single-pass prefilter outside `fast_dp` (and never waiting on `control_lock`, so
        // malformed / short (<32B) / bad-mac1 floods drop lock-free even while `inner()` is held!):
        const INLINE_KINDS: usize = 128;
        let orig_len = packets.len();
        let mut stack_kinds = [ts_tunnel::InboundFrameKind::Drop; INLINE_KINDS];
        let mut heap_kinds: Vec<ts_tunnel::InboundFrameKind> = if orig_len > INLINE_KINDS {
            vec![ts_tunnel::InboundFrameKind::Drop; orig_len]
        } else {
            Vec::new()
        };
        let kinds: &mut [ts_tunnel::InboundFrameKind] = if orig_len <= INLINE_KINDS {
            &mut stack_kinds[..orig_len]
        } else {
            &mut heap_kinds[..orig_len]
        };

        let mut write = 0usize;
        let mut homogeneous_sid: Option<u32> = None;
        let mut is_homogeneous_data = true;
        let mut has_control_frame = false;
        for read in 0..orig_len {
            let kind =
                ts_tunnel::prefilter_inbound_packet(&snap.dp.mac_receiver, packets[read].as_ref());
            if kind == ts_tunnel::InboundFrameKind::Drop {
                continue;
            }
            match kind {
                ts_tunnel::InboundFrameKind::TransportData(sid) => match homogeneous_sid {
                    None => homogeneous_sid = Some(sid),
                    Some(prev) if prev != sid => is_homogeneous_data = false,
                    Some(_) => {}
                },
                ts_tunnel::InboundFrameKind::HandshakeInitiation
                | ts_tunnel::InboundFrameKind::HandshakeResponse(_)
                | ts_tunnel::InboundFrameKind::CookieReply(_) => {
                    is_homogeneous_data = false;
                    has_control_frame = true;
                }
                ts_tunnel::InboundFrameKind::Drop => unreachable!(),
            }
            if write != read {
                packets.swap(write, read);
            }
            kinds[write] = kind;
            write += 1;
        }
        if write < packets.len() {
            ts_packet::pool::recycle_batch(packets.drain(write..));
        }
        if packets.is_empty() {
            ts_packet::pool::recycle_packet_vec(packets);
            return (
                FastInboundResult {
                    to_local: FastOverlayIn::Empty,
                    to_peers: FastUnderlayOut::Empty,
                    learned_disco_keys: Vec::new(),
                    rejected_flows: Vec::new(),
                    handshake_responded_peers: Vec::new(),
                    authenticated_udp_peers: InlineAuthUdpPeers::Empty,
                },
                snap,
            );
        }

        let wg_from = Some(ts_tunnel::PeerId(peer_id.0));
        let mut recv_res_guard = if is_homogeneous_data && let Some(sid) = homogeneous_sid {
            // Cooperative scheduler yield when DERP frames are waiting so single-core hosts never
            // starve `run_inbound_loop`, without holding any semaphore across unlocked multi-core
            // Phase-2 AEAD decryption or post-decrypt ACL filtering (`[RT-I-2]`).
            if from_inline_unauth && self.has_queued_auth_underlay() {
                tokio::task::yield_now().await;
            }
            FastRecvResultGuard(Some(
                self.recv_single_session_two_phase(wg_from, authenticated, sid, packets)
                    .await,
            ))
        } else {
            // Mixed control + data or multi-session (`recv` + `recv_prev`) batch:
            // `[H-06]` / `[RT-I-2]`: Serialize ONLY Phase-1 `prepare_recv_mixed` across concurrent
            // inline unauthenticated batches carrying control frames (`has_control_frame`) while
            // DERP is queued/active so multi-queue UDP handshake/cookie floods cannot multiply
            // per-batch parse caps by `M` against DERP, releasing the permit immediately before
            // unlocked Phase-2 AEAD (and never blocking rekey-overlap data-only batches or
            // `run_inbound_loop` itself)!
            let ctrl_fair_permit = if from_inline_unauth && self.has_queued_auth_underlay() {
                if has_control_frame {
                    let permit = self.unauth_ctrl_derp_fair_sem.acquire().await.ok();
                    if self.has_queued_auth_underlay() {
                        tokio::task::yield_now().await;
                    }
                    permit
                } else {
                    tokio::task::yield_now().await;
                    None
                }
            } else {
                None
            };
            let surviving = packets.len();
            let now = Instant::now();
            let ((merged, buckets), wake_prep) = self
                .with_dp_mut(|dp| {
                    let prep = dp.wireguard.prepare_recv_mixed(
                        wg_from,
                        authenticated,
                        packets,
                        &kinds[..surviving],
                        now,
                    );
                    let wake = self.update_next_event_locked(dp);
                    (prep, wake)
                })
                .await;
            drop(ctrl_fair_permit);
            if wake_prep {
                self.event_wake.notify_one();
            }
            let mut merged_guard = FastRecvResultGuard(Some(merged));

            if !buckets.is_empty() {
                // Phase 2 (completely unlocked): 3-phase ChaCha20-Poly1305 AEAD open per live session.
                let mut decrypted_buckets =
                    DecryptedBucketsGuard(Vec::with_capacity(buckets.len()));
                for b in buckets {
                    let dec = b.session.decrypt_shared(b.packets);
                    if dec.is_empty() {
                        ts_packet::pool::recycle_packet_vec(dec);
                    } else {
                        decrypted_buckets
                            .0
                            .push((b.target_peer_id, b.session, b.tentative, dec));
                    }
                }
                // Phase 3 (ONE `fast_dp` lock): commit all non-empty decrypted buckets together.
                if !decrypted_buckets.0.is_empty() {
                    #[cfg(test)]
                    {
                        let pause = self
                            .post_decrypt_pause
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .clone();
                        if let Some((reached, resume)) = pause {
                            let resume_fut = resume.notified();
                            tokio::pin!(resume_fut);
                            resume_fut.as_mut().enable();
                            reached.notify_one();
                            resume_fut.await;
                        }
                    }
                    let commit_now = Instant::now();
                    let (committed, wake_commit) = self
                        .with_dp_mut(|dp| {
                            let taken = core::mem::take(&mut decrypted_buckets.0);
                            let r = dp.wireguard.commit_recv_mixed(taken, commit_now);
                            let wake = self.update_next_event_locked(dp);
                            (r, wake)
                        })
                        .await;
                    if wake_commit {
                        self.event_wake.notify_one();
                    }
                    merged_guard.merge(committed);
                }
            }
            merged_guard
        };

        // Reload `snap` (and wait if `inner()` is actively checked out) before post-decrypt filter!
        if self.is_checked_out() {
            let _gate = self.control_lock.lock().await;
        }
        self.refresh_snap_if_changed(&mut snap);
        let filter_snap_ver = snap.version;
        let filter_policy_gen = snap.outbound_policy_gen;

        // Post-decrypt source filter, ACL packet filter, FlowCache, and inbound BART routing
        // execute outside `fast_dp`, fenced before & after against concurrent policy updates!
        let (inbound_res, raw_to_peers, deferred_tsmp) = snap
            .dp
            .filter_and_route_inbound(authenticated, recv_res_guard.take());
        let mut outputs = InboundOutputsGuard::new(inbound_res, raw_to_peers, deferred_tsmp);

        if self.is_checked_out() || self.snap_gen.load(Ordering::Acquire) != filter_snap_ver {
            if self.is_checked_out() {
                let _gate = self.control_lock.lock().await;
            }
            self.refresh_snap_if_changed(&mut snap);
            if snap.outbound_policy_gen != filter_policy_gen {
                outputs.abort();
            }
        }

        if let Some(deferred) = outputs.deferred_tsmp.take() {
            let mut deferred_guard = DeferredTsmpGuard(Some(deferred));
            let raw_to_peers_ref = &mut outputs.raw_to_peers;
            let (policy_ok, wake_ev) = self
                .with_dp_mut(|dp| {
                    let Some(def) = deferred_guard.0.take() else {
                        return (false, false);
                    };
                    if self.outbound_policy_gen.load(Ordering::Acquire) != filter_policy_gen {
                        for (_, pkt) in def.rejects_to_send {
                            ts_packet::pool::zeroize_and_recycle_packet(pkt);
                        }
                        return (false, false);
                    }
                    dp.seal_deferred_inbound_tsmp(def, raw_to_peers_ref);
                    (true, self.update_next_event_locked(dp))
                })
                .await;
            if wake_ev {
                self.event_wake.notify_one();
            }
            if !policy_ok
                || self.is_checked_out()
                || self.snap_gen.load(Ordering::Acquire) != snap.version
            {
                if self.is_checked_out() {
                    let _gate = self.control_lock.lock().await;
                }
                self.refresh_snap_if_changed(&mut snap);
                if !policy_ok || snap.outbound_policy_gen != filter_policy_gen {
                    outputs.abort();
                }
            }
        } else {
            self.refresh_snap_if_changed(&mut snap);
            if snap.outbound_policy_gen != filter_policy_gen {
                outputs.abort();
            }
        }
        (outputs.finish(&snap.dp), snap)
    }

    /// Zero-channel-hop outbound fast path for direct `TUN -> DataPlane -> MagicSock` execution.
    ///
    /// Returns `Err(DataplaneHalted)` immediately (recycling `packets`) if [`Self::run_arc`] was halted.
    pub async fn process_outbound_inline(
        &self,
        scratch: &mut TxInlineScratch,
        snap_cache: &mut SnapCache,
        packets: Vec<PacketMut>,
        direct_underlay: Option<UnderlayTransportId>,
    ) -> Result<DirectPeerBatches, DataplaneHalted> {
        if self.is_halted() {
            ts_packet::pool::zeroize_and_recycle_packet_vec(packets);
            return Err(DataplaneHalted);
        }
        let initial_snap = self.load_snap(snap_cache).clone();
        let (
            FastOutboundResult {
                to_peers,
                loopback,
                active_peers,
            },
            snap,
        ) = self
            .execute_outbound_with_snap(&initial_snap, scratch, packets)
            .await;

        if self.is_halted() {
            drop_fast_underlay(to_peers, Some(scratch));
            drop_fast_overlay(loopback, Some(scratch));
            return Err(DataplaneHalted);
        }

        write_fast_to_overlay(&snap, Some(scratch), loopback);

        let active_slice = active_peers.as_slice();
        if !active_slice.is_empty()
            && let Some(hook) = &snap.outbound_activity_hook
        {
            hook(active_slice);
        }

        let direct_out = match (direct_underlay, to_peers) {
            (_, FastUnderlayOut::Empty) => DirectPeerBatches::Empty,
            (Some(want_tid), FastUnderlayOut::Single((tid, peer), pkts)) if tid == want_tid => {
                DirectPeerBatches::Single(peer, pkts)
            }
            (_, single @ FastUnderlayOut::Single(..)) => {
                write_fast_to_underlay(&snap, Some(scratch), single);
                DirectPeerBatches::Empty
            }
            (Some(want_tid), FastUnderlayOut::BatchVec(mut batches)) => {
                scratch.direct_peers.clear();
                for ((tid, peer), pkts) in batches.drain(..) {
                    if tid == want_tid {
                        scratch.direct_peers.push((peer, pkts));
                    } else {
                        send_one_underlay(&snap, tid, peer, pkts);
                    }
                }
                scratch.reclaim_ur_out(batches);
                if scratch.direct_peers.is_empty() {
                    DirectPeerBatches::Empty
                } else if scratch.direct_peers.len() == 1
                    && let Some((peer, pkts)) = scratch.direct_peers.pop()
                {
                    if scratch.direct_peers.capacity() > 256 {
                        scratch.direct_peers = Vec::new();
                    }
                    DirectPeerBatches::Single(peer, pkts)
                } else {
                    DirectPeerBatches::Many(core::mem::take(&mut scratch.direct_peers))
                }
            }
            (None, bv @ FastUnderlayOut::BatchVec(..)) => {
                write_fast_to_underlay(&snap, Some(scratch), bv);
                DirectPeerBatches::Empty
            }
            (Some(want_tid), FastUnderlayOut::Many(map)) => {
                scratch.direct_peers.clear();
                for ((tid, peer), pkts) in map {
                    if tid == want_tid {
                        scratch.direct_peers.push((peer, pkts));
                    } else {
                        send_one_underlay(&snap, tid, peer, pkts);
                    }
                }
                if scratch.direct_peers.is_empty() {
                    DirectPeerBatches::Empty
                } else if scratch.direct_peers.len() == 1
                    && let Some((peer, pkts)) = scratch.direct_peers.pop()
                {
                    if scratch.direct_peers.capacity() > 256 {
                        scratch.direct_peers = Vec::new();
                    }
                    DirectPeerBatches::Single(peer, pkts)
                } else {
                    DirectPeerBatches::Many(core::mem::take(&mut scratch.direct_peers))
                }
            }
            (None, many @ FastUnderlayOut::Many(..)) => {
                write_fast_to_underlay(&snap, Some(scratch), many);
                DirectPeerBatches::Empty
            }
        };

        Ok(direct_out)
    }

    /// Zero-channel-hop inbound fast path for direct `MagicSock -> DataPlane -> TUN` execution.
    ///
    /// Returns `Err(DataplaneHalted)` immediately (recycling `packets`) if [`Self::run_arc`] was halted.
    pub async fn process_inbound_inline(
        &self,
        snap_cache: &mut SnapCache,
        peer_id: PeerId,
        authenticated: bool,
        mut packets: Vec<PacketMut>,
        direct_overlay: Option<OverlayTransportId>,
    ) -> Result<Option<Vec<PacketMut>>, DataplaneHalted> {
        /// Hard upper bound on unauthenticated wire packets accepted in a single direct
        /// `process_inbound_inline` call so malformed oversized bursts cannot accumulate
        /// unbounded decrypted plaintext across chunk `.await` boundaries.
        const MAX_INLINE_INBOUND_CALL_PKTS: usize = 2048;

        if self.is_halted() {
            ts_packet::pool::recycle_packet_vec(packets);
            return Err(DataplaneHalted);
        }
        if packets.len() > MAX_COALESCED_PKTS {
            if packets.len() > MAX_INLINE_INBOUND_CALL_PKTS {
                ts_packet::pool::recycle_batch(packets.drain(MAX_INLINE_INBOUND_CALL_PKTS..));
            }
            let mut iter = packets.into_iter();
            let mut combined = PlaintextOptionVecGuard(None);
            let mut first_chunk = true;
            while iter.len() > 0 {
                if !first_chunk {
                    tokio::task::yield_now().await;
                }
                first_chunk = false;
                let take = iter.len().min(MAX_COALESCED_PKTS);
                let mut chunk = ts_packet::pool::acquire_packet_vec(take);
                chunk.extend(iter.by_ref().take(take));
                match self
                    .process_inbound_inline_chunk(
                        snap_cache,
                        peer_id,
                        authenticated,
                        chunk,
                        direct_overlay,
                    )
                    .await
                {
                    Ok(Some(mut chunk_local)) => match &mut combined.0 {
                        None => combined.0 = Some(chunk_local),
                        Some(acc) => {
                            acc.append(&mut chunk_local);
                            ts_packet::pool::recycle_packet_vec(chunk_local);
                        }
                    },
                    Ok(None) => {}
                    Err(DataplaneHalted) => {
                        ts_packet::pool::recycle_batch(iter);
                        return Err(DataplaneHalted);
                    }
                }
            }
            return Ok(combined.into_inner());
        }
        self.process_inbound_inline_chunk(
            snap_cache,
            peer_id,
            authenticated,
            packets,
            direct_overlay,
        )
        .await
    }

    async fn process_inbound_inline_chunk(
        &self,
        snap_cache: &mut SnapCache,
        peer_id: PeerId,
        authenticated: bool,
        packets: Vec<PacketMut>,
        direct_overlay: Option<OverlayTransportId>,
    ) -> Result<Option<Vec<PacketMut>>, DataplaneHalted> {
        if self.is_halted() {
            ts_packet::pool::recycle_packet_vec(packets);
            return Err(DataplaneHalted);
        }
        let initial_snap = self.load_snap(snap_cache).clone();
        let (
            FastInboundResult {
                to_local,
                to_peers,
                learned_disco_keys,
                rejected_flows: _,
                handshake_responded_peers,
                authenticated_udp_peers,
            },
            snap,
        ) = self
            .execute_inbound_with_snap(
                &initial_snap,
                peer_id,
                authenticated,
                !authenticated,
                packets,
            )
            .await;

        if self.is_halted() {
            drop_fast_underlay(to_peers, None);
            drop_fast_overlay(to_local, None);
            return Err(DataplaneHalted);
        }

        write_fast_to_underlay(&snap, None, to_peers);

        let direct_local = match (direct_overlay, to_local) {
            (_, FastOverlayIn::Empty) => None,
            (Some(want_id), FastOverlayIn::Single(id, pkts)) if id == want_id => Some(pkts),
            (_, single @ FastOverlayIn::Single(..)) => {
                write_fast_to_overlay(&snap, None, single);
                None
            }
            (Some(want_id), FastOverlayIn::BatchVec(mut batches)) => {
                let mut found: Option<Vec<PacketMut>> = None;
                for (id, mut pkts) in batches.drain(..) {
                    if id == want_id {
                        match &mut found {
                            None => found = Some(pkts),
                            Some(existing) => {
                                existing.append(&mut pkts);
                                ts_packet::pool::recycle_packet_vec(pkts);
                            }
                        }
                    } else {
                        send_one_overlay(&snap, id, pkts);
                    }
                }
                found
            }
            (None, bv @ FastOverlayIn::BatchVec(..)) => {
                write_fast_to_overlay(&snap, None, bv);
                None
            }
            (Some(want_id), FastOverlayIn::Many(mut map)) => {
                let found = map.remove(&want_id);
                for (id, pkts) in map {
                    send_one_overlay(&snap, id, pkts);
                }
                found
            }
            (None, many @ FastOverlayIn::Many(..)) => {
                write_fast_to_overlay(&snap, None, many);
                None
            }
        };

        dispatch_inbound_hooks(
            &snap,
            &handshake_responded_peers,
            &authenticated_udp_peers,
            learned_disco_keys,
        );

        Ok(direct_local)
    }
}

pub(super) fn try_take_rx_underlay(rx: &mut RxPollState) -> Option<(PeerId, bool, Vec<PacketMut>)> {
    let take_auth = |rx: &mut RxPollState| -> Option<(PeerId, bool, Vec<PacketMut>)> {
        let (peer_id, first) = rx
            .pending_auth_underlay
            .take()
            .or_else(|| rx.from_auth_underlay.try_recv().ok())?;
        rx.fast_turns = rx.fast_turns.saturating_add(1);
        rx.prefer_auth_underlay = false;
        let RxPollState {
            from_auth_underlay,
            pending_auth_underlay,
            ..
        } = rx;
        let pkts =
            coalesce_same_peer_underlay(peer_id, first, from_auth_underlay, pending_auth_underlay);
        Some((peer_id, true, pkts))
    };

    let take_unauth = |rx: &mut RxPollState| -> Option<(PeerId, bool, Vec<PacketMut>)> {
        let (peer_id, first) = rx
            .pending_underlay
            .take()
            .or_else(|| rx.from_underlay.try_recv().ok())?;
        rx.fast_turns = rx.fast_turns.saturating_add(1);
        rx.prefer_auth_underlay = true;
        let RxPollState {
            from_underlay,
            pending_underlay,
            ..
        } = rx;
        let pkts = coalesce_same_peer_underlay(peer_id, first, from_underlay, pending_underlay);
        Some((peer_id, false, pkts))
    };

    if rx.prefer_auth_underlay {
        take_auth(rx).or_else(|| take_unauth(rx))
    } else {
        take_unauth(rx).or_else(|| take_auth(rx))
    }
}

#[inline]
pub(super) fn dispatch_inbound_hooks(
    snap: &AsyncDataplaneSnap,
    handshake_responded_peers: &[PeerId],
    authenticated_udp_peers: &InlineAuthUdpPeers,
    learned_disco_keys: Vec<LearnedDiscoKey>,
) {
    if !handshake_responded_peers.is_empty()
        && let Some(hook) = &snap.handshake_response_hook
    {
        hook(handshake_responded_peers);
    }

    let auth_udp_slice = authenticated_udp_peers.as_slice();
    if !auth_udp_slice.is_empty()
        && let Some(hook) = &snap.authenticated_udp_rx_hook
    {
        hook(auth_udp_slice);
    }

    if !learned_disco_keys.is_empty()
        && let Some(sink) = &snap.disco_key_sink
    {
        for learned in learned_disco_keys {
            if sink.send(learned).is_err() {
                tracing::debug!("disco key sink closed; dropping TSMP disco-key advertisement");
                break;
            }
        }
    }
}

fn drop_fast_overlay(out: FastOverlayIn, scratch: Option<&mut TxInlineScratch>) {
    match out {
        FastOverlayIn::Empty => {}
        FastOverlayIn::Single(_, packets) => {
            ts_packet::pool::zeroize_and_recycle_packet_vec(packets);
        }
        FastOverlayIn::BatchVec(mut batches) => {
            for (_, packets) in batches.drain(..) {
                ts_packet::pool::zeroize_and_recycle_packet_vec(packets);
            }
            if let Some(s) = scratch {
                s.reclaim_loopback(batches);
            }
        }
        FastOverlayIn::Many(map) => {
            for (_, packets) in map {
                ts_packet::pool::zeroize_and_recycle_packet_vec(packets);
            }
        }
    }
}

fn drop_fast_underlay(out: FastUnderlayOut, scratch: Option<&mut TxInlineScratch>) {
    match out {
        FastUnderlayOut::Empty => {}
        FastUnderlayOut::Single(_, packets) => ts_packet::pool::recycle_packet_vec(packets),
        FastUnderlayOut::BatchVec(mut batches) => {
            for (_, packets) in batches.drain(..) {
                ts_packet::pool::recycle_packet_vec(packets);
            }
            if let Some(s) = scratch {
                s.reclaim_ur_out(batches);
            }
        }
        FastUnderlayOut::Many(map) => {
            for (_, packets) in map {
                ts_packet::pool::recycle_packet_vec(packets);
            }
        }
    }
}

#[inline]
fn send_one_overlay(snap: &AsyncDataplaneSnap, id: OverlayTransportId, packets: Vec<PacketMut>) {
    if let Some(queue) = snap.overlay_transports.get(&id) {
        tracing::trace!(overlay_id = ?id, n_packets = packets.len());
        match queue.try_send(ts_packet::pool::PlaintextBatch::new(packets)) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(dropped)) => {
                tracing::trace!(overlay_id = ?id, n_packets = dropped.len(), "overlay queue full; tail-dropping batch");
                drop(dropped);
            }
            Err(mpsc::error::TrySendError::Closed(dropped)) => {
                tracing::debug!(overlay_id = ?id, "overlay queue closed during send");
                drop(dropped);
            }
        }
    } else {
        ts_packet::pool::zeroize_and_recycle_packet_vec(packets);
    }
}

#[inline]
pub(super) fn write_fast_to_overlay(
    snap: &AsyncDataplaneSnap,
    scratch: Option<&mut TxInlineScratch>,
    out: FastOverlayIn,
) {
    match out {
        FastOverlayIn::Empty => {}
        FastOverlayIn::Single(id, packets) => send_one_overlay(snap, id, packets),
        FastOverlayIn::BatchVec(mut batches) => {
            for (id, packets) in batches.drain(..) {
                send_one_overlay(snap, id, packets);
            }
            if let Some(sc) = scratch {
                sc.reclaim_loopback(batches);
            }
        }
        FastOverlayIn::Many(map) => {
            for (id, packets) in map {
                send_one_overlay(snap, id, packets);
            }
        }
    }
}

#[inline]
pub(super) fn send_one_underlay(
    snap: &AsyncDataplaneSnap,
    tid: UnderlayTransportId,
    peer_id: PeerId,
    packets: Vec<PacketMut>,
) {
    tracing::trace!(underlay_id = ?tid, %peer_id, n_packets = packets.len());

    if let Some(queue) = snap.underlay_transports.get(&tid) {
        match queue.try_send((peer_id, packets)) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full((_, dropped))) => {
                tracing::trace!(underlay_id = ?tid, %peer_id, n_packets = dropped.len(), "underlay queue full; tail-dropping batch");
                ts_packet::pool::recycle_packet_vec(dropped);
            }
            Err(mpsc::error::TrySendError::Closed((_, dropped))) => {
                tracing::debug!(underlay_id = ?tid, %peer_id, "underlay queue closed during send");
                ts_packet::pool::recycle_packet_vec(dropped);
            }
        }
    } else {
        ts_packet::pool::recycle_packet_vec(packets);
    }
}

#[inline]
pub(super) fn write_fast_to_underlay(
    snap: &AsyncDataplaneSnap,
    scratch: Option<&mut TxInlineScratch>,
    out: FastUnderlayOut,
) {
    match out {
        FastUnderlayOut::Empty => {}
        FastUnderlayOut::Single((tid, peer_id), packets) => {
            send_one_underlay(snap, tid, peer_id, packets);
        }
        FastUnderlayOut::BatchVec(mut batches) => {
            for ((tid, peer_id), packets) in batches.drain(..) {
                send_one_underlay(snap, tid, peer_id, packets);
            }
            if let Some(sc) = scratch {
                sc.reclaim_ur_out(batches);
            }
        }
        FastUnderlayOut::Many(map) => {
            for ((tid, peer_id), packets) in map {
                send_one_underlay(snap, tid, peer_id, packets);
            }
        }
    }
}
