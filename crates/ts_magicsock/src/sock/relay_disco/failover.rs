//! Sub-second (`200–450 ms`) `MagicSock` driver for active `PeerRelay` dead-hub fast failover,
//! concurrent dormant standby pre-warming, and lock-free `50 ms` inbound Geneve RX stamping.

use core::{net::SocketAddr, time::Duration};
use std::{sync::atomic::Ordering, time::Instant};

use ts_keys::DiscoPublicKey;

use super::*;

const MS40_MASK: u64 = (1u64 << 40) - 1;

impl MagicSock {
    #[inline]
    fn relay_rx_cache_key(&self, peer: &DiscoPublicKey, src: SocketAddr) -> (usize, u64) {
        let h = self
            .disco_src_hasher
            .hash_one((peer.to_bytes(), canonical_socket_addr(src)));
        let idx = (h as usize) & 63;
        let tag24 = ((h >> 16) & 0x00FF_FFFF) | 1;
        (idx, tag24)
    }

    #[inline]
    fn pack_now_ms40(&self, now: Instant) -> u64 {
        let raw = (now.saturating_duration_since(self.created_at).as_millis() as u64)
            .saturating_add(1)
            & MS40_MASK;
        raw.max(1)
    }

    /// Zero the lock-free `relay_rx_slots` cache across socket/peer lifecycle resets (`F2`).
    pub(in crate::sock) fn clear_relay_rx_cache(&self) {
        for set in &self.relay_rx_slots {
            set[0].store(0, Ordering::Relaxed);
            set[1].store(0, Ordering::Relaxed);
        }
    }

    /// Disarm `peer`'s relay fast-failover state when routing or inbound traffic cuts over from
    /// `PeerRelay` to `Direct` UDP or `None` (`F4`).
    pub(in crate::sock) fn disarm_peer_relay_fast_failover(&self, peer: &DiscoPublicKey) {
        if !self.has_unanswered_relay_tx.load(Ordering::Acquire) {
            return;
        }
        let notify_idle = {
            let mut relay = lock(&self.relay_paths);
            if relay.disarm_peer_fast_failover(peer)
                && self.has_unanswered_relay_tx.load(Ordering::Acquire)
                && !relay.has_any_unanswered_relay_tx()
            {
                self.has_unanswered_relay_tx.store(false, Ordering::Release);
                !self.has_fast_work()
            } else {
                false
            }
        };
        if notify_idle {
            self.fast_idle_notify.notify_one();
        }
    }

    /// Emit an authenticated in-place `0x04` `BindUdpRelayEndpoint` (minting `next_handshake_generation()`
    /// inside `lock(&self.relay_paths)` when `existing_generation` is `None`, or reusing `existing_generation`
    /// with a fresh nonce on `0x04` retransmission) targeting a promoted ECMP `addr_port` (`F1`, `R2-1`).
    pub(in crate::sock) async fn send_relay_port_rebind(&self, rb: crate::relay::RelayPortRebind) {
        if self.only_tcp_443() || !self.relay_addr_allowed(&rb.addr) {
            return;
        }
        let Some(bx) = self.get_or_cache_disco_box(rb.server_disco, false, None) else {
            return;
        };
        let generation = match rb.existing_generation {
            Some(g) => g,
            None => {
                let mut relay = lock(&self.relay_paths);
                if self.only_tcp_443() {
                    return;
                }
                let Some(path) = relay.get_slot_mut(&rb.peer, &rb.server_disco, rb.vni) else {
                    return;
                };
                if !path.confirmed.is_some_and(|c| c.addr == rb.addr) {
                    return;
                }
                let g = self.next_handshake_generation();
                path.begin_rebind(g, rb.addr);
                g
            }
        };
        let common = RelayHandshakeCommon {
            vni: rb.vni,
            generation,
            remote_key: rb.peer_disco,
            challenge: [0u8; ts_disco_protocol::BIND_UDP_RELAY_CHALLENGE_LEN],
        };
        let Ok(frame) = disco::seal_relay_bind_with_box(self.our_disco_pub, &bx, common) else {
            return;
        };
        let wire = disco::geneve_encap_disco(rb.vni, true, &frame);
        drop(self.send_relay_datagram(&wire, rb.addr).await);
    }

    /// Execute a `0x04` or `0x06` in-place port re-bind control transmission (`R2-1`).
    pub(in crate::sock) async fn execute_relay_rebind_action(
        &self,
        action: crate::relay::RelayRebindAction,
    ) {
        match action {
            crate::relay::RelayRebindAction::SendBind(rb) => {
                self.send_relay_port_rebind(rb).await;
            }
            crate::relay::RelayRebindAction::ResendAnswer { addr, wire } => {
                if !self.only_tcp_443() && self.relay_addr_allowed(&addr) {
                    drop(self.send_relay_datagram(&wire, addr).await);
                }
            }
        }
    }

    /// Lock-free fast-path check returning `true` when `(peer, confirmed_src)` was already stamped
    /// as an authenticated relay RX source within `RELAY_RX_STAMP_THROTTLE` (`50 ms`) and no peer
    /// currently has an unanswered outbound relay TX armed.
    #[inline]
    pub(in crate::sock) fn try_fast_relay_rx_cache(
        &self,
        peer: &DiscoPublicKey,
        confirmed_src: SocketAddr,
        now: Instant,
    ) -> bool {
        if self.has_unanswered_relay_tx.load(Ordering::Acquire) {
            return false;
        }
        let throttle_ms = crate::relay::RELAY_RX_STAMP_THROTTLE.as_millis() as u64;
        let (idx, tag24) = self.relay_rx_cache_key(peer, confirmed_src);
        let now_ms40 = self.pack_now_ms40(now);
        let set = &self.relay_rx_slots[idx];
        let w0 = set[0].load(Ordering::Relaxed);
        if (w0 >> 40) == tag24 && now_ms40.saturating_sub(w0 & MS40_MASK) < throttle_ms {
            return true;
        }
        let w1 = set[1].load(Ordering::Relaxed);
        (w1 >> 40) == tag24 && now_ms40.saturating_sub(w1 & MS40_MASK) < throttle_ms
    }

    /// Slow-path authenticated relay WireGuard RX stamp (runs at most once per `50 ms` per peer or
    /// immediately on the first inbound packet that disarms `has_unanswered_relay_tx`).
    pub(in crate::sock) fn note_authenticated_relay_rx_slow(
        &self,
        peer: &DiscoPublicKey,
        confirmed_src: SocketAddr,
        now: Instant,
    ) -> bool {
        let mut notify_idle = false;
        let matched = {
            let mut relay = lock(&self.relay_paths);
            let (matched, disarmed) = relay.note_authenticated_rx_from(peer, confirmed_src, now);
            if disarmed
                && self.has_unanswered_relay_tx.load(Ordering::Acquire)
                && !relay.has_any_unanswered_relay_tx()
            {
                self.has_unanswered_relay_tx.store(false, Ordering::Release);
                notify_idle = !self.has_fast_work();
            }
            matched
        };
        if notify_idle {
            self.fast_idle_notify.notify_one();
        }
        if matched {
            let (idx, tag24) = self.relay_rx_cache_key(peer, confirmed_src);
            let now_ms40 = self.pack_now_ms40(now);
            let set = &self.relay_rx_slots[idx];
            let w0 = set[0].load(Ordering::Relaxed);
            let w1 = set[1].load(Ordering::Relaxed);
            let packed = (tag24 << 40) | now_ms40;
            let way = if (w0 >> 40) == tag24 {
                0
            } else if (w1 >> 40) == tag24 {
                1
            } else if (w0 & MS40_MASK) <= (w1 & MS40_MASK) {
                0
            } else {
                1
            };
            set[way].store(packed, Ordering::Relaxed);
        }
        matched
    }

    /// Record authenticated inbound relayed Disco `Ping` activity on `(path_owner, server_disco, vni)`.
    pub(super) fn note_authenticated_relay_ping_rx(
        &self,
        path_owner: &DiscoPublicKey,
        server_disco: &DiscoPublicKey,
        from: SocketAddr,
        vni: u32,
    ) {
        let now = Self::clock_now();
        let mut notify_idle = false;
        {
            let mut relay = lock(&self.relay_paths);
            if let Some(path) = relay.get_slot_mut(path_owner, server_disco, vni)
                && matches!(
                    path.binding(),
                    RelayBinding::Confirmed | RelayBinding::Handshake(_)
                )
            {
                let accept = match path.binding() {
                    RelayBinding::Confirmed => path
                        .confirmed
                        .is_some_and(|c| path.is_rebind_settled(c.addr)),
                    RelayBinding::Handshake(addr) => addr == from,
                    RelayBinding::Unanswered => false,
                };
                if accept {
                    let was_armed = path.has_unanswered_relay_tx();
                    path.note_relay_rx(now);
                    if was_armed
                        && self.has_unanswered_relay_tx.load(Ordering::Acquire)
                        && !relay.has_any_unanswered_relay_tx()
                    {
                        self.has_unanswered_relay_tx.store(false, Ordering::Release);
                        notify_idle = !self.has_fast_work();
                    }
                }
            }
        }
        if notify_idle {
            self.fast_idle_notify.notify_one();
        }
    }

    /// Drive sub-second (`200–450 ms`) dead-relay probing and concurrent dormant-standby
    /// pre-warming across all active `PeerRelay` legs with unanswered outbound traffic.
    pub(in crate::sock) async fn drive_relay_fast_failover_at(
        &self,
        now: Instant,
    ) -> Result<Option<Duration>, Error> {
        if !self.has_unanswered_relay_tx.load(Ordering::Acquire) {
            return Ok(None);
        }
        if self.only_tcp_443() || self.is_silent_disco() {
            let notify_idle = {
                let mut relay = lock(&self.relay_paths);
                if self.only_tcp_443() || self.is_silent_disco() {
                    relay.disarm_all_fast_failover_state();
                    let had = self.has_unanswered_relay_tx.swap(false, Ordering::AcqRel);
                    had && !self.has_fast_work()
                } else {
                    false
                }
            };
            if notify_idle {
                self.fast_idle_notify.notify_one();
            }
            return Ok(None);
        }

        // Disarm any peer whose current leg is no longer `PeerRelay` (e.g. Direct UDP took over,
        // `F4`) outside `relay_paths` so lock ordering stays strictly disjoint.
        let armed_peers = lock(&self.relay_paths).armed_fast_failover_peers();
        let mut non_relay_peers: Vec<DiscoPublicKey> = Vec::new();
        let mut hop_eligible_peers: Vec<DiscoPublicKey> = Vec::new();
        let global_hop_ready = self.ephemeral_port_hopping_allowed()
            && !self.only_tcp_443()
            && now >= *lock(&self.port_hop_cooldown_until);
        for peer in armed_peers {
            if matches!(
                self.peek_udp_leg(&peer, now),
                Some(SelectedUdpLeg::PeerRelay { .. })
            ) {
                if global_hop_ready && self.peer_has_recent_data_tx(&peer, now) {
                    hop_eligible_peers.push(peer);
                }
            } else {
                non_relay_peers.push(peer);
            }
        }

        let (batch, notify_idle) = {
            let mut relay = lock(&self.relay_paths);
            for peer in &non_relay_peers {
                let _ = relay.disarm_peer_fast_failover(peer);
            }
            let mut step = relay.step_all_fast_failover_with_hop(now, &hop_eligible_peers);
            for act in &mut step.rebind_actions {
                if let crate::relay::RelayRebindAction::SendBind(rb) = act
                    && rb.existing_generation.is_none()
                    && let Some(path) = relay.get_slot_mut(&rb.peer, &rb.server_disco, rb.vni)
                    && path.confirmed.is_some_and(|c| c.addr == rb.addr)
                {
                    let g = self.next_handshake_generation();
                    path.begin_rebind(g, rb.addr);
                    rb.existing_generation = Some(g);
                }
            }
            let drained = if !step.any_armed {
                let had = self.has_unanswered_relay_tx.swap(false, Ordering::AcqRel);
                had && !self.has_fast_work()
            } else {
                false
            };
            (step, drained)
        };
        if notify_idle {
            self.fast_idle_notify.notify_one();
        }

        let mut batch = batch;
        let hopped = self.maybe_hop_on_degradation_at(&[], &batch.hop_trigger_peers, now);
        if hopped {
            // Execute any runner-up prewakes that are not currently awaiting their post-hop `0x04`
            // challenge (`emit_post_hop_refreshes` already sent `0x04` for confirmed warm-standby
            // and unconfirmed `BindSent` runner-up slots, and `handle_relay_challenge` emits their
            // 2-hop wake `Ping` immediately upon `0x05 -> 0x06`).
            let mut prewoke_count = 0usize;
            for (peer, cand) in batch.prewakes {
                let can_ping_now = {
                    let relay = lock(&self.relay_paths);
                    relay
                        .get_slot(&peer, &cand.server_disco, cand.vni)
                        .is_some_and(|s| {
                            !s.is_awaiting_client_port_rebind()
                                && s.state != crate::relay::HandshakeState::BindSent
                        })
                };
                if !can_ping_now {
                    continue;
                }
                if let Ok(true) = self
                    .send_relay_ping_for_slot_inner(
                        peer,
                        cand.server_disco,
                        cand.addr,
                        cand.vni,
                        cand.cached_answer.as_deref(),
                        None,
                        now,
                        true,
                        false,
                    )
                    .await
                {
                    prewoke_count += 1;
                }
            }
            if prewoke_count > 0 {
                crate::metrics::metrics()
                    .peer_relay_warm_wake_sent
                    .add(i64::try_from(prewoke_count).unwrap_or(i64::MAX));
            }
            if batch.any_lapsed_all_relay {
                self.relay_standby_notify.notify_one();
            } else {
                for peer in &batch.degraded_peers {
                    if !self.is_relay_alloc_cooldown_full(peer, now)
                        && self.wants_relay_standby(peer, now)
                    {
                        self.relay_standby_notify.notify_one();
                        break;
                    }
                }
            }
            return Ok(self.post_hop_relay_fast_wait(now));
        }

        if !batch.deferred_expiry_slots.is_empty() {
            let notify_deferred_idle = {
                let mut relay = lock(&self.relay_paths);
                let (exp, lapsed_all, any_armed) =
                    relay.expire_deferred_slots(&batch.deferred_expiry_slots, now);
                batch.any_expired |= exp;
                batch.any_lapsed_all_relay |= lapsed_all;
                if !any_armed {
                    batch.any_armed = false;
                    batch.next_wait = None;
                    let had = self.has_unanswered_relay_tx.swap(false, Ordering::AcqRel);
                    had && !self.has_fast_work()
                } else {
                    false
                }
            };
            if notify_deferred_idle {
                self.fast_idle_notify.notify_one();
            }
        }

        for action in batch.rebind_actions {
            self.execute_relay_rebind_action(action).await;
        }

        for probe in batch.fast_probes {
            match self
                .send_relay_ping_for_slot_inner(
                    probe.peer,
                    probe.server_disco,
                    probe.addr,
                    probe.vni,
                    None,
                    None,
                    now,
                    true,
                    probe.is_primary_fast_probe,
                )
                .await
            {
                Ok(_) => {}
                Err(e) => {
                    tracing::debug!(
                        error = %e,
                        addr = %probe.addr,
                        vni = probe.vni,
                        "rapid relay dead-hub probe failed"
                    );
                }
            }
        }

        let mut prewoke_count = 0usize;
        for (peer, cand) in batch.prewakes {
            match self
                .send_relay_ping_for_slot_inner(
                    peer,
                    cand.server_disco,
                    cand.addr,
                    cand.vni,
                    cand.cached_answer.as_deref(),
                    None,
                    now,
                    true,
                    false,
                )
                .await
            {
                Ok(true) => prewoke_count += 1,
                Ok(false) => {}
                Err(e) => {
                    tracing::debug!(
                        error = %e,
                        addr = %cand.addr,
                        vni = cand.vni,
                        "concurrent standby relay pre-wake ping failed"
                    );
                }
            }
        }
        if prewoke_count > 0 {
            crate::metrics::metrics()
                .peer_relay_warm_wake_sent
                .add(i64::try_from(prewoke_count).unwrap_or(i64::MAX));
        }

        if batch.any_expired || batch.any_lapsed_all_relay || batch.any_promoted_port {
            self.path_confirmed_notify.notify_one();
        }
        if batch.any_lapsed_all_relay {
            self.relay_standby_notify.notify_one();
        } else {
            for peer in &batch.degraded_peers {
                if !self.is_relay_alloc_cooldown_full(peer, now)
                    && self.wants_relay_standby(peer, now)
                {
                    self.relay_standby_notify.notify_one();
                    break;
                }
            }
        }

        Ok(batch.next_wait)
    }
}
