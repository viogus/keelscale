//! Peer path queries, `CallMeMaybe` sealing, and netmap peer-retention pruning for [`MagicSock`].

use super::*;

impl MagicSock {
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
        let frame = match self.get_or_cache_disco_box(*receiver, false, None) {
            Some(bx) => disco::seal_call_me_maybe_with_box(self.our_disco_pub, &bx, &endpoints)?,
            None => return Err(Error::NoPath),
        };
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
        paths.get(peer)?.best_addr(Self::clock_now())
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
        paths.get(peer)?.best_addr_and_latency(Self::clock_now())
    }

    /// Drop all path state for peers absent from `live`.
    ///
    /// Called after a netmap update so peers removed from the tailnet stop being ping targets and
    /// release their `addr -> disco` attributions, bounding the growth of both maps.
    /// Detach any `inactive_disco` or `confirmed_by` reference pointing at a transferred disco key
    /// so `retain_peers` cannot keep a transferred key alive under its old owner (`Dual 2A M-1`).
    pub fn detach_transferred_inactive_disco(
        &self,
        transferred: &std::collections::HashSet<DiscoPublicKey>,
    ) {
        if transferred.is_empty() {
            return;
        }
        let mut paths = lock(&self.paths);
        paths.detach_transferred_inactive_disco(transferred);
        if !paths.has_any_pending_udp_rx() {
            self.has_pending_udp_rx.store(false, Ordering::Release);
        }
        drop(paths);
        // Drop any relay slot whose handshake belongs to a transferred key; the slot's owning
        // peer keeps its other slots and a dead key's relay state cannot outlive the key
        // (`Dual 2B-3`).
        lock(&self.relay_paths).remove_slots_with_peer_disco(transferred);
        // A cached relay RX attribution may still map to a transferred key; zero the lock-free
        // cache here rather than relying on a later `retain_peers_with_inactive` (`DM-9`).
        self.clear_relay_rx_cache();
        self.leg_memory_epoch.fetch_add(1, Ordering::AcqRel);
        {
            let mut legs = lock(&self.udp_legs);
            legs.active.retain(|k, _| !transferred.contains(k));
            legs.remembered.retain(|k, _| !transferred.contains(k));
        }
    }

    pub fn retain_peers(&self, live: &std::collections::HashSet<DiscoPublicKey>) {
        static EMPTY: std::sync::LazyLock<std::collections::HashSet<DiscoPublicKey>> =
            std::sync::LazyLock::new(std::collections::HashSet::new);
        self.retain_peers_with_inactive(live, &EMPTY);
    }

    pub fn retain_peers_with_inactive(
        &self,
        live: &std::collections::HashSet<DiscoPublicKey>,
        retained_inactive: &std::collections::HashSet<DiscoPublicKey>,
    ) {
        let _owners = lock(&self.endpoint_owners);
        let mut paths = lock(&self.paths);
        paths.retain_active(|peer, _| live.contains(peer));
        let live_inactive: std::collections::HashSet<DiscoPublicKey> = paths
            .values()
            .filter_map(|pp| pp.inactive_disco())
            .chain(retained_inactive.iter().copied())
            .collect();
        if !paths.has_any_pending_udp_rx() {
            self.has_pending_udp_rx.store(false, Ordering::Release);
        }
        let any_tcp443 = paths.values().any(|pp| pp.tcp_fallback().is_active());
        self.has_tcp443_fallback.store(any_tcp443, Ordering::Release);
        let notify_idle = self.sync_fast_flags_locked(&paths, Self::clock_now());
        drop(paths);
        if notify_idle {
            self.fast_idle_notify.notify_one();
        }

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
        drop(_owners);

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
        // Slot-level pruning (`Dual 2B-3`): drop any remaining slot whose handshake belongs to
        // a key outside live + retained-inactive (an inactive key that was revoked or
        // transferred away), even when the slot's owning peer is still live.
        let mut keep_slots: std::collections::HashSet<DiscoPublicKey> =
            live.iter().copied().collect();
        keep_slots.extend(live_inactive.iter().copied());
        relay.retain_peer_disco_slots(&keep_slots);
        let mut live_relay_peers = std::collections::HashSet::new();
        for peer in relay.peers() {
            live_relay_peers.insert(peer);
            for slot in relay.slots(&peer) {
                live_relay_servers.insert(slot.endpoint.server_disco);
            }
        }
        let relay_fast_drained = self.has_unanswered_relay_tx.load(Ordering::Acquire)
            && !relay.has_any_unanswered_relay_tx();
        if relay_fast_drained {
            self.has_unanswered_relay_tx.store(false, Ordering::Release);
        }
        self.clear_relay_rx_cache();
        drop(relay);
        if relay_fast_drained && !self.has_fast_work() {
            self.fast_idle_notify.notify_one();
        }

        // Advance `leg_memory_epoch` and prune `udp_legs` strictly AFTER both `paths` and
        // `relay_paths` have removed non-live peers so a concurrent `select_udp_leg_inner`
        // sampling the new epoch can never read a dead peer's pre-prune relay slot and resurrect
        // it into `udp_legs` (`[IMP-2]`).
        self.leg_memory_epoch.fetch_add(1, Ordering::AcqRel);
        {
            let now = Self::clock_now();
            let mut legs = lock(&self.udp_legs);
            legs.active.retain(|peer, _| live.contains(peer));
            legs.remembered.retain(|peer, &mut (_, ts)| {
                live.contains(peer)
                    && now.saturating_duration_since(ts) < relay_alloc::REMEMBERED_UDP_LEG_MAX_AGE
            });
        }

        let keep_aux = |k: &DiscoPublicKey| {
            live.contains(k)
                || live_inactive.contains(k)
                || live_relay_peers.contains(k)
                || live_relay_servers.contains(k)
        };
        let mut keep_cids = std::collections::HashSet::new();
        let all_keep_keys: Vec<DiscoPublicKey> = live
            .iter()
            .chain(live_inactive.iter())
            .chain(live_relay_peers.iter())
            .chain(live_relay_servers.iter())
            .copied()
            .collect();
        let keep_senders: std::collections::HashSet<[u8; 32]> =
            all_keep_keys.iter().map(|k| k.to_bytes()).collect();
        for k in all_keep_keys {
            let cached = lock(&self.key_cofactors).get(&k).copied();
            if let Some(cid) = cached {
                keep_cids.insert(cid);
            } else if let Some(cid) = ts_keys::x25519_cofactor_id(&k.to_bytes())
                && self.is_distinct_from_our_cofactor(&cid)
            {
                let mut kc = lock(&self.key_cofactors);
                if kc.len() < Self::MAX_KEY_COFACTORS {
                    kc.insert(k, cid);
                }
                keep_cids.insert(cid);
            }
        }
        lock(&self.key_cofactors).retain(|k, _| keep_aux(k));
        lock(&self.relay_alloc).retain_targets(live);
        {
            let mut boxes = lock(&self.disco_boxes);
            boxes.retain(|k, _| keep_aux(k));
            for &(_, _, cid) in boxes.values() {
                keep_cids.insert(cid);
            }
        }
        lock(&self.pre_aead_disco_boxes).retain(|k, _| keep_aux(k));
        {
            let mut sb = lock(&self.udp_disco_sender_buckets);
            sb.retain(|sender, _| keep_senders.contains(sender));
        }
        {
            let mut dsb = lock(&self.derp_signal_buckets);
            dsb.retain(|(cid, _), _| keep_cids.contains(cid));
        }
        {
            let mut rp = lock(&self.recent_ping_txids);
            rp.retain(|cid, _| keep_cids.contains(cid));
        }
        {
            let mut rn = lock(&self.recent_disco_nonces);
            rn.retain(|cid, _| keep_cids.contains(cid));
        }
        {
            let mut drn = lock(&self.recent_derp_disco_nonces);
            drn.retain(|cid, _| keep_cids.contains(cid));
        }
        {
            let mut hmp = lock(&self.header_mask_peers);
            hmp.retain(|k, _| keep_aux(k));
            self.header_mask_peers_active
                .store(hmp.len(), Ordering::Relaxed);
        }
        {
            let mut fp = lock(&self.fec_peers);
            fp.retain(|k, _| keep_aux(k));
            self.sync_fec_counters_locked(&fp);
        }

        if let Some(srv) = self.relay_server() {
            srv.retain_sessions(|[a, b]| live.contains(&a) && live.contains(&b));
            srv.retain_peer_mask_keys(keep_aux);
        }
    }

    /// Enable or disable local `keelscale.io/cap/udp-header-mask` (`v1`) and
    /// `keelscale.io/cap/udp-header-mask-v2` (`v2`) capabilities.
    ///
    /// Outbound masking is only applied when BOTH local and remote peer advertise a shared version.
    pub fn set_local_header_mask_version(&self, v1: bool, v2: bool) {
        self.local_header_mask.store(v1, Ordering::Release);
        self.local_header_mask_v2.store(v2, Ordering::Release);
        if let Some(srv) = self.relay_server() {
            srv.set_local_header_mask_version(v1, v2);
        }
    }

    /// Enable or disable local `keelscale.io/cap/udp-header-mask` (v1) capability.
    pub fn set_local_header_mask(&self, enabled: bool) {
        self.set_local_header_mask_version(enabled, false);
    }

    /// Report whether this local node currently advertises UDP header masking (`v1` or `v2`).
    pub fn local_header_mask(&self) -> bool {
        self.local_header_mask.load(Ordering::Acquire)
            || self.local_header_mask_v2.load(Ordering::Acquire)
    }

    /// Record whether `peer` advertises `cap/udp-header-mask` (`v1`) and/or
    /// `cap/udp-header-mask-v2` (`v2`), deriving its directional `v2` key pair and/or legacy `v1`
    /// key for hitless rolling-upgrade interoperability.
    pub fn set_peer_header_mask_version(&self, peer: DiscoPublicKey, v1: bool, v2: bool) {
        let needs_derive = {
            let mut hmp = lock(&self.header_mask_peers);
            if !v1 && !v2 {
                if hmp.remove(&peer).is_some() {
                    self.header_mask_peers_active
                        .store(hmp.len(), Ordering::Relaxed);
                }
                false
            } else {
                !hmp.get(&peer)
                    .is_some_and(|entry| entry.matches_version(v1, v2))
            }
        };
        if needs_derive {
            let derived = crate::header_mask::PeerHeaderMaskKeys::derive(
                &self.our_disco,
                &self.our_disco_pub.to_bytes(),
                &peer,
                v1,
                v2,
            );
            let mut hmp = lock(&self.header_mask_peers);
            if let Some(entry) = derived {
                hmp.insert(peer, entry);
            } else {
                hmp.remove(&peer);
            }
            self.header_mask_peers_active
                .store(hmp.len(), Ordering::Relaxed);
        }
        if let Some(srv) = self.relay_server() {
            srv.set_peer_header_mask_version(peer, v1, v2);
        }
    }

    /// Record whether `peer` advertises legacy `keelscale.io/cap/udp-header-mask` (`v1`).
    pub fn set_peer_header_mask(&self, peer: DiscoPublicKey, enabled: bool) {
        self.set_peer_header_mask_version(peer, enabled, false);
    }

    /// Number of remote peers with an active negotiated UDP header-mask key (observability gauge
    /// for `keelscaled_peers_header_mask_active`).
    pub fn header_mask_peers_active(&self) -> usize {
        if !self.local_header_mask() {
            return 0;
        }
        self.header_mask_peers_active.load(Ordering::Relaxed)
    }

    fn sync_fec_counters_locked(&self, fp: &HashMap<DiscoPublicKey, crate::fec::FecPeerState>) {
        self.fec_peers_capable.store(fp.len(), Ordering::Relaxed);
        let encoding = fp.values().filter(|st| st.is_encoding_active()).count();
        self.fec_peers_actively_encoding
            .store(encoding, Ordering::Release);
        let buffered: usize = fp.values().map(|st| st.reorder_buffered_len()).sum();
        self.fec_reorder_buffered.store(buffered, Ordering::Release);
    }

    /// Set the local `--udp-fec` policy (`Off`, `Auto`, or `On`).
    ///
    /// Transitioning to [`FecMode::Off`](crate::fec::FecMode::Off) immediately drops all
    /// per-peer encoder/decoder/reorder buffers (`0 B` retained).
    pub fn set_fec_mode(&self, mode: crate::fec::FecMode) {
        self.fec_mode.store(mode.to_u8(), Ordering::Release);
        let mut fp = lock(&self.fec_peers);
        for state in fp.values_mut() {
            state.set_mode(mode);
        }
        self.sync_fec_counters_locked(&fp);
    }

    /// Return the current local `--udp-fec` policy.
    #[inline]
    pub fn fec_mode(&self) -> crate::fec::FecMode {
        crate::fec::FecMode::from_u8(self.fec_mode.load(Ordering::Acquire))
    }

    /// Record whether `peer` advertises `keelscale.io/cap/udp-fec`.
    ///
    /// Peers without `keelscale.io/cap/udp-fec` (such as `v0.9.12` nodes) NEVER receive
    /// FEC-framed packets regardless of local [`crate::fec::FecMode`].
    pub fn set_peer_udp_fec(&self, peer: DiscoPublicKey, capable: bool) {
        let mode = self.fec_mode();
        let mut fp = lock(&self.fec_peers);
        if capable {
            match fp.entry(peer) {
                std::collections::hash_map::Entry::Occupied(mut occ) => {
                    if !occ.get().has_auth_keys() {
                        let auth_keys =
                            crate::fec::FecAuthKey::derive_directional(&self.our_disco, &peer);
                        occ.get_mut().set_auth_keys(auth_keys);
                    }
                }
                std::collections::hash_map::Entry::Vacant(vac) => {
                    let auth_keys =
                        crate::fec::FecAuthKey::derive_directional(&self.our_disco, &peer);
                    vac.insert(crate::fec::FecPeerState::new(mode, auth_keys));
                }
            }
        } else {
            fp.remove(&peer);
        }
        self.sync_fec_counters_locked(&fp);
    }

    /// Number of remote peers currently advertising `keelscale.io/cap/udp-fec`.
    pub fn fec_peers_capable(&self) -> usize {
        self.fec_peers_capable.load(Ordering::Relaxed)
    }

    /// Whether any peer is currently latched in TCP-TLS `:443` fast fallback.
    #[inline]
    pub fn has_tcp443_fallback(&self) -> bool {
        self.has_tcp443_fallback.load(Ordering::Acquire)
    }

    /// Return the active rotated DERP region for `peer` while latched in TCP-TLS `:443` fast
    /// fallback, or `None` when inactive or not rotated.
    pub fn peer_tcp443_derp_region(&self, peer: &DiscoPublicKey) -> Option<u16> {
        if !self.has_tcp443_fallback.load(Ordering::Acquire) {
            return None;
        }
        lock(&self.paths)
            .get(peer)
            .and_then(|pp| pp.tcp_fallback().active_derp_region())
    }

    /// Collect all peers currently latched in TCP-TLS `:443` fast fallback whose bounded
    /// `15s -> 30s -> 60s` UDP recovery probe is due at `now`.
    pub fn collect_tcp443_recovery_probe_peers(&self, now: Instant) -> Vec<DiscoPublicKey> {
        if !self.has_tcp443_fallback.load(Ordering::Acquire) {
            return Vec::new();
        }
        let mut paths = lock(&self.paths);
        paths
            .iter_mut()
            .filter_map(|(&peer, pp)| {
                pp.tcp_fallback_mut()
                    .next_recovery_probe_due(now)
                    .then_some(peer)
            })
            .collect()
    }

    /// Whether `peer` currently has active FEC encoding (used by `send_wireguard_batch_on_queue`
    /// so `v0.9.12` and `Auto`-disengaged peers retain full GSO/`sendmmsg` batching).
    #[inline]
    pub(super) fn is_peer_fec_encoding(&self, peer: &DiscoPublicKey) -> bool {
        if self.fec_mode() == crate::fec::FecMode::Off
            || self.fec_peers_actively_encoding.load(Ordering::Acquire) == 0
        {
            return false;
        }
        lock(&self.fec_peers)
            .get(peer)
            .is_some_and(|st| st.is_encoding_active())
    }

    /// Feed latest RTT and packet-loss telemetry into `peer`'s [`crate::fec::FecAutoController`].
    pub fn update_peer_fec_telemetry(
        &self,
        peer: &DiscoPublicKey,
        now: Instant,
        ewma_rtt: Duration,
        loss_pct: u8,
    ) -> Option<crate::fec::FecParams> {
        if self.fec_mode() == crate::fec::FecMode::Off
            || self.fec_peers_capable.load(Ordering::Relaxed) == 0
        {
            return None;
        }
        let mut fp = lock(&self.fec_peers);
        let st = fp.get_mut(peer)?;
        let was_active = st.is_encoding_active();
        let params = st.update_telemetry(now, ewma_rtt, loss_pct);
        if st.is_encoding_active() != was_active {
            let encoding = fp.values().filter(|s| s.is_encoding_active()).count();
            self.fec_peers_actively_encoding
                .store(encoding, Ordering::Release);
        }
        params
    }

    #[inline]
    pub(crate) fn encode_peer_fec(
        &self,
        peer: &DiscoPublicKey,
        inner: &[u8],
        mask_key: Option<&crate::header_mask::HeaderMaskKey>,
    ) -> Option<([Option<ts_packet::PacketMut>; crate::fec::MAX_SHARDS_PER_ENCODE], usize)> {
        if self.fec_mode() == crate::fec::FecMode::Off
            || self.fec_peers_actively_encoding.load(Ordering::Acquire) == 0
        {
            return None;
        }
        lock(&self.fec_peers)
            .get_mut(peer)
            .and_then(|st| st.encode_into_packets(inner, mask_key))
    }

    /// Authenticate, decode, and reorder an inbound FEC envelope for `peer`.
    ///
    /// Returns `Ok(false)` (without allocating or mutating decoder/reorder state) when local
    /// `FecMode::Off`, `peer` is not FEC-capable, or the DH-keyed 8-byte HMAC-SHA256 tag fails.
    pub(super) fn try_decode_peer_fec<F>(
        &self,
        peer: &DiscoPublicKey,
        mask_key: Option<&crate::header_mask::RxHeaderMaskKeys>,
        packet: &[u8],
        rx_meta: (SocketAddr, Option<IpAddr>, bool),
        now: Instant,
        emit: F,
    ) -> Result<bool, crate::fec::FecError>
    where
        F: FnMut(&[u8]),
    {
        if self.fec_mode() == crate::fec::FecMode::Off
            || self.fec_peers_capable.load(Ordering::Relaxed) == 0
        {
            return Ok(false);
        }
        let mut fp = lock(&self.fec_peers);
        let Some(st) = fp.get_mut(peer) else {
            return Ok(false);
        };
        let before = st.reorder_buffered_len();
        let res = st.try_decode_and_reorder(packet, mask_key, rx_meta, now, emit);
        let after = st.reorder_buffered_len();
        if after != before {
            let total: usize = fp.values().map(|s| s.reorder_buffered_len()).sum();
            self.fec_reorder_buffered.store(total, Ordering::Release);
        }
        res
    }

    /// Earliest `<= 12 ms` jitter-reorder flush deadline across all FEC-capable peers, or `None`
    /// when `FecMode::Off` or no out-of-order packets are buffered.
    pub fn next_fec_reorder_deadline(&self) -> Option<Instant> {
        if self.fec_mode() == crate::fec::FecMode::Off
            || self.fec_reorder_buffered.load(Ordering::Acquire) == 0
        {
            return None;
        }
        let fp = lock(&self.fec_peers);
        let mut earliest: Option<Instant> = None;
        for st in fp.values() {
            if let Some(d) = st.next_reorder_deadline() {
                earliest = Some(earliest.map_or(d, |cur| cur.min(d)));
            }
        }
        earliest
    }

    /// Flush all expired (`>= 12 ms`) out-of-order packets from every peer's
    /// [`JitterReorderBuffer`](crate::reorder::JitterReorderBuffer) into `out`.
    pub fn flush_expired_fec_reorders(
        &self,
        now: Instant,
        out: &mut Vec<(DiscoPublicKey, ts_packet::PacketMut)>,
    ) {
        if self.fec_mode() == crate::fec::FecMode::Off
            || self.fec_reorder_buffered.load(Ordering::Acquire) == 0
        {
            return;
        }
        let mut raw: Vec<(DiscoPublicKey, ts_packet::PacketMut)> = Vec::new();
        {
            let mut fp = lock(&self.fec_peers);
            let mut total_buf = 0usize;
            for (&peer, st) in fp.iter_mut() {
                if st.reorder_buffered_len() > 0 {
                    st.flush_expired_reorder(now, |inner| {
                        raw.push((peer, ts_packet::pool::acquire_from_slice(inner)));
                    });
                }
                total_buf += st.reorder_buffered_len();
            }
            self.fec_reorder_buffered
                .store(total_buf, Ordering::Release);
        }
        for (peer, mut pkt) in raw {
            if let Some(key) = self.rx_header_mask_key(&peer)
                && let Some(unpadded) = key.unmask_wireguard_in_place(pkt.as_mut())
            {
                pkt.truncate(unpadded);
            }
            out.push((peer, pkt));
        }
    }

    /// Flush expired (`>= 12 ms`) out-of-order FEC packets as [`ReceivedData`] items for
    /// `recv_data_on_queue` and `recv_data_batch_queue_into`.
    pub(super) fn flush_expired_fec_reorders_received(
        &self,
        now: Instant,
        out: &mut Vec<ReceivedData>,
    ) {
        if self.fec_mode() == crate::fec::FecMode::Off
            || self.fec_reorder_buffered.load(Ordering::Acquire) == 0
        {
            return;
        }
        struct FlushedFecItem {
            peer: DiscoPublicKey,
            from_addr: SocketAddr,
            local_ip: Option<IpAddr>,
            is_relay: bool,
            pkt: ts_packet::PacketMut,
        }
        let mut raw: Vec<FlushedFecItem> = Vec::new();
        {
            let mut fp = lock(&self.fec_peers);
            let mut total_buf = 0usize;
            for (&peer, st) in fp.iter_mut() {
                if st.reorder_buffered_len() > 0 {
                    let (from_addr, local_ip, is_relay) = st
                        .last_rx_meta()
                        .unwrap_or_else(|| (SocketAddr::from(([0, 0, 0, 0], 0)), None, false));
                    st.flush_expired_reorder(now, |inner| {
                        raw.push(FlushedFecItem {
                            peer,
                            from_addr,
                            local_ip,
                            is_relay,
                            pkt: ts_packet::pool::acquire_from_slice(inner),
                        });
                    });
                }
                total_buf += st.reorder_buffered_len();
            }
            self.fec_reorder_buffered
                .store(total_buf, Ordering::Release);
        }
        let m = crate::metrics::metrics();
        for FlushedFecItem {
            peer,
            from_addr,
            local_ip,
            is_relay,
            mut pkt,
        } in raw
        {
            if let Some(key) = self.rx_header_mask_key(&peer)
                && let Some(unpadded) = key.unmask_wireguard_in_place(pkt.as_mut())
            {
                pkt.truncate(unpadded);
            }
            if io::looks_like_wireguard_datagram(pkt.as_ref()) {
                let canon_from = canonical_socket_addr(from_addr);
                pkt.set_udp_rx_src(Some((canon_from, local_ip, is_relay)));
            }
            if is_relay {
                m.recv_data_peer_relay.inc();
                m.recv_data_peer_relay_bytes.add(pkt.len() as i64);
            } else {
                m.recv_data_udp.inc();
                m.recv_data_bytes_udp.add(pkt.len() as i64);
            }
            out.push(ReceivedData {
                from_disco: peer,
                from_addr,
                data: pkt,
            });
        }
    }

    #[cfg(test)]
    pub(crate) fn peer_fec_has_allocated_buffers(&self, peer: &DiscoPublicKey) -> bool {
        lock(&self.fec_peers)
            .get(peer)
            .is_some_and(|st| st.has_allocated_buffers())
    }

    #[inline]
    pub(crate) fn peer_header_mask_key(
        &self,
        peer: &DiscoPublicKey,
    ) -> Option<crate::header_mask::HeaderMaskKey> {
        let v1 = self.local_header_mask.load(Ordering::Acquire);
        let v2 = self.local_header_mask_v2.load(Ordering::Acquire);
        if (!v1 && !v2) || self.header_mask_peers_active.load(Ordering::Relaxed) == 0 {
            return None;
        }
        lock(&self.header_mask_peers)
            .get(peer)
            .and_then(|entry| entry.tx_key(v1, v2))
    }

    #[inline]
    pub(super) fn rx_header_mask_key(
        &self,
        peer: &DiscoPublicKey,
    ) -> Option<crate::header_mask::RxHeaderMaskKeys> {
        if self.header_mask_peers_active.load(Ordering::Relaxed) == 0 {
            return None;
        }
        lock(&self.header_mask_peers)
            .get(peer)
            .map(crate::header_mask::PeerHeaderMaskKeys::rx_keys)
    }

    /// Attempt to unmask an inbound Geneve or Disco datagram in place when at least one peer has
    /// an active `HeaderMaskKey`. Leaves cleartext or unrecognized frames untouched for hitless
    /// `v0.9.12` rolling-upgrade fallback.
    pub(super) fn try_unmask_inbound_frame(&self, from: SocketAddr, datagram: &mut [u8]) {
        if self.header_mask_peers_active.load(Ordering::Relaxed) == 0 {
            return;
        }
        if crate::stun::looks_like_stun_success(datagram) || disco::looks_like_disco(datagram) {
            return;
        }
        // Cleartext Geneve (e.g. from a `v0.9.12` relay hub): still attempt inner masked Disco
        // unmasking when the payload does not start with cleartext `TS💬` (Minor C6), gated on
        // active relay paths + known relay source or per-source pre-AEAD rate limiting so an
        // off-path attacker cannot bypass `udp_pre_aead_src_buckets` with 8 constant bytes.
        if let Some((_, kind, offset)) = disco::geneve_prefix(datagram) {
            if matches!(kind, GeneveKind::Disco { .. })
                && !disco::looks_like_disco(&datagram[offset..])
                && self.has_relay_addrs.load(Ordering::Relaxed)
                && (lock(&self.relay_paths).server_disco_for_addr(from).is_some()
                    || self.try_take_udp_pre_aead_src_unmask_token(from.ip()))
                && let Some(sender) = crate::header_mask::peek_masked_disco_sender(datagram, offset)
                && let Some(dkey) = self.rx_header_mask_key(&sender)
            {
                let _ = dkey.unmask_disco_in_place(&mut datagram[offset..]);
            }
            return;
        }
        if self.has_relay_addrs.load(Ordering::Relaxed)
            && let Some(srv_disco) = lock(&self.relay_paths).server_disco_for_addr(from)
            && let Some(rkey) = self.rx_header_mask_key(&srv_disco)
            && rkey.unmask_geneve_datagram(datagram)
        {
            if let Some((_, GeneveKind::Disco { .. }, offset)) = disco::geneve_prefix(datagram)
                && !disco::looks_like_disco(&datagram[offset..])
                && let Some(sender) = crate::header_mask::peek_masked_disco_sender(datagram, offset)
                && let Some(dkey) = self.rx_header_mask_key(&sender)
            {
                let _ = dkey.unmask_disco_in_place(&mut datagram[offset..]);
            }
            return;
        }
        if let Some(sender) = crate::header_mask::peek_masked_disco_sender(datagram, 0) {
            let known_direct = lock(&self.addr_to_disco).contains_key(&from);
            if !known_direct && !self.try_take_udp_pre_aead_src_unmask_token(from.ip()) {
                return;
            }
            if let Some(dkey) = self.rx_header_mask_key(&sender) {
                let _ = dkey.unmask_disco_in_place(datagram);
            }
        }
    }

    /// Record (or clear) a peer's secondary known disco key (the inactive slot from
    /// `EndpointDisco`).
    ///
    /// While the peer's path under its active key `peer` is unconfirmed (`best_addr == None`),
    /// discovery probes and on-demand `ping_now` also probe `inactive` so a peer that restarted
    /// with a fresh control key while its prior TSMP key still held the active slot cannot
    /// deadlock when DERP is unreachable.
    pub fn set_peer_inactive_disco(&self, peer: DiscoPublicKey, inactive: Option<DiscoPublicKey>) {
        if !self.is_valid_peer_disco_key(&peer) {
            return;
        }
        let inactive = inactive.filter(|k| {
            *k != peer
                && self.is_valid_peer_disco_key(k)
                && !ts_keys::x25519_keys_share_cofactor(&k.to_bytes(), &peer.to_bytes())
        });
        let mut paths = lock(&self.paths);
        let _ = self.peer_paths_entry(&mut paths, peer);
        paths.set_inactive_for(peer, inactive);
        drop(paths);
        self.record_path_cofactor(peer);
        if let Some(inact) = inactive {
            self.record_path_cofactor(inact);
        }
    }

    /// Move a peer's path state onto its new disco key and invalidate the trusted direct path —
    /// Go magicsock `endpoint.changedActiveDiscoLocked` (`wgengine/magicsock/endpoint.go`), reached
    /// from every disco-key transition upstream funnels through it.
    ///
    /// Go keys its peer map by *node* key and hangs the two disco keys off the endpoint, so a
    /// rotation leaves the endpoint — and its path state — in place. Here the path map is keyed by
    /// the peer's active disco key, so the same rotation would otherwise strand the state under the
    /// old key for [`retain_peers`](Self::retain_peers) to delete, losing the candidate set (the
    /// learned, `CallMeMaybe`-derived addresses among them, which may be the only way to reach a
    /// NATed peer) and forcing re-discovery from whatever control happens to advertise. Moving it
    /// gives the rotation Go's shape: the endpoints stay, the trust and discovery state reset (see
    /// [`PeerPaths::invalidate_disco_path`]), and every candidate is re-probed.
    ///
    /// The `addr -> disco` attribution map moves with it, so inbound data on those addresses is
    /// still attributed to this peer under its new key.
    ///
    /// No-ops when the key did not really change, or when the peer had no path state under the old
    /// key. If path state already exists under `current` the old entry is dropped instead of moved:
    /// that only happens when the peer already reached us under its new key (an inbound ping or
    /// `CallMeMaybe` built the entry), which is fresher, new-key state that must not be overwritten
    /// by the pre-rotation one.
    ///
    /// Returns whether this peer needs a re-probe **now**: whether it is left holding no direct
    /// address it is allowed to send to, so its traffic rides DERP until a fresh pong lands. The
    /// caller uses that to ping the peer immediately
    /// ([`send_pings_to_peer_now`](Self::send_pings_to_peer_now)) instead of waiting out the
    /// periodic pinger, which is how this tree keeps the DERP detour across a rotation to the one
    /// round trip the port promises.
    ///
    /// That is `true` for the carried-over case (the trust window was just dropped), and also for a
    /// current-key entry that exists but has no confirmed [`PeerPaths::best_addr`] — the common
    /// shape, because the entry the peer built under its new key is usually candidates-only: an
    /// inbound ping is learned as a candidate by `add_peer_endpoints` and answered with a pong, but
    /// nothing there confirms a path *we* may send on, which takes our own ping and its pong. Such a
    /// peer is exactly the one the immediate probe exists for; leaving it out delayed it to the next
    /// periodic tick for no reason. The remaining cases return `false` and want no probe: an
    /// unchanged key, no old-key state to begin with, and a current-key entry that is already
    /// confirmed under the key the peer is using (there is nothing to re-confirm).
    pub fn changed_active_disco(
        &self,
        previous: &DiscoPublicKey,
        current: &DiscoPublicKey,
    ) -> bool {
        if previous == current || !self.is_valid_peer_disco_key(current) {
            return false;
        }

        let _owners = lock(&self.endpoint_owners);
        // Locked disjointly, never nested (as in `rebind`).
        let mut dropped_trusted = false;
        let notify_idle;
        let (moved, needs_probe, evicted_from_target) = {
            let now = Self::clock_now();
            let mut paths = lock(&self.paths);
            let res = match paths.remove_active(previous) {
                Some(mut state) if !paths.contains_key(current) => {
                    let was_trusted = state.best_addr(now).is_some();
                    let keep_confirmed = state.confirmed_by() == Some(*current) && was_trusted;
                    if !keep_confirmed {
                        state.invalidate_disco_path();
                        dropped_trusted = was_trusted;
                    }
                    state.set_inactive_disco(None);
                    paths.insert_active(*current, state);
                    (true, !keep_confirmed, Vec::new())
                }
                Some(mut prev_state) => {
                    let was_prev_trusted = prev_state.best_addr(now).is_some();
                    let prev_confirmed_by_current =
                        prev_state.confirmed_by() == Some(*current) && was_prev_trusted;
                    let cur_unconfirmed = paths
                        .get(current)
                        .is_some_and(|pp| pp.best_addr(now).is_none());
                    if prev_confirmed_by_current && cur_unconfirmed {
                        let evicted = if let Some(stub) = paths.remove_active(current) {
                            prev_state.merge_candidates_preserving_source(&stub, now)
                        } else {
                            Vec::new()
                        };
                        prev_state.set_inactive_disco(None);
                        paths.insert_active(*current, prev_state);
                        (true, false, evicted)
                    } else {
                        prev_state.invalidate_disco_path();
                        dropped_trusted = was_prev_trusted && cur_unconfirmed;
                        let evicted = if let Some(cur_pp) = paths.get_mut(current) {
                            cur_pp.merge_candidates_preserving_source(&prev_state, now)
                        } else {
                            Vec::new()
                        };
                        paths.sync_peer_candidates(*current);
                        if !paths.has_any_pending_udp_rx() {
                            self.has_pending_udp_rx.store(false, Ordering::Release);
                        }
                        tracing::debug!(
                            unconfirmed = cur_unconfirmed,
                            "disco key changed but path state already exists under the new key; \
                             merging candidates into the state the peer built under the key it is using"
                        );
                        (false, cur_unconfirmed, evicted)
                    }
                }
                None => (false, false, Vec::new()),
            };
            notify_idle = self.sync_fast_flags_locked(&paths, now);
            res
        };
        if notify_idle {
            self.fast_idle_notify.notify_one();
        }
        if dropped_trusted {
            self.path_confirmed_notify.notify_one();
        }
        self.record_path_cofactor(*current);
        self.migrate_disco_relay_state(previous, current);
        {
            let mut fp = lock(&self.fec_peers);
            if let Some(mut st) = fp.remove(previous) {
                let fresh_auth =
                    crate::fec::FecAuthKey::derive_directional(&self.our_disco, current);
                st.set_auth_keys(fresh_auth);
                fp.entry(*current).or_insert(st);
                self.sync_fec_counters_locked(&fp);
            }
        }
        let evicted_set: std::collections::HashSet<SocketAddr> =
            evicted_from_target.iter().copied().collect();
        if !moved {
            let mut to_reconcile: Vec<SocketAddr> = lock(&self.addr_to_disco)
                .iter()
                .filter_map(|(&addr, owner)| {
                    (owner == previous || (owner == current && evicted_set.contains(&addr)))
                        .then_some(addr)
                })
                .collect();
            for &a in &evicted_from_target {
                if !to_reconcile.contains(&a) {
                    to_reconcile.push(a);
                }
            }
            if !to_reconcile.is_empty() {
                let fallback_owners = self.find_fallback_owners(&to_reconcile, Some(previous));
                let cur_transferable: std::collections::HashSet<SocketAddr> = {
                    let paths = lock(&self.paths);
                    paths
                        .get(current)
                        .map(|pp| {
                            to_reconcile
                                .iter()
                                .copied()
                                .filter(|&a| {
                                    pp.has_verified_or_netmap_candidate(a)
                                        || pp.has_authenticated_disco_candidate(a)
                                })
                                .collect()
                        })
                        .unwrap_or_default()
                };
                let mut released = Vec::new();
                {
                    let mut a2d = lock(&self.addr_to_disco);
                    for addr in to_reconcile {
                        let owner = a2d.get(&addr).copied();
                        if owner == Some(*previous) {
                            if cur_transferable.contains(&addr) && !evicted_set.contains(&addr) {
                                a2d.insert(addr, *current);
                            } else if let Some(&fb) = fallback_owners.get(&addr) {
                                a2d.insert(addr, fb);
                            } else {
                                a2d.remove(&addr);
                                released.push(addr);
                            }
                        } else if owner == Some(*current) && evicted_set.contains(&addr) {
                            if let Some(&fb) = fallback_owners.get(&addr) {
                                a2d.insert(addr, fb);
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
            }
            return needs_probe;
        }

        let orphan_addrs: Vec<SocketAddr> = {
            // Snapshot the owning keys under `addr_to_disco` FIRST and release it before taking
            // `paths`: `endpoint_owners` → disjoint `paths`/`addr_to_disco` is the order
            // everywhere else, and holding `paths` while locking `addr_to_disco` invites a
            // deadlock against a thread that holds `addr_to_disco` and waits on `paths`
            // (`Dual 2B-5`).
            let owned: Vec<(SocketAddr, DiscoPublicKey)> = lock(&self.addr_to_disco)
                .iter()
                .filter_map(|(&addr, owner)| {
                    (*owner == *previous || *owner == *current).then_some((addr, *owner))
                })
                .collect();
            let paths = lock(&self.paths);
            let current_pp = paths.get(current);
            owned
                .into_iter()
                .filter_map(|(addr, _owner)| {
                    (evicted_set.contains(&addr)
                        || !current_pp.is_some_and(|pp| pp.has_candidate(addr)))
                    .then_some(addr)
                })
                .collect()
        };
        let orphan_fallbacks = if orphan_addrs.is_empty() {
            HashMap::new()
        } else {
            self.find_fallback_owners(&orphan_addrs, Some(current))
        };
        let orphan_set: std::collections::HashSet<SocketAddr> =
            orphan_addrs.iter().copied().collect();
        let mut released = Vec::new();
        {
            let mut a2d = lock(&self.addr_to_disco);
            let mut orphan_keys = Vec::new();
            for (&addr, peer) in a2d.iter_mut() {
                if (peer == previous || peer == current) && orphan_set.contains(&addr) {
                    orphan_keys.push(addr);
                } else if peer == previous {
                    *peer = *current;
                }
            }
            for addr in orphan_keys {
                if let Some(&fb) = orphan_fallbacks.get(&addr) {
                    a2d.insert(addr, fb);
                } else {
                    a2d.remove(&addr);
                    released.push(addr);
                }
            }
        }
        if !released.is_empty() {
            let mut connected = lock(&self.connected);
            for addr in released {
                connected.remove(addr);
            }
        }
        needs_probe
    }

    /// Record traffic with `peer` at `now` — data sent to it or received from it, over any path —
    /// so its paths are discovered and kept alive for the next
    /// [`SESSION_ACTIVE_TIMEOUT`](crate::SESSION_ACTIVE_TIMEOUT). Go magicsock
    /// `endpoint.noteTxActivityExtTriggerLocked`, which `endpoint.send` calls for every WireGuard
    /// packet.
    ///
    /// Returns `true` when the peer was idle until now. The caller should then start discovery at
    /// once with [`send_discovery_pings`](Self::send_discovery_pings) (and a `CallMeMaybe`), as
    /// Go's `endpoint.send` does, instead of leaving the first packets on DERP until the next
    /// pinger tick.
    pub fn note_peer_activity(&self, peer: &DiscoPublicKey, now: Instant) -> bool {
        if !self.is_valid_peer_disco_key(peer) {
            return false;
        }
        let mut paths = lock(&self.paths);
        let became_active = self.peer_paths_entry(&mut paths, *peer).note_active(now);
        drop(paths);
        self.record_path_cofactor(*peer);
        became_active
    }

    /// Whether `peer` has had traffic within
    /// [`SESSION_ACTIVE_TIMEOUT`](crate::SESSION_ACTIVE_TIMEOUT) of `now`. Proactive discovery —
    /// the periodic pings and `CallMeMaybe` — is only for active peers.
    pub fn is_peer_active(&self, peer: &DiscoPublicKey, now: Instant) -> bool {
        let paths = lock(&self.paths);
        paths.get(peer).is_some_and(|pp| pp.is_active(now))
    }

    pub fn set_netmap_endpoints(
        &self,
        peer: DiscoPublicKey,
        endpoints: impl IntoIterator<Item = SocketAddr>,
    ) -> bool {
        if !self.is_valid_peer_disco_key(&peer) {
            tracing::debug!(%peer, "ignoring set_netmap_endpoints for invalid or self-equivalent disco key");
            return false;
        }
        const MAX_NETMAP_CANDIDATES_PER_PEER: usize = 64;
        let mut eps: Vec<SocketAddr> = Vec::new();
        for raw in endpoints {
            let ep = canonical_socket_addr(raw);
            if !self.is_netmap_candidate(&ep) {
                tracing::debug!(
                    %ep,
                    "dropping disallowed or unsupported-family netmap endpoint"
                );
                continue;
            }
            if !eps.contains(&ep) {
                eps.push(ep);
                if eps.len() >= MAX_NETMAP_CANDIDATES_PER_PEER {
                    break;
                }
            }
        }

        if eps.is_empty() {
            let _owners = lock(&self.endpoint_owners);
            let now = Self::clock_now();
            let mut dropped_trusted = false;
            let mut notify_idle = false;
            let (removed, inserted_path) = {
                let mut paths = lock(&self.paths);
                let removed = if !paths.contains_key(&peer) {
                    Vec::new()
                } else {
                    let pp = self.peer_paths_entry(&mut paths, peer);
                    let was_trusted = pp.best_addr(now).is_some();
                    let had_before = pp.has_pending_udp_rx();
                    let rem = pp.reconcile_netmap_candidates(std::iter::empty());
                    dropped_trusted = was_trusted && pp.best_addr(now).is_none();
                    let has_after = pp.has_pending_udp_rx();
                    paths.note_pending_udp_rx_delta(had_before, has_after);
                    if had_before && !has_after && !paths.has_any_pending_udp_rx() {
                        self.has_pending_udp_rx.store(false, Ordering::Release);
                    }
                    notify_idle = self.sync_fast_flags_locked(&paths, now);
                    rem
                };
                paths.sync_peer_candidates(peer);
                let inserted = paths.contains_key(&peer);
                (removed, inserted)
            };
            if notify_idle {
                self.fast_idle_notify.notify_one();
            }
            if dropped_trusted {
                self.path_confirmed_notify.notify_one();
            }
            if inserted_path {
                self.record_path_cofactor(peer);
            }
            let fallback_owners = self.find_fallback_owners(&removed, Some(&peer));
            let mut released = Vec::new();
            {
                let mut a2d = lock(&self.addr_to_disco);
                for addr in removed {
                    if a2d.get(&addr) == Some(&peer) {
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
            return false;
        }

        let _owners = lock(&self.endpoint_owners);
        let notify_idle;
        let (removed, inserted_path, verified_other_claims, dropped_trusted) = {
            let now = Self::clock_now();
            let mut paths = lock(&self.paths);
            let pp = self.peer_paths_entry(&mut paths, peer);
            let was_trusted = pp.best_addr(now).is_some();
            let had_before = pp.has_pending_udp_rx();
            let rem = pp.reconcile_netmap_candidates(eps.iter().copied());
            let dropped = was_trusted && pp.best_addr(now).is_none();
            let has_after = pp.has_pending_udp_rx();
            paths.note_pending_udp_rx_delta(had_before, has_after);
            if had_before && !has_after && !paths.has_any_pending_udp_rx() {
                self.has_pending_udp_rx.store(false, Ordering::Release);
            }
            notify_idle = self.sync_fast_flags_locked(&paths, now);
            paths.sync_peer_candidates(peer);
            // Only block an unclaimed `set_netmap_endpoints` claim if another peer has a
            // Pong-verified `best_addr` or return-verified entry (never an unverified
            // pre-squatted `Netmap` candidate, `RT2 #1`).
            let verified_claims: std::collections::HashSet<SocketAddr> = eps
                .iter()
                .copied()
                .filter(|ep| {
                    paths.candidate_owners_for(ep).is_some_and(|owners| {
                        owners.iter().any(|&other| {
                            other != peer
                                && paths.get(&other).is_some_and(|pp| {
                                    pp.has_verified_best_addr(*ep, now)
                                        || pp.has_return_verified_candidate(*ep)
                                })
                        })
                    })
                })
                .collect();
            let inserted = paths.contains_key(&peer);
            (rem, inserted, verified_claims, dropped)
        };
        if notify_idle {
            self.fast_idle_notify.notify_one();
        }
        if dropped_trusted {
            self.path_confirmed_notify.notify_one();
        }
        let a2d_other_owners: Vec<(SocketAddr, DiscoPublicKey)> = {
            let a2d = lock(&self.addr_to_disco);
            eps.iter()
                .filter_map(|&ep| a2d.get(&ep).filter(|&&o| o != peer).map(|&o| (ep, o)))
                .collect()
        };
        let (mut live_other_claims, other_holders) = if a2d_other_owners.is_empty() {
            (
                std::collections::HashSet::new(),
                std::collections::HashSet::new(),
            )
        } else {
            let now = Instant::now();
            let paths = lock(&self.paths);
            let mut other_claims = std::collections::HashSet::new();
            let mut holders = std::collections::HashSet::new();
            for (ep, other) in a2d_other_owners {
                if let Some(pp) = paths.get(&other) {
                    if pp.has_verified_best_addr(ep, now) || pp.has_return_verified_candidate(ep) {
                        other_claims.insert(ep);
                    }
                    if pp.has_candidate(ep) {
                        holders.insert((ep, other));
                    }
                }
            }
            (other_claims, holders)
        };
        live_other_claims.extend(verified_other_claims);
        let historical_other_claims: std::collections::HashSet<SocketAddr> = {
            let paths = lock(&self.paths);
            let now = Instant::now();
            eps.iter()
                .copied()
                .filter(|&ep| {
                    paths.candidate_owners_for(&ep).is_some_and(|owners| {
                        let mut has_historical_proof = false;
                        let mut has_active_verified_best = false;
                        for &other in owners {
                            if other == peer {
                                continue;
                            }
                            if let Some(pp) = paths.get(&other) {
                                if pp.has_verified_best_addr(ep, now) {
                                    has_active_verified_best = true;
                                }
                                if pp.has_return_verified_candidate(ep) {
                                    has_historical_proof = true;
                                }
                            }
                        }
                        has_historical_proof && !has_active_verified_best
                    })
                })
                .collect()
        };
        if inserted_path {
            self.record_path_cofactor(peer);
        }
        let fallback_owners = self.find_fallback_owners(&removed, Some(&peer));

        let mut contested_unverified = false;
        let mut released = Vec::new();
        {
            let mut a2d = lock(&self.addr_to_disco);
            for ep in &eps {
                match a2d.get(ep) {
                    Some(existing) if *existing != peer && live_other_claims.contains(ep) => {
                        if historical_other_claims.contains(ep) {
                            contested_unverified = true;
                        }
                        tracing::debug!(
                            %ep,
                            %peer,
                            existing = %existing,
                            "refusing unconfirmed netmap endpoint hijack of address owned by another live peer"
                        );
                    }
                    Some(existing)
                        if *existing != peer && other_holders.contains(&(*ep, *existing)) =>
                    {
                        contested_unverified = true;
                        tracing::debug!(
                            %ep,
                            %peer,
                            existing = %existing,
                            "refusing unconfirmed netmap endpoint overwrite of live peer attribution"
                        );
                    }
                    None if live_other_claims.contains(ep) => {
                        if historical_other_claims.contains(ep) {
                            contested_unverified = true;
                        }
                        tracing::debug!(
                            %ep,
                            %peer,
                            "refusing unconfirmed netmap endpoint claim on address owned by another live peer"
                        );
                    }
                    _ => {
                        a2d.insert(*ep, peer);
                    }
                }
            }
            for addr in removed {
                if a2d.get(&addr) == Some(&peer) {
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
        contested_unverified
    }
}
