//! Cached `SalsaBox` management, pre-AEAD/post-AEAD rate limiters, replay filters, and inbound
//! Disco frame opening helpers for [`MagicSock`].

use super::replay::TimedReplaySet;
use super::*;

type DiscoBoxLookup = (Arc<ts_disco_protocol::SalsaBox>, Option<(u64, [u8; 32])>);

pub(super) const SOFT_SENDER_BURST_MT: u64 = 64_000;

impl MagicSock {
    pub(super) fn record_path_cofactor(&self, key: DiscoPublicKey) {
        if lock(&self.key_cofactors).contains_key(&key) {
            return;
        }
        if let Some(cid) = ts_keys::x25519_cofactor_id(&key.to_bytes())
            .filter(|cid| self.is_distinct_from_our_cofactor(cid))
        {
            let mut kc = lock(&self.key_cofactors);
            if kc.len() >= Self::MAX_KEY_COFACTORS
                && !kc.contains_key(&key)
                && let Some(ev) = kc.keys().next().copied()
            {
                kc.remove(&ev);
            }
            kc.insert(key, cid);
        }
    }

    pub(super) fn disco_replay_key(&self, sender: &DiscoPublicKey) -> [u8; 32] {
        if let Some(&(_, _, cid)) = lock(&self.disco_boxes).get(sender) {
            return cid;
        }
        if let Some(&cid) = lock(&self.key_cofactors).get(sender) {
            return cid;
        }
        if let Some(cid) = ts_keys::x25519_cofactor_id(&sender.to_bytes()) {
            if self.is_distinct_from_our_cofactor(&cid) {
                let mut kc = lock(&self.key_cofactors);
                if kc.len() < Self::MAX_KEY_COFACTORS {
                    kc.insert(*sender, cid);
                }
            }
            return cid;
        }
        sender.to_bytes()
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
        from_ip: Option<IpAddr>,
    ) -> Option<Arc<ts_disco_protocol::SalsaBox>> {
        let (bx, insert_info) =
            self.lookup_or_compute_disco_box(peer, rate_limit_uncached_udp, from_ip, None)?;
        if let Some((stamp, cid)) = insert_info {
            return Some(self.insert_disco_box_lru(peer, bx, stamp, cid));
        }
        Some(bx)
    }

    pub(super) fn open_inbound_udp_disco_box(
        &self,
        claimed_sender: DiscoPublicKey,
        from_ip: IpAddr,
        tier: crate::relay::PreAeadAddrTier,
        frame: &mut [u8],
    ) -> Result<Inbound, crate::error::DiscoError> {
        let (bx, insert_info) = self
            .lookup_or_compute_disco_box(claimed_sender, true, Some(from_ip), Some(tier))
            .ok_or(crate::error::DiscoError::Malformed)?;
        let msg = disco::open_with_box(&bx, frame)?;
        if let Some((stamp, cid)) = insert_info {
            lock(&self.pre_aead_disco_boxes).remove(&claimed_sender);
            drop(self.insert_disco_box_lru(claimed_sender, bx, stamp, cid));
        }
        Ok(msg)
    }

    fn lookup_or_compute_disco_box(
        &self,
        peer: DiscoPublicKey,
        rate_limit_uncached_udp: bool,
        from_ip: Option<IpAddr>,
        tier: Option<crate::relay::PreAeadAddrTier>,
    ) -> Option<DiscoBoxLookup> {
        use crate::relay::PreAeadAddrTier;
        const UDP_UNCACHED_DH_GLOBAL_BURST_MT: u64 = 256_000;
        const UDP_UNCACHED_DH_GLOBAL_REFILL_PER_SEC: u64 = 128;
        const UDP_UNCACHED_DH_SRC_BURST_MT: u64 = 16_000;
        const UDP_UNCACHED_DH_SRC_REFILL_PER_SEC: u64 = 8;
        const MAX_PRE_AEAD_DISCO_BOXES: usize = 1024;
        if !self.is_plausible_peer_disco_wire(&peer) {
            return None;
        }
        if lock(&self.invalid_disco_keys).contains(&peer) {
            return None;
        }
        let stamp = self.disco_box_clock.fetch_add(1, Ordering::Relaxed);
        {
            let mut boxes = lock(&self.disco_boxes);
            if let Some((bx, ts, _)) = boxes.get_mut(&peer) {
                *ts = stamp;
                return Some((Arc::clone(bx), None));
            }
        }
        if rate_limit_uncached_udp {
            let mut scratch = lock(&self.pre_aead_disco_boxes);
            if let Some((bx, ts, cid)) = scratch.get_mut(&peer) {
                *ts = stamp;
                return Some((Arc::clone(bx), Some((stamp, *cid))));
            }
        }
        let src_slot = from_ip.map(|ip| self.disco_src_slot(ip));
        if rate_limit_uncached_udp {
            let now = Instant::now();
            if let Some(slot) = src_slot {
                let mut src_dh = lock(&self.udp_uncached_dh_src_buckets);
                if !Self::refill_and_take_mt(
                    &mut src_dh[slot],
                    now,
                    UDP_UNCACHED_DH_SRC_BURST_MT,
                    UDP_UNCACHED_DH_SRC_REFILL_PER_SEC,
                ) {
                    return None;
                }
            }
            let reserve = match tier {
                Some(PreAeadAddrTier::ConfirmedAddr) => 0,
                Some(PreAeadAddrTier::CandidateKnown) => 32_000,
                _ => 64_000,
            };
            let mut dh = lock(&self.udp_uncached_dh_bucket);
            if !Self::refill_and_take_mt_with_reserve(
                &mut dh,
                now,
                UDP_UNCACHED_DH_GLOBAL_BURST_MT,
                UDP_UNCACHED_DH_GLOBAL_REFILL_PER_SEC,
                reserve,
            ) {
                drop(dh);
                if let Some(slot) = src_slot {
                    let mut src_dh = lock(&self.udp_uncached_dh_src_buckets);
                    src_dh[slot].0 = src_dh[slot]
                        .0
                        .saturating_add(1_000)
                        .min(UDP_UNCACHED_DH_SRC_BURST_MT);
                }
                return None;
            }
        }
        let Some(cid) = self.validate_peer_disco_key_cofactor(&peer) else {
            if rate_limit_uncached_udp {
                let mut dh = lock(&self.udp_uncached_dh_bucket);
                dh.0 =
                    dh.0.saturating_add(1_000)
                        .min(UDP_UNCACHED_DH_GLOBAL_BURST_MT);
                drop(dh);
                if let Some(slot) = src_slot {
                    let mut src_dh = lock(&self.udp_uncached_dh_src_buckets);
                    src_dh[slot].0 = src_dh[slot]
                        .0
                        .saturating_add(1_000)
                        .min(UDP_UNCACHED_DH_SRC_BURST_MT);
                }
            }
            return None;
        };
        let computed = Arc::new(disco::precompute_box(&self.our_disco, &peer));
        if rate_limit_uncached_udp {
            let mut scratch = lock(&self.pre_aead_disco_boxes);
            if scratch.len() >= MAX_PRE_AEAD_DISCO_BOXES
                && !scratch.contains_key(&peer)
                && let Some(evict) = scratch
                    .iter()
                    .min_by_key(|(_, (_, ts, _))| *ts)
                    .map(|(&k, _)| k)
            {
                scratch.remove(&evict);
            }
            scratch.insert(peer, (Arc::clone(&computed), stamp, cid));
        }
        Some((computed, Some((stamp, cid))))
    }

    fn insert_disco_box_lru(
        &self,
        peer: DiscoPublicKey,
        computed: Arc<ts_disco_protocol::SalsaBox>,
        stamp: u64,
        cid: [u8; 32],
    ) -> Arc<ts_disco_protocol::SalsaBox> {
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
                        .min_by_key(|(_, (_, ts, _))| *ts)
                        .map(|(&k, _)| k)
                })
                .or_else(|| {
                    boxes
                        .iter()
                        .filter(|(k, _)| **k != peer)
                        .min_by_key(|(_, (_, ts, _))| *ts)
                        .map(|(&k, _)| k)
                });
            if let Some(ev) = evict {
                boxes.remove(&ev);
            }
        }
        Arc::clone(&boxes.entry(peer).or_insert((computed, stamp, cid)).0)
    }

    fn has_pending_relay_server(&self, server: &DiscoPublicKey) -> bool {
        lock(&self.relay_alloc)
            .pending_by_gen
            .values()
            .any(|p| p.relay_server_disco == *server)
    }

    pub(super) fn try_take_udp_pre_verifier_token(
        &self,
        from_ip: IpAddr,
        tier: crate::relay::PreAeadAddrTier,
    ) -> bool {
        self.try_take_udp_pre_verifier_token_for_len(
            from_ip,
            tier,
            Self::MAX_RELAY_DISCO_FRAME_LEN,
        )
    }

    pub(super) fn try_take_udp_pre_verifier_token_for_len(
        &self,
        from_ip: IpAddr,
        tier: crate::relay::PreAeadAddrTier,
        frame_len: usize,
    ) -> bool {
        const GLOBAL_BURST_MT: u64 = 1_024_000;
        const GLOBAL_REFILL_PER_SEC: u64 = 512;
        let chunks = frame_len.max(1).div_ceil(Self::MAX_RELAY_DISCO_FRAME_LEN) as u64;
        let cost_mt = chunks.saturating_mul(1_000);
        let now = Instant::now();
        let slot = self.disco_src_slot(from_ip);
        let mut buckets = lock(&self.udp_pre_verifier_src_buckets);
        let src = &mut buckets[slot];
        Self::refill_mt(src, now, 128_000, 64);
        if src.0 < cost_mt {
            return false;
        }
        if tier == crate::relay::PreAeadAddrTier::Unknown {
            let mut global = lock(&self.udp_pre_verifier_global_bucket);
            Self::refill_mt(&mut global, now, GLOBAL_BURST_MT, GLOBAL_REFILL_PER_SEC);
            if global.0 < cost_mt {
                return false;
            }
            src.0 -= cost_mt;
            global.0 -= cost_mt;
        } else {
            src.0 -= cost_mt;
        }
        true
    }

    pub(super) fn clear_udp_state_for_only_tcp_443(&self) {
        let had_fast_before = self.only_tcp_443() && self.has_fast_work();
        {
            let mut paths = lock(&self.paths);
            if self.only_tcp_443() {
                paths.disarm_all_transient_probe_state();
                self.has_unanswered_direct_tx
                    .store(false, Ordering::Release);
                self.has_probe_maintenance.store(false, Ordering::Release);
            }
        }
        lock(&self.reflexive).clear();
        *lock(&self.portmapped) = None;
        lock(&self.relay_alloc).clear();
        *lock(&self.cached_dynamic_relay_ips) = None;
        lock(&self.stun_in_flight).clear();
        {
            let mut relay = lock(&self.relay_paths);
            relay.clear();
            self.has_unanswered_relay_tx.store(false, Ordering::Release);
            self.clear_relay_rx_cache();
        }
        if had_fast_before && !self.has_fast_work() {
            self.fast_idle_notify.notify_one();
        }
        self.leg_memory_epoch.fetch_add(1, Ordering::AcqRel);
        {
            let mut legs = lock(&self.udp_legs);
            legs.active.clear();
            legs.remembered.clear();
        }
        lock(&self.connected).clear();
        lock(&self.ping_waiters).clear();
    }

    pub(super) fn has_seen_ping(&self, sender: DiscoPublicKey, tx_id: disco::TxId) -> bool {
        let now = Instant::now();
        let cid = self.disco_replay_key(&sender);
        lock(&self.recent_ping_txids)
            .get_mut(&cid)
            .is_some_and(|set| set.contains(&tx_id, now))
    }

    /// Record `(sender, tx_id)` in a two-generation 60s window; returns `true` if already seen
    /// or saturated within the active window (`[H-06]`).
    pub(super) fn is_replayed_ping(&self, sender: DiscoPublicKey, tx_id: disco::TxId) -> bool {
        const MAX_RECENT_PING_PEERS: usize = 1024;
        let now = Instant::now();
        let cid = self.disco_replay_key(&sender);
        let mut recent = lock(&self.recent_ping_txids);
        if !recent.contains_key(&cid)
            && recent.len() >= MAX_RECENT_PING_PEERS
            && let Some(oldest) = recent
                .iter()
                .min_by_key(|(_, set)| set.last_seen)
                .map(|(&k, _)| k)
        {
            recent.remove(&oldest);
        }
        recent
            .entry(cid)
            .or_insert_with(|| TimedReplaySet::new(now))
            .insert(tx_id, now)
    }

    /// Read-only check against the sender's two-generation 60s Disco box-nonce filter (`[H-06]`).
    pub(super) fn has_seen_disco_nonce(&self, sender: DiscoPublicKey, nonce: [u8; 24]) -> bool {
        let now = Instant::now();
        let cid = self.disco_replay_key(&sender);
        lock(&self.recent_disco_nonces)
            .get_mut(&cid)
            .is_some_and(|set| set.contains(&nonce, now))
    }

    /// Read-only check against the sender's DERP Disco box-nonce filter (`[M-03]`).
    pub(super) fn has_seen_derp_disco_nonce(
        &self,
        sender: DiscoPublicKey,
        nonce: [u8; 24],
    ) -> bool {
        let now = Instant::now();
        let cid = self.disco_replay_key(&sender);
        lock(&self.recent_derp_disco_nonces)
            .get_mut(&cid)
            .is_some_and(|set| set.contains(&nonce, now))
    }

    /// Commit `nonce` into the sender's isolated DERP Disco box-nonce filter (`[M-03]`).
    pub(super) fn record_derp_disco_nonce(&self, sender: DiscoPublicKey, nonce: [u8; 24]) -> bool {
        let now = Instant::now();
        let cid = self.disco_replay_key(&sender);
        let mut recent = lock(&self.recent_derp_disco_nonces);
        if !recent.contains_key(&cid)
            && recent.len() >= Self::MAX_DISCO_AUX_ENTRIES
            && let Some(oldest) = recent
                .iter()
                .min_by_key(|(_, set)| set.last_seen)
                .map(|(&k, _)| k)
        {
            recent.remove(&oldest);
        }
        recent
            .entry(cid)
            .or_insert_with(|| TimedReplaySet::new(now))
            .insert(nonce, now)
    }

    /// Commit `nonce` into the sender's two-generation 60s Disco box-nonce filter strictly after
    /// per-arm source/VNI/state validation passes; returns `true` on replay/saturation (`[H-06]`).
    pub(super) fn record_disco_nonce(&self, sender: DiscoPublicKey, nonce: [u8; 24]) -> bool {
        let cid = self.disco_replay_key(&sender);
        self.record_disco_nonce_by_cid(cid, nonce)
    }

    pub(super) fn record_disco_nonce_by_cid(&self, cid: [u8; 32], nonce: [u8; 24]) -> bool {
        let now = Instant::now();
        let mut recent = lock(&self.recent_disco_nonces);
        if !recent.contains_key(&cid)
            && recent.len() >= Self::MAX_DISCO_AUX_ENTRIES
            && let Some(oldest) = recent
                .iter()
                .min_by_key(|(_, set)| set.last_seen)
                .map(|(&k, _)| k)
        {
            recent.remove(&oldest);
        }
        recent
            .entry(cid)
            .or_insert_with(|| TimedReplaySet::new(now))
            .insert(nonce, now)
    }

    fn disco_key_slot(&self, key: &DiscoPublicKey) -> usize {
        use std::hash::{BuildHasher as _, Hasher as _};
        let mut hasher = self.disco_src_hasher.build_hasher();
        hasher.write(&key.to_bytes());
        (hasher.finish() as usize) & 1023
    }

    fn has_mt_at(
        entry: &(u64, Instant),
        now: Instant,
        burst_mt: u64,
        refill_per_sec: u64,
        min_mt: u64,
    ) -> bool {
        let (mt, last) = *entry;
        let mut eff = mt.min(burst_mt);
        let elapsed_ms = now.saturating_duration_since(last).as_millis().min(60_000) as u64;
        if elapsed_ms > 0 {
            eff = eff
                .saturating_add(elapsed_ms.saturating_mul(refill_per_sec))
                .min(burst_mt);
        }
        eff >= min_mt
    }

    /// Per-source pre-AEAD rate-limit check used before attempting speculative Disco header
    /// unmasking (and SHA-256 derivation) for datagrams arriving from unknown source addresses.
    pub(super) fn try_take_udp_pre_aead_src_unmask_token(&self, from_ip: IpAddr) -> bool {
        const SRC_BURST_MT: u64 = 256_000;
        const SRC_REFILL_PER_SEC: u64 = 128;
        let slot = self.disco_src_slot(from_ip);
        let mut src_buckets = lock(&self.udp_pre_aead_src_buckets);
        Self::refill_and_take_mt(
            &mut src_buckets[slot],
            Instant::now(),
            SRC_BURST_MT,
            SRC_REFILL_PER_SEC,
        )
    }

    /// Charge the UDP/Geneve disco buckets for an **authenticated** sender/source (called strictly
    /// after AEAD + nonce-replay verification). The legacy `pre_aead` name is retained for the
    /// bucket families' existing tests.
    pub(super) fn try_take_udp_pre_aead_disco_token(
        &self,
        from_ip: IpAddr,
        claimed_sender: DiscoPublicKey,
        tier: crate::relay::PreAeadAddrTier,
    ) -> bool {
        self.try_take_udp_pre_aead_disco_token_at(from_ip, claimed_sender, tier, Instant::now())
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn try_take_udp_pre_aead_disco_token_at(
        &self,
        from_ip: IpAddr,
        claimed_sender: DiscoPublicKey,
        tier: crate::relay::PreAeadAddrTier,
        now: Instant,
    ) -> bool {
        use crate::relay::PreAeadAddrTier;
        const SRC_BURST_MT: u64 = 256_000;
        const SRC_REFILL_PER_SEC: u64 = 128;
        const SOFT_AGG_BURST_MT: u64 = 8_192_000;
        const SOFT_AGG_REFILL_PER_SEC: u64 = 8_192;
        const SOFT_SENDER_REFILL_PER_SEC: u64 = 32;
        const KNOWN_BURST_MT: u64 = 1_024_000;
        const KNOWN_REFILL_PER_SEC: u64 = 512;
        const PRE_AEAD_BURST_MT: u64 = 65_536_000;
        const PRE_AEAD_REFILL_PER_SEC: u64 = 32_768;
        const CANDIDATE_KNOWN_RESERVE_MT: u64 = 2_048_000;
        const KNOWN_GLOBAL_RESERVE_MT: u64 = 4_096_000;
        const UNCONTESTED_GLOBAL_RESERVE_MT: u64 = 12_288_000;
        let slot = self.disco_src_slot(from_ip);
        let sender_slot = self.disco_key_slot(&claimed_sender);
        match tier {
            PreAeadAddrTier::ConfirmedAddr => {
                let mut confirmed_buckets = lock(&self.udp_pre_aead_confirmed_buckets);
                if !Self::refill_and_take_mt(
                    &mut confirmed_buckets[slot],
                    now,
                    KNOWN_BURST_MT,
                    KNOWN_REFILL_PER_SEC,
                ) {
                    return false;
                }
                drop(confirmed_buckets);
                let mut bucket = lock(&self.udp_pre_aead_disco_bucket);
                Self::refill_and_take_mt(
                    &mut bucket,
                    now,
                    PRE_AEAD_BURST_MT,
                    PRE_AEAD_REFILL_PER_SEC,
                )
            }
            PreAeadAddrTier::CandidateKnown => {
                let mut known_buckets = lock(&self.udp_pre_aead_known_buckets);
                if !Self::refill_and_take_mt(
                    &mut known_buckets[slot],
                    now,
                    KNOWN_BURST_MT,
                    KNOWN_REFILL_PER_SEC,
                ) {
                    return false;
                }
                drop(known_buckets);
                let mut bucket = lock(&self.udp_pre_aead_disco_bucket);
                Self::refill_and_take_mt_with_reserve(
                    &mut bucket,
                    now,
                    PRE_AEAD_BURST_MT,
                    PRE_AEAD_REFILL_PER_SEC,
                    CANDIDATE_KNOWN_RESERVE_MT,
                )
            }
            PreAeadAddrTier::Unknown => {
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
                // Try uncontested global reserve first so idle/normal unadvertised traffic never
                // drains the contested soft-reserve buckets (`Dual 2B #2`, `RT2 #3`).
                let uncontested_ok = {
                    let mut bucket = lock(&self.udp_pre_aead_disco_bucket);
                    Self::refill_and_take_mt_with_reserve(
                        &mut bucket,
                        now,
                        PRE_AEAD_BURST_MT,
                        PRE_AEAD_REFILL_PER_SEC,
                        UNCONTESTED_GLOBAL_RESERVE_MT,
                    )
                };
                if uncontested_ok {
                    let mut soft = lock(&self.udp_pre_aead_soft_sender_buckets);
                    let _ = Self::refill_and_take_mt(
                        &mut soft[sender_slot],
                        now,
                        SOFT_SENDER_BURST_MT,
                        SOFT_SENDER_REFILL_PER_SEC,
                    );
                    return true;
                }
                let soft_agg_ready = {
                    let soft_agg = lock(&self.udp_pre_aead_soft_agg_bucket);
                    Self::has_mt_at(
                        &soft_agg,
                        now,
                        SOFT_AGG_BURST_MT,
                        SOFT_AGG_REFILL_PER_SEC,
                        1_000,
                    )
                };
                if !soft_agg_ready {
                    return false;
                }
                let soft_sender_ready = {
                    let soft = lock(&self.udp_pre_aead_soft_sender_buckets);
                    Self::has_mt_at(
                        &soft[sender_slot],
                        now,
                        SOFT_SENDER_BURST_MT,
                        SOFT_SENDER_REFILL_PER_SEC,
                        1_000,
                    )
                };
                if !soft_sender_ready {
                    return false;
                }
                let admitted = {
                    let mut bucket = lock(&self.udp_pre_aead_disco_bucket);
                    Self::refill_and_take_mt_with_reserve(
                        &mut bucket,
                        now,
                        PRE_AEAD_BURST_MT,
                        PRE_AEAD_REFILL_PER_SEC,
                        KNOWN_GLOBAL_RESERVE_MT,
                    )
                };
                if !admitted {
                    return false;
                }
                let mut soft_agg = lock(&self.udp_pre_aead_soft_agg_bucket);
                let _ = Self::refill_and_take_mt(
                    &mut soft_agg,
                    now,
                    SOFT_AGG_BURST_MT,
                    SOFT_AGG_REFILL_PER_SEC,
                );
                drop(soft_agg);
                let mut soft = lock(&self.udp_pre_aead_soft_sender_buckets);
                let _ = Self::refill_and_take_mt(
                    &mut soft[sender_slot],
                    now,
                    SOFT_SENDER_BURST_MT,
                    SOFT_SENDER_REFILL_PER_SEC,
                );
                true
            }
        }
    }

    fn refill_mt(entry: &mut (u64, Instant), now: Instant, burst_mt: u64, refill_per_sec: u64) {
        let (ref mut mt, ref mut last) = *entry;
        *mt = (*mt).min(burst_mt);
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
    }

    fn refill_and_take_mt_with_reserve(
        entry: &mut (u64, Instant),
        now: Instant,
        burst_mt: u64,
        refill_per_sec: u64,
        reserve_mt: u64,
    ) -> bool {
        Self::refill_mt(entry, now, burst_mt, refill_per_sec);
        if entry.0 < reserve_mt.saturating_add(1_000) {
            return false;
        }
        entry.0 -= 1_000;
        true
    }

    pub(super) fn refill_and_take_mt(
        entry: &mut (u64, Instant),
        now: Instant,
        burst_mt: u64,
        refill_per_sec: u64,
    ) -> bool {
        Self::refill_and_take_mt_with_reserve(entry, now, burst_mt, refill_per_sec, 0)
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
        // Key the per-sender bucket by the full public key, not its cofactor class: eight
        // torsion-equivalent keys share one cofactor id, so a noisy member could otherwise drain
        // the bucket of an unrelated peer with probability 1/8 (`RT2-1`). Replay sets remain
        // cofactor-keyed on purpose (cross-key replay dedup).
        let sender_key = sender.to_bytes();
        {
            let mut senders = lock(&self.udp_disco_sender_buckets);
            if senders.len() >= Self::MAX_DISCO_AUX_ENTRIES
                && !senders.contains_key(&sender_key)
                && let Some(evict) = senders
                    .iter()
                    .min_by_key(|(_, (_, ts))| *ts)
                    .map(|(&k, _)| k)
            {
                senders.remove(&evict);
            }
            let entry = senders.entry(sender_key).or_insert((SENDER_BURST_MT, now));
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
        self.open_udp_disco_prechecked_with_nonce(datagram, SocketAddr::new(from_ip, 0))
            .map(|(msg, _)| msg)
    }

    pub(super) fn open_udp_disco_prechecked_with_nonce(
        &self,
        datagram: &mut [u8],
        from: SocketAddr,
    ) -> Option<(Inbound, [u8; 24])> {
        use crate::relay::PreAeadAddrTier;
        let frame_len = datagram.len();
        if !(62..=Self::MAX_DIRECT_UDP_DISCO_FRAME_LEN).contains(&frame_len) {
            return None;
        }
        let claimed_sender = disco::peek_sender_pub(datagram)?;
        if !self.is_plausible_peer_disco_wire(&claimed_sender) {
            return None;
        }
        let from_ip = from.ip().to_canonical();
        let from_canon = SocketAddr::new(from_ip, from.port());
        let now = Instant::now();
        let mut rx_nonce = [0u8; 24];
        rx_nonce.copy_from_slice(&datagram[38..62]);
        let (known_in_paths, tier) = {
            let paths = lock(&self.paths);
            let active = paths.get(&claimed_sender);
            let inactive_owner = paths.inactive_owner(&claimed_sender);
            let known_in_paths = active.is_some() || inactive_owner.is_some();
            let tier = if active.is_some_and(|pp| pp.has_verified_best_addr(from_canon, now))
                || inactive_owner.is_some_and(|pp| pp.has_verified_best_addr(from_canon, now))
            {
                PreAeadAddrTier::ConfirmedAddr
            } else if active.is_some_and(|pp| pp.has_verified_or_netmap_ip(from_ip))
                || inactive_owner.is_some_and(|pp| pp.has_verified_or_netmap_ip(from_ip))
            {
                PreAeadAddrTier::CandidateKnown
            } else {
                PreAeadAddrTier::Unknown
            };
            (known_in_paths, tier)
        };
        let allowed_pre_dh = known_in_paths || self.disco_key_is_known_member(&claimed_sender);
        if !allowed_pre_dh {
            crate::metrics::metrics().disco_ping_recv_rejected.inc();
            return None;
        }
        // Charge the per-source pre-verifier bucket only after the membership pre-DH gate, so
        // off-tailnet traffic cannot drain the shared global bucket (2A-1). Unknown addresses also
        // charge the global bucket; known/confirmed paths only charge their own source bucket.
        if !self.try_take_udp_pre_verifier_token_for_len(from_ip, tier, frame_len) {
            return None;
        }
        // Always defer `disco_boxes` promotion and bucket charges until strictly AFTER AEAD
        // verifies (`post-44e71b3`); charging the shared pre-AEAD tiers before authentication let
        // forged frames drain a victim's/global bucket. Charge the authenticated sender/source
        // after the nonce replay check so replays do not spend tokens either.
        let msg = match self.open_inbound_udp_disco_box(claimed_sender, from_ip, tier, datagram) {
            Ok(msg) => msg,
            Err(e) => {
                tracing::trace!(error = %e, "ignoring undecodable disco datagram");
                return None;
            }
        };
        // Only direct UDP `Ping` frames legitimately carry trailing MTU probe padding (> 512 B).
        if frame_len > Self::MAX_RELAY_DISCO_FRAME_LEN && !matches!(msg, Inbound::Ping { .. }) {
            return None;
        }
        if self.has_seen_disco_nonce(claimed_sender, rx_nonce) {
            return None;
        }
        if !self.try_take_udp_pre_aead_disco_token(from_ip, claimed_sender, tier) {
            return None;
        }
        Some((msg, rx_nonce))
    }

    fn try_take_derp_pre_aead_token(&self, derp_src: &NodePublicKey) -> bool {
        const DERP_PRE_AEAD_BURST_MT: u64 = 128_000;
        const DERP_PRE_AEAD_REFILL_PER_SEC: u64 = 64;
        let now = Instant::now();
        let mut buckets = lock(&self.derp_pre_aead_src_buckets);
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
            .or_insert((DERP_PRE_AEAD_BURST_MT, now));
        Self::refill_and_take_mt(
            entry,
            now,
            DERP_PRE_AEAD_BURST_MT,
            DERP_PRE_AEAD_REFILL_PER_SEC,
        )
    }

    fn try_take_derp_uncached_dh_token(&self, derp_src: &NodePublicKey) -> bool {
        const DERP_UNCACHED_DH_BURST_MT: u64 = 32_000;
        const DERP_UNCACHED_DH_REFILL_PER_SEC: u64 = 8;
        let now = Instant::now();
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
    }

    /// Open a DERP-relayed disco frame, reusing a cached `SalsaBox` if one already exists for
    /// `claimed_sender` without invoking `binding_verifier` ahead of capability checks (`[M-10]`),
    /// rate-limiting uncached X25519 DH misses per DERP source node BEFORE cofactor validation
    /// (`Dual 2A #1`, `Dual 2B #1`, `Red-Team 2 #1`), and checking the two-generation nonce filter
    /// read-only (`[H-06]`).
    pub(super) fn open_derp_disco_cached(
        &self,
        frame: &mut [u8],
        derp_src: &NodePublicKey,
    ) -> Result<(Inbound, [u8; 24]), crate::error::DiscoError> {
        if frame.len() > Self::MAX_DISCO_FRAME_LEN || frame.len() < 62 {
            return Err(crate::error::DiscoError::Malformed);
        }
        let Some(claimed_sender) = disco::peek_sender_pub(frame) else {
            return Err(crate::error::DiscoError::Malformed);
        };
        if !self.is_plausible_peer_disco_wire(&claimed_sender) {
            return Err(crate::error::DiscoError::Malformed);
        }
        let mut rx_nonce = [0u8; 24];
        rx_nonce.copy_from_slice(&frame[38..62]);
        // Replay check before any box work, uniform for every DERP-handled disco frame type:
        // a nonce we have already committed must never be re-opened, regardless of which arm
        // handles it (`Dual 2B-1` cross-transport replay). Per-arm checks below stay as a
        // second line of defense.
        if self.has_seen_derp_disco_nonce(claimed_sender, rx_nonce) {
            return Err(crate::error::DiscoError::Malformed);
        }
        // Every DERP-relayed disco frame pays a per-DERP-source pre-AEAD token before any cached
        // or scratch box is used; cache/scratch hits previously skipped all limiting (2A-2).
        if !self.try_take_derp_pre_aead_token(derp_src) {
            return Err(crate::error::DiscoError::Malformed);
        }
        let existing = {
            let mut boxes = lock(&self.disco_boxes);
            boxes.get_mut(&claimed_sender).map(|(bx, ts, _)| {
                *ts = self.disco_box_clock.fetch_add(1, Ordering::Relaxed);
                Arc::clone(bx)
            })
        };
        let msg = if let Some(bx) = existing {
            disco::open_with_box(&bx, frame)?
        } else {
            let scratch_hit = {
                let mut scratch = lock(&self.pre_aead_disco_boxes);
                scratch.get_mut(&claimed_sender).map(|(bx, ts, cid)| {
                    let stamp = self.disco_box_clock.fetch_add(1, Ordering::Relaxed);
                    *ts = stamp;
                    (Arc::clone(bx), stamp, *cid)
                })
            };
            if let Some((computed, stamp, cid)) = scratch_hit {
                let msg = disco::open_with_box(&computed, frame)?;
                lock(&self.pre_aead_disco_boxes).remove(&claimed_sender);
                drop(self.insert_disco_box_lru(claimed_sender, computed, stamp, cid));
                msg
            } else {
                let in_paths = {
                    let paths = lock(&self.paths);
                    paths.contains_key(&claimed_sender) || paths.contains_inactive(&claimed_sender)
                };
                if !in_paths
                    && (lock(&self.invalid_disco_keys).contains(&claimed_sender)
                        || (self
                            .member_verifier
                            .as_ref()
                            .is_some_and(|verify| !verify(&claimed_sender))
                            && !self.has_pending_relay_server(&claimed_sender)))
                {
                    return Err(crate::error::DiscoError::Malformed);
                }
                if !self.try_take_derp_uncached_dh_token(derp_src) {
                    return Err(crate::error::DiscoError::Malformed);
                }
                let Some(cid) = self.validate_peer_disco_key_cofactor(&claimed_sender) else {
                    return Err(crate::error::DiscoError::Malformed);
                };
                let stamp = self.disco_box_clock.fetch_add(1, Ordering::Relaxed);
                let computed = Arc::new(disco::precompute_box(&self.our_disco, &claimed_sender));
                {
                    const MAX_PRE_AEAD_DISCO_BOXES: usize = 1024;
                    let mut scratch = lock(&self.pre_aead_disco_boxes);
                    if scratch.len() >= MAX_PRE_AEAD_DISCO_BOXES
                        && !scratch.contains_key(&claimed_sender)
                        && let Some(evict) = scratch
                            .iter()
                            .min_by_key(|(_, (_, ts, _))| *ts)
                            .map(|(&k, _)| k)
                    {
                        scratch.remove(&evict);
                    }
                    scratch.insert(claimed_sender, (Arc::clone(&computed), stamp, cid));
                }
                let msg = disco::open_with_box(&computed, frame)?;
                lock(&self.pre_aead_disco_boxes).remove(&claimed_sender);
                drop(self.insert_disco_box_lru(claimed_sender, computed, stamp, cid));
                msg
            }
        };
        Ok((msg, rx_nonce))
    }
}
