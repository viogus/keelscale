//! Key validation helpers, discovery ping sweeps, and on-demand ping operations for [`MagicSock`].

use super::*;

/// Which underlay UDP leg answered an on-demand [`MagicSock::ping_active_now`] probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscoPingLeg {
    Direct { addr: SocketAddr },
    PeerRelay {
        server_disco: DiscoPublicKey,
        addr: SocketAddr,
        vni: u32,
    },
}

/// Outcome of an on-demand active-path Disco probe ([`MagicSock::ping_active_now`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActiveDiscoPong {
    pub leg: DiscoPingLeg,
    pub rtt: Duration,
}

const MAX_RELAY_PING_WAITERS: usize = 64;

pub(super) struct RelayProbeTarget {
    pub(super) server_disco: DiscoPublicKey,
    pub(super) addr: SocketAddr,
    pub(super) vni: u32,
    pub(super) cached_answer: Option<Vec<u8>>,
    pub(super) ewma_rtt: Option<Duration>,
}

impl MagicSock {
    /// Prune active `UdpRelayServer` VNI sessions that no longer satisfy `keep` (for example,
    /// after a live `tailscale.com/cap/relay` ACL revocation or peer key expiry).
    pub fn retain_relay_server_sessions(&self, keep: impl FnMut([DiscoPublicKey; 2]) -> bool) {
        if let Some(srv) = self.relay_server() {
            srv.retain_sessions(keep);
        }
    }

    /// Send a disco ping to every candidate endpoint of every known peer whose path needs
    /// (re)confirmation. Returns the number of pings sent.
    ///
    /// Call this periodically and on path-trust expiry to keep direct paths alive.
    pub async fn send_pings(&self) -> Result<usize, Error> {
        self.send_pings_at(Self::clock_now()).await
    }

    /// [`send_pings`](Self::send_pings) as of `now`, for a caller that drives the pinger from its
    /// own clock.
    ///
    /// Only peers with recent traffic are pinged ([`PeerPaths::pings_due`]): this is Go magicsock's
    /// `endpoint.heartbeat`, which runs only while the session is active. An idle peer gets no
    /// heartbeat and no discovery until [`note_peer_activity`](Self::note_peer_activity) reports
    /// traffic again, or it sends us a `CallMeMaybe`.
    fn queue_candidate_pings(
        peer: DiscoPublicKey,
        extra_seal: Option<DiscoPublicKey>,
        pp: &mut PeerPaths,
        addrs: Vec<SocketAddr>,
        now: Instant,
        to_ping: &mut Vec<(DiscoPublicKey, SocketAddr, Option<IpAddr>, disco::TxId)>,
    ) {
        let trusted_best = pp.best_addr(now);
        let unconfirmed_alt = trusted_best
            .is_none()
            .then(|| pp.inactive_disco())
            .flatten()
            .filter(|&alt| alt != peer && Some(alt) != extra_seal);
        for addr in addrs {
            let local_ip = (trusted_best == Some(addr))
                .then(|| pp.candidate_local_ip(addr))
                .flatten();
            let tx_id = disco::random_tx_id();
            pp.note_ping_sent(tx_id, addr, now);
            to_ping.push((peer, addr, local_ip, tx_id));
            if let Some(seal_to) = extra_seal {
                let seal_tx = disco::random_tx_id();
                pp.note_ping_sent_tracked(seal_tx, addr, now, false);
                to_ping.push((seal_to, addr, local_ip, seal_tx));
            }
            if let Some(alt) = unconfirmed_alt {
                let alt_tx = disco::random_tx_id();
                pp.note_ping_sent_tracked(alt_tx, addr, now, false);
                to_ping.push((alt, addr, local_ip, alt_tx));
            }
        }
    }

    pub async fn send_pings_at(&self, now: Instant) -> Result<usize, Error> {
        if self.only_tcp_443() {
            return Ok(0);
        }
        let direct = if self.path_policy().allows_direct() {
            // Snapshot the work to do without holding the lock across awaits.
            let mut to_ping: Vec<(DiscoPublicKey, SocketAddr, Option<IpAddr>, disco::TxId)> =
                Vec::new();
            let mut to_mtu_ping: Vec<(DiscoPublicKey, SocketAddr, Option<IpAddr>, disco::TxId)> =
                Vec::new();
            let mut any_trust_lapsed = false;
            let mut any_mtu_changed = false;
            let mut degraded_peers: Vec<DiscoPublicKey> = Vec::new();
            let mut fec_samples: Vec<(DiscoPublicKey, Duration, u8)> = Vec::new();
            let collect_fec = self.fec_mode() == crate::fec::FecMode::Auto
                && self.fec_peers_capable.load(Ordering::Relaxed) > 0;
            let mut any_probe_maint = false;
            let allow_degraded_verify =
                self.path_policy() == crate::quality::PathPolicy::Auto;
            {
                let mut paths = lock(&self.paths);
                if self.only_tcp_443() || !self.path_policy().allows_direct() {
                    return Ok(0);
                }
                let mut expired_pending = false;
                for (&peer, pp) in paths.iter_mut() {
                    if pp.expire_pending_udp_rx(now) {
                        expired_pending = true;
                    }
                    if pp.take_trust_lapsed(now) {
                        any_trust_lapsed = true;
                    }
                    pp.prune_expired_pings(now);
                    if collect_fec
                        && let Some(q) = pp
                            .best_quality(now)
                            .or_else(|| pp.remembered_direct_quality(now))
                        && let Some(rtt) = q.ewma_rtt()
                    {
                        fec_samples.push((peer, rtt, q.loss_pct()));
                    }
                    if pp.take_mtu_state_changed() {
                        any_mtu_changed = true;
                    }
                    if pp.take_quality_degraded_changed() {
                        degraded_peers.push(peer);
                    }
                    // Apply Go's cadence gates (heartbeat only while active, 5s discovery floor on
                    // non-best candidates, good-enough quiet-down, 60s upgrade re-probe) so the on-wire
                    // ping rate matches a stock client rather than pinging every candidate every 2s
                    // tick. The confirmed best of an active peer is always included so its trust still
                    // refreshes on the `REFRESH_BEFORE_EXPIRY` schedule.
                    let mut addrs = pp.pings_due(now);
                    let mtu_addrs = pp.mtu_probes_due(now);
                    let trusted_best = pp.best_addr(now);
                    for mtu_addr in mtu_addrs {
                        if pp.needs_companion_small_ping(mtu_addr, now)
                            && !addrs.contains(&mtu_addr)
                        {
                            addrs.push(mtu_addr);
                        }
                        let local_ip = (trusted_best == Some(mtu_addr))
                            .then(|| pp.candidate_local_ip(mtu_addr))
                            .flatten();
                        let mtu_tx = disco::random_tx_id();
                        pp.note_mtu_probe_sent(mtu_tx, mtu_addr, now);
                        to_mtu_ping.push((peer, mtu_addr, local_ip, mtu_tx));
                    }
                    Self::queue_candidate_pings(peer, None, pp, addrs, now, &mut to_ping);
                    if pp.has_probe_maintenance(now, allow_degraded_verify) {
                        any_probe_maint = true;
                    }
                }
                if expired_pending {
                    let live_pending = paths.values().filter(|p| p.has_pending_udp_rx()).count();
                    paths.set_pending_udp_rx_count(live_pending);
                    if live_pending == 0 {
                        self.has_pending_udp_rx.store(false, Ordering::Release);
                    }
                }
                if !paths.has_any_unanswered_direct_tx() {
                    self.has_unanswered_direct_tx
                        .store(false, Ordering::Release);
                }
                self.has_probe_maintenance
                    .store(any_probe_maint, Ordering::Release);
            }
            if any_trust_lapsed || any_mtu_changed {
                self.path_confirmed_notify.notify_one();
                self.relay_standby_notify.notify_one();
            } else {
                self.notify_standby_if_degraded(&degraded_peers, now);
            }
            for (peer, rtt, loss_pct) in fec_samples {
                let _ = self.update_peer_fec_telemetry(&peer, now, rtt, loss_pct);
            }
            if self.maybe_hop_on_degradation_at(&degraded_peers, &[], now) {
                for (peer, _, _, tx_id) in to_ping {
                    self.cancel_inflight_for_peer(peer, tx_id, false);
                }
                0
            } else {
                let mut sent = self.emit_disco_pings_with_padding(to_ping, 0).await?;
                if !to_mtu_ping.is_empty() {
                    let padding_len = self.mtu_probe_padding_len();
                    sent += self
                        .emit_disco_pings_with_padding(to_mtu_ping, padding_len)
                        .await?;
                }
                sent
            }
        } else {
            0
        };
        // Peer-relay paths refresh on the same cadence; a relay path that is not re-pinged lapses
        // back to DERP exactly like a direct one.
        let relayed = self.send_relay_pings_at(now).await?;
        Ok(direct + relayed)
    }

    pub(super) fn notify_standby_if_degraded(&self, peers: &[DiscoPublicKey], now: Instant) {
        for peer in peers {
            if !self.is_relay_alloc_cooldown_full(peer, now) && self.wants_relay_standby(peer, now)
            {
                let allowed = lock(&self.paths)
                    .get_mut(peer)
                    .is_some_and(|pp| pp.allow_degraded_standby_wake(now));
                if allowed {
                    self.relay_standby_notify.notify_one();
                    return;
                }
            }
        }
    }

    /// Drive RTT-adaptive rapid blackhole probing, small-probe timeout pruning, and bounded
    /// degraded quality-verification pings across active direct peers as of `now`, returning the
    /// next wake deadline (`None` when all peers are idle or healthy so the pinger sleeps with
    /// zero extra timer wakeups).
    pub async fn drive_fast_failover_at(&self, now: Instant) -> Result<Option<Duration>, Error> {
        if !self.has_fast_work() {
            return Ok(None);
        }
        if self.only_tcp_443() {
            let mut had = false;
            {
                let mut paths = lock(&self.paths);
                if self.only_tcp_443() {
                    had = self.has_fast_work();
                    paths.disarm_all_transient_probe_state();
                    self.has_unanswered_direct_tx
                        .store(false, Ordering::Release);
                    self.has_probe_maintenance.store(false, Ordering::Release);
                }
            }
            if self.only_tcp_443() {
                let mut relay = lock(&self.relay_paths);
                relay.disarm_all_fast_failover_state();
                had |= self.has_unanswered_relay_tx.swap(false, Ordering::AcqRel);
                drop(relay);
                if had {
                    self.fast_idle_notify.notify_one();
                }
                return Ok(None);
            }
        }

        if !self.path_policy().allows_direct() {
            let notify_idle = {
                let mut paths = lock(&self.paths);
                if !self.path_policy().allows_direct() {
                    let had_direct = self.has_unanswered_direct_tx.load(Ordering::Acquire)
                        || self.has_probe_maintenance.load(Ordering::Acquire);
                    paths.disarm_all_transient_probe_state();
                    self.has_unanswered_direct_tx
                        .store(false, Ordering::Release);
                    self.has_probe_maintenance.store(false, Ordering::Release);
                    had_direct && !self.has_fast_work()
                } else {
                    false
                }
            };
            if notify_idle {
                self.fast_idle_notify.notify_one();
            }
            return self.drive_relay_fast_failover_at(now).await;
        }

        let allow_degraded_verify = self.path_policy() == crate::quality::PathPolicy::Auto;
        let mut to_ping: Vec<(DiscoPublicKey, SocketAddr, Option<IpAddr>, disco::TxId)> =
            Vec::new();
        let mut next_wait: Option<Duration> = None;
        let mut any_expired = false;
        let mut any_mtu_changed = false;
        let mut degraded_peers: Vec<DiscoPublicKey> = Vec::new();
        let mut fec_samples: Vec<(DiscoPublicKey, Duration, u8)> = Vec::new();
        let collect_fec = self.fec_mode() == crate::fec::FecMode::Auto
            && self.fec_peers_capable.load(Ordering::Relaxed) > 0;
        {
            let mut paths = lock(&self.paths);
            let mut any_armed = false;
            let mut any_probe_maint = false;
            for (&peer, pp) in paths.iter_mut() {
                if !pp.has_unanswered_direct_tx()
                    && !pp.has_tracked_small_inflight()
                    && !(allow_degraded_verify && pp.has_degraded_verify_work(now))
                {
                    continue;
                }
                pp.prune_expired_pings(now);
                if collect_fec
                    && let Some(q) = pp
                        .best_quality(now)
                        .or_else(|| pp.remembered_direct_quality(now))
                    && let Some(rtt) = q.ewma_rtt()
                {
                    fec_samples.push((peer, rtt, q.loss_pct()));
                }
                any_mtu_changed |= pp.take_mtu_state_changed();
                if pp.take_quality_degraded_changed() {
                    degraded_peers.push(peer);
                }
                if pp.has_unanswered_direct_tx() {
                    match pp.step_fast_failover(now) {
                        crate::path::FastFailoverAction::Idle => {}
                        crate::path::FastFailoverAction::Wait(wait) => {
                            any_armed = true;
                            next_wait = Some(next_wait.map_or(wait, |cur| cur.min(wait)));
                        }
                        crate::path::FastFailoverAction::Probe {
                            best,
                            next_wait: wait,
                            became_degraded,
                        } => {
                            any_armed = true;
                            if became_degraded {
                                degraded_peers.push(peer);
                            }
                            next_wait = Some(next_wait.map_or(wait, |cur| cur.min(wait)));
                            let local_ip = pp.candidate_local_ip(best);
                            let tx_id = disco::random_tx_id();
                            pp.note_fast_probe_sent(tx_id, best, now);
                            any_mtu_changed |= pp.take_mtu_state_changed();
                            if pp.take_quality_degraded_changed() {
                                degraded_peers.push(peer);
                            }
                            to_ping.push((peer, best, local_ip, tx_id));
                        }
                        crate::path::FastFailoverAction::ExpiredBest { discovery_addrs } => {
                            any_expired = true;
                            Self::queue_candidate_pings(
                                peer,
                                None,
                                pp,
                                discovery_addrs,
                                now,
                                &mut to_ping,
                            );
                            any_mtu_changed |= pp.take_mtu_state_changed();
                            if pp.take_quality_degraded_changed() {
                                degraded_peers.push(peer);
                            }
                        }
                    }
                }
                if allow_degraded_verify {
                    if let Some((verify_addr, verify_wait)) = pp.degraded_verify_ping_due(now) {
                        let local_ip = pp.candidate_local_ip(verify_addr);
                        let tx_id = disco::random_tx_id();
                        pp.note_ping_sent(tx_id, verify_addr, now);
                        any_mtu_changed |= pp.take_mtu_state_changed();
                        if pp.take_quality_degraded_changed() {
                            degraded_peers.push(peer);
                        }
                        to_ping.push((peer, verify_addr, local_ip, tx_id));
                        let wait = verify_wait.max(Duration::from_millis(1));
                        next_wait = Some(next_wait.map_or(wait, |cur| cur.min(wait)));
                    } else if let Some(verify_wait) = pp.next_degraded_verify_wait(now) {
                        let wait = verify_wait.max(Duration::from_millis(1));
                        next_wait = Some(next_wait.map_or(wait, |cur| cur.min(wait)));
                    }
                }
                if pp.best_addr(now).is_some()
                    && let Some(exp_wait) = pp.next_small_probe_expiry(now)
                {
                    any_probe_maint = true;
                    let wait = exp_wait.max(Duration::from_millis(1));
                    next_wait = Some(next_wait.map_or(wait, |cur| cur.min(wait)));
                }
                if allow_degraded_verify && pp.has_degraded_verify_work(now) {
                    any_probe_maint = true;
                }
            }
            if !any_armed {
                self.has_unanswered_direct_tx
                    .store(false, Ordering::Release);
            }
            self.has_probe_maintenance
                .store(any_probe_maint, Ordering::Release);
        }
        for (peer, rtt, loss_pct) in fec_samples {
            let _ = self.update_peer_fec_telemetry(&peer, now, rtt, loss_pct);
        }

        if any_expired || any_mtu_changed {
            self.path_confirmed_notify.notify_one();
        }
        if any_expired || any_mtu_changed {
            self.relay_standby_notify.notify_one();
        } else {
            self.notify_standby_if_degraded(&degraded_peers, now);
        }
        if self.maybe_hop_on_degradation_at(&degraded_peers, &[], now) {
            for (peer, _, _, tx_id) in to_ping {
                self.cancel_inflight_for_peer(peer, tx_id, false);
            }
            next_wait = self.post_hop_direct_fast_wait(now);
        } else if !to_ping.is_empty() {
            self.emit_disco_pings(to_ping).await?;
        }
        let relay_wait = self.drive_relay_fast_failover_at(now).await?;
        Ok(match (next_wait, relay_wait) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        })
    }

    #[inline]
    pub(super) fn is_plausible_peer_disco_wire(&self, key: &DiscoPublicKey) -> bool {
        let b = key.to_bytes();
        *key != self.our_disco_pub && b != [0u8; 32] && ts_keys::is_canonical_x25519_public(&b)
    }

    #[inline]
    pub(super) fn is_distinct_from_our_cofactor(&self, cid: &[u8; 32]) -> bool {
        self.our_disco_cofactor_id.is_some_and(|my_cid| {
            let mut diff = 0u8;
            for (&a, &b) in cid.iter().zip(my_cid.iter()) {
                diff |= a ^ b;
            }
            diff != 0
        })
    }

    #[inline]
    fn negative_cache_invalid_disco_key(&self, key: &DiscoPublicKey) {
        const MAX_INVALID_DISCO_KEYS: usize = 256;
        let mut inv = lock(&self.invalid_disco_keys);
        if inv.len() >= MAX_INVALID_DISCO_KEYS {
            inv.clear();
        }
        inv.insert(*key);
    }

    /// Return `Some(cofactor_id)` iff `key` is canonical, contributory, and not equal or 8-torsion
    /// equivalent to our own disco public key (with bounded negative caching for repeated bad keys).
    #[inline]
    pub(super) fn validate_peer_disco_key_cofactor(
        &self,
        key: &DiscoPublicKey,
    ) -> Option<[u8; 32]> {
        if !self.is_plausible_peer_disco_wire(key) {
            return None;
        }
        if lock(&self.invalid_disco_keys).contains(key) {
            return None;
        }
        let cached_box_cid = lock(&self.disco_boxes).get(key).map(|&(_, _, cid)| cid);
        if let Some(cid) = cached_box_cid {
            if self.is_distinct_from_our_cofactor(&cid) {
                return Some(cid);
            }
            lock(&self.disco_boxes).remove(key);
            self.negative_cache_invalid_disco_key(key);
            return None;
        }
        let cached_cid = lock(&self.key_cofactors).get(key).copied();
        if let Some(cid) = cached_cid {
            if self.is_distinct_from_our_cofactor(&cid) {
                return Some(cid);
            }
            lock(&self.key_cofactors).remove(key);
            self.negative_cache_invalid_disco_key(key);
            return None;
        }
        let cid = ts_keys::x25519_cofactor_id(&key.to_bytes())
            .filter(|cid| self.is_distinct_from_our_cofactor(cid));
        if let Some(cid) = cid {
            let mut kc = lock(&self.key_cofactors);
            if kc.len() >= Self::MAX_KEY_COFACTORS
                && !kc.contains_key(key)
                && let Some(ev) = kc.keys().next().copied()
            {
                kc.remove(&ev);
            }
            kc.insert(*key, cid);
            return Some(cid);
        }
        self.negative_cache_invalid_disco_key(key);
        None
    }

    /// Return `true` iff `key` is canonical, contributory, and not equal or 8-torsion equivalent
    /// to our own disco public key (with bounded negative caching for repeated invalid keys).
    #[inline]
    pub fn is_valid_peer_disco_key(&self, key: &DiscoPublicKey) -> bool {
        self.validate_peer_disco_key_cofactor(key).is_some()
    }

    /// Start discovery for one peer that has just become active — the
    /// `sendDiscoPingsLocked(now, true)` Go's `endpoint.send` runs when it has no trusted direct
    /// path. Pings every candidate not pinged within the 5s discovery floor and returns the number
    /// sent; sends nothing when the peer already has a trusted direct path or is unknown.
    pub async fn send_discovery_pings(
        &self,
        peer: &DiscoPublicKey,
        now: Instant,
    ) -> Result<usize, Error> {
        if self.only_tcp_443() || !self.path_policy().allows_direct() {
            return Ok(0);
        }
        let mut to_ping: Vec<(DiscoPublicKey, SocketAddr, Option<IpAddr>, disco::TxId)> =
            Vec::new();
        let (mtu_changed, quality_degraded) = {
            let mut paths = lock(&self.paths);
            if self.only_tcp_443() || !self.path_policy().allows_direct() {
                return Ok(0);
            }
            let Some(pp) = paths.get_mut(peer) else {
                return Ok(0);
            };
            if pp.best_addr(now).is_some() {
                return Ok(0);
            }
            let addrs = pp.candidates_to_ping(now);
            Self::queue_candidate_pings(*peer, None, pp, addrs, now, &mut to_ping);
            (pp.take_mtu_state_changed(), pp.take_quality_degraded_changed())
        };
        if mtu_changed {
            self.path_confirmed_notify.notify_one();
            self.relay_standby_notify.notify_one();
        } else if quality_degraded {
            self.notify_standby_if_degraded(&[*peer], now);
        }

        self.emit_disco_pings(to_ping).await
    }

    /// Force an immediate disco ping to **every** candidate endpoint of one peer, bypassing the
    /// per-candidate `DISCO_PING_INTERVAL` discovery floor. Returns the number of pings sent.
    ///
    /// This is the event-driven hole-punch trigger: it is called on receipt of a `CallMeMaybe`
    /// relayed over DERP from `peer` (the only way upstream accepts one), mirroring Go magicsock
    /// `endpoint.handleCallMeMaybe`, which zeroes every endpoint's `lastPing` and immediately calls
    /// `sendDiscoPingsLocked`. A `CallMeMaybe` means the peer just opened its firewall and wants us
    /// to ping *now*, so waiting up to the next periodic 2s tick — or being silenced by the 5s
    /// per-candidate floor — would needlessly delay (or stall) the direct path coming up. The 5s
    /// floor exists only to rate-limit the *unsolicited* periodic prober; an explicit solicitation
    /// is exactly the case it must yield to.
    ///
    /// The candidate set has already been updated from the `CallMeMaybe`'s endpoints (via
    /// [`add_peer_endpoints`](Self::add_peer_endpoints)) before this is called, so this pings the
    /// freshly-learned addresses too. Each ping is stamped via [`PeerPaths::note_ping_sent`] under
    /// the same lock, so a periodic [`send_pings`](Self::send_pings) in the same window will floor
    /// them rather than double-probe. Pinging an unknown peer (no path entry) is a no-op.
    pub(super) async fn send_pings_to_owner_now(
        &self,
        path_owner: &DiscoPublicKey,
        seal_to: &DiscoPublicKey,
    ) -> Result<usize, Error> {
        if self.only_tcp_443() || !self.path_policy().allows_direct() {
            return Ok(0);
        }
        let now = Self::clock_now();

        let mut to_ping: Vec<(DiscoPublicKey, SocketAddr, Option<IpAddr>, disco::TxId)> =
            Vec::new();
        let (mtu_changed, quality_degraded, wake_probe_maint) = {
            let mut paths = lock(&self.paths);
            if self.only_tcp_443() || !self.path_policy().allows_direct() {
                return Ok(0);
            }
            let Some(pp) = paths.get_mut(path_owner) else {
                return Ok(0);
            };
            // Bound the amplification of an authenticated but frequent CallMeMaybe: every forced
            // ping consumes a token from the peer's own output bucket, so one small DERP frame
            // cannot turn into an unbounded burst of direct probes.
            let addrs: Vec<SocketAddr> = pp
                .force_ping_sweep(now)
                .into_iter()
                .filter(|_| self.allow_derp_peer_signal(*path_owner, 6))
                .collect();
            let extra_seal = (*seal_to != *path_owner).then_some(*seal_to);
            Self::queue_candidate_pings(*path_owner, extra_seal, pp, addrs, now, &mut to_ping);
            let wake_maint = pp.best_addr(now).is_some() && pp.has_tracked_small_inflight();
            if wake_maint {
                self.has_probe_maintenance.store(true, Ordering::Release);
            }
            (
                pp.take_mtu_state_changed(),
                pp.take_quality_degraded_changed(),
                wake_maint,
            )
        };
        if mtu_changed {
            self.path_confirmed_notify.notify_one();
            self.relay_standby_notify.notify_one();
        } else if quality_degraded {
            self.notify_standby_if_degraded(&[*path_owner], now);
        }
        if wake_probe_maint {
            self.fast_failover_notify.notify_one();
        }

        self.emit_disco_pings(to_ping).await
    }

    pub async fn send_pings_to_peer_now(&self, peer: &DiscoPublicKey) -> Result<usize, Error> {
        self.send_pings_to_owner_now(peer, peer).await
    }

    /// Seal and send one disco ping per `(peer, addr, local_ip, tx_id)` entry from the bound underlay socket,
    /// returning the count sent. Shared by the periodic [`send_pings`](Self::send_pings) and the
    /// event-driven [`send_pings_to_peer_now`](Self::send_pings_to_peer_now): both snapshot the work
    /// to do under the `paths` lock (stamping each via [`PeerPaths::note_ping_sent`]), then release
    /// the lock and emit here so no lock is held across the socket `await`.
    ///
    /// A send that fails does not abort the sweep (Go starts each discovery ping independently,
    /// `startDiscoPingLocked`): the remaining candidates and peers are still probed, and the failure
    /// is logged at debug. If *every* send in a sweep fails, the socket itself is the problem (a
    /// link that went down, a bind that died), and that is logged once per sweep at warn, with the
    /// count and the last error, so a dead socket is visible without a line per ping.
    pub(super) async fn emit_disco_pings(
        &self,
        to_ping: Vec<(DiscoPublicKey, SocketAddr, Option<IpAddr>, disco::TxId)>,
    ) -> Result<usize, Error> {
        self.emit_disco_pings_with_padding(to_ping, 0).await
    }

    pub(super) fn is_local_emsgsize(err: &Error) -> bool {
        #[cfg(any(target_vendor = "apple", target_os = "linux", target_os = "freebsd"))]
        {
            matches!(err, Error::Io(io_err) if io_err.raw_os_error() == Some(libc::EMSGSIZE))
        }
        #[cfg(not(any(target_vendor = "apple", target_os = "linux", target_os = "freebsd")))]
        {
            let _ = err;
            false
        }
    }

    /// Reconcile `has_unanswered_direct_tx` and `has_probe_maintenance` while holding
    /// `self.paths`, returning `true` when active fast work transitions to completely idle so the
    /// caller can signal `self.fast_idle_notify.notify_one()` after releasing `self.paths`.
    #[inline]
    pub(super) fn sync_fast_flags_locked(&self, paths: &PathTable, now: Instant) -> bool {
        let mut drained_any = false;
        let mut any_urgent = self.has_unanswered_direct_tx.load(Ordering::Acquire);
        if any_urgent && !paths.has_any_unanswered_direct_tx() {
            self.has_unanswered_direct_tx.store(false, Ordering::Release);
            any_urgent = false;
            drained_any = true;
        }
        let mut any_maint = self.has_probe_maintenance.load(Ordering::Acquire);
        if any_maint {
            let allow_verify = self.path_policy() == crate::quality::PathPolicy::Auto;
            if !paths.has_any_probe_maintenance(now, allow_verify) {
                self.has_probe_maintenance.store(false, Ordering::Release);
                any_maint = false;
                drained_any = true;
            }
        }
        drained_any
            && !any_urgent
            && !any_maint
            && !self.has_unanswered_relay_tx.load(Ordering::Acquire)
    }

    pub(super) fn cancel_inflight_for_peer(
        &self,
        peer: DiscoPublicKey,
        tx_id: disco::TxId,
        keep_cand_cooldown_on_err: bool,
    ) {
        let now = Self::clock_now();
        let notify_idle = {
            let mut paths = lock(&self.paths);
            if let Some(pp) = paths.get_mut(&peer) {
                pp.cancel_inflight_ping(&tx_id, keep_cand_cooldown_on_err);
            } else if let Some((_, pp)) = paths.inactive_owner_mut_with_key(&peer) {
                pp.cancel_inflight_ping(&tx_id, keep_cand_cooldown_on_err);
            }
            self.sync_fast_flags_locked(&paths, now)
        };
        if notify_idle {
            self.fast_idle_notify.notify_one();
        }
    }

    pub(super) async fn emit_disco_pings_with_padding(
        &self,
        to_ping: Vec<(DiscoPublicKey, SocketAddr, Option<IpAddr>, disco::TxId)>,
        padding_len: usize,
    ) -> Result<usize, Error> {
        let mut sent = 0;
        let mut failed = 0;
        let mut last_error = None;
        let m = crate::metrics::metrics();
        let our_node_key = self.node_key();
        for (peer, addr, local_ip, tx_id) in to_ping {
            let Some(bx) = self.get_or_cache_disco_box(peer, false, None) else {
                self.cancel_inflight_for_peer(peer, tx_id, true);
                tracing::debug!(%peer, %addr, "skipping disco ping with unsealable peer key");
                continue;
            };
            let Ok(wire) = disco::seal_ping_with_box_padded(
                self.our_disco_pub,
                our_node_key,
                &bx,
                tx_id,
                padding_len,
            ) else {
                self.cancel_inflight_for_peer(peer, tx_id, true);
                tracing::debug!(%peer, %addr, "skipping disco ping with unsealable peer key");
                continue;
            };
            // A refusal by the TCP-443-only gate (`Ok(false)`) or a local non-`EMSGSIZE` socket
            // failure never put a probe on the wire: roll back its pre-recorded `in_flight` entry
            // immediately so `prune_expired_pings` never attributes a synthetic network loss.
            match self.send_udp_for_peer(&peer, &wire, addr, local_ip).await {
                Ok(true) => {
                    tracing::trace!(%peer, %addr, ?local_ip, ?tx_id, padding_len, "magicsock: disco ping sent");
                    m.disco_ping_sent.inc();
                    sent += 1;
                }
                Ok(false) => {
                    self.cancel_inflight_for_peer(peer, tx_id, false);
                }
                Err(e) => {
                    if !Self::is_local_emsgsize(&e) {
                        self.cancel_inflight_for_peer(peer, tx_id, true);
                    }
                    // The candidate's `last_ping` remains stamped (`keep_cand_cooldown_on_err = true`)
                    // so a persistently unreachable route respects the 5s discovery floor.
                    tracing::debug!(error = %e, %peer, %addr, padding_len, "sending disco ping; continuing discovery");
                    failed += 1;
                    last_error = Some(e);
                }
            }
        }

        if let Some(error) = last_error
            && sent == 0
            && padding_len == 0
        {
            tracing::warn!(
                failed,
                error = %error,
                "every disco ping in this sweep failed to send; the underlay socket is not \
                 carrying UDP (peers stay on DERP until it does)"
            );
        }

        Ok(sent)
    }

    /// Send a disco ping to `peer` **now** and await the first matching pong, returning the fresh
    /// round-trip latency and the answering endpoint — a true on-demand `PingType::Disco` (Go
    /// `tailscale ping`), as opposed to [`best_addr_and_latency`](Self::best_addr_and_latency) which
    /// reports the last periodic probe's RTT.
    ///
    /// Returns `Ok(None)` if the peer has no candidate endpoint to ping or no pong arrives within
    /// `timeout`. Pings the confirmed best path when one exists, otherwise fans out concurrently
    /// across all known candidate endpoints so a single blackholed family/address (e.g. blocked
    /// IPv4 when IPv6 is reachable) cannot shadow working candidates. Every minted waiter entry is
    /// removed before returning (on pong, send refusal/failure, or timeout).
    pub(super) async fn ping_now_planned(
        &self,
        planned: Vec<(DiscoPublicKey, SocketAddr, Option<IpAddr>, disco::TxId)>,
        timeout: Duration,
    ) -> Result<Option<(SocketAddr, Duration)>, Error> {
        if planned.is_empty() {
            return Ok(None);
        }
        struct PingWaiterGuard<'a> {
            waiters: &'a Mutex<PingWaiterMap>,
            tx_ids: Vec<disco::TxId>,
        }
        impl Drop for PingWaiterGuard<'_> {
            fn drop(&mut self) {
                let mut waiters = lock(self.waiters);
                for tx_id in &self.tx_ids {
                    waiters.remove(tx_id);
                }
            }
        }

        // Register all waiters BEFORE sending, so a fast pong can't arrive before its entry exists,
        // and clean them up via `Drop` even if the awaiting task is cancelled (`[L-06]`).
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut tx_ids = Vec::with_capacity(planned.len());
        {
            let mut waiters = lock(&self.ping_waiters);
            for &(_, addr, _, tx_id) in &planned {
                waiters.insert(tx_id, (addr, tx.clone()));
                tx_ids.push(tx_id);
            }
        }
        drop(tx);
        let _waiter_guard = PingWaiterGuard {
            waiters: &self.ping_waiters,
            tx_ids,
        };

        let mut sent_any = false;
        let mut last_error = None;
        let our_node_key = self.node_key();
        for &(target, addr, local_ip, tx_id) in &planned {
            let Some(bx) = self.get_or_cache_disco_box(target, false, None) else {
                self.cancel_inflight_for_peer(target, tx_id, false);
                tracing::debug!(%target, %addr, "skipping on-demand disco ping with unsealable peer key");
                continue;
            };
            let Ok(wire) = disco::seal_ping_with_box(self.our_disco_pub, our_node_key, &bx, tx_id)
            else {
                self.cancel_inflight_for_peer(target, tx_id, false);
                tracing::debug!(%target, %addr, "skipping on-demand disco ping with unsealable peer key");
                continue;
            };
            match self.send_udp_for_peer(&target, &wire, addr, local_ip).await {
                Ok(true) => {
                    crate::metrics::metrics().disco_ping_sent.inc();
                    sent_any = true;
                }
                Ok(false) => {
                    self.cancel_inflight_for_peer(target, tx_id, false);
                }
                Err(e) => {
                    if !Self::is_local_emsgsize(&e) {
                        self.cancel_inflight_for_peer(target, tx_id, false);
                    }
                    tracing::debug!(error = %e, %target, %addr, "sending on-demand disco ping");
                    last_error = Some(e);
                }
            }
        }

        if !sent_any {
            return match last_error {
                Some(e) => Err(e),
                // TCP-443-only mode: no ping left the socket, so return None immediately.
                None => Ok(None),
            };
        }

        let answer = match tokio::time::timeout(timeout, rx.recv()).await {
            Ok(Some((addr, latency))) => Some((addr, latency)),
            _ => None,
        };
        Ok(answer)
    }

    pub async fn ping_now(
        &self,
        peer: &DiscoPublicKey,
        timeout: Duration,
    ) -> Result<Option<(SocketAddr, Duration)>, Error> {
        if !self.is_valid_peer_disco_key(peer) {
            return Ok(None);
        }
        let now = Self::clock_now();
        if !self.path_policy().allows_direct() || self.only_tcp_443() {
            self.note_peer_activity(peer, now);
            return Ok(None);
        }

        enum PingPlan {
            Unconfirmed(Vec<(DiscoPublicKey, SocketAddr, Option<IpAddr>, disco::TxId)>),
            ConfirmedOnly(Vec<(DiscoPublicKey, SocketAddr, Option<IpAddr>, disco::TxId)>),
            ConfirmedWithFallback {
                primary: Vec<(DiscoPublicKey, SocketAddr, Option<IpAddr>, disco::TxId)>,
            },
        }

        let (plan, mtu_changed, quality_degraded, wake_probe_maint) = {
            let mut paths = lock(&self.paths);
            let Some(pp) = paths.get_mut(peer) else {
                return Ok(None);
            };
            // An explicit ping counts as activity, so the peer's paths are discovered and kept
            // alive for the next `SESSION_ACTIVE_TIMEOUT` (Go `startDiscoPingLocked` calls
            // `noteTxActivityExtTriggerLocked` for a `pingCLI`).
            pp.note_active(now);
            if self.only_tcp_443() || !self.path_policy().allows_direct() {
                return Ok(None);
            }
            let best = pp.best_addr(now);
            let inactive = pp.inactive_disco();
            let cands = pp.candidate_addrs();
            if best.is_none() && cands.is_empty() {
                return Ok(None);
            }
            let out_plan = match best {
                None => {
                    let mut planned =
                        Vec::with_capacity(cands.len() * if inactive.is_some() { 2 } else { 1 });
                    for &addr in &cands {
                        // Unconfirmed peer: let the kernel pick the active egress WAN route instead
                        // of pinning an outdated candidate source IP across failovers.
                        let local_ip = None;
                        let tx_id = disco::random_tx_id();
                        pp.note_ping_sent(tx_id, addr, now);
                        planned.push((*peer, addr, local_ip, tx_id));
                        if let Some(alt) = inactive.filter(|&alt| alt != *peer) {
                            let alt_tx = disco::random_tx_id();
                            pp.note_ping_sent_tracked(alt_tx, addr, now, false);
                            planned.push((alt, addr, local_ip, alt_tx));
                        }
                    }
                    PingPlan::Unconfirmed(planned)
                }
                Some(best_addr) => {
                    let local_ip = pp.candidate_local_ip(best_addr);
                    let tx_id = disco::random_tx_id();
                    pp.note_ping_sent(tx_id, best_addr, now);
                    let primary = vec![(*peer, best_addr, local_ip, tx_id)];
                    match inactive {
                        Some(_alt) => PingPlan::ConfirmedWithFallback { primary },
                        None => PingPlan::ConfirmedOnly(primary),
                    }
                }
            };
            let wake_maint = pp.best_addr(now).is_some() && pp.has_tracked_small_inflight();
            if wake_maint {
                self.has_probe_maintenance.store(true, Ordering::Release);
            }
            (
                out_plan,
                pp.take_mtu_state_changed(),
                pp.take_quality_degraded_changed(),
                wake_maint,
            )
        };
        if mtu_changed {
            self.path_confirmed_notify.notify_one();
            self.relay_standby_notify.notify_one();
        } else if quality_degraded {
            self.notify_standby_if_degraded(&[*peer], now);
        }
        if wake_probe_maint {
            self.fast_failover_notify.notify_one();
        }

        match plan {
            PingPlan::Unconfirmed(planned) | PingPlan::ConfirmedOnly(planned) => {
                self.ping_now_planned(planned, timeout).await
            }
            PingPlan::ConfirmedWithFallback { primary } => {
                let primary_wait = (timeout / 2).max(Duration::from_millis(250)).min(timeout);
                let t0 = Self::clock_now();
                if let Some(ans) = self.ping_now_planned(primary, primary_wait).await? {
                    return Ok(Some(ans));
                }
                let elapsed = Self::clock_now().saturating_duration_since(t0);
                let Some(rem) = timeout.checked_sub(elapsed).filter(|d| !d.is_zero()) else {
                    return Ok(None);
                };
                let now_fb = Self::clock_now();
                let (fallback, fb_mtu_changed) = {
                    let mut paths = lock(&self.paths);
                    if self.only_tcp_443() || !self.path_policy().allows_direct() {
                        return Ok(None);
                    }
                    let Some(pp) = paths.get_mut(peer) else {
                        return Ok(None);
                    };
                    // Re-read both live candidates and `inactive_disco` after `primary_wait` so
                    // revoked candidates or detached/transferred keys are never probed.
                    let Some(live_alt) = pp.inactive_disco() else {
                        return Ok(None);
                    };
                    let live_cands = pp.candidate_addrs();
                    if live_cands.is_empty() {
                        return Ok(None);
                    }
                    let out: Vec<(DiscoPublicKey, SocketAddr, Option<IpAddr>, disco::TxId)> =
                        live_cands
                            .into_iter()
                            .map(|addr| {
                                // Primary path already timed out: let the kernel pick the active WAN route.
                                let local_ip = None;
                                let tx_id = disco::random_tx_id();
                                pp.note_ping_sent_tracked(tx_id, addr, now_fb, false);
                                (live_alt, addr, local_ip, tx_id)
                            })
                            .collect();
                    (out, pp.take_mtu_state_changed())
                };
                if fb_mtu_changed {
                    self.path_confirmed_notify.notify_one();
                    self.relay_standby_notify.notify_one();
                }
                self.ping_now_planned(fallback, rem).await
            }
        }
    }

    /// Notifier signalled whenever a peer's confirmed UDP path transitions (`None <-> Some`), so
    /// `RouteUpdater` can promote or demote that peer immediately without waiting up to 2s.
    pub fn path_confirmed_notify(&self) -> Arc<Notify> {
        self.path_confirmed_notify.clone()
    }

    /// Notifier signalled when outbound direct-UDP traffic arms rapid blackhole probing.
    pub fn fast_failover_notify(&self) -> Arc<Notify> {
        self.fast_failover_notify.clone()
    }

    /// Notifier signalled when all active probe maintenance and unanswered direct-TX tracking
    /// drain to idle so `ts_runtime::direct` can cancel any pending `600 ms` `Sleep` timer.
    pub fn fast_idle_notify(&self) -> Arc<Notify> {
        self.fast_idle_notify.clone()
    }

    /// Whether any peer currently requires rapid blackhole probing or RTT-adaptive probe maintenance.
    #[inline]
    pub fn has_fast_work(&self) -> bool {
        self.has_unanswered_direct_tx.load(Ordering::Acquire)
            || self.has_probe_maintenance.load(Ordering::Acquire)
            || self.has_unanswered_relay_tx.load(Ordering::Acquire)
    }

    /// Whether any peer currently has active probe maintenance (`in_flight` small probe on a
    /// trusted `best` path or bounded `degraded_verify` burst). Test-observability helper.
    #[doc(hidden)]
    pub fn has_probe_maintenance(&self) -> bool {
        self.has_probe_maintenance.load(Ordering::Acquire)
    }

    /// Notifier signalled when rapid blackhole probing detects direct-path degradation or expiry
    /// so `run_relay_allocator` can allocate a standby `PeerRelay` immediately.
    pub fn relay_standby_notify(&self) -> Arc<Notify> {
        self.relay_standby_notify.clone()
    }

    /// The candidate endpoint addresses currently known for a peer (learned and/or
    /// control-advertised), regardless of whether any is confirmed.
    ///
    /// Unlike [`MagicSock::best_addr`] this does not require a pong; it reports what
    /// [`MagicSock::add_peer_endpoints`]/[`MagicSock::set_netmap_endpoints`] have recorded.
    ///
    /// Test-observability only: this exists so cross-crate tests (e.g. the multiderp relayed
    /// `CallMeMaybe` demux test) can assert an endpoint was learned before any direct path is
    /// confirmed. It is not used on any production path. It cannot be `#[cfg(test)]` because the
    /// asserting test lives in another crate, where this crate's test cfg is not active.
    #[doc(hidden)]
    pub fn candidate_addrs(&self, peer: &DiscoPublicKey) -> Vec<SocketAddr> {
        let paths = lock(&self.paths);
        paths
            .get(peer)
            .map(|pp| pp.candidate_addrs())
            .unwrap_or_default()
    }

    /// Whether the on-demand-ping waiter registry is empty. Test-observability only: pins that
    /// [`ping_now`](Self::ping_now) consumes its waiter on both the pong and the timeout path (no
    /// registry leak).
    #[doc(hidden)]
    pub fn ping_waiters_is_empty(&self) -> bool {
        lock(&self.ping_waiters).is_empty()
    }

    /// Whether the on-demand 2-hop relay-ping waiter registry is empty. Test-observability only.
    #[doc(hidden)]
    pub fn relay_ping_waiters_is_empty(&self) -> bool {
        lock(&self.relay_ping_waiters).is_empty()
    }

    /// Wake any registered [`Self::ping_active_now`] waiter matching `(server_disco, vni, tx_id)`.
    ///
    /// Called strictly AFTER `handle_relay_pong` has passed anti-replay, `accepts_pong_from`, and
    /// `path.note_pong(tx_id, now)` AND released the `relay_paths` lock.
    pub(super) fn notify_relay_ping_waiter(
        &self,
        server_disco: DiscoPublicKey,
        addr: SocketAddr,
        vni: u32,
        tx_id: disco::TxId,
        rtt: Duration,
    ) {
        let matched = {
            let mut waiters = lock(&self.relay_ping_waiters);
            match waiters.get(&tx_id) {
                Some(w) if w.server_disco == server_disco && w.vni == vni => {
                    waiters.remove(&tx_id)
                }
                _ => None,
            }
        };
        if let Some(w) = matched {
            let _ = w.tx.send((server_disco, addr, vni, rtt));
        }
    }

    fn has_direct_candidates_for_ping(&self, peer: &DiscoPublicKey, now: Instant) -> bool {
        self.path_policy().allows_direct()
            && lock(&self.paths)
                .get(peer)
                .is_some_and(|pp| pp.best_addr(now).is_some() || !pp.candidate_addrs().is_empty())
    }

    fn collect_relay_probe_targets(
        &self,
        peer: &DiscoPublicKey,
        preferred: Option<(SocketAddr, u32)>,
        now: Instant,
    ) -> Vec<RelayProbeTarget> {
        let mut relay = lock(&self.relay_paths);
        relay.prune_stale_slots_for_peer(peer, now);
        if let Some((pref_addr, pref_vni)) = preferred
            && let Some(rp) = relay
                .slots(peer)
                .iter()
                .find(|rp| rp.usable(now) == Some((pref_addr, pref_vni)))
        {
            return vec![RelayProbeTarget {
                server_disco: rp.endpoint.server_disco,
                addr: pref_addr,
                vni: pref_vni,
                cached_answer: None,
                ewma_rtt: rp
                    .usable_quality(now)
                    .and_then(|q| q.ewma_rtt())
                    .or_else(|| rp.raw_quality().ewma_rtt()),
            }];
        }
        if let Some(best) = relay.select_best_usable(peer, now)
            && let Some((u_addr, u_vni)) = best.usable(now)
        {
            return vec![RelayProbeTarget {
                server_disco: best.endpoint.server_disco,
                addr: u_addr,
                vni: u_vni,
                cached_answer: None,
                ewma_rtt: best
                    .usable_quality(now)
                    .and_then(|q| q.ewma_rtt())
                    .or_else(|| best.raw_quality().ewma_rtt()),
            }];
        }
        let mut wakeable: Vec<(u64, RelayProbeTarget)> = relay
            .slots(peer)
            .iter()
            .filter_map(|rp| {
                let score = rp
                    .raw_quality()
                    .effective_score_ms(crate::quality::DEFAULT_DIRECT_COST_PERMILLE, 0)
                    .unwrap_or(u64::MAX);
                if rp.is_warm_standby(now) {
                    let addr = rp.active_or_answered_addr()?;
                    Some((
                        score,
                        RelayProbeTarget {
                            server_disco: rp.endpoint.server_disco,
                            addr,
                            vni: rp.endpoint.vni,
                            cached_answer: None,
                            ewma_rtt: rp.raw_quality().ewma_rtt(),
                        },
                    ))
                } else if !rp.has_confirmed_record() && rp.state == HandshakeState::AnswerSent {
                    let addr = rp.active_or_answered_addr()?;
                    let cached_answer = rp.unconfirmed_bind_answer().map(<[u8]>::to_vec);
                    Some((
                        score,
                        RelayProbeTarget {
                            server_disco: rp.endpoint.server_disco,
                            addr,
                            vni: rp.endpoint.vni,
                            cached_answer,
                            ewma_rtt: rp.raw_quality().ewma_rtt(),
                        },
                    ))
                } else {
                    None
                }
            })
            .collect();
        wakeable.sort_by_key(|(score, tgt)| (*score, tgt.vni));
        wakeable.into_iter().map(|(_, tgt)| tgt).collect()
    }

    pub(super) async fn probe_relay_targets_now(
        &self,
        peer: &DiscoPublicKey,
        targets: Vec<RelayProbeTarget>,
        budget: Duration,
    ) -> Result<Option<ActiveDiscoPong>, Error> {
        if targets.is_empty() || budget.is_zero() || self.only_tcp_443() {
            return Ok(None);
        }
        struct RelayPingWaiterGuard<'a> {
            waiters: &'a Mutex<RelayPingWaiterMap>,
            tx_ids: Vec<disco::TxId>,
        }
        impl Drop for RelayPingWaiterGuard<'_> {
            fn drop(&mut self) {
                let mut waiters = lock(self.waiters);
                for tx_id in &self.tx_ids {
                    waiters.remove(tx_id);
                }
            }
        }

        let t_probe_start = Self::clock_now();
        let mint_unique_tx_id = |waiters: &RelayPingWaiterMap| -> disco::TxId {
            loop {
                let id = disco::random_tx_id();
                if !waiters.contains_key(&id) {
                    break id;
                }
            }
        };
        // Mint `tx_id`s and register waiters under an RAII Drop guard BEFORE putting any Geneve
        // UDP packet on the wire so fast localhost/LAN 2-hop pongs never race waiter registration,
        // keeping `relay_ping_waiters` strictly disjoint from `paths` and `relay_paths`.
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut planned = Vec::with_capacity(targets.len());
        let mut tx_ids = Vec::with_capacity(targets.len().saturating_mul(2));
        {
            let mut waiters = lock(&self.relay_ping_waiters);
            for tgt in targets {
                if waiters.len() >= MAX_RELAY_PING_WAITERS {
                    break;
                }
                let tx_id = mint_unique_tx_id(&waiters);
                waiters.insert(
                    tx_id,
                    RelayPingWaiter {
                        server_disco: tgt.server_disco,
                        vni: tgt.vni,
                        tx: tx.clone(),
                    },
                );
                tx_ids.push(tx_id);
                planned.push((tgt, tx_id));
            }
        }
        drop(tx);
        if planned.is_empty() {
            return Ok(None);
        }
        let mut waiter_guard = RelayPingWaiterGuard {
            waiters: &self.relay_ping_waiters,
            tx_ids,
        };

        let mut sent_targets = Vec::with_capacity(planned.len());
        let mut sent_tx_ids = Vec::with_capacity(planned.len());
        let mut max_slot_rtt: Option<Duration> = None;
        let mut last_error = None;
        for (tgt, tx_id) in planned {
            match self
                .send_relay_ping_for_slot_with_answer_at(
                    *peer,
                    tgt.server_disco,
                    tgt.addr,
                    tgt.vni,
                    tgt.cached_answer.as_deref(),
                    Some(tx_id),
                    Self::clock_now(),
                    true,
                )
                .await
            {
                Ok(true) => {
                    if let Some(rtt) = tgt.ewma_rtt {
                        max_slot_rtt = Some(max_slot_rtt.map_or(rtt, |cur| cur.max(rtt)));
                    }
                    sent_targets.push(tgt);
                    sent_tx_ids.push(tx_id);
                }
                Ok(false) => {
                    lock(&self.relay_ping_waiters).remove(&tx_id);
                }
                Err(e) => {
                    lock(&self.relay_ping_waiters).remove(&tx_id);
                    tracing::debug!(
                        error = %e,
                        %peer,
                        addr = %tgt.addr,
                        vni = tgt.vni,
                        "sending on-demand relay disco ping"
                    );
                    last_error = Some(e);
                }
            }
        }

        if sent_targets.is_empty() {
            return match last_error {
                Some(e) => Err(e),
                None => Ok(None),
            };
        }

        let make_pong = |(server_disco, addr, vni, rtt)| ActiveDiscoPong {
            leg: DiscoPingLeg::PeerRelay {
                server_disco,
                addr,
                vni,
            },
            rtt,
        };
        let drain_at_expiry = async |rx: &mut mpsc::UnboundedReceiver<(
            DiscoPublicKey,
            SocketAddr,
            u32,
            Duration,
        )>,
                                     ids: &[disco::TxId]| {
            if self.only_tcp_443() {
                return None;
            }
            if let Ok(hit) = rx.try_recv() {
                return (!self.only_tcp_443()).then(|| make_pong(hit));
            }
            {
                let mut waiters = lock(&self.relay_ping_waiters);
                for id in ids {
                    waiters.remove(id);
                }
            }
            if self.only_tcp_443() {
                return None;
            }
            rx.recv()
                .await
                .filter(|_| !self.only_tcp_443())
                .map(make_pong)
        };

        let retry_after = max_slot_rtt
            .unwrap_or(Duration::from_millis(100))
            .saturating_mul(2)
            .saturating_add(Duration::from_millis(50))
            .clamp(Duration::from_millis(150), Duration::from_millis(350));

        if budget < retry_after.saturating_add(Duration::from_millis(150)) {
            if self.only_tcp_443() {
                return Ok(None);
            }
            if let Ok(hit) = rx.try_recv() {
                return Ok((!self.only_tcp_443()).then(|| make_pong(hit)));
            }
            let rem = budget
                .checked_sub(Self::clock_now().saturating_duration_since(t_probe_start))
                .unwrap_or(Duration::ZERO);
            if rem.is_zero() {
                return Ok(drain_at_expiry(&mut rx, &sent_tx_ids).await);
            }
            return match tokio::time::timeout(rem, rx.recv()).await {
                Ok(Some(hit)) if !self.only_tcp_443() => Ok(Some(make_pong(hit))),
                Ok(_) => Ok(None),
                Err(_) => Ok(drain_at_expiry(&mut rx, &sent_tx_ids).await),
            };
        }

        let first_wait = retry_after.min(
            budget
                .checked_sub(Self::clock_now().saturating_duration_since(t_probe_start))
                .unwrap_or(Duration::ZERO),
        );
        match tokio::time::timeout(first_wait, rx.recv()).await {
            Ok(Some(hit)) if !self.only_tcp_443() => return Ok(Some(make_pong(hit))),
            // Channel closed because `set_only_tcp_443(true)` or `rebind()` cleared waiters,
            // or `only_tcp_443` latched concurrently.
            Ok(_) => return Ok(None),
            Err(_elapsed) => {}
        }

        if self.only_tcp_443() {
            return Ok(None);
        }
        if let Ok(hit) = rx.try_recv() {
            return Ok((!self.only_tcp_443()).then(|| make_pong(hit)));
        }
        if budget
            .checked_sub(Self::clock_now().saturating_duration_since(t_probe_start))
            .is_none_or(|d| d.is_zero())
        {
            return Ok(drain_at_expiry(&mut rx, &sent_tx_ids).await);
        }

        enum RetryPrep {
            Hit((DiscoPublicKey, SocketAddr, u32, Duration)),
            Cancelled,
            DrainPopped,
            Planned(Vec<(RelayProbeTarget, disco::TxId)>),
        }
        let prep = {
            let mut waiters = lock(&self.relay_ping_waiters);
            if self.only_tcp_443() {
                RetryPrep::Cancelled
            } else if let Ok(hit) = rx.try_recv() {
                RetryPrep::Hit(hit)
            } else if sent_tx_ids.iter().any(|id| !waiters.contains_key(id)) {
                for id in &sent_tx_ids {
                    waiters.remove(id);
                }
                RetryPrep::DrainPopped
            } else if let Some(retry_tx) = sent_tx_ids
                .first()
                .and_then(|id| waiters.get(id).map(|w| w.tx.clone()))
            {
                let mut retry_planned = Vec::with_capacity(sent_targets.len());
                for tgt in sent_targets {
                    if waiters.len() >= MAX_RELAY_PING_WAITERS {
                        break;
                    }
                    let retry_tx_id = mint_unique_tx_id(&waiters);
                    waiters.insert(
                        retry_tx_id,
                        RelayPingWaiter {
                            server_disco: tgt.server_disco,
                            vni: tgt.vni,
                            tx: retry_tx.clone(),
                        },
                    );
                    waiter_guard.tx_ids.push(retry_tx_id);
                    retry_planned.push((tgt, retry_tx_id));
                }
                drop(retry_tx);
                RetryPrep::Planned(retry_planned)
            } else {
                RetryPrep::DrainPopped
            }
        };
        let retry_planned = match prep {
            RetryPrep::Cancelled => return Ok(None),
            RetryPrep::Hit(hit) => return Ok((!self.only_tcp_443()).then(|| make_pong(hit))),
            RetryPrep::DrainPopped => {
                if self.only_tcp_443() {
                    return Ok(None);
                }
                return Ok(rx
                    .recv()
                    .await
                    .filter(|_| !self.only_tcp_443())
                    .map(make_pong));
            }
            RetryPrep::Planned(planned) => planned,
        };

        for (tgt, retry_tx_id) in retry_planned {
            if self.only_tcp_443() {
                return Ok(None);
            }
            if let Ok(hit) = rx.try_recv() {
                return Ok((!self.only_tcp_443()).then(|| make_pong(hit)));
            }
            match self
                .send_relay_ping_for_slot_with_answer_at(
                    *peer,
                    tgt.server_disco,
                    tgt.addr,
                    tgt.vni,
                    tgt.cached_answer.as_deref(),
                    Some(retry_tx_id),
                    Self::clock_now(),
                    true,
                )
                .await
            {
                Ok(true) => {}
                Ok(false) => {
                    lock(&self.relay_ping_waiters).remove(&retry_tx_id);
                }
                Err(e) => {
                    lock(&self.relay_ping_waiters).remove(&retry_tx_id);
                    tracing::debug!(
                        error = %e,
                        %peer,
                        addr = %tgt.addr,
                        vni = tgt.vni,
                        "sending retry on-demand relay disco ping"
                    );
                }
            }
        }

        if self.only_tcp_443() {
            return Ok(None);
        }
        if let Ok(hit) = rx.try_recv() {
            return Ok((!self.only_tcp_443()).then(|| make_pong(hit)));
        }
        let rem = budget
            .checked_sub(Self::clock_now().saturating_duration_since(t_probe_start))
            .unwrap_or(Duration::ZERO);
        if rem.is_zero() {
            return Ok(drain_at_expiry(&mut rx, &waiter_guard.tx_ids).await);
        }
        match tokio::time::timeout(rem, rx.recv()).await {
            Ok(Some(hit)) if !self.only_tcp_443() => Ok(Some(make_pong(hit))),
            Ok(_) => Ok(None),
            Err(_) => Ok(drain_at_expiry(&mut rx, &waiter_guard.tx_ids).await),
        }
    }

    /// Probe `peer`'s currently active winning UDP leg (`PeerRelay` or `Direct`) in real time and
    /// await a fresh Disco `Pong`, falling back across available legs within `timeout`.
    pub async fn ping_active_now(
        &self,
        peer: &DiscoPublicKey,
        timeout: Duration,
    ) -> Result<Option<ActiveDiscoPong>, Error> {
        if !self.is_valid_peer_disco_key(peer) || timeout.is_zero() {
            return Ok(None);
        }
        let t_start = Self::clock_now();
        let known_in_paths = lock(&self.paths).get(peer).is_some();
        let known_in_relay = !lock(&self.relay_paths).slots(peer).is_empty();
        if !known_in_paths && !known_in_relay {
            return Ok(None);
        }
        self.note_peer_activity(peer, t_start);
        if self.only_tcp_443() {
            return Ok(None);
        }

        let remaining_budget = || -> Option<Duration> {
            let elapsed = Self::clock_now().saturating_duration_since(t_start);
            timeout.checked_sub(elapsed).filter(|d| !d.is_zero())
        };

        match self.select_udp_leg(peer, t_start) {
            Some(SelectedUdpLeg::PeerRelay { addr, vni }) => {
                let can_fallback_direct = self.has_direct_candidates_for_ping(peer, t_start);
                let relay_budget = if can_fallback_direct {
                    (timeout / 2).max(Duration::from_millis(350)).min(timeout)
                } else {
                    timeout
                };
                let targets = self.collect_relay_probe_targets(peer, Some((addr, vni)), t_start);
                match self.probe_relay_targets_now(peer, targets, relay_budget).await {
                    Ok(Some(pong)) => return Ok(Some(pong)),
                    Ok(None) => {}
                    Err(e) if !can_fallback_direct => return Err(e),
                    Err(e) => {
                        tracing::debug!(
                            error = %e,
                            %peer,
                            "on-demand peer-relay disco ping failed; falling back to direct UDP"
                        );
                    }
                }
                if self.path_policy().allows_direct()
                    && let Some(rem) = remaining_budget()
                    && let Some((d_addr, rtt)) = self.ping_now(peer, rem).await?
                {
                    return Ok(Some(ActiveDiscoPong {
                        leg: DiscoPingLeg::Direct { addr: d_addr },
                        rtt,
                    }));
                }
                Ok(None)
            }
            selected @ (Some(SelectedUdpLeg::Direct { .. }) | None) => {
                if self.path_policy().allows_direct() {
                    if selected.is_none() && self.has_direct_candidates_for_ping(peer, t_start) {
                        drop(self.wake_dormant_relay_paths(peer, t_start).await);
                    }
                    let now_pre = Self::clock_now();
                    let has_relay_fallback =
                        !self.collect_relay_probe_targets(peer, None, now_pre).is_empty();
                    let direct_budget = if has_relay_fallback {
                        (timeout / 2).max(Duration::from_millis(350)).min(timeout)
                    } else {
                        timeout
                    };
                    let direct_res = if self.has_direct_candidates_for_ping(peer, now_pre) {
                        match self.ping_now(peer, direct_budget).await {
                            Ok(ans) => ans,
                            Err(e) if !has_relay_fallback => return Err(e),
                            Err(e) => {
                                tracing::debug!(
                                    error = %e,
                                    %peer,
                                    "on-demand direct disco ping failed; falling back to peer-relay"
                                );
                                None
                            }
                        }
                    } else {
                        None
                    };
                    if let Some((d_addr, d_rtt)) = direct_res {
                        let now_after = Self::clock_now();
                        if let Some(SelectedUdpLeg::PeerRelay { addr, vni }) =
                            self.select_udp_leg(peer, now_after)
                            && let Some(rem) = remaining_budget()
                        {
                            let targets =
                                self.collect_relay_probe_targets(peer, Some((addr, vni)), now_after);
                            if let Ok(Some(relay_pong)) =
                                self.probe_relay_targets_now(peer, targets, rem).await
                            {
                                return Ok(Some(relay_pong));
                            }
                        }
                        return Ok(Some(ActiveDiscoPong {
                            leg: DiscoPingLeg::Direct { addr: d_addr },
                            rtt: d_rtt,
                        }));
                    }
                }

                if let Some(rem) = remaining_budget() {
                    let now_fb = Self::clock_now();
                    let targets = self.collect_relay_probe_targets(peer, None, now_fb);
                    if targets.is_empty() {
                        if !self.is_relay_alloc_cooldown_full(peer, now_fb)
                            && self.wants_relay_standby(peer, now_fb)
                        {
                            self.relay_standby_notify.notify_one();
                        }
                        return Ok(None);
                    }
                    return self.probe_relay_targets_now(peer, targets, rem).await;
                }
                Ok(None)
            }
        }
    }
}
