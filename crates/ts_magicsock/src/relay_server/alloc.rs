//! Session allocation table, per-slot/source token buckets, and client address validation for
//! [`super::UdpRelayServer`].

use core::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex, atomic::Ordering},
    time::Instant,
};

use rand::Rng as _;
use ts_disco_protocol::BIND_UDP_RELAY_CHALLENGE_LEN;
use ts_keys::DiscoPublicKey;

use crate::{disco, relay::RelayServerEndpoint, sock::canonical_socket_addr};

use super::{UdpRelayServerInner, compute_advertised_addrs_multi};

/// Maximum concurrent VNI relay sessions held by one `UdpRelayServer`.
pub const MAX_RELAY_SESSIONS: usize = 512;

/// Maximum concurrent relay sessions any single client disco key may participate in.
pub const MAX_RELAY_SESSIONS_PER_CLIENT: usize = 32;

/// Maximum concurrent relay sessions retained for the same unordered client pair `{a, b}`;
/// allocating an additional session for the same pair evicts that pair's oldest session so one
/// peer cannot exhaust another peer's [`MAX_RELAY_SESSIONS_PER_CLIENT`] quota.
pub const MAX_RELAY_SESSIONS_PER_PAIR: usize = 2;

/// Control-plane (`GeneveKind::Disco { control: true }`) token-bucket limits (`[H-04]`, `[H-06]`):
/// - `GLOBAL_PRE_AEAD_*`, `SLOT_PRE_AEAD_*`, and striped per-source-IP (`/32` / `/48`) buckets
///   bound cached-`SalsaBox` Poly1305 MAC checks without letting one VNI or source IP starve all
///   sessions.
/// - `CLIENT_CTRL_*`, `SLOT_CTRL_*`, and `GLOBAL_CTRL_*` apply strictly AFTER AEAD verification
///   AND replay/generation/challenge validation (`[M-05]`).
pub(super) const GLOBAL_PRE_AEAD_BURST: u32 = 65_536;
pub(super) const GLOBAL_PRE_AEAD_REFILL_PER_SEC: u32 = 32_768;
pub(super) const GLOBAL_BOUND_PRE_AEAD_RESERVE: u32 = 4_096;
pub(super) const GLOBAL_UNCONTESTED_PRE_AEAD_RESERVE: u32 = 12_288;
pub(super) const AGGREGATE_SOFT_UNBOUND_PRE_AEAD_BURST: u32 = 8_192;
pub(super) const AGGREGATE_SOFT_UNBOUND_PRE_AEAD_REFILL_PER_SEC: u32 = 8_192;
pub(super) const SOFT_UNBOUND_PRE_AEAD_BURST: u32 = 64;
pub(super) const SOFT_UNBOUND_PRE_AEAD_REFILL_PER_SEC: u32 = 32;
pub(super) const BOUND_SRC_PRE_AEAD_BURST: u32 = 1_024;
pub(super) const BOUND_SRC_PRE_AEAD_REFILL_PER_SEC: u32 = 512;
pub(super) const SRC_PRE_AEAD_SLOTS: usize = 1024;
pub(super) const SRC_PRE_AEAD_BURST: u32 = 256;
pub(super) const SRC_PRE_AEAD_REFILL_PER_SEC: u32 = 128;
pub(super) const GLOBAL_CTRL_BURST: u32 = 1024;
pub(super) const GLOBAL_CTRL_REFILL_PER_SEC: u32 = 512;
pub(super) const CLIENT_CTRL_BURST: u32 = 48;
pub(super) const CLIENT_CTRL_REFILL_PER_SEC: u32 = 24;
pub(super) const SLOT_CTRL_BURST: u32 = 24;
pub(super) const SLOT_CTRL_REFILL_PER_SEC: u32 = 12;
pub(super) const SLOT_ANSWER_CTRL_BURST: u32 = 24;
pub(super) const SLOT_ANSWER_CTRL_REFILL_PER_SEC: u32 = 12;
pub(super) const MAX_RECENT_BIND_NONCES_PER_SLOT: usize = 32;

/// Lifetime of a newly allocated relay session while waiting for clients to complete the 3-way bind.
pub const DEFAULT_RELAY_BIND_LIFETIME: Duration = Duration::from_secs(30);

/// Idle lifetime of a bound relay session before automatic garbage collection.
pub const DEFAULT_RELAY_STEADY_STATE_LIFETIME: Duration = Duration::from_secs(300);

/// Largest Geneve-encapsulated UDP datagram forwarded by the relay server.
pub(super) const RELAY_RECV_BUF: usize = 4096;

/// Greatest valid 24-bit Geneve VNI (`2^24 - 1`).
pub(super) const MAX_VNI: u32 = 0x00FF_FFFF;

/// Dynamic candidate IP provider supplied by the owning `MagicSock` (reflexive STUN IPs + routable
/// host interface IPs).
pub type DynamicRelayIps = Arc<dyn Fn() -> Vec<IpAddr> + Send + Sync>;

pub(super) const MAX_PENDING_CHALLENGES_PER_SLOT: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct PendingChallenge {
    pub(super) socket_idx: usize,
    pub(super) addr: SocketAddr,
    pub(super) local_ip: Option<IpAddr>,
    pub(super) generation: u32,
    pub(super) challenge: [u8; BIND_UDP_RELAY_CHALLENGE_LEN],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct BoundPeer {
    pub(super) socket_idx: usize,
    pub(super) addr: SocketAddr,
    pub(super) local_ip: Option<IpAddr>,
    pub(super) generation: u32,
    pub(super) gso_disabled: bool,
}

/// Retention window (`2s`), datagram byte cap (`520 B` = `8 B` Geneve header + `512 B` Disco
/// payload), and per-arming packet cap (`6`) for mirroring non-control relayed Disco frames
/// (`Pong`s) onto an alternate server port from which a bound client recently emitted an
/// exploratory ECMP `Ping`, without mutating `BoundPeer.socket_idx` (`F1`, `R2-3`).
pub(super) const RECENT_ALT_DISCO_TTL: Duration = Duration::from_secs(2);
pub(super) const MAX_ALT_DISCO_DATAGRAM_LEN: usize =
    ts_packet::geneve::GENEVE_FIXED_HEADER_LEN + 512;
pub(super) const MAX_ALT_DISCO_MIRRORS: u8 = 6;

#[inline]
pub(super) fn is_newer_generation(cand: u32, cur: u32) -> bool {
    cand != 0 && cand != cur && cand.wrapping_sub(cur) < 0x8000_0000
}

#[derive(Debug, Clone)]
pub(super) struct ClientSlot {
    pub(super) disco: DiscoPublicKey,
    pub(super) remote_disco: DiscoPublicKey,
    pub(super) bound: Option<BoundPeer>,
    pub(super) recent_alt_disco: Option<(usize, Option<IpAddr>, Instant, u8)>,
    pub(super) pending: [Option<PendingChallenge>; MAX_PENDING_CHALLENGES_PER_SLOT],
    pub(super) pending_cursor: usize,
    pub(super) ctrl_bucket: TokenBucket,
    pub(super) answer_ctrl_bucket: TokenBucket,
    pub(super) soft_unbound_pre_aead_bucket: TokenBucket,
    pub(super) recent_bind_nonces: VecDeque<([u8; 24], SocketAddr)>,
}

impl ClientSlot {
    pub(super) fn new(disco: DiscoPublicKey, remote_disco: DiscoPublicKey, now: Instant) -> Self {
        Self {
            disco,
            remote_disco,
            bound: None,
            recent_alt_disco: None,
            pending: [None; MAX_PENDING_CHALLENGES_PER_SLOT],
            pending_cursor: 0,
            ctrl_bucket: TokenBucket::new(SLOT_CTRL_BURST, SLOT_CTRL_REFILL_PER_SEC, now),
            answer_ctrl_bucket: TokenBucket::new(
                SLOT_ANSWER_CTRL_BURST,
                SLOT_ANSWER_CTRL_REFILL_PER_SEC,
                now,
            ),
            soft_unbound_pre_aead_bucket: TokenBucket::new(
                SOFT_UNBOUND_PRE_AEAD_BURST,
                SOFT_UNBOUND_PRE_AEAD_REFILL_PER_SEC,
                now,
            ),
            recent_bind_nonces: VecDeque::with_capacity(MAX_RECENT_BIND_NONCES_PER_SLOT),
        }
    }

    pub(super) fn bound_addr(&self) -> Option<SocketAddr> {
        self.bound.map(|b| b.addr)
    }

    pub(super) fn bound_socket_target_with_gso(
        &self,
    ) -> Option<(usize, SocketAddr, Option<IpAddr>, bool)> {
        self.bound
            .map(|b| (b.socket_idx, b.addr, b.local_ip, !b.gso_disabled))
    }

    #[cfg(test)]
    pub(super) fn bound_target_with_gso(&self) -> Option<(SocketAddr, Option<IpAddr>, bool)> {
        self.bound.map(|b| (b.addr, b.local_ip, !b.gso_disabled))
    }

    pub(super) fn set_bound_peer_on_socket(
        &mut self,
        socket_idx: usize,
        addr: SocketAddr,
        local_ip: Option<IpAddr>,
        generation: u32,
    ) {
        let preserve_gso_disabled = self.bound.is_some_and(|prev| {
            prev.addr == addr && prev.socket_idx == socket_idx && prev.gso_disabled
        });
        self.recent_alt_disco = None;
        self.bound = Some(BoundPeer {
            socket_idx,
            addr,
            local_ip,
            generation,
            gso_disabled: preserve_gso_disabled,
        });
    }

    #[cfg(test)]
    pub(super) fn set_bound_peer(
        &mut self,
        addr: SocketAddr,
        local_ip: Option<IpAddr>,
        generation: u32,
    ) {
        self.set_bound_peer_on_socket(0, addr, local_ip, generation);
    }

    #[cfg_attr(
        not(any(target_vendor = "apple", target_os = "linux", test)),
        allow(dead_code)
    )]
    pub(super) fn set_bound_gso_disabled(&mut self, expected_addr: SocketAddr, disabled: bool) {
        if let Some(ref mut b) = self.bound
            && b.addr == expected_addr
        {
            b.gso_disabled = disabled;
        }
    }

    pub(super) fn clear_bound_local_ip(&mut self, expected_addr: SocketAddr) {
        if let Some(ref mut b) = self.bound
            && b.addr == expected_addr
        {
            b.local_ip = None;
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) struct TokenBucket {
    pub(super) millitokens: u64,
    pub(super) max_millitokens: u64,
    pub(super) refill_per_sec: u32,
    pub(super) last_refill: Instant,
}

impl TokenBucket {
    pub(super) fn new(burst: u32, refill_per_sec: u32, now: Instant) -> Self {
        let max_mt = u64::from(burst).saturating_mul(1000);
        Self {
            millitokens: max_mt,
            max_millitokens: max_mt,
            refill_per_sec,
            last_refill: now,
        }
    }

    fn refill(&mut self, now: Instant) {
        let raw_elapsed = now.saturating_duration_since(self.last_refill);
        let raw_ms = raw_elapsed.as_millis();
        let elapsed_ms = raw_ms.min(60_000) as u64;
        if elapsed_ms > 0 {
            let added = elapsed_ms.saturating_mul(u64::from(self.refill_per_sec));
            self.millitokens = self
                .millitokens
                .saturating_add(added)
                .min(self.max_millitokens);
            if self.millitokens >= self.max_millitokens || raw_ms >= 60_000 {
                self.last_refill = now;
            } else {
                self.last_refill += Duration::from_millis(elapsed_ms);
            }
        }
    }

    pub(super) fn can_take(&mut self, now: Instant) -> bool {
        self.refill(now);
        self.millitokens >= 1000
    }

    pub(super) fn try_take(&mut self, now: Instant) -> bool {
        self.try_take_with_reserve(now, 0)
    }

    pub(super) fn try_take_with_reserve(&mut self, now: Instant, reserve_tokens: u32) -> bool {
        self.refill(now);
        let min_mt = u64::from(reserve_tokens)
            .saturating_mul(1000)
            .saturating_add(1000);
        if self.millitokens < min_mt {
            return false;
        }
        self.millitokens -= 1000;
        true
    }
}

#[derive(Debug, Clone)]
pub(super) struct RelaySession {
    pub(super) created_lamport: u64,
    pub(super) slots: [ClientSlot; 2],
    pub(super) steady_state_lifetime: Duration,
    pub(super) expires_at: Instant,
}

pub(super) fn sanitize_rx_local_ip(
    bound_ip: IpAddr,
    rx_local_ip: Option<IpAddr>,
) -> Option<IpAddr> {
    let ip = rx_local_ip?.to_canonical();
    if !crate::pktinfo::usable_local_ip(ip) || crate::local_addrs::is_tailscale_ip(ip) {
        return None;
    }
    if !bound_ip.to_canonical().is_loopback() && ip.is_loopback() {
        return None;
    }
    Some(ip)
}

impl RelaySession {
    pub(super) fn slot_index(&self, disco: &DiscoPublicKey) -> Option<usize> {
        if self.slots[0].disco == *disco {
            Some(0)
        } else if self.slots[1].disco == *disco {
            Some(1)
        } else {
            None
        }
    }

    pub(super) fn involves(&self, disco: &DiscoPublicKey) -> bool {
        self.slot_index(disco).is_some()
    }

    pub(super) fn matches_pair(&self, a: &DiscoPublicKey, b: &DiscoPublicKey) -> bool {
        self.involves(a) && self.involves(b)
    }

    pub(super) fn both_bound(&self) -> bool {
        self.slots[0].bound.is_some() && self.slots[1].bound.is_some()
    }
}

pub(super) fn src_pre_aead_slot(
    hasher: &std::collections::hash_map::RandomState,
    ip: IpAddr,
) -> usize {
    use std::hash::BuildHasher as _;
    let key = match ip.to_canonical() {
        IpAddr::V4(v4) => (0u8, {
            let mut b = [0u8; 6];
            b[..4].copy_from_slice(&v4.octets());
            b
        }),
        IpAddr::V6(v6) => {
            let o = v6.octets();
            (1u8, [o[0], o[1], o[2], o[3], o[4], o[5]])
        }
    };
    (hasher.hash_one(key) as usize) % SRC_PRE_AEAD_SLOTS
}

pub(super) fn is_private_or_ula(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.is_private(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}

pub(super) struct RelayServerState {
    pub(super) next_lamport_id: u64,
    pub(super) static_endpoints: Vec<SocketAddr>,
    pub(super) static_endpoint_ips: Vec<IpAddr>,
    pub(super) sessions_by_vni: HashMap<u32, RelaySession>,
    pub(super) bound_addrs: HashMap<SocketAddr, Vec<DiscoPublicKey>>,
    pub(super) client_ctrl_buckets: HashMap<DiscoPublicKey, TokenBucket>,
    pub(super) disco_boxes: HashMap<DiscoPublicKey, Arc<ts_disco_protocol::SalsaBox>>,
    pub(super) src_pre_aead_buckets: Vec<TokenBucket>,
    pub(super) bound_src_pre_aead_buckets: Vec<TokenBucket>,
    pub(super) aggregate_soft_unbound_bucket: TokenBucket,
    pub(super) global_pre_aead_bucket: TokenBucket,
    pub(super) global_ctrl_bucket: TokenBucket,
}

impl RelayServerState {
    pub(super) fn new(static_endpoints: Vec<SocketAddr>) -> Self {
        let now = Instant::now();
        let static_endpoint_ips = static_endpoints
            .iter()
            .map(|ep| ep.ip().to_canonical())
            .collect();
        Self {
            next_lamport_id: 1,
            static_endpoints,
            static_endpoint_ips,
            sessions_by_vni: HashMap::new(),
            bound_addrs: HashMap::new(),
            client_ctrl_buckets: HashMap::new(),
            disco_boxes: HashMap::new(),
            src_pre_aead_buckets: vec![
                TokenBucket::new(
                    SRC_PRE_AEAD_BURST,
                    SRC_PRE_AEAD_REFILL_PER_SEC,
                    now
                );
                SRC_PRE_AEAD_SLOTS
            ],
            bound_src_pre_aead_buckets: vec![
                TokenBucket::new(
                    BOUND_SRC_PRE_AEAD_BURST,
                    BOUND_SRC_PRE_AEAD_REFILL_PER_SEC,
                    now
                );
                SRC_PRE_AEAD_SLOTS
            ],
            aggregate_soft_unbound_bucket: TokenBucket::new(
                AGGREGATE_SOFT_UNBOUND_PRE_AEAD_BURST,
                AGGREGATE_SOFT_UNBOUND_PRE_AEAD_REFILL_PER_SEC,
                now,
            ),
            global_pre_aead_bucket: TokenBucket::new(
                GLOBAL_PRE_AEAD_BURST,
                GLOBAL_PRE_AEAD_REFILL_PER_SEC,
                now,
            ),
            global_ctrl_bucket: TokenBucket::new(
                GLOBAL_CTRL_BURST,
                GLOBAL_CTRL_REFILL_PER_SEC,
                now,
            ),
        }
    }

    pub(super) fn rebuild_bound_addrs(&mut self) {
        self.bound_addrs.clear();
        for sess in self.sessions_by_vni.values() {
            for sl in &sess.slots {
                if let Some(addr) = sl.bound_addr() {
                    let entry = self
                        .bound_addrs
                        .entry(canonical_socket_addr(addr))
                        .or_default();
                    if !entry.contains(&sl.disco) {
                        entry.push(sl.disco);
                    }
                }
            }
        }
    }

    pub(super) fn prune_aux_tables(&mut self) {
        let mut live = std::collections::HashSet::with_capacity(self.sessions_by_vni.len() * 2);
        for sess in self.sessions_by_vni.values() {
            live.insert(sess.slots[0].disco);
            live.insert(sess.slots[1].disco);
        }
        self.client_ctrl_buckets.retain(|k, _| live.contains(k));
        self.disco_boxes.retain(|k, _| live.contains(k));
        self.rebuild_bound_addrs();
    }

    pub(super) fn gc_expired(&mut self, now: Instant) {
        let before = self.sessions_by_vni.len();
        self.sessions_by_vni.retain(|_, s| s.expires_at > now);
        if self.sessions_by_vni.len() != before {
            self.prune_aux_tables();
        }
    }

    pub(super) fn next_free_vni(&mut self) -> Option<u32> {
        let mut rng = rand::rng();
        for _ in 0..64 {
            let vni = rng.next_u32() & MAX_VNI;
            if vni != 0 && !self.sessions_by_vni.contains_key(&vni) {
                return Some(vni);
            }
        }
        let start = (rng.next_u32() & MAX_VNI).max(1);
        for step in 0..=MAX_RELAY_SESSIONS as u32 {
            let raw = start.wrapping_add(step) & MAX_VNI;
            let vni = if raw == 0 { 1 } else { raw };
            if !self.sessions_by_vni.contains_key(&vni) {
                return Some(vni);
            }
        }
        None
    }
}

/// Constant-time 32-byte challenge comparison.
pub(super) fn ct_eq_32(
    a: &[u8; BIND_UDP_RELAY_CHALLENGE_LEN],
    b: &[u8; BIND_UDP_RELAY_CHALLENGE_LEN],
) -> bool {
    let mut diff = 0u8;
    for i in 0..BIND_UDP_RELAY_CHALLENGE_LEN {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

pub(super) fn lock_state(
    m: &Mutex<RelayServerState>,
) -> std::sync::MutexGuard<'_, RelayServerState> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

impl UdpRelayServerInner {
    #[inline]
    pub(super) fn is_plausible_client_disco_wire(&self, key: &DiscoPublicKey) -> bool {
        let b = key.to_bytes();
        *key != self.our_disco_pub && b != [0u8; 32] && ts_keys::is_canonical_x25519_public(&b)
    }

    #[inline]
    pub(super) fn is_valid_client_disco(&self, key: &DiscoPublicKey) -> bool {
        if !self.is_plausible_client_disco_wire(key) {
            return false;
        }
        let Some(cid) = ts_keys::x25519_cofactor_id(&key.to_bytes()) else {
            return false;
        };
        self.our_disco_cofactor_id.is_some_and(|my_cid| {
            let mut diff = 0u8;
            for (&a, &b) in cid.iter().zip(my_cid.iter()) {
                diff |= a ^ b;
            }
            diff != 0
        })
    }

    pub(crate) fn allocate_endpoint_at(
        &self,
        client_disco: [DiscoPublicKey; 2],
        now: Instant,
    ) -> Option<RelayServerEndpoint> {
        let [a, b] = client_disco;
        if self.only_tcp_443.load(Ordering::Acquire)
            || a == b
            || ts_keys::x25519_keys_share_cofactor(&a.to_bytes(), &b.to_bytes())
            || !self.is_valid_client_disco(&a)
            || !self.is_valid_client_disco(&b)
        {
            return None;
        }
        let port = self.sockets[0].bound_addr.port();
        let allow_loopback = self.allow_loopback.load(Ordering::Relaxed);
        let allow_private = self.allow_private_addrs.load(Ordering::Relaxed);
        let (need_dynamic, need_box_a, need_box_b) = {
            let st = lock_state(&self.state);
            (
                st.static_endpoints.is_empty(),
                !st.disco_boxes.contains_key(&a),
                !st.disco_boxes.contains_key(&b),
            )
        };
        let precomputed_a =
            need_box_a.then(|| Arc::new(disco::precompute_box(&self.our_disco, &a)));
        let precomputed_b =
            need_box_b.then(|| Arc::new(disco::precompute_box(&self.our_disco, &b)));
        let dyn_ips = if need_dynamic {
            (self.dynamic_ips)()
        } else {
            Vec::new()
        };

        let mut st = lock_state(&self.state);
        if self.only_tcp_443.load(Ordering::Acquire) {
            return None;
        }
        st.gc_expired(now);
        let dyn_ips = if st.static_endpoints.is_empty() && !need_dynamic {
            drop(st);
            let ips = (self.dynamic_ips)();
            st = lock_state(&self.state);
            if self.only_tcp_443.load(Ordering::Acquire) {
                return None;
            }
            st.gc_expired(now);
            ips
        } else {
            dyn_ips
        };

        let addr_ports = compute_advertised_addrs_multi(
            &st.static_endpoints,
            &dyn_ips,
            &self.sockets,
            allow_loopback,
            allow_private,
        );
        if addr_ports.is_empty() {
            tracing::debug!(
                port,
                "udp relay server: cannot allocate endpoint with zero routable advertised addresses"
            );
            return None;
        }

        // Enforce per-pair quota (`MAX_RELAY_SESSIONS_PER_PAIR`) BEFORE client/global eviction so
        // one malicious peer repeatedly requesting allocations for `{attacker, victim}` evicts its
        // own older `{attacker, victim}` session rather than exhausting victim's 32-session budget.
        loop {
            let pair_count = st
                .sessions_by_vni
                .values()
                .filter(|s| s.matches_pair(&a, &b))
                .count();
            if pair_count < MAX_RELAY_SESSIONS_PER_PAIR {
                break;
            }
            let evict_vni = st
                .sessions_by_vni
                .iter()
                .filter(|(_, s)| s.matches_pair(&a, &b))
                .min_by_key(|(_, s)| (s.both_bound(), s.created_lamport))
                .map(|(&v, _)| v);
            if let Some(ev) = evict_vni {
                st.sessions_by_vni.remove(&ev);
                st.prune_aux_tables();
            } else {
                break;
            }
        }

        // Enforce per-client quota after same-pair replacement (which frees one of the client's
        // own slots) but before global eviction: an over-quota request for a new pair must not
        // evict an unrelated client's live session.
        let count_a = st
            .sessions_by_vni
            .values()
            .filter(|s| s.involves(&a))
            .count();
        let count_b = st
            .sessions_by_vni
            .values()
            .filter(|s| s.involves(&b))
            .count();
        if count_a >= MAX_RELAY_SESSIONS_PER_CLIENT || count_b >= MAX_RELAY_SESSIONS_PER_CLIENT {
            tracing::warn!(
                max_per_client = MAX_RELAY_SESSIONS_PER_CLIENT,
                "udp relay server: per-client session cap reached; refusing allocation"
            );
            return None;
        }

        if st.sessions_by_vni.len() >= MAX_RELAY_SESSIONS {
            // Fairness under table pressure: evict the least valuable session (unbound before
            // bound, then oldest) instead of permanently locking out every new client once the
            // table is saturated by other peers.
            let evict_vni = st
                .sessions_by_vni
                .iter()
                .min_by_key(|(_, s)| (s.both_bound(), s.created_lamport))
                .map(|(&vni, _)| vni);
            let ev = evict_vni?;
            st.sessions_by_vni.remove(&ev);
            st.prune_aux_tables();
            tracing::debug!(
                max = MAX_RELAY_SESSIONS,
                vni = ev,
                "udp relay server: global session table full; evicted oldest session"
            );
        }

        let vni = st.next_free_vni()?;
        let lamport_id = st.next_lamport_id;
        st.next_lamport_id = st.next_lamport_id.saturating_add(1);

        if let Some(bx) = precomputed_a {
            st.disco_boxes.entry(a).or_insert(bx);
        }
        if let Some(bx) = precomputed_b {
            st.disco_boxes.entry(b).or_insert(bx);
        }

        let session = RelaySession {
            created_lamport: lamport_id,
            slots: [ClientSlot::new(a, b, now), ClientSlot::new(b, a, now)],
            steady_state_lifetime: DEFAULT_RELAY_STEADY_STATE_LIFETIME,
            expires_at: now + DEFAULT_RELAY_BIND_LIFETIME,
        };
        st.sessions_by_vni.insert(vni, session);

        Some(RelayServerEndpoint {
            server_disco: self.our_disco_pub,
            client_disco,
            lamport_id,
            vni,
            bind_lifetime: DEFAULT_RELAY_BIND_LIFETIME,
            steady_state_lifetime: DEFAULT_RELAY_STEADY_STATE_LIFETIME,
            addr_ports,
        })
    }

    pub(super) fn client_addr_allowed_on(&self, rx_socket_idx: usize, from: &SocketAddr) -> bool {
        let addr = canonical_socket_addr(*from);
        if addr.port() == 0 {
            return false;
        }
        let mut matches_any_unspecified_port = false;
        for slot in &self.sockets {
            let bound = canonical_socket_addr(slot.bound_addr);
            if addr.port() == bound.port() {
                if !bound.ip().is_unspecified() && addr.ip() == bound.ip() {
                    return false;
                }
                if bound.ip().is_unspecified() {
                    matches_any_unspecified_port = true;
                }
            }
        }
        if matches_any_unspecified_port {
            if lock_state(&self.state)
                .static_endpoint_ips
                .contains(&addr.ip())
            {
                return false;
            }
            let now = Instant::now();
            let mut cache = self
                .cached_self_ips
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if cache
                .0
                .is_none_or(|ts| now.saturating_duration_since(ts) >= Duration::from_secs(2))
            {
                let provider = self
                    .local_self_ips
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone();
                let ips = match provider {
                    Some(p) => p(),
                    None => (self.dynamic_ips)(),
                };
                cache.1 = ips.into_iter().map(|ip| ip.to_canonical()).collect();
                cache.0 = Some(now);
            }
            if cache.1.contains(&addr.ip()) {
                return false;
            }
        }
        let allow_loopback = self.allow_loopback.load(Ordering::Relaxed);
        let allow_private = self.allow_private_addrs.load(Ordering::Relaxed)
            || self.has_private_static_endpoints.load(Ordering::Relaxed);
        let rx_bound = self
            .sockets
            .get(rx_socket_idx)
            .unwrap_or(&self.sockets[0])
            .bound_addr;
        match addr.ip() {
            IpAddr::V4(v4) => {
                let oct = v4.octets();
                if v4.is_unspecified()
                    || v4.is_multicast()
                    || v4.is_broadcast()
                    || v4.is_link_local()
                    || oct[0] == 0
                    || oct[0] >= 240
                    || oct == [168, 63, 129, 16]
                    || oct == [100, 100, 100, 100]
                    || crate::local_addrs::is_tailscale_ip(IpAddr::V4(v4))
                    || (!allow_private && v4.is_private())
                {
                    return false;
                }
                !v4.is_loopback() || allow_loopback
            }
            IpAddr::V6(v6) => {
                if !rx_bound.is_ipv6() {
                    return false;
                }
                if v6.is_unspecified()
                    || v6.is_multicast()
                    || v6.is_unicast_link_local()
                    || crate::local_addrs::is_forbidden_v6_special(v6)
                    || (!allow_private && (v6.segments()[0] & 0xfe00) == 0xfc00)
                {
                    return false;
                }
                !v6.is_loopback() || allow_loopback
            }
        }
    }
}
