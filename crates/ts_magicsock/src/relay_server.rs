//! Built-in UDP Peer Relay server (`net/udprelay.Server` wire equivalent).
//!
//! Terminates the 3-way Geneve `BindUDPRelayEndpoint` (`0x04` → `0x05` → `0x06`) challenge-response
//! handshake for authorized client pairs `[client_a, client_b]` and forwards steady-state
//! Geneve-encapsulated Disco (`0x7A11`, `control = false`) and WireGuard (`0x7A12`,
//! `control = false`) datagrams between the two bound client `SocketAddr`s with zero re-encryption
//! and zero heap allocations on the forwarding hot path.

use core::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};
use std::{
    collections::{HashMap, VecDeque},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};

use rand::Rng as _;
use tokio::{net::UdpSocket, task::JoinHandle};
use ts_disco_protocol::BIND_UDP_RELAY_CHALLENGE_LEN;
use ts_keys::{DiscoPrivateKey, DiscoPublicKey};

use crate::{
    disco::{self, GeneveKind, Inbound, RelayHandshakeCommon},
    relay::RelayServerEndpoint,
    sock::{canonical_socket_addr, try_set_so_mark},
};

mod ports;
pub use ports::parse_relay_ports_spec;
use ports::{
    RelaySocketSlot, assemble_reused_socket_slots, bind_relay_socket_pool,
    compute_advertised_addrs_multi, finish_overlapping_port_binds, normalize_target_ports,
    prebind_added_ports, prepare_added_socket_slots, prepare_socket_slots, select_egress_socket,
};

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
const GLOBAL_PRE_AEAD_BURST: u32 = 65_536;
const GLOBAL_PRE_AEAD_REFILL_PER_SEC: u32 = 32_768;
const GLOBAL_BOUND_PRE_AEAD_RESERVE: u32 = 4_096;
const GLOBAL_UNCONTESTED_PRE_AEAD_RESERVE: u32 = 12_288;
const AGGREGATE_SOFT_UNBOUND_PRE_AEAD_BURST: u32 = 8_192;
const AGGREGATE_SOFT_UNBOUND_PRE_AEAD_REFILL_PER_SEC: u32 = 8_192;
const SOFT_UNBOUND_PRE_AEAD_BURST: u32 = 64;
const SOFT_UNBOUND_PRE_AEAD_REFILL_PER_SEC: u32 = 32;
const BOUND_SRC_PRE_AEAD_BURST: u32 = 1_024;
const BOUND_SRC_PRE_AEAD_REFILL_PER_SEC: u32 = 512;
const SRC_PRE_AEAD_SLOTS: usize = 1024;
const SRC_PRE_AEAD_BURST: u32 = 256;
const SRC_PRE_AEAD_REFILL_PER_SEC: u32 = 128;
const GLOBAL_CTRL_BURST: u32 = 1024;
const GLOBAL_CTRL_REFILL_PER_SEC: u32 = 512;
const CLIENT_CTRL_BURST: u32 = 48;
const CLIENT_CTRL_REFILL_PER_SEC: u32 = 24;
const SLOT_CTRL_BURST: u32 = 24;
const SLOT_CTRL_REFILL_PER_SEC: u32 = 12;
const SLOT_ANSWER_CTRL_BURST: u32 = 24;
const SLOT_ANSWER_CTRL_REFILL_PER_SEC: u32 = 12;
const MAX_RECENT_BIND_NONCES_PER_SLOT: usize = 32;

/// Lifetime of a newly allocated relay session while waiting for clients to complete the 3-way bind.
pub const DEFAULT_RELAY_BIND_LIFETIME: Duration = Duration::from_secs(30);

/// Idle lifetime of a bound relay session before automatic garbage collection.
pub const DEFAULT_RELAY_STEADY_STATE_LIFETIME: Duration = Duration::from_secs(300);

/// Largest Geneve-encapsulated UDP datagram forwarded by the relay server.
const RELAY_RECV_BUF: usize = 4096;

/// Greatest valid 24-bit Geneve VNI (`2^24 - 1`).
const MAX_VNI: u32 = 0x00FF_FFFF;

/// Dynamic candidate IP provider supplied by the owning `MagicSock` (reflexive STUN IPs + routable
/// host interface IPs).
pub type DynamicRelayIps = Arc<dyn Fn() -> Vec<IpAddr> + Send + Sync>;

const MAX_PENDING_CHALLENGES_PER_SLOT: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PendingChallenge {
    socket_idx: usize,
    addr: SocketAddr,
    local_ip: Option<IpAddr>,
    generation: u32,
    challenge: [u8; BIND_UDP_RELAY_CHALLENGE_LEN],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BoundPeer {
    socket_idx: usize,
    addr: SocketAddr,
    local_ip: Option<IpAddr>,
    generation: u32,
    gso_disabled: bool,
}

/// Retention window (`2s`), datagram byte cap (`520 B` = `8 B` Geneve header + `512 B` Disco
/// payload), and per-arming packet cap (`6`) for mirroring non-control relayed Disco frames
/// (`Pong`s) onto an alternate server port from which a bound client recently emitted an
/// exploratory ECMP `Ping`, without mutating `BoundPeer.socket_idx` (`F1`, `R2-3`).
const RECENT_ALT_DISCO_TTL: Duration = Duration::from_secs(2);
const MAX_ALT_DISCO_DATAGRAM_LEN: usize = ts_packet::geneve::GENEVE_FIXED_HEADER_LEN + 512;
const MAX_ALT_DISCO_MIRRORS: u8 = 6;

#[inline]
fn is_newer_generation(cand: u32, cur: u32) -> bool {
    cand != 0 && cand != cur && cand.wrapping_sub(cur) < 0x8000_0000
}

#[derive(Debug, Clone)]
struct ClientSlot {
    disco: DiscoPublicKey,
    remote_disco: DiscoPublicKey,
    bound: Option<BoundPeer>,
    recent_alt_disco: Option<(usize, Option<IpAddr>, Instant, u8)>,
    pending: [Option<PendingChallenge>; MAX_PENDING_CHALLENGES_PER_SLOT],
    pending_cursor: usize,
    ctrl_bucket: TokenBucket,
    answer_ctrl_bucket: TokenBucket,
    soft_unbound_pre_aead_bucket: TokenBucket,
    recent_bind_nonces: VecDeque<([u8; 24], SocketAddr)>,
}

impl ClientSlot {
    fn new(disco: DiscoPublicKey, remote_disco: DiscoPublicKey, now: Instant) -> Self {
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

    fn bound_addr(&self) -> Option<SocketAddr> {
        self.bound.map(|b| b.addr)
    }

    fn bound_socket_target_with_gso(&self) -> Option<(usize, SocketAddr, Option<IpAddr>, bool)> {
        self.bound
            .map(|b| (b.socket_idx, b.addr, b.local_ip, !b.gso_disabled))
    }

    #[cfg(test)]
    fn bound_target_with_gso(&self) -> Option<(SocketAddr, Option<IpAddr>, bool)> {
        self.bound.map(|b| (b.addr, b.local_ip, !b.gso_disabled))
    }

    fn set_bound_peer_on_socket(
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
    fn set_bound_peer(&mut self, addr: SocketAddr, local_ip: Option<IpAddr>, generation: u32) {
        self.set_bound_peer_on_socket(0, addr, local_ip, generation);
    }

    #[cfg_attr(
        not(any(target_vendor = "apple", target_os = "linux", test)),
        allow(dead_code)
    )]
    fn set_bound_gso_disabled(&mut self, expected_addr: SocketAddr, disabled: bool) {
        if let Some(ref mut b) = self.bound
            && b.addr == expected_addr
        {
            b.gso_disabled = disabled;
        }
    }

    fn clear_bound_local_ip(&mut self, expected_addr: SocketAddr) {
        if let Some(ref mut b) = self.bound
            && b.addr == expected_addr
        {
            b.local_ip = None;
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct TokenBucket {
    millitokens: u64,
    max_millitokens: u64,
    refill_per_sec: u32,
    last_refill: Instant,
}

impl TokenBucket {
    fn new(burst: u32, refill_per_sec: u32, now: Instant) -> Self {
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

    fn can_take(&mut self, now: Instant) -> bool {
        self.refill(now);
        self.millitokens >= 1000
    }

    fn try_take(&mut self, now: Instant) -> bool {
        self.try_take_with_reserve(now, 0)
    }

    fn try_take_with_reserve(&mut self, now: Instant, reserve_tokens: u32) -> bool {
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
struct RelaySession {
    created_lamport: u64,
    slots: [ClientSlot; 2],
    steady_state_lifetime: Duration,
    expires_at: Instant,
}

fn sanitize_rx_local_ip(bound_ip: IpAddr, rx_local_ip: Option<IpAddr>) -> Option<IpAddr> {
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
    fn slot_index(&self, disco: &DiscoPublicKey) -> Option<usize> {
        if self.slots[0].disco == *disco {
            Some(0)
        } else if self.slots[1].disco == *disco {
            Some(1)
        } else {
            None
        }
    }

    fn involves(&self, disco: &DiscoPublicKey) -> bool {
        self.slot_index(disco).is_some()
    }

    fn matches_pair(&self, a: &DiscoPublicKey, b: &DiscoPublicKey) -> bool {
        self.involves(a) && self.involves(b)
    }

    fn both_bound(&self) -> bool {
        self.slots[0].bound.is_some() && self.slots[1].bound.is_some()
    }
}

fn src_pre_aead_slot(hasher: &std::collections::hash_map::RandomState, ip: IpAddr) -> usize {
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

fn is_private_or_ula(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.is_private(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}

struct RelayServerState {
    next_lamport_id: u64,
    static_endpoints: Vec<SocketAddr>,
    static_endpoint_ips: Vec<IpAddr>,
    sessions_by_vni: HashMap<u32, RelaySession>,
    bound_addrs: HashMap<SocketAddr, Vec<DiscoPublicKey>>,
    client_ctrl_buckets: HashMap<DiscoPublicKey, TokenBucket>,
    disco_boxes: HashMap<DiscoPublicKey, Arc<ts_disco_protocol::SalsaBox>>,
    src_pre_aead_buckets: Vec<TokenBucket>,
    bound_src_pre_aead_buckets: Vec<TokenBucket>,
    aggregate_soft_unbound_bucket: TokenBucket,
    global_pre_aead_bucket: TokenBucket,
    global_ctrl_bucket: TokenBucket,
}

impl RelayServerState {
    fn new(static_endpoints: Vec<SocketAddr>) -> Self {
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

    fn rebuild_bound_addrs(&mut self) {
        self.bound_addrs.clear();
        for sess in self.sessions_by_vni.values() {
            for sl in &sess.slots {
                if let Some(addr) = sl.bound_addr() {
                    let entry = self.bound_addrs.entry(canonical_socket_addr(addr)).or_default();
                    if !entry.contains(&sl.disco) {
                        entry.push(sl.disco);
                    }
                }
            }
        }
    }

    fn prune_aux_tables(&mut self) {
        let mut live = std::collections::HashSet::with_capacity(self.sessions_by_vni.len() * 2);
        for sess in self.sessions_by_vni.values() {
            live.insert(sess.slots[0].disco);
            live.insert(sess.slots[1].disco);
        }
        self.client_ctrl_buckets.retain(|k, _| live.contains(k));
        self.disco_boxes.retain(|k, _| live.contains(k));
        self.rebuild_bound_addrs();
    }

    fn gc_expired(&mut self, now: Instant) {
        let before = self.sessions_by_vni.len();
        self.sessions_by_vni.retain(|_, s| s.expires_at > now);
        if self.sessions_by_vni.len() != before {
            self.prune_aux_tables();
        }
    }

    fn next_free_vni(&mut self) -> Option<u32> {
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
fn ct_eq_32(
    a: &[u8; BIND_UDP_RELAY_CHALLENGE_LEN],
    b: &[u8; BIND_UDP_RELAY_CHALLENGE_LEN],
) -> bool {
    let mut diff = 0u8;
    for i in 0..BIND_UDP_RELAY_CHALLENGE_LEN {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn lock_state(m: &Mutex<RelayServerState>) -> std::sync::MutexGuard<'_, RelayServerState> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// Shared state of a [`UdpRelayServer`] held by both the outer server handle and the background
/// receive pumps (`[H-03]`), avoiding any `Arc<UdpRelayServer>` self-reference cycle so dropping the
/// last outer `Arc<UdpRelayServer>` always runs `Drop` and releases all UDP ports immediately.
struct UdpRelayServerInner {
    sockets: Vec<RelaySocketSlot>,
    enable_ipv6: bool,
    our_disco: DiscoPrivateKey,
    our_disco_pub: DiscoPublicKey,
    our_disco_cofactor_id: Option<[u8; 32]>,
    dynamic_ips: DynamicRelayIps,
    local_self_ips: Mutex<Option<DynamicRelayIps>>,
    cached_self_ips: Mutex<(Option<Instant>, Vec<IpAddr>)>,
    src_bucket_hasher: std::collections::hash_map::RandomState,
    allow_loopback: AtomicBool,
    allow_private_addrs: AtomicBool,
    only_tcp_443: AtomicBool,
    has_private_static_endpoints: AtomicBool,
    mask_keys: crate::header_mask::RelayMaskKeyStore,
    state: Arc<Mutex<RelayServerState>>,
}

/// Built-in Geneve UDP Peer Relay server (supporting 1..=`MAX_RELAY_ADDR_PORTS` bound UDP ports).
pub struct UdpRelayServer {
    inner: Arc<UdpRelayServerInner>,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    pumps: Mutex<Vec<JoinHandle<()>>>,
}

impl UdpRelayServer {
    /// Bind a UDP relay server on `0.0.0.0:port` (or `[::]:port` with IPv4 fallback when
    /// `enable_ipv6` is set) and start its Geneve bind/forwarding pump.
    pub async fn bind(
        port: u16,
        enable_ipv6: bool,
        our_disco: DiscoPrivateKey,
        static_endpoints: Vec<SocketAddr>,
        dynamic_ips: DynamicRelayIps,
    ) -> std::io::Result<Arc<Self>> {
        Self::bind_ports(&[port], enable_ipv6, our_disco, static_endpoints, dynamic_ips).await
    }

    /// Bind a multi-port UDP relay server pool across `ports` (`1..=MAX_RELAY_ADDR_PORTS`) sharing
    /// one `RelayServerState` VNI session table. Rolls back and closes all already-bound sockets
    /// if any port fails to bind.
    pub async fn bind_ports(
        ports: &[u16],
        enable_ipv6: bool,
        our_disco: DiscoPrivateKey,
        static_endpoints: Vec<SocketAddr>,
        dynamic_ips: DynamicRelayIps,
    ) -> std::io::Result<Arc<Self>> {
        let socks = bind_relay_socket_pool(ports, enable_ipv6)?;
        Self::from_bound_sockets_with_state(
            socks,
            enable_ipv6,
            our_disco,
            static_endpoints,
            dynamic_ips,
            None,
        )
    }

    /// Reconfigure a live `UdpRelayServer` onto `ports` without `EADDRINUSE` when `prev.ports()`
    /// and `ports` overlap (`F3`, `R2-4`).
    ///
    /// Newly added ports are pre-bound first; if any newly added port fails to bind, `prev` stays
    /// running untouched and `before_release` is never invoked. When `enable_ipv6` matches `prev`,
    /// surviving overlapping `Arc<UdpSocket>` slots are reused directly with zero OS close/rebind
    /// window (immune to concurrent `Arc<Self>` clones), and VNI clients bound to a removed port
    /// remap onto `socket_idx = 0` so in-place 2-hop fast failover onto surviving ports succeeds.
    pub async fn reconfigure_ports(
        prev: Arc<Self>,
        ports: &[u16],
        enable_ipv6: bool,
        our_disco: DiscoPrivateKey,
        static_endpoints: Vec<SocketAddr>,
        dynamic_ips: DynamicRelayIps,
        before_release: impl FnOnce(),
    ) -> std::io::Result<Arc<Self>> {
        let target_ports = normalize_target_ports(ports)?;
        let old_ports = prev.ports();
        let prebound = prebind_added_ports(&target_ports, &old_ports, enable_ipv6)?;
        let should_gro = UdpRelayServerInner::should_enable_udp_gro(crate::receive_batch::enabled());

        let preserved_state = Arc::clone(&prev.inner.state);
        let preserved_local_self_ips = prev
            .inner
            .local_self_ips
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let allow_private = prev.inner.allow_private_addrs.load(Ordering::Relaxed);
        let allow_loopback = prev.inner.allow_loopback.load(Ordering::Relaxed);
        let only_tcp_443 = prev.inner.only_tcp_443.load(Ordering::Acquire);
        let (local_header_mask, preserved_mask_keys) = prev.inner.mask_keys.snapshot();

        let ordered_slots = if prev.inner.enable_ipv6 == enable_ipv6 {
            let added_slots = prepare_added_socket_slots(prebound, should_gro)?;
            prev.shutdown().await;
            let slots = assemble_reused_socket_slots(
                &target_ports,
                &old_ports,
                &prev.inner.sockets,
                added_slots,
            )?;
            before_release();
            drop(prev);
            slots
        } else {
            before_release();
            prev.shutdown().await;
            drop(prev);
            let socks = finish_overlapping_port_binds(&target_ports, prebound, enable_ipv6)?;
            prepare_socket_slots(socks, should_gro)?
        };

        {
            let mut st = lock_state(&preserved_state);
            st.static_endpoint_ips = static_endpoints
                .iter()
                .map(|ep| ep.ip().to_canonical())
                .collect();
            st.static_endpoints = static_endpoints.clone();
            for sess in st.sessions_by_vni.values_mut() {
                for slot in &mut sess.slots {
                    // Remap a surviving port's mirror hint onto its new slot index (`DM-26`);
                    // hints on removed ports are dropped.
                    slot.recent_alt_disco = slot
                        .recent_alt_disco
                        .and_then(|(alt_idx, lip, ts, rem)| {
                            let old_p = *old_ports.get(alt_idx)?;
                            let new_idx = target_ports.iter().position(|&tp| tp == old_p)?;
                            Some((new_idx, lip, ts, rem))
                        });
                    for p_opt in &mut slot.pending {
                        let mapped = p_opt.as_ref().and_then(|p| {
                            let old_p = *old_ports.get(p.socket_idx)?;
                            target_ports.iter().position(|&tp| tp == old_p)
                        });
                        match (p_opt.as_mut(), mapped) {
                            (Some(p), Some(new_idx)) => p.socket_idx = new_idx,
                            _ => *p_opt = None,
                        }
                    }
                    if let Some(ref mut b) = slot.bound {
                        let mapped_bound = old_ports
                            .get(b.socket_idx)
                            .and_then(|&old_p| target_ports.iter().position(|&tp| tp == old_p));
                        match mapped_bound {
                            Some(new_idx) => {
                                b.socket_idx = new_idx;
                            }
                            None if !ordered_slots.is_empty() => {
                                b.socket_idx = 0;
                                b.local_ip = None;
                                b.gso_disabled = false;
                            }
                            None => {
                                slot.bound = None;
                            }
                        }
                    }
                    if let (Some(b), Some((alt_idx, ..))) = (slot.bound, slot.recent_alt_disco)
                        && b.socket_idx == alt_idx
                    {
                        slot.recent_alt_disco = None;
                    }
                }
            }
            st.rebuild_bound_addrs();
        }
        let srv = Self::from_socket_slots_with_state(
            ordered_slots,
            enable_ipv6,
            our_disco,
            static_endpoints,
            dynamic_ips,
            Some(preserved_state),
        )?;
        if let Some(provider) = preserved_local_self_ips {
            srv.set_local_self_ips(provider);
        }
        srv.set_allow_private_addrs(allow_private);
        if allow_loopback {
            srv.inner.allow_loopback.store(true, Ordering::Relaxed);
        }
        if only_tcp_443 {
            srv.set_only_tcp_443(true);
        }
        srv.inner.mask_keys.restore(local_header_mask, preserved_mask_keys);
        Ok(srv)
    }

    /// Bind a UDP relay server on an explicit `bind_addr` (used by localhost unit tests).
    pub async fn bind_on(
        bind_addr: SocketAddr,
        our_disco: DiscoPrivateKey,
        static_endpoints: Vec<SocketAddr>,
        dynamic_ips: DynamicRelayIps,
    ) -> std::io::Result<Arc<Self>> {
        let sock = bind_exact_relay_socket(bind_addr)?;
        Self::from_bound_sockets_with_state(
            vec![sock],
            bind_addr.is_ipv6(),
            our_disco,
            static_endpoints,
            dynamic_ips,
            None,
        )
    }

    fn from_bound_sockets_with_state(
        socks: Vec<UdpSocket>,
        enable_ipv6: bool,
        our_disco: DiscoPrivateKey,
        static_endpoints: Vec<SocketAddr>,
        dynamic_ips: DynamicRelayIps,
        existing_state: Option<Arc<Mutex<RelayServerState>>>,
    ) -> std::io::Result<Arc<Self>> {
        let should_gro = UdpRelayServerInner::should_enable_udp_gro(crate::receive_batch::enabled());
        let sockets = prepare_socket_slots(socks, should_gro)?;
        Self::from_socket_slots_with_state(
            sockets,
            enable_ipv6,
            our_disco,
            static_endpoints,
            dynamic_ips,
            existing_state,
        )
    }

    fn from_socket_slots_with_state(
        sockets: Vec<RelaySocketSlot>,
        enable_ipv6: bool,
        our_disco: DiscoPrivateKey,
        static_endpoints: Vec<SocketAddr>,
        dynamic_ips: DynamicRelayIps,
        existing_state: Option<Arc<Mutex<RelayServerState>>>,
    ) -> std::io::Result<Arc<Self>> {
        let is_loopback = sockets
            .iter()
            .all(|s| s.bound_addr.ip().to_canonical().is_loopback());
        let has_private_static = static_endpoints.iter().any(|ep| is_private_or_ula(ep.ip()));
        let our_disco_pub = our_disco.public_key();
        let our_disco_cofactor_id = ts_keys::x25519_cofactor_id(&our_disco_pub.to_bytes());
        let num_sockets = sockets.len();
        let inner = Arc::new(UdpRelayServerInner {
            sockets,
            enable_ipv6,
            our_disco,
            our_disco_pub,
            our_disco_cofactor_id,
            dynamic_ips,
            local_self_ips: Mutex::new(None),
            cached_self_ips: Mutex::new((None, Vec::new())),
            src_bucket_hasher: std::collections::hash_map::RandomState::new(),
            allow_loopback: AtomicBool::new(is_loopback),
            allow_private_addrs: AtomicBool::new(false),
            only_tcp_443: AtomicBool::new(false),
            has_private_static_endpoints: AtomicBool::new(has_private_static),
            mask_keys: crate::header_mask::RelayMaskKeyStore::default(),
            state: existing_state
                .unwrap_or_else(|| Arc::new(Mutex::new(RelayServerState::new(static_endpoints)))),
        });
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let mut handles = Vec::with_capacity(num_sockets);
        for socket_idx in 0..num_sockets {
            let runner = Arc::clone(&inner);
            let rx = shutdown_rx.clone();
            handles.push(tokio::spawn(async move {
                runner.run_pump(socket_idx, rx).await;
            }));
        }
        Ok(Arc::new(Self {
            inner,
            shutdown_tx,
            pumps: Mutex::new(handles),
        }))
    }

    /// Gracefully stop all background Geneve pump tasks and await their completion so all bound UDP
    /// ports are guaranteed closed and immediately rebindable before returning (`[H-03]`).
    pub async fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        let handles: Vec<JoinHandle<()>> = {
            let mut guard = self.pumps.lock().unwrap_or_else(|p| p.into_inner());
            core::mem::take(&mut *guard)
        };
        for h in &handles {
            h.abort();
        }
        for h in handles {
            drop(h.await);
        }
    }

    /// Primary local `SocketAddr` the first relay UDP socket is bound to.
    pub fn local_addr(&self) -> SocketAddr {
        self.inner.sockets[0].bound_addr
    }

    /// Primary bound UDP port of this relay server (first port in the pool).
    pub fn port(&self) -> u16 {
        self.inner.sockets[0].bound_addr.port()
    }

    /// All bound UDP ports in this relay server pool, in configured order.
    pub fn ports(&self) -> Vec<u16> {
        self.inner
            .sockets
            .iter()
            .map(|s| s.bound_addr.port())
            .collect()
    }

    /// Replace static advertised relay `addr:port`s at runtime without rebinding the socket.
    pub fn set_static_endpoints(&self, endpoints: Vec<SocketAddr>) {
        let has_private = endpoints.iter().any(|ep| is_private_or_ula(ep.ip()));
        let ips: Vec<IpAddr> = endpoints.iter().map(|ep| ep.ip().to_canonical()).collect();
        self.inner
            .has_private_static_endpoints
            .store(has_private, Ordering::Relaxed);
        let mut st = lock_state(&self.inner.state);
        st.static_endpoints = endpoints;
        st.static_endpoint_ips = ips;
    }

    /// Install an unfiltered local-interface IP provider used solely for self-loopback
    /// suppression in `client_addr_allowed` (`[M-07]`).
    pub fn set_local_self_ips(&self, provider: DynamicRelayIps) {
        *self
            .inner
            .local_self_ips
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(provider);
        *self
            .inner
            .cached_self_ips
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = (None, Vec::new());
    }

    /// Install a fallback local-interface IP provider only if none is currently configured
    /// (`[L-04]`), preserving a live `Weak<MagicSock>` provider wired by `relay_driver`.
    pub(crate) fn ensure_local_self_ips(&self, provider: DynamicRelayIps) {
        let mut guard = self
            .inner
            .local_self_ips
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.is_none() {
            *guard = Some(provider);
            drop(guard);
            *self
                .inner
                .cached_self_ips
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = (None, Vec::new());
        }
    }

    /// Configure whether RFC 1918 / IPv6 ULA addresses from dynamic host/STUN discovery may be
    /// advertised when no explicit `static_endpoints` are configured (`P2-11`).
    pub fn set_allow_private_addrs(&self, allow: bool) {
        self.inner
            .allow_private_addrs
            .store(allow, Ordering::Relaxed);
    }

    /// Enable or disable `only-tcp-443` silencing on the relay server, clearing active VNI
    /// sessions immediately when enabled (`[H-10]`).
    pub fn set_only_tcp_443(&self, on: bool) {
        self.inner.only_tcp_443.store(on, Ordering::Release);
        if on {
            let mut st = lock_state(&self.inner.state);
            st.sessions_by_vni.clear();
            st.prune_aux_tables();
        }
    }

    #[cfg(any(test, feature = "test-harness"))]
    #[doc(hidden)]
    pub fn allow_loopback_for_test(&self) {
        self.inner.allow_loopback.store(true, Ordering::Relaxed);
    }

    /// Number of currently active (unexpired) relay sessions.
    pub fn active_session_count(&self) -> usize {
        let mut st = lock_state(&self.inner.state);
        st.gc_expired(Instant::now());
        st.sessions_by_vni.len()
    }

    /// Allocate a fresh VNI + Lamport-ID relay session for `client_disco` (`[a, b]`, `a != b`).
    ///
    /// Returns `None` if `a == b`, no candidate `addr_ports` are available to advertise, or either
    /// the global (`MAX_RELAY_SESSIONS`) or per-client (`MAX_RELAY_SESSIONS_PER_CLIENT`) session cap
    /// is saturated.
    pub fn allocate_endpoint(
        &self,
        client_disco: [DiscoPublicKey; 2],
    ) -> Option<RelayServerEndpoint> {
        self.allocate_endpoint_at(client_disco, Instant::now())
    }

    pub(crate) fn allocate_endpoint_at(
        &self,
        client_disco: [DiscoPublicKey; 2],
        now: Instant,
    ) -> Option<RelayServerEndpoint> {
        self.inner.allocate_endpoint_at(client_disco, now)
    }

    /// Prune active allocated VNI sessions whose `[disco_a, disco_b]` client pair no longer
    /// satisfies `keep` (e.g. peer removal/expiry or live `tailscale.com/cap/relay` revocation).
    pub fn retain_sessions(&self, keep: impl FnMut([DiscoPublicKey; 2]) -> bool) {
        self.inner.retain_sessions(keep);
    }

    pub fn set_local_header_mask_version(&self, v1: bool, v2: bool) {
        self.inner.mask_keys.set_local_version(v1, v2);
    }

    pub fn set_local_header_mask(&self, enabled: bool) {
        self.set_local_header_mask_version(enabled, false);
    }

    pub fn set_peer_header_mask_version(&self, peer: DiscoPublicKey, v1: bool, v2: bool) {
        self.inner.mask_keys.set_peer_version(
            &self.inner.our_disco,
            &self.inner.our_disco_pub.to_bytes(),
            peer,
            v1,
            v2,
        );
    }

    pub fn set_peer_header_mask(&self, peer: DiscoPublicKey, enabled: bool) {
        self.set_peer_header_mask_version(peer, enabled, false);
    }

    pub fn retain_peer_mask_keys(&self, keep: impl FnMut(&DiscoPublicKey) -> bool) {
        self.inner.mask_keys.retain(keep);
    }
}

impl UdpRelayServerInner {
    #[inline]
    pub(super) fn should_enable_udp_gro(rx_batch_enabled: bool) -> bool {
        rx_batch_enabled
    }

    #[inline]
    fn is_plausible_client_disco_wire(&self, key: &DiscoPublicKey) -> bool {
        let b = key.to_bytes();
        *key != self.our_disco_pub && b != [0u8; 32] && ts_keys::is_canonical_x25519_public(&b)
    }

    #[inline]
    fn is_valid_client_disco(&self, key: &DiscoPublicKey) -> bool {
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

    fn client_addr_allowed_on(&self, rx_socket_idx: usize, from: &SocketAddr) -> bool {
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

    async fn run_pump(
        &self,
        rx_socket_idx: usize,
        mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
    ) {
        #[cfg(any(target_vendor = "apple", target_os = "linux"))]
        if crate::receive_batch::enabled() {
            self.run_pump_batched(rx_socket_idx, shutdown_rx).await;
            return;
        }
        let slot = &self.sockets[rx_socket_idx];
        let mut buf = vec![0u8; RELAY_RECV_BUF + 1];
        let mut errors: u32 = 0;
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            let recv_res = tokio::select! {
                biased;
                res = crate::pktinfo::recv_from_info_flags(&slot.sock, &mut buf) => res,
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                    continue;
                }
            };
            match recv_res {
                Ok((n, raw_from, info, cmsg_truncated, payload_truncated)) => {
                    errors = 0;
                    if cmsg_truncated
                        || payload_truncated
                        || n > RELAY_RECV_BUF
                        || info.gro_stride.is_some()
                    {
                        continue;
                    }
                    let from = canonical_socket_addr(raw_from);
                    let local_ip = sanitize_rx_local_ip(slot.bound_addr.ip(), info.local_ip);
                    self.handle_datagram_on(rx_socket_idx, &mut buf[..n], from, local_ip)
                        .await;
                }
                Err(e) => {
                    errors = errors.saturating_add(1);
                    if errors.is_power_of_two() {
                        tracing::debug!(error = %e, errors, "udp relay server recv error");
                    }
                    let wait_ms = (1u64 << errors.min(10)).min(1000);
                    tokio::select! {
                        _ = shutdown_rx.changed() => {
                            if *shutdown_rx.borrow() {
                                break;
                            }
                        }
                        () = tokio::time::sleep(Duration::from_millis(wait_ms)) => {}
                    }
                }
            }
        }
    }

    #[cfg(any(target_vendor = "apple", target_os = "linux"))]
    async fn run_pump_batched(
        &self,
        rx_socket_idx: usize,
        mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
    ) {
        const MAX_BURST_READS: usize = 4;
        const MAX_BATCH_PKTS: usize = 128;

        let slot = &self.sockets[rx_socket_idx];
        let mut receiver =
            crate::receive_batch::Receiver::with_gro_and_max_datagram(slot.udp_gro, RELAY_RECV_BUF);
        let mut rx_batch: Vec<crate::receive_batch::Datagram> = Vec::with_capacity(MAX_BATCH_PKTS);
        let mut errors: u32 = 0;
        let mut turns: u8 = 0;

        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            rx_batch.clear();
            let mut hit_would_block = false;
            let mut did_read = false;
            let mut recv_err: Option<std::io::Error> = None;
            for _ in 0..MAX_BURST_READS {
                if rx_batch.len() >= MAX_BATCH_PKTS {
                    break;
                }
                match slot.sock.try_io(tokio::io::Interest::READABLE, || {
                    receiver.try_recv_into(&slot.sock, None, &mut rx_batch)
                }) {
                    Ok(0) => {
                        did_read = true;
                        break;
                    }
                    Ok(_) => {
                        did_read = true;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        hit_would_block = true;
                        break;
                    }
                    Err(e) => {
                        recv_err = Some(e);
                        break;
                    }
                }
            }

            if !rx_batch.is_empty() {
                errors = 0;
                self.handle_datagram_batch_on(rx_socket_idx, &mut rx_batch)
                    .await;
                if rx_batch.capacity() > MAX_BATCH_PKTS * 2 {
                    rx_batch.shrink_to(MAX_BATCH_PKTS * 2);
                }
                turns = turns.saturating_add(1);
                if turns >= 16 {
                    turns = 0;
                    tokio::task::yield_now().await;
                }
                continue;
            }

            if let Some(e) = recv_err {
                errors = errors.saturating_add(1);
                if errors.is_power_of_two() {
                    tracing::debug!(error = %e, errors, "udp relay server batched recv error");
                }
                let wait_ms = (1u64 << errors.min(10)).min(1000);
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    () = tokio::time::sleep(Duration::from_millis(wait_ms)) => {}
                }
                continue;
            }

            if !hit_would_block {
                if did_read {
                    errors = 0;
                    turns = turns.saturating_add(1);
                    if turns >= 16 {
                        turns = 0;
                        tokio::task::yield_now().await;
                    }
                }
                continue;
            }
            turns = 0;
            tokio::select! {
                biased;
                r = slot.sock.readable() => {
                    if r.is_err() {
                        errors = errors.saturating_add(1);
                        let wait_ms = (1u64 << errors.min(10)).min(1000);
                        tokio::time::sleep(Duration::from_millis(wait_ms)).await;
                    }
                }
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }
    }

    #[cfg(any(target_vendor = "apple", target_os = "linux"))]
    #[allow(clippy::too_many_arguments)]
    async fn flush_relay_fwd_run(
        &self,
        vni: u32,
        peer_idx: usize,
        dst_socket_idx: usize,
        dst: SocketAddr,
        dst_local_ip: Option<IpAddr>,
        allow_gso: bool,
        pkts: &mut Vec<ts_packet::PacketMut>,
    ) {
        if pkts.is_empty() {
            return;
        }
        if self.only_tcp_443.load(Ordering::Acquire) {
            ts_packet::pool::recycle_batch(pkts.drain(..));
            return;
        }
        let (chosen_idx, egress) = select_egress_socket(&self.sockets, dst_socket_idx, dst);
        if let Some(key) = self.dst_mask_key_for_slot(vni, peer_idx) {
            for pkt in pkts.iter_mut() {
                crate::header_mask::mask_geneve_datagram(&key, pkt.as_mut());
            }
        }
        let mut sent = 0usize;
        let mut cur_local_ip = if chosen_idx == dst_socket_idx {
            dst_local_ip
        } else {
            None
        };
        if pkts.len() > 1 && crate::batch::unconnected_usable() {
            let (n, invalidated, gso_disabled, _) = crate::batch::send_to_from_batch(
                &egress.sock,
                pkts,
                dst,
                cur_local_ip,
                egress.bound_addr,
                allow_gso,
                crate::path::gso::GSO_HEALTHY_PAYLOAD_CAP,
                &self.only_tcp_443,
            )
            .await;
            if invalidated || gso_disabled {
                if invalidated {
                    cur_local_ip = None;
                }
                let mut st = lock_state(&self.state);
                if let Some(sess) = st.sessions_by_vni.get_mut(&vni) {
                    if invalidated && chosen_idx == dst_socket_idx {
                        sess.slots[peer_idx].clear_bound_local_ip(dst);
                    }
                    if gso_disabled {
                        sess.slots[peer_idx].set_bound_gso_disabled(dst, true);
                    }
                }
            }
            sent = n;
        }
        for pkt in &pkts[sent..] {
            if self.only_tcp_443.load(Ordering::Acquire) {
                break;
            }
            if let Ok(true) = crate::pktinfo::send_to_from(
                &egress.sock,
                pkt.as_ref(),
                dst,
                cur_local_ip,
                egress.bound_addr,
            )
            .await
            {
                cur_local_ip = None;
                if chosen_idx == dst_socket_idx {
                    let mut st = lock_state(&self.state);
                    if let Some(sess) = st.sessions_by_vni.get_mut(&vni) {
                        sess.slots[peer_idx].clear_bound_local_ip(dst);
                    }
                }
            }
        }
        ts_packet::pool::recycle_batch(pkts.drain(..));
    }

    #[cfg(all(test, any(target_vendor = "apple", target_os = "linux")))]
    async fn handle_datagram_batch(&self, rx_batch: &mut Vec<crate::receive_batch::Datagram>) {
        self.handle_datagram_batch_on(0, rx_batch).await;
    }

    #[cfg(any(target_vendor = "apple", target_os = "linux"))]
    async fn handle_datagram_batch_on(
        &self,
        rx_socket_idx: usize,
        rx_batch: &mut Vec<crate::receive_batch::Datagram>,
    ) {
        if self.only_tcp_443.load(Ordering::Acquire) {
            for d in rx_batch.drain(..) {
                ts_packet::pool::recycle_packet(d.data);
            }
            return;
        }
        #[derive(Clone, Copy)]
        struct CachedRelayRoute {
            vni: u32,
            from: SocketAddr,
            local_ip: Option<IpAddr>,
            target: Option<(usize, usize, SocketAddr, Option<IpAddr>, bool)>,
        }

        let mut now = Instant::now();
        let bound_ip = self.sockets[rx_socket_idx].bound_addr.ip();
        let mut cached_route: Option<CachedRelayRoute> = None;
        let mut last_addr_allowed: Option<(SocketAddr, bool)> = None;
        let mut last_mask_key: Option<(SocketAddr, Option<crate::header_mask::RxHeaderMaskKeys>)> =
            None;
        let mut active_run: Option<(u32, usize, usize, SocketAddr, Option<IpAddr>, bool)> = None;
        let mut fwd_pkts =
            ts_packet::pool::acquire_packet_vec(rx_batch.len().min(crate::batch::MAX_BATCH));

        for mut dgram in rx_batch.drain(..) {
            if self.only_tcp_443.load(Ordering::Acquire) {
                if active_run.take().is_some() {
                    ts_packet::pool::recycle_batch(fwd_pkts.drain(..));
                }
                ts_packet::pool::recycle_packet(dgram.data);
                continue;
            }
            if dgram.cmsg_truncated || dgram.data.len() > RELAY_RECV_BUF {
                ts_packet::pool::recycle_packet(dgram.data);
                continue;
            }
            let from = canonical_socket_addr(dgram.from);
            let local_ip = sanitize_rx_local_ip(bound_ip, dgram.local_ip);
            let allowed = if let Some((cached_from, ok)) = last_addr_allowed
                && cached_from == from
            {
                ok
            } else {
                let ok = self.client_addr_allowed_on(rx_socket_idx, &from);
                last_addr_allowed = Some((from, ok));
                ok
            };
            if !allowed {
                ts_packet::pool::recycle_packet(dgram.data);
                continue;
            }
            self.try_unmask_geneve_rx(from, dgram.data.as_mut(), Some(&mut last_mask_key));
            let Some((vni, kind, offset)) = disco::geneve_prefix(dgram.data.as_ref()) else {
                ts_packet::pool::recycle_packet(dgram.data);
                continue;
            };
            match kind {
                GeneveKind::Disco { control: true } => {
                    if let Some((rvni, rpeer_idx, rsock_idx, rdst, rlip, rgso)) = active_run.take()
                    {
                        self.flush_relay_fwd_run(
                            rvni, rpeer_idx, rsock_idx, rdst, rlip, rgso, &mut fwd_pkts,
                        )
                        .await;
                    }
                    cached_route = None;
                    last_addr_allowed = None;
                    last_mask_key = None;
                    now = Instant::now();
                    if self.only_tcp_443.load(Ordering::Acquire)
                        || !self.client_addr_allowed_on(rx_socket_idx, &from)
                    {
                        ts_packet::pool::recycle_packet(dgram.data);
                        continue;
                    }
                    self.handle_control_disco_on(
                        rx_socket_idx,
                        &mut dgram.data.as_mut()[offset..],
                        from,
                        local_ip,
                        vni,
                        now,
                    )
                    .await;
                    now = Instant::now();
                    ts_packet::pool::recycle_packet(dgram.data);
                }
                GeneveKind::Disco { control: false } => {
                    if let Some((rvni, rpeer_idx, rsock_idx, rdst, rlip, rgso)) = active_run.take()
                    {
                        self.flush_relay_fwd_run(
                            rvni, rpeer_idx, rsock_idx, rdst, rlip, rgso, &mut fwd_pkts,
                        )
                        .await;
                    }
                    cached_route = None;
                    last_addr_allowed = None;
                    last_mask_key = None;
                    now = Instant::now();
                    if self.only_tcp_443.load(Ordering::Acquire)
                        || !self.client_addr_allowed_on(rx_socket_idx, &from)
                    {
                        ts_packet::pool::recycle_packet(dgram.data);
                        continue;
                    }
                    self.forward_steady_state_on(
                        rx_socket_idx,
                        true,
                        dgram.data.as_ref(),
                        from,
                        local_ip,
                        vni,
                        now,
                    )
                    .await;
                    now = Instant::now();
                    ts_packet::pool::recycle_packet(dgram.data);
                }
                GeneveKind::WireGuard => {
                    if dgram.data.as_ref().get(1).is_none_or(|b| (b & 0xC0) != 0) {
                        ts_packet::pool::recycle_packet(dgram.data);
                        continue;
                    }
                    if fwd_pkts.len() >= crate::batch::MAX_BATCH
                        && let Some((rvni, rpeer_idx, rsock_idx, rdst, rlip, rgso)) =
                            active_run.take()
                    {
                        self.flush_relay_fwd_run(
                            rvni, rpeer_idx, rsock_idx, rdst, rlip, rgso, &mut fwd_pkts,
                        )
                        .await;
                        now = Instant::now();
                        cached_route = None;
                        last_addr_allowed = None;
                        last_mask_key = None;
                        if self.only_tcp_443.load(Ordering::Acquire) {
                            ts_packet::pool::recycle_packet(dgram.data);
                            continue;
                        }
                        let ok = self.client_addr_allowed_on(rx_socket_idx, &from);
                        last_addr_allowed = Some((from, ok));
                        if !ok {
                            ts_packet::pool::recycle_packet(dgram.data);
                            continue;
                        }
                    }
                    let route = if let Some(cached) = cached_route
                        && cached.vni == vni
                        && cached.from == from
                        && cached.local_ip == local_ip
                    {
                        cached.target
                    } else {
                        let target = self.resolve_steady_state_target(
                            rx_socket_idx,
                            false,
                            from,
                            local_ip,
                            vni,
                            now,
                        );
                        cached_route = Some(CachedRelayRoute {
                            vni,
                            from,
                            local_ip,
                            target,
                        });
                        target
                    };
                    let Some((
                        mut peer_idx,
                        mut dst_sock_idx,
                        mut dst,
                        mut dst_local_ip,
                        mut allow_gso,
                    )) = route
                    else {
                        ts_packet::pool::recycle_packet(dgram.data);
                        continue;
                    };
                    let mut run_key = (vni, peer_idx, dst_sock_idx, dst, dst_local_ip, allow_gso);
                    if let Some((rvni, rpeer_idx, rsock_idx, rdst, rlip, rgso)) = active_run
                        && (rvni, rpeer_idx, rsock_idx, rdst, rlip, rgso) != run_key
                    {
                        active_run = None;
                        self.flush_relay_fwd_run(
                            rvni, rpeer_idx, rsock_idx, rdst, rlip, rgso, &mut fwd_pkts,
                        )
                        .await;
                        now = Instant::now();
                        cached_route = None;
                        last_addr_allowed = None;
                        last_mask_key = None;
                        if self.only_tcp_443.load(Ordering::Acquire) {
                            ts_packet::pool::recycle_packet(dgram.data);
                            continue;
                        }
                        let ok = self.client_addr_allowed_on(rx_socket_idx, &from);
                        last_addr_allowed = Some((from, ok));
                        if !ok {
                            ts_packet::pool::recycle_packet(dgram.data);
                            continue;
                        }
                        let fresh = self.resolve_steady_state_target(
                            rx_socket_idx,
                            false,
                            from,
                            local_ip,
                            vni,
                            now,
                        );
                        cached_route = Some(CachedRelayRoute {
                            vni,
                            from,
                            local_ip,
                            target: fresh,
                        });
                        let Some((fp_idx, f_sidx, f_dst, f_lip, f_gso)) = fresh else {
                            ts_packet::pool::recycle_packet(dgram.data);
                            continue;
                        };
                        peer_idx = fp_idx;
                        dst_sock_idx = f_sidx;
                        dst = f_dst;
                        dst_local_ip = f_lip;
                        allow_gso = f_gso;
                        run_key = (vni, peer_idx, dst_sock_idx, dst, dst_local_ip, allow_gso);
                    }
                    active_run = Some(run_key);
                    fwd_pkts.push(dgram.data);
                }
            }
        }
        if let Some((rvni, rpeer_idx, rsock_idx, rdst, rlip, rgso)) = active_run {
            self.flush_relay_fwd_run(rvni, rpeer_idx, rsock_idx, rdst, rlip, rgso, &mut fwd_pkts)
                .await;
        }
        ts_packet::pool::recycle_packet_vec(fwd_pkts);
    }

    async fn handle_datagram_on(
        &self,
        rx_socket_idx: usize,
        datagram: &mut [u8],
        from: SocketAddr,
        local_ip: Option<IpAddr>,
    ) {
        if self.only_tcp_443.load(Ordering::Acquire)
            || !self.client_addr_allowed_on(rx_socket_idx, &from)
        {
            return;
        }
        self.try_unmask_geneve_rx(canonical_socket_addr(from), datagram, None);
        let Some((vni, kind, offset)) = disco::geneve_prefix(datagram) else {
            return;
        };
        let now = Instant::now();
        match kind {
            GeneveKind::Disco { control: true } => {
                self.handle_control_disco_on(
                    rx_socket_idx,
                    &mut datagram[offset..],
                    from,
                    local_ip,
                    vni,
                    now,
                )
                .await;
            }
            GeneveKind::Disco { control: false } => {
                self.forward_steady_state_on(
                    rx_socket_idx,
                    true,
                    datagram,
                    from,
                    local_ip,
                    vni,
                    now,
                )
                .await;
            }
            GeneveKind::WireGuard => {
                // Geneve control (`0x80`) and critical (`0x40`) bits must NEVER be set on forwarded data.
                if datagram.get(1).is_none_or(|b| (b & 0xC0) != 0) {
                    return;
                }
                self.forward_steady_state_on(
                    rx_socket_idx,
                    false,
                    datagram,
                    from,
                    local_ip,
                    vni,
                    now,
                )
                .await;
            }
        }
    }

    /// Prune active allocated VNI sessions whose `[disco_a, disco_b]` client pair no longer
    /// satisfies `keep` (e.g. peer removal/expiry or live `tailscale.com/cap/relay` revocation).
    pub fn retain_sessions(&self, mut keep: impl FnMut([DiscoPublicKey; 2]) -> bool) {
        let mut st = lock_state(&self.state);
        let before = st.sessions_by_vni.len();
        st.sessions_by_vni
            .retain(|_, sess| keep([sess.slots[0].disco, sess.slots[1].disco]));
        if st.sessions_by_vni.len() != before {
            st.prune_aux_tables();
        }
    }

    fn dst_mask_key_for_slot(&self, vni: u32, peer_idx: usize) -> Option<crate::header_mask::HeaderMaskKey> {
        if !self.mask_keys.local_enabled() || !self.mask_keys.has_keys() {
            return None;
        }
        let disco = lock_state(&self.state).sessions_by_vni.get(&vni)?.slots[peer_idx].disco;
        self.mask_keys.tx_key_for(&disco)
    }

    fn try_unmask_geneve_rx(
        &self,
        from: SocketAddr,
        datagram: &mut [u8],
        cache: Option<&mut Option<(SocketAddr, Option<crate::header_mask::RxHeaderMaskKeys>)>>,
    ) {
        self.mask_keys.unmask_geneve_cached(from, datagram, cache, || {
            let mut cands = [None; 4];
            let mut len = 0usize;
            if let Some(list) = lock_state(&self.state).bound_addrs.get(&from) {
                for &d in list.iter().take(cands.len()) {
                    cands[len] = Some(d);
                    len += 1;
                }
            }
            (cands, len)
        });
    }

    #[cfg(test)]
    async fn handle_control_disco(
        &self,
        inner: &mut [u8],
        from: SocketAddr,
        rx_local_ip: Option<IpAddr>,
        vni: u32,
        now: Instant,
    ) {
        self.handle_control_disco_on(0, inner, from, rx_local_ip, vni, now)
            .await;
    }

    async fn handle_control_disco_on(
        &self,
        rx_socket_idx: usize,
        inner: &mut [u8],
        from: SocketAddr,
        rx_local_ip: Option<IpAddr>,
        vni: u32,
        now: Instant,
    ) {
        const MAX_CONTROL_DISCO_LEN: usize = 512;
        if vni == 0 || vni > MAX_VNI || inner.len() > MAX_CONTROL_DISCO_LEN || inner.len() < 62 {
            return;
        }
        // Pre-crypto gate (`P1-2` + `[H-04]` + `[M-10]` + `[M-15]`): verify `vni` belongs to an
        // active session AND the cleartext `sender_pub` matches one of the session's two authorized
        // client disco keys, then enforce the global pre-AEAD Poly1305 ceiling and reuse a cached
        // `SalsaBox` strictly BEFORE running decryption (without touching per-slot or per-client
        // buckets until AEAD proves possession of `sender_pub`'s private key).
        let Some(claimed_sender) = disco::peek_sender_pub(inner) else {
            return;
        };
        if !self.is_plausible_client_disco_wire(&claimed_sender) {
            return;
        }
        let mut rx_nonce = [0u8; 24];
        rx_nonce.copy_from_slice(&inner[38..62]);
        let cached_box = {
            let mut st = lock_state(&self.state);
            let Some(sess) = st.sessions_by_vni.get_mut(&vni) else {
                return;
            };
            if sess.expires_at <= now {
                st.sessions_by_vni.remove(&vni);
                st.prune_aux_tables();
                return;
            }
            let Some(slot_idx) = sess.slot_index(&claimed_sender) else {
                return;
            };
            let from_canon = SocketAddr::new(from.ip().to_canonical(), from.port());
            // Pre-AEAD reserves zero only for the exact AEAD + challenge-verified bound
            // `SocketAddr` (never same-IP different port or unverified `pending` entries).
            let exact_bound = sess.slots[slot_idx].bound.is_some_and(|b| {
                SocketAddr::new(b.addr.ip().to_canonical(), b.addr.port()) == from_canon
            });
            let src_idx = src_pre_aead_slot(&self.src_bucket_hasher, from_canon.ip());
            if exact_bound {
                if !st.bound_src_pre_aead_buckets[src_idx].try_take(now)
                    || !st.global_pre_aead_bucket.try_take(now)
                {
                    return;
                }
            } else {
                if !st.src_pre_aead_buckets[src_idx].try_take(now) {
                    return;
                }
                if st
                    .global_pre_aead_bucket
                    .try_take_with_reserve(now, GLOBAL_UNCONTESTED_PRE_AEAD_RESERVE)
                {
                    if let Some(s) = st.sessions_by_vni.get_mut(&vni) {
                        let _ = s.slots[slot_idx].soft_unbound_pre_aead_bucket.try_take(now);
                    }
                } else {
                    let soft_ready = st.aggregate_soft_unbound_bucket.can_take(now)
                        && st.sessions_by_vni.get_mut(&vni).is_some_and(|s| {
                            s.slots[slot_idx].soft_unbound_pre_aead_bucket.can_take(now)
                        });
                    if !soft_ready
                        || !st
                            .global_pre_aead_bucket
                            .try_take_with_reserve(now, GLOBAL_BOUND_PRE_AEAD_RESERVE)
                    {
                        return;
                    }
                    let _ = st.aggregate_soft_unbound_bucket.try_take(now);
                    if let Some(s) = st.sessions_by_vni.get_mut(&vni) {
                        let _ = s.slots[slot_idx].soft_unbound_pre_aead_bucket.try_take(now);
                    }
                }
            }
            st.disco_boxes.get(&claimed_sender).cloned()
        };
        let cached_box = match cached_box {
            Some(bx) => bx,
            None => {
                if !self.is_valid_client_disco(&claimed_sender) {
                    return;
                }
                let computed = Arc::new(disco::precompute_box(&self.our_disco, &claimed_sender));
                let mut st = lock_state(&self.state);
                if !st
                    .sessions_by_vni
                    .get(&vni)
                    .is_some_and(|s| s.involves(&claimed_sender))
                {
                    return;
                }
                Arc::clone(st.disco_boxes.entry(claimed_sender).or_insert(computed))
            }
        };

        // Verify AEAD AND replay/generation/challenge validity strictly BEFORE charging per-slot /
        // per-client / global post-AEAD control buckets (`[D-M01]`, `[M-15]`, `[M-05]`).
        let msg = match disco::open_with_box(&cached_box, inner) {
            Ok(msg) => msg,
            Err(_) => return,
        };
        match msg {
            Inbound::BindUdpRelayEndpoint { sender, common } => {
                if common.vni != vni || common.generation == 0 {
                    return;
                }
                let (challenge_reply, reply_local_ip) = {
                    let mut st = lock_state(&self.state);
                    let Some(sess) = st.sessions_by_vni.get_mut(&vni) else {
                        return;
                    };
                    if sess.expires_at <= now {
                        st.sessions_by_vni.remove(&vni);
                        st.prune_aux_tables();
                        return;
                    }
                    let Some(idx) = sess.slot_index(&sender) else {
                        return;
                    };
                    {
                        let slot = &mut sess.slots[idx];
                        if common.remote_key != slot.remote_disco {
                            return;
                        }
                        if let Some(bound) = slot.bound
                            && !is_newer_generation(common.generation, bound.generation)
                        {
                            return;
                        }
                        // Reject ANY replay of an already-seen `0x04` XSalsa20 nonce (same- or
                        // cross-source) before debiting `ctrl_bucket` (`[M-15]`, `[H-13]`).
                        if slot.recent_bind_nonces.iter().any(|(n, _)| *n == rx_nonce) {
                            return;
                        }
                        if !slot.ctrl_bucket.can_take(now) {
                            return;
                        }
                    }
                    let client_ok = st
                        .client_ctrl_buckets
                        .entry(claimed_sender)
                        .or_insert_with(|| {
                            TokenBucket::new(CLIENT_CTRL_BURST, CLIENT_CTRL_REFILL_PER_SEC, now)
                        })
                        .can_take(now);
                    if !client_ok || !st.global_ctrl_bucket.can_take(now) {
                        return;
                    }
                    // All three buckets admit this Bind: debit them together so a client/global
                    // rejection cannot consume the per-slot token (and vice versa).
                    {
                        let Some(sess) = st.sessions_by_vni.get_mut(&vni) else {
                            return;
                        };
                        let slot = &mut sess.slots[idx];
                        if !slot.ctrl_bucket.try_take(now) {
                            return;
                        }
                    }
                    if !st
                        .client_ctrl_buckets
                        .get_mut(&claimed_sender)
                        .is_some_and(|b| b.try_take(now))
                    {
                        return;
                    }
                    if !st.global_ctrl_bucket.try_take(now) {
                        return;
                    }
                    let Some(sess) = st.sessions_by_vni.get_mut(&vni) else {
                        return;
                    };
                    let slot = &mut sess.slots[idx];
                    if !slot.recent_bind_nonces.iter().any(|(n, _)| *n == rx_nonce) {
                        if slot.recent_bind_nonces.len() >= MAX_RECENT_BIND_NONCES_PER_SLOT {
                            slot.recent_bind_nonces.pop_front();
                        }
                        slot.recent_bind_nonces.push_back((rx_nonce, from));
                    }
                    let existing_pending = slot.pending.iter_mut().flatten().find(|p| {
                        p.socket_idx == rx_socket_idx
                            && p.addr == from
                            && p.generation == common.generation
                    });
                    let (challenge, use_local_ip) = if let Some(p) = existing_pending {
                        let merged_lip = rx_local_ip.or(p.local_ip);
                        p.local_ip = merged_lip;
                        (p.challenge, merged_lip)
                    } else {
                        let mut c = [0u8; BIND_UDP_RELAY_CHALLENGE_LEN];
                        rand::rng().fill_bytes(&mut c);
                        let target_idx = slot
                            .pending
                            .iter()
                            .position(Option::is_none)
                            .unwrap_or(slot.pending_cursor % MAX_PENDING_CHALLENGES_PER_SLOT);
                        slot.pending[target_idx] = Some(PendingChallenge {
                            socket_idx: rx_socket_idx,
                            addr: from,
                            local_ip: rx_local_ip,
                            generation: common.generation,
                            challenge: c,
                        });
                        slot.pending_cursor = (target_idx + 1) % MAX_PENDING_CHALLENGES_PER_SLOT;
                        (c, rx_local_ip)
                    };
                    (
                        RelayHandshakeCommon {
                            vni,
                            generation: common.generation,
                            remote_key: slot.remote_disco,
                            challenge,
                        },
                        use_local_ip,
                    )
                };

                if let Ok(frame) = disco::seal_relay_bind_challenge_with_box(
                    self.our_disco_pub,
                    &cached_box,
                    challenge_reply,
                ) {
                    if self.only_tcp_443.load(Ordering::Acquire) {
                        return;
                    }
                    let wire = disco::geneve_encap_disco(vni, true, &frame);
                    let reply_slot = self.sockets.get(rx_socket_idx).unwrap_or(&self.sockets[0]);
                    drop(
                        crate::pktinfo::send_to_from(
                            &reply_slot.sock,
                            &wire,
                            from,
                            reply_local_ip,
                            reply_slot.bound_addr,
                        )
                        .await,
                    );
                }
            }
            Inbound::BindUdpRelayEndpointAnswer { sender, common } => {
                if common.vni != vni || common.generation == 0 {
                    return;
                }
                let mut st = lock_state(&self.state);
                let Some(sess) = st.sessions_by_vni.get_mut(&vni) else {
                    return;
                };
                if sess.expires_at <= now {
                    st.sessions_by_vni.remove(&vni);
                    st.prune_aux_tables();
                    return;
                }
                let Some(idx) = sess.slot_index(&sender) else {
                    return;
                };
                let matched_idx = {
                    let slot = &sess.slots[idx];
                    if common.remote_key != slot.remote_disco {
                        return;
                    }
                    if let Some(bound) = slot.bound
                        && !is_newer_generation(common.generation, bound.generation)
                        && !(common.generation == bound.generation
                            && bound.addr == from
                            && bound.socket_idx == rx_socket_idx)
                    {
                        return;
                    }
                    slot.pending.iter().position(|entry| {
                        entry.is_some_and(|p| {
                            p.socket_idx == rx_socket_idx
                                && p.addr == from
                                && p.generation == common.generation
                                && ct_eq_32(&p.challenge, &common.challenge)
                        })
                    })
                };
                let Some(pidx) = matched_idx else {
                    return;
                };
                if !sess.slots[idx].answer_ctrl_bucket.try_take(now) {
                    return;
                }
                let slot = &mut sess.slots[idx];
                if let Some(p) = slot.pending[pidx].take() {
                    let prev_bound = slot.bound_addr();
                    let bound_disco = slot.disco;
                    slot.set_bound_peer_on_socket(
                        p.socket_idx,
                        p.addr,
                        rx_local_ip.or(p.local_ip),
                        p.generation,
                    );
                    if sess.both_bound() {
                        sess.expires_at = now + sess.steady_state_lifetime;
                    }
                    if prev_bound != Some(p.addr) {
                        st.rebuild_bound_addrs();
                    } else {
                        let entry = st.bound_addrs.entry(canonical_socket_addr(p.addr)).or_default();
                        if !entry.contains(&bound_disco) {
                            entry.push(bound_disco);
                        }
                    }
                    tracing::debug!(
                        %from,
                        vni,
                        slot = idx,
                        socket_idx = p.socket_idx,
                        "udp relay server: client bound to endpoint"
                    );
                }
            }
            _ => {}
        }
    }

    #[cfg(any(target_vendor = "apple", target_os = "linux"))]
    fn resolve_steady_state_target(
        &self,
        rx_socket_idx: usize,
        is_disco: bool,
        from: SocketAddr,
        rx_local_ip: Option<IpAddr>,
        vni: u32,
        now: Instant,
    ) -> Option<(usize, usize, SocketAddr, Option<IpAddr>, bool)> {
        self.resolve_steady_state_target_full(
            rx_socket_idx,
            is_disco,
            0,
            from,
            rx_local_ip,
            vni,
            now,
        )
        .map(|(peer_idx, peer_sock_idx, peer_addr, peer_lip, allow_gso, _)| {
            (peer_idx, peer_sock_idx, peer_addr, peer_lip, allow_gso)
        })
    }

    #[allow(clippy::type_complexity, clippy::too_many_arguments)]
    fn resolve_steady_state_target_full(
        &self,
        rx_socket_idx: usize,
        is_disco: bool,
        datagram_len: usize,
        from: SocketAddr,
        rx_local_ip: Option<IpAddr>,
        vni: u32,
        now: Instant,
    ) -> Option<(
        usize,
        usize,
        SocketAddr,
        Option<IpAddr>,
        bool,
        Option<(usize, Option<IpAddr>)>,
    )> {
        let mut st = lock_state(&self.state);
        let sess = st.sessions_by_vni.get_mut(&vni)?;
        if sess.expires_at <= now {
            st.sessions_by_vni.remove(&vni);
            st.prune_aux_tables();
            return None;
        }
        let src_idx = if sess.slots[0].bound_addr() == Some(from) {
            0
        } else if sess.slots[1].bound_addr() == Some(from) {
            1
        } else {
            return None;
        };
        // `BoundPeer` (`socket_idx`, `addr`, `local_ip`, `gso_disabled`) is NEVER mutated by
        // unauthenticated steady-state frames (`F1`); record only a size- and count-bounded
        // `recent_alt_disco` mirror hint when a bound client probes an alternate server port with
        // a compact (`<= 520 B`) non-control Disco frame (`R2-3`).
        if is_disco
            && datagram_len <= MAX_ALT_DISCO_DATAGRAM_LEN
            && rx_socket_idx < self.sockets.len()
            && sess.slots[src_idx]
                .bound
                .is_some_and(|b| b.socket_idx != rx_socket_idx)
        {
            sess.slots[src_idx].recent_alt_disco =
                Some((rx_socket_idx, rx_local_ip, now, MAX_ALT_DISCO_MIRRORS));
        }
        let peer_idx = 1 - src_idx;
        let (peer_sock_idx, peer_addr, peer_lip, allow_gso) =
            sess.slots[peer_idx].bound_socket_target_with_gso()?;
        let alt_disco = if is_disco && datagram_len <= MAX_ALT_DISCO_DATAGRAM_LEN {
            match sess.slots[peer_idx].recent_alt_disco {
                Some((alt_idx, alt_lip, ts, rem))
                    if rem > 0
                        && alt_idx != peer_sock_idx
                        && alt_idx < self.sockets.len()
                        && now.saturating_duration_since(ts) <= RECENT_ALT_DISCO_TTL =>
                {
                    let next_rem = rem - 1;
                    sess.slots[peer_idx].recent_alt_disco =
                        (next_rem > 0).then_some((alt_idx, alt_lip, ts, next_rem));
                    Some((alt_idx, alt_lip))
                }
                Some(_) => {
                    sess.slots[peer_idx].recent_alt_disco = None;
                    None
                }
                None => None,
            }
        } else {
            None
        };
        sess.expires_at = now + sess.steady_state_lifetime;
        Some((
            peer_idx,
            peer_sock_idx,
            peer_addr,
            peer_lip,
            allow_gso,
            alt_disco,
        ))
    }

    #[cfg(test)]
    async fn forward_steady_state(
        &self,
        datagram: &[u8],
        from: SocketAddr,
        rx_local_ip: Option<IpAddr>,
        vni: u32,
        now: Instant,
    ) {
        let is_disco = matches!(
            disco::geneve_prefix(datagram),
            Some((_, GeneveKind::Disco { control: false }, _))
        );
        self.forward_steady_state_on(0, is_disco, datagram, from, rx_local_ip, vni, now)
            .await;
    }

    #[allow(clippy::too_many_arguments)]
    async fn forward_steady_state_on(
        &self,
        rx_socket_idx: usize,
        is_disco: bool,
        datagram: &[u8],
        from: SocketAddr,
        rx_local_ip: Option<IpAddr>,
        vni: u32,
        now: Instant,
    ) {
        if self.only_tcp_443.load(Ordering::Acquire) {
            return;
        }
        let Some((peer_idx, dst_socket_idx, dst, dst_local_ip, _, alt_disco)) = self
            .resolve_steady_state_target_full(
                rx_socket_idx,
                is_disco,
                datagram.len(),
                from,
                rx_local_ip,
                vni,
                now,
            )
        else {
            return;
        };
        if self.only_tcp_443.load(Ordering::Acquire) {
            return;
        }
        let (chosen_idx, egress) = select_egress_socket(&self.sockets, dst_socket_idx, dst);
        let mut masked_stack = [0u8; 2048];
        let wire_dgram = if datagram.len() <= masked_stack.len()
            && let Some(key) = self.dst_mask_key_for_slot(vni, peer_idx)
        {
            masked_stack[..datagram.len()].copy_from_slice(datagram);
            crate::header_mask::mask_geneve_datagram(&key, &mut masked_stack[..datagram.len()]);
            &masked_stack[..datagram.len()]
        } else {
            datagram
        };
        let eff_local_ip = if chosen_idx == dst_socket_idx {
            dst_local_ip
        } else {
            None
        };
        if let Ok(true) = crate::pktinfo::send_to_from(
            &egress.sock,
            wire_dgram,
            dst,
            eff_local_ip,
            egress.bound_addr,
        )
        .await
            && chosen_idx == dst_socket_idx
        {
            let mut st = lock_state(&self.state);
            if let Some(sess) = st.sessions_by_vni.get_mut(&vni) {
                sess.slots[peer_idx].clear_bound_local_ip(dst);
            }
        }
        if let Some((alt_idx, alt_lip)) = alt_disco
            && !self.only_tcp_443.load(Ordering::Acquire)
        {
            let (chosen_alt, alt_egress) = select_egress_socket(&self.sockets, alt_idx, dst);
            if chosen_alt != chosen_idx {
                let eff_alt_lip = if chosen_alt == alt_idx { alt_lip } else { None };
                drop(
                    crate::pktinfo::send_to_from(
                        &alt_egress.sock,
                        wire_dgram,
                        dst,
                        eff_alt_lip,
                        alt_egress.bound_addr,
                    )
                    .await,
                );
            }
        }
    }
}

impl Drop for UdpRelayServer {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        let handles = self.pumps.lock().unwrap_or_else(|p| p.into_inner());
        for handle in handles.iter() {
            handle.abort();
        }
    }
}

fn bind_relay_socket(port: u16, enable_ipv6: bool) -> std::io::Result<UdpSocket> {
    if enable_ipv6 {
        let v6 = SocketAddr::from((Ipv6Addr::UNSPECIFIED, port));
        if let Ok(sock) = bind_exact_relay_socket(v6) {
            return Ok(sock);
        }
    }
    let v4 = SocketAddr::from((Ipv4Addr::UNSPECIFIED, port));
    bind_exact_relay_socket(v4)
}

fn bind_exact_relay_socket(addr: SocketAddr) -> std::io::Result<UdpSocket> {
    let domain = socket2::Domain::for_address(addr);
    let s = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    if addr.is_ipv6() {
        s.set_only_v6(false)?;
    }
    try_set_so_mark(&s);
    s.set_nonblocking(true)?;
    s.bind(&addr.into())?;
    UdpSocket::from_std(s.into())
}

#[cfg(test)]
#[path = "relay_server_tests.rs"]
mod tests;
