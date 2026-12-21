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
    relay::{MAX_RELAY_ADDR_PORTS, RelayServerEndpoint},
    sock::{canonical_socket_addr, try_set_so_mark, tune_socket_buffers},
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
const SLOT_PRE_AEAD_BURST: u32 = 512;
const SLOT_PRE_AEAD_REFILL_PER_SEC: u32 = 256;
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
    addr: SocketAddr,
    local_ip: Option<IpAddr>,
    generation: u32,
    challenge: [u8; BIND_UDP_RELAY_CHALLENGE_LEN],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BoundPeer {
    addr: SocketAddr,
    local_ip: Option<IpAddr>,
    generation: u32,
}

#[derive(Debug, Clone)]
struct ClientSlot {
    disco: DiscoPublicKey,
    remote_disco: DiscoPublicKey,
    bound: Option<BoundPeer>,
    pending: [Option<PendingChallenge>; MAX_PENDING_CHALLENGES_PER_SLOT],
    pending_cursor: usize,
    ctrl_bucket: TokenBucket,
    answer_ctrl_bucket: TokenBucket,
    pre_aead_bucket: TokenBucket,
    unbound_pre_aead_bucket: TokenBucket,
    recent_bind_nonces: VecDeque<([u8; 24], SocketAddr)>,
}

impl ClientSlot {
    fn new(disco: DiscoPublicKey, remote_disco: DiscoPublicKey, now: Instant) -> Self {
        Self {
            disco,
            remote_disco,
            bound: None,
            pending: [None; MAX_PENDING_CHALLENGES_PER_SLOT],
            pending_cursor: 0,
            ctrl_bucket: TokenBucket::new(SLOT_CTRL_BURST, SLOT_CTRL_REFILL_PER_SEC, now),
            answer_ctrl_bucket: TokenBucket::new(
                SLOT_ANSWER_CTRL_BURST,
                SLOT_ANSWER_CTRL_REFILL_PER_SEC,
                now,
            ),
            pre_aead_bucket: TokenBucket::new(
                SLOT_PRE_AEAD_BURST,
                SLOT_PRE_AEAD_REFILL_PER_SEC,
                now,
            ),
            unbound_pre_aead_bucket: TokenBucket::new(1_024, 512, now),
            recent_bind_nonces: VecDeque::with_capacity(MAX_RECENT_BIND_NONCES_PER_SLOT),
        }
    }

    fn bound_addr(&self) -> Option<SocketAddr> {
        self.bound.map(|b| b.addr)
    }

    fn bound_target(&self) -> Option<(SocketAddr, Option<IpAddr>)> {
        self.bound.map(|b| (b.addr, b.local_ip))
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

    fn try_take(&mut self, now: Instant) -> bool {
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
        if self.millitokens < 1000 {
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
    client_ctrl_buckets: HashMap<DiscoPublicKey, TokenBucket>,
    disco_boxes: HashMap<DiscoPublicKey, Arc<ts_disco_protocol::SalsaBox>>,
    src_pre_aead_buckets: Vec<TokenBucket>,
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

    fn prune_aux_tables(&mut self) {
        let mut live = std::collections::HashSet::with_capacity(self.sessions_by_vni.len() * 2);
        for sess in self.sessions_by_vni.values() {
            live.insert(sess.slots[0].disco);
            live.insert(sess.slots[1].disco);
        }
        self.client_ctrl_buckets.retain(|k, _| live.contains(k));
        self.disco_boxes.retain(|k, _| live.contains(k));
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
/// receive pump (`[H-03]`), avoiding any `Arc<UdpRelayServer>` self-reference cycle so dropping the
/// last outer `Arc<UdpRelayServer>` always runs `Drop` and releases the UDP port immediately.
struct UdpRelayServerInner {
    sock: Arc<UdpSocket>,
    bound_addr: SocketAddr,
    our_disco: DiscoPrivateKey,
    dynamic_ips: DynamicRelayIps,
    local_self_ips: Mutex<Option<DynamicRelayIps>>,
    cached_self_ips: Mutex<(Option<Instant>, Vec<IpAddr>)>,
    src_bucket_hasher: std::collections::hash_map::RandomState,
    allow_loopback: AtomicBool,
    allow_private_addrs: AtomicBool,
    only_tcp_443: AtomicBool,
    has_private_static_endpoints: AtomicBool,
    state: Arc<Mutex<RelayServerState>>,
}

/// Built-in Geneve UDP Peer Relay server.
pub struct UdpRelayServer {
    inner: Arc<UdpRelayServerInner>,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    pump: Mutex<Option<JoinHandle<()>>>,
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
        let sock = bind_relay_socket(port, enable_ipv6)?;
        Self::from_bound_socket(sock, our_disco, static_endpoints, dynamic_ips)
    }

    /// Bind a UDP relay server on an explicit `bind_addr` (used by localhost unit tests).
    pub async fn bind_on(
        bind_addr: SocketAddr,
        our_disco: DiscoPrivateKey,
        static_endpoints: Vec<SocketAddr>,
        dynamic_ips: DynamicRelayIps,
    ) -> std::io::Result<Arc<Self>> {
        let sock = bind_exact_relay_socket(bind_addr)?;
        Self::from_bound_socket(sock, our_disco, static_endpoints, dynamic_ips)
    }

    fn from_bound_socket(
        sock: UdpSocket,
        our_disco: DiscoPrivateKey,
        static_endpoints: Vec<SocketAddr>,
        dynamic_ips: DynamicRelayIps,
    ) -> std::io::Result<Arc<Self>> {
        tune_socket_buffers(&sock);
        let bound_addr = sock.local_addr()?;
        crate::pktinfo::enable_pktinfo(&sock, bound_addr.is_ipv6());
        let is_loopback = bound_addr.ip().to_canonical().is_loopback();
        let has_private_static = static_endpoints.iter().any(|ep| is_private_or_ula(ep.ip()));
        let inner = Arc::new(UdpRelayServerInner {
            sock: Arc::new(sock),
            bound_addr,
            our_disco,
            dynamic_ips,
            local_self_ips: Mutex::new(None),
            cached_self_ips: Mutex::new((None, Vec::new())),
            src_bucket_hasher: std::collections::hash_map::RandomState::new(),
            allow_loopback: AtomicBool::new(is_loopback),
            allow_private_addrs: AtomicBool::new(false),
            only_tcp_443: AtomicBool::new(false),
            has_private_static_endpoints: AtomicBool::new(has_private_static),
            state: Arc::new(Mutex::new(RelayServerState::new(static_endpoints))),
        });
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let runner = Arc::clone(&inner);
        let handle = tokio::spawn(async move {
            runner.run_pump(shutdown_rx).await;
        });
        let srv = Arc::new(Self {
            inner,
            shutdown_tx,
            pump: Mutex::new(Some(handle)),
        });
        Ok(srv)
    }

    /// Gracefully stop the background Geneve pump task and await its completion so the bound UDP
    /// port is guaranteed closed and immediately rebindable before returning (`[H-03]`).
    pub async fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        let handle = self.pump.lock().unwrap_or_else(|p| p.into_inner()).take();
        if let Some(h) = handle {
            h.abort();
            drop(h.await);
        }
    }

    /// Local `SocketAddr` the relay UDP socket is bound to.
    pub fn local_addr(&self) -> SocketAddr {
        self.inner.bound_addr
    }

    /// Bound UDP port of this relay server.
    pub fn port(&self) -> u16 {
        self.inner.bound_addr.port()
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

    #[cfg(test)]
    pub(crate) fn allow_loopback_for_test(&self) {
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
}

impl UdpRelayServerInner {
    pub(crate) fn allocate_endpoint_at(
        &self,
        client_disco: [DiscoPublicKey; 2],
        now: Instant,
    ) -> Option<RelayServerEndpoint> {
        let [a, b] = client_disco;
        let our_pub = self.our_disco.public_key();
        if self.only_tcp_443.load(Ordering::Acquire)
            || a == b
            || a == our_pub
            || b == our_pub
            || !ts_keys::is_contributory_x25519_public(&a.to_bytes())
            || !ts_keys::is_contributory_x25519_public(&b.to_bytes())
            || ts_keys::is_same_x25519_shared_secret_as_self(
                &self.our_disco.to_bytes(),
                &a.to_bytes(),
            )
            || ts_keys::is_same_x25519_shared_secret_as_self(
                &self.our_disco.to_bytes(),
                &b.to_bytes(),
            )
        {
            return None;
        }
        let port = self.bound_addr.port();
        let sends_v6 = self.bound_addr.is_ipv6();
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

        let addr_ports = compute_advertised_addrs(
            &st.static_endpoints,
            &dyn_ips,
            port,
            sends_v6,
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

        // Enforce per-pair quota (`MAX_RELAY_SESSIONS_PER_PAIR`) BEFORE per-client quota so one
        // malicious peer repeatedly requesting allocations for `{attacker, victim}` evicts its own
        // older `{attacker, victim}` session rather than exhausting victim's 32-session budget.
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
            } else {
                break;
            }
        }

        if st.sessions_by_vni.len() >= MAX_RELAY_SESSIONS {
            tracing::warn!(
                max = MAX_RELAY_SESSIONS,
                "udp relay server: global session table full; refusing allocation"
            );
            return None;
        }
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
            server_disco: self.our_disco.public_key(),
            client_disco,
            lamport_id,
            vni,
            bind_lifetime: DEFAULT_RELAY_BIND_LIFETIME,
            steady_state_lifetime: DEFAULT_RELAY_STEADY_STATE_LIFETIME,
            addr_ports,
        })
    }

    fn client_addr_allowed(&self, from: &SocketAddr) -> bool {
        let addr = canonical_socket_addr(*from);
        if addr.port() == 0 {
            return false;
        }
        let bound = canonical_socket_addr(self.bound_addr);
        if addr.port() == bound.port() {
            if !bound.ip().is_unspecified() && addr.ip() == bound.ip() {
                return false;
            }
            if bound.ip().is_unspecified() {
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
        }
        let allow_loopback = self.allow_loopback.load(Ordering::Relaxed);
        let allow_private = self.allow_private_addrs.load(Ordering::Relaxed)
            || self.has_private_static_endpoints.load(Ordering::Relaxed);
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
                if !self.bound_addr.is_ipv6() {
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

    async fn run_pump(&self, mut shutdown_rx: tokio::sync::watch::Receiver<bool>) {
        let mut buf = vec![0u8; RELAY_RECV_BUF];
        let mut errors: u32 = 0;
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            let recv_res = tokio::select! {
                biased;
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                    continue;
                }
                res = crate::pktinfo::recv_from(&self.sock, &mut buf) => res,
            };
            match recv_res {
                Ok((n, raw_from, local_ip)) => {
                    errors = 0;
                    let from = canonical_socket_addr(raw_from);
                    let local_ip = sanitize_rx_local_ip(self.bound_addr.ip(), local_ip);
                    self.handle_datagram(&mut buf[..n], from, local_ip).await;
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

    async fn handle_datagram(
        &self,
        datagram: &mut [u8],
        from: SocketAddr,
        local_ip: Option<IpAddr>,
    ) {
        if self.only_tcp_443.load(Ordering::Acquire) {
            return;
        }
        let Some((vni, kind, offset)) = disco::geneve_prefix(datagram) else {
            return;
        };
        if !self.client_addr_allowed(&from) {
            return;
        }
        let now = Instant::now();
        match kind {
            GeneveKind::Disco { control: true } => {
                self.handle_control_disco(&mut datagram[offset..], from, local_ip, vni, now)
                    .await;
            }
            GeneveKind::Disco { control: false } => {
                self.forward_steady_state(datagram, from, local_ip, vni, now)
                    .await;
            }
            GeneveKind::WireGuard => {
                // Geneve control (`0x80`) and critical (`0x40`) bits must NEVER be set on forwarded data.
                if datagram.get(1).is_none_or(|b| (b & 0xC0) != 0) {
                    return;
                }
                self.forward_steady_state(datagram, from, local_ip, vni, now)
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

    async fn handle_control_disco(
        &self,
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
        if claimed_sender == self.our_disco.public_key()
            || !ts_keys::is_contributory_x25519_public(&claimed_sender.to_bytes())
            || ts_keys::is_same_x25519_shared_secret_as_self(
                &self.our_disco.to_bytes(),
                &claimed_sender.to_bytes(),
            )
        {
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
            let from_ip = from.ip().to_canonical();
            // Pre-AEAD only exempts IPs already proven via an AEAD + challenge-verified `bound`
            // address (never unverified `pending` entries), and never debits per-slot or shared
            // verified-source buckets before AEAD (`[H-08]`).
            let bound_slot_ip = sess.slots[slot_idx]
                .bound
                .is_some_and(|b| b.addr.ip().to_canonical() == from_ip);
            if bound_slot_ip {
                // Dedicated per-slot pre-AEAD ceiling keeps one bound slot (or spoofed bound IP)
                // from exhausting the global `32,768/s` pre-AEAD bucket (`[H-07]`).
                if !sess.slots[slot_idx].pre_aead_bucket.try_take(now) {
                    return;
                }
            } else {
                let src_idx = src_pre_aead_slot(&self.src_bucket_hasher, from_ip);
                if !st.src_pre_aead_buckets[src_idx].try_take(now) {
                    return;
                }
                if !st
                    .sessions_by_vni
                    .get_mut(&vni)
                    .is_some_and(|s| s.slots[slot_idx].unbound_pre_aead_bucket.try_take(now))
                {
                    return;
                }
            }
            if !st.global_pre_aead_bucket.try_take(now) {
                return;
            }
            st.disco_boxes.get(&claimed_sender).cloned()
        };
        let cached_box = match cached_box {
            Some(bx) => bx,
            None => {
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
                            && common.generation <= bound.generation
                        {
                            return;
                        }
                        // Reject ANY replay of an already-seen `0x04` XSalsa20 nonce (same- or
                        // cross-source) before debiting `ctrl_bucket` (`[M-15]`, `[H-13]`).
                        if slot.recent_bind_nonces.iter().any(|(n, _)| *n == rx_nonce) {
                            return;
                        }
                        if !slot.ctrl_bucket.try_take(now) {
                            return;
                        }
                    }
                    let client_ok = st
                        .client_ctrl_buckets
                        .entry(claimed_sender)
                        .or_insert_with(|| {
                            TokenBucket::new(CLIENT_CTRL_BURST, CLIENT_CTRL_REFILL_PER_SEC, now)
                        })
                        .try_take(now);
                    if !client_ok || !st.global_ctrl_bucket.try_take(now) {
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
                    let existing_pending = slot
                        .pending
                        .iter_mut()
                        .flatten()
                        .find(|p| p.addr == from && p.generation == common.generation);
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

                if let Ok(frame) =
                    disco::seal_relay_bind_challenge(&self.our_disco, &sender, challenge_reply)
                {
                    if self.only_tcp_443.load(Ordering::Acquire) {
                        return;
                    }
                    let wire = disco::geneve_encap_disco(vni, true, &frame);
                    drop(
                        crate::pktinfo::send_to_from(
                            &self.sock,
                            &wire,
                            from,
                            reply_local_ip,
                            self.bound_addr,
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
                        && (common.generation < bound.generation
                            || (common.generation == bound.generation && bound.addr != from))
                    {
                        return;
                    }
                    slot.pending.iter().position(|entry| {
                        entry.is_some_and(|p| {
                            p.addr == from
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
                    slot.bound = Some(BoundPeer {
                        addr: p.addr,
                        local_ip: rx_local_ip.or(p.local_ip),
                        generation: p.generation,
                    });
                    // Only promote session TTL to `steady_state_lifetime` (`300s`) once BOTH
                    // authorized clients have completed their 3-way bind (`H-3c` + `[H-04]`); a
                    // unilateral bind never extends `expires_at` past the initial bind deadline.
                    if sess.both_bound() {
                        sess.expires_at = now + sess.steady_state_lifetime;
                    }
                    tracing::debug!(
                        %from,
                        vni,
                        slot = idx,
                        "udp relay server: client bound to endpoint"
                    );
                }
            }
            _ => {}
        }
    }

    async fn forward_steady_state(
        &self,
        datagram: &[u8],
        from: SocketAddr,
        rx_local_ip: Option<IpAddr>,
        vni: u32,
        now: Instant,
    ) {
        if self.only_tcp_443.load(Ordering::Acquire) {
            return;
        }
        let (peer_idx, dst, dst_local_ip) = {
            let mut st = lock_state(&self.state);
            let Some(sess) = st.sessions_by_vni.get_mut(&vni) else {
                return;
            };
            if sess.expires_at <= now {
                st.sessions_by_vni.remove(&vni);
                st.prune_aux_tables();
                return;
            }
            let src_idx = if sess.slots[0].bound_addr() == Some(from) {
                0
            } else if sess.slots[1].bound_addr() == Some(from) {
                1
            } else {
                return;
            };
            if let Some(lip) = rx_local_ip
                && let Some(ref mut b) = sess.slots[src_idx].bound
                && b.local_ip.is_none()
            {
                b.local_ip = Some(lip);
            }
            let peer_idx = 1 - src_idx;
            let Some((peer_addr, peer_lip)) = sess.slots[peer_idx].bound_target() else {
                return;
            };
            sess.expires_at = now + sess.steady_state_lifetime;
            (peer_idx, peer_addr, peer_lip)
        };
        if self.only_tcp_443.load(Ordering::Acquire) {
            return;
        }
        if let Ok(true) =
            crate::pktinfo::send_to_from(&self.sock, datagram, dst, dst_local_ip, self.bound_addr)
                .await
        {
            let mut st = lock_state(&self.state);
            if let Some(sess) = st.sessions_by_vni.get_mut(&vni) {
                sess.slots[peer_idx].clear_bound_local_ip(dst);
            }
        }
    }
}

impl Drop for UdpRelayServer {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.pump.lock().unwrap_or_else(|p| p.into_inner()).take() {
            handle.abort();
        }
    }
}

fn compute_advertised_addrs(
    static_endpoints: &[SocketAddr],
    dynamic_ips: &[IpAddr],
    port: u16,
    sends_v6: bool,
    allow_loopback: bool,
    allow_private_dynamic: bool,
) -> Vec<SocketAddr> {
    let mut out = Vec::with_capacity(MAX_RELAY_ADDR_PORTS);
    let using_dynamic = static_endpoints.is_empty();
    let candidates: Box<dyn Iterator<Item = SocketAddr> + '_> = if !using_dynamic {
        Box::new(static_endpoints.iter().copied())
    } else {
        Box::new(
            dynamic_ips
                .iter()
                .copied()
                .map(move |ip| SocketAddr::new(ip, port)),
        )
    };

    for raw in candidates {
        let addr = canonical_socket_addr(raw);
        if addr.port() == 0 {
            continue;
        }
        let usable = match addr.ip() {
            IpAddr::V4(v4) => {
                let oct = v4.octets();
                !v4.is_unspecified()
                    && !v4.is_multicast()
                    && !v4.is_broadcast()
                    && !v4.is_link_local()
                    && oct[0] != 0
                    && oct[0] < 240
                    && oct != [168, 63, 129, 16]
                    && oct != [100, 100, 100, 100]
                    && !crate::local_addrs::is_tailscale_ip(IpAddr::V4(v4))
                    && (!v4.is_loopback() || allow_loopback)
                    && (!using_dynamic || allow_private_dynamic || !v4.is_private())
            }
            IpAddr::V6(v6) => {
                let is_ula = (v6.segments()[0] & 0xfe00) == 0xfc00;
                sends_v6
                    && !v6.is_unspecified()
                    && !v6.is_multicast()
                    && !v6.is_unicast_link_local()
                    && !crate::local_addrs::is_forbidden_v6_special(v6)
                    && (!v6.is_loopback() || allow_loopback)
                    && (!using_dynamic || allow_private_dynamic || !is_ula)
            }
        };
        if usable && !out.contains(&addr) {
            out.push(addr);
            if out.len() >= MAX_RELAY_ADDR_PORTS {
                break;
            }
        }
    }
    out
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
mod tests {
    use super::*;
    use crate::{DerpSource, MagicSock, RelayedDisco};
    use ts_capability::CapabilityVersion;
    use ts_keys::NodePrivateKey;

    #[tokio::test]
    async fn allocate_enforces_distinct_clients_monotonic_lamport_and_expiry() {
        let srv_disco = DiscoPrivateKey::random();
        let srv = UdpRelayServer::bind_on(
            "127.0.0.1:0".parse().unwrap(),
            srv_disco.clone(),
            Vec::new(),
            Arc::new(|| vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
        )
        .await
        .unwrap();

        let k1 = DiscoPrivateKey::random().public_key();
        let k2 = DiscoPrivateKey::random().public_key();
        assert!(
            srv.allocate_endpoint([k1, k1]).is_none(),
            "identical client keys must be rejected"
        );

        let t0 = Instant::now();
        let ep1 = srv.allocate_endpoint_at([k1, k2], t0).unwrap();
        let ep2 = srv.allocate_endpoint_at([k1, k2], t0).unwrap();
        assert!(ep2.lamport_id > ep1.lamport_id);
        assert_ne!(ep1.vni, ep2.vni);
        assert_eq!(ep1.server_disco, srv_disco.public_key());
        assert_eq!(srv.active_session_count(), 2);

        // Advance past bind lifetime: next allocation GCs the two unbound sessions.
        let t_expired = t0 + DEFAULT_RELAY_BIND_LIFETIME + Duration::from_secs(1);
        let k3 = DiscoPrivateKey::random().public_key();
        let _ep3 = srv.allocate_endpoint_at([k1, k3], t_expired).unwrap();
        let mut st = lock_state(&srv.inner.state);
        st.gc_expired(t_expired);
        assert_eq!(st.sessions_by_vni.len(), 1);
    }

    #[tokio::test]
    async fn full_three_way_bind_and_bidirectional_wireguard_forwarding_between_two_magicsocks() {
        let _guard = crate::sock::tests::counter_test_guard().await;
        let srv_disco = DiscoPrivateKey::random();
        let srv = UdpRelayServer::bind_on(
            "127.0.0.1:0".parse().unwrap(),
            srv_disco,
            Vec::new(),
            Arc::new(|| vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
        )
        .await
        .unwrap();

        let a_disco = DiscoPrivateKey::random();
        let a_node = NodePrivateKey::random().public_key();
        let b_disco = DiscoPrivateKey::random();
        let b_node = NodePrivateKey::random().public_key();

        let sock_a = Arc::new(
            MagicSock::bind("127.0.0.1:0".parse().unwrap(), a_disco.clone(), a_node)
                .await
                .unwrap()
                .with_binding_verifier(Arc::new(|_, _| true))
                .with_peer_cap_version(Arc::new(|_| Some(CapabilityVersion::CURRENT))),
        );
        let sock_b = Arc::new(
            MagicSock::bind("127.0.0.1:0".parse().unwrap(), b_disco.clone(), b_node)
                .await
                .unwrap()
                .with_binding_verifier(Arc::new(|_, _| true))
                .with_peer_cap_version(Arc::new(|_| Some(CapabilityVersion::CURRENT))),
        );
        sock_a.allow_loopback_relay();
        sock_b.allow_loopback_relay();

        // Allocate a relay endpoint for [A, B] on the real UdpRelayServer.
        let ep = srv
            .allocate_endpoint([a_disco.public_key(), b_disco.public_key()])
            .expect("relay endpoint allocated");
        assert_eq!(ep.addr_ports, vec![srv.local_addr()]);

        // Drive the background recv loops on both MagicSocks so they complete the 3-way bind
        // handshake + relayed Disco Ping/Pong through `srv` and deliver WireGuard payloads.
        let (a_rx_tx, mut a_rx) = tokio::sync::mpsc::unbounded_channel();
        let (b_rx_tx, mut b_rx) = tokio::sync::mpsc::unbounded_channel();
        let pump_a = {
            let s = Arc::clone(&sock_a);
            tokio::spawn(async move {
                while let Ok(Some(pkt)) = s.recv_data().await {
                    if a_rx_tx.send(pkt).is_err() {
                        break;
                    }
                }
            })
        };
        let pump_b = {
            let s = Arc::clone(&sock_b);
            tokio::spawn(async move {
                while let Ok(Some(pkt)) = s.recv_data().await {
                    if b_rx_tx.send(pkt).is_err() {
                        break;
                    }
                }
            })
        };

        // Simulate A and B each receiving `CallMeMaybeVia` over DERP for the allocated endpoint.
        let mut via_for_a = disco::seal_call_me_maybe_via(&b_disco, &a_disco.public_key(), &ep)
            .expect("seal via for A");
        let mut via_for_b = disco::seal_call_me_maybe_via(&a_disco, &b_disco.public_key(), &ep)
            .expect("seal via for B");
        assert_eq!(
            sock_a
                .handle_relayed_disco(
                    &mut via_for_a,
                    DerpSource {
                        node_key: b_node,
                        region_id: 1,
                    }
                )
                .await,
            RelayedDisco::Consumed
        );
        assert_eq!(
            sock_b
                .handle_relayed_disco(
                    &mut via_for_b,
                    DerpSource {
                        node_key: a_node,
                        region_id: 1,
                    }
                )
                .await,
            RelayedDisco::Consumed
        );

        // Wait for both sides to confirm their relayed path through `srv`.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            if sock_a.relay_path(&b_disco.public_key()) == Some((srv.local_addr(), ep.vni))
                && sock_b.relay_path(&a_disco.public_key()) == Some((srv.local_addr(), ep.vni))
            {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for A and B to confirm peer-relay path via UdpRelayServer"
            );
            drop(sock_a.send_pings().await);
            drop(sock_b.send_pings().await);
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        // Send WireGuard datagrams A -> B and B -> A over the confirmed Geneve peer-relay path!
        sock_a
            .send_wireguard(&b_disco.public_key(), b"wg-a-to-b-via-relay")
            .await
            .unwrap();
        let got_at_b = tokio::time::timeout(Duration::from_secs(2), b_rx.recv())
            .await
            .expect("B recv timeout")
            .expect("B packet");
        assert_eq!(got_at_b.from_disco, a_disco.public_key());
        assert_eq!(&got_at_b.data[..], b"wg-a-to-b-via-relay");

        sock_b
            .send_wireguard(&a_disco.public_key(), b"wg-b-to-a-via-relay")
            .await
            .unwrap();
        let got_at_a = tokio::time::timeout(Duration::from_secs(2), a_rx.recv())
            .await
            .expect("A recv timeout")
            .expect("A packet");
        assert_eq!(got_at_a.from_disco, b_disco.public_key());
        assert_eq!(&got_at_a.data[..], b"wg-b-to-a-via-relay");

        pump_a.abort();
        pump_b.abort();
    }

    #[tokio::test]
    async fn derp_0x08_0x09_allocation_and_smart_failover_from_lossy_direct_to_peer_relay() {
        let _guard = crate::sock::tests::counter_test_guard().await;
        let r_disco = DiscoPrivateKey::random();
        let r_node = NodePrivateKey::random().public_key();
        let a_disco = DiscoPrivateKey::random();
        let a_node = NodePrivateKey::random().public_key();
        let b_disco = DiscoPrivateKey::random();
        let b_node = NodePrivateKey::random().public_key();

        let srv = UdpRelayServer::bind_on(
            "127.0.0.1:0".parse().unwrap(),
            r_disco.clone(),
            Vec::new(),
            Arc::new(|| vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
        )
        .await
        .unwrap();

        let authorized_requester = a_node;
        let sock_r = Arc::new(
            MagicSock::bind("127.0.0.1:0".parse().unwrap(), r_disco.clone(), r_node)
                .await
                .unwrap()
                .with_binding_verifier(Arc::new(|_, _| true))
                .with_peer_cap_version(Arc::new(|_| Some(CapabilityVersion::CURRENT)))
                .with_relay_alloc_authorizer(Arc::new(move |req_node, _| {
                    *req_node == authorized_requester
                })),
        );
        sock_r.set_relay_server(Some(Arc::clone(&srv)));

        let sock_a = Arc::new(
            MagicSock::bind("127.0.0.1:0".parse().unwrap(), a_disco.clone(), a_node)
                .await
                .unwrap()
                .with_binding_verifier(Arc::new(|_, _| true))
                .with_peer_cap_version(Arc::new(|_| Some(CapabilityVersion::CURRENT))),
        );
        let sock_b = Arc::new(
            MagicSock::bind("127.0.0.1:0".parse().unwrap(), b_disco.clone(), b_node)
                .await
                .unwrap()
                .with_binding_verifier(Arc::new(|_, _| true))
                .with_peer_cap_version(Arc::new(|_| Some(CapabilityVersion::CURRENT))),
        );
        sock_a.allow_loopback_relay();
        sock_b.allow_loopback_relay();

        // 1. Unauthorized requester (B) sending 0x08 to R must be refused fail-closed.
        let mut unauth_req = disco::seal_allocate_relay_request(
            &b_disco,
            &r_disco.public_key(),
            [b_disco.public_key(), a_disco.public_key()],
            77,
        )
        .unwrap();
        assert_eq!(
            sock_r
                .handle_relayed_disco(
                    &mut unauth_req,
                    DerpSource {
                        node_key: b_node,
                        region_id: 1,
                    }
                )
                .await,
            RelayedDisco::Consumed
        );

        // 2. Authorized requester (A) prepares 0x08 -> R returns 0x09 -> A starts bind handshake
        //    and emits 0x07 CallMeMaybeVia for B!
        let mut alloc_req = sock_a
            .prepare_relay_alloc_request(
                r_disco.public_key(),
                b_disco.public_key(),
                b_node,
                Some(1),
            )
            .unwrap()
            .expect("alloc request prepared");
        let RelayedDisco::Reply {
            to,
            frame: mut alloc_resp,
        } = sock_r
            .handle_relayed_disco(
                &mut alloc_req,
                DerpSource {
                    node_key: a_node,
                    region_id: 1,
                },
            )
            .await
        else {
            panic!("expected 0x09 AllocateUDPRelayEndpointResponse from R");
        };
        assert_eq!(to, a_node);

        let (a_rx_tx, _a_rx) = tokio::sync::mpsc::unbounded_channel();
        let (b_rx_tx, mut b_rx) = tokio::sync::mpsc::unbounded_channel();
        let pump_a = {
            let s = Arc::clone(&sock_a);
            tokio::spawn(async move {
                while let Ok(Some(pkt)) = s.recv_data().await {
                    if a_rx_tx.send(pkt).is_err() {
                        break;
                    }
                }
            })
        };
        let pump_b = {
            let s = Arc::clone(&sock_b);
            tokio::spawn(async move {
                while let Ok(Some(pkt)) = s.recv_data().await {
                    if b_rx_tx.send(pkt).is_err() {
                        break;
                    }
                }
            })
        };

        assert_eq!(
            sock_a
                .handle_relayed_disco(
                    &mut alloc_resp,
                    DerpSource {
                        node_key: r_node,
                        region_id: 1,
                    }
                )
                .await,
            RelayedDisco::Consumed
        );
        let vias = sock_a.drain_via_announcements();
        assert_eq!(vias.len(), 1);
        assert_eq!(vias[0].target_node, b_node);
        let mut via_frame = vias[0].frame.clone();
        assert_eq!(
            sock_b
                .handle_relayed_disco(
                    &mut via_frame,
                    DerpSource {
                        node_key: a_node,
                        region_id: 1,
                    }
                )
                .await,
            RelayedDisco::Consumed
        );

        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            if sock_a.relay_path(&b_disco.public_key()).is_some()
                && sock_b.relay_path(&a_disco.public_key()).is_some()
            {
                break;
            }
            assert!(tokio::time::Instant::now() < deadline);
            drop(sock_a.send_pings().await);
            drop(sock_b.send_pings().await);
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        // 3. Simulate a degraded direct path on A -> B (220ms RTT + 50% probe loss) while the
        //    Peer Relay path via R is fast (~1ms, 0% loss): Auto smart selection must choose
        //    PeerRelay instead of sticking to the lossy direct leg!
        let b_direct_addr = sock_b.local_addr().unwrap();
        sock_a.inject_direct_sample_for_test(
            b_disco.public_key(),
            b_direct_addr,
            Duration::from_millis(220),
            2,
        );
        assert_eq!(sock_a.best_addr(&b_disco.public_key()), Some(b_direct_addr));
        let summary = sock_a
            .peer_udp_path_summary(&b_disco.public_key())
            .expect("active udp summary");
        assert_eq!(
            summary.leg,
            crate::quality::ActiveUdpLeg::PeerRelay,
            "degraded high-RTT/lossy direct path must automatically fail over to fast PeerRelay"
        );

        sock_a
            .send_wireguard(&b_disco.public_key(), b"smart-routed-over-relay")
            .await
            .unwrap();
        let got = tokio::time::timeout(Duration::from_secs(2), b_rx.recv())
            .await
            .expect("B recv timeout")
            .expect("B packet");
        assert_eq!(got.from_addr, srv.local_addr());
        assert_eq!(&got.data[..], b"smart-routed-over-relay");

        pump_a.abort();
        pump_b.abort();
    }

    #[tokio::test]
    async fn dual_stack_v6_relay_server_forwards_ipv4_clients_and_relay_only_blocks_direct() {
        let _guard = crate::sock::tests::counter_test_guard().await;
        let srv_disco = DiscoPrivateKey::random();
        let Ok(srv) = UdpRelayServer::bind(
            0,
            true,
            srv_disco,
            Vec::new(),
            Arc::new(|| vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
        )
        .await
        else {
            return;
        };
        srv.allow_loopback_for_test();
        let v4_relay_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), srv.port());

        let a_disco = DiscoPrivateKey::random();
        let a_node = NodePrivateKey::random().public_key();
        let b_disco = DiscoPrivateKey::random();
        let b_node = NodePrivateKey::random().public_key();

        let sock_a = Arc::new(
            MagicSock::bind("127.0.0.1:0".parse().unwrap(), a_disco.clone(), a_node)
                .await
                .unwrap()
                .with_binding_verifier(Arc::new(|_, _| true))
                .with_peer_cap_version(Arc::new(|_| Some(CapabilityVersion::CURRENT))),
        );
        let sock_b = Arc::new(
            MagicSock::bind("127.0.0.1:0".parse().unwrap(), b_disco.clone(), b_node)
                .await
                .unwrap()
                .with_binding_verifier(Arc::new(|_, _| true))
                .with_peer_cap_version(Arc::new(|_| Some(CapabilityVersion::CURRENT))),
        );
        sock_a.allow_loopback_relay();
        sock_b.allow_loopback_relay();
        sock_a.set_path_policy(crate::quality::PathPolicy::RelayOnly);
        sock_b.set_path_policy(crate::quality::PathPolicy::RelayOnly);

        // Even with a fake direct sample injected, `RelayOnly` must refuse direct selection and
        // `ping_now` must send zero direct P2P probes.
        let b_direct = sock_b.local_addr().unwrap();
        sock_a.inject_direct_sample_for_test(
            b_disco.public_key(),
            b_direct,
            Duration::from_millis(2),
            0,
        );
        assert!(
            sock_a
                .select_udp_leg(&b_disco.public_key(), Instant::now())
                .is_none()
        );
        assert_eq!(
            sock_a
                .ping_now(&b_disco.public_key(), Duration::from_millis(50))
                .await
                .unwrap(),
            None
        );

        let ep = srv
            .allocate_endpoint([a_disco.public_key(), b_disco.public_key()])
            .expect("dual-stack relay endpoint allocated");
        assert_eq!(ep.addr_ports, vec![v4_relay_addr]);

        let (a_rx_tx, _a_rx) = tokio::sync::mpsc::unbounded_channel();
        let (b_rx_tx, mut b_rx) = tokio::sync::mpsc::unbounded_channel();
        let pump_a = {
            let s = Arc::clone(&sock_a);
            tokio::spawn(async move {
                while let Ok(Some(pkt)) = s.recv_data().await {
                    if a_rx_tx.send(pkt).is_err() {
                        break;
                    }
                }
            })
        };
        let pump_b = {
            let s = Arc::clone(&sock_b);
            tokio::spawn(async move {
                while let Ok(Some(pkt)) = s.recv_data().await {
                    if b_rx_tx.send(pkt).is_err() {
                        break;
                    }
                }
            })
        };

        let mut via_for_a = disco::seal_call_me_maybe_via(&b_disco, &a_disco.public_key(), &ep)
            .expect("seal via for A");
        let mut via_for_b = disco::seal_call_me_maybe_via(&a_disco, &b_disco.public_key(), &ep)
            .expect("seal via for B");
        drop(
            sock_a
                .handle_relayed_disco(
                    &mut via_for_a,
                    DerpSource {
                        node_key: b_node,
                        region_id: 1,
                    },
                )
                .await,
        );
        drop(
            sock_b
                .handle_relayed_disco(
                    &mut via_for_b,
                    DerpSource {
                        node_key: a_node,
                        region_id: 1,
                    },
                )
                .await,
        );

        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            if sock_a.has_udp_path(&b_disco.public_key())
                && sock_b.has_udp_path(&a_disco.public_key())
            {
                break;
            }
            assert!(tokio::time::Instant::now() < deadline);
            drop(sock_a.send_pings().await);
            drop(sock_b.send_pings().await);
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        sock_a
            .send_wireguard(&b_disco.public_key(), b"dual-stack-relay-only-ok")
            .await
            .unwrap();
        let got = tokio::time::timeout(Duration::from_secs(2), b_rx.recv())
            .await
            .expect("B recv timeout")
            .expect("B packet");
        assert_eq!(got.from_addr, v4_relay_addr);
        assert_eq!(&got.data[..], b"dual-stack-relay-only-ok");

        pump_a.abort();
        pump_b.abort();
    }

    #[tokio::test]
    async fn p1_2_and_h3_pre_crypto_vni_gate_pair_cap_random_vni_and_dynamic_private_filter() {
        let r_disco = DiscoPrivateKey::random();
        let a_disco = DiscoPrivateKey::random();
        let b_disco = DiscoPrivateKey::random();
        let c_disco = DiscoPrivateKey::random();

        // Dynamic IP source returning both RFC 1918 `10.20.30.40` and public `198.51.100.77`.
        let dyn_ips: DynamicRelayIps = Arc::new(|| {
            vec![
                "10.20.30.40".parse().unwrap(),
                "198.51.100.77".parse().unwrap(),
            ]
        });
        let srv = UdpRelayServer::bind_on(
            "127.0.0.1:0".parse().unwrap(),
            r_disco.clone(),
            vec![],
            dyn_ips,
        )
        .await
        .expect("bind relay server");
        let relay_port = srv.port();

        // 1. P2-11: By default (`allow_private_addrs == false`), RFC 1918 dynamic IPs are withheld.
        let ep_victim = srv
            .allocate_endpoint([a_disco.public_key(), c_disco.public_key()])
            .expect("allocate victim {A, C}");
        assert_eq!(
            ep_victim.addr_ports,
            vec![SocketAddr::new(
                "198.51.100.77".parse().unwrap(),
                relay_port
            )],
            "RFC1918 dynamic relay IPs must not be advertised unless allow_private_addrs is enabled"
        );
        srv.set_allow_private_addrs(true);
        let ep_priv = srv
            .allocate_endpoint([a_disco.public_key(), b_disco.public_key()])
            .expect("allocate {A, B} #1");
        assert_eq!(ep_priv.addr_ports.len(), 2);

        // 2. H-3: Pair `{A, B}` flooding 100 allocations MUST be capped to `MAX_RELAY_SESSIONS_PER_PAIR`
        // (2) and MUST NOT evict `{A, C}`'s session (`ep_victim.vni`)!
        let mut last_ab_vnis = Vec::new();
        for _ in 0..40 {
            let ep = srv
                .allocate_endpoint([a_disco.public_key(), b_disco.public_key()])
                .expect("allocate {A, B}");
            assert_ne!(ep.vni, 0);
            last_ab_vnis.push(ep.vni);
        }
        // VNIs must not be consecutive `1, 2, 3...`
        assert!(
            last_ab_vnis.windows(2).any(|w| w[1] != w[0] + 1),
            "VNIs must be randomly allocated across 24-bit space"
        );
        {
            let st = lock_state(&srv.inner.state);
            assert!(
                st.sessions_by_vni.contains_key(&ep_victim.vni),
                "flooding allocations for pair {{A, B}} must never evict victim pair {{A, C}}'s VNI"
            );
            let ab_count = st
                .sessions_by_vni
                .values()
                .filter(|s| s.involves(&a_disco.public_key()) && s.involves(&b_disco.public_key()))
                .count();
            assert!(
                ab_count <= MAX_RELAY_SESSIONS_PER_PAIR,
                "pair {{A, B}} sessions ({ab_count}) exceeded MAX_RELAY_SESSIONS_PER_PAIR"
            );
        }

        // 3. P1-2: Unallocated VNI control packet MUST be rejected pre-crypto without issuing any
        // challenge or creating state.
        let unallocated_vni = (1..1000u32)
            .find(|v| !lock_state(&srv.inner.state).sessions_by_vni.contains_key(v))
            .unwrap();
        let relay_local = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), relay_port);
        let attacker_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let bogus_bind = disco::seal_relay_bind(
            &a_disco,
            &r_disco.public_key(),
            RelayHandshakeCommon {
                vni: unallocated_vni,
                generation: 7,
                remote_key: b_disco.public_key(),
                challenge: [0u8; BIND_UDP_RELAY_CHALLENGE_LEN],
            },
        )
        .unwrap();
        let wire = disco::geneve_encap_disco(unallocated_vni, true, &bogus_bind);
        attacker_sock.send_to(&wire, relay_local).await.unwrap();
        let mut ch_buf = [0u8; 512];
        assert!(
            tokio::time::timeout(
                Duration::from_millis(60),
                attacker_sock.recv_from(&mut ch_buf)
            )
            .await
            .is_err(),
            "control frame on unallocated VNI must be dropped pre-crypto with no reply"
        );

        // 4. H-3 & M-3b: Unilateral bind (`only A binds, B never binds`) must NOT extend session
        // expiry to `300s`, and re-binding with `generation <= bound.generation` must be ignored.
        let active_vni = *last_ab_vnis.last().unwrap();
        let bind_gen_5 = disco::seal_relay_bind(
            &a_disco,
            &r_disco.public_key(),
            RelayHandshakeCommon {
                vni: active_vni,
                generation: 5,
                remote_key: b_disco.public_key(),
                challenge: [0u8; BIND_UDP_RELAY_CHALLENGE_LEN],
            },
        )
        .unwrap();
        attacker_sock
            .send_to(
                &disco::geneve_encap_disco(active_vni, true, &bind_gen_5),
                relay_local,
            )
            .await
            .unwrap();
        let (n, _) =
            tokio::time::timeout(Duration::from_secs(1), attacker_sock.recv_from(&mut ch_buf))
                .await
                .expect("challenge timeout")
                .expect("challenge packet");
        let (_, _, off) = disco::geneve_prefix(&ch_buf[..n]).unwrap();
        let mut inner = ch_buf[off..n].to_vec();
        let Inbound::BindUdpRelayEndpointChallenge { common, .. } =
            disco::open(&a_disco, &mut inner).unwrap()
        else {
            panic!("expected challenge");
        };
        let ans = disco::seal_relay_bind_answer(
            &a_disco,
            &r_disco.public_key(),
            RelayHandshakeCommon {
                vni: active_vni,
                generation: 5,
                remote_key: b_disco.public_key(),
                challenge: common.challenge,
            },
        )
        .unwrap();
        attacker_sock
            .send_to(
                &disco::geneve_encap_disco(active_vni, true, &ans),
                relay_local,
            )
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        {
            let st = lock_state(&srv.inner.state);
            let sess = st.sessions_by_vni.get(&active_vni).expect("active session");
            assert!(!sess.both_bound());
            assert!(
                sess.expires_at.saturating_duration_since(Instant::now())
                    <= DEFAULT_RELAY_BIND_LIFETIME + Duration::from_secs(1),
                "unilateral bind must remain bounded by 30s bind_lifetime, not 300s steady_state_lifetime"
            );
        }

        // Stale `generation = 5` bind from another socket must NOT issue a challenge once gen 5 is bound.
        let spoof_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        spoof_sock
            .send_to(
                &disco::geneve_encap_disco(active_vni, true, &bind_gen_5),
                relay_local,
            )
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(60), spoof_sock.recv_from(&mut ch_buf))
                .await
                .is_err(),
            "re-bind with generation <= bound.generation must be rejected"
        );
    }

    #[tokio::test]
    async fn h04_single_client_flood_cannot_starve_global_bucket_and_static_eps_skip_dynamic_ips() {
        use std::sync::atomic::AtomicUsize;

        let dyn_calls = Arc::new(AtomicUsize::new(0));
        let dyn_calls_cb = Arc::clone(&dyn_calls);
        let srv_key = DiscoPrivateKey::random();
        let static_ep: SocketAddr = "198.51.100.88:40100".parse().unwrap();
        let srv = UdpRelayServer::bind_on(
            "127.0.0.1:0".parse().unwrap(),
            srv_key.clone(),
            vec![static_ep],
            Arc::new(move || {
                dyn_calls_cb.fetch_add(1, Ordering::Relaxed);
                vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))]
            }),
        )
        .await
        .unwrap();
        let relay_local = srv.local_addr();

        // Allocating when `static_endpoints` is non-empty must NOT invoke `dynamic_ips` (`getifaddrs`).
        let attacker = DiscoPrivateKey::random();
        let honest_a = DiscoPrivateKey::random();
        let honest_b = DiscoPrivateKey::random();
        let mut attacker_vnis = Vec::new();
        for _ in 0..12 {
            let decoy = DiscoPrivateKey::random().public_key();
            let ep = srv
                .allocate_endpoint([attacker.public_key(), decoy])
                .expect("attacker VNI");
            attacker_vnis.push((ep.vni, decoy));
        }
        let honest_ep = srv
            .allocate_endpoint([honest_a.public_key(), honest_b.public_key()])
            .expect("honest VNI");
        assert_eq!(
            dyn_calls.load(Ordering::Relaxed),
            0,
            "static_endpoints must bypass dynamic_ips enumeration"
        );

        // Attacker floods 300 control frames across its 12 VNIs from distinct attacker source IPs
        // (avoiding `127.0.0.1`'s `src_pre_aead_buckets` slot, which `honest_sock` shares on macOS
        // loopback); per-client/per-source quotas must contain the flood so honest_a can still
        // immediately bind on `honest_ep.vni` over the live UDP socket.
        let honest_slot = src_pre_aead_slot(
            &srv.inner.src_bucket_hasher,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        );
        let mut distinct_addrs = (1u8..=250).filter_map(|last| {
            let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, last));
            (src_pre_aead_slot(&srv.inner.src_bucket_hasher, ip) != honest_slot)
                .then_some(SocketAddr::new(ip, 50_000))
        });
        let attacker_addr_1 = distinct_addrs.next().expect("attacker_addr_1");
        let attacker_addr_2 = distinct_addrs.next().expect("attacker_addr_2");
        for (i, &(vni, decoy)) in attacker_vnis.iter().cycle().take(300).enumerate() {
            let mut bogus = disco::seal_relay_bind(
                &attacker,
                &srv_key.public_key(),
                RelayHandshakeCommon {
                    vni,
                    generation: (i as u32) + 1,
                    remote_key: decoy,
                    challenge: [0u8; BIND_UDP_RELAY_CHALLENGE_LEN],
                },
            )
            .unwrap();
            // Corrupt AEAD tag so it mimics a cheap spoofed flood under `attacker`'s sender_pub.
            let last = bogus.len() - 1;
            bogus[last] ^= 0xff;
            srv.inner
                .handle_control_disco(&mut bogus, attacker_addr_1, None, vni, Instant::now())
                .await;
        }

        let honest_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let honest_bind = disco::seal_relay_bind(
            &honest_a,
            &srv_key.public_key(),
            RelayHandshakeCommon {
                vni: honest_ep.vni,
                generation: 1,
                remote_key: honest_b.public_key(),
                challenge: [0u8; BIND_UDP_RELAY_CHALLENGE_LEN],
            },
        )
        .unwrap();
        honest_sock
            .send_to(
                &disco::geneve_encap_disco(honest_ep.vni, true, &honest_bind),
                relay_local,
            )
            .await
            .unwrap();
        let mut buf = [0u8; 512];
        let (n, _) = tokio::time::timeout(Duration::from_secs(1), honest_sock.recv_from(&mut buf))
            .await
            .expect("honest client must NOT be starved by another client's control flood")
            .unwrap();
        assert!(n > 20);

        // [D-M01] Attacker sharing a VNI with `honest_a` spoofs `sender_pub = honest_a` on 120
        // corrupted control frames; `honest_a`'s `client_ctrl_buckets` must NOT be drained so
        // `honest_a` can still bind a brand-new VNI with `honest_b`.
        let shared_ep = srv
            .allocate_endpoint([attacker.public_key(), honest_a.public_key()])
            .expect("shared VNI");
        let spoof_template = disco::seal_relay_bind(
            &honest_a,
            &srv_key.public_key(),
            RelayHandshakeCommon {
                vni: shared_ep.vni,
                generation: 1,
                remote_key: attacker.public_key(),
                challenge: [0u8; BIND_UDP_RELAY_CHALLENGE_LEN],
            },
        )
        .unwrap();
        let mut spoof_inner = spoof_template;
        let slast = spoof_inner.len() - 1;
        spoof_inner[slast] ^= 0xa5;
        for _ in 0..120 {
            let mut frame = spoof_inner.clone();
            srv.inner
                .handle_control_disco(
                    &mut frame,
                    attacker_addr_2,
                    None,
                    shared_ep.vni,
                    Instant::now(),
                )
                .await;
        }

        let honest_ep2 = srv
            .allocate_endpoint([honest_a.public_key(), honest_b.public_key()])
            .expect("second honest VNI");
        let honest_bind2 = disco::seal_relay_bind(
            &honest_a,
            &srv_key.public_key(),
            RelayHandshakeCommon {
                vni: honest_ep2.vni,
                generation: 2,
                remote_key: honest_b.public_key(),
                challenge: [0u8; BIND_UDP_RELAY_CHALLENGE_LEN],
            },
        )
        .unwrap();
        honest_sock
            .send_to(
                &disco::geneve_encap_disco(honest_ep2.vni, true, &honest_bind2),
                relay_local,
            )
            .await
            .unwrap();
        let (n2, _) = tokio::time::timeout(Duration::from_secs(1), honest_sock.recv_from(&mut buf))
            .await
            .expect("spoofed victim sender_pub must not starve victim client_ctrl_buckets")
            .unwrap();
        assert!(n2 > 20);
    }

    #[tokio::test]
    async fn h03_m11_drop_udp_relay_server_releases_socket_and_expired_forward_prunes_aux() {
        let srv_key = DiscoPrivateKey::random();
        let a_key = DiscoPrivateKey::random();
        let b_key = DiscoPrivateKey::random();

        let srv = UdpRelayServer::bind_on(
            "127.0.0.1:0".parse().unwrap(),
            srv_key.clone(),
            Vec::new(),
            Arc::new(|| vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
        )
        .await
        .unwrap();
        let bound_addr = srv.local_addr();

        // Populate `disco_boxes` and `client_ctrl_buckets` for `a_key`, then expire the VNI and
        // hit `forward_steady_state` (`[M-11]`).
        let ep = srv
            .allocate_endpoint([a_key.public_key(), b_key.public_key()])
            .expect("allocated VNI");
        let mut bind_frame = disco::seal_relay_bind(
            &a_key,
            &srv_key.public_key(),
            RelayHandshakeCommon {
                vni: ep.vni,
                generation: 1,
                remote_key: b_key.public_key(),
                challenge: [0u8; BIND_UDP_RELAY_CHALLENGE_LEN],
            },
        )
        .unwrap();
        let from_a: SocketAddr = "127.0.0.1:54321".parse().unwrap();
        srv.inner
            .handle_control_disco(&mut bind_frame, from_a, None, ep.vni, Instant::now())
            .await;
        {
            let mut st = lock_state(&srv.inner.state);
            assert!(st.disco_boxes.contains_key(&a_key.public_key()));
            assert!(st.client_ctrl_buckets.contains_key(&a_key.public_key()));
            st.sessions_by_vni.get_mut(&ep.vni).unwrap().expires_at =
                Instant::now() - Duration::from_secs(1);
        }
        let steady_wire = disco::geneve_encap_wireguard(ep.vni, b"expired-steady");
        srv.inner
            .forward_steady_state(&steady_wire, from_a, None, ep.vni, Instant::now())
            .await;
        {
            let st = lock_state(&srv.inner.state);
            assert!(st.sessions_by_vni.is_empty());
            assert!(
                st.disco_boxes.is_empty() && st.client_ctrl_buckets.is_empty(),
                "expired VNI removal in forward_steady_state must prune disco_boxes and client_ctrl_buckets"
            );
        }

        // `[H-03]`: Dropping the sole `Arc<UdpRelayServer>` must break any background pump cycle
        // and immediately release the bound UDP port for rebinding.
        drop(srv);
        tokio::task::yield_now().await;
        let rebound = UdpRelayServer::bind_on(
            bound_addr,
            srv_key,
            Vec::new(),
            Arc::new(|| vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
        )
        .await
        .expect("dropping UdpRelayServer must release UDP socket immediately without Arc leak");
        assert_eq!(rebound.local_addr(), bound_addr);
        rebound.shutdown().await;
    }

    #[tokio::test]
    async fn h04_cross_vni_src_pre_aead_and_answer_bucket_isolation() {
        let srv_key = DiscoPrivateKey::random();
        let a_key = DiscoPrivateKey::random();
        let b_key = DiscoPrivateKey::random();
        let srv = UdpRelayServer::bind_on(
            "127.0.0.1:0".parse().unwrap(),
            srv_key.clone(),
            Vec::new(),
            Arc::new(|| vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
        )
        .await
        .unwrap();

        let ip_v4: IpAddr = "198.51.100.77".parse().unwrap();
        let ip_v6_a: IpAddr = "2001:db8:aaaa:1111::1".parse().unwrap();
        let ip_v6_b: IpAddr = "2001:db8:aaaa:9999::2".parse().unwrap();
        // `src_pre_aead_slot` is VNI-independent and collapses IPv6 `/48`.
        assert_eq!(
            src_pre_aead_slot(&srv.inner.src_bucket_hasher, ip_v6_a),
            src_pre_aead_slot(&srv.inner.src_bucket_hasher, ip_v6_b)
        );
        let _ = src_pre_aead_slot(&srv.inner.src_bucket_hasher, ip_v4);

        let ep = srv
            .allocate_endpoint([a_key.public_key(), b_key.public_key()])
            .expect("allocated VNI");
        let from_a: SocketAddr = "198.51.100.77:55555".parse().unwrap();
        let now = Instant::now();
        let mut bind_frame = disco::seal_relay_bind(
            &a_key,
            &srv_key.public_key(),
            RelayHandshakeCommon {
                vni: ep.vni,
                generation: 1,
                remote_key: b_key.public_key(),
                challenge: [0u8; BIND_UDP_RELAY_CHALLENGE_LEN],
            },
        )
        .unwrap();
        srv.inner
            .handle_control_disco(&mut bind_frame, from_a, None, ep.vni, now)
            .await;

        let challenge = {
            let mut st = lock_state(&srv.inner.state);
            // Drain `ctrl_bucket`, `client_ctrl_buckets`, and `global_ctrl_bucket` (0x04 path).
            let a_pub = a_key.public_key();
            if let Some(cb) = st.client_ctrl_buckets.get_mut(&a_pub) {
                while cb.try_take(now) {}
            }
            while st.global_ctrl_bucket.try_take(now) {}
            let sess = st.sessions_by_vni.get_mut(&ep.vni).unwrap();
            let slot_idx = sess.slot_index(&a_pub).unwrap();
            while sess.slots[slot_idx].ctrl_bucket.try_take(now) {}
            sess.slots[slot_idx]
                .pending
                .iter()
                .flatten()
                .next()
                .expect("pending challenge must exist")
                .challenge
        };

        // Challenge-matched 0x06 answer must still bind using isolated `answer_ctrl_bucket`.
        let mut ans = disco::seal_relay_bind_answer(
            &a_key,
            &srv_key.public_key(),
            RelayHandshakeCommon {
                vni: ep.vni,
                generation: 1,
                remote_key: b_key.public_key(),
                challenge,
            },
        )
        .unwrap();
        srv.inner
            .handle_control_disco(&mut ans, from_a, None, ep.vni, now)
            .await;
        let bound = {
            let st = lock_state(&srv.inner.state);
            let sess = st.sessions_by_vni.get(&ep.vni).unwrap();
            let idx = sess.slot_index(&a_key.public_key()).unwrap();
            sess.slots[idx].bound.map(|b| b.addr)
        };
        assert_eq!(
            bound,
            Some(from_a),
            "0x06 answer must remain isolated from 0x04 ctrl buckets"
        );
        srv.shutdown().await;
    }

    #[test]
    fn post_93fc38e_relay_server_per_slot_bucket_and_rx_local_ip_sanitization() {
        let now = Instant::now();
        let a = DiscoPrivateKey::random().public_key();
        let b = DiscoPrivateKey::random().public_key();
        let mut s1 = ClientSlot::new(a, b, now);
        let mut s2 = ClientSlot::new(b, a, now);
        while s1.unbound_pre_aead_bucket.try_take(now) {}
        assert!(!s1.unbound_pre_aead_bucket.try_take(now));
        assert!(s2.unbound_pre_aead_bucket.try_take(now));

        let public_bind: IpAddr = "198.51.100.1".parse().unwrap();
        let loop_bind: IpAddr = "127.0.0.1".parse().unwrap();
        assert_eq!(
            sanitize_rx_local_ip(public_bind, Some("127.0.0.1".parse().unwrap())),
            None
        );
        assert_eq!(
            sanitize_rx_local_ip(public_bind, Some("0.0.0.0".parse().unwrap())),
            None
        );
        assert_eq!(
            sanitize_rx_local_ip(public_bind, Some("224.0.0.1".parse().unwrap())),
            None
        );
        assert_eq!(
            sanitize_rx_local_ip(public_bind, Some("100.64.0.5".parse().unwrap())),
            None
        );
        assert_eq!(
            sanitize_rx_local_ip(public_bind, Some("198.51.100.2".parse().unwrap())),
            Some("198.51.100.2".parse().unwrap())
        );
        assert_eq!(
            sanitize_rx_local_ip(loop_bind, Some("127.0.0.1".parse().unwrap())),
            Some("127.0.0.1".parse().unwrap())
        );
    }
}
