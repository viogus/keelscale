//! The UDP socket engine: one socket carrying disco + WireGuard, demuxed by magic prefix.

use core::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::{
    collections::{HashMap, VecDeque},
    hash::BuildHasher,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use rand::Rng;
use tokio::{
    net::UdpSocket,
    sync::{Notify, mpsc},
};
use ts_capability::CapabilityVersion;
use ts_keys::{DiscoPrivateKey, DiscoPublicKey, NodePublicKey};

use crate::{
    connected::ConnectedSockets,
    disco::{self, GeneveKind, Inbound, RelayHandshakeCommon},
    endpoint::{SelfEndpoint, SelfEndpointType},
    error::Error,
    path::PeerPaths,
    reflexive::{ReflexiveSet, ReflexiveSource},
    relay::{HandshakeState, RelayBinding, RelayPaths, RelayServerEndpoint},
};

type DerpSignalBuckets = HashMap<([u8; 32], u8), (u32, Instant)>;

mod bind;
mod disco_crypto;
mod io;
mod path_diag;
mod ping_ops;
mod relay_alloc;
mod relay_disco;
mod replay;

pub(crate) use self::bind::{canonical_socket_addr, try_set_so_mark, tune_socket_buffers};
pub use self::{
    bind::ReceivedData,
    io::DirectTransport,
    path_diag::{PeerPathDiag, RelaySlotDiag},
    relay_alloc::{PeerUdpPathSummary, RelayAllocAuthorizer, SelectedUdpLeg, ViaAnnouncement},
};
#[allow(unused_imports)]
use self::{bind::*, io::*};

/// Verifies a disco key's identity against the control netmap before we act on a disco frame.
///
/// Called with the sender's disco key and:
/// - `Some(claimed_node_key)` for a disco **Ping** — returns `true` only when the netmap currently
///   binds exactly that node key to the sender's disco key (a peer must not open a direct path
///   under a node key that isn't its own);
/// - `Some(derp_node_src)` for anything relayed over DERP — a **CallMeMaybe**/**CallMeMaybeVia**,
///   or a **Ping** that arrived on a DERP connection. The node key is the one whose DERP
///   connection delivered the frame (the call-me-maybes carry none of their own, and for a Ping
///   the authenticated relay source outranks the key the frame claims), and the same binding is
///   required: the sealing disco key must be one the netmap gives that node. An unknown/spoofed
///   disco key — or a member's key replayed down somebody else's connection — cannot make us learn
///   (and then host-probe) attacker-chosen candidate endpoints, nor draw a pong out of us;
/// - `None` for a **Pong**, which carries no node key and arrives with no DERP sender to bind to —
///   returns `true` only when the sender's disco key is a member of the current netmap, which is
///   the most that can be asked of it. It gates only the reflexive-address harvest.
///
/// A live read of the netmap-owning layer, so revocations take effect immediately. Used by
/// `MagicSock::handle_disco` / [`MagicSock::handle_relayed_disco`] to fail closed. See
/// [`MagicSock::with_binding_verifier`].
pub type BindingVerifier =
    Arc<dyn Fn(&DiscoPublicKey, Option<&NodePublicKey>) -> bool + Send + Sync>;

/// Read-only membership verifier for pre-AEAD UDP checks and third-party `0x08` relay
/// allocations — returns `true` iff `disco` belongs to a live, signed netmap peer **without**
/// emitting `DiscoKeyObserved` side effects.
pub type MemberVerifier = Arc<dyn Fn(&DiscoPublicKey) -> bool + Send + Sync>;

/// Resolves a peer's advertised capability version (Go `tailcfg.Node.Cap`) from its node key.
///
/// `MagicSock` holds no netmap, so this closure is the only route by which a peer's `Node.Cap`
/// reaches the disco layer. Returns `None` when the node key is not a peer in the current netmap.
/// A live read of the netmap-owning layer, so a peer that leaves (or whose capability version
/// changes) takes effect immediately.
///
/// Used by [`MagicSock::handle_relayed_disco`] to apply Go's `capVerIsRelayCapable` gate on an
/// inbound `CallMeMaybeVia`. Install with [`MagicSock::with_peer_cap_version`].
pub type PeerCapVersionLookup =
    Arc<dyn Fn(&NodePublicKey) -> Option<CapabilityVersion> + Send + Sync>;

/// Authorizes a relay server disco key advertised in a peer-relay allocation. The server must be
/// a live, signed, relay-capable netmap peer (or our own relay). Missing verifier fails closed.
pub type RelayServerVerifier = Arc<dyn Fn(&DiscoPublicKey) -> bool + Send + Sync>;

/// The address upstream uses to stand for "a DERP region" wherever an `ip:port` is expected
/// (`tailcfg.DerpMagicIPAddr`); the port is the region id.
const DERP_MAGIC_IP: Ipv4Addr = Ipv4Addr::new(127, 3, 3, 40);

/// Where a disco frame relayed over DERP came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DerpSource {
    /// The node key the DERP server delivered the frame from.
    pub node_key: NodePublicKey,
    /// The DERP region the frame arrived on.
    pub region_id: u32,
}

/// The outcome of [`MagicSock::handle_relayed_disco`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayedDisco {
    /// The frame was consumed and nothing is to be sent back.
    Consumed,
    /// The frame was consumed and `frame` must be sent to `to` over the DERP region it arrived on.
    Reply {
        /// The node key to send the reply to.
        to: NodePublicKey,
        /// The sealed disco frame to send.
        frame: Vec<u8>,
    },
}

/// Map of in-flight on-demand disco ping transaction IDs to `(peer_addr, waiter_tx)` pairs.
type PingWaiterMap =
    HashMap<disco::TxId, (SocketAddr, mpsc::UnboundedSender<(SocketAddr, Duration)>)>;

/// Upper bound on Linux `SO_REUSEPORT` multi-queue UDP sockets bound to a [`MagicSock`]'s single
/// local `(IP, port)`.
pub const MAX_UDP_QUEUES: usize = 8;

/// A direct UDP transport over a single shared socket (or a single-port Linux `SO_REUSEPORT`
/// multi-queue socket group).
///
/// Construct with [`MagicSock::bind`] or [`MagicSock::bind_with_queues`], then:
/// - register peers with [`MagicSock::set_netmap_endpoints`] as the netmap provides them,
/// - drive discovery with [`MagicSock::send_pings`] (periodically),
/// - pump inbound traffic by calling [`MagicSock::recv_data`] in a loop (it handles disco
///   internally and only yields WireGuard data),
/// - send WireGuard data with [`MagicSock::send_wireguard`].
type CachedDiscoBox = (Arc<ts_disco_protocol::SalsaBox>, u64, [u8; 32]);

pub struct MagicSock {
    /// Primary underlay UDP socket (queue `0`), published through a watch channel so
    /// [`MagicSock::rebind`] can swap in a freshly-bound socket on a network/link change (Wi-Fi
    /// switch, sleep/wake) without recreating the `MagicSock` or disturbing peer/disco/path state.
    sock: tokio::sync::watch::Sender<Option<Arc<UdpSocket>>>,
    /// Optional sibling Linux `SO_REUSEPORT` sockets (queues `1..N`) bound to the exact same
    /// local `(IP, port)` and `SO_MARK` as `sock`, swapped atomically alongside `sock` on rebind.
    extra_socks: Vec<tokio::sync::watch::Sender<Option<Arc<UdpSocket>>>>,
    /// The address `sock` is bound to, kept beside it so [`local_addr`](Self::local_addr) and
    /// [`sends_ipv6`](Self::sends_ipv6) answer without waiting out a rebind's gap (Go caches the
    /// port the same way, `RebindingUDPConn.port`). Updated by every publish of `sock`.
    bound_addr: Mutex<SocketAddr>,
    /// Serialises [`rebind`](Self::rebind): two link changes close together must not interleave
    /// their close-then-bind phases on the same port.
    rebinding: tokio::sync::Mutex<()>,
    /// Connected per-path sockets sharing `sock`'s port (opt-in; see `connected.rs`). Locked
    /// disjointly from every other lock, never across an `.await`.
    connected: Mutex<ConnectedSockets>,
    /// Whether connected sockets are on: `connected`'s fixed setting, readable without its lock,
    /// so the default mode takes no extra lock per send or receive.
    connected_sockets: bool,
    /// Queue `0` receive demux state (plus connected-socket channel when `connected_sockets` is on).
    connected_rx: tokio::sync::Mutex<ReceiveState>,
    /// Sibling receive demux states for queues `1..N` (`SO_REUSEPORT` multi-queue on Linux).
    extra_rx: Vec<tokio::sync::Mutex<ReceiveState>>,
    /// Tracks whether queue `0` has kernel `UDP_GRO` enabled (updated on bind/rebind).
    udp_gro_active: Arc<AtomicBool>,
    /// Per-sibling `UDP_GRO` active flags for queues `1..N`.
    extra_gro_active: Vec<Arc<AtomicBool>>,
    /// Netns-scoped port lock held across the active `SO_REUSEPORT` socket group's lifetime.
    port_lock: Mutex<Option<PortLockGuard>>,
    our_disco: DiscoPrivateKey,
    our_disco_pub: DiscoPublicKey,
    our_disco_cofactor_id: Option<[u8; 32]>,
    our_node_key: Mutex<NodePublicKey>,
    paths: Paths,
    /// Maps an observed source address back to the disco key that owns it, so inbound
    /// WireGuard data (which has no disco header) can be attributed to a peer.
    ///
    /// Locking discipline: `paths`, `addr_to_disco`, and `reflexive` are always locked
    /// *disjointly* — every method releases one before taking another, never nesting them. Keep
    /// it that way; do not hold two at once, or the inconsistent acquisition order across methods
    /// becomes a deadlock.
    addr_to_disco: Arc<Mutex<HashMap<SocketAddr, DiscoPublicKey>>>,
    /// Serializes every change to which peer owns an address: the candidate set in `paths`, the
    /// `addr_to_disco` attribution, and the connected socket an eviction closes. Those locks are
    /// taken one at a time, so without this two updates could interleave between them: an
    /// eviction could release an address another update had just restored to the same peer, or
    /// close a connected socket that now belongs to another peer, or attribute an address that a
    /// concurrent eviction had already removed from the candidate set.
    ///
    /// Held for the whole of [`add_peer_endpoints`](MagicSock::add_peer_endpoints),
    /// [`set_netmap_endpoints`](MagicSock::set_netmap_endpoints),
    /// [`changed_active_disco`](MagicSock::changed_active_disco) and
    /// [`retain_peers`](MagicSock::retain_peers), all synchronous, so never across an await. It is
    /// always taken first, before any of the locks above, and never while holding one.
    endpoint_owners: Mutex<()>,
    /// Reflexive addresses: where STUN servers and peers' pongs saw this socket's traffic come
    /// from, each with its provenance and last observation (see [`ReflexiveSet`]). Live entries are
    /// advertised to control and offered in `CallMeMaybe` so peers behind NAT can reach us.
    /// Learned only on this one socket — never a second egress.
    reflexive: Arc<Mutex<ReflexiveSet>>,
    /// The NAT port mapping for this socket's port (Go `EndpointPortmapped`), with the instant its
    /// local trust ends. Set by the runtime's port-mapper driver; dropped from
    /// [`self_endpoints`](Self::self_endpoints) once expired, and cleared by
    /// [`rebind`](Self::rebind) because the mapping targets the old socket's port.
    portmapped: Arc<Mutex<Option<(SocketAddr, Instant)>>>,
    /// Outstanding STUN Binding Requests, keyed by the transaction id we sent. The value is the
    /// [`Instant`] we sent at, so stale transactions can be pruned (see [`STUN_TX_TTL`]).
    ///
    /// The transaction id alone is the anti-spoof match: a response is attributed solely by its
    /// 96-bit txid being present here. We deliberately do **not** store or match the server address
    /// — a STUN reply can legitimately arrive from a different source under NAT/hairpin, and the
    /// txid is the authoritative check (see [`MagicSock::handle_stun_response`]).
    ///
    /// Fail-closed is the whole point: a STUN Binding Response whose transaction id is absent from
    /// this map (never sent, or already expired/consumed) inserts **nothing** into `reflexive`.
    /// Locked disjointly from `paths`/`addr_to_disco`/`reflexive` — never nested with them.
    stun_in_flight: Arc<Mutex<HashMap<crate::stun::StunTxId, Instant>>>,
    /// Optional disco<->node-key binding verifier, wired by the netmap-owning route layer.
    ///
    /// When present, every inbound disco frame that would cause us to learn a candidate endpoint
    /// (a Ping's source, or a CallMeMaybe's advertised endpoints) is first checked against the
    /// control netmap: a Ping must present the node key control bound to its disco key, and a
    /// DERP-relayed CallMeMaybe's sealing disco key must be one the netmap gives the node whose
    /// DERP connection delivered it. Frames that fail are dropped (fail closed) — a peer not bound
    /// in our netmap must not be able to open a direct path or steer host-sourced probes at
    /// attacker-chosen addresses.
    ///
    /// When **absent** (`None`) we **fail closed**: disco frames that would learn an endpoint or
    /// pong are dropped, because answering them without the binding check is the spoofing surface
    /// this verifier exists to close. The production route layer always installs one via
    /// [`MagicSock::with_binding_verifier`]; the `None` default exists only so a misconfigured or
    /// netmap-less construction degrades safely (DERP-only) rather than insecurely. Tests that need
    /// the pre-binding ping/pong behavior install an explicit allow-all verifier.
    binding_verifier: Option<BindingVerifier>,
    /// Read-only disco membership check without `DiscoKeyObserved` side effects (used pre-AEAD and
    /// for third-party `0x08` relay `other` validation). When unset we fail closed; the production
    /// route layer always installs one via [`with_member_verifier`](Self::with_member_verifier),
    /// and tests that exercise this path install an explicit allow-all member verifier as well.
    member_verifier: Option<MemberVerifier>,
    /// Optional netmap capability-version lookup (see [`PeerCapVersionLookup`]), wired by the
    /// netmap-owning route layer.
    ///
    /// Only Go's inbound `CallMeMaybeVia` gate reads it: the sending node must be peer-relay
    /// capable (`capVerIsRelayCapable(n.Cap())`). When **absent** (`None`) we **fail closed** —
    /// every `CallMeMaybeVia` is dropped, which costs a relay path and nothing else (the peer stays
    /// on DERP or on a direct path). The production route layer always installs one via
    /// [`MagicSock::with_peer_cap_version`].
    peer_cap_version: Option<PeerCapVersionLookup>,
    /// Authorizes the relay server disco key before any bind handshake is sent.
    relay_server_verifier: Option<RelayServerVerifier>,
    /// One-shot guard so the "no binding verifier installed" warning is emitted at most once
    /// instead of on every dropped ping.
    warned_no_verifier: AtomicBool,
    /// One-shot guard so the "no peer capability lookup installed" warning is emitted at most once
    /// instead of on every dropped `CallMeMaybeVia`.
    warned_no_cap_lookup: AtomicBool,
    /// One-shot guard so the "every advertised relay address was refused" warning is emitted at
    /// most once per socket instead of once per `CallMeMaybeVia`.
    ///
    /// That refusal is the interop cost of [`relay_addr_allowed`](Self::relay_addr_allowed) — a
    /// self-hosted relay server on a private LAN address is turned away and the peer stays on DERP
    /// — and it is triggered by a *peer-supplied* message, so it is announced loudly exactly once
    /// and then left to the counters. See
    /// [`warn_relay_addrs_all_refused_once`](Self::warn_relay_addrs_all_refused_once).
    warned_relay_addrs_all_refused: AtomicBool,
    /// Log budget for disco pongs that failed to send (see
    /// [`note_pong_send_failure`](Self::note_pong_send_failure)).
    pong_send_failures: Mutex<WarnBudget>,
    /// Gate for accepting IPv6 disco candidates on the tailnet overlay (default `false`).
    ///
    /// The primary deployment is an IPv4-only privacy proxy / cloud exit node, so this defaults
    /// to `false` and the disco-candidate filters ([`is_pingable_candidate`] and
    /// [`is_learnable_candidate`](MagicSock::is_learnable_candidate)) then keep their exact
    /// historical IPv4-only behavior: every IPv6 candidate is rejected, byte-for-byte as before.
    /// When wired `true` from `ts_runtime::Env::enable_ipv6` (via
    /// [`MagicSock::with_enable_ipv6`]), the filters additionally accept IPv6 candidates that are
    /// valid global unicast addresses (rejecting loopback, link-local, multicast and unspecified;
    /// only `is_learnable_candidate` also accepts unique-local), provided the socket itself is
    /// dual-stack ([`MagicSock::sends_ipv6`]). This governs *only* which disco candidates are
    /// considered pingable — never the underlay bind or the exit egress path, both of which stay
    /// IPv4-only by their own gates.
    enable_ipv6: bool,
    /// Where [`self_endpoints`](Self::self_endpoints) reads the host's interface addresses: to
    /// expand a wildcard bind into the addresses peers can dial, and for the gated local IPv6
    /// candidates. `getifaddrs` in production; tests inject a fixed list.
    interface_addrs: crate::local_addrs::InterfaceAddrSource,
    /// Whether this node sits behind a symmetric (endpoint-dependent-mapping) NAT, per netcheck's
    /// `MappingVariesByDestIP`. When `true`, [`self_endpoints`](Self::self_endpoints) additionally
    /// advertises a hard-NAT [`SelfEndpointType::Stun4LocalPort`] guess pairing a reflexive IPv4
    /// with the local bound port. Set via [`set_symmetric_nat`](Self::set_symmetric_nat); defaults
    /// `false` (no extra candidate — byte-for-byte the prior behavior).
    symmetric_nat: AtomicBool,
    /// Whether control has switched this node's disco heartbeat off (the `silent-disco` node
    /// attribute on the **self** node, Go magicsock's `Conn.silentDiscoOn`).
    ///
    /// This is the socket-wide copy: [`set_silent_disco`](Self::set_silent_disco) pushes it onto
    /// every [`PeerPaths`] entry (Go `Conn.SetSilentDisco` → `forEachEndpoint(setHeartbeatDisabled)`),
    /// and it is stamped onto entries created later so a peer that joins the netmap afterwards is
    /// silent too. It is read directly on the data receive path, where it gates the compensating
    /// trust extension: with the flag clear — the default, and the overwhelmingly common case — that
    /// path does not take the `paths` lock at all and is byte-for-byte what it was.
    silent_disco: AtomicBool,
    /// Fast-path flag indicating at least one peer has an unconfirmed `pending_udp_rx` entry, so
    /// post-AEAD confirmation skips locking `self.paths` in steady state.
    has_pending_udp_rx: AtomicBool,
    /// Monotonic socket creation baseline used to pack 40-bit millisecond stamps into
    /// [`direct_rx_slots`](Self::direct_rx_slots).
    created_at: Instant,
    /// Lock-free 64-set × 2-way cache (`1 KiB`) throttling `PeerPaths::note_direct_rx` updates to
    /// [`crate::path::DIRECT_RX_STAMP_THROTTLE`] (`50ms`) during steady-state bidirectional
    /// WireGuard traffic (`0` `paths` mutex acquisitions for 49.99ms out of every 50ms).
    direct_rx_slots: Box<[[std::sync::atomic::AtomicU64; 2]; 64]>,
    /// Fast-path flag indicating at least one peer has armed `unanswered_direct_tx_since`, so the
    /// very first inbound authenticated packet disarms it immediately without waiting for the 50ms
    /// throttle window.
    has_unanswered_direct_tx: AtomicBool,
    /// Whether control has told this node that its network tolerates nothing but TCP on port 443
    /// (the `only-tcp-443` node attribute on the **self** node, Go magicsock's `Conn.onlyTCP443`).
    ///
    /// While set, **no datagram leaves this socket**: the send chokepoint
    /// [`send_udp`](Self::send_udp) refuses silently and [`send_stun_request`](Self::send_stun_request)
    /// refuses with [`Error::OnlyTcp443`]. Everything the tailnet still needs then rides DERP, which
    /// is TCP/443 and untouched by this flag — upstream's own summary of the attribute is that it
    /// "thus implies all traffic is over DERP".
    ///
    /// Written by [`set_only_tcp_443`](Self::set_only_tcp_443) off every netmap, so control
    /// withdrawing the attribute restores UDP with no restart (Go's `Conn.SetOnlyTCP443` is live
    /// too). `Relaxed` throughout: it is a single independent bool that orders nothing else, read
    /// on the send path and written on netmap application.
    only_tcp_443: AtomicBool,
    /// Waiters for an **on-demand** disco ping ([`ping_now`](Self::ping_now)): a `tx_id -> (addr, mpsc)`
    /// registry the inbound-pong handler notifies with the answering endpoint and measured RTT.
    /// Each on-demand ping uses a FRESH random `tx_id` distinct from any the periodic prober
    /// ([`send_pings`](Self::send_pings)) generates, so the prober can never consume an on-demand
    /// pong (and vice-versa). Notified only inside the `solicited` branch (a genuine `tx_id` match),
    /// and cleaned up on return/timeout so stale entries cannot linger. Locked disjointly from
    /// `paths`/`addr_to_disco`/`reflexive`/`stun_in_flight` — never nested with them.
    ping_waiters: Arc<Mutex<PingWaiterMap>>,
    /// Woken whenever a solicited disco pong transitions a peer's `best_addr` from `None` to
    /// `Some` (or a confirmed UDP path expires/invalidates `Some` to `None`), so the route updater
    /// promotes or demotes that peer immediately without waiting up to 2s.
    path_confirmed_notify: Arc<Notify>,
    /// Woken on the leading edge when an outbound direct-UDP send arms rapid blackhole monitoring.
    fast_failover_notify: Arc<Notify>,
    /// Woken when rapid blackhole probing marks an active direct path degraded or expired so
    /// `run_relay_allocator` starts standby `PeerRelay` allocation immediately instead of waiting
    /// up to 2s for `RELAY_ALLOC_TICK`.
    relay_standby_notify: Arc<Notify>,
    /// Per-peer **peer-relay** paths: a relay `addr:port` + VNI that a `CallMeMaybeVia` advertised
    /// and the bind handshake confirmed. See [`crate::relay`].
    ///
    /// Deliberately separate from `paths`: a relay address belongs to the *relay server*, not to
    /// the peer, and every frame on it is Geneve-encapsulated. Folding it into `PeerPaths` would
    /// make it a naked disco-ping target and a naked WireGuard destination — wrong on the wire and
    /// a candidate-set poisoning vector besides. Locked disjointly from
    /// `paths`/`addr_to_disco`/`reflexive`/`stun_in_flight`/`ping_waiters` — never nested with
    /// them.
    relay_paths: Arc<Mutex<RelayPaths>>,
    /// Bounded recent `(sender, tx_id)` ring for inbound DISCO Pings to drop spoofed/captured
    /// Ping replays before emitting a Pong.
    /// Two-generation time-windowed per-peer ping txid deduplication (`[H-06]`).
    recent_ping_txids: Mutex<HashMap<[u8; 32], relay_disco::TimedReplaySet<disco::TxId>>>,
    /// Two-generation time-windowed per-sender 24-byte Disco box-nonce deduplication for
    /// UDP/Geneve, keyed by X25519 cofactor ID so torsion variants share one set (`[H-06]`).
    recent_disco_nonces: Mutex<HashMap<[u8; 32], relay_disco::TimedReplaySet<[u8; 24]>>>,
    /// Isolated two-generation DERP Disco box-nonce deduplication keyed by X25519 cofactor ID
    /// so DERP floods cannot saturate a peer's UDP/Geneve nonce set (`[M-03]`).
    recent_derp_disco_nonces: Mutex<HashMap<[u8; 32], relay_disco::TimedReplaySet<[u8; 24]>>>,
    /// Per-peer `(peer, signal_kind)` millitoken rate-limit buckets throttling inbound DERP
    /// `CallMeMaybe` forced ping sweeps and `CallMeMaybeVia` bind fan-out bursts.
    derp_signal_buckets: Mutex<DerpSignalBuckets>,
    /// Monotonic source for the bind handshake's `generation` field. Upstream requires a new,
    /// non-zero value per handshake; [`next_handshake_generation`](Self::next_handshake_generation)
    /// skips zero on wrap.
    handshake_generation: std::sync::atomic::AtomicU32,
    /// Optional built-in UDP Peer Relay server hosted by this node (`--relay-server-port`).
    relay_server: Mutex<Option<Arc<crate::relay_server::UdpRelayServer>>>,
    /// Optional ACL capability authorizer checking `tailscale.com/cap/relay` for inbound `0x08`
    /// allocation requests.
    relay_alloc_authorizer: Option<RelayAllocAuthorizer>,
    /// Pending outbound `0x08` allocation requests and queued `CallMeMaybeVia` announcements.
    relay_alloc: Mutex<relay_alloc::RelayAllocState>,
    /// Signalled whenever `handle_allocate_relay_response` queues a `CallMeMaybeVia` announcement.
    via_ready_notify: Arc<Notify>,
    /// Operator-configured UDP leg selection policy (`PathPolicy::to_u8` / `from_u8`).
    path_policy: std::sync::atomic::AtomicU8,
    /// Optional relay cost multiplier override in permille (`0` = `None`, non-zero = permille).
    relay_cost_permille: std::sync::atomic::AtomicU32,
    /// Per-peer active UDP leg (`Direct` vs `PeerRelay`) + bounded (`<= 1h`, `<= 4096` peers)
    /// `Auto`-policy winning leg memory under one disjoint mutex (`0` extra locks or HashMap
    /// writes on steady-state WireGuard sends).
    udp_legs: Mutex<relay_alloc::UdpLegState>,
    /// Monotonic epoch bumped whenever `rebind()`, `set_only_tcp_443()`, `set_path_policy()`,
    /// `retain_peers()`, or `detach_transferred_inactive_disco()` invalidates leg state, preventing
    /// concurrent in-flight `select_udp_leg_inner` calls from resurrecting cleared entries.
    leg_memory_epoch: std::sync::atomic::AtomicU64,
    /// Opt-in gate permitting RFC 1918 private IPv4 and IPv6 ULA addresses as Peer Relay candidates.
    allow_private_relay_addrs: AtomicBool,
    /// True only while `!reuse_port` `rebind()` is actively swapping the underlay socket (`[D-H02]`).
    rebind_gap: tokio::sync::watch::Sender<bool>,
    /// Bounded LRU-cached X25519 `SalsaBox` map keyed by verified/known peer `DiscoPublicKey`,
    /// storing `(box, lru_stamp, cofactor_id)` (`[M-10]`, `[M-07]`).
    disco_boxes: Mutex<HashMap<DiscoPublicKey, CachedDiscoBox>>,
    /// Bounded pre-AEAD scratch LRU cache eliminating repeated uncached X25519 DH on known keys
    /// without polluting authenticated `disco_boxes` (`post-44e71b3` Slice 2).
    pre_aead_disco_boxes: Mutex<HashMap<DiscoPublicKey, CachedDiscoBox>>,
    /// Per-key cofactor-ID cache maintained alongside `paths`, `relay_paths`, and replay retention.
    key_cofactors: Mutex<HashMap<DiscoPublicKey, [u8; 32]>>,
    /// Bounded negative cache of non-contributory / self-equivalent disco keys so repeated bad keys
    /// never redo X25519 cofactor checks or drain uncached DH buckets (`Red-Team 2 #3`).
    invalid_disco_keys: Mutex<std::collections::HashSet<DiscoPublicKey>>,
    disco_box_clock: std::sync::atomic::AtomicU64,
    /// Per-instance randomized SipHash state for striped Disco source buckets (`[H-07]`).
    disco_src_hasher: std::collections::hash_map::RandomState,
    udp_uncached_dh_bucket: Mutex<(u64, Instant)>,
    udp_uncached_dh_src_buckets: Mutex<Box<[(u64, Instant); 1024]>>,
    udp_pre_aead_src_buckets: Mutex<Box<[(u64, Instant); 1024]>>,
    udp_pre_aead_confirmed_buckets: Mutex<Box<[(u64, Instant); 1024]>>,
    udp_pre_aead_known_buckets: Mutex<Box<[(u64, Instant); 1024]>>,
    udp_pre_aead_soft_agg_bucket: Mutex<(u64, Instant)>,
    udp_pre_aead_soft_sender_buckets: Mutex<Box<[(u64, Instant); 1024]>>,
    udp_pre_verifier_src_buckets: Mutex<Box<[(u64, Instant); 1024]>>,
    /// Global aggregate cap for pre-verifier UDP disco frames (M3): bounds total AEAD work
    /// even when the attacker rotates spoofed source IPs across the per-source stripes.
    udp_pre_verifier_global_bucket: Mutex<(u64, Instant)>,
    udp_pre_aead_disco_bucket: Mutex<(u64, Instant)>,
    /// Global post-AEAD UDP/Geneve disco token bucket (`(millitokens, last_refill)`).
    udp_disco_bucket: Mutex<(u64, Instant)>,
    /// Per-sender (cofactor-keyed) post-AEAD UDP/Geneve disco token buckets (`[D-H01]`).
    udp_disco_sender_buckets: Mutex<HashMap<[u8; 32], (u64, Instant)>>,
    /// Per-DERP-source uncached X25519 DH token buckets throttling bogus `claimed_sender` frames (`[D-L02]`).
    derp_uncached_dh_buckets: Mutex<HashMap<NodePublicKey, (u64, Instant)>>,
    /// Per-DERP-source pre-AEAD token buckets for every DERP-relayed disco frame, including
    /// cached-box and scratch hits (2A-2).
    derp_pre_aead_src_buckets: Mutex<HashMap<NodePublicKey, (u64, Instant)>>,
    /// Cached host interface IPs refreshed during `self_endpoints` to reject self-hairpin peer candidates (`[M-14]`).
    cached_self_ips: Mutex<std::collections::HashSet<IpAddr>>,
    /// Short-TTL (`5s`) cache for `dynamic_relay_ips()` avoiding repeated `getifaddrs()` walks on
    /// inbound `0x08` allocation bursts (`[H-04]`).
    cached_dynamic_relay_ips: Mutex<Option<(Instant, bool, Vec<IpAddr>)>>,
    /// Test-only: accept a **loopback** relay `addr:port`, which
    /// [`is_pingable_candidate`](Self::is_pingable_candidate) would reject.
    ///
    /// Same seam, and the same reasoning, as [`add_peer_endpoints_unfiltered`](Self::add_peer_endpoints_unfiltered):
    /// the end-to-end peer-relay test uses a loopback address for its stand-in relay server, which
    /// the production filter correctly refuses. Loopback only: every other class stays refused, so a
    /// test running under the waiver still gets the production verdict on a private, link-local or
    /// unspecified address. The stand-in must be loopback rather than a documentation address
    /// because a socket bound to `127.0.0.1` cannot send off-host on Linux (`EINVAL`), which ends a
    /// handshake at its first send. Never compiled into a release build.
    #[cfg(any(test, feature = "test-harness"))]
    allow_loopback_relay: AtomicBool,
    /// Test-only: a copy of every datagram the peer-relay leg puts on the wire, as
    /// `(destination, bytes)`.
    ///
    /// The end-to-end peer-relay test asserts on the *exact bytes* this node emits — the Geneve
    /// header's control bit and VNI, which disco message is inside, and which key it is sealed to
    /// — none of which is observable from the outside without a second host receiving them.
    /// Tapping the one send point is how that test reads them. Never compiled into a release
    /// build, and it only ever copies; the real send still happens.
    #[cfg(test)]
    relay_send_tap: Mutex<Option<RelaySendTap>>,
    /// Test-only: destinations [`send_udp`](Self::send_udp) fails with `EHOSTUNREACH` instead of
    /// sending to, standing in for a host the kernel refuses to reach. Never compiled into a
    /// release build.
    #[cfg(test)]
    unreachable: Mutex<std::collections::HashSet<SocketAddr>>,
}

/// Test-only: the sending half of [`MagicSock::relay_send_tap`], as `(destination, bytes)`.
#[cfg(test)]
type RelaySendTap = mpsc::UnboundedSender<(SocketAddr, Vec<u8>)>;

/// Test-only: the receiving half handed to a test by [`MagicSock::tap_relay_sends`].
#[cfg(test)]
type RelaySendTapRx = mpsc::UnboundedReceiver<(SocketAddr, Vec<u8>)>;

impl MagicSock {
    /// Bind the underlay UDP socket.
    ///
    /// Per the anti-leak rules this socket is the only egress path; bind it to the address
    /// the deployment wants traffic to originate from. IPv4 only in our deployment (IPv6 is
    /// disabled), but any bindable [`SocketAddr`] is accepted.
    pub async fn bind(
        bind_addr: SocketAddr,
        our_disco: DiscoPrivateKey,
        our_node_key: NodePublicKey,
    ) -> Result<Self, Error> {
        Self::bind_with_settings_and_queues(
            bind_addr,
            our_disco,
            our_node_key,
            crate::connected::Settings::from_env(),
            1,
        )
        .await
    }

    /// Bind a [`MagicSock`] with up to `queues` (`1..=MAX_UDP_QUEUES`) parallel Linux
    /// `SO_REUSEPORT` UDP sockets sharing a single local `(IP, port)` (1 socket on non-Linux or
    /// when `connected_sockets` is enabled).
    ///
    /// Callers configuring `queues > 1` must drain every queue `0..self.udp_queue_count()` via
    /// [`Self::recv_data_batch_queue_into`].
    pub async fn bind_with_queues(
        bind_addr: SocketAddr,
        our_disco: DiscoPrivateKey,
        our_node_key: NodePublicKey,
        queues: usize,
    ) -> Result<Self, Error> {
        Self::bind_with_settings_and_queues(
            bind_addr,
            our_disco,
            our_node_key,
            crate::connected::Settings::from_env(),
            queues,
        )
        .await
    }

    /// [`bind`](Self::bind) with explicit connected-socket settings instead of the environment.
    #[cfg(test)]
    pub(crate) async fn bind_with(
        bind_addr: SocketAddr,
        our_disco: DiscoPrivateKey,
        our_node_key: NodePublicKey,
        settings: crate::connected::Settings,
    ) -> Result<Self, Error> {
        Self::bind_with_settings_and_queues(bind_addr, our_disco, our_node_key, settings, 1).await
    }

    async fn bind_with_settings_and_queues(
        bind_addr: SocketAddr,
        our_disco: DiscoPrivateKey,
        our_node_key: NodePublicKey,
        settings: crate::connected::Settings,
        queues: usize,
    ) -> Result<Self, Error> {
        let (mut group, port_lock) =
            bind_underlay_group(bind_addr, settings.connected_sockets, queues).await?;
        let total_queues = group.len();
        let (sock, udp_gro) = group.remove(0);
        if settings != Default::default() || udp_gro || total_queues > 1 {
            tracing::info!(
                ?settings,
                udp_gro,
                udp_queues = total_queues,
                "magicsock: socket options configured"
            );
        }
        let (connected, connected_rx) = ConnectedSockets::new(settings);
        let bound_addr = sock.local_addr()?;
        let sock_tx = tokio::sync::watch::Sender::new(Some(Arc::new(sock)));
        let rebound = sock_tx.subscribe();
        let udp_gro_active = Arc::new(AtomicBool::new(udp_gro));

        let gro_budget = (total_queues > 1)
            .then(|| crate::receive_batch::GroSlotBudget::new(total_queues));
        let mut extra_socks = Vec::with_capacity(group.len());
        let mut extra_gro_active = Vec::with_capacity(group.len());
        let mut extra_rx = Vec::with_capacity(group.len());
        for (sib_sock, sib_gro) in group {
            let sib_tx = tokio::sync::watch::Sender::new(Some(Arc::new(sib_sock)));
            let sib_rebound = sib_tx.subscribe();
            let sib_gro_flag = Arc::new(AtomicBool::new(sib_gro));
            extra_socks.push(sib_tx);
            extra_gro_active.push(Arc::clone(&sib_gro_flag));
            extra_rx.push(tokio::sync::Mutex::new(ReceiveState::new_with_gro_budget(
                None,
                sib_rebound,
                sib_gro_flag,
                sib_gro,
                total_queues,
                gro_budget.clone(),
            )));
        }

        let initial_gen = (rand::rng().next_u32() & 0x00FF_FFFF).max(1);
        let now_init = Self::clock_now();
        let our_disco_pub = our_disco.public_key();
        let our_disco_cofactor_id = ts_keys::x25519_cofactor_id(&our_disco_pub.to_bytes());
        let ms = Self {
            sock: sock_tx,
            extra_socks,
            bound_addr: Mutex::new(bound_addr),
            rebinding: tokio::sync::Mutex::new(()),
            connected: Mutex::new(connected),
            connected_sockets: settings.connected_sockets,
            connected_rx: tokio::sync::Mutex::new(ReceiveState::new_with_gro_budget(
                Some(connected_rx),
                rebound,
                Arc::clone(&udp_gro_active),
                udp_gro,
                total_queues,
                gro_budget,
            )),
            extra_rx,
            udp_gro_active,
            extra_gro_active,
            port_lock: Mutex::new(port_lock),
            our_disco,
            our_disco_pub,
            our_disco_cofactor_id,
            our_node_key: Mutex::new(our_node_key),
            paths: Default::default(),
            addr_to_disco: Default::default(),
            endpoint_owners: Mutex::new(()),
            reflexive: Default::default(),
            portmapped: Arc::new(Mutex::new(None)),
            stun_in_flight: Default::default(),
            binding_verifier: None,
            member_verifier: None,
            peer_cap_version: None,
            relay_server_verifier: None,
            warned_no_verifier: AtomicBool::new(false),
            warned_no_cap_lookup: AtomicBool::new(false),
            warned_relay_addrs_all_refused: AtomicBool::new(false),
            pong_send_failures: Mutex::default(),
            enable_ipv6: false,
            interface_addrs: Arc::new(crate::local_addrs::system_interface_addrs),
            symmetric_nat: AtomicBool::new(false),
            silent_disco: AtomicBool::new(false),
            has_pending_udp_rx: AtomicBool::new(false),
            created_at: now_init,
            direct_rx_slots: Box::new(core::array::from_fn(|_| {
                [
                    std::sync::atomic::AtomicU64::new(0),
                    std::sync::atomic::AtomicU64::new(0),
                ]
            })),
            has_unanswered_direct_tx: AtomicBool::new(false),
            only_tcp_443: AtomicBool::new(false),
            ping_waiters: Default::default(),
            path_confirmed_notify: Arc::new(Notify::new()),
            fast_failover_notify: Arc::new(Notify::new()),
            relay_standby_notify: Arc::new(Notify::new()),
            relay_paths: Default::default(),
            recent_ping_txids: Default::default(),
            recent_disco_nonces: Default::default(),
            recent_derp_disco_nonces: Default::default(),
            derp_signal_buckets: Default::default(),
            handshake_generation: std::sync::atomic::AtomicU32::new(initial_gen),
            relay_server: Mutex::new(None),
            relay_alloc_authorizer: None,
            relay_alloc: Mutex::default(),
            via_ready_notify: Arc::new(Notify::new()),
            path_policy: std::sync::atomic::AtomicU8::new(crate::quality::PathPolicy::Auto.to_u8()),
            relay_cost_permille: std::sync::atomic::AtomicU32::new(0),
            udp_legs: Mutex::default(),
            leg_memory_epoch: std::sync::atomic::AtomicU64::new(1),
            allow_private_relay_addrs: AtomicBool::new(false),
            rebind_gap: tokio::sync::watch::Sender::new(false),
            disco_boxes: Mutex::default(),
            pre_aead_disco_boxes: Mutex::default(),
            key_cofactors: Mutex::default(),
            invalid_disco_keys: Mutex::default(),
            disco_box_clock: std::sync::atomic::AtomicU64::new(1),
            disco_src_hasher: std::collections::hash_map::RandomState::new(),
            udp_uncached_dh_bucket: Mutex::new((256_000, now_init)),
            udp_uncached_dh_src_buckets: Mutex::new(Box::new([(16_000, now_init); 1024])),
            udp_pre_aead_src_buckets: Mutex::new(Box::new([(256_000, now_init); 1024])),
            udp_pre_aead_confirmed_buckets: Mutex::new(Box::new([(1_024_000, now_init); 1024])),
            udp_pre_aead_known_buckets: Mutex::new(Box::new([(1_024_000, now_init); 1024])),
            udp_pre_aead_soft_agg_bucket: Mutex::new((8_192_000, now_init)),
            udp_pre_aead_soft_sender_buckets: Mutex::new(Box::new(
                [(disco_crypto::SOFT_SENDER_BURST_MT, now_init); 1024],
            )),
            udp_pre_verifier_src_buckets: Mutex::new(Box::new([(128_000, now_init); 1024])),
            udp_pre_verifier_global_bucket: Mutex::new((1_024_000, now_init)),
            udp_pre_aead_disco_bucket: Mutex::new((65_536_000, now_init)),
            udp_disco_bucket: Mutex::new((2_048_000, now_init)),
            udp_disco_sender_buckets: Mutex::default(),
            derp_uncached_dh_buckets: Mutex::default(),
            derp_pre_aead_src_buckets: Mutex::default(),
            cached_self_ips: Mutex::default(),
            cached_dynamic_relay_ips: Mutex::new(None),
            #[cfg(any(test, feature = "test-harness"))]
            allow_loopback_relay: AtomicBool::new(false),
            #[cfg(test)]
            relay_send_tap: Mutex::new(None),
            #[cfg(test)]
            unreachable: Mutex::default(),
        };
        ms.refresh_cached_self_ips_from_ifaces(None, &[]);
        Ok(ms)
    }

    /// Return this socket's current claimed-sender [`NodePublicKey`] embedded in outbound disco pings.
    pub fn node_key(&self) -> NodePublicKey {
        *lock(&self.our_node_key)
    }

    /// Update this socket's claimed-sender [`NodePublicKey`] after control accepts a rotated node key.
    pub fn set_node_key(&self, key: NodePublicKey) {
        *lock(&self.our_node_key) = key;
    }

    /// The current underlay socket. Clones the `Arc` out of the watch channel, so a concurrent
    /// [`rebind`](Self::rebind) swaps the socket for *subsequent* calls while an in-progress send
    /// keeps using the socket it already cloned. A parked receive does not keep it:
    /// [`fill_receive`](Self::fill_receive) also watches the channel and lets go when it changes.
    ///
    /// Waits while a rebind is between closing the old socket and publishing the new one, so a
    /// send that lands in the gap goes out of the new socket, as a write does in Go
    /// (`writeToUDPAddrPortWithInitPconn` retries on the current conn once `bindSocket` releases
    /// the lock). After a rebind that could bind nothing at all this waits for the next rebind to
    /// publish a socket, as Go parks its receive funcs on a conn that blocks forever "for a future
    /// in which we get a link change and we can try binding again".
    #[cfg(test)]
    async fn sock(&self) -> Arc<UdpSocket> {
        let mut rx = self.sock.subscribe();
        Self::bound_socket(&mut rx).await
    }

    /// Wait for a published socket through a receiver the caller keeps, so the receiver has seen
    /// the socket it returns and `changed()` on it fires only for the next swap.
    async fn bound_socket(
        rx: &mut tokio::sync::watch::Receiver<Option<Arc<UdpSocket>>>,
    ) -> Arc<UdpSocket> {
        let bound = rx
            .wait_for(Option::is_some)
            .await
            .expect("the sender lives in MagicSock, which outlives every receiver");
        bound
            .clone()
            .expect("wait_for returns only once a socket is published")
    }

    /// Number of bound underlay UDP queue sockets sharing this [`MagicSock`]'s single local port (`>= 1`).
    #[inline]
    pub fn udp_queue_count(&self) -> usize {
        1 + self.extra_socks.len()
    }

    /// Return the currently bound underlay socket for outbound sends on `queue_hint`, falling back
    /// seamlessly to primary socket `0` (`try_sock`) during a rebind gap or partial sibling bind.
    pub(super) async fn try_sock_for_queue(
        &self,
        queue_hint: usize,
    ) -> Result<Arc<UdpSocket>, Error> {
        let total = self.udp_queue_count();
        if total > 1 && !*self.rebind_gap.borrow() {
            let idx = queue_hint % total;
            if idx > 0
                && let Some(s) = self.extra_socks[idx - 1].borrow().clone()
            {
                return Ok(s);
            }
        }
        self.try_sock().await
    }

    /// Return the currently bound underlay socket for outbound sends: waits across an active
    /// `rebind()` swap gap via a state-based `watch` channel (no lost wakeups), and fails closed
    /// immediately with `NotConnected` if a prior `rebind()` failed (`[M-13]`, `[D-H02]`).
    pub(super) async fn try_sock(&self) -> Result<Arc<UdpSocket>, Error> {
        if let Some(s) = self.sock.borrow().clone() {
            return Ok(s);
        }
        let mut rx = self.sock.subscribe();
        let mut gap_rx = self.rebind_gap.subscribe();
        loop {
            if let Some(s) = rx.borrow_and_update().clone() {
                return Ok(s);
            }
            if !*gap_rx.borrow_and_update() {
                if let Some(s) = rx.borrow().clone() {
                    return Ok(s);
                }
                return Err(Error::Io(std::io::Error::new(
                    std::io::ErrorKind::NotConnected,
                    "underlay UDP socket is unbound after a failed rebind",
                )));
            }
            tokio::select! {
                _ = rx.changed() => {}
                _ = gap_rx.changed() => {}
            }
        }
    }

    /// Write one datagram to the bound underlay socket — the chokepoint every *data-path* UDP send
    /// in this transport passes through, disco and WireGuard alike, and the one place control's
    /// `only-tcp-443` attribute has to be honoured for them.
    ///
    /// Mirrors Go magicsock's `sendUDPStd`, including the shape of its return: `Ok(true)` when the
    /// datagram was written, `Ok(false)` when it was **refused** because this node is in
    /// TCP-443-only mode. The refusal is deliberately not an error, and that is load-bearing —
    /// upstream returns `(false, nil)` precisely so the caller treats the path as *unused* rather
    /// than *broken*: no send-error counter moves, no path is marked bad, and nothing is logged at
    /// a level an operator would read as a fault. With every disco ping refused too, each peer's
    /// trust window lapses within [`TRUST_DURATION`](crate::TRUST_DURATION) and the route
    /// layer relays it over DERP, which is TCP/443 and untouched.
    ///
    #[cfg(test)]
    async fn send_udp(&self, buf: &[u8], addr: SocketAddr) -> Result<bool, Error> {
        self.send_udp_from_on_queue(0, buf, addr, None)
            .await
            .map(|(sent, _)| sent)
    }

    /// The netcheck-shaped send ([`send_stun_request`](Self::send_stun_request)) does **not** come
    /// through here: it carries Go's *other* refusal kind, an explicit [`Error::OnlyTcp443`], for
    /// the same reason Go splits `sendUDPStd` from `sendUDPNetcheck`. Collapsing the two would
    /// either mark every peer unreachable or fabricate a netcheck result.
    ///
    /// Pins `local_ip` via `IP_PKTINFO` / `IPV6_PKTINFO` on wildcard-bound sockets, returning
    /// `(sent, local_ip_invalidated)`.
    async fn send_udp_from_on_queue(
        &self,
        queue_hint: usize,
        buf: &[u8],
        addr: SocketAddr,
        local_ip: Option<IpAddr>,
    ) -> Result<(bool, bool), Error> {
        if self.only_tcp_443() {
            return Ok((false, false));
        }
        #[cfg(test)]
        if lock(&self.unreachable).contains(&addr) {
            return Err(Error::Io(std::io::ErrorKind::HostUnreachable.into()));
        }
        let sock = self.try_sock_for_queue(queue_hint).await?;
        if self.only_tcp_443() {
            return Ok((false, false));
        }
        let connected = {
            let mut c = lock(&self.connected);
            if c.enabled() {
                c.socket_for(addr, local_ip)
            } else {
                None
            }
        };
        if let Some(c) = connected {
            let sent = if buf.len() > crate::pktinfo::max_udp_payload_for(addr) {
                Err(crate::pktinfo::emsgsize_error())
            } else {
                c.send(buf).await
            };
            lock(&self.connected).note_send_result(addr, &c, sent.is_ok());
            match sent {
                Ok(_) => return Ok((true, false)),
                // E.g. a pending ICMP error reported on the connected socket; this datagram
                // still goes out of the shared socket.
                Err(e) => {
                    tracing::trace!(%addr, error = %e, "connected send failed; using shared socket")
                }
            }
        }
        let bound_addr = *lock(&self.bound_addr);
        let invalidated =
            crate::pktinfo::send_to_from(&sock, buf, addr, local_ip, bound_addr).await?;
        if invalidated {
            // The kernel refused the pinned `local_ip` for this destination: drop the cached
            // connected socket so the next send re-selects a working interface instead of
            // reusing the stale pin (`Dual 2A-5`).
            lock(&self.connected).remove(addr);
        }
        self.note_shared_sent(addr, buf.len(), &sock, local_ip);
        Ok((true, invalidated))
    }

    /// Send to `addr` for `peer` with optional sticky `local_ip`, clearing `addr`'s cached
    /// `local_ip` if `sendmsg` reported it unusable and fell back to plain `send_to`.
    pub(super) async fn send_udp_for_peer_on_queue(
        &self,
        queue_hint: usize,
        peer: &DiscoPublicKey,
        buf: &[u8],
        addr: SocketAddr,
        local_ip: Option<IpAddr>,
    ) -> Result<bool, Error> {
        let (sent, invalidated) = self
            .send_udp_from_on_queue(queue_hint, buf, addr, local_ip)
            .await?;
        if invalidated {
            let mut paths = lock(&self.paths);
            if let Some(pp) = paths.get_mut(peer) {
                pp.set_candidate_local_ip(addr, None);
            }
            if let Some((_, pp)) = paths.inactive_owner_mut_with_key(peer) {
                pp.set_candidate_local_ip(addr, None);
            }
        }
        Ok(sent)
    }

    #[allow(dead_code)]
    async fn send_udp_for_peer(
        &self,
        peer: &DiscoPublicKey,
        buf: &[u8],
        addr: SocketAddr,
        local_ip: Option<IpAddr>,
    ) -> Result<bool, Error> {
        self.send_udp_for_peer_on_queue(0, peer, buf, addr, local_ip)
            .await
    }

    /// Whether the currently bound underlay socket is on loopback (unit-test localhost harnesses).
    fn is_bound_to_loopback(&self) -> bool {
        lock(&self.bound_addr).ip().is_loopback()
    }

    /// Drop `local_ip` candidates that must never be pinned as sticky underlay sources (Tailscale
    /// overlay IPs, unspecified/multicast/broadcast/link-local, or loopback on non-loopback sockets).
    fn sanitize_local_ip(&self, local_ip: Option<IpAddr>) -> Option<IpAddr> {
        let ip = local_ip.map(|ip| ip.to_canonical())?;
        if !crate::pktinfo::usable_local_ip(ip) || crate::local_addrs::is_tailscale_ip(ip) {
            return None;
        }
        if ip.is_loopback() && !self.is_bound_to_loopback() {
            return None;
        }
        Some(ip)
    }

    /// Guard inbound Ping Pong replies so spoofed Ping sources cannot elicit host-sourced UDP
    /// reflection toward unspecified/multicast/broadcast/link-local/overlay-ULA/unsolicited-loopback.
    fn pong_reply_target_allowed(&self, from: &SocketAddr) -> bool {
        let addr = canonical_socket_addr(*from);
        if addr.port() == 0 {
            return false;
        }
        if self.is_own_bound_endpoint(&addr) {
            return false;
        }
        match addr.ip() {
            IpAddr::V4(ip) => {
                let oct = ip.octets();
                if ip.is_unspecified()
                    || ip.is_multicast()
                    || ip.is_broadcast()
                    || ip.is_link_local()
                    || oct[0] == 0
                    || oct[0] >= 240
                    || oct == [168, 63, 129, 16]
                    || oct == [100, 100, 100, 100]
                {
                    return false;
                }
                !ip.is_loopback() || self.is_bound_to_loopback()
            }
            IpAddr::V6(ip) => {
                if !self.sends_ipv6() {
                    return false;
                }
                if ip.is_unspecified()
                    || ip.is_multicast()
                    || ip.is_unicast_link_local()
                    || crate::local_addrs::is_forbidden_v6_special(ip)
                {
                    return false;
                }
                !ip.is_loopback() || self.is_bound_to_loopback()
            }
        }
    }

    /// Count `len` bytes the kernel accepted for `addr` on `sock` toward a connected socket.
    /// Skipped when a [`rebind`](Self::rebind) has published another socket since: a connected
    /// socket opened now would share the old socket's port. The check is made under the
    /// `connected` lock, which a rebind takes to clear the table after publishing, so a socket
    /// opened here is never left behind by one.
    fn note_shared_sent(
        &self,
        addr: SocketAddr,
        len: usize,
        sock: &Arc<UdpSocket>,
        expected_local_ip: Option<IpAddr>,
    ) {
        if !self.connected_sockets || self.only_tcp_443() {
            return;
        }
        let mut c = lock(&self.connected);
        if self.only_tcp_443() {
            return;
        }
        let current = self
            .sock
            .borrow()
            .as_ref()
            .is_some_and(|s| Arc::ptr_eq(s, sock));
        if current {
            c.note_sent_with_local_ip(addr, len, sock, expected_local_ip);
        }
    }

    /// Whether the underlay socket can send to an IPv6 address at all: only a dual-stack `[::]`
    /// bind can (`enable_ipv6`, and the host let it). The IPv4-only default, and the inert IPv4
    /// fallback a dual-stack bind takes on a host with IPv6 off, cannot. Read from the bound
    /// address rather than from `enable_ipv6` so the fallback case answers truthfully.
    fn sends_ipv6(&self) -> bool {
        lock(&self.bound_addr).is_ipv6()
    }

    /// Whether control has put this node in TCP-443-only mode — see
    /// [`set_only_tcp_443`](Self::set_only_tcp_443).
    pub fn only_tcp_443(&self) -> bool {
        self.only_tcp_443.load(Ordering::Acquire)
    }

    /// Tell this socket whether control has put the node in TCP-443-only mode (the `only-tcp-443`
    /// attribute on the **self** node). Go magicsock's `Conn.SetOnlyTCP443`.
    ///
    /// Live, not start-time: the netmap handler calls this on every netmap, so control granting the
    /// attribute silences UDP immediately and control withdrawing it restores UDP with no restart.
    /// Idempotent; a real change is logged once at `info` because it takes the whole node off the
    /// direct datapath and onto DERP, which an operator reading latency numbers needs to see.
    pub fn set_only_tcp_443(&self, on: bool) {
        let changed = {
            let guard = lock(&self.relay_server);
            let changed = self.only_tcp_443.swap(on, Ordering::Release) != on;
            let cur = self.only_tcp_443();
            if let Some(srv) = guard.as_ref() {
                srv.set_only_tcp_443(cur);
            }
            changed
        };
        if changed {
            tracing::info!(
                only_tcp_443 = on,
                "control changed TCP-443-only mode; UDP sends from the underlay socket are \
                 refused while it is on and every peer rides DERP",
            );
            self.path_confirmed_notify.notify_one();
        }
        if self.only_tcp_443() {
            self.clear_udp_state_for_only_tcp_443();
        }
    }

    /// Re-bind the underlay UDP socket after a network/link change (Wi-Fi switch, sleep/wake), and
    /// invalidate the now-stale local NAT mapping. The daemon calls this from its own link-change
    /// monitor (it owns OS netmon; the engine owns the socket). Mirrors Go magicsock's
    /// `Conn.Rebind()` + `resetEndpointStates`.
    ///
    /// What it does, and deliberately does NOT do:
    /// - **Re-binds the UDP socket on the same port** (the new mapping keeps our advertised port)
    ///   with an ephemeral fallback if the port can't be re-bound. In the default mode this is
    ///   two-phase, as Go's `bindSocket`: the parked receive loop is told to let go of the old
    ///   socket, the socket is dropped (closed) so its port is free, the same port is bound again,
    ///   and the new socket is published. Sends and receives that land in the gap wait for the new
    ///   socket; datagrams that arrive in the gap are lost, as in Go. With connected sockets on,
    ///   `SO_REUSEPORT` lets the same port bind beside the old socket, so there is no gap and the
    ///   old socket serves until the new one is published. IPv4-only unless `enable_ipv6` (then
    ///   dual-stack `[::]:0` with an inert IPv4 fallback) — byte-for-byte the `bind` family rule,
    ///   so the sacred IPv4-only invariant is preserved.
    /// - **Clears the reflexive (STUN-learned) set and every peer's confirmed best path** (keeping
    ///   candidate endpoints): the old reflexive addresses and direct paths were valid only for the
    ///   old NAT mapping. Peers fail closed back to DERP until a candidate re-confirms over the new
    ///   socket (the disco pinger + STUN prober loops re-derive on their next tick; the caller may
    ///   nudge them). Anti-leak holds throughout: a peer with no confirmed path relays over DERP,
    ///   never a host dial, so the re-derivation window cannot leak.
    /// - Does **NOT** touch peers, disco keys, the netmap, or DERP — only the socket + the
    ///   mapping-derived state. WireGuard sessions survive (they ride whatever underlay carries them).
    ///
    /// On a bind error with connected sockets on, the existing socket is kept (we do not tear down
    /// connectivity to chase a rebind that failed). In the default mode the old socket is already
    /// closed by then, and `rebind_socket` has tried the same port and an ephemeral one; if both
    /// failed nothing is bound, sends and receives wait, and the next link change tries again, as
    /// in Go. Either way the error is returned so the caller can log/retry.
    pub async fn rebind(&self) -> Result<(), Error> {
        let _one_at_a_time = self.rebinding.lock().await;
        // Re-bind the same local port so our advertised endpoint stays stable; fall back to an
        // ephemeral port if it can't be. Honor the IPv4-only-by-default invariant via the same
        // family choice `bind` uses.
        let current_port = lock(&self.bound_addr).port();
        let want_v6 = self.enable_ipv6;
        let reuse_port = lock(&self.connected).enabled();
        let desired_queues = self.udp_queue_count();
        struct RebindGapGuard<'a>(&'a MagicSock);
        impl Drop for RebindGapGuard<'_> {
            fn drop(&mut self) {
                self.0.rebind_gap.send_replace(false);
            }
        }
        let mut gap_guard: Option<RebindGapGuard<'_>> = None;
        let (mut new_group, new_port_lock) = if reuse_port {
            // `SO_REUSEPORT` (Apple connected sockets, 1 shared socket): the same port binds beside
            // the old socket, so the swap needs no gap and the old socket keeps serving until the
            // new one is published.
            match rebind_socket_group(current_port, want_v6, true, 1).await {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!(error = %e, "rebind: re-bind failed, keeping existing socket");
                    return Err(e.into());
                }
            }
        } else {
            self.rebind_gap.send_replace(true);
            gap_guard = Some(RebindGapGuard(self));
            // Two-phase, as Go's `bindSocket`: close all old queue sockets and drop the old port
            // lock first under one shared release deadline so the port is completely free before
            // binding the new group.
            let mut old_socks = Vec::with_capacity(desired_queues);
            if let Some(old0) = self.sock.send_replace(None) {
                old_socks.push(old0);
            }
            for tx in &self.extra_socks {
                if let Some(old_q) = tx.send_replace(None) {
                    old_socks.push(old_q);
                }
            }
            let old_lock = lock(&self.port_lock).take();
            self.wait_for_release_all(old_socks).await;
            drop(old_lock);
            match rebind_socket_group(current_port, want_v6, false, desired_queues).await {
                Ok(s) => s,
                Err(e) => {
                    // All old sockets are already closed (`self.sock == None`): invalidate stale NAT
                    // mappings and confirmed direct/relay paths immediately so peers fail closed to
                    // DERP instead of stranding traffic on an unbound socket (`[M-13]`).
                    self.invalidate_on_rebind();
                    tracing::warn!(
                        error = %e,
                        "rebind: re-bind failed; nothing is bound until the next rebind succeeds"
                    );
                    return Err(e.into());
                }
            }
        };

        let (new_sock, udp_gro) = new_group.remove(0);

        // Invalidate stale pre-rebind NAT/path/`local_ip` state BEFORE publishing any socket in
        // the new group (`[RT-M1]`), and publish the new group BEFORE clearing `rebind_gap` (`[D-H02]`).
        *lock(&self.port_lock) = new_port_lock;
        if let Ok(addr) = new_sock.local_addr() {
            *lock(&self.bound_addr) = addr;
        }
        self.invalidate_on_rebind();
        self.udp_gro_active.store(udp_gro, Ordering::Release);
        let mut sib_iter = new_group.into_iter();
        for (idx, tx) in self.extra_socks.iter().enumerate() {
            if let Some((sib_sock, sib_gro)) = sib_iter.next() {
                self.extra_gro_active[idx].store(sib_gro, Ordering::Release);
                tx.send_replace(Some(Arc::new(sib_sock)));
            } else {
                self.extra_gro_active[idx].store(false, Ordering::Release);
                tx.send_replace(None);
            }
        }
        self.sock.send_replace(Some(Arc::new(new_sock)));
        drop(gap_guard);

        tracing::info!("magicsock rebound underlay socket (link change)");
        Ok(())
    }

    fn invalidate_on_rebind(&self) {
        lock(&self.connected).clear();
        lock(&self.reflexive).clear();
        *lock(&self.portmapped) = None;
        *lock(&self.cached_dynamic_relay_ips) = None;
        let had_direct = {
            let mut paths = lock(&self.paths);
            let had = paths.invalidate_all_best();
            self.has_pending_udp_rx.store(false, Ordering::Release);
            self.has_unanswered_direct_tx.store(false, Ordering::Release);
            had
        };
        lock(&self.stun_in_flight).clear();
        let had_relay = lock(&self.relay_paths).clear_on_rebind();
        self.leg_memory_epoch.fetch_add(1, Ordering::AcqRel);
        let had_selected_leg = {
            let mut legs = lock(&self.udp_legs);
            let non_empty = !legs.active.is_empty();
            legs.active.clear();
            legs.remembered.clear();
            non_empty
        };
        self.refresh_cached_self_ips_from_ifaces(None, &[]);
        if had_direct || had_relay || had_selected_leg {
            self.path_confirmed_notify.notify_one();
        }
        if had_relay {
            self.relay_standby_notify.notify_one();
        }
    }

    /// Wait until every old socket taken out of the watch channels by [`rebind`](Self::rebind) is
    /// the last `Arc` clone, using one shared [`REBIND_RELEASE_WAIT`] deadline across all queues
    /// so multi-queue rebind never scales its release timeout by `N`.
    async fn wait_for_release_all(&self, mut old_socks: Vec<Arc<UdpSocket>>) {
        if old_socks.is_empty() {
            return;
        }
        let deadline = Instant::now() + REBIND_RELEASE_WAIT;
        loop {
            old_socks.retain(|s| Arc::strong_count(s) > 1);
            if old_socks.is_empty() {
                return;
            }
            if Instant::now() >= deadline {
                tracing::warn!(
                    remaining = old_socks.len(),
                    "rebind: old socket(s) still in use after {REBIND_RELEASE_WAIT:?}; port cannot be kept"
                );
                return;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    /// Enable accepting IPv6 disco candidates on the tailnet overlay (default `false`).
    ///
    /// Wired from `ts_runtime::Env::enable_ipv6`. With the default `false` the disco-candidate
    /// filter keeps its exact historical IPv4-only behavior; with `true` it additionally accepts
    /// IPv6 candidates that are valid global unicast addresses (see `is_pingable_candidate`).
    /// Builder-style so the `bind` call site stays a single expression. Governs *only* the disco
    /// candidate filter — never the underlay bind or the exit egress path.
    pub fn with_enable_ipv6(mut self, enable_ipv6: bool) -> Self {
        self.enable_ipv6 = enable_ipv6;
        self
    }

    /// Whether IPv6 underlay/overlay candidates & STUN are enabled on this socket.
    pub fn is_ipv6_enabled(&self) -> bool {
        self.enable_ipv6
    }

    /// Current reflexive (STUN / pong-learned) public endpoints observed on this socket.
    pub fn reflexive_addrs(&self) -> Vec<SocketAddr> {
        if self.only_tcp_443() {
            return Vec::new();
        }
        lock(&self.reflexive).addrs()
    }

    /// Test-only: read interface addresses from `source` instead of `getifaddrs`, so wildcard
    /// expansion is deterministic.
    #[cfg(test)]
    pub(crate) fn with_interface_addrs(
        mut self,
        source: impl Fn() -> std::io::Result<Vec<crate::local_addrs::InterfaceAddr>>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        self.interface_addrs = Arc::new(source);
        self
    }

    /// Whether a peer-relay address is safe to send a host-sourced disco frame to. Also the filter
    /// for the IPv6 interface addresses [`self_endpoints`](Self::self_endpoints) advertises.
    ///
    /// Disco datagrams are emitted from the node's single real host socket, so a relay address
    /// named by a peer (in a `CallMeMaybeVia`, or as the source of a relay message we reply to) is
    /// an attacker-controllable target: an authenticated-but-malicious tailnet peer could otherwise
    /// make this node spray host-sourced UDP probes at arbitrary hosts (an SSRF-style internal
    /// scan, or a reachability oracle via pong timing). This filter is the choke point that drops
    /// addresses that must never be probed, fail-closed (drop on any doubt).
    ///
    /// A peer's own *direct* candidates (an authenticated disco ping's source, or a `CallMeMaybe`
    /// endpoint) use the looser [`is_learnable_candidate`](Self::is_learnable_candidate) instead,
    /// which admits private addresses as Go does, so LAN and hairpin paths can form.
    ///
    /// Rejected (IPv4):
    /// - unspecified (`0.0.0.0`);
    /// - loopback (`127.0.0.0/8`) — would let a peer probe this host's own services;
    /// - link-local (`169.254.0.0/16`);
    /// - multicast and broadcast (`255.255.255.255`);
    /// - RFC1918 private ranges (`10/8`, `172.16/12`, `192.168/16`). On a cloud VPS exit node the
    ///   private network is the provider's, so a relay address there is refused (see
    ///   [`relay_addr_allowed`](Self::relay_addr_allowed)).
    ///
    /// Accepted (IPv4): any other (public, routable) IPv4 address.
    ///
    /// IPv6 is gated by [`MagicSock::with_enable_ipv6`] (default `false`) **and** by the socket's
    /// family ([`sends_ipv6`](Self::sends_ipv6)), the same source of truth
    /// [`set_netmap_endpoints`](Self::set_netmap_endpoints) uses for netmap endpoints:
    /// - when the gate is `false` — every IPv6 candidate is rejected, byte-for-byte the historical
    ///   IPv4-only behavior. The primary deployment is an IPv4-only privacy proxy / exit node, so
    ///   an IPv6 candidate can only be noise or an attempt to reach a forbidden surface.
    /// - when the gate is `true` but the socket is IPv4-only (a dual-stack bind that fell back to
    ///   IPv4 on a host with IPv6 off at the kernel) — every IPv6 candidate is rejected too: the
    ///   socket cannot send to it, so accepting it only made every discovery sweep try and fail.
    /// - when the gate is `true` and the socket is dual-stack — an IPv6 candidate is accepted
    ///   **only** if it is a valid global unicast
    ///   address. Rejected: unspecified (`::`), loopback (`::1`), unique-local (`fc00::/7`,
    ///   `is_unique_local()`), link-local (`fe80::/10`, `is_unicast_link_local()`) and multicast.
    ///   These mirror the IPv4 rejections (a peer must not steer host-sourced probes at loopback,
    ///   private/ULA or link-local surfaces); only routable global unicast is probed.
    fn is_pingable_candidate(&self, addr: &SocketAddr) -> bool {
        let addr = canonical_socket_addr(*addr);
        if addr.port() == 0 {
            return false;
        }
        match addr.ip() {
            IpAddr::V4(ip) => {
                let oct = ip.octets();
                let is_cgnat = oct[0] == 100 && (oct[1] & 0xc0) == 64;
                let is_this_net_or_reserved = oct[0] == 0 || oct[0] >= 240;
                let is_azure_wireserver = oct == [168, 63, 129, 16];
                !(ip.is_unspecified()
                    || ip.is_loopback()
                    || ip.is_link_local()
                    || ip.is_multicast()
                    || ip.is_broadcast()
                    || ip.is_private()
                    || is_cgnat
                    || is_this_net_or_reserved
                    || is_azure_wireserver)
            }
            IpAddr::V6(ip) => {
                if !self.enable_ipv6 || !self.sends_ipv6() {
                    return false;
                }
                !(ip.is_unspecified()
                    || ip.is_loopback()
                    || ip.is_multicast()
                    || ip.is_unique_local()
                    || ip.is_unicast_link_local()
                    || crate::local_addrs::is_forbidden_v6_special(ip))
            }
        }
    }

    /// Whether a pong-observed reflexive address may be advertised: a global address by
    /// [`is_pingable_candidate`](Self::is_pingable_candidate) (no private, loopback,
    /// link-local, multicast, broadcast or unspecified address), and not RFC 6598 shared address
    /// space (`100.64.0.0/10`), which only an observer inside the same carrier NAT can see.
    /// An IPv4-mapped IPv6 address is judged as the IPv4 address it carries.
    fn is_global_peer_observation(&self, addr: &SocketAddr) -> bool {
        let addr = SocketAddr::new(addr.ip().to_canonical(), addr.port());
        let shared_space = match addr.ip() {
            IpAddr::V4(v4) => v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64,
            IpAddr::V6(_) => false,
        };
        !shared_space && self.is_pingable_candidate(&addr)
    }

    /// Whether an address a peer offered as one of its own direct endpoints may be learned as a
    /// candidate path: the source of a disco ping that passed the binding check, or an endpoint
    /// in a `CallMeMaybe` that arrived over DERP from the node bound to its sealing disco key.
    ///
    /// Go learns both with no address-class filter: `handlePingLocked` hands the ping's source to
    /// `endpoint.addCandidateEndpoint`, and `endpoint.handleCallMeMaybe` drops only IPv6
    /// link-local endpoints (`wgengine/magicsock/magicsock.go`, `endpoint.go`). A router's
    /// hairpin address, a LAN address and a carrier-grade NAT address (`100.64.0.0/10`) are
    /// therefore all paths a Go client can use, and so are they here. This is what
    /// [`is_pingable_candidate`](Self::is_pingable_candidate) used to refuse: an authenticated
    /// ping from `192.168.x.y` was answered but never learned, and the peer stayed on DERP.
    ///
    /// Rejected. Only IPv6 link-local in a `CallMeMaybe` is rejected by Go too; the rest is this
    /// fork's:
    /// - unspecified, multicast and broadcast: never a real peer's source or endpoint;
    /// - loopback: a peer must not steer probes at this host's own services;
    /// - link-local (`169.254.0.0/16`, `fe80::/10`): on a cloud host this includes the metadata
    ///   service, and an IPv6 link-local endpoint needs an interface scope that a `CallMeMaybe`
    ///   cannot carry (why Go's `handleCallMeMaybe` skips it).
    ///
    /// IPv6 is gated exactly as in `is_pingable_candidate` (the `enable_ipv6` gate and a socket
    /// that can send IPv6); past the gate a unique-local address is accepted like RFC 1918.
    ///
    /// Learning a candidate only makes it a ping target: it becomes the path data is sent on only
    /// after a pong answers one of *our* pings to it (see [`PeerPaths::note_pong`]). The number a
    /// peer can add is bounded by `MAX_INBOUND_CALLMEMAYBE_ENDPOINTS` per message and
    /// `MAX_LEARNED_CANDIDATES_PER_PEER` in total.
    fn is_learnable_candidate(&self, addr: &SocketAddr) -> bool {
        self.is_learnable_candidate_with_loopback(addr, false)
    }

    fn is_netmap_candidate(&self, addr: &SocketAddr) -> bool {
        self.is_learnable_candidate_with_loopback(addr, self.is_bound_to_loopback())
    }

    fn is_learnable_candidate_with_loopback(
        &self,
        addr: &SocketAddr,
        allow_loopback: bool,
    ) -> bool {
        let addr = canonical_socket_addr(*addr);
        if addr.port() == 0 {
            return false;
        }
        if self.is_own_bound_endpoint(&addr) {
            return false;
        }
        match addr.ip() {
            IpAddr::V4(ip) => {
                let oct = ip.octets();
                !(ip.is_unspecified()
                    || (ip.is_loopback() && !allow_loopback)
                    || ip.is_link_local()
                    || ip.is_multicast()
                    || ip.is_broadcast()
                    || oct[0] == 0
                    || oct[0] >= 240
                    || oct == [168, 63, 129, 16]
                    || oct == [100, 100, 100, 100])
            }
            IpAddr::V6(ip) => {
                if !self.enable_ipv6 || !self.sends_ipv6() {
                    return false;
                }
                !(ip.is_unspecified()
                    || (ip.is_loopback() && !allow_loopback)
                    || ip.is_multicast()
                    || ip.is_unicast_link_local()
                    || crate::local_addrs::is_forbidden_v6_special(ip))
            }
        }
    }

    /// Install the disco<->node-key binding verifier (see [`BindingVerifier`]).
    ///
    /// Called once at startup by the netmap-owning route layer. With a verifier installed, an
    /// inbound disco ping must present the node key control bound to its disco key, and a relayed
    /// CallMeMaybe's sealing disco key must be one of the DERP sender's known disco keys, or the
    /// frame is dropped (fail closed). Without one the socket fails closed entirely (drops such
    /// frames). Builder-style so the `bind` call site stays a single expression. Pair with
    /// [`with_member_verifier`](Self::with_member_verifier) so unknown DERP keys are rejected
    /// read-only without triggering `DiscoKeyObserved` side effects in `verifier`.
    pub fn with_binding_verifier(mut self, verifier: BindingVerifier) -> Self {
        self.binding_verifier = Some(verifier);
        self
    }

    /// Install a read-only disco-key membership verifier with no `DiscoKeyObserved` side effects.
    pub fn with_member_verifier(mut self, verifier: MemberVerifier) -> Self {
        self.member_verifier = Some(verifier);
        self
    }

    /// Install the netmap capability-version lookup (see [`PeerCapVersionLookup`]).
    ///
    /// Called once at startup by the netmap-owning route layer, alongside
    /// [`with_binding_verifier`](Self::with_binding_verifier). It supplies the one netmap fact the
    /// inbound `CallMeMaybeVia` gate needs — the sending peer's `Node.Cap` — so this crate can
    /// apply Go's `capVerIsRelayCapable` without holding a netmap. Without one, every inbound
    /// `CallMeMaybeVia` is dropped (fail closed).
    pub fn with_peer_cap_version(mut self, lookup: PeerCapVersionLookup) -> Self {
        self.peer_cap_version = Some(lookup);
        self
    }

    /// Install the relay-server authorization verifier (see [`RelayServerVerifier`]).
    ///
    /// Without one, peer-relay bind handshakes fail closed. Production wires this from the live
    /// peer db so only relay-capable netmap peers (or our own relay) can be chosen as a server.
    pub fn with_relay_server_verifier(mut self, verifier: RelayServerVerifier) -> Self {
        self.relay_server_verifier = Some(verifier);
        self
    }

    pub(super) fn relay_server_is_authorized(&self, server: &DiscoPublicKey) -> bool {
        if self.our_disco_pub == *server {
            return true;
        }
        match self.relay_server_verifier.as_ref() {
            Some(verify) => verify(server),
            None => {
                #[cfg(test)]
                {
                    true
                }
                #[cfg(not(test))]
                {
                    false
                }
            }
        }
    }

    /// The local address the underlay socket is bound to. Answers during a rebind's gap too, with
    /// the address of the socket being replaced (whose port the rebind keeps).
    pub fn local_addr(&self) -> Result<SocketAddr, Error> {
        Ok(*lock(&self.bound_addr))
    }

    /// Whether an underlay socket is bound right now. `false` while a rebind is between closing
    /// the old socket and binding the new one, and after a rebind that failed to bind (then
    /// [`local_addr`](Self::local_addr) still reports the old address, which nothing listens on).
    pub fn is_bound(&self) -> bool {
        self.sock.borrow().is_some()
    }

    /// Our candidate self-endpoints: the bound local address plus every reflexive address peers
    /// have observed our traffic arriving from.
    ///
    /// Returned for advertisement to control and for `CallMeMaybe`. Local candidates are the bind
    /// address, or on a wildcard bind the host's interface addresses on the bound port; reflexive
    /// addresses were observed on the single bound underlay socket — there is no second egress.
    /// Reflexive addresses accrue as pongs arrive, so before any direct path is confirmed this
    /// returns just the local candidates.
    ///
    /// A socket bound to a concrete address offers that address. A socket bound to the IPv4
    /// unspecified address (`0.0.0.0:port`, the runtime's default) offers the host's interface
    /// addresses on its port instead, selected as Go's `netmon.LocalAddresses` does (see
    /// `local_addresses`), because `0.0.0.0` names no host
    /// a peer can send to. A dual-stack `[::]:port` bind drops its unspecified address and relies on
    /// the IPv6 enumeration below: whether it also receives IPv4 depends on the platform's
    /// `IPV6_V6ONLY` default.
    ///
    /// When `enable_ipv6` is set, the host's real global-unicast IPv6 interface addresses are also
    /// enumerated and advertised as [`SelfEndpointType::Local`] candidates (each paired with the
    /// bound socket's port), filtered through `is_pingable_candidate`. With the default
    /// `enable_ipv6 == false` no IPv6 local candidate is emitted.
    ///
    /// No endpoint of any type carries an unspecified, multicast or broadcast address, or a
    /// loopback address unless the socket itself is bound to loopback
    /// (`is_advertisable`).
    pub fn self_endpoints(&self) -> Vec<SelfEndpoint> {
        self.self_endpoints_with_stun().0
    }

    /// [`self_endpoints`](Self::self_endpoints), plus the reflexive (STUN) addresses it was built
    /// from **before** de-duplication. A reflexive address equal to the port-mapped one is listed
    /// once, as [`SelfEndpointType::PortMapped`], but it is still evidence that UDP works and still
    /// counts towards "mapping varies by destination"; callers that derive those facts use the
    /// second element.
    pub fn self_endpoints_with_stun(&self) -> (Vec<SelfEndpoint>, Vec<SocketAddr>) {
        if self.only_tcp_443() {
            return (Vec::new(), Vec::new());
        }
        // Candidates are gathered per kind, then emitted in Go's priority order (portmapped,
        // STUN, STUN4LocalPort, local; `magicsock.determineEndpoints`) and de-duplicated by
        // address, the first (highest-priority) kind winning.
        let mut locals = Vec::new();

        let local = self.local_addr().ok();
        let wildcard = local.is_some_and(|l| l.ip().is_unspecified());

        // Read the interfaces once, and only when something below needs them. On error, offer no
        // interface-derived candidate: never the wildcard in its place. This diverges from Go,
        // which aborts the whole endpoint update and keeps its previous set
        // (magicsock.go:1412-1415, updateEndpoints 945-951); self_endpoints keeps no previous set,
        // so the reflexive endpoints are still published and only the interface-derived
        // candidates are missing until the next tick.
        let ifaces = if wildcard || self.enable_ipv6 {
            match (self.interface_addrs)() {
                Ok(ifaces) => ifaces,
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "self_endpoints: interface enumeration failed; advertising no interface \
                         addresses"
                    );
                    Vec::new()
                }
            }
        } else {
            Vec::new()
        };

        let host_ips = if wildcard {
            crate::local_addrs::local_addresses(&ifaces)
        } else {
            Vec::new()
        };

        if let Some(local) = local {
            if !wildcard {
                // Bound to one address: offer it, not the addresses of other interfaces (Go: "Do
                // not offer addresses on other local interfaces"). The gated IPv6 enumeration
                // below is separate and unchanged.
                locals.push(local);
            } else {
                // Offer local IPv4 interface endpoints both on `0.0.0.0:port` AND on dual-stack
                // `[::]:port` (when IPV6_V6ONLY=0).
                let sends_v4 = local.is_ipv4()
                    || self
                        .sock
                        .borrow()
                        .as_ref()
                        .is_some_and(|s| !socket2::SockRef::from(s).only_v6().unwrap_or(true));
                if sends_v4 {
                    for ip in &host_ips {
                        if ip.is_ipv4() {
                            locals.push(SocketAddr::new(*ip, local.port()));
                        }
                    }
                }
            }
        }

        // Local IPv6 candidate enumeration (gated on `enable_ipv6`; default `false` ⇒ this whole
        // block is skipped and the candidate set is byte-for-byte the prior IPv4-only behavior).
        //
        // A dual-stack `[::]:0` underlay bind has no dialable address of its own, so without this
        // no usable local v6 candidate would ever be advertised and a direct v6 path could never
        // form. STUN is v4-only here, so v6 reflexive addresses only ever arrive via peer pongs;
        // this fills the local-candidate gap by advertising the host's real global-unicast IPv6
        // interface addresses paired with the bound socket's port.
        //
        // Each enumerated v6 address is filtered through `local_addresses` (or iface/bridge checks
        // on a concrete bind) and `is_pingable_candidate` (built into a `SocketAddr` on the local
        // port), so container/virtual bridges are excluded and only global unicast is advertised.
        if self.enable_ipv6
            && let Some(local) = local
        {
            let local_port = local.port();
            let concrete_v6;
            let host_v6 = if wildcard {
                &host_ips
            } else {
                concrete_v6 = crate::local_addrs::local_addresses(&ifaces);
                &concrete_v6
            };
            for ip in host_v6 {
                if !ip.is_ipv6() {
                    continue;
                }
                let cand = SocketAddr::new(*ip, local_port);
                if self.is_pingable_candidate(&cand) {
                    locals.push(cand);
                }
            }
        }

        // Collect the reflexive set into owned `Vec`s and drop the guard before the O(n²) dedup/
        // guess loop below: the critical section is the cheap copy, not the candidate assembly.
        // Every stored entry, unfiltered: expiry happens only at a STUN sweep
        // ([`expire_reflexive`](Self::expire_reflexive)), so an idle node keeps advertising its
        // last-known addresses as Go does (`wgengine/magicsock/magicsock.go:995`).
        let (all_reflexive, v4_reflexive): (Vec<SocketAddr>, Vec<SocketAddr>) = {
            // `addrs()` is sorted: a deterministic order for the STUN group, so the advertiser's
            // ordered comparison does not see a change when a re-filled set iterates differently
            // (Go compares endpoint sets order-insensitively, `endpointSetsEqual`).
            let all = lock(&self.reflexive).addrs();
            let v4: Vec<SocketAddr> = all.iter().filter(|a| a.is_ipv4()).copied().collect();
            (all, v4)
        };

        // Hard-NAT guess (Go `EndpointSTUN4LocalPort`): behind a symmetric NAT the reflexive port a
        // peer learns varies per-destination and is useless to a third peer, but the router may have
        // a static mapping to our fixed *local* port. So advertise `(reflexive_ipv4, local_port)` as
        // an extra best-effort candidate. Only when symmetric NAT is detected, only for IPv4
        // reflexive addresses, and only when it differs from an already-listed reflexive endpoint.
        let mut guesses = Vec::new();
        if self.is_symmetric_nat(&v4_reflexive)
            && let Some(local) = local
        {
            let local_port = local.port();
            for refl in &v4_reflexive {
                let guess = SocketAddr::new(refl.ip(), local_port);
                // Skip if the reflexive endpoint already uses the local port (not a symmetric remap).
                if guess.port() == refl.port() {
                    continue;
                }
                guesses.push(guess);
            }
        }

        let portmapped = self.portmapped();

        let mut eps: Vec<SelfEndpoint> = Vec::new();
        let ordered = portmapped
            .into_iter()
            .map(|a| (a, SelfEndpointType::PortMapped))
            .chain(all_reflexive.iter().map(|a| (*a, SelfEndpointType::Stun)))
            .chain(
                guesses
                    .into_iter()
                    .map(|a| (a, SelfEndpointType::Stun4LocalPort)),
            )
            .chain(locals.into_iter().map(|a| (a, SelfEndpointType::Local)));
        for (addr, ty) in ordered {
            if !eps.iter().any(|e| e.addr == addr) {
                eps.push(SelfEndpoint { addr, ty });
            }
        }

        // The one filter in front of both consumers: control's endpoint list and every
        // `CallMeMaybe` are built from this result. A reflexive or port-mapped address is
        // externally reported, so it passes through here too. (`all_reflexive` stays unfiltered: it
        // is evidence for the STUN facts, not an advertised endpoint.)
        let bound_to_loopback = local.is_some_and(|l| l.ip().is_loopback());
        eps.retain(|e| crate::local_addrs::is_advertisable(e.addr.ip(), bound_to_loopback));
        self.refresh_cached_self_ips_from_ifaces(
            (wildcard || self.enable_ipv6).then_some(ifaces.as_slice()),
            &eps,
        );

        (eps, all_reflexive)
    }

    /// Install (or with `None`, clear) the port-mapped endpoint and the instant its local trust
    /// ends. The runtime's port-mapper driver calls this on every mapping change.
    pub fn set_portmapped(&self, mapping: Option<(SocketAddr, Instant)>) {
        let mut pm = lock(&self.portmapped);
        if self.only_tcp_443() && mapping.is_some() {
            return;
        }
        *pm = mapping;
    }

    /// The port-mapped endpoint, if one is installed and its trust has not ended.
    pub fn portmapped(&self) -> Option<SocketAddr> {
        if self.only_tcp_443() {
            return None;
        }
        let mut pm = lock(&self.portmapped);
        match *pm {
            Some((addr, expires)) if Instant::now() < expires => Some(addr),
            Some(_) => {
                *pm = None;
                None
            }
            None => None,
        }
    }

    /// A STUN sweep is starting: expire reflexive addresses no sweep has re-observed within
    /// `REFLEXIVE_LIFETIME` (see
    /// `ReflexiveSet::sweep` for why the cut is taken
    /// at the previous sweep's start).
    ///
    /// Go evaluates `endpointTracker` expiry only inside `determineEndpoints`
    /// (`wgengine/magicsock/magicsock.go:1405`), i.e. once per STUN sweep, so an idle node keeps
    /// advertising its last endpoints (`magicsock.go:995`). Called by the STUN prober before each
    /// periodic and on-demand sweep.
    pub fn expire_reflexive(&self) {
        self.expire_reflexive_at(Instant::now());
    }

    /// [`expire_reflexive`](Self::expire_reflexive) for a sweep starting at `now`.
    fn expire_reflexive_at(&self, now: Instant) {
        lock(&self.reflexive).sweep(now);
    }

    /// Whether to treat this node as behind a symmetric (endpoint-dependent-mapping) NAT, which is
    /// the condition under which [`self_endpoints`](Self::self_endpoints) emits the hard-NAT
    /// [`SelfEndpointType::Stun4LocalPort`] guess.
    ///
    /// True when EITHER the `symmetric_nat` flag was set explicitly (e.g. from control's NetInfo
    /// via [`set_symmetric_nat`](Self::set_symmetric_nat)) OR the one bound socket has been observed
    /// at two or more DISTINCT IPv4 reflexive `addr:port`s — endpoint-dependent mapping, exactly
    /// Go's `MappingVariesByDestIP` determination from multi-STUN-server observations.
    ///
    /// Caveat: the `>= 2 distinct SocketAddr` heuristic also fires for two reflexives that differ
    /// only by IP at the same port (e.g. multi-WAN), which is not truly symmetric NAT. This is
    /// harmless — it only adds a dead `Stun4LocalPort` candidate (the guess reuses the local port,
    /// so a same-port reflexive is skipped) — and is accepted rather than refined.
    fn is_symmetric_nat(&self, v4_reflexive: &[SocketAddr]) -> bool {
        self.symmetric_nat.load(Ordering::Relaxed) || v4_reflexive.len() >= 2
    }

    /// Record whether this node is behind a symmetric (endpoint-dependent-mapping) NAT, per
    /// netcheck's `MappingVariesByDestIP`. When set, [`self_endpoints`](Self::self_endpoints) emits
    /// the hard-NAT [`SelfEndpointType::Stun4LocalPort`] candidate. Idempotent; cheap atomic store.
    pub fn set_symmetric_nat(&self, symmetric: bool) {
        self.symmetric_nat.store(symmetric, Ordering::Relaxed);
    }

    /// Record whether control has asked this node to stop heartbeating its peers — the
    /// `silent-disco` node attribute on the **self** node, read by `ts_control::Node::silent_disco`
    /// (not linkable from here: this crate sits below `ts_control` and does not depend on it) and
    /// pushed here on every netmap update.
    ///
    /// Mirrors Go magicsock `Conn.SetSilentDisco`: swap the socket-wide value, and on a real change
    /// stamp it onto every endpoint (`peerMap.forEachEndpoint(ep.setHeartbeatDisabled)`). Live, not
    /// start-time — control granting or withdrawing the attribute takes effect on the next netmap
    /// without a restart, which is the whole point of it being an attribute.
    ///
    /// What the flag does to a path is [`PeerPaths::set_heartbeat_disabled`]'s business: no
    /// best-path heartbeat ping, and inbound data on the best address extends its trust instead.
    /// Nothing is torn down here — an existing confirmed path keeps its best address, its trust and
    /// its candidates either way.
    pub fn set_silent_disco(&self, silent: bool) {
        let mut paths = lock(&self.paths);
        if self.silent_disco.swap(silent, Ordering::AcqRel) == silent {
            return;
        }
        paths.set_all_heartbeat_disabled(silent);
        if !silent {
            self.has_pending_udp_rx.store(false, Ordering::Release);
        }
    }

    /// Whether control's `silent-disco` heartbeat suppression is currently active.
    #[inline]
    pub fn is_silent_disco(&self) -> bool {
        self.silent_disco.load(Ordering::Relaxed)
    }

    /// Monotonic clock aligned with `tokio::time` so `tokio::time::pause()` deterministic tests
    /// and production runtime share the exact same time base (`std::time::Instant::now()` when
    /// unpaused).
    #[inline]
    pub(super) fn clock_now() -> Instant {
        tokio::time::Instant::now().into_std()
    }

    #[inline]
    fn note_authenticated_direct_rx(
        &self,
        peer: &DiscoPublicKey,
        confirmed_src: SocketAddr,
        confirmed_local_ip: Option<IpAddr>,
        now: Instant,
    ) {
        const MS40_MASK: u64 = (1u64 << 40) - 1;
        let throttle_ms = crate::path::DIRECT_RX_STAMP_THROTTLE.as_millis() as u64;
        let b = peer.to_bytes();
        let idx = (u16::from_le_bytes([b[0], b[1]]) as usize) & 63;
        let tag24 = (u64::from(u32::from_le_bytes([b[2], b[3], b[4], 0]))) | 1;
        let now_ms40 = ((now.saturating_duration_since(self.created_at).as_millis() as u64)
            .saturating_add(1))
            & MS40_MASK;
        let now_ms40 = now_ms40.max(1);
        let urgent = self.has_unanswered_direct_tx.load(Ordering::Acquire);
        let set = &self.direct_rx_slots[idx];
        let w0 = set[0].load(Ordering::Relaxed);
        let w1 = set[1].load(Ordering::Relaxed);
        if !urgent {
            if (w0 >> 40) == tag24 && now_ms40.saturating_sub(w0 & MS40_MASK) < throttle_ms {
                return;
            }
            if (w1 >> 40) == tag24 && now_ms40.saturating_sub(w1 & MS40_MASK) < throttle_ms {
                return;
            }
        }

        let canon_clip = confirmed_local_ip.map(|ip| ip.to_canonical());
        let mut stamped = false;
        let mut clear_urgent = false;
        {
            let mut paths = lock(&self.paths);
            if let Some(pp) = paths.get_mut(peer)
                && pp.stored_best() == Some(confirmed_src)
            {
                let lip_ok = match (pp.candidate_local_ip(confirmed_src), canon_clip) {
                    (Some(cand_lip), Some(clip)) => cand_lip.to_canonical() == clip,
                    (Some(_), None) => false,
                    (None, _) => true,
                };
                if lip_ok {
                    let was_armed = pp.has_unanswered_direct_tx();
                    pp.note_direct_rx(now);
                    stamped = true;
                    if was_armed && !paths.has_any_unanswered_direct_tx() {
                        clear_urgent = true;
                    }
                }
            }
        }
        if clear_urgent {
            self.has_unanswered_direct_tx
                .store(false, Ordering::Release);
        }
        if stamped {
            let packed = (tag24 << 40) | now_ms40;
            let target_way = if (w0 >> 40) == tag24 {
                0
            } else if (w1 >> 40) == tag24 {
                1
            } else if (w0 & MS40_MASK) <= (w1 & MS40_MASK) {
                0
            } else {
                1
            };
            set[target_way].store(packed, Ordering::Relaxed);
        }
    }

    /// Confirm a previously recorded pending UDP receive after WireGuard AEAD verifies a direct
    /// UDP packet from `(confirmed_src, confirmed_local_ip)` (`Dual 2A H-02`, `Dual 2A #3`).
    pub fn confirm_authenticated_udp_rx(
        &self,
        peer: &DiscoPublicKey,
        confirmed_src: SocketAddr,
        confirmed_local_ip: Option<IpAddr>,
    ) {
        if self.only_tcp_443() {
            return;
        }
        let confirmed_src = canonical_socket_addr(confirmed_src);
        let now = Self::clock_now();
        let mut fresh_confirm = false;
        let mut newly_retrusted = false;
        if self.silent_disco.load(Ordering::Relaxed)
            && self.has_pending_udp_rx.load(Ordering::Acquire)
        {
            let mut paths = lock(&self.paths);
            if let Some(pp) = paths.get_mut(peer) {
                let had_before = pp.has_pending_udp_rx();
                let was_trusted = pp.best_addr(now).is_some();
                fresh_confirm =
                    pp.confirm_pending_udp_rx_with_local_ip(confirmed_src, confirmed_local_ip, now);
                newly_retrusted = !was_trusted && fresh_confirm && pp.best_addr(now).is_some();
                let has_after = pp.has_pending_udp_rx();
                paths.note_pending_udp_rx_delta(had_before, has_after);
                if had_before && !has_after && !paths.has_any_pending_udp_rx() {
                    self.has_pending_udp_rx.store(false, Ordering::Release);
                }
            }
        }
        if newly_retrusted {
            self.path_confirmed_notify.notify_one();
        }
        self.note_authenticated_direct_rx(peer, confirmed_src, confirmed_local_ip, now);
        if lock(&self.addr_to_disco).get(&confirmed_src).copied() != Some(*peer) {
            let _owners = lock(&self.endpoint_owners);
            let existing = lock(&self.addr_to_disco).get(&confirmed_src).copied();
            if existing != Some(*peer) {
                let repair = {
                    let paths = lock(&self.paths);
                    match existing {
                        None => {
                            // Never attribute the packet to `peer` when another live peer already
                            // holds a *verified* claim on the address (`Dual 2B-2`): a competing
                            // return-verified or trusted-best owner keeps it.
                            let live_other_claims = paths
                                .candidate_owners_for(&confirmed_src)
                                .is_some_and(|owners| {
                                    owners.iter().any(|&other| {
                                        other != *peer
                                            && paths.get(&other).is_some_and(|other_pp| {
                                                other_pp.has_verified_best_addr(confirmed_src, now)
                                                    || other_pp.has_return_verified_candidate(
                                                        confirmed_src,
                                                    )
                                            })
                                    })
                                });
                            !live_other_claims
                                && paths.get(peer).is_some_and(|pp| {
                                    pp.has_verified_or_netmap_candidate(confirmed_src)
                                        || pp.has_return_verified_candidate(confirmed_src)
                                        || fresh_confirm
                                })
                        }
                        Some(other) => {
                            // A stored best is only proof when it is source-verified under the
                            // key the peer is currently using; a rotation retains it as a bare
                            // re-probe hint. The rotating owner keeps its retained best unless
                            // the challenger holds a fresh verified claim (`Dual 2B-2`).
                            let peer_has_return_proof = fresh_confirm
                                || paths.get(peer).is_some_and(|pp| {
                                    pp.has_return_verified_candidate(confirmed_src)
                                        || (pp.stored_best() == Some(confirmed_src)
                                            && pp.stored_best_is_verified())
                                });
                            let other_protected = paths.get(&other).is_some_and(|other_pp| {
                                other_pp.has_verified_best_addr(confirmed_src, now)
                                    || other_pp.has_return_verified_candidate(confirmed_src)
                                    || (other_pp.stored_best() == Some(confirmed_src)
                                        && other_pp.stored_best_is_verified())
                            });
                            peer_has_return_proof && !other_protected
                        }
                    }
                };
                if repair {
                    lock(&self.addr_to_disco).insert(confirmed_src, *peer);
                }
            }
        }
    }

    /// The [`PeerPaths`] entry for `peer` in an already-locked `paths` map, creating it if absent
    /// with the socket-wide silent-disco setting stamped on.
    ///
    /// Every path entry is created through here so a peer first seen *after* control set the
    /// attribute is as silent as the ones [`set_silent_disco`](Self::set_silent_disco) walked. Go
    /// gets this from `endpoint.updateFromNode`, which is handed `heartbeatDisabled` both when an
    /// endpoint is created and on every later netmap.
    fn peer_paths_entry<'a>(
        &self,
        paths: &'a mut PathTable,
        peer: DiscoPublicKey,
    ) -> &'a mut PeerPaths {
        let pp = paths.entry_or_insert_with(peer, PeerPaths::default);
        pp.set_heartbeat_disabled(self.silent_disco.load(Ordering::Relaxed));
        pp
    }

    /// Register (or extend) the candidate endpoints for a peer learned from authenticated disco
    /// traffic (an inbound ping's source address, or a CallMeMaybe). These are preserved across
    /// netmap reconciliation; only [`MagicSock::set_netmap_endpoints`] prunes control-advertised
    /// paths.
    ///
    /// The caller must have authenticated the message: a ping that passed the binding verifier,
    /// or a `CallMeMaybe` relayed over DERP by the node bound to its sealing disco key. Private
    /// addresses are accepted (see `is_learnable_candidate`), so
    /// an unauthenticated address must never reach this function.
    pub fn add_peer_endpoints(
        &self,
        peer: DiscoPublicKey,
        endpoints: impl IntoIterator<Item = SocketAddr>,
    ) {
        if !self.is_valid_peer_disco_key(&peer) {
            tracing::debug!(%peer, "ignoring add_peer_endpoints for invalid or self-equivalent disco key");
            return;
        }
        // These addresses are peer-supplied (a CallMeMaybe's endpoint list, or an inbound
        // ping's source). Sanitize them before they can become disco-ping targets emitted from
        // the real host socket: drop anything that must never be probed (loopback, link-local,
        // multicast, unspecified, gated IPv6). Private and hairpin addresses pass, as in Go.
        // Fail-closed — a dropped candidate just means the peer stays on DERP. See
        // [`is_learnable_candidate`].
        let eps: Vec<SocketAddr> = endpoints
            .into_iter()
            .map(canonical_socket_addr)
            .filter(|ep| {
                let ok = self.is_learnable_candidate(ep);
                if !ok {
                    tracing::debug!(%ep, "dropping non-pingable peer candidate endpoint");
                }
                ok
            })
            .collect();

        if eps.is_empty() {
            return;
        }

        let now = Instant::now();
        let _owners = lock(&self.endpoint_owners);
        self.add_peer_endpoints_locked(peer, eps, now);
    }

    /// Attribution/learning half of [`MagicSock::add_peer_endpoints`]. The caller must hold
    /// `endpoint_owners` and supply already-canonical, learnable `eps`.
    fn add_peer_endpoints_locked(&self, peer: DiscoPublicKey, eps: Vec<SocketAddr>, now: Instant) {
        if eps.is_empty() {
            return;
        }
        // Add to the path set FIRST: `add_learned_candidates_at` enforces the per-peer learned cap
        // ([`MAX_LEARNED_CANDIDATES_PER_PEER`]) by evicting the stalest learned candidate, and
        // reports what it accepted and evicted. We attribute ONLY the accepted addresses in
        // `addr_to_disco` and release the evicted ones (attribution and connected socket).
        // Inserting every filtered `ep` into the reverse map unconditionally (the old behavior) let an authenticated peer flood fresh
        // over-cap addresses that the path set dropped yet the reverse map retained forever — an
        // unbounded per-peer attribution-map leak. Keeping the two in lockstep bounds both.
        let (crate::path::LearnedCandidates { accepted, evicted }, verified_other_claims) = {
            let mut paths = lock(&self.paths);
            let learned = self
                .peer_paths_entry(&mut paths, peer)
                .add_inbound_ping_candidates_at(eps, now);
            paths.sync_peer_candidates(peer);
            let verified_claims: std::collections::HashSet<SocketAddr> = learned
                .accepted
                .iter()
                .copied()
                .filter(|ep| {
                    paths.candidate_owners_for(ep).is_some_and(|owners| {
                        owners.iter().any(|&other| {
                            other != peer
                                && paths.get(&other).is_some_and(|pp| {
                                    pp.has_verified_best_addr(*ep, now)
                                        || pp.has_return_verified_candidate(*ep)
                                        || (pp.has_netmap_candidate(*ep)
                                            && pp.has_verified_best_addr(*ep, now))
                                })
                        })
                    })
                })
                .collect();
            (learned, verified_claims)
        };
        let a2d_other_owners: Vec<(SocketAddr, DiscoPublicKey)> = {
            let a2d = lock(&self.addr_to_disco);
            accepted
                .iter()
                .filter_map(|&ep| a2d.get(&ep).filter(|&&o| o != peer).map(|&o| (ep, o)))
                .collect()
        };
        let (mut live_other_claims, other_holders) = if a2d_other_owners.is_empty() {
            (
                std::collections::HashSet::new(),
                std::collections::HashSet::new(),
            )
        } else {
            let paths = lock(&self.paths);
            let mut other_claims = std::collections::HashSet::new();
            let mut holders = std::collections::HashSet::new();
            for (ep, other) in a2d_other_owners {
                if let Some(pp) = paths.get(&other)
                    && (pp.has_verified_best_addr(ep, now)
                        || pp.has_authenticated_disco_candidate(ep)
                        || (pp.has_netmap_candidate(ep) && pp.has_verified_best_addr(ep, now)))
                {
                    other_claims.insert(ep);
                    holders.insert((ep, other));
                }
            }
            (other_claims, holders)
        };
        live_other_claims.extend(verified_other_claims);

        tracing::trace!(%peer, ?accepted, ?evicted, "magicsock: learned peer candidates");
        self.record_path_cofactor(peer);
        let fallback_owners = self.find_fallback_owners(&evicted, Some(&peer));
        let mut a2d = lock(&self.addr_to_disco);
        let mut released = Vec::with_capacity(evicted.len());
        for ep in &evicted {
            match a2d.get(ep) {
                Some(owner) if *owner != peer => {}
                _ => {
                    if let Some(&fallback) = fallback_owners.get(ep) {
                        a2d.insert(*ep, fallback);
                    } else {
                        a2d.remove(ep);
                        released.push(*ep);
                    }
                }
            }
        }
        for ep in &accepted {
            match a2d.get(ep) {
                Some(existing) if *existing == peer => {}
                _ if live_other_claims.contains(ep) => {
                    tracing::debug!(
                        %ep,
                        "ignoring learned candidate claimed by another peer"
                    );
                }
                Some(existing) if other_holders.contains(&(*ep, *existing)) => {
                    tracing::debug!(
                        %ep,
                        existing = %existing,
                        "refusing unconfirmed InboundPing overwrite of live peer attribution"
                    );
                }
                _ => {
                    a2d.insert(*ep, peer);
                }
            }
        }
        drop(a2d);

        if !released.is_empty() {
            let mut connected = lock(&self.connected);
            for ep in released {
                connected.remove(ep);
            }
        }
    }

    /// Test-only: register candidate endpoints *without* the [`is_learnable_candidate`] filter.
    ///
    /// The end-to-end tests run two magicsocks over loopback, but loopback is (correctly)
    /// rejected by the production filter. This seam lets those tests exercise the real
    /// ping/pong/data path over loopback without weakening the filter that guards the live
    /// entry point [`MagicSock::add_peer_endpoints`].
    #[cfg(test)]
    fn add_peer_endpoints_unfiltered(
        &self,
        peer: DiscoPublicKey,
        endpoints: impl IntoIterator<Item = SocketAddr>,
    ) {
        if !self.is_valid_peer_disco_key(&peer) {
            return;
        }
        let eps: Vec<SocketAddr> = endpoints.into_iter().collect();
        let _owners = lock(&self.endpoint_owners);
        {
            let mut a2d = self.addr_to_disco.lock().unwrap();
            for ep in &eps {
                a2d.insert(*ep, peer);
            }
        }
        let mut paths = self.paths.lock().unwrap();
        self.peer_paths_entry(&mut paths, peer)
            .add_learned_candidates(eps);
        paths.sync_peer_candidates(peer);
        drop(paths);
        self.record_path_cofactor(peer);
    }

    /// Reconcile a peer's control-advertised endpoints to exactly `endpoints`.
    ///
    /// This is the authoritative netmap path: endpoints control no longer advertises are pruned
    /// (and their `addr -> disco` attribution dropped), so a revoked or reassigned address can no
    /// longer be re-confirmed as a direct path. If pruning removes the peer's current best path,
    /// the path is cleared and the peer fails closed to DERP until a surviving endpoint
    /// re-confirms. Learned (disco) candidates are left intact.
    ///
    /// An IPv6 endpoint is dropped here when the underlay socket is IPv4-only (`sends_ipv6`):
    /// the socket can never send to it, so letting it through
    /// only made every discovery sweep attempt and fail that send. Go keeps such an endpoint and
    /// has `sendUDPStd` report its failed send as "not sent, no error" while `noV6` is set
    /// (`magicsock.go`); this tree knows the socket family up front and drops the endpoint
    /// instead, the way `is_learnable_candidate` already drops a disco-learned one.
    /// Find another live peer in `paths` that still claims each `SocketAddr` in `addrs` (preferring
    /// a peer with a confirmed `best_addr` on that address). Caller must hold `endpoint_owners` and
    /// NOT hold `paths` or `addr_to_disco`.
    fn find_fallback_owners(
        &self,
        addrs: &[SocketAddr],
        exclude: Option<&DiscoPublicKey>,
    ) -> HashMap<SocketAddr, DiscoPublicKey> {
        let mut out = HashMap::new();
        if addrs.is_empty() {
            return out;
        }
        // Strict tiered ranking with a deterministic tie-break inside each tier
        // (`disco_src_hasher` over `(addr, key)`), so two equally-strong claimants can never
        // be resolved by iteration order (`Dual 2B-6`):
        //   verified_best > return_verified > Netmap > InboundPing
        fn take_min(slot: &mut Option<(DiscoPublicKey, u64)>, peer: DiscoPublicKey, h: u64) {
            if slot.as_ref().is_none_or(|(_, best)| h < *best) {
                *slot = Some((peer, h));
            }
        }
        let now = Instant::now();
        let paths = lock(&self.paths);
        for &addr in addrs {
            let Some(owners) = paths.candidate_owners_for(&addr) else {
                continue;
            };
            let mut confirmed_owner: Option<(DiscoPublicKey, u64)> = None;
            let mut verified_owner: Option<(DiscoPublicKey, u64)> = None;
            let mut netmap_owner: Option<(DiscoPublicKey, u64)> = None;
            let mut inbound_ping_owner: Option<(DiscoPublicKey, u64)> = None;
            for &other_peer in owners {
                if exclude == Some(&other_peer) {
                    continue;
                }
                let Some(pp) = paths.get(&other_peer) else {
                    continue;
                };
                let h = self
                    .disco_src_hasher
                    .hash_one((addr, other_peer.to_bytes()));
                if pp.has_verified_best_addr(addr, now) {
                    take_min(&mut confirmed_owner, other_peer, h);
                } else if pp.has_return_verified_candidate(addr) {
                    take_min(&mut verified_owner, other_peer, h);
                } else if pp.has_netmap_candidate(addr) {
                    take_min(&mut netmap_owner, other_peer, h);
                } else if pp.has_authenticated_disco_candidate(addr) {
                    take_min(&mut inbound_ping_owner, other_peer, h);
                }
            }
            if let Some(owner) = confirmed_owner
                .or(verified_owner)
                .or(netmap_owner)
                .or(inbound_ping_owner)
            {
                out.insert(addr, owner.0);
            }
        }
        out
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
                    if !paths.has_any_unanswered_direct_tx() {
                        self.has_unanswered_direct_tx
                            .store(false, Ordering::Release);
                    }
                    rem
                };
                paths.sync_peer_candidates(peer);
                let inserted = paths.contains_key(&peer);
                (removed, inserted)
            };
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
            if !paths.has_any_unanswered_direct_tx() {
                self.has_unanswered_direct_tx
                    .store(false, Ordering::Release);
            }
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
            if !paths.has_any_unanswered_direct_tx() {
                self.has_unanswered_direct_tx
                    .store(false, Ordering::Release);
            }
            res
        };
        if dropped_trusted {
            self.path_confirmed_notify.notify_one();
        }
        self.record_path_cofactor(*current);
        self.migrate_disco_relay_state(previous, current);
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
}

#[cfg(test)]
pub(crate) mod tests;
