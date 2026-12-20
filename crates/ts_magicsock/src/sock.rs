//! The UDP socket engine: one socket carrying disco + WireGuard, demuxed by magic prefix.

use core::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::{
    collections::{HashMap, VecDeque},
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

mod bind;
mod io;
mod path_diag;
mod relay_alloc;
mod relay_disco;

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

/// A direct UDP transport over a single shared socket.
///
/// Construct with [`MagicSock::bind`], then:
/// - register peers with [`MagicSock::set_netmap_endpoints`] as the netmap provides them,
/// - drive discovery with [`MagicSock::send_pings`] (periodically),
/// - pump inbound traffic by calling [`MagicSock::recv_data`] in a loop (it handles disco
///   internally and only yields WireGuard data),
/// - send WireGuard data with [`MagicSock::send_wireguard`].
pub struct MagicSock {
    /// The underlay UDP socket, published through a watch channel so [`MagicSock::rebind`] can
    /// swap in a freshly-bound socket on a network/link change (Wi-Fi switch, sleep/wake) without
    /// recreating the `MagicSock` or disturbing peer/disco/path state. Readers take a cheap
    /// clone via [`MagicSock::sock`] for the duration of a single send/recv.
    ///
    /// `None` only while a rebind is between closing the old socket and binding the new one, so
    /// the old port can be bound again (`SO_REUSEPORT` aside, a port is free only once its socket
    /// is closed). Go's `RebindingUDPConn` has the same gap under its lock: `bindSocket` closes
    /// the old conn and then listens on the same port, a parked read errors out and re-reads the
    /// current conn, a write during the gap waits on the lock and goes out of the new conn
    /// (`rebinding_conn.go`). A `tokio::net::UdpSocket` cannot be closed while a clone is parked
    /// on it, so instead the channel's change wakes the parked receive, which lets its clone go,
    /// and [`sock`](Self::sock) waits for the new socket to be published. Datagrams that arrive in
    /// the gap are lost, as in Go.
    sock: tokio::sync::watch::Sender<Option<Arc<UdpSocket>>>,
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
    /// Datagrams the connected sockets' receive pumps hand to [`MagicSock::recv_data`].
    connected_rx: tokio::sync::Mutex<ReceiveState>,
    /// Tracks whether the active shared socket has kernel `UDP_GRO` enabled (updated on bind/rebind).
    udp_gro_active: AtomicBool,
    our_disco: DiscoPrivateKey,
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
    portmapped: Mutex<Option<(SocketAddr, Instant)>>,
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
    /// Optional netmap capability-version lookup (see [`PeerCapVersionLookup`]), wired by the
    /// netmap-owning route layer.
    ///
    /// Only Go's inbound `CallMeMaybeVia` gate reads it: the sending node must be peer-relay
    /// capable (`capVerIsRelayCapable(n.Cap())`). When **absent** (`None`) we **fail closed** —
    /// every `CallMeMaybeVia` is dropped, which costs a relay path and nothing else (the peer stays
    /// on DERP or on a direct path). The production route layer always installs one via
    /// [`MagicSock::with_peer_cap_version`].
    peer_cap_version: Option<PeerCapVersionLookup>,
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
    /// `Some`, so the route updater can promote that peer immediately without waiting up to 2s.
    path_confirmed_notify: Arc<Notify>,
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
    /// Bounded per-peer ring of recently accepted ping txids (anti-replay without cross-peer eviction, `[H-07]`).
    recent_ping_txids: Mutex<HashMap<DiscoPublicKey, (VecDeque<disco::TxId>, Instant)>>,
    /// Per-peer `(peer, signal_kind)` millitoken rate-limit buckets throttling inbound DERP
    /// `CallMeMaybe` forced ping sweeps and `CallMeMaybeVia` bind fan-out bursts.
    derp_signal_buckets: Mutex<HashMap<(DiscoPublicKey, u8), (u32, Instant)>>,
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
    /// Per-peer active UDP leg (`Direct` vs `PeerRelay`) used for anti-flap hysteresis.
    active_udp_legs: Mutex<HashMap<DiscoPublicKey, crate::quality::ActiveUdpLeg>>,
    /// Opt-in gate permitting RFC 1918 private IPv4 and IPv6 ULA addresses as Peer Relay candidates.
    allow_private_relay_addrs: AtomicBool,
    /// True only while `!reuse_port` `rebind()` is actively swapping the underlay socket (`[D-H02]`).
    rebind_gap: tokio::sync::watch::Sender<bool>,
    /// Bounded LRU-cached X25519 `SalsaBox` map keyed by verified/known peer `DiscoPublicKey` (`[M-10]`, `[M-07]`).
    disco_boxes: Mutex<HashMap<DiscoPublicKey, (Arc<ts_disco_protocol::SalsaBox>, u64)>>,
    disco_box_clock: std::sync::atomic::AtomicU64,
    /// Per-instance randomized SipHash state for striped Disco source/sender buckets (`[H-07]`).
    disco_src_hasher: std::collections::hash_map::RandomState,
    udp_uncached_dh_bucket: Mutex<(u64, Instant)>,
    udp_pre_aead_src_buckets: Mutex<Box<[(u64, Instant); 1024]>>,
    udp_pre_verifier_src_buckets: Mutex<Box<[(u64, Instant); 1024]>>,
    udp_pre_aead_disco_bucket: Mutex<(u64, Instant)>,
    /// Global post-AEAD UDP/Geneve disco token bucket (`(millitokens, last_refill)`).
    udp_disco_bucket: Mutex<(u64, Instant)>,
    /// Per-sender post-AEAD UDP/Geneve disco token buckets (`[D-H01]`).
    udp_disco_sender_buckets: Mutex<HashMap<DiscoPublicKey, (u64, Instant)>>,
    /// Per-DERP-source uncached X25519 DH token buckets throttling bogus `claimed_sender` frames (`[D-L02]`).
    derp_uncached_dh_buckets: Mutex<HashMap<NodePublicKey, (u64, Instant)>>,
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
    #[cfg(test)]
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
        Self::bind_with(
            bind_addr,
            our_disco,
            our_node_key,
            crate::connected::Settings::from_env(),
        )
        .await
    }

    /// [`bind`](Self::bind) with explicit connected-socket settings instead of the environment.
    pub(crate) async fn bind_with(
        bind_addr: SocketAddr,
        our_disco: DiscoPrivateKey,
        our_node_key: NodePublicKey,
        settings: crate::connected::Settings,
    ) -> Result<Self, Error> {
        let (sock, udp_gro) = bind_underlay(bind_addr, settings.connected_sockets).await?;
        tune_socket_buffers(&sock);
        if settings != Default::default() || udp_gro {
            tracing::info!(?settings, udp_gro, "magicsock: socket options configured");
        }
        let (connected, connected_rx) = ConnectedSockets::new(settings);
        let bound_addr = sock.local_addr()?;
        let sock_tx = tokio::sync::watch::Sender::new(Some(Arc::new(sock)));
        let rebound = sock_tx.subscribe();
        let initial_gen = (rand::rng().next_u32() & 0x00FF_FFFF).max(1);
        let now_init = Instant::now();
        let ms = Self {
            sock: sock_tx,
            bound_addr: Mutex::new(bound_addr),
            rebinding: tokio::sync::Mutex::new(()),
            connected: Mutex::new(connected),
            connected_sockets: settings.connected_sockets,
            connected_rx: tokio::sync::Mutex::new(ReceiveState {
                connected: connected_rx,
                pending: VecDeque::new(),
                batch_scratch: Vec::new(),
                ready: VecDeque::new(),
                pending_error: None,
                pending_recv_error: None,
                udp_gro,
                // Lazily allocated only if batch receive is disabled or falls back to single recvmsg.
                ordinary_buffer: Vec::new(),
                receiver: crate::receive_batch::enabled()
                    .then(|| crate::receive_batch::Receiver::with_gro(udp_gro)),
                rebound,
                last_activity: None,
                connected_streak: 0,
            }),
            udp_gro_active: AtomicBool::new(udp_gro),
            our_disco,
            our_node_key: Mutex::new(our_node_key),
            paths: Default::default(),
            addr_to_disco: Default::default(),
            endpoint_owners: Mutex::new(()),
            reflexive: Default::default(),
            portmapped: Mutex::new(None),
            stun_in_flight: Default::default(),
            binding_verifier: None,
            peer_cap_version: None,
            warned_no_verifier: AtomicBool::new(false),
            warned_no_cap_lookup: AtomicBool::new(false),
            warned_relay_addrs_all_refused: AtomicBool::new(false),
            pong_send_failures: Mutex::default(),
            enable_ipv6: false,
            interface_addrs: Arc::new(crate::local_addrs::system_interface_addrs),
            symmetric_nat: AtomicBool::new(false),
            silent_disco: AtomicBool::new(false),
            only_tcp_443: AtomicBool::new(false),
            ping_waiters: Default::default(),
            path_confirmed_notify: Arc::new(Notify::new()),
            relay_paths: Default::default(),
            recent_ping_txids: Default::default(),
            derp_signal_buckets: Default::default(),
            handshake_generation: std::sync::atomic::AtomicU32::new(initial_gen),
            relay_server: Mutex::new(None),
            relay_alloc_authorizer: None,
            relay_alloc: Mutex::default(),
            via_ready_notify: Arc::new(Notify::new()),
            path_policy: std::sync::atomic::AtomicU8::new(crate::quality::PathPolicy::Auto.to_u8()),
            relay_cost_permille: std::sync::atomic::AtomicU32::new(0),
            active_udp_legs: Mutex::default(),
            allow_private_relay_addrs: AtomicBool::new(false),
            rebind_gap: tokio::sync::watch::Sender::new(false),
            disco_boxes: Mutex::default(),
            disco_box_clock: std::sync::atomic::AtomicU64::new(1),
            disco_src_hasher: std::collections::hash_map::RandomState::new(),
            udp_uncached_dh_bucket: Mutex::new((128_000, now_init)),
            udp_pre_aead_src_buckets: Mutex::new(Box::new([(256_000, now_init); 1024])),
            udp_pre_verifier_src_buckets: Mutex::new(Box::new([(128_000, now_init); 1024])),
            udp_pre_aead_disco_bucket: Mutex::new((65_536_000, now_init)),
            udp_disco_bucket: Mutex::new((2_048_000, now_init)),
            udp_disco_sender_buckets: Mutex::default(),
            derp_uncached_dh_buckets: Mutex::default(),
            cached_self_ips: Mutex::default(),
            cached_dynamic_relay_ips: Mutex::new(None),
            #[cfg(test)]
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
    /// The netcheck-shaped send ([`send_stun_request`](Self::send_stun_request)) does **not** come
    /// through here: it carries Go's *other* refusal kind, an explicit [`Error::OnlyTcp443`], for
    /// the same reason Go splits `sendUDPStd` from `sendUDPNetcheck`. Collapsing the two would
    /// either mark every peer unreachable or fabricate a netcheck result.
    async fn send_udp(&self, buf: &[u8], addr: SocketAddr) -> Result<bool, Error> {
        self.send_udp_from(buf, addr, None)
            .await
            .map(|(sent, _)| sent)
    }

    /// Variant of [`send_udp`](Self::send_udp) that pins `local_ip` via `IP_PKTINFO` / `IPV6_PKTINFO`
    /// on wildcard-bound sockets, returning `(sent, local_ip_invalidated)`.
    async fn send_udp_from(
        &self,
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
        let sock = self.try_sock().await?;
        let connected = {
            let mut c = lock(&self.connected);
            if c.enabled() {
                c.socket_for(addr)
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
        self.note_shared_sent(addr, buf.len(), &sock);
        Ok((true, invalidated))
    }

    /// Send to `addr` for `peer` with optional sticky `local_ip`, clearing `addr`'s cached
    /// `local_ip` if `sendmsg` reported it unusable and fell back to plain `send_to`.
    async fn send_udp_for_peer(
        &self,
        peer: &DiscoPublicKey,
        buf: &[u8],
        addr: SocketAddr,
        local_ip: Option<IpAddr>,
    ) -> Result<bool, Error> {
        let (sent, invalidated) = self.send_udp_from(buf, addr, local_ip).await?;
        if invalidated {
            let mut paths = lock(&self.paths);
            if let Some(pp) = paths.get_mut(peer) {
                pp.set_candidate_local_ip(addr, None);
            }
            for pp in paths.values_mut() {
                if pp.inactive_disco() == Some(*peer) {
                    pp.set_candidate_local_ip(addr, None);
                }
            }
        }
        Ok(sent)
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

    /// Record `(sender, tx_id)` in a per-peer bounded ring; returns `true` if already seen (replay).
    fn is_replayed_ping(&self, sender: DiscoPublicKey, tx_id: disco::TxId) -> bool {
        const MAX_RECENT_PINGS_PER_PEER: usize = 64;
        const MAX_RECENT_PING_PEERS: usize = 1024;
        let now = Instant::now();
        let mut recent = lock(&self.recent_ping_txids);
        if !recent.contains_key(&sender)
            && recent.len() >= MAX_RECENT_PING_PEERS
            && let Some(oldest) = recent
                .iter()
                .min_by_key(|(_, (_, ts))| *ts)
                .map(|(&k, _)| k)
        {
            recent.remove(&oldest);
        }
        let (ring, last_seen) = recent
            .entry(sender)
            .or_insert_with(|| (VecDeque::new(), now));
        *last_seen = now;
        if ring.contains(&tx_id) {
            return true;
        }
        if ring.len() >= MAX_RECENT_PINGS_PER_PEER {
            ring.pop_front();
        }
        ring.push_back(tx_id);
        false
    }

    /// Count `len` bytes the kernel accepted for `addr` on `sock` toward a connected socket.
    /// Skipped when a [`rebind`](Self::rebind) has published another socket since: a connected
    /// socket opened now would share the old socket's port. The check is made under the
    /// `connected` lock, which a rebind takes to clear the table after publishing, so a socket
    /// opened here is never left behind by one.
    fn note_shared_sent(&self, addr: SocketAddr, len: usize, sock: &Arc<UdpSocket>) {
        if !self.connected_sockets {
            return;
        }
        let mut c = lock(&self.connected);
        let current = self
            .sock
            .borrow()
            .as_ref()
            .is_some_and(|s| Arc::ptr_eq(s, sock));
        if current {
            c.note_sent(addr, len, sock);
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
        self.only_tcp_443.load(Ordering::Relaxed)
    }

    /// Tell this socket whether control has put the node in TCP-443-only mode (the `only-tcp-443`
    /// attribute on the **self** node). Go magicsock's `Conn.SetOnlyTCP443`.
    ///
    /// Live, not start-time: the netmap handler calls this on every netmap, so control granting the
    /// attribute silences UDP immediately and control withdrawing it restores UDP with no restart.
    /// Idempotent; a real change is logged once at `info` because it takes the whole node off the
    /// direct datapath and onto DERP, which an operator reading latency numbers needs to see.
    pub fn set_only_tcp_443(&self, on: bool) {
        if self.only_tcp_443.swap(on, Ordering::Relaxed) != on {
            tracing::info!(
                only_tcp_443 = on,
                "control changed TCP-443-only mode; UDP sends from the underlay socket are \
                 refused while it is on and every peer rides DERP",
            );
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
        struct RebindGapGuard<'a>(&'a MagicSock);
        impl Drop for RebindGapGuard<'_> {
            fn drop(&mut self) {
                self.0.rebind_gap.send_replace(false);
            }
        }
        let mut gap_guard: Option<RebindGapGuard<'_>> = None;
        let (new_sock, udp_gro) = if reuse_port {
            // `SO_REUSEPORT`: the same port binds beside the old socket, so the swap needs no gap
            // and the old socket keeps serving until the new one is published.
            match rebind_socket(current_port, want_v6, true).await {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!(error = %e, "rebind: re-bind failed, keeping existing socket");
                    return Err(e.into());
                }
            }
        } else {
            self.rebind_gap.send_replace(true);
            gap_guard = Some(RebindGapGuard(self));
            // Two-phase, as Go's `bindSocket`: close the old socket, then listen on the same port.
            if let Some(old) = self.sock.send_replace(None) {
                self.wait_for_release(old).await;
            }
            match rebind_socket(current_port, want_v6, false).await {
                Ok(s) => s,
                Err(e) => {
                    // The old socket is already closed (`self.sock == None`): invalidate stale NAT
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

        tune_socket_buffers(&new_sock);

        // Publish the new socket BEFORE clearing `rebind_gap` (`[D-H02]`): every waiter woken by
        // `sock` or `rebind_gap` sees `Some(new_sock)` immediately with zero spurious `NotConnected`.
        if let Ok(addr) = new_sock.local_addr() {
            *lock(&self.bound_addr) = addr;
        }
        self.udp_gro_active.store(udp_gro, Ordering::Release);
        self.sock.send_replace(Some(Arc::new(new_sock)));
        drop(gap_guard);
        self.invalidate_on_rebind();

        tracing::info!("magicsock rebound underlay socket (link change)");
        Ok(())
    }

    fn invalidate_on_rebind(&self) {
        lock(&self.connected).clear();
        lock(&self.reflexive).clear();
        *lock(&self.portmapped) = None;
        *lock(&self.cached_dynamic_relay_ips) = None;
        {
            let mut paths = lock(&self.paths);
            for peer in paths.values_mut() {
                peer.invalidate_best();
            }
        }
        lock(&self.stun_in_flight).clear();
        lock(&self.relay_paths).clear_on_rebind();
        lock(&self.active_udp_legs).clear();
        self.refresh_cached_self_ips_from_ifaces(None, &[]);
    }

    /// Wait until `old`, just taken out of the channel by [`rebind`](Self::rebind), is the last
    /// clone of the old socket, then drop it so the socket closes and its port is free. The parked
    /// receive lets go on its next poll and a send in flight on its own clone finishes at once, so
    /// this normally returns within a scheduler tick. If a clone is still held after
    /// [`REBIND_RELEASE_WAIT`] the port is not free; the same-port bind then fails and
    /// `rebind_socket` falls back to an ephemeral port, as every rebind did before the two phases.
    async fn wait_for_release(&self, old: Arc<UdpSocket>) {
        let deadline = Instant::now() + REBIND_RELEASE_WAIT;
        while Arc::strong_count(&old) > 1 {
            if Instant::now() >= deadline {
                tracing::warn!(
                    "rebind: the old socket is still in use after {REBIND_RELEASE_WAIT:?}; its \
                     port cannot be kept"
                );
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        drop(old);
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
    /// frames). Builder-style so the `bind` call site stays a single expression.
    pub fn with_binding_verifier(mut self, verifier: BindingVerifier) -> Self {
        self.binding_verifier = Some(verifier);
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
        *lock(&self.portmapped) = mapping;
    }

    /// The port-mapped endpoint, if one is installed and its trust has not ended.
    pub fn portmapped(&self) -> Option<SocketAddr> {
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
        if self.silent_disco.swap(silent, Ordering::Relaxed) == silent {
            return;
        }
        let mut paths = lock(&self.paths);
        for pp in paths.values_mut() {
            pp.set_heartbeat_disabled(silent);
        }
    }

    /// Note that an authenticated WireGuard datagram for `peer` arrived from `from` — Go magicsock
    /// `endpoint.noteRecvActivity`, called from `Conn.receiveIP` at the same point: where an inbound
    /// data packet has just been attributed to a peer and a source address.
    ///
    /// The whole of its effect is silent disco's compensating arm (see
    /// [`PeerPaths::note_recv_activity`]): under the `silent-disco` attribute a datagram from the
    /// peer's best address extends that path's trust, because the heartbeat that would otherwise
    /// re-confirm it is suppressed. Without the flag it does nothing at all.
    ///
    /// The `silent_disco` load short-circuits before the `paths` lock so the default receive path —
    /// no attribute, which is nearly every node — is exactly what it was: one atomic read per
    /// datagram, no lock. `note_recv_activity` re-checks the flag under the lock anyway (it is the
    /// per-peer copy that decides, as in Go), so this is an optimisation, not the gate.
    fn note_data_recv_activity_with_local_ip(
        &self,
        peer: &DiscoPublicKey,
        from: SocketAddr,
        local_ip: Option<IpAddr>,
    ) {
        if !self.silent_disco.load(Ordering::Relaxed) {
            return;
        }
        let canonical_from = canonical_socket_addr(from);
        let mut paths = lock(&self.paths);
        if let Some(pp) = paths.get_mut(peer) {
            let ip_matches = match (pp.candidate_local_ip(canonical_from), local_ip) {
                (Some(pinned), Some(rx_ip)) => rx_ip.to_canonical() == pinned,
                _ => true,
            };
            if ip_matches {
                pp.note_recv_activity(canonical_from, Instant::now());
            }
        }
    }

    #[cfg(test)]
    fn note_data_recv_activity(&self, peer: &DiscoPublicKey, from: SocketAddr) {
        self.note_data_recv_activity_with_local_ip(peer, from, None);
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
        paths: &'a mut HashMap<DiscoPublicKey, PeerPaths>,
        peer: DiscoPublicKey,
    ) -> &'a mut PeerPaths {
        let pp = paths.entry(peer).or_default();
        pp.set_heartbeat_disabled(self.silent_disco.load(Ordering::Relaxed));
        pp
    }

    /// Seal a disco `CallMeMaybe` addressed to `receiver`, carrying our candidate endpoints so the
    /// peer will disco-ping us and open a direct path. Sent over DERP by the caller.
    ///
    /// The endpoint set is exactly [`MagicSock::self_endpoints`] — the same addresses already
    /// advertised to control (Go builds its CallMeMaybe from the same `lastEndpoints`,
    /// magicsock.go:2683-2687). No address beyond what control already receives is disclosed.
    pub fn seal_call_me_maybe(&self, receiver: &DiscoPublicKey) -> Result<Vec<u8>, Error> {
        let endpoints: Vec<SocketAddr> =
            self.self_endpoints().into_iter().map(|e| e.addr).collect();
        let frame = disco::seal_call_me_maybe(&self.our_disco, receiver, &endpoints)?;
        // We only seal here; the DERP send happens in ts_runtime (multiderp). Count the seal as the
        // closest magicsock-owned signal (see the field doc).
        crate::metrics::metrics().disco_call_me_maybe_sealed.inc();
        Ok(frame)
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

        let _owners = lock(&self.endpoint_owners);
        // Add to the path set FIRST: `add_learned_candidates_at` enforces the per-peer learned cap
        // ([`MAX_LEARNED_CANDIDATES_PER_PEER`]) by evicting the stalest learned candidate, and
        // reports what it accepted and evicted. We attribute ONLY the accepted addresses in
        // `addr_to_disco` and release the evicted ones (attribution and connected socket).
        // Inserting every filtered `ep` into the reverse map unconditionally (the old behavior) let an authenticated peer flood fresh
        // over-cap addresses that the path set dropped yet the reverse map retained forever — an
        // unbounded per-peer attribution-map leak. Keeping the two in lockstep bounds both.
        let (crate::path::LearnedCandidates { accepted, evicted }, live_other_claims) = {
            let now = Instant::now();
            let mut paths = lock(&self.paths);
            let learned = self
                .peer_paths_entry(&mut paths, peer)
                .add_inbound_ping_candidates_at(eps, now);
            let mut other_claims = std::collections::HashSet::new();
            for &ep in &learned.accepted {
                if paths.iter().any(|(&other, pp)| {
                    other != peer
                        && (pp.best_addr(now) == Some(ep)
                            || pp.has_verified_or_netmap_candidate(ep))
                }) {
                    other_claims.insert(ep);
                }
            }
            (learned, other_claims)
        };

        tracing::trace!(%peer, ?accepted, ?evicted, "magicsock: learned peer candidates");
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
        let now = Instant::now();
        let paths = lock(&self.paths);
        for &addr in addrs {
            let mut confirmed_owner = None;
            let mut netmap_owner = None;
            let mut learned_owner = None;
            for (&other_peer, pp) in paths.iter() {
                if exclude == Some(&other_peer) {
                    continue;
                }
                if pp.best_addr(now) == Some(addr) {
                    confirmed_owner = Some(other_peer);
                    break;
                }
                if netmap_owner.is_none() && pp.has_netmap_candidate(addr) {
                    netmap_owner = Some(other_peer);
                } else if learned_owner.is_none() && pp.has_verified_or_netmap_candidate(addr) {
                    learned_owner = Some(other_peer);
                }
            }
            if let Some(owner) = confirmed_owner.or(netmap_owner).or(learned_owner) {
                out.insert(addr, owner);
            }
        }
        out
    }

    pub fn set_netmap_endpoints(
        &self,
        peer: DiscoPublicKey,
        endpoints: impl IntoIterator<Item = SocketAddr>,
    ) {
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

        let _owners = lock(&self.endpoint_owners);
        let (removed, live_other_claims) = {
            let mut paths = lock(&self.paths);
            let removed = if eps.is_empty() && !paths.contains_key(&peer) {
                Vec::new()
            } else {
                self.peer_paths_entry(&mut paths, peer)
                    .reconcile_netmap_candidates(eps.iter().copied())
            };
            // Snapshot which of `eps` are ALREADY claimed via an authoritative netmap entry or
            // confirmed `best_addr` by a *different* live peer (`[H-02]`, `[M-13]`). Unconfirmed
            // `CallMeMaybe` (`Learned`) claims never block an authoritative netmap assignment.
            let now = Instant::now();
            let mut other_claims = std::collections::HashSet::new();
            for &ep in &eps {
                if paths.iter().any(|(&other, pp)| {
                    other != peer
                        && (pp.best_addr(now) == Some(ep)
                            || pp.has_verified_or_netmap_candidate(ep))
                }) {
                    other_claims.insert(ep);
                }
            }
            (removed, other_claims)
        };
        let fallback_owners = self.find_fallback_owners(&removed, Some(&peer));

        let mut released = Vec::new();
        {
            let mut a2d = lock(&self.addr_to_disco);
            for ep in &eps {
                match a2d.get(ep) {
                    Some(existing) if *existing != peer && live_other_claims.contains(ep) => {
                        tracing::debug!(
                            %ep,
                            %peer,
                            existing = %existing,
                            "refusing unconfirmed netmap endpoint hijack of address owned by another live peer"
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
    }

    /// Record (or clear) a peer's secondary known disco key (the inactive slot from
    /// `EndpointDisco`).
    ///
    /// While the peer's path under its active key `peer` is unconfirmed (`best_addr == None`),
    /// discovery probes and on-demand `ping_now` also probe `inactive` so a peer that restarted
    /// with a fresh control key while its prior TSMP key still held the active slot cannot
    /// deadlock when DERP is unreachable.
    pub fn set_peer_inactive_disco(&self, peer: DiscoPublicKey, inactive: Option<DiscoPublicKey>) {
        let inactive = inactive.filter(|k| *k != peer);
        let mut paths = lock(&self.paths);
        self.peer_paths_entry(&mut paths, peer)
            .set_inactive_disco(inactive);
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
        if previous == current {
            return false;
        }

        let _owners = lock(&self.endpoint_owners);
        // Locked disjointly, never nested (as in `rebind`).
        let (moved, needs_probe) = {
            let mut paths = lock(&self.paths);
            match paths.remove(previous) {
                Some(mut state) if !paths.contains_key(current) => {
                    let keep_confirmed = state.confirmed_by() == Some(*current)
                        && state.best_addr(Instant::now()).is_some();
                    if !keep_confirmed {
                        state.invalidate_disco_path();
                    }
                    state.set_inactive_disco(None);
                    paths.insert(*current, state);
                    (true, !keep_confirmed)
                }
                Some(mut prev_state) => {
                    let now = Instant::now();
                    let prev_confirmed_by_current = prev_state.confirmed_by() == Some(*current)
                        && prev_state.best_addr(now).is_some();
                    let cur_unconfirmed = paths
                        .get(current)
                        .is_some_and(|pp| pp.best_addr(now).is_none());
                    if prev_confirmed_by_current && cur_unconfirmed {
                        if let Some(stub) = paths.remove(current) {
                            prev_state.merge_candidates_preserving_source(&stub, now);
                        }
                        prev_state.set_inactive_disco(None);
                        paths.insert(*current, prev_state);
                        (true, false)
                    } else {
                        tracing::debug!(
                            unconfirmed = cur_unconfirmed,
                            "disco key changed but path state already exists under the new key; \
                             keeping the state the peer built under the key it is using"
                        );
                        (false, cur_unconfirmed)
                    }
                }
                None => (false, false),
            }
        };
        self.migrate_disco_relay_state(previous, current);
        if !moved {
            // Nothing was carried over, so leave attribution alone: any entry still pointing at the
            // old key is dropped by the `retain_peers` that follows a netmap update.
            return needs_probe;
        }

        let mut a2d = lock(&self.addr_to_disco);
        for peer in a2d.values_mut() {
            if peer == previous {
                *peer = *current;
            }
        }
        needs_probe
    }

    /// Drop all path state for peers absent from `live`.
    ///
    /// Called after a netmap update so peers removed from the tailnet stop being ping targets and
    /// release their `addr -> disco` attributions, bounding the growth of both maps.
    pub fn retain_peers(&self, live: &std::collections::HashSet<DiscoPublicKey>) {
        let _owners = lock(&self.endpoint_owners);
        let mut paths = lock(&self.paths);
        paths.retain(|peer, _| live.contains(peer));
        drop(paths);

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

        let mut active_legs = lock(&self.active_udp_legs);
        active_legs.retain(|peer, _| live.contains(peer));
        drop(active_legs);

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
        for peer in relay.peers() {
            for slot in relay.slots(&peer) {
                live_relay_servers.insert(slot.endpoint.server_disco);
            }
        }
        drop(relay);

        {
            let mut boxes = lock(&self.disco_boxes);
            boxes.retain(|k, _| live.contains(k) || live_relay_servers.contains(k));
        }
        {
            let mut sb = lock(&self.udp_disco_sender_buckets);
            sb.retain(|k, _| live.contains(k) || live_relay_servers.contains(k));
        }
        {
            let mut rp = lock(&self.recent_ping_txids);
            rp.retain(|k, _| live.contains(k));
        }

        if let Some(srv) = self.relay_server() {
            srv.retain_sessions(|[a, b]| live.contains(&a) && live.contains(&b));
        }
    }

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
        self.send_pings_at(Instant::now()).await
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
        pp: &mut PeerPaths,
        addrs: Vec<SocketAddr>,
        now: Instant,
        to_ping: &mut Vec<(DiscoPublicKey, SocketAddr, Option<IpAddr>, disco::TxId)>,
    ) {
        let trusted_best = pp.best_addr(now);
        let unconfirmed_alt = trusted_best
            .is_none()
            .then(|| pp.inactive_disco())
            .flatten();
        for addr in addrs {
            let local_ip = (trusted_best == Some(addr))
                .then(|| pp.candidate_local_ip(addr))
                .flatten();
            let tx_id = disco::random_tx_id();
            pp.note_ping_sent(tx_id, addr, now);
            to_ping.push((peer, addr, local_ip, tx_id));
            if let Some(alt) = unconfirmed_alt {
                let alt_tx = disco::random_tx_id();
                pp.note_ping_sent_tracked(alt_tx, addr, now, false);
                to_ping.push((alt, addr, local_ip, alt_tx));
            }
        }
    }

    pub async fn send_pings_at(&self, now: Instant) -> Result<usize, Error> {
        let direct = if self.path_policy().allows_direct() {
            // Snapshot the work to do without holding the lock across awaits.
            let mut to_ping: Vec<(DiscoPublicKey, SocketAddr, Option<IpAddr>, disco::TxId)> =
                Vec::new();
            {
                let mut paths = lock(&self.paths);
                for (&peer, pp) in paths.iter_mut() {
                    pp.prune_expired_pings(now);
                    // Apply Go's cadence gates (heartbeat only while active, 5s discovery floor on
                    // non-best candidates, good-enough quiet-down, 60s upgrade re-probe) so the on-wire
                    // ping rate matches a stock client rather than pinging every candidate every 2s
                    // tick. The confirmed best of an active peer is always included so its trust still
                    // refreshes on the `REFRESH_BEFORE_EXPIRY` schedule.
                    let addrs = pp.pings_due(now);
                    Self::queue_candidate_pings(peer, pp, addrs, now, &mut to_ping);
                }
            }
            self.emit_disco_pings(to_ping).await?
        } else {
            0
        };
        // Peer-relay paths refresh on the same cadence; a relay path that is not re-pinged lapses
        // back to DERP exactly like a direct one.
        let relayed = self.send_relay_pings_at(now).await?;
        Ok(direct + relayed)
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
        let mut paths = lock(&self.paths);
        self.peer_paths_entry(&mut paths, *peer).note_active(now)
    }

    /// Whether `peer` has had traffic within
    /// [`SESSION_ACTIVE_TIMEOUT`](crate::SESSION_ACTIVE_TIMEOUT) of `now`. Proactive discovery —
    /// the periodic pings and `CallMeMaybe` — is only for active peers.
    pub fn is_peer_active(&self, peer: &DiscoPublicKey, now: Instant) -> bool {
        let paths = lock(&self.paths);
        paths.get(peer).is_some_and(|pp| pp.is_active(now))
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
        if !self.path_policy().allows_direct() {
            return Ok(0);
        }
        let mut to_ping: Vec<(DiscoPublicKey, SocketAddr, Option<IpAddr>, disco::TxId)> =
            Vec::new();
        {
            let mut paths = lock(&self.paths);
            let Some(pp) = paths.get_mut(peer) else {
                return Ok(0);
            };
            if pp.best_addr(now).is_some() {
                return Ok(0);
            }
            let addrs = pp.candidates_to_ping(now);
            Self::queue_candidate_pings(*peer, pp, addrs, now, &mut to_ping);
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
    pub async fn send_pings_to_peer_now(&self, peer: &DiscoPublicKey) -> Result<usize, Error> {
        if !self.path_policy().allows_direct() {
            return Ok(0);
        }
        let now = Instant::now();

        let mut to_ping: Vec<(DiscoPublicKey, SocketAddr, Option<IpAddr>, disco::TxId)> =
            Vec::new();
        {
            let mut paths = lock(&self.paths);
            let Some(pp) = paths.get_mut(peer) else {
                return Ok(0);
            };
            let addrs = pp.force_ping_sweep(now);
            Self::queue_candidate_pings(*peer, pp, addrs, now, &mut to_ping);
        }

        self.emit_disco_pings(to_ping).await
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
    async fn emit_disco_pings(
        &self,
        to_ping: Vec<(DiscoPublicKey, SocketAddr, Option<IpAddr>, disco::TxId)>,
    ) -> Result<usize, Error> {
        let mut sent = 0;
        let mut failed = 0;
        let mut last_error = None;
        let m = crate::metrics::metrics();
        let our_node_key = self.node_key();
        for (peer, addr, local_ip, tx_id) in to_ping {
            let wire = disco::seal_ping(&self.our_disco, our_node_key, &peer, tx_id)?;
            // A refusal by the TCP-443-only gate is not a send: it must not move `disco_ping_sent`
            // and must not be reported to the caller as one. The ping stays stamped in the path's
            // in-flight set, which is upstream's ordering too (`startDiscoPingLocked` records the
            // attempt before `sendDiscoMessage` decides); with no pong it simply expires.
            match self.send_udp_for_peer(&peer, &wire, addr, local_ip).await {
                Ok(true) => {
                    tracing::trace!(%peer, %addr, ?local_ip, ?tx_id, "magicsock: disco ping sent");
                    m.disco_ping_sent.inc();
                    sent += 1;
                }
                Ok(false) => {}
                Err(e) => {
                    // The candidate's `last_ping` was already stamped by the caller; aborting here
                    // would starve the rest of the sweep again on every subsequent round.
                    tracing::debug!(error = %e, %peer, %addr, "sending disco ping; continuing discovery");
                    failed += 1;
                    last_error = Some(e);
                }
            }
        }

        if let Some(error) = last_error
            && sent == 0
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
    async fn ping_now_planned(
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
            let wire = disco::seal_ping(&self.our_disco, our_node_key, &target, tx_id)?;
            match self.send_udp_for_peer(&target, &wire, addr, local_ip).await {
                Ok(true) => {
                    crate::metrics::metrics().disco_ping_sent.inc();
                    sent_any = true;
                }
                Ok(false) => {}
                Err(e) => {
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
        let now = Instant::now();
        if !self.path_policy().allows_direct() {
            self.note_peer_activity(peer, now);
            return Ok(None);
        }

        enum PingPlan {
            Unconfirmed(Vec<(DiscoPublicKey, SocketAddr, Option<IpAddr>, disco::TxId)>),
            ConfirmedOnly(Vec<(DiscoPublicKey, SocketAddr, Option<IpAddr>, disco::TxId)>),
            ConfirmedWithFallback {
                primary: Vec<(DiscoPublicKey, SocketAddr, Option<IpAddr>, disco::TxId)>,
                alt: DiscoPublicKey,
                cands: Vec<SocketAddr>,
            },
        }

        let plan = {
            let mut paths = lock(&self.paths);
            let Some(pp) = paths.get_mut(peer) else {
                return Ok(None);
            };
            // An explicit ping counts as activity, so the peer's paths are discovered and kept
            // alive for the next `SESSION_ACTIVE_TIMEOUT` (Go `startDiscoPingLocked` calls
            // `noteTxActivityExtTriggerLocked` for a `pingCLI`).
            pp.note_active(now);
            let best = pp.best_addr(now);
            let inactive = pp.inactive_disco();
            let cands = pp.candidate_addrs();
            if best.is_none() && cands.is_empty() {
                return Ok(None);
            }
            match best {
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
                        if let Some(alt) = inactive {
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
                        Some(alt) => PingPlan::ConfirmedWithFallback {
                            primary,
                            alt,
                            cands,
                        },
                        None => PingPlan::ConfirmedOnly(primary),
                    }
                }
            }
        };

        match plan {
            PingPlan::Unconfirmed(planned) | PingPlan::ConfirmedOnly(planned) => {
                self.ping_now_planned(planned, timeout).await
            }
            PingPlan::ConfirmedWithFallback {
                primary,
                alt,
                cands,
            } => {
                let primary_wait = (timeout / 2).max(Duration::from_millis(250)).min(timeout);
                let t0 = Instant::now();
                if let Some(ans) = self.ping_now_planned(primary, primary_wait).await? {
                    return Ok(Some(ans));
                }
                let Some(rem) = timeout.checked_sub(t0.elapsed()).filter(|d| !d.is_zero()) else {
                    return Ok(None);
                };
                if cands.is_empty() {
                    return Ok(None);
                }
                let now_fb = Instant::now();
                let fallback: Vec<(DiscoPublicKey, SocketAddr, Option<IpAddr>, disco::TxId)> = {
                    let mut paths = lock(&self.paths);
                    let Some(pp) = paths.get_mut(peer) else {
                        return Ok(None);
                    };
                    cands
                        .into_iter()
                        .map(|addr| {
                            // Primary path already timed out: let the kernel pick the active WAN route.
                            let local_ip = None;
                            let tx_id = disco::random_tx_id();
                            pp.note_ping_sent_tracked(tx_id, addr, now_fb, false);
                            (alt, addr, local_ip, tx_id)
                        })
                        .collect()
                };
                self.ping_now_planned(fallback, rem).await
            }
        }
    }

    /// Notifier signalled whenever a solicited disco pong transitions a peer's confirmed direct
    /// path from `None` to `Some`.
    pub fn path_confirmed_notify(&self) -> Arc<Notify> {
        self.path_confirmed_notify.clone()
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

    /// The current best confirmed direct address for a peer, or `None` if there is no
    /// trusted direct path (caller must use DERP — never the host network).
    pub fn best_addr(&self, peer: &DiscoPublicKey) -> Option<SocketAddr> {
        let paths = lock(&self.paths);
        paths.get(peer)?.best_addr(Instant::now())
    }

    /// The current best confirmed direct address for a peer **and its last-measured RTT**, or `None`
    /// if there is no trusted direct path. The latency is from the most recent confirming pong (up
    /// to one probe interval stale). Used to report per-peer direct-path latency.
    pub fn best_addr_and_latency(
        &self,
        peer: &DiscoPublicKey,
    ) -> Option<(SocketAddr, core::time::Duration)> {
        let paths = lock(&self.paths);
        paths.get(peer)?.best_addr_and_latency(Instant::now())
    }
}

#[cfg(test)]
pub(crate) mod tests;
