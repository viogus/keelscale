//! Pure-Rust Tailscale-compatible protocol engine for [Keelscale](https://github.com/viogus/keelscale).
//!
//! `keelscale-engine` wraps the internal `keelscale_*` (`ts_*`) actor, data-plane, tunnel, and
//! control-plane crates behind [`Device`], [`Config`], and [`netstack`].
//!
//! ## Code Sample
//!
//! A simple UDP client that periodically sends messages to a tailnet peer at `100.64.0.1:5678`:
//!
//! ```no_run
//! # use std::{
//! #     time::Duration,
//! #     net::Ipv4Addr,
//! #     error::Error,
//! # };
//! #
//! # #[tokio::main]
//! # async fn main() -> Result<(), Box<dyn Error>> {
//! // Open a new connection to the tailnet
//! let dev = keelscale_engine::Device::new(
//!     &keelscale_engine::Config::default_with_key_file("keelscale_keys.json").await?,
//!     Some("YOUR_AUTH_KEY_HERE".to_owned()),
//! ).await?;
//!
//! // Bind a UDP socket on our tailnet IP, port 1234
//! let sock = dev.udp_bind((dev.ipv4_addr().await?, 1234).into()).await?;
//!
//! // Send a packet containing "hello, world!" to 100.64.0.1:5678 once per second
//! loop {
//!     sock.send_to((Ipv4Addr::new(100, 64, 0, 1), 5678).into(), b"hello, world!").await?;
//!     tokio::time::sleep(Duration::from_secs(1)).await;
//! }
//! # }
//! ```
//!
//! ## Runtime Requirements
//!
//! Under the hood, the engine runs actors on Tokio. A Tokio runtime must be active when calling
//! async API functions (for example via `#[tokio::main]`).
//!
//! ## NAT Traversal Posture
//!
//! Direct peer-to-peer connections use STUN-discovered endpoints and Disco (`CallMeMaybe` /
//! `CallMeMaybeVia`), with DERP relays as fallback. Symmetric NATs get the same single
//! fixed-local-port candidate (`EndpointSTUN4LocalPort`) as upstream Go Tailscale.
//!
//! ## Optional Features
//!
//! - `ring-aead`: use `ring` AES-GCM / ChaCha20-Poly1305 AEAD in `ts_tunnel`.
//! - `portmapper`: NAT-PMP / PCP port mapping.
//! - `tun`: kernel TUN transport and native RTNETLINK host networking (`ts_transport::tun`, `ts_host_net`).
//! - `network-monitor`: OS link-change monitoring (`ts_netmon`).
//!
//! ## Component Crates
//!
//! `keelscale-engine` composes internal workspace packages under `crates/` (packaged as
//! `keelscale_*` with library targets `ts_*`):
//!
//! - `ts_runtime`: actor orchestration for control client, data plane, TUN/netstack, MagicDNS, peerAPI.
//! - `ts_magicsock`: UDP underlay socket engine (`UDP_GRO`/`UDP_SEGMENT`, `recvmmsg`/`sendmmsg`, Disco, STUN).
//! - `ts_dataplane` & `ts_tunnel`: WireGuard handshake, replay protection, session crypto, scheduling, and packet batching.
//! - `ts_control`, `ts_control_serde`, `ts_derp`: TS2021 Noise IK control client, map-poll stream, DERP client.
//! - `ts_router`, `ts_bart`, `ts_packetfilter`, `ts_bitset`: BART routing tables and ACL packet filters (including `bart` and `wire` modules).
//! - `ts_host_net`, `ts_transport`, `ts_forwarder`, `ts_netcheck`, `ts_netstack_smoltcp`: host routing, TUN/overlay transport, forwarder, netcheck, and userspace TCP/IP stack.

#![cfg_attr(not(test), deny(clippy::unwrap_used))]

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

#[doc(inline)]
pub use config::Config;
#[doc(inline)]
pub use error::{Error, InternalErrorKind};
pub use ts_runtime::{
    PathHealthCounts, PeerPathReport, RelayCandidateRankReport, SelectedUdpLeg, StandbyExitPlan,
};
// Re-exported so a downstream crate depending only on `tailscale` can name the auth-key secret type
// for [`Device::new_with_secret`] without taking a separate, version-pinned dependency on `secrecy`
// (which would risk a `SecretString`-type mismatch if the two `secrecy` majors diverged). Callers
// pass `tailscale::SecretString`; `secrecy` is a pure-Rust wrapper (no aws-lc/openssl/ring).
pub use secrecy::SecretString;
#[doc(inline)]
pub use ts_control::ExitNodeSelector;
#[doc(inline)]
pub use ts_control::Node as NodeInfo;
#[doc(inline)]
pub use ts_control::{PersistAckGuard, PersistSync, PersistSyncedReceiver};
// Re-exported so an embedder authorising an inbound connection on `WhoIs::user_profile` can name
// the profile type — and match on its `groups` — through the `tailscale` facade alone, without
// taking a direct dependency on `ts_control`.
#[doc(inline)]
pub use ts_control::UserProfile;
/// The netmap DNS configuration returned by [`Device::dns_config`] (Go `netmap.NetworkMap.DNS`).
#[doc(inline)]
pub use ts_control::{DnsConfig, DnsResolver, DohEndpoint, ExtraRecord};
#[doc(inline)]
pub use ts_control::{ExitProxyConfig, ExitProxyScheme};
pub use ts_control::{LogoutError, ServiceError, ServiceMode, StableNodeId};
// Re-exported so the application data-path transport can be selected through the `tailscale`
// facade alone: `Config::transport_mode` is `TransportMode` (default `Netstack`; `Tun(TunConfig {
// name, mtu })` for a real kernel TUN interface). Both are `pub` in `ts_control` but were not
// reachable through this facade, forcing downstream crates to depend on `ts_control` directly just
// to name them.
pub use ts_control::{TransportMode, TunConfig};
#[doc(inline)]
pub use ts_netstack_smoltcp::PingError;
use ts_netstack_smoltcp::{CreateSocket, netcore::Channel};
#[doc(inline)]
pub use ts_runtime::fallback_tcp::{
    FallbackConnFuture, FallbackConnHandler, FallbackDecision, FallbackTcpHandle,
};
#[doc(inline)]
pub use ts_runtime::{
    AclDropRecord, ActiveDiscoPingResult, ActiveDiscoPong, ActiveUdpLeg, DeviceState, DiscoPingLeg,
    DnsQueryResult, ExitNodeSuggestion, IpnBusWatcher, NetcheckReport, Notify, NotifyWatchOpt,
    FecMode, PathPolicy, PortMapFacets, PortMapStatus, RegionLatency, RegistrationError, Status,
    StatusNode,
    WhoIs, exit_lan_drops_total, express_lane_promoted_packets, gso_adaptive_clamps_total,
    gso_blackhole_fallbacks_total,
};
pub use ts_split_route;
/// The interactive-login URL type returned by [`Device::pop_browser_url`].
#[doc(inline)]
pub use url::Url;

/// Ensure all registered `magicsock_*` and `tstun_*` datapath counters exist in the process-global
/// `ts_metrics` registry (initialized to `0`) and render them in Prometheus text exposition format.
pub fn write_prometheus_metrics() -> String {
    ts_runtime::ensure_metrics_registered();
    ts_metrics::write_prometheus()
}

pub mod config;
mod dial;
mod error;
mod loopback;
mod state_file;

#[doc(inline)]
pub use dial::{ConnectedUdpSocket, DialConn};
#[doc(inline)]
pub use loopback::LoopbackHandle;

/// Lightweight, cloneable query handle backed by weak actor references so callers can drop
/// outer synchronization locks before awaiting network probes without blocking `Device::shutdown`.
#[derive(Clone)]
pub struct DeviceQueryHandle {
    runtime: ts_runtime::RuntimeQueryHandle,
}

impl DeviceQueryHandle {
    pub fn device_state(&self) -> DeviceState {
        self.runtime.device_state()
    }

    pub fn acl_drops(&self) -> u64 {
        self.runtime.acl_drops()
    }

    pub fn active_exit_node(&self) -> Option<ts_control::StableNodeId> {
        self.runtime.active_exit_node()
    }

    /// Return the currently attached multi-exit [`ts_split_route::SplitRouteRuntime`], if any.
    pub fn split_route(&self) -> Option<std::sync::Arc<ts_split_route::SplitRouteRuntime>> {
        self.runtime.split_route()
    }

    pub fn tun_dns_handled(&self) -> Option<bool> {
        self.runtime.tun_dns_handled()
    }

    /// Number of active kernel TUN queues (`0` in userspace mode or before TUN bring-up).
    pub fn tun_queues(&self) -> usize {
        self.runtime.tun_queues()
    }

    /// Snapshot `(peers_total, peers_online)` across non-expired tailnet peers without any actor
    /// round-trip.
    pub fn peer_counts(&self) -> (usize, usize) {
        self.runtime.peer_counts()
    }

    /// Snapshot live peer path-health counts (`Direct`, `PeerRelay`, active `DERP` fallback,
    /// active `PMTU` blackhole) via `Weak`-backed scrape-time inspection.
    pub fn peer_path_health_counts(&self) -> PathHealthCounts {
        self.runtime.peer_path_health_counts()
    }

    pub async fn self_node(&self) -> Result<NodeInfo, Error> {
        self.runtime
            .self_node()
            .await?
            .ok_or(Error::Internal(InternalErrorKind::Actor))
    }

    pub async fn netcheck(&self) -> Result<NetcheckReport, Error> {
        self.runtime.netcheck().await.map_err(Into::into)
    }

    pub async fn netcheck_now(&self) -> Result<NetcheckReport, Error> {
        self.runtime.netcheck_now().await.map_err(Into::into)
    }

    pub async fn reflexive_addrs(&self) -> Result<Vec<SocketAddr>, Error> {
        self.runtime.reflexive_addrs().await.map_err(Into::into)
    }

    pub async fn status(&self) -> Result<Status, Error> {
        self.runtime.status().await.map_err(Into::into)
    }

    pub async fn inspect_peer_path(
        &self,
        target: String,
        wake_probe: bool,
    ) -> Result<PeerPathReport, String> {
        self.runtime.inspect_peer_path(target, wake_probe).await
    }

    pub async fn whois_or_self(&self, addr: SocketAddr) -> Result<Option<(WhoIs, bool)>, Error> {
        self.runtime.whois_or_self(addr).await.map_err(Into::into)
    }

    pub async fn ping_disco(
        &self,
        dst: IpAddr,
        timeout: Duration,
    ) -> Result<Option<(SocketAddr, Duration)>, Error> {
        self.runtime
            .ping_disco(dst, timeout)
            .await
            .map_err(Into::into)
    }

    pub async fn ping_active_disco(
        &self,
        dst: IpAddr,
        timeout: Duration,
        direct_only: bool,
    ) -> Result<Option<(ActiveDiscoPingResult, Duration)>, Error> {
        self.runtime
            .ping_active_disco(dst, timeout, direct_only)
            .await
            .map_err(Into::into)
    }

    pub async fn verify_peer_key(&self, key: ts_keys::NodePublicKey) -> bool {
        if self.device_state() != DeviceState::Running {
            return false;
        }
        let now = self.runtime.control_now_unix().await;
        if let Ok(me) = self.self_node().await
            && me.node_key == key
        {
            return !me.unsigned_peer_api_only
                && is_node_key_admitted(me.expired, me.key_expired_at_unix(now));
        }
        match self.runtime.peer_by_node_key(key).await {
            Ok(Some(peer)) => {
                !peer.unsigned_peer_api_only
                    && is_node_key_admitted(peer.expired, peer.key_expired_at_unix(now))
            }
            _ => false,
        }
    }
}

/// How a program connects to a tailnet and communicates with peers.
///
/// The `Device` connects to the control plane, registers itself with the tailnet, and communicates
/// with tailnet peers. Its tailnet identity is determined by the key state provided at
/// construction-time.
pub struct Device {
    runtime: ts_runtime::Runtime,
    /// Command channel to the application netstack. `None` in TUN transport mode, where there is
    /// no userspace application netstack; the channel-driven socket APIs ([`Device::udp_bind`],
    /// [`Device::tcp_listen`], [`Device::tcp_connect`], [`Device::ping`]) are unsupported there.
    channel: Option<Channel>,
    /// Whether IPv6 is enabled on the tailnet overlay (the `Config::enable_ipv6` gate, default
    /// `false`). Captured at construction; used by [`Device::listen_service`] to decide whether an
    /// IPv6 VIP-service address is bindable (the netstack only accepts IPv6 overlay addresses when
    /// this is set).
    enable_ipv6: bool,
}

fn is_node_key_admitted(expired: bool, key_expired_at_now: bool) -> bool {
    !expired && !key_expired_at_now
}

/// Resolve the effective registration auth key.
async fn resolve_auth_key(
    _config: &Config,
    auth_key: Option<zeroize::Zeroizing<String>>,
) -> Result<Option<zeroize::Zeroizing<String>>, Error> {
    Ok(auth_key)
}

impl Device {
    /// Create a device from the given [`Config`] and auth key.
    ///
    /// Internally, this will spawn multiple asynchronous actors onto a Tokio runtime.
    pub async fn new(config: &Config, auth_key: Option<String>) -> Result<Self, Error> {
        Self::new_inner(config, auth_key.map(zeroize::Zeroizing::new), None).await
    }

    async fn new_inner(
        config: &Config,
        auth_key: Option<zeroize::Zeroizing<String>>,
        persist_sync: Option<ts_control::PersistSync>,
    ) -> Result<Self, Error> {
        // Resolve the effective registration auth key. The explicit `auth_key` argument wins; if it
        // is `None`, fall back to `config.auth_key` (Go `tsnet.Server.AuthKey`).
        let auth_key = auth_key.or_else(|| {
            config
                .auth_key
                .as_ref()
                .map(|k| zeroize::Zeroizing::new(k.clone()))
        });
        let auth_key = resolve_auth_key(config, auth_key).await?;

        let rt = ts_runtime::Runtime::spawn_with_persist_sync(
            config.into(),
            auth_key,
            (&config.key_state).into(),
            persist_sync,
        )
        .await?;
        // In TUN transport mode there is no application netstack, so the runtime has no command
        // channel: that surfaces as `UnsupportedInTunMode`, which we map to a `None` channel rather
        // than an error (the device is still usable for control-plane and peer-lookup APIs).
        let channel = match rt.channel().await {
            Ok(c) => Some(c),
            Err(e) if e.kind == ts_runtime::ErrorKind::UnsupportedInTunMode => None,
            Err(e) => return Err(e.into()),
        };

        Ok(Self {
            runtime: rt,
            channel,
            enable_ipv6: config.enable_ipv6,
        })
    }

    /// Create a device from the given [`Config`] and a [`SecretString`] auth key.
    ///
    /// This is a back-compat-preserving convenience over [`new`](Self::new) for callers that already
    /// hold the registration auth key as a [`secrecy::SecretString`] (e.g. a daemon that keeps the
    /// pre-auth key wrapped end-to-end). It lets the caller avoid materializing a plain `String` at
    /// the engine boundary: the secret is exposed only on the last inch, immediately before being
    /// handed to [`new`](Self::new).
    ///
    /// # Honesty about the plaintext window
    ///
    /// This closes the *caller's* boundary, **not** the engine's internal handling. The engine still
    /// resolves the auth key to a plain `String` internally for registration (the plaintext `String`
    /// window inside the engine is identical to calling [`new`](Self::new) directly) — this method
    /// does not make the engine itself secret-clean. If you call [`new`](Self::new) you create that
    /// `String` yourself; if you call this you do not, but the engine creates one either way.
    ///
    /// Passing `None` is equivalent to `new(config, None)` (falls back to `config.auth_key`).
    ///
    /// # Example
    ///
    /// ```rust,no_run
    /// # #[tokio::main]
    /// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # use keelscale_engine::*;
    /// let dev = Device::new_with_secret(
    ///     &Config::default_with_key_file("tsrs_keys.json").await?,
    ///     Some(SecretString::from("MY_AUTH_KEY")),
    /// ).await?;
    /// # Ok(()) }
    /// ```
    pub async fn new_with_secret(
        config: &Config,
        auth_key: Option<SecretString>,
    ) -> Result<Self, Error> {
        Self::new_with_secret_and_persist_sync(config, auth_key, None).await
    }

    /// [`new_with_secret`](Self::new_with_secret) paired with a pre-subscribed
    /// [`PersistSync`] so any startup node-key rotation inside `ControlRunner::on_start` waits
    /// for durable disk `fsync` before `/machine/register` is sent over the network.
    pub async fn new_with_secret_and_persist_sync(
        config: &Config,
        auth_key: Option<SecretString>,
        persist_sync: Option<ts_control::PersistSync>,
    ) -> Result<Self, Error> {
        use secrecy::ExposeSecret as _;

        let plain = auth_key.map(|s| zeroize::Zeroizing::new(s.expose_secret().to_string()));
        Self::new_inner(config, plain, persist_sync).await
    }

    /// The application netstack command channel, or an error in TUN transport mode (no application
    /// netstack exists).
    fn channel(&self) -> Result<&Channel, Error> {
        self.channel
            .as_ref()
            .ok_or(Error::Internal(InternalErrorKind::UnsupportedInTunMode))
    }

    /// Get this [`Device`]'s IPv4 tailnet address.
    pub async fn ipv4_addr(&self) -> Result<Ipv4Addr, Error> {
        self.runtime
            .control
            .ask(ts_runtime::control_runner::Ipv4)
            .await
            .map_err(ts_runtime::Error::from)?
            .ok_or(Error::Internal(InternalErrorKind::Actor))
    }

    /// Get this [`Device`]'s IPv6 tailnet address.
    pub async fn ipv6_addr(&self) -> Result<Ipv6Addr, Error> {
        self.runtime
            .control
            .ask(ts_runtime::control_runner::Ipv6)
            .await
            .map_err(ts_runtime::Error::from)?
            .ok_or(Error::Internal(InternalErrorKind::Actor))
    }

    /// This node's tailnet IPv4 and (when provisioned) IPv6 addresses as a pair — the Rust analog of
    /// Go `tsnet.Server.TailscaleIPs() (ip4, ip6 netip.Addr)`.
    ///
    /// Reads the self node's assigned addresses (the same source Go splits by family). The tailnet
    /// is IPv4-only unless [`Config::enable_ipv6`](crate::config::Config) is set, so the IPv6 half is
    /// `None` when no v6 address is assigned — the Rust shape for Go returning the zero `netip.Addr`
    /// in that case (Go's IPv6-absent sentinel). Errors until the first netmap is received (no self
    /// node yet), matching Go returning invalid addresses before the node has joined.
    pub async fn tailscale_ips(&self) -> Result<(Ipv4Addr, Option<Ipv6Addr>), Error> {
        let me = self.self_node().await?;
        let v4 = me.tailnet_address.ipv4.addr();
        let v6 = me.tailnet_address.ipv6.addr();
        // The decoder synthesizes the unspecified `::` placeholder on an IPv4-only tailnet; surface
        // a real v6 only when IPv6 is enabled AND a non-placeholder address was assigned.
        let v6 = (self.enable_ipv6 && !v6.is_unspecified()).then_some(v6);
        Ok((v4, v6))
    }

    /// Bind a UDP socket to the specified [`SocketAddr`].
    ///
    /// Returns an error in TUN transport mode (there is no application netstack to bind on).
    pub async fn udp_bind(&self, socket_addr: SocketAddr) -> Result<netstack::UdpSocket, Error> {
        self.channel()?
            .udp_bind(socket_addr)
            .await
            .map_err(Into::into)
    }

    /// Bind a TCP listener to the specified [`SocketAddr`].
    ///
    /// Returns an error in TUN transport mode (there is no application netstack to listen on).
    pub async fn tcp_listen(
        &self,
        socket_addr: SocketAddr,
    ) -> Result<netstack::TcpListener, Error> {
        self.channel()?
            .tcp_listen(socket_addr)
            .await
            .map_err(Into::into)
    }

    /// Register a fallback TCP handler (like `tsnet`'s `RegisterFallbackTCPHandler`).
    ///
    /// The callback is consulted for every inbound TCP flow that matches **no** explicit
    /// [`Device::tcp_listen`] listener, with the flow's `(src, dst)` addresses. It returns
    /// `(handler, intercept)`:
    /// - `(_, false)` — decline; the next registered callback is tried.
    /// - `(Some(h), true)` — claim the flow; `h` is handed the accepted [`netstack::TcpStream`].
    /// - `(None, true)` — claim and reject the flow (the connection is closed).
    ///
    /// Multiple handlers may be registered; they are consulted in registration order and the first
    /// to intercept wins. The returned [`FallbackTcpHandle`] deregisters the handler when dropped.
    ///
    /// Handlers serve flows over the overlay netstack only — never a host socket — and a flow no
    /// handler claims is closed (fail-closed), never direct-dialed.
    ///
    /// Returns an error in TUN transport mode (there is no application netstack to attach to).
    pub fn register_fallback_tcp_handler<F>(&self, cb: F) -> Result<FallbackTcpHandle, Error>
    where
        F: Fn(SocketAddr, SocketAddr) -> FallbackDecision + Send + Sync + 'static,
    {
        self.runtime
            .register_fallback_tcp_handler(std::sync::Arc::new(cb))
            .map_err(Into::into)
    }

    /// Resolve a tailnet peer (or this node) by MagicDNS name to its tailnet IPv4 address.
    ///
    /// This is an in-process lookup against the netmap we already hold — like `tsnet`'s in-memory
    /// `dnsMap`, it does not query any DNS server (there is no `100.100.100.100` resolver). The
    /// `name` may be a bare hostname or a fully-qualified MagicDNS name, with or without a trailing
    /// dot, in any case (matching is case-insensitive). Returns `Ok(None)` if no tailnet node has
    /// that name.
    ///
    /// Only MagicDNS names are resolved; names outside the tailnet are not looked up here, so the
    /// caller's system resolver remains responsible for them. IPv6 is intentionally not resolved —
    /// this fork operates IPv4-only on the tailnet.
    pub async fn resolve(&self, name: &str) -> Result<Option<Ipv4Addr>, Error> {
        // Resolve our own name before peers so an external shared-in peer cannot shadow self.
        let me = self.self_node().await?;
        if me.matches_name(name) {
            if me.expired || me.unsigned_peer_api_only {
                return Ok(None);
            }
            let ip = me.tailnet_address.ipv4;
            return Ok(ts_control::is_valid_self_v4_prefix(ip).then_some(ip.addr()));
        }

        if let Some(peer) = self.peer_by_name(name).await?
            && !peer.expired
            && !peer.unsigned_peer_api_only
        {
            let ip = peer.tailnet_address.ipv4;
            return Ok(ts_control::is_valid_self_v4_prefix(ip).then_some(ip.addr()));
        }

        Ok(None)
    }

    /// Run a real DNS query through the tailnet's MagicDNS responder (the `100.100.100.100`
    /// forward path), returning the raw response, RCODE, and resolver(s) consulted — the analogue of
    /// Go `LocalClient.QueryDNS`.
    ///
    /// Unlike [`resolve`](Self::resolve) (an in-memory netmap lookup that answers only MagicDNS
    /// A-records), this issues an actual query of any `qtype` and runs it through the live
    /// responder: an authoritative tailnet name is answered locally, anything else is forwarded to
    /// the configured split-DNS / recursive upstreams (or delegated to the active exit node's DoH).
    /// The response is returned as raw bytes (matching Go's `QueryDNS`), since this fork's DNS wire
    /// codec has no answer-record decoder; the caller parses records itself if needed.
    ///
    /// `qtype` is the raw RFC 1035 TYPE value (`1`=A, `28`=AAAA, `12`=PTR, `16`=TXT, `33`=SRV,
    /// `65`=HTTPS/SVCB, …). Anti-leak is inherited from the responder: a tailnet-suffix name never
    /// egresses, recursive forwards delegate to the exit node when one is active, and only IPv4
    /// upstreams are dialed.
    ///
    /// Returns an [`Error::Internal`] with `InternalErrorKind::UnsupportedInTunMode` in TUN
    /// transport mode (MagicDNS there is an in-packet intercept, not a queryable responder).
    pub async fn query_dns(&self, name: &str, qtype: u16) -> Result<DnsQueryResult, Error> {
        self.runtime
            .query_dns(name, qtype)
            .await
            .map_err(Into::into)
    }

    /// Connect to a tailnet peer by MagicDNS name and port over TCP.
    ///
    /// Resolves `name` via [`Device::resolve`] (an in-process netmap lookup, no DNS server), then
    /// dials the resulting tailnet IPv4 address. Returns [`InternalErrorKind::BadRequest`] if the
    /// name does not resolve to a tailnet node.
    pub async fn connect_by_name(
        &self,
        name: &str,
        port: u16,
    ) -> Result<netstack::TcpStream, Error> {
        let addr = self
            .resolve(name)
            .await?
            .ok_or(Error::Internal(InternalErrorKind::BadRequest))?;

        self.tcp_connect((addr, port).into()).await
    }

    /// Resolve a `host:port` string to a tailnet [`SocketAddr`], honoring the family forced by a
    /// `network` suffix. The host may be an IP literal (parsed directly) or a MagicDNS name
    /// (resolved via [`Device::resolve`], which yields a tailnet IPv4). Shared by [`Device::dial`]
    /// and [`Device::dial_tcp`]. The IPv4-only invariant is enforced here: a `…6` network, or any v6
    /// destination, requires `Config::enable_ipv6` and otherwise returns
    /// [`InternalErrorKind::BadRequest`] (a clean typed error rather than a downstream actor error).
    async fn resolve_dial_addr(
        &self,
        network: dial::Network,
        addr: &str,
    ) -> Result<SocketAddr, Error> {
        let (host, port) = dial::split_host_port(addr)?;

        // An IP literal is used directly; otherwise resolve the MagicDNS name (IPv4 only).
        let ip: IpAddr = if let Ok(ip) = host.parse::<IpAddr>() {
            ip
        } else {
            self.resolve(host)
                .await?
                .ok_or(Error::Internal(InternalErrorKind::BadRequest))?
                .into()
        };

        dial::check_family(network.family, ip)?;

        // IPv4-only invariant: a v6 destination is only reachable when IPv6 is provisioned.
        if ip.is_ipv6() && !self.enable_ipv6 {
            return Err(Error::Internal(InternalErrorKind::BadRequest));
        }

        Ok((ip, port).into())
    }

    /// Connect to a tailnet address over TCP or UDP, the Rust analog of Go
    /// `tsnet.Server.Dial(ctx, network, address)`.
    ///
    /// `network` is one of `"tcp"`, `"tcp4"`, `"tcp6"`, `"udp"`, `"udp4"`, `"udp6"`; `addr` is a
    /// `host:port` string where `host` is a MagicDNS name, an IPv4 literal, or a bracketed IPv6
    /// literal (`[2001:db8::1]:443`). The host is resolved in-process via [`Device::resolve`] (no DNS
    /// server). Returns a [`DialConn`] whose arm matches the transport — use [`Device::dial_tcp`]
    /// when you want the TCP stream directly.
    ///
    /// Differences from Go (documented for parity): ports must be **numeric** (Go's `LookupPort`
    /// also resolves named ports like `"http"`; this fork avoids a services-file dependency), and
    /// `…6`/v6 destinations require `Config::enable_ipv6` (the tailnet is IPv4-only by default).
    ///
    /// # Errors
    /// [`InternalErrorKind::BadRequest`] for an unsupported `network`, a malformed/portless `addr`,
    /// an unresolvable name, or a v6 destination while IPv6 is disabled; otherwise the transport's
    /// own connect error.
    pub async fn dial(&self, network: &str, addr: &str) -> Result<DialConn, Error> {
        let net = dial::parse_network(network)?;
        let remote = self.resolve_dial_addr(net, addr).await?;

        match net.transport {
            dial::Transport::Tcp => Ok(DialConn::Tcp(self.tcp_connect(remote).await?)),
            dial::Transport::Udp => {
                // Bind an ephemeral local UDP socket on this node's tailnet address of the SAME
                // family as the remote, then connect it (Go's `Dial("udp", …)` returns a connected
                // UDP `net.Conn`, with the local source picked by `IfElse(dst.Is6(), v6, v4)`). A v4
                // local socket cannot send to a v6 peer, so the family must match `remote`. (TCP gets
                // this for free: `tcp_connect` already picks the source family from `remote`.)
                let local_ip: IpAddr = if remote.is_ipv6() {
                    self.ipv6_addr().await?.into()
                } else {
                    self.ipv4_addr().await?.into()
                };
                let sock = self.udp_bind((local_ip, 0).into()).await?;
                Ok(DialConn::Udp(ConnectedUdpSocket::new(sock, remote)))
            }
        }
    }

    /// Connect to a tailnet address over TCP, returning the stream directly — the common case of
    /// [`Device::dial`] for `"tcp"`. `addr` is a `host:port` string (MagicDNS name or IP literal).
    /// This is the building block for HTTP-over-tailnet: an embedder's `hyper`/`reqwest` client can
    /// route requests by calling `dial_tcp(&format!("{host}:{port}"))` from its connector, mirroring
    /// how Go `tsnet.Server.HTTPClient` sets `http.Transport.DialContext = Server.Dial`.
    ///
    /// # Errors
    /// As [`Device::dial`] for the `"tcp"` network.
    pub async fn dial_tcp(&self, addr: &str) -> Result<netstack::TcpStream, Error> {
        let remote = self
            .resolve_dial_addr(
                dial::Network {
                    transport: dial::Transport::Tcp,
                    family: dial::Family::Any,
                },
                addr,
            )
            .await?;
        self.tcp_connect(remote).await
    }

    /// Connect to a tailnet address over UDP, returning a connected socket directly — the `"udp"`
    /// sibling of [`dial_tcp`](Device::dial_tcp) and the common case of [`Device::dial`] for
    /// `"udp"`. `addr` is a `host:port` string (MagicDNS name or IP literal).
    ///
    /// Returns a [`ConnectedUdpSocket`] (`send`/`recv` against a fixed peer), the connected
    /// UDP-`net.Conn` shape Go's `tsnet.Server.Dial("udp", …)` returns — as opposed to
    /// [`listen_packet`](Device::listen_packet), which yields an unconnected `net.PacketConn`. An
    /// ephemeral local UDP socket is bound on this node's tailnet address of the same family as the
    /// resolved remote (a v4 local socket cannot send to a v6 peer).
    ///
    /// # Errors
    /// As [`Device::dial`] for the `"udp"` network (name resolution, the IPv4-only / `enable_ipv6`
    /// family invariant, or TUN transport mode having no application netstack to bind on).
    pub async fn dial_udp(&self, addr: &str) -> Result<ConnectedUdpSocket, Error> {
        let remote = self
            .resolve_dial_addr(
                dial::Network {
                    transport: dial::Transport::Udp,
                    family: dial::Family::Any,
                },
                addr,
            )
            .await?;
        let local_ip: IpAddr = if remote.is_ipv6() {
            self.ipv6_addr().await?.into()
        } else {
            self.ipv4_addr().await?.into()
        };
        let sock = self.udp_bind((local_ip, 0).into()).await?;
        Ok(ConnectedUdpSocket::new(sock, remote))
    }

    /// Bind a UDP socket from a `host:port` string, the Rust analog of Go
    /// `tsnet.Server.ListenPacket(network, addr)`.
    ///
    /// `network` is one of `"udp"`, `"udp4"`, `"udp6"`; `addr` must be a **valid IP literal**
    /// `host:port` (Go's `ListenPacket` rejects a name or empty host — unlike `Listen`). An
    /// unspecified host (`0.0.0.0`/`[::]`) binds on this node's tailnet address. Returns the
    /// unconnected [`netstack::UdpSocket`] (a `net.PacketConn`).
    ///
    /// # Errors
    /// [`InternalErrorKind::BadRequest`] for a non-UDP/unsupported `network`, a malformed addr, a
    /// non-IP host, a family mismatch, or a v6 bind while IPv6 is disabled.
    pub async fn listen_packet(
        &self,
        network: &str,
        addr: &str,
    ) -> Result<netstack::UdpSocket, Error> {
        let net = dial::parse_network(network)?;
        if net.transport != dial::Transport::Udp {
            return Err(Error::Internal(InternalErrorKind::BadRequest));
        }
        let (host, port) = dial::split_host_port(addr)?;

        // ListenPacket requires a valid IP host (Go rejects a name here).
        let ip: IpAddr = host
            .parse()
            .map_err(|_| Error::Internal(InternalErrorKind::BadRequest))?;
        dial::check_family(net.family, ip)?;

        // A v6 bind (whether an explicit literal or an unspecified `[::]`) requires IPv6 to be
        // provisioned — enforce the gate for BOTH cases (the unspecified `[::]` path used to skip it).
        if ip.is_ipv6() && !self.enable_ipv6 {
            return Err(Error::Internal(InternalErrorKind::BadRequest));
        }

        // An unspecified bind host (`0.0.0.0` / `[::]`) means "this node's tailnet address" — of the
        // SAME family as the requested address, so a `udp6` `[::]:0` binds a v6 socket (it used to
        // fall through to the v4 address regardless, silently yielding an IPv4 socket for a v6 listen).
        let bind_ip: IpAddr = if ip.is_unspecified() {
            if ip.is_ipv6() {
                self.ipv6_addr().await?.into()
            } else {
                self.ipv4_addr().await?.into()
            }
        } else {
            ip
        };

        self.udp_bind((bind_ip, port).into()).await
    }

    /// Connect to a TCP socket at the remote address.
    ///
    /// Returns an error in TUN transport mode (there is no application netstack to dial from).
    pub async fn tcp_connect(&self, remote: SocketAddr) -> Result<netstack::TcpStream, Error> {
        let channel = self.channel()?;

        let ip: IpAddr = match remote.is_ipv4() {
            true => self.ipv4_addr().await?.into(),
            false => self.ipv6_addr().await?.into(),
        };

        // Delegate ephemeral port selection (with 4-tuple collision checking) to `Netstack`.
        channel
            .tcp_connect((ip, 0).into(), remote)
            .await
            .map_err(Into::into)
    }

    /// Start a SOCKS5 proxy on a host loopback address that dials into the tailnet (Go
    /// `tsnet.Server.Loopback`, SOCKS5 half).
    ///
    /// Binds a TCP listener on `127.0.0.1:0` (host loopback only — never an external interface) and
    /// serves SOCKS5 (RFC 1928) with required username/password auth (RFC 1929): username `tsnet`,
    /// password = the returned `proxy_cred`. Each `CONNECT` is dialed INTO the overlay via
    /// [`Device::connect_by_name`] / [`Device::tcp_connect`] and spliced to the accepted host socket, so
    /// a non-Rust host process can reach tailnet peers through the proxy. Returns the bound address, the
    /// proxy credential, and a [`LoopbackHandle`] whose drop stops the listener.
    ///
    /// Anti-leak: the listener is loopback-only and every connection egresses over the overlay, never a
    /// host socket — the host's real origin IP is never used to reach the destination. Unlike Go, the
    /// LocalAPI HTTP surface is not served (this fork exposes status/whois/id-token natively on
    /// `Device`); only the SOCKS5 proxy is provided.
    ///
    /// Returns an error in TUN transport mode (no application netstack to dial from).
    pub async fn loopback(&self) -> Result<(std::net::SocketAddr, String, LoopbackHandle), Error> {
        loopback::start(self.overlay_dialer().await?).await
    }

    /// Build an [`OverlayDialer`](loopback::OverlayDialer): the cloneable, `&Device`-free dialer that
    /// resolves a MagicDNS name (or takes an IPv4 literal) and `tcp_connect`s it into the overlay,
    /// reused by [`Device::loopback`] (SOCKS5) and the `hyper` [`http_connector`](Device::http_connector).
    ///
    /// Captures only cloneable pieces — never `&self` — so the dialer (and anything built on it, like a
    /// spawned accept loop or an HTTP connector) carries no borrow of the `Device`: a clone of the
    /// netstack command channel, this device's own overlay IPv4 (fetched once), and a boxed resolver
    /// closure over clones of the control + peer-tracker actor refs. The resolver replicates
    /// [`Device::resolve`] (peer-by-name, falling back to this node's own name).
    async fn overlay_dialer(&self) -> Result<loopback::OverlayDialer, Error> {
        let channel = self.channel()?.clone();
        let self_ipv4 = self.ipv4_addr().await?;

        let control = self.runtime.control.clone();
        let peer_tracker = self.runtime.peer_tracker.clone();
        let resolve: loopback::Resolver = std::sync::Arc::new(move |name: String| {
            let control = control.clone();
            let peer_tracker = peer_tracker.clone();
            Box::pin(async move {
                // Resolve our own name before peers so an external shared-in peer cannot shadow self.
                let me = control
                    .ask(ts_runtime::control_runner::SelfNode)
                    .await
                    .map_err(ts_runtime::Error::from)?
                    .ok_or(Error::Internal(InternalErrorKind::Actor))?;
                if me.matches_name(&name) {
                    if me.expired || me.unsigned_peer_api_only {
                        return Ok(None);
                    }
                    let ip = me.tailnet_address.ipv4;
                    return Ok(ts_control::is_valid_self_v4_prefix(ip).then_some(ip.addr()));
                }
                let pt = peer_tracker
                    .upgrade()
                    .ok_or(Error::Internal(InternalErrorKind::Actor))?;
                let peer = pt
                    .ask(ts_runtime::peer_tracker::PeerByName { name: name.clone() })
                    .await
                    .map_err(ts_runtime::Error::from)?;
                if let Some(peer) = peer
                    && !peer.expired
                    && !peer.unsigned_peer_api_only
                {
                    let ip = peer.tailnet_address.ipv4;
                    Ok(ts_control::is_valid_self_v4_prefix(ip).then_some(ip.addr()))
                } else {
                    Ok(None)
                }
            }) as std::pin::Pin<Box<dyn std::future::Future<Output = _> + Send>>
        });

        Ok(loopback::OverlayDialer::new(channel, self_ipv4, resolve))
    }

    pub fn query_handle(&self) -> DeviceQueryHandle {
        DeviceQueryHandle {
            runtime: self.runtime.query_handle(),
        }
    }

    /// Get our node info.
    pub async fn self_node(&self) -> Result<NodeInfo, Error> {
        self.query_handle().self_node().await
    }

    /// The DNS configuration control pushed in the latest netmap — Go `tsnet`'s view of
    /// `netmap.NetworkMap.DNS` (what `tailscale dns status` reports).
    ///
    /// Returns the full [`DnsConfig`] — MagicDNS on/off, search domains, global + fallback resolvers,
    /// split-DNS routes, extra records, cert domains — or `None` before the first netmap / when
    /// control has sent no DNS config. Mirrors Go reading a clone of `nm.DNS` (absent ⇒ `None`).
    pub async fn dns_config(&self) -> Result<Option<DnsConfig>, Error> {
        self.runtime
            .control
            .ask(ts_runtime::control_runner::DnsConfig)
            .await
            .map_err(ts_runtime::Error::from)
            .map_err(Into::into)
    }

    /// The URL control last asked this node to open in a browser (`MapResponse.PopBrowserURL`), or
    /// `None` if control has never sent one.
    ///
    /// This is the interactive-login / consent URL an embedder driving a non-authkey (interactive)
    /// login must surface to the user — the Rust analog of Go `ipn` delivering `BrowseToURL` through
    /// the notification bus. A daemon polls this after starting an interactive login to obtain the
    /// auth URL to present.
    ///
    /// **Sticky semantics** (Go `controlclient`'s `sess.lastPopBrowserURL`): once control sends a
    /// URL it remains the returned value until control sends a *different* non-empty one — it is
    /// **never cleared back to `None`** (control sends `PopBrowserURL` empty on nearly every netmap
    /// tick; those empty updates are ignored, not treated as "clear"). So a non-`None` result does
    /// **not** signal "control is asking *right now*" vs. "already handled" — it is the last URL
    /// seen this session. A consumer that acts on it should de-duplicate on the URL value rather than
    /// re-acting on every poll. For a push stream of *new* consent URLs (rather than polling this
    /// sticky value), subscribe to [`watch_ipn_bus`](Self::watch_ipn_bus) and react to
    /// [`Notify::browse_to_url`](crate::Notify::browse_to_url).
    pub async fn pop_browser_url(&self) -> Result<Option<Url>, Error> {
        self.runtime
            .control
            .ask(ts_runtime::control_runner::PopBrowserUrl)
            .await
            .map_err(ts_runtime::Error::from)
            .map_err(Into::into)
    }

    /// This node's latest network-conditions report — the Rust analog of Go's `netcheck.Report` as
    /// `tailscale netcheck` surfaces it.
    ///
    /// Returns the [`NetcheckReport`]: the preferred (lowest-latency) DERP region and the per-region
    /// latency map this node last measured. Empty (default) before the first measurement. This fork's
    /// net-report path measures only DERP-region latency, so the report carries that subset rather
    /// than fabricating the UDP/port-mapping fields Go also reports (see [`NetcheckReport`]).
    pub async fn netcheck(&self) -> Result<NetcheckReport, Error> {
        self.query_handle().netcheck().await
    }

    /// Run a fresh DERP latency measurement now and return the updated [`NetcheckReport`].
    pub async fn netcheck_now(&self) -> Result<NetcheckReport, Error> {
        self.query_handle().netcheck_now().await
    }

    /// Current STUN / pong-learned reflexive public endpoints on the underlay socket.
    pub async fn reflexive_addrs(&self) -> Result<Vec<SocketAddr>, Error> {
        self.query_handle().reflexive_addrs().await
    }

    /// Total inbound packets dropped by the ACL packet filter since startup.
    pub fn acl_drops(&self) -> u64 {
        self.runtime.acl_drops()
    }

    /// Snapshot (and optionally clear) recent inbound ACL drop records, oldest first.
    pub fn acl_drop_log(&self, clear: bool) -> Vec<AclDropRecord> {
        self.runtime.acl_drop_log(clear)
    }

    /// Suggest a reasonably good exit node to use, based on this node's current netmap and the DERP
    /// latency it has measured recently — Go `tailscale exit-node suggest` /
    /// `LocalBackend.SuggestExitNode`.
    ///
    /// Returns the suggested exit node's stable id + name as an [`ExitNodeSuggestion`]; engage it by
    /// passing the id to [`Config::exit_node`](crate::config::Config) /
    /// [`Device::set_exit_node`](crate::Device::set_exit_node) as a stable-id selector. The
    /// suggestion uses the classic DERP-region-latency algorithm: among peers control marked
    /// suggestable (the `suggest-exit-node` capability) that advertise an exit route and are online,
    /// it prefers the one whose home DERP region this node measured as lowest-latency, and is
    /// **sticky** — a prior suggestion that is still a good candidate is kept across calls, so
    /// repeated calls don't flap between equally-good options.
    ///
    /// The ranking reads the *lowest latency seen per region over the recent measurement history*,
    /// not the newest net-report alone. A single measurement of this node's DERP map ends as soon
    /// as a few regions have answered, so a candidate homed further away would otherwise have no
    /// measurement to be ranked on and the suggestion would degrade to a random pick among the
    /// candidate regions.
    ///
    /// Outcomes (mirroring Go):
    /// - `Ok(Some(suggestion))` — a node was suggested.
    /// - `Ok(None)` — no eligible candidate (no suggestion); **not** an error.
    /// - `Err(`[`Error::NoPreferredDerp`]`)` — no netcheck has completed yet, so no preferred DERP
    ///   region is known; retry once connectivity has been measured.
    ///
    /// ## Scope (Phase 1)
    /// This ports Go's classic DERP path only. The traffic-steering path and the Mullvad
    /// geographic-distance ranking (for exit nodes with no DERP home) are not yet implemented, and
    /// the suggestion does not carry a `Location` (Go's `omitempty` field) — this fork's peer model
    /// has none yet. The candidate exit-route check accepts a peer advertising `0.0.0.0/0` (this
    /// fork is IPv4-only), rather than Go's both-`0.0.0.0/0`-and-`::/0` requirement.
    pub async fn suggest_exit_node(&self) -> Result<Option<ExitNodeSuggestion>, Error> {
        // The runtime returns the actor-gather outcome (outer) wrapping the algorithm outcome
        // (inner: `Ok(None)` empty, or the `NoPreferredDerp` domain error). Flatten both into the
        // device-facing `Error`.
        self.runtime.suggest_exit_node().await?.map_err(Into::into)
    }

    /// This node's key-expiry instant as Unix seconds (`Node.KeyExpiry` in Go), or `Ok(None)` if
    /// the key never expires.
    ///
    /// Like Go, this fork is **reactive** about key expiry — it reports it rather than rotating the
    /// node key in the background. A caller can schedule re-authentication around this time; on
    /// expiry, re-create the [`Device`] (which re-registers), supplying a fresh node key + the prior
    /// `old_node_key` to rotate, or the same key to refresh.
    pub async fn self_key_expiry_unix(&self) -> Result<Option<i64>, Error> {
        Ok(self.self_node().await?.key_expiry_unix())
    }

    /// Whether this node's key has expired as of now (`!KeyExpiry.IsZero() && KeyExpiry.Before(now)`
    /// in Go). A key with no expiry is never expired. See [`Device::self_key_expiry_unix`] for the
    /// reactive-rotation note.
    pub async fn self_key_expired(&self) -> Result<bool, Error> {
        let now = self.runtime.query_handle().control_now_unix().await;
        let me = self.self_node().await?;
        Ok(me.expired || me.key_expired_at_unix(now))
    }

    /// Admit or reject a WireGuard [`ts_keys::NodePublicKey`] against the running node's current
    /// netmap (`tailscaled` local peer verifier contract for DERP `--verify-socket`).
    ///
    /// Checks `self_node` first, then the active peer table, failing closed (`false`) if the
    /// engine is not [`DeviceState::Running`], the key is absent, or the node's key is expired.
    pub async fn verify_peer_key(&self, key: ts_keys::NodePublicKey) -> bool {
        self.query_handle().verify_peer_key(key).await
    }

    /// Snapshot the current durable [`ts_keys::PersistState`] (`node_key` + `old_node_key`),
    /// reflecting any live `Reauth` node-key rotation or rotation-anchor clearance.
    pub fn persist_state(&self) -> ts_keys::PersistState {
        self.runtime.persist_state()
    }

    /// Subscribe to live updates of [`ts_keys::PersistState`] so a daemon/embedder can persist
    /// rotated node keys atomically to disk.
    pub fn watch_persist_state(&self) -> tokio::sync::watch::Receiver<ts_keys::PersistState> {
        self.runtime.watch_persist_state()
    }

    /// Subscribe to live updates of [`ts_keys::PersistState`] paired with a
    /// [`ts_control::PersistAckGuard`] so key rotations wait for durable `fsync` before
    /// `/machine/register` is sent to control.
    pub fn watch_persist_state_synced(
        &self,
    ) -> (
        ts_control::PersistSyncedReceiver,
        ts_control::PersistAckGuard,
    ) {
        self.runtime.watch_persist_state_synced()
    }

    /// Look up a peer by name.
    pub async fn peer_by_name(&self, name: &str) -> Result<Option<NodeInfo>, Error> {
        let pt = self
            .runtime
            .peer_tracker
            .upgrade()
            .ok_or(Error::Internal(InternalErrorKind::Actor))?;

        pt.ask(ts_runtime::peer_tracker::PeerByName {
            name: name.to_string(),
        })
        .await
        .map_err(ts_runtime::Error::from)
        .map_err(Into::into)
    }

    /// Look up a peer by ip.
    pub async fn peer_by_tailnet_ip(&self, ip: IpAddr) -> Result<Option<NodeInfo>, Error> {
        let pt = self
            .runtime
            .peer_tracker
            .upgrade()
            .ok_or(Error::Internal(InternalErrorKind::Actor))?;

        pt.ask(ts_runtime::peer_tracker::PeerByTailnetIp { ip })
            .await
            .map_err(ts_runtime::Error::from)
            .map_err(Into::into)
    }

    /// Look up the peer(s) with the most-specific route matches for `ip`.
    ///
    /// This reports which peers *advertise* a route covering `ip`, independent of this device's
    /// `accept_routes` setting — analogous to the Go client's informational `PrimaryRoutes`. It is
    /// not a reachability oracle: with `accept_routes` off, the dataplane will not actually route
    /// to (or accept return traffic from) advertised subnet routes even if this returns a peer.
    pub async fn peers_with_route(&self, ip: IpAddr) -> Result<Vec<NodeInfo>, Error> {
        let pt = self
            .runtime
            .peer_tracker
            .upgrade()
            .ok_or(Error::Internal(InternalErrorKind::Actor))?;

        pt.ask(ts_runtime::peer_tracker::PeerByAcceptedRoute { ip })
            .await
            .map_err(ts_runtime::Error::from)
            .map_err(Into::into)
    }

    /// Begin a debug packet capture, streaming a pcap of every packet crossing the dataplane to
    /// `writer` (Go `tsnet.Server.CapturePcap`).
    ///
    /// Installs a capture hook on the running dataplane: from now until [`Device::stop_capture`] is
    /// called (or another capture replaces this one), a copy of every plaintext IP packet on the
    /// datapath — outbound (pre-encrypt) and inbound (post-decrypt) — is framed and written to
    /// `writer`. The 24-byte pcap global header is written immediately on success.
    ///
    /// The format is byte-faithful classic pcap with Tailscale's `LINKTYPE_USER0` + 4-byte path
    /// preamble per record (see [`ts_runtime::capture`]); a resulting file opens in Wireshark, and
    /// with Tailscale's `ts-dissector.lua` the direction/path of each packet decodes.
    ///
    /// The hook runs **inline on the single-threaded dataplane step**, so `writer` must not block for
    /// long — a slow writer back-pressures the datapath. Records are **not** flushed per packet (that
    /// would be a syscall on every packet on the dataplane thread); buffered bytes are flushed when
    /// the writer is dropped on [`Device::stop_capture`]. Wrap `writer` in a [`std::io::BufWriter`] if
    /// you want buffering. A write error is swallowed per-packet (the capture silently drops that
    /// record) rather than tearing down the datapath; call [`Device::stop_capture`] to end it. Returns
    /// an error only if the dataplane actor is unreachable or the initial global-header write fails.
    pub async fn capture_pcap<W>(&self, writer: W) -> Result<(), Error>
    where
        W: std::io::Write + Send + 'static,
    {
        let sink = std::sync::Arc::new(std::sync::Mutex::new(
            ts_runtime::capture::PcapSink::new(writer)
                .map_err(|_| Error::Internal(InternalErrorKind::Io))?,
        ));
        let hook: ts_runtime::CaptureHook = std::sync::Arc::new(move |path, pkt: &[u8]| {
            if let Ok(mut sink) = sink.lock() {
                // A per-packet write failure (e.g. a closed pipe) silently drops that record rather
                // than tearing down the datapath; the caller ends capture via `stop_capture`.
                drop(sink.log_packet(path.code(), pkt));
            }
        });
        self.runtime.install_capture(Some(hook)).await?;
        Ok(())
    }

    /// Stop a debug packet capture started by [`Device::capture_pcap`] (Go `ClearCaptureSink`).
    ///
    /// Clears the dataplane capture hook; the writer is dropped (its remaining buffered bytes are
    /// flushed by its own `Drop`). Idempotent — clearing when no capture is installed is a no-op.
    /// Returns an error only if the dataplane actor is unreachable.
    pub async fn stop_capture(&self) -> Result<(), Error> {
        self.runtime.install_capture(None).await?;
        Ok(())
    }

    /// Snapshot of this device and its tailnet peers (like `tailscale status`).
    ///
    /// Combines this node's self info with the current peer set: each [`StatusNode`] reports the
    /// stable id, display name, tailnet IPs, advertised routes, and exit-node flag. (Per-peer
    /// `online`/user/capabilities are honestly `None`/empty in this fork — the domain node model
    /// does not yet carry the wire-level liveness/login fields; see `ts_runtime::status` docs.)
    pub async fn status(&self) -> Result<Status, Error> {
        self.query_handle().status().await
    }

    /// The NAT port mapper's state: the NetInfo facets sent to control (with Go's netcheck
    /// `portmap=` summary) and the current mapping, if any. `None` when the port mapper does not
    /// run (`Config::disable_port_mapper`, `TS_DISABLE_PORTMAPPER`, or a build without the
    /// `portmapper` feature).
    pub fn port_map_status(&self) -> Option<PortMapStatus> {
        self.runtime.port_map_status()
    }

    /// Log this node out of the tailnet — deregister it from the control plane (the equivalent of
    /// Go `tsnet`'s `LocalClient.Logout`).
    ///
    /// Re-`POST`s `/machine/register` with this node's current node key and a past expiry, which the
    /// control plane honors by **expiring the node now**: it drops out of every peer's netmap and
    /// must re-register (re-authenticate) to rejoin.
    ///
    /// This is primarily for **non-ephemeral** nodes. An ephemeral node is garbage-collected by
    /// control shortly after it disconnects, but a persistent node lingers in the tailnet
    /// (visible to peers, counting against the machine limit) for up to ~24h after the process exits
    /// unless explicitly logged out. Call this before [`shutdown`](Self::shutdown) to deregister
    /// immediately. Calling it on an ephemeral node simply brings the GC forward; it is idempotent,
    /// so logging out an already-gone node is not an error.
    ///
    /// This is a **control-plane state change only**: it does not tear down the local datapath (do
    /// that via [`shutdown`](Self::shutdown)), and it does not delete or rotate the on-disk node key
    /// — re-registering with the same key (a fresh [`Device::new`]) is the re-login path.
    pub async fn logout(&self) -> Result<(), ts_control::LogoutError> {
        self.runtime.logout().await
    }

    /// Snapshot this node's client metrics in Prometheus text exposition format.
    ///
    /// Mirrors Go Tailscale's `clientmetric` registry: process-global counters/gauges incremented
    /// on the datapath hot loops (e.g. `magicsock_send_udp`, `magicsock_recv_data_bytes_udp`),
    /// rendered as `# TYPE <name> <kind>\n<name> <value>\n` per metric, sorted by name. (Go `tsnet`
    /// exposes no metrics method of its own, so this is the fork's clean public surface.) The
    /// registry is process-global, so the output covers every `Device` in the process.
    pub fn metrics(&self) -> String {
        write_prometheus_metrics()
    }

    /// Map a tailnet source `addr` to the node that owns its IP (like `tsnet`'s `WhoIs`).
    ///
    /// Only the IP of `addr` is used; the port is ignored. Returns `Ok(None)` if no tailnet node
    /// owns that address.
    ///
    /// This is how an application authorises an inbound tailnet connection by who opened it. The
    /// result carries the owning user's whole profile ([`WhoIs::user_profile`]), including the
    /// group membership control reported ([`WhoIs::user_groups`]) — the one owner attribute the
    /// node cannot re-derive from the rest of the netmap.
    pub async fn whois(&self, addr: SocketAddr) -> Result<Option<WhoIs>, Error> {
        self.runtime.whois(addr).await.map_err(Into::into)
    }

    /// Map a tailnet source `addr` to the owning peer or self node, returning `(WhoIs, is_self)`.
    pub async fn whois_or_self(&self, addr: SocketAddr) -> Result<Option<(WhoIs, bool)>, Error> {
        self.runtime.whois_or_self(addr).await.map_err(Into::into)
    }

    /// Change the selected exit node at runtime, without recreating the [`Device`] — the equivalent
    /// of Go `tsnet`'s `LocalClient.EditPrefs(ExitNodeID/ExitNodeIP)`.
    ///
    /// The peer may be named by stable node ID, tailnet IP, or MagicDNS name via
    /// [`ExitNodeSelector`] (a bare IP or name parses with `selector.parse()`); this is the same
    /// selector type as [`Config::exit_node`](crate::Config::exit_node), so the construction-time
    /// and runtime paths are identical. Passing `None` clears the exit node — internet-bound traffic
    /// is then dropped (fail-closed) unless this node egresses directly.
    ///
    /// The change is applied immediately: the new selector is re-resolved against the live peer set
    /// and the outbound route + inbound source filter are recomputed at once. A selector for a peer
    /// not yet in the netmap simply takes effect once that peer appears.
    ///
    /// Only NEW flows use the changed exit; in-flight connections are not torn down and continue
    /// egressing via the previously-selected exit until they close.
    pub async fn set_exit_node(&self, exit_node: Option<ExitNodeSelector>) -> Result<(), Error> {
        self.runtime
            .set_exit_node(exit_node)
            .await
            .map_err(Into::into)
    }

    /// The currently-selected exit node, or `None` if none is selected.
    pub fn exit_node(&self) -> Option<ExitNodeSelector> {
        self.runtime.exit_node()
    }

    /// Toggle whether direct local-LAN access remains permitted when an exit node is active.
    pub async fn set_exit_node_allow_lan_access(&self, allow: bool) -> Result<(), Error> {
        self.runtime
            .set_exit_node_allow_lan_access(allow)
            .await
            .map_err(Into::into)
    }

    /// Whether local-LAN access is currently permitted when an exit node is active.
    pub fn exit_node_allow_lan_access(&self) -> bool {
        self.runtime.exit_node_allow_lan_access()
    }

    /// Install (`Some`) or clear (`None`) the multi-exit [`ts_split_route::SplitRouteRuntime`]
    /// across the dataplane router, MagicDNS ECS hook, and live peer health sync.
    pub async fn set_split_route(
        &self,
        rt: Option<std::sync::Arc<ts_split_route::SplitRouteRuntime>>,
    ) -> Result<(), Error> {
        self.runtime.set_split_route(rt).await.map_err(Into::into)
    }

    /// Return the currently attached multi-exit [`ts_split_route::SplitRouteRuntime`], if any.
    pub fn split_route(&self) -> Option<std::sync::Arc<ts_split_route::SplitRouteRuntime>> {
        self.runtime.split_route()
    }

    /// Start, reconfigure, or stop the built-in Geneve UDP Peer Relay server at runtime and
    /// update `Hostinfo.PeerRelay` at control without restarting active WireGuard sessions.
    pub async fn set_relay_server(
        &self,
        port: Option<u16>,
        static_endpoints: Vec<SocketAddr>,
    ) -> Result<(), std::io::Error> {
        self.runtime.set_relay_server(port, static_endpoints).await
    }

    /// Start, reconfigure, or stop the built-in multi-port Geneve UDP Peer Relay server pool at
    /// runtime and update `Hostinfo.PeerRelay` at control without restarting active WireGuard sessions.
    pub async fn set_relay_server_ports(
        &self,
        ports: Vec<u16>,
        static_endpoints: Vec<SocketAddr>,
    ) -> Result<(), std::io::Error> {
        self.runtime
            .set_relay_server_ports(ports, static_endpoints)
            .await
    }

    /// Update UDP leg selection policy, relay cost multiplier, and RFC 1918 private relay
    /// candidate admission at runtime.
    pub async fn set_path_policy(
        &self,
        policy: PathPolicy,
        relay_cost_permille: Option<u32>,
        allow_private_relay_addrs: bool,
    ) -> Result<(), Error> {
        self.runtime
            .set_path_policy(policy, relay_cost_permille, allow_private_relay_addrs)
            .await
            .map_err(Into::into)
    }

    /// Update the periodic Make-Before-Break ephemeral UDP source-port hop interval in seconds
    /// (`0` disables periodic hopping; non-zero values `>= 30` fire on jittered `[0.8T, 1.2T)`
    /// intervals while peers have active traffic).
    pub async fn set_port_hop_interval(&self, interval_secs: u64) -> Result<(), Error> {
        self.runtime
            .set_port_hop_interval(interval_secs)
            .await
            .map_err(Into::into)
    }

    /// Update the capability-negotiated UDP Forward Error Correction mode (`off`, `auto`, `on`)
    /// live on the running underlay socket.
    pub async fn set_fec_mode(&self, mode: FecMode) -> Result<(), Error> {
        self.runtime.set_fec_mode(mode).await.map_err(Into::into)
    }

    /// Trigger an immediate Make-Before-Break ephemeral UDP source-port hop (`keel debug port-hop`),
    /// returning `Ok(Some((old_port, new_port)))` when hopped or `Ok(None)` when hopping is disabled
    /// (pinned non-zero `--port`, `only-tcp-443`, or DERP-only unbound underlay).
    pub async fn hop_ephemeral_port(&self) -> Result<Option<(u16, u16)>, Error> {
        self.runtime.hop_ephemeral_port().await.map_err(Into::into)
    }

    /// Query `(current_local_port, ephemeral_port_hopping_allowed, only_tcp_443)` on the underlay.
    pub async fn underlay_port_hop_state(&self) -> Result<(Option<u16>, bool, bool), Error> {
        self.runtime
            .underlay_port_hop_state()
            .await
            .map_err(Into::into)
    }

    /// Toggle whether this node accepts peer-advertised subnet routes at runtime, without recreating
    /// the [`Device`] — the equivalent of Go `tsnet`'s `LocalClient.EditPrefs(RouteAll)` /
    /// `tailscale set --accept-routes`.
    ///
    /// This is a purely **local** preference: unlike [`set_advertise_routes`](Self::set_advertise_routes)
    /// it is never reported to control, so it only changes which peer-advertised subnet routes *this*
    /// node installs. The change is applied immediately — the outbound route table and the inbound
    /// source filter are recomputed together against the live peer set, so turning it on installs (and
    /// accepts traffic from) newly-accepted subnets and turning it off removes them from both in
    /// lock-step. A peer's own tailnet address is always reachable regardless; the exit-node default
    /// route is governed by [`set_exit_node`](Self::set_exit_node), not this flag.
    ///
    /// Only NEW flows are affected; in-flight connections are not torn down. In TUN transport mode the
    /// netstack data path honors the toggle immediately, but the host routing table is not re-steered
    /// until the device is rebuilt.
    pub async fn set_accept_routes(&self, accept: bool) -> Result<(), Error> {
        self.runtime
            .set_accept_routes(accept)
            .await
            .map_err(Into::into)
    }

    /// Whether this node currently accepts peer-advertised subnet routes (`--accept-routes`).
    pub fn accept_routes(&self) -> bool {
        self.runtime.accept_routes()
    }

    /// Toggle whether this node accepts the tailnet's DNS configuration at runtime, without
    /// recreating the [`Device`] — the equivalent of Go `tsnet`'s `LocalClient.EditPrefs(CorpDNS)` /
    /// `tailscale set --accept-dns`.
    ///
    /// Like [`set_accept_routes`](Self::set_accept_routes) this is a purely **local** preference,
    /// never reported to control. When `false`, the MagicDNS responder ignores the control-pushed DNS
    /// configuration and answers every query `REFUSED` (mirroring Go applying an empty `dns.Config`
    /// when `CorpDNS` is off), so the node can join the tailnet for connectivity without taking over
    /// its DNS. The change is applied immediately to the netstack responder and the peerAPI DoH server
    /// that shares its view; flipping it back to `true` restores serving from the still-current config
    /// (the config is only gated at the read site, never destroyed), so the OFF→ON restore is
    /// automatic.
    ///
    /// In TUN transport mode the in-datapath responder honors the toggle immediately, but the host
    /// resolver/route programming (which points the host at `100.100.100.100`) is applied once at
    /// device build and is not re-steered until the device is rebuilt.
    pub async fn set_accept_dns(&self, accept: bool) -> Result<(), Error> {
        self.runtime
            .set_accept_dns(accept)
            .await
            .map_err(Into::into)
    }

    /// Whether this node currently accepts the tailnet's DNS configuration (`--accept-dns` / `CorpDNS`).
    pub fn accept_dns(&self) -> bool {
        self.runtime.accept_dns()
    }

    /// Update host IPv4 fallback resolvers consulted in TUN mode when control pushes no catch-all
    /// recursive resolvers.
    pub fn set_host_fallback_resolvers(&self, resolvers: Vec<core::net::SocketAddr>) {
        self.runtime.set_host_fallback_resolvers(resolvers);
    }

    /// Change the subnet routes this node advertises at runtime — Go `tailscale set
    /// --advertise-routes`. This is the runtime equivalent of
    /// [`Config::advertise_routes`](crate::Config::advertise_routes): the node re-advertises the
    /// prefixes to control (so it is granted the subnet-router role for them) AND starts forwarding
    /// them on the data path, applied together so the two never disagree.
    ///
    /// `routes` is filtered to the IPv4-only, deduplicated set this fork honors (IPv6 prefixes are
    /// dropped under the IPv6-off posture). This sets the explicit subnet prefixes only; it does not
    /// affect the exit-node `0.0.0.0/0` advertisement. Only NEW forwarded flows use the changed set;
    /// in-flight flows keep their existing routing until they close.
    pub async fn set_advertise_routes(&self, routes: Vec<ipnet::IpNet>) -> Result<(), Error> {
        self.runtime
            .set_advertise_routes(routes)
            .await
            .map_err(Into::into)
    }

    /// Advertise (or stop advertising) this node as an **exit node** at runtime — Go `tailscale set
    /// --advertise-exit-node`. The runtime equivalent of
    /// [`Config::advertise_exit_node`](crate::Config::advertise_exit_node): when `enable` it adds the
    /// `0.0.0.0/0` + `::/0` default routes to what this node advertises (IPv4 is forwarded, IPv6
    /// rejected), when `false` it removes them.
    ///
    /// Composes with [`set_advertise_routes`](Device::set_advertise_routes): the explicit subnet
    /// routes and the exit-node advertisement are independent — toggling one preserves the other.
    /// Advertising an exit node only makes this node *eligible*; control + the peer still decide
    /// whether to route through it. Only NEW forwarded flows see the change; in-flight flows keep
    /// their routing.
    pub async fn set_advertise_exit_node(&self, enable: bool) -> Result<(), Error> {
        self.runtime
            .set_advertise_exit_node(enable)
            .await
            .map_err(Into::into)
    }

    /// Change this node's hostname at runtime — Go `tailscale set --hostname`. Re-reports
    /// `Hostinfo.Hostname` to control on the live connection (no rebuild, no reconnect); control
    /// reflects the new name in the netmap (it drives the node's MagicDNS name / `tailscale status`
    /// display). Hostname is display metadata, so there is no data-path effect. The new value also
    /// persists across a later re-registration.
    pub async fn set_hostname(&self, hostname: String) -> Result<(), Error> {
        self.runtime
            .set_hostname(hostname)
            .await
            .map_err(Into::into)
    }

    /// Re-bind the underlay UDP socket after a **network/link change** — Wi-Fi switch, sleep/wake,
    /// or any event that invalidates the device's local address/NAT mapping. This is the Rust
    /// analog of Go magicsock's `Conn.Rebind()`.
    ///
    /// The embedder owns deciding *when* to call this (it watches the OS for link changes — there is
    /// no built-in network monitor); `rebind` is the engine half that does the socket work:
    /// - Re-binds the underlay UDP socket, preferring the same local port (so the advertised
    ///   endpoint stays stable) and falling back to an ephemeral port. The IPv4-only-by-default
    ///   invariant is preserved.
    /// - Invalidates the now-stale local mapping: learned reflexive (STUN) addresses and every
    ///   peer's *confirmed* direct path are cleared, while candidate endpoints are kept — so peers
    ///   are re-probed over the new socket and **relay over DERP (never a direct host dial) until a
    ///   path re-confirms**. Endpoint discovery re-runs on its normal cadence.
    /// - Leaves peers, control, the netmap, disco keys, and DERP connections untouched; existing
    ///   WireGuard sessions survive (they ride whatever underlay carries them).
    ///
    /// A no-op if the underlay socket failed to bind at startup (the device is DERP-only). Existing
    /// connectivity is preserved on a re-bind error (the old socket is kept; the error is returned).
    pub async fn rebind(&self) -> Result<(), Error> {
        self.runtime.rebind().await.map_err(Into::into)
    }

    /// Force an immediate STUN re-probe / endpoint re-derivation **without** rebinding the underlay
    /// socket — the Rust analog of Go magicsock's `Conn.ReSTUN("debug")` (what `tailscale debug
    /// restun` triggers).
    ///
    /// Unlike [`rebind`](Self::rebind), this does **not** swap the socket or disturb any learned
    /// path: it keeps the existing UDP socket and its NAT mapping and only re-runs the STUN sweep
    /// now (re-learning this node's reflexive/public address) instead of waiting out the periodic
    /// (~23s, jittered) prober. Use it when this node's public endpoint may have changed (e.g. a NAT
    /// rebinding) but the socket itself is still fine — it is strictly lighter than a rebind.
    ///
    /// Peers, control, the netmap, disco keys, and DERP are untouched, and there is **no control
    /// round-trip**. A no-op if the underlay socket failed to bind at startup (the device is
    /// DERP-only) or while no peer is configured (matching the periodic prober's gate).
    pub async fn re_stun(&self) -> Result<(), Error> {
        self.runtime.re_stun().await.map_err(Into::into)
    }

    /// The stable id of the exit node traffic is **currently** egressing through, or `None` if none
    /// is engaged (the equivalent of Go `tsnet`'s `Status.ExitNodeStatus.ID`).
    ///
    /// This differs from [`exit_node`](Self::exit_node), which returns the *configured* selector:
    /// the active exit node is the route updater's resolved, fail-closed answer. It is `None` when
    /// no exit node is configured, the configured selector matches no current peer, or the matched
    /// peer no longer advertises a default route (egress is then dropped, fail-closed). Match the id
    /// against [`Status::peers`](crate::Status::peers) (via [`status`](Self::status)) for details.
    pub fn active_exit_node(&self) -> Option<ts_control::StableNodeId> {
        self.runtime.active_exit_node()
    }

    /// Watch for netmap changes: the returned receiver's value is the current set of peer
    /// [`StatusNode`]s and updates on every netmap change. This is the narrow peer-only view; for
    /// the unified Go-`WatchIPNBus` feed (peers + device-state + login URL in one stream) use
    /// [`watch_ipn_bus`](Self::watch_ipn_bus).
    pub async fn watch_netmap(
        &self,
    ) -> Result<tokio::sync::watch::Receiver<Vec<StatusNode>>, Error> {
        self.runtime.watch_netmap().await.map_err(Into::into)
    }

    /// Inspect detailed path selection diagnostics (`Direct`, parallel `PeerRelay` slots,
    /// ranked transit candidates, and selection explanation) for `target`.
    pub async fn inspect_peer_path(
        &self,
        target: String,
        wake_probe: bool,
    ) -> Result<PeerPathReport, String> {
        self.query_handle()
            .inspect_peer_path(target, wake_probe)
            .await
    }

    /// The current device connection-[`DeviceState`] (`Connecting` / `Running` / `NeedsLogin` /
    /// `Expired` / `Failed`).
    pub fn device_state(&self) -> DeviceState {
        self.runtime.device_state()
    }

    /// Return any active TUN creation or host-routing failure message reported by the runtime.
    pub fn tun_error(&self) -> Option<String> {
        self.runtime.tun_error()
    }

    /// Configure `TunActor` to downgrade `table 5280` in-place to pre-TUN exit kill-switch rules on
    /// shutdown rather than tearing down RPDB rules (`[H-04]`, `[H-15]`).
    pub fn set_preserve_exit_killswitch_on_shutdown(&self, standby: Option<StandbyExitPlan>) {
        self.runtime
            .set_preserve_exit_killswitch_on_shutdown(standby);
    }

    /// Whether TUN host DNS is actively owned by a native OS split-DNS backend (`systemd-resolved`,
    /// OpenWrt `dnsmasq`, macOS `scutil`, or FreeBSD `openresolv`) or disabled (`true`), vs.
    /// deferred to `/etc/resolv.conf` (`false`).
    pub fn tun_dns_handled(&self) -> bool {
        self.runtime.tun_dns_handled().unwrap_or(false)
    }

    /// Wait up to `timeout` for `TunActor` to settle its initial route and host-DNS outcome.
    pub async fn wait_tun_settled(&self, timeout: Duration) {
        self.runtime.wait_tun_settled(timeout).await;
    }

    /// Watch the device connection-[`DeviceState`], reacting push-style to control connection
    /// transitions instead of polling [`status`](Self::status).
    ///
    /// Returns a [`tokio::sync::watch::Receiver`]; await its
    /// [`changed`](tokio::sync::watch::Receiver::changed) to be woken on each transition. The
    /// initial value is the current state.
    pub fn watch_state(&self) -> tokio::sync::watch::Receiver<DeviceState> {
        self.runtime.watch_state()
    }

    /// Subscribe to the unified IPN notification bus (Go `ipn`'s `WatchIPNBus`).
    ///
    /// Returns an [`IpnBusWatcher`]; await [`next`](IpnBusWatcher::next) to receive [`Notify`]
    /// events that merge device-[`DeviceState`] transitions (with the interactive-login URL surfaced
    /// as [`Notify::browse_to_url`]) and netmap peer-set changes into one feed — the single stream a
    /// consumer porting from Go's `WatchNotifications` expects, instead of composing
    /// [`watch_state`](Self::watch_state) and [`watch_netmap`](Self::watch_netmap) by hand. `mask`
    /// ([`NotifyWatchOpt`]) front-loads the current state as an initial snapshot on subscribe
    /// (`INITIAL_STATE` / `INITIAL_NETMAP`), mirroring Go's `NotifyInitialState` /
    /// `NotifyInitialNetMap`. Delivery is best-effort (a slow consumer drops notifications rather
    /// than stalling the runtime); the stream ends when the device shuts down.
    pub async fn watch_ipn_bus(&self, mask: NotifyWatchOpt) -> Result<IpnBusWatcher, Error> {
        self.runtime.watch_ipn_bus(mask).await.map_err(Into::into)
    }

    /// Wait until the device finishes registering, returning a typed outcome — the clean
    /// replacement for polling [`ipv4_addr`](Self::ipv4_addr) in a loop.
    ///
    /// Resolves `Ok(())` once the device is [`DeviceState::Running`]. On a non-running outcome it
    /// returns a typed [`RegistrationError`]:
    /// - [`AuthRejected`](RegistrationError::AuthRejected) — bad/expired/unknown auth key;
    ///   **permanent** (re-pair).
    /// - [`NeedsLogin`](RegistrationError::NeedsLogin) — interactive authorization required;
    ///   **not permanent** (the runtime keeps retrying and reaches `Running` once the user
    ///   authorizes). Auth-key callers treat this as failure; interactive callers should ignore it
    ///   and drive the flow via [`watch_state`](Self::watch_state).
    /// - [`NetworkUnreachable`](RegistrationError::NetworkUnreachable) — **transient** (retry).
    /// - [`KeyExpired`](RegistrationError::KeyExpired) — the persisted node key is already expired
    ///   on control and no usable auth key could rotate it during startup; **permanent** (re-pair).
    /// - [`Timeout`](RegistrationError::Timeout) — no settled state within `timeout` (`None` waits
    ///   indefinitely).
    ///
    /// Observe post-startup expiry via [`watch_state`](Self::watch_state). Use
    /// [`RegistrationError::is_permanent`] to branch "re-pair" vs. "retry / drive login".
    pub async fn wait_until_running(
        &self,
        timeout: Option<Duration>,
    ) -> Result<(), RegistrationError> {
        self.runtime.wait_until_running(timeout).await
    }

    /// Ping a tailnet peer over the overlay with an ICMPv4 echo, returning the round-trip time
    /// (like `tailscale ping`).
    ///
    /// The echo is sent from this device's own tailnet IPv4 over the overlay netstack — never a
    /// host socket. IPv6 destinations return [`PingError::Ipv6Unsupported`] (this fork is
    /// IPv4-only on the tailnet). A peer answers from its own OS stack; this netstack does not
    /// auto-reply to echo requests.
    ///
    /// In TUN transport mode there is no application netstack to ping from; this surfaces as
    /// [`PingError::Timeout`] (the same error this method already uses for an unavailable source
    /// address — `PingError` carries no dedicated "unsupported" variant).
    pub async fn ping(&self, dst: IpAddr, timeout: Duration) -> Result<Duration, PingError> {
        let channel = self.channel().map_err(|_| PingError::Timeout)?;
        let src = self.ipv4_addr().await.map_err(|_| PingError::Timeout)?;
        ts_netstack_smoltcp::ping(channel, src, dst, timeout).await
    }

    /// The current **direct path** to the peer at tailnet IP `dst`: its confirmed direct UDP
    /// endpoint and that path's last-measured round-trip latency, or `None` when traffic to the peer
    /// is **relayed via DERP** (no trusted direct path right now), the peer is unknown, or it has no
    /// disco key.
    ///
    /// This is the direct-path analog of Go's `tailscale ping`/`PeerStatus` connectivity: a present
    /// result means packets reach the peer directly at the returned address, with roughly the
    /// returned RTT. The latency is a live snapshot taken from the most recent disco ping/pong that
    /// confirmed the path (up to one probe interval stale) — not a fresh on-demand round-trip. Unlike
    /// [`ping`](Device::ping) (an ICMP echo over the netstack), this reports the *underlay* path the
    /// data plane actually uses, distinguishing a direct connection from a DERP-relayed one.
    pub async fn direct_path(&self, dst: IpAddr) -> Result<Option<(SocketAddr, Duration)>, Error> {
        self.runtime.direct_path(dst).await.map_err(Into::into)
    }

    /// Send a disco ping to the peer at tailnet IP `dst` **now** and await the pong — a fresh,
    /// on-demand round-trip measurement (Go's `tailscale ping`, `PingType::Disco`). Returns the
    /// endpoint that answered and the measured RTT, or `None` if no pong arrives within `timeout`
    /// (or the peer is unknown / has no candidate direct path).
    ///
    /// Unlike [`direct_path`](Device::direct_path) — which reports the *last periodic probe's* RTT
    /// from cache — this actively sends a ping and waits for the reply, so the latency is current. A
    /// `None` here means "no direct path confirmed within the timeout" (the peer may still be
    /// reachable via DERP). Unlike [`ping`](Device::ping) (an ICMP echo over the netstack), this
    /// measures the disco/underlay path the data plane uses for direct connections.
    pub async fn ping_disco(
        &self,
        dst: IpAddr,
        timeout: Duration,
    ) -> Result<Option<(SocketAddr, Duration)>, Error> {
        self.query_handle().ping_disco(dst, timeout).await
    }

    /// Probe the currently active Disco leg (`Direct` UDP or 2-hop Geneve `PeerRelay`, or
    /// direct-only when `direct_only` is `true`) for `dst` in real time.
    pub async fn ping_active_disco(
        &self,
        dst: IpAddr,
        timeout: Duration,
        direct_only: bool,
    ) -> Result<Option<(ActiveDiscoPingResult, Duration)>, Error> {
        self.query_handle()
            .ping_active_disco(dst, timeout, direct_only)
            .await
    }

    /// Host a Tailscale **VIP service** (`svc:<label>`) by binding an overlay listener on the
    /// service's control-assigned virtual IP (like `tsnet`'s `ListenService`).
    ///
    /// **Fail-closed.** Mirrors Go `tsnet.Server.ListenService`'s preconditions, enforced from this
    /// node's own netmap state ([`ts_control::resolve_service_listen`]): the `name` must be a valid
    /// `svc:<dns-label>`, this node must be **tagged** (Go `ErrUntaggedServiceHost`), and control
    /// must have assigned the service a VIP address on this node (delivered via the `service-host`
    /// node-capability — see [`ts_control::Node::service_addresses`]). Any unmet precondition
    /// returns a typed [`ts_control::ServiceError`] before binding anything.
    ///
    /// When all hold, this binds a [`tcp_listen`][Device::tcp_listen] on the service VIP and the
    /// configured `mode` port over the **overlay netstack** (never a host socket) and returns the
    /// listener. The netstack already accepts packets for control-assigned VIPs (they are injected
    /// alongside the node's own tailnet address), so the listener is reachable by tailnet peers.
    ///
    /// The `Tun`/L3 service mode is unsupported (a TODO in upstream tsnet); only TCP/HTTP modes
    /// (which bind the same VIP:port at the listen layer) are offered. Returns an error in TUN
    /// transport mode (there is no application netstack to bind on).
    pub async fn listen_service(
        &self,
        name: &str,
        mode: ts_control::ServiceMode,
    ) -> Result<netstack::TcpListener, ts_control::ServiceError> {
        let me = self
            .self_node()
            .await
            .map_err(|e| ts_control::ServiceError::Listen(e.to_string()))?;
        let listen_addr = ts_control::resolve_service_listen(&me, name, mode, self.enable_ipv6)?;
        self.tcp_listen(listen_addr)
            .await
            .map_err(|e| ts_control::ServiceError::Listen(e.to_string()))
    }

    /// Attempt to gracefully shut down this device's runtime.
    ///
    /// Reports whether the device was fully shut down before the timeout. It is still shut
    /// down if it timed out, just more violently and with potential resource leaks.
    ///
    /// If `timeout` is `None`, then shutdown will never time-out.
    pub async fn shutdown(self, timeout: Option<Duration>) -> bool {
        self.runtime.graceful_shutdown(timeout).await
    }
}

/// Command-channel-driven userspace network stack.
///
/// This is an opinionated wrapper around [smoltcp](https://docs.rs/smoltcp) that provides an
/// easier-to-integrate, more-portable API.
pub mod netstack {
    #[doc(inline)]
    pub use ts_netstack_smoltcp::netcore::Error;
    #[doc(inline)]
    pub use ts_netstack_smoltcp::netcore::InternalErrorKind;
    #[doc(inline)]
    pub use ts_netstack_smoltcp::netsock::{TcpListener, TcpStream, UdpSocket};
}

/// Geneve (RFC 8926) framing for Tailscale **peer-relay** traffic. A peer that advertises
/// [`NodeInfo::is_peer_relay`] runs a UDP relay server; relayed disco + WireGuard frames are
/// Geneve-encapsulated with a VNI. This module exposes the header codec.
///
/// The relay *client* path is implemented: a peer's `CallMeMaybeVia` starts a bind handshake with
/// the relay server it names, and once that completes the relay endpoint carries WireGuard data
/// instead of the peer falling back to DERP (`ts_magicsock`'s relay module). This node does not
/// *serve* as a relay, and does not request endpoint allocations of its own — a relay-capable peer
/// allocates on our behalf and tells us with a `CallMeMaybeVia`.
pub mod geneve {
    #[doc(inline)]
    pub use ts_packet::geneve::{
        GENEVE_FIXED_HEADER_LEN, GENEVE_PROTOCOL_DISCO, GENEVE_PROTOCOL_WIREGUARD, GeneveError,
        GeneveHeader,
    };
}

/// Tailscale cryptographic key types.
pub mod keys {
    #[doc(inline)]
    pub use ts_keys::{
        DiscoKeyPair, DiscoPrivateKey, DiscoPublicKey, MachineKeyPair, MachinePrivateKey,
        MachinePublicKey, NodeKeyPair, NodePrivateKey, NodePublicKey, NodeState, PersistState,
    };
}

#[cfg(test)]
mod tests {
    use secrecy::ExposeSecret as _;

    use super::*;

    // `Device::new`/`new_with_secret` cannot be unit-tested end-to-end without a live control
    // server (registration). The only behavioral difference `new_with_secret` introduces over `new`
    // is exposing the `SecretString` to a plain `String` on the last inch; everything after is the
    // shared `new` path. So we assert that equivalence at the auth-key-resolution level: the secret
    // path must resolve to the exact same key the plain path feeds into `resolve_auth_key`.
    const SAMPLE_KEY: &str = "keel-fixture-authkey-notarealkey";

    // The mapping `new_with_secret` applies (`Option<SecretString>` -> `Option<String>`) must be a
    // byte-for-byte round-trip, so the spawn arg is identical to a direct `new(config, Some(..))`.
    #[test]
    fn secret_exposes_to_identical_string() {
        let plain = Some(SAMPLE_KEY.to_string());
        let from_secret =
            Some(SecretString::from(SAMPLE_KEY)).map(|s| s.expose_secret().to_string());
        assert_eq!(from_secret, plain);

        // `None` must pass through unchanged (so it falls back to `config.auth_key` exactly as `new`).
        let none_secret: Option<SecretString> = None;
        assert_eq!(
            none_secret.map(|s| s.expose_secret().to_string()),
            None::<String>
        );
    }

    // End-to-end equivalence at the resolve layer: feeding the exposed secret through
    // `resolve_auth_key` yields the same `Option<String>` as feeding the plain string — i.e. both
    // constructors reach the same spawn argument, without registering against a control server.
    #[tokio::test]
    async fn new_with_secret_resolves_same_as_new() {
        let config = Config::default();

        let via_plain = resolve_auth_key(
            &config,
            Some(zeroize::Zeroizing::new(SAMPLE_KEY.to_string())),
        )
        .await
        .expect("plain auth key resolves");

        let exposed = Some(SecretString::from(SAMPLE_KEY))
            .map(|s| zeroize::Zeroizing::new(s.expose_secret().to_string()));
        let via_secret = resolve_auth_key(&config, exposed)
            .await
            .expect("secret-derived auth key resolves");

        assert_eq!(via_plain, via_secret);
        assert_eq!(
            via_secret,
            Some(zeroize::Zeroizing::new(SAMPLE_KEY.to_string()))
        );
    }

    #[test]
    fn verify_peer_key_admission_gate_rejects_expired_and_past_expiry() {
        let now = 1_700_000_000i64;
        let node = NodeInfo {
            id: 1,
            stable_id: StableNodeId("n-1".to_string()),
            hostname: "n-1".to_string(),
            user_id: 0,
            tailnet: Some("ts.net".to_string()),
            tags: Vec::new(),
            addresses: vec!["100.64.0.1/32".parse().unwrap()],
            tailnet_address: ts_control::TailnetAddress {
                ipv4: "100.64.0.1/32".parse().unwrap(),
                ipv6: "fd7a:115c:a1e0::1/128".parse().unwrap(),
            },
            node_key: ts_keys::NodePublicKey::from([1u8; 32]),
            node_key_expiry: None,
            expired: false,
            online: Some(true),
            last_seen: None,
            machine_key: None,
            disco_key: None,
            accepted_routes: Vec::new(),
            underlay_addresses: Vec::new(),
            derp_region: None,
            cap: Default::default(),
            cap_map: Default::default(),
            peerapi_port: None,
            peerapi_dns_proxy: false,
            is_wireguard_only: false,
            exit_node_dns_resolvers: Vec::new(),
            peer_relay: false,
            ssh_host_keys: Vec::new(),
            service_vips: Default::default(),
            unsigned_peer_api_only: false,
            unsigned_wire_caps: vec![],
        };
        assert!(is_node_key_admitted(
            node.expired,
            node.key_expired_at_unix(now)
        ));

        let mut flagged_expired = node;
        flagged_expired.expired = true;
        assert!(!is_node_key_admitted(
            flagged_expired.expired,
            flagged_expired.key_expired_at_unix(now)
        ));
        assert!(!is_node_key_admitted(false, true));
    }
}
