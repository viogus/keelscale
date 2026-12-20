#![doc = include_str!("../README.md")]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

extern crate ts_netstack_smoltcp as netstack;

use core::time::Duration;
use std::sync::Arc;

use netstack::netcore::Channel;
use tokio::sync::watch;

use crate::{
    actor::{Actor, ActorRef, Spawn, WeakActorRef, mailbox, mailbox::Signal},
    control_runner::ControlRunner,
    dataplane::DataplaneActor,
    direct::DirectManager,
    forwarder_actor::ForwarderActor,
    multiderp::Multiderp,
    netstack_actor::NetstackActor,
};

/// Pure-Tokio internal actor and typed message-bus runtime.
pub mod actor;
/// Quality and cost-aware automatic exit-node selection (`--exit-node=auto`).
pub mod auto_exit;

/// Pcap stream framer for debug packet capture (`CapturePcap`).
pub mod capture;
/// Control runner.
pub mod control_runner;
mod dataplane;
mod derp_latency;
/// Device connection-state tracking ([`DeviceState`]) and typed registration outcome
/// ([`RegistrationError`]).
pub mod device_state;
mod direct;
/// DNS over TCP for the MagicDNS service IP: the transport a stub resolver retries on when a UDP
/// answer comes back truncated. Only the TUN application data path serves it today, so it is
/// compiled with `tun`.
#[cfg(feature = "tun")]
mod dns_over_tcp;
/// Minimal RFC 1035 DNS wire-format codec for MagicDNS and peerAPI DoH.
#[forbid(unsafe_code)]
mod dns_wire;
mod env;
mod error;
/// Exit-node suggestion algorithm (the classic DERP-region-latency path, Go
/// `suggestExitNodeUsingDERP`) and its result/error types.
pub mod exit_node_suggest;
/// Fallback TCP handler registry (`tsnet.Server.RegisterFallbackTCPHandler` parity).
pub mod fallback_tcp;
mod forwarder_actor;
/// Unified IPN notification bus ([`Notify`] / [`watch_ipn_bus`](Runtime::watch_ipn_bus)), mirroring
/// Go `ipn` `LocalBackend.WatchNotifications` / the `WatchIPNBus` LocalAPI.
pub mod ipn_bus;
mod magic_dns;
pub use direct::{PeerPathReport, RelayCandidateRankReport};
pub use magic_dns::DnsQueryResult;
pub use ts_magicsock::SelectedUdpLeg;
mod multiderp;
/// OS network-link-change supervisor (opt-in `network-monitor` feature): re-binds + re-probes
/// connectivity on a link change. Compiled out entirely when the feature is off.
#[cfg(feature = "network-monitor")]
mod netmon;
mod netstack_actor;
mod packetfilter;
pub mod peer_tracker;
mod peerapi;
mod peerapi_doh;
#[cfg(feature = "portmapper")]
mod portmap;
mod route_updater;
mod security;
mod src_filter;
/// Netmap status snapshot, WhoIs, and watcher types.
pub mod status;
#[cfg(feature = "tun")]
mod tun_actor;

pub use device_state::{DeviceState, RegistrationError};
pub(crate) use env::Env;
pub use error::{Error, ErrorKind};
pub use exit_node_suggest::{ExitNodeSuggestion, SuggestExitNodeError};
pub use ipn_bus::{IpnBusWatcher, Notify, NotifyWatchOpt};
pub use status::{NetcheckReport, RegionLatency, Status, StatusNode, WhoIs};
pub use ts_control::{PortMapFacets, StunFacts};
pub use ts_dataplane::{AclDropRecord, CaptureHook, CapturePath};
pub use ts_magicsock::{ActiveUdpLeg, PathPolicy};

use crate::peer_tracker::PeerTracker;

/// The runtime for a tailscale device.
pub struct Runtime {
    /// Reference to the control actor.
    pub control: ActorRef<ControlRunner>,
    dataplane: ActorRef<DataplaneActor>,
    route_updater: ActorRef<route_updater::RouteUpdater>,
    /// Reference to the direct (disco/UDP underlay) manager, retained so [`Runtime::rebind`] can
    /// ask it to re-bind the underlay socket on a network/link change.
    direct: ActorRef<DirectManager>,
    /// Reference to the application netstack actor. `None` in TUN transport mode, where there is
    /// no userspace application netstack (the application data path is a real kernel TUN device).
    netstack: Option<WeakActorRef<NetstackActor>>,
    /// Reference to the peer tracker for peer lookups.
    pub peer_tracker: WeakActorRef<PeerTracker>,
    /// Fallback TCP handler registry, bound to the application netstack. `None` in TUN transport
    /// mode (no application netstack exists to attach it to).
    fallback_tcp: Option<fallback_tcp::FallbackTcpManager>,
    /// Reference to the MagicDNS responder, retained so [`Runtime::query_dns`] can run a query
    /// through the live `100.100.100.100` forward path. `None` in TUN transport mode (no
    /// `MagicDnsActor` is spawned there — TUN-mode MagicDNS is an in-packet intercept, not an actor).
    magic_dns: Option<ActorRef<magic_dns::MagicDnsActor>>,
    /// Reference to the forwarder actor, retained so [`Runtime::set_advertise_routes`] and
    /// [`Runtime::set_advertise_exit_node`] can push updated accept/dial route tables onto the
    /// forwarder (lazily starting its netstack when needed) and so TUN-mode consumers can obtain
    /// its overlay channel on demand via `LazyForwarderChannel`.
    forwarder: ActorRef<ForwarderActor>,
    /// Reference to the multiderp manager, retained so [`Runtime::status`] can resolve each
    /// relayed peer's DERP region id to its region **code** (`ipnstate.PeerStatus.Relay`). Without
    /// this the strong ref would drop after startup (it is cloned into the direct manager + route
    /// updater) and the region-code map would be unreachable.
    multiderp: ActorRef<Multiderp>,
    /// Reference to the DERP latency measurer, retained for on-demand `netcheck_now()`.
    derp_latency: ActorRef<derp_latency::DerpLatencyMeasurer>,
    /// Lock-free counter of inbound packets dropped by the ACL packet filter.
    acl_drops: Arc<std::sync::atomic::AtomicU64>,
    /// Bounded ring buffer of recent inbound ACL drops.
    acl_drop_log: Arc<ts_dataplane::AclDropLog>,
    env: Env,
    shutdown: watch::Sender<bool>,
    _security: security::SecurityGuard,
    /// Sender side of the exit-node selector `watch` cell. Held privately here (not on the cloned
    /// `Env`, which keeps only the read side) so that only `Runtime::set_exit_node` can mutate the
    /// selection; the route updater and source filter re-read it via [`Env::exit_node`].
    exit_node_tx: watch::Sender<Option<ts_control::ExitNodeSelector>>,
    /// Sender side of the exit-node LAN-access preference cell.
    exit_node_allow_lan_access_tx: watch::Sender<bool>,
    /// Sender side of the locally configured `--advertise-routes` watch cell.
    forward_routes_tx: watch::Sender<Arc<Vec<ipnet::IpNet>>>,
    /// Sender side of the accept-routes preference `watch` cell. Held privately here (same rationale
    /// as [`exit_node_tx`](Self::exit_node_tx)) so that only [`Runtime::set_accept_routes`] can
    /// toggle it; the route updater and source filter re-read it via [`Env::accept_routes`].
    accept_routes_tx: watch::Sender<bool>,
    /// Sender side of the accept-dns preference `watch` cell. Held privately here (same rationale as
    /// [`accept_routes_tx`](Self::accept_routes_tx)) so that only [`Runtime::set_accept_dns`] can
    /// toggle it; the MagicDNS responder re-reads it via [`Env::accept_dns`] when it rebuilds its
    /// view (the republish that `set_accept_dns` triggers).
    accept_dns_tx: watch::Sender<bool>,
    /// Sender side of the host IPv4 fallback resolvers `watch` cell for TUN-mode MagicDNS.
    host_fallback_resolvers_tx: watch::Sender<Arc<Vec<ts_control::DnsResolver>>>,
    /// Receiver mirroring the *active* (resolved + fail-closed) exit node's stable id, fed by the
    /// route updater. Read by [`Runtime::status`] / [`Runtime::active_exit_node`] to report which
    /// exit node traffic is actually egressing through (vs. the merely-configured selector).
    active_exit_rx: watch::Receiver<Option<ts_control::StableNodeId>>,
    /// Receiver for the device connection-state cell, fed by the control runner. Read by
    /// [`Runtime::watch_state`] and [`Runtime::wait_until_running`].
    state_rx: watch::Receiver<DeviceState>,
    /// Receiver for the retained peer-capability grants, fed by the packet-filter updater. Read by
    /// [`Runtime::whois`] to resolve the flow-scoped cap map (Go `apitype.WhoIsResponse.CapMap`).
    cap_grants_rx: watch::Receiver<packetfilter::CapGrants>,
    /// Receiver for the invalid-packet-filter health flag, fed by the packet-filter updater. Read by
    /// [`Runtime::status`] to fill [`Status::health`].
    invalid_filter_rx: packetfilter::InvalidPacketFilterRx,
    /// Fatal or active TUN bring-up / route programming error, fed by [`tun_actor::TunActor`].
    tun_error_rx: watch::Receiver<Option<String>>,
    /// Non-fatal deferred host split-DNS warning, surfaced in [`Status::health`] only.
    tun_dns_warning_rx: watch::Receiver<Option<String>>,
    /// Live TUN host-DNS ownership state (`None` until first `TunActor` apply; `Some(true)` when
    /// owned by an OS split-DNS backend or disabled; `Some(false)` when deferred to `/etc/resolv.conf`).
    tun_dns_handled_rx: watch::Receiver<Option<bool>>,
    #[cfg(feature = "tun")]
    tun_preserve_standby: tun_actor::StandbyExitPreserveCell,
    /// Live persisted key state (`node_key` + `old_node_key` + `old_node_private_key`), updated
    /// whenever `AsyncControlClient` rotates, confirms, or rolls back the node key.
    persist_keys_rx: watch::Receiver<ts_keys::PersistState>,
    /// Durable-flush synchronization handle paired with `persist_keys_rx`.
    persist_sync: ts_control::PersistSync,
    /// Live advertised-route preference (explicit subnet routes + the exit-node flag), seeded from
    /// the startup config. [`Runtime::set_advertise_routes`] and [`set_advertise_exit_node`] each
    /// mutate their part under this lock then re-send the composed set, so the two compose.
    advertise: std::sync::Mutex<AdvertiseState>,
    /// Serializes the whole compose-and-dispatch sequence of [`Runtime::set_advertise_routes`] /
    /// [`Runtime::set_advertise_exit_node`] so concurrent calls cannot interleave their actor
    /// updates out of order (forwarder, dataplane, route updater, control, TUN).
    advertise_apply: tokio::sync::Mutex<()>,
    /// The most recent exit-node suggestion's stable id (Go `LocalBackend.lastSuggestedExitNode`),
    /// remembered across calls so [`Runtime::suggest_exit_node`] can apply *stickiness* — if the
    /// previously-suggested node is still an eligible candidate in the winning region it is kept, to
    /// avoid the suggestion flapping between equally-good ties on each call. `None` until the first
    /// suggestion. Held behind a `Mutex` (same rationale as [`advertise`](Self::advertise): a
    /// cheap, infrequently-touched bit of mutable runtime state, not worth an actor round-trip).
    prev_suggestion: std::sync::Mutex<Option<ts_control::StableNodeId>>,
    /// Weak reference to the TUN actor when `TransportMode::Tun` is active, used by runtime route
    /// preference setters (`set_exit_node`, `set_exit_node_allow_lan_access`, `set_accept_routes`)
    /// to confirm host route programming synchronously before returning `Ok(())`.
    #[cfg(feature = "tun")]
    tun: Option<WeakActorRef<tun_actor::TunActor>>,
    /// The opt-in OS network-link-change supervisor (`network-monitor` feature + the
    /// `Config::network_monitor` flag). Retained so the actor — and thus the
    /// `LinkMonitorHandle` it holds, which aborts the monitor's watcher task on drop — lives for the
    /// device's life and is torn down when the runtime drops. `None` when the flag is off. Only
    /// present when built with the `network-monitor` feature.
    #[cfg(feature = "network-monitor")]
    #[allow(dead_code)]
    netmon_supervisor: Option<ActorRef<netmon::NetmonSupervisor>>,
    /// The NAT port mapper's client, when it runs, behind its release guard:
    /// [`graceful_shutdown`](Self::graceful_shutdown) closes it (bounded, deletes acknowledged),
    /// and dropping the guard, which every drop of the runtime does, sends one unacknowledged
    /// delete per rule with no runtime needed (a no-op after the close).
    #[cfg(feature = "portmapper")]
    portmap: portmap::PortmapRelease,
}

/// The port mapper's state, for status lines (Go's netcheck `portmap=` plus the mapping).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortMapStatus {
    /// The NetInfo facets as sent to control.
    pub facets: ts_control::PortMapFacets,
    /// The current mapping's external address, if one is held (advertised or not).
    pub external: Option<core::net::SocketAddrV4>,
    /// The protocol holding it (`"pmp"` or `"pcp"`).
    pub proto: Option<&'static str>,
    /// Whether the mapping is offered to peers.
    pub advertised: bool,
}

impl PortMapStatus {
    /// Go's `portmap=` summary, e.g. `active-_MC`.
    pub fn summary(&self) -> String {
        self.facets.summary()
    }
}

/// How long [`Runtime::graceful_shutdown`] gives the port mapper to release its router rules, at
/// most (always within the caller's timeout).
#[cfg(feature = "portmapper")]
const PORTMAP_RELEASE_BUDGET: Duration = Duration::from_secs(1);

/// The port mapper's share of a shutdown with `timeout`: at most [`PORTMAP_RELEASE_BUDGET`], never
/// more than `timeout`.
#[cfg(feature = "portmapper")]
fn portmap_budget(timeout: Option<Duration>) -> Duration {
    timeout.map_or(PORTMAP_RELEASE_BUDGET, |t| t.min(PORTMAP_RELEASE_BUDGET))
}

/// The first step of [`Runtime::graceful_shutdown`]: close the port mapper within its budget.
#[cfg(feature = "portmapper")]
async fn close_portmap(pm: Option<&Arc<dyn ts_portmapper::PortMapper>>, timeout: Option<Duration>) {
    if let Some(pm) = pm {
        pm.close(portmap_budget(timeout)).await;
    }
}

impl Runtime {
    /// Spawn a new runtime with the given parameters for connecting to a tailnet.
    pub async fn spawn(
        config: ts_control::Config,
        auth_key: Option<String>,
        keys: ts_keys::NodeState,
    ) -> Result<Self, Error> {
        Self::spawn_with_persist_sync(config, auth_key.map(zeroize::Zeroizing::new), keys, None)
            .await
    }

    /// [`spawn`](Self::spawn) with zeroizing `auth_key` and an optional pre-subscribed
    /// [`ts_control::PersistSync`] so any startup node-key rotation inside `ControlRunner::on_start`
    /// is durably `fsync`ed before `/machine/register` is sent over the network.
    pub async fn spawn_with_persist_sync(
        #[allow(unused_mut)] mut config: ts_control::Config,
        auth_key: Option<zeroize::Zeroizing<String>>,
        keys: ts_keys::NodeState,
        persist_sync: Option<ts_control::PersistSync>,
    ) -> Result<Self, Error> {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        // The exit-node selector, accept-routes, and accept-dns preferences are live `watch` cells so
        // `Device::set_exit_node` / `set_accept_routes` / `set_accept_dns` can change them at runtime.
        // `new_with_runtime_txs` returns each `Sender` (mutation capability) grouped in `pref_cells`
        // so they are retained privately on the `Runtime`, while only the `Receiver`s (the readers'
        // contract) live on the cloned `Env`. Initial values come from `ForwarderConfig`.
        // Environment knobs are read once, here (Go caches its `envknob`s too).
        let mut forwarding = env::ForwarderConfig::from_control_config(&config);
        forwarding.apply_env_knobs(|k| std::env::var(k).ok());
        let initial_persist = ts_keys::PersistState::from(&keys);
        let (persist_keys_tx, persist_keys_rx) = watch::channel(initial_persist.clone());
        let persist_sync =
            persist_sync.unwrap_or_else(|| ts_control::PersistSync::new(initial_persist));
        let initial_control_keys = keys.clone();
        // Seed `Env.keys` and `active_node_key` on the last confirmed key (`K_old` when a backup
        // `old_node_private_key` is present) so cold-start cached netmaps use `K_old` until
        // `ControlRunner` confirms `K_new`, and rejected `K_new` keys never linger in `Env.keys`.
        let mut env_keys = keys;
        if !env_keys.rollback_node_key() {
            env_keys.clear_old_node_key();
        }
        let (env, pref_cells) = Env::new_with_runtime_txs(env_keys, shutdown_rx, forwarding);
        pref_cells
            .exit_node_allow_lan_access
            .send_replace(config.exit_node_allow_lan_access);
        pref_cells.host_fallback_resolvers.send_replace(Arc::new(
            sanitize_host_fallback_resolvers(&config.host_fallback_resolvers),
        ));

        let mut security = security::SecurityGuard::new(shutdown_tx.clone());
        security.watch(&env.bus);
        security.ready(&env.bus).await?;

        // Both userspace netstacks (application + forwarder) share one netstack config. Honor the
        // per-deployment TCP buffer knob, and set the netstack MTU to the overlay/tunnel MTU so the
        // advertised MSS fits the tunnel — leaving it at the netstack's generic 1500 default would
        // emit over-1280 segments into the WireGuard path. The MTU comes from a `Tun` transport's
        // `TunConfig` when one is configured (so the netstack and the TUN agree), else the 1280
        // overlay default (the `Netstack` userspace mode — the common case — has no per-OS MTU knob,
        // but the tailnet overlay MTU is still 1280).
        let configured_mtu = match &config.transport_mode {
            ts_control::TransportMode::Tun(tun_cfg) => tun_cfg.mtu,
            ts_control::TransportMode::Netstack => None,
        };
        let netstack_config = netstack_config_from(config.tcp_buffer_size, configured_mtu);

        let dataplane = DataplaneActor::spawn(env.clone());
        security.watch(&dataplane);
        security.ready(&dataplane).await?;
        let acl_drops = dataplane.ask(dataplane::AclDropsHandle).await?;
        let acl_drop_log = dataplane.ask(dataplane::AclDropLogHandle).await?;
        security.packet_pump(dataplane.ask(dataplane::PacketPumpAbortHandle).await?);

        let (netstack_id, netstack_up, netstack_down) =
            dataplane.ask(dataplane::NewOverlayTransport).await?;

        // A second overlay transport feeds the dedicated any-IP forwarder netstack. Inbound packets
        // for advertised subnet routes / the exit-node default route are routed here (see
        // `route_updater`), keeping forwarded flows off the application netstack.
        let (forwarder_id, forwarder_up, forwarder_down) =
            dataplane.ask(dataplane::NewOverlayTransport).await?;

        // The selected DERP home region (Go `report.PreferredDERP`): the control runner is the sole
        // writer (it applies the netcheck `bestRecent` + hysteresis smoothing), and `Multiderp`
        // reads it to drive the local home relay — so the relay follows the SAME smoothed home the
        // runner advertises to control, instead of picking it from the raw per-cycle latency minimum
        // (which flapped on jitter and could disagree with the advertised home). Created here so it
        // outlives both actors; `None` until the first home is chosen.
        let (home_region_tx, home_region_rx) = watch::channel::<Option<ts_derp::RegionId>>(None);

        let multiderp = Multiderp::spawn((env.clone(), dataplane.clone(), home_region_rx.clone()));
        security.watch(&multiderp);
        security.ready(&multiderp).await?;

        // Spawn the direct (disco) underlay manager before the route updater. Its `on_start`
        // binds the UDP socket and registers its transport synchronously, so by the time the
        // route updater asks it for the direct transport id it is guaranteed to be available.
        let direct = DirectManager::spawn((env.clone(), dataplane.clone(), multiderp.clone()));
        security.watch(&direct);
        security.ready(&direct).await?;
        let initial_path_policy = config
            .path_policy
            .as_deref()
            .map(|s| s.parse::<PathPolicy>())
            .transpose()
            .map_err(|_| Error {
                kind: ErrorKind::ReplyErr,
                message_ty: Some("PathPolicy"),
                target_actor: None,
            })?
            .unwrap_or_default();
        direct
            .ask(direct::ConfigurePathPolicy {
                policy: initial_path_policy,
                relay_cost_permille: config.relay_cost_permille,
                allow_private_relay_addrs: config.allow_private_relay_addrs,
            })
            .await?;
        if config.relay_server_port.is_some_and(|p| p != 0)
            && let Err(e) = direct
                .ask(direct::ConfigureRelayServer {
                    port: config.relay_server_port,
                    static_endpoints: config.relay_server_static_endpoints.clone(),
                })
                .await?
                .0
        {
            tracing::error!(
                error = %e,
                port = ?config.relay_server_port,
                "failed to bind built-in UDP peer relay server"
            );
            return Err(Error {
                kind: ErrorKind::ReplyErr,
                message_ty: Some("ConfigureRelayServer"),
                target_actor: None,
            });
        }
        #[cfg(feature = "portmapper")]
        let portmap = portmap::PortmapRelease::new(direct.ask(direct::PortmapClient).await?);

        let is_tun_mode = matches!(config.transport_mode, ts_control::TransportMode::Tun(_));

        // Spawn the forwarder before the route updater. When forwarding routes or explicit port
        // listeners are already active, `on_start` builds the forwarder netstack, enables any-IP
        // acceptance, and starts accept loops synchronously before `security.ready` resolves.
        // When no forwarding is active (ordinary VPS nodes or non-SNAT TUN subnet routers), it
        // stays dormant with zero `smoltcp` allocations until `UpdateRoutes` activates forwarding
        // or a TUN-mode consumer requests the overlay channel via `LazyForwarderChannel`.
        let forwarder = ForwarderActor::spawn((
            env.clone(),
            netstack_config.clone(),
            forwarder_up,
            forwarder_down,
            is_tun_mode,
        ));
        security.watch(&forwarder);
        security.ready(&forwarder).await?;
        #[cfg(feature = "tun")]
        let forwarder_channel = forwarder_actor::LazyForwarderChannel::new(forwarder.clone());

        // The route updater is the single authoritative resolver of the active (resolved,
        // fail-closed) exit node; it publishes the resolved stable id into this watch cell so
        // `Runtime::status` can report which exit is actually engaged (not just configured).
        let (active_exit_tx, active_exit_rx) = watch::channel(None);
        let route_updater = route_updater::RouteUpdater::spawn((
            multiderp.clone(),
            direct.clone(),
            env.clone(),
            netstack_id,
            forwarder_id,
            active_exit_tx,
            pref_cells.auto_exit,
            home_region_rx,
            is_tun_mode,
        ));
        security.watch(&route_updater);
        security.ready(&route_updater).await?;
        // The packet-filter updater also surfaces the retained cap-grants (for flow-scoped WhoIs
        // and `tailscale.com/cap/relay` Peer Relay authorization) through the shared `Env`
        // `watch` cell (`pref_cells.cap_grants` -> `env.cap_grants_rx`).
        let cap_grants_rx = env.cap_grants_rx.clone();
        // The live compiled filter for the peerAPI DoH source gate. Created here — before either
        // actor spawns — so the updater (sole writer) and the MagicDNS responder (reader, which
        // hands the receiver to its peerAPI server task) share one cell no matter which `on_start`
        // runs first. The gate is fail-closed, so a filter that never reaches it means refusing
        // peers control's ACL admits. The bus has no replay for late readers (see
        // `packetfilter::LiveFilterRx`).
        let (live_filter_tx, live_filter_rx) = watch::channel(None);
        let (invalid_filter_tx, invalid_filter_rx) = watch::channel(false);
        let packetfilter = packetfilter::PacketfilterUpdater::spawn((
            env.clone(),
            pref_cells.cap_grants,
            live_filter_tx,
            invalid_filter_tx,
        ));
        security.watch(&packetfilter);
        security.ready(&packetfilter).await?;
        let source_filter = src_filter::SourceFilterUpdater::spawn(env.clone());
        security.watch(&source_filter);
        security.ready(&source_filter).await?;
        let peer_tracker = PeerTracker::spawn(env.clone());
        security.watch(&peer_tracker);
        security.ready(&peer_tracker).await?;

        // Select the application data path from the transport mode. The forwarder/egress path
        // above is UNCHANGED in both modes — TUN mode only swaps the application data path, never
        // the forwarder. `config` is moved into `ControlRunner::spawn` below, so branch on a
        // borrow and clone the small `TunConfig` where needed before the move.
        //
        // - Netstack (the default, and the only reachable arm when the `tun` feature is off):
        //   spawn the application netstack + MagicDNS responder + fallback-TCP registry, all on
        //   the `netstack_up`/`netstack_down` overlay seam.
        // - Tun: spawn `TunActor` on that same overlay seam instead; no application netstack and
        //   no MagicDNS responder exist, and `netstack`/`fallback_tcp` are `None`.
        // - Tun requested but built without the `tun` feature: hard-error (a config/build
        //   mismatch knowable at spawn time). NEVER silently fall back to netstack.
        #[cfg_attr(not(feature = "tun"), allow(unused_variables))]
        let (tun_error_tx, tun_error_rx) = watch::channel::<Option<String>>(None);
        #[cfg(feature = "tun")]
        let tun_preserve_standby: tun_actor::StandbyExitPreserveCell =
            Arc::new(std::sync::Mutex::new(None));
        #[cfg_attr(not(feature = "tun"), allow(unused_variables))]
        let (tun_dns_warning_tx, tun_dns_warning_rx) = watch::channel::<Option<String>>(None);
        #[cfg_attr(not(feature = "tun"), allow(unused_variables))]
        let (tun_dns_handled_tx, tun_dns_handled_rx) =
            watch::channel::<Option<bool>>((!is_tun_mode).then_some(false));
        #[cfg(feature = "network-monitor")]
        let netmon_ignore_if = if env.network_monitor {
            match &config.transport_mode {
                ts_control::TransportMode::Tun(tun_cfg) => {
                    Some(tun_cfg.name.clone().unwrap_or_else(|| "keel0".to_owned()))
                }
                ts_control::TransportMode::Netstack => None,
            }
        } else {
            None
        };
        #[cfg(feature = "tun")]
        let mut tun_actor_ref: Option<WeakActorRef<tun_actor::TunActor>> = None;
        let (netstack, fallback_tcp, magic_dns) = match &config.transport_mode {
            ts_control::TransportMode::Netstack => {
                let netstack = NetstackActor::spawn((
                    env.clone(),
                    netstack_config,
                    netstack_up,
                    netstack_down,
                ));

                security.watch(&netstack);
                security.ready(&netstack).await?;
                // Fetch the netstack channel while we still hold the strong ActorRef, then spawn
                // the MagicDNS responder on it. Its ActorRef is retained on `Runtime` so
                // `query_dns` can drive the live forward path; the serve loop itself is owned by the
                // actor's internal JoinSet.
                let (channel,) = netstack.ask(netstack_actor::GetChannel).await?;
                // The fallback-TCP registry attaches to the application netstack — the same one
                // that carries the embedder's explicit `Device::tcp_listen` sockets — so a
                // fallback handler sees exactly the inbound flows no explicit listener matched.
                let fallback_tcp = fallback_tcp::FallbackTcpManager::new(channel.clone());
                let magic_dns =
                    magic_dns::MagicDnsActor::spawn((env.clone(), channel, live_filter_rx));
                security.watch(&magic_dns);
                security.ready(&magic_dns).await?;

                (
                    Some(netstack.downgrade()),
                    Some(fallback_tcp),
                    Some(magic_dns),
                )
            }

            #[cfg(feature = "tun")]
            ts_control::TransportMode::Tun(tun_cfg) => {
                // Reuse the same `netstack_up`/`netstack_down` overlay-transport pair that would
                // have fed the netstack — it is just the application-side overlay seam (the name
                // is historical). No NetstackActor / MagicDnsActor is spawned.
                let tun = tun_actor::TunActor::spawn((
                    env.clone(),
                    tun_cfg.clone(),
                    netstack_up,
                    netstack_down,
                    // Reuse the forwarder netstack's overlay `Channel` for recursive / exit-node-DoH
                    // MagicDNS forwarding in the TUN datapath (TUN mode has no application netstack
                    // Channel of its own). Egresses over the overlay — anti-leak preserved.
                    forwarder_channel.clone(),
                    tun_error_tx.clone(),
                    tun_dns_warning_tx.clone(),
                    tun_dns_handled_tx.clone(),
                    live_filter_rx,
                    tun_preserve_standby.clone(),
                ));
                security.watch(&tun);
                security.ready(&tun).await?;
                tun_actor_ref = Some(tun.downgrade());

                (None, None, None)
            }

            #[cfg(not(feature = "tun"))]
            ts_control::TransportMode::Tun(_) => {
                return Err(Error {
                    kind: ErrorKind::TunUnavailable,
                    target_actor: None,
                    message_ty: None,
                });
            }
        };

        // Device connection-state cell. Created here (not inside the actor) so the control runner's
        // `on_start` can publish `Failed`/`NeedsLogin` and still return `Err` without the sender
        // being tied to a `Self` that never gets constructed on a hard registration failure.
        let (state_tx, state_rx) = watch::channel(DeviceState::Connecting);

        // Seed the live advertised-route preference from the startup config before `config` moves
        // into the control runner, so the runtime setters compose against the configured baseline.
        let advertise = std::sync::Mutex::new(AdvertiseState {
            routes: config.advertise_routes.clone(),
            exit_node: config.advertise_exit_node,
        });

        // This telemetry subscriber also has a bounded mailbox and multiple subscriptions.
        // Starting it after control publishes could deadlock its second Register behind
        // delivery to its first subscription while on_start cannot drain its mailbox.
        let latency = derp_latency::DerpLatencyMeasurer::spawn((
            env.clone(),
            config.preferred_derp,
            home_region_tx.subscribe(),
        ));
        security.watch(&latency);
        security.ready(&latency).await?;

        let live_exit_rx = env.exit_node_rx.clone();
        let mut config = config;
        config.live_exit_node_configured =
            Some(std::sync::Arc::new(move || live_exit_rx.borrow().is_some()));

        // Every security subscriber is now registered. Control on_start may replay a cached
        // map immediately; spawning it earlier would lose state even with guaranteed delivery.
        let control = ControlRunner::spawn_with_mailbox(
            control_runner::Params {
                config,
                auth_key,
                initial_keys: Some(initial_control_keys),
                env: env.clone(),
                state_tx,
                home_region: home_region_tx,
                key_sinks: ts_control::KeyRotationSinks {
                    persist: persist_keys_tx,
                    active_node_key: pref_cells.active_node_key,
                    persist_sync: Some(persist_sync.clone()),
                    reauth_aborted: None,
                },
            },
            mailbox::unbounded(),
        );

        security.watch(&control);

        // Opt-in OS network-link monitor (`Config::network_monitor`, default off). When enabled it
        // spawns a `NetmonSupervisor` that, on a coalesced link change, asks the direct manager to
        // rebind + re-probe and republishes `MeasureNow` for a re-netcheck — the auto-recovery a
        // real `tailscaled` performs and the engine otherwise leaves to the embedder. When the flag
        // is off this is a complete no-op: zero extra threads/sockets, byte-for-byte today's
        // behavior. The manual `Device::rebind` path is unchanged either way.
        //
        // Feature gating is strict and never silent: with the `network-monitor` feature ON the
        // supervisor (and its `ts_netmon` dep) compile in and spawn when the flag is set; with the
        // feature OFF, setting the flag is a HARD error at spawn (mirrors the `TransportMode::Tun`
        // without-`tun`-feature error above), so a build that cannot honor the request fails loudly
        // rather than booting a node that silently won't auto-recover.
        #[cfg(feature = "network-monitor")]
        let netmon_supervisor = if env.network_monitor {
            let monitor = ts_netmon::default_os_monitor(netmon_ignore_if);
            Some(netmon::NetmonSupervisor::spawn(
                netmon::NetmonSupervisorArgs {
                    monitor,
                    direct: direct.clone(),
                    env: env.clone(),
                },
            ))
        } else {
            None
        };

        #[cfg(not(feature = "network-monitor"))]
        if env.network_monitor {
            // The flag is set but this build cannot honor it. Fail loudly (never a silent no-op).
            return Err(Error {
                kind: ErrorKind::NetworkMonitorUnavailable,
                target_actor: None,
                message_ty: None,
            });
        }

        Ok(Self {
            control,
            dataplane,
            route_updater,
            direct,
            peer_tracker: peer_tracker.downgrade(),
            fallback_tcp,
            magic_dns,
            forwarder,
            multiderp,
            netstack,
            #[cfg(feature = "tun")]
            tun: tun_actor_ref,
            derp_latency: latency,
            acl_drops,
            acl_drop_log,
            env,
            shutdown: shutdown_tx,
            _security: security,
            exit_node_tx: pref_cells.exit_node,
            exit_node_allow_lan_access_tx: pref_cells.exit_node_allow_lan_access,
            forward_routes_tx: pref_cells.forward_routes,
            accept_routes_tx: pref_cells.accept_routes,
            accept_dns_tx: pref_cells.accept_dns,
            host_fallback_resolvers_tx: pref_cells.host_fallback_resolvers,
            active_exit_rx,
            state_rx,
            cap_grants_rx,
            invalid_filter_rx,
            tun_error_rx,
            tun_dns_warning_rx,
            tun_dns_handled_rx,
            #[cfg(feature = "tun")]
            tun_preserve_standby,
            persist_keys_rx,
            persist_sync,
            advertise,
            advertise_apply: tokio::sync::Mutex::new(()),
            prev_suggestion: std::sync::Mutex::new(None),
            #[cfg(feature = "network-monitor")]
            netmon_supervisor,
            #[cfg(feature = "portmapper")]
            portmap,
        })
    }

    /// Current durable [`ts_keys::PersistState`] snapshot (`node_key` + `old_node_key`), reflecting
    /// any runtime `Reauth` node-key rotation or anchor clearance.
    pub fn persist_state(&self) -> ts_keys::PersistState {
        self.persist_keys_rx.borrow().clone()
    }

    /// Subscribe to runtime updates of [`ts_keys::PersistState`] so an embedder/daemon can
    /// atomically persist rotated node keys to disk.
    pub fn watch_persist_state(&self) -> watch::Receiver<ts_keys::PersistState> {
        self.persist_keys_rx.clone()
    }

    /// Subscribe to runtime updates of [`ts_keys::PersistState`] together with a
    /// [`ts_control::PersistAckGuard`] so `AsyncControlClient` waits for durable disk `fsync`
    /// before sending `/machine/register` on a node-key rotation.
    pub fn watch_persist_state_synced(
        &self,
    ) -> (
        ts_control::PersistSyncedReceiver,
        ts_control::PersistAckGuard,
    ) {
        self.persist_sync.subscribe_synced()
    }

    /// The port mapper's state, or `None` when it does not run (disabled, or a build without the
    /// `portmapper` feature).
    pub fn port_map_status(&self) -> Option<PortMapStatus> {
        #[cfg(feature = "portmapper")]
        {
            let pm = self.portmap.get()?;
            let state = pm.subscribe().borrow().clone();
            Some(PortMapStatus {
                facets: portmap::facets(&state),
                external: state.mapping.map(|m| m.external),
                proto: state.mapping.map(|m| match m.proto {
                    ts_portmapper::oneshot::Proto::Pmp => "pmp",
                    ts_portmapper::oneshot::Proto::Pcp => "pcp",
                }),
                advertised: state.advertised().is_some(),
            })
        }
        #[cfg(not(feature = "portmapper"))]
        None
    }

    /// Register a fallback TCP handler consulted for every inbound TCP flow that matches no
    /// explicit listener (`tsnet.Server.RegisterFallbackTCPHandler` parity).
    ///
    /// The returned [`fallback_tcp::FallbackTcpHandle`] deregisters the handler when dropped. See
    /// [`fallback_tcp`] for the dispatch contract and anti-leak guarantees.
    ///
    /// Returns [`ErrorKind::UnsupportedInTunMode`] in TUN transport mode, where there is no
    /// application netstack to attach a fallback handler to.
    pub fn register_fallback_tcp_handler(
        &self,
        cb: Arc<
            dyn Fn(core::net::SocketAddr, core::net::SocketAddr) -> fallback_tcp::FallbackDecision
                + Send
                + Sync,
        >,
    ) -> Result<fallback_tcp::FallbackTcpHandle, Error> {
        Ok(self
            .fallback_tcp
            .as_ref()
            .ok_or(Error {
                kind: ErrorKind::UnsupportedInTunMode,
                target_actor: None,
                message_ty: None,
            })?
            .register(cb))
    }

    /// Get a channel to send commands to the netstack.
    ///
    /// Returns [`ErrorKind::UnsupportedInTunMode`] in TUN transport mode, where there is no
    /// application netstack.
    pub async fn channel(&self) -> Result<Channel, Error> {
        let (channel,) = self
            .netstack
            .as_ref()
            .ok_or(Error {
                kind: ErrorKind::UnsupportedInTunMode,
                target_actor: None,
                message_ty: None,
            })?
            .upgrade()
            .ok_or(Error {
                kind: ErrorKind::ActorGone,
                target_actor: None,
                message_ty: None,
            })?
            .ask(netstack_actor::GetChannel)
            .await?;

        Ok(channel)
    }

    /// Resolve `name` for `qtype` through the live MagicDNS responder (the `100.100.100.100`
    /// forward path), returning the raw DNS response, its RCODE, and the upstream resolver(s)
    /// consulted (analogue of Go `LocalClient.QueryDNS`).
    ///
    /// This drives the *real* responder — the same `decide`/forward logic an on-the-wire query
    /// hits — so the answer and its anti-leak posture (a tailnet-suffix name never egresses; a
    /// recursive forward delegates to the active exit node's DoH; only IPv4 upstreams are dialed)
    /// match exactly what a tailnet client observes. `qtype` is the raw RFC 1035 TYPE (`1`=A,
    /// `28`=AAAA, `12`=PTR, or any other).
    ///
    /// Returns [`ErrorKind::UnsupportedInTunMode`] in TUN transport mode, where MagicDNS is an
    /// in-packet intercept on the host's own resolver rather than an actor that can be queried, and
    /// [`ErrorKind::ActorGone`] if the responder has shut down.
    pub async fn query_dns(
        &self,
        name: &str,
        qtype: u16,
    ) -> Result<magic_dns::DnsQueryResult, Error> {
        let result = self
            .magic_dns
            .as_ref()
            .ok_or(Error {
                kind: ErrorKind::UnsupportedInTunMode,
                target_actor: None,
                message_ty: None,
            })?
            .ask(magic_dns::Query {
                name: name.to_owned(),
                qtype,
            })
            .await?;

        Ok(result)
    }

    /// Install (`Some`) or clear (`None`) the debug packet-capture hook on the running dataplane.
    /// `Some(hook)` tees every plaintext packet crossing the datapath to `hook` until it is cleared;
    /// `None` stops capture. Mirrors Go `tstun.Wrapper.InstallCaptureHook` / `ClearCaptureSink`.
    pub async fn install_capture(
        &self,
        hook: Option<ts_dataplane::CaptureHook>,
    ) -> Result<(), Error> {
        self.dataplane
            .ask(dataplane::InstallCapture { hook })
            .await
            .map_err(Into::into)
    }

    /// Re-bind the underlay UDP socket after a network/link change (Wi-Fi switch, sleep/wake). The
    /// embedder's own link monitor calls this (the engine owns the socket re-bind; the embedder owns
    /// OS netmon). Re-binds the socket (same-port-preferred, IPv4-only invariant preserved) and
    /// resets the now-stale local NAT mapping — clearing learned reflexive addresses and every
    /// confirmed direct path while keeping candidate endpoints, so peers re-probe over the new socket
    /// and relay over DERP (never a direct host dial) until a path re-confirms. Peers, control, the
    /// netmap, disco state, and DERP are untouched. A no-op when the underlay is inert (bind failed
    /// at startup, DERP-only). Mirrors Go magicsock `Conn.Rebind` + `resetEndpointStates`.
    pub async fn rebind(&self) -> Result<(), Error> {
        self.direct.ask(direct::Rebind).await.map_err(Error::from)
    }

    /// Force an immediate STUN / endpoint re-probe **without** rebinding the underlay socket —
    /// Go magicsock's `Conn.ReSTUN`. Asks the `DirectManager` to run one STUN sweep now (re-learn
    /// our reflexive/public address) while leaving the socket, its NAT mapping, learned paths, peers,
    /// control, and DERP untouched. Lighter than [`rebind`](Self::rebind): no socket swap, no
    /// re-ping. A no-op when the underlay is inert (bind failed at startup, DERP-only). No control
    /// round-trip.
    pub async fn re_stun(&self) -> Result<(), Error> {
        self.direct.ask(direct::ReStun).await.map_err(Error::from)
    }
}

fn actor_gone_err() -> Error {
    Error {
        kind: ErrorKind::ActorGone,
        target_actor: None,
        message_ty: None,
    }
}

/// Lightweight, lock-free query handle backed by weak actor references and watch cells so callers
/// (such as daemon IPC probes) can release outer locks before awaiting network-bound queries
/// without keeping the runtime's actor supervisor alive across shutdown.
#[derive(Clone)]
pub struct RuntimeQueryHandle {
    control: WeakActorRef<ControlRunner>,
    peer_tracker: WeakActorRef<PeerTracker>,
    direct: WeakActorRef<DirectManager>,
    multiderp: WeakActorRef<Multiderp>,
    derp_latency: WeakActorRef<derp_latency::DerpLatencyMeasurer>,
    acl_drops: Arc<std::sync::atomic::AtomicU64>,
    active_exit_rx: watch::Receiver<Option<ts_control::StableNodeId>>,
    state_rx: watch::Receiver<DeviceState>,
    cap_grants_rx: watch::Receiver<packetfilter::CapGrants>,
    invalid_filter_rx: packetfilter::InvalidPacketFilterRx,
    tun_error_rx: watch::Receiver<Option<String>>,
    tun_dns_warning_rx: watch::Receiver<Option<String>>,
    tun_dns_handled_rx: watch::Receiver<Option<bool>>,
}

impl RuntimeQueryHandle {
    pub fn tun_dns_handled(&self) -> Option<bool> {
        *self.tun_dns_handled_rx.borrow()
    }
    pub fn device_state(&self) -> DeviceState {
        self.state_rx.borrow().clone()
    }

    pub fn acl_drops(&self) -> u64 {
        self.acl_drops.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn active_exit_node(&self) -> Option<ts_control::StableNodeId> {
        self.active_exit_rx.borrow().clone()
    }

    pub async fn self_node(&self) -> Result<Option<ts_control::Node>, Error> {
        self.control
            .upgrade()
            .ok_or_else(actor_gone_err)?
            .ask(control_runner::SelfNode)
            .await
            .map_err(Into::into)
    }

    pub async fn netcheck(&self) -> Result<NetcheckReport, Error> {
        self.control
            .upgrade()
            .ok_or_else(actor_gone_err)?
            .ask(control_runner::Netcheck)
            .await
            .map_err(Into::into)
    }

    pub async fn inspect_peer_path(
        &self,
        target: String,
        wake_probe: bool,
    ) -> Result<PeerPathReport, String> {
        self.direct
            .upgrade()
            .ok_or_else(|| "direct underlay manager stopped".to_string())?
            .ask(direct::InspectPeerPath { target, wake_probe })
            .await
            .map_err(|e| format!("{e}"))
    }

    pub async fn status(&self) -> Result<Status, Error> {
        let self_node_domain = self.self_node().await?;
        let magic_dns_suffix = self_node_domain.as_ref().and_then(|n| n.tailnet.clone());
        let self_node = self_node_domain.as_ref().map(StatusNode::from_node);

        let peers_with_ids = self
            .peer_tracker
            .upgrade()
            .ok_or_else(actor_gone_err)?
            .ask(peer_tracker::GetStatus)
            .await?;

        let ids: Vec<ts_transport::PeerId> = peers_with_ids.iter().map(|(id, _)| *id).collect();
        let udp_paths = match self.direct.upgrade() {
            Some(direct) => direct
                .ask(direct::PeerUdpPaths { ids: ids.clone() })
                .await
                .unwrap_or_default(),
            None => Default::default(),
        };

        let relay_ids: Vec<ts_transport::PeerId> = ids
            .into_iter()
            .filter(|id| !udp_paths.contains_key(id))
            .collect();
        let relay_codes = if relay_ids.is_empty() {
            Default::default()
        } else {
            match self.multiderp.upgrade() {
                Some(multiderp) => multiderp
                    .ask(multiderp::RelayCodesForPeers { ids: relay_ids })
                    .await
                    .unwrap_or_default(),
                None => Default::default(),
            }
        };

        let peers = peers_with_ids
            .into_iter()
            .map(|(id, mut node)| match udp_paths.get(&id).copied() {
                Some(summary) => {
                    node.path_rtt_ms =
                        Some(u64::try_from(summary.ewma_rtt.as_millis()).unwrap_or(u64::MAX));
                    node.path_loss_pct = Some(summary.loss_pct);
                    match summary.leg {
                        ts_magicsock::ActiveUdpLeg::Direct => {
                            node.cur_addr = Some(summary.addr);
                        }
                        ts_magicsock::ActiveUdpLeg::PeerRelay => {
                            node.peer_relay = Some(match summary.vni {
                                Some(vni) => format!("{}:vni:{vni}", summary.addr),
                                None => summary.addr.to_string(),
                            });
                        }
                    }
                    node
                }
                None => {
                    node.relay = relay_codes.get(&id).cloned();
                    node
                }
            })
            .collect();

        let (control_connected, control_warnings) = self
            .control
            .upgrade()
            .ok_or_else(actor_gone_err)?
            .ask(control_runner::ControlHealthSnapshot)
            .await?;
        let tun_error = self.tun_error_rx.borrow().clone();
        let mut health = status::health_warnings_with_tun(
            *self.invalid_filter_rx.borrow(),
            control_connected,
            tun_error.as_deref(),
            &control_warnings,
        );
        if let Some(dns_warn) = self.tun_dns_warning_rx.borrow().as_deref()
            && !health.iter().any(|w| w == dns_warn)
        {
            health.push(dns_warn.to_owned());
        }
        Ok(Status {
            self_node,
            peers,
            active_exit_node: self.active_exit_rx.borrow().clone(),
            magic_dns_suffix,
            health,
        })
    }

    pub async fn netcheck_now(&self) -> Result<NetcheckReport, Error> {
        let (results, seq) = self
            .derp_latency
            .upgrade()
            .ok_or_else(actor_gone_err)?
            .ask(derp_latency::RunNetcheckNow)
            .await?;
        self.control
            .upgrade()
            .ok_or_else(actor_gone_err)?
            .ask(control_runner::ApplyDerpMeasurement(results, seq))
            .await
            .map_err(Into::into)
    }

    pub async fn reflexive_addrs(&self) -> Result<Vec<core::net::SocketAddr>, Error> {
        self.direct
            .upgrade()
            .ok_or_else(actor_gone_err)?
            .ask(direct::ReflexiveAddrs)
            .await
            .map_err(Into::into)
    }

    pub async fn peer_by_node_key(
        &self,
        key: ts_keys::NodePublicKey,
    ) -> Result<Option<ts_control::Node>, Error> {
        self.peer_tracker
            .upgrade()
            .ok_or_else(actor_gone_err)?
            .ask(peer_tracker::PeerByNodeKey { key })
            .await
            .map_err(Into::into)
    }

    pub async fn whois(&self, addr: core::net::SocketAddr) -> Result<Option<WhoIs>, Error> {
        let whois = self
            .peer_tracker
            .upgrade()
            .ok_or_else(actor_gone_err)?
            .ask(peer_tracker::Whois { addr })
            .await?;

        let Some(mut whois) = whois else {
            return Ok(None);
        };

        if let Some(self_node) = self.self_node().await? {
            let grants = self.cap_grants_rx.borrow();
            whois.cap_map = peer_whois_caps(&grants, &whois.node, addr.ip(), &self_node);
        }

        Ok(Some(whois))
    }

    pub async fn whois_or_self(
        &self,
        addr: core::net::SocketAddr,
    ) -> Result<Option<(WhoIs, bool)>, Error> {
        if let Some(peer_whois) = self.whois(addr).await? {
            return Ok(Some((peer_whois, false)));
        }
        let Some(self_node) = self.self_node().await? else {
            return Ok(None);
        };
        let dst = addr.ip();
        if !node_owns_single_ip(&self_node, dst) {
            return Ok(None);
        }
        let user_profile = self
            .peer_tracker
            .upgrade()
            .ok_or_else(actor_gone_err)?
            .ask(peer_tracker::ResolveUserProfile {
                user_id: self_node.user_id,
            })
            .await?;
        let grants = self.cap_grants_rx.borrow();
        Ok(build_whois_for_self_node(self_node, user_profile, &grants, dst).map(|w| (w, true)))
    }

    pub async fn ping_disco(
        &self,
        dst: core::net::IpAddr,
        timeout: Duration,
    ) -> Result<Option<(core::net::SocketAddr, Duration)>, Error> {
        let Some(node) = self
            .peer_tracker
            .upgrade()
            .ok_or_else(actor_gone_err)?
            .ask(peer_tracker::PeerByTailnetIp { ip: dst })
            .await?
        else {
            return Ok(None);
        };
        let Some(disco) = node.disco_key else {
            return Ok(None);
        };

        let Some(sock) = self
            .direct
            .upgrade()
            .ok_or_else(actor_gone_err)?
            .ask(direct::SockHandle)
            .await?
        else {
            return Ok(None);
        };
        sock.ping_now(&disco, timeout).await.map_err(|_| Error {
            kind: ErrorKind::ReplyErr,
            target_actor: None,
            message_ty: None,
        })
    }
}

impl Runtime {
    /// Clone a lightweight weak-referenced query handle for non-blocking status/netcheck/ping probes.
    pub fn query_handle(&self) -> RuntimeQueryHandle {
        RuntimeQueryHandle {
            control: self.control.downgrade(),
            peer_tracker: self.peer_tracker.clone(),
            direct: self.direct.downgrade(),
            multiderp: self.multiderp.downgrade(),
            derp_latency: self.derp_latency.downgrade(),
            acl_drops: self.acl_drops.clone(),
            active_exit_rx: self.active_exit_rx.clone(),
            state_rx: self.state_rx.clone(),
            cap_grants_rx: self.cap_grants_rx.clone(),
            invalid_filter_rx: self.invalid_filter_rx.clone(),
            tun_error_rx: self.tun_error_rx.clone(),
            tun_dns_warning_rx: self.tun_dns_warning_rx.clone(),
            tun_dns_handled_rx: self.tun_dns_handled_rx.clone(),
        }
    }

    /// Whether TUN-layer host DNS is currently owned by a native OS backend (`systemd-resolved`,
    /// OpenWrt `dnsmasq`, macOS `scutil`, or FreeBSD `openresolv`) or disabled (`Some(true)`),
    /// vs. deferred to `/etc/resolv.conf` (`Some(false)`), or `None` while `TunActor` is still
    /// processing its initial `StateUpdate`.
    pub fn tun_dns_handled(&self) -> Option<bool> {
        *self.tun_dns_handled_rx.borrow()
    }

    /// Wait until `TunActor` settles its initial route/DNS outcome (`tun_dns_handled.is_some()`
    /// or `tun_error.is_some()`).
    pub async fn wait_tun_settled(&self, timeout: Duration) {
        let mut dns_rx = self.tun_dns_handled_rx.clone();
        let mut err_rx = self.tun_error_rx.clone();
        let _ = tokio::time::timeout(timeout, async {
            loop {
                if dns_rx.borrow().is_some() || err_rx.borrow().is_some() {
                    break;
                }
                tokio::select! {
                    r = dns_rx.changed() => if r.is_err() { break; },
                    r = err_rx.changed() => if r.is_err() { break; },
                }
            }
        })
        .await;
    }

    /// A snapshot of the local netmap: this node plus every known peer.
    ///
    /// Combines the self node held by the control runner with the peer set held by the peer
    /// tracker. Mirrors tsnet's `LocalClient::Status`.
    pub async fn status(&self) -> Result<Status, Error> {
        self.query_handle().status().await
    }

    /// Any fatal or active TUN device/route error reported by `TunActor`.
    pub fn tun_error(&self) -> Option<String> {
        self.tun_error_rx.borrow().clone()
    }

    pub fn set_preserve_exit_killswitch_on_shutdown(
        &self,
        standby: Option<(String, bool, Vec<ipnet::Ipv4Net>, Vec<ipnet::Ipv6Net>)>,
    ) {
        #[cfg(feature = "tun")]
        if let Ok(mut guard) = self.tun_preserve_standby.lock() {
            *guard = standby.map(|(if_name, allow_lan, local_subnets, local_subnets_v6)| {
                ts_host_net::HostRoutes {
                    if_name,
                    exit_node_configured: true,
                    exit_node_allow_lan_access: allow_lan,
                    local_subnets,
                    local_subnets_v6,
                    ..Default::default()
                }
            });
        }
        #[cfg(not(feature = "tun"))]
        drop(standby);
    }

    pub fn acl_drops(&self) -> u64 {
        self.acl_drops.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Snapshot (and optionally clear) recent inbound ACL drop records, oldest first.
    pub fn acl_drop_log(&self, clear: bool) -> Vec<AclDropRecord> {
        self.acl_drop_log.snapshot(clear)
    }

    /// Run a fresh DERP latency measurement now and return the updated netcheck report.
    pub async fn netcheck_now(&self) -> Result<NetcheckReport, Error> {
        self.query_handle().netcheck_now().await
    }

    /// Current STUN / pong-learned reflexive public endpoints on the underlay socket.
    pub async fn reflexive_addrs(&self) -> Result<Vec<core::net::SocketAddr>, Error> {
        self.query_handle().reflexive_addrs().await
    }

    /// Suggest a reasonably good exit node to use, from the current netmap + recent DERP latency
    /// (Go `LocalBackend.SuggestExitNode`). The Phase-1 classic DERP-region-latency path; see the
    /// [`exit_node_suggest`] module for the algorithm, scope, and the IPv4-only parity deviation.
    ///
    /// Gathers the inputs the way [`status`](Self::status) and `file_targets`
    /// do — from the control runner, the latest [`NetcheckReport`]'s preferred DERP region plus the
    /// recent per-region latencies (both immediate, non-blocking borrows), and every peer
    /// [`Node`](ts_control::Node) from the peer tracker — then runs the pure algorithm with the
    /// production uniform-random selectors (`random_region` / `random_node`). The returned
    /// suggestion's id is remembered in the runtime's `prev_suggestion` cell so the next call is
    /// *sticky* (Go `lastSuggestedExitNode`).
    ///
    /// Returns `Ok(None)` when no peer is an eligible candidate (Go's empty response), and
    /// `Err(`[`SuggestExitNodeError::NoPreferredDerp`]`)` when there is no netcheck report yet (Go's
    /// `ErrNoPreferredDERP`, "try again later").
    pub async fn suggest_exit_node(
        &self,
    ) -> Result<Result<Option<ExitNodeSuggestion>, SuggestExitNodeError>, Error> {
        use ts_control::NODE_ATTR_SUGGEST_EXIT_NODE;

        // The two netcheck inputs Go's `suggestExitNode` takes. First the preferred DERP region from
        // the latest report (Go `MagicConn().GetLastNetcheckReport().PreferredDERP`): an immediate
        // borrow of the control runner's published measurement (the value `Device::netcheck`
        // surfaces), used only as the "have we netchecked at all yet" precondition.
        let report = self.control.ask(control_runner::Netcheck).await?;

        // Then the *ranking* input: the lowest latency seen per region over the retained measurement
        // history (Go `netcheck.Client.RecentRegionLatency()`). Deliberately NOT the latest report's
        // own latency list — every measurement this fork makes is partial (`complete_threshold`), so
        // ranking on one report leaves a distant candidate's region unmeasured and collapses the
        // suggestion to a uniform random pick. See `exit_node_suggest`'s module docs.
        let region_latency = self
            .control
            .ask(control_runner::RecentRegionLatency)
            .await?;

        // Every known peer (Go reads the netmap peers via `AppendMatchingPeers`); the domain `Node`
        // retains the cap map, home DERP region, online state, and accepted routes the predicate
        // needs.
        let peers = self
            .peer_tracker
            .upgrade()
            .ok_or(Error {
                kind: ErrorKind::ActorGone,
                target_actor: None,
                message_ty: None,
            })?
            .ask(peer_tracker::AllPeers)
            .await?;

        // Project each peer into the algorithm's candidate inputs. The eligibility predicate runs
        // inside the pure function, so every peer is passed (self is naturally absent from the peer
        // set). `derp_region`/`online`/`cap_map`/`accepted_routes` map straight off the domain node;
        // the exit-route check is the fork's family-agnostic `prefix_len == 0` (IPv4-only parity —
        // see `exit_node_suggest::suggest_exit_node`).
        let candidates: Vec<exit_node_suggest::ExitNodeCandidate> = peers
            .iter()
            .map(|peer| exit_node_suggest::ExitNodeCandidate {
                stable_id: peer.stable_id.clone(),
                name: peer
                    .fqdn_opt(false)
                    .unwrap_or_else(|| peer.hostname.clone()),
                derp_region: peer.derp_region,
                online: peer.online,
                advertises_exit_route: peer
                    .accepted_routes
                    .iter()
                    .any(|route| route.prefix_len() == 0),
                has_suggest_cap: peer.has_node_attr(NODE_ATTR_SUGGEST_EXIT_NODE),
            })
            .collect();

        // Read the sticky previous suggestion, run the pure algorithm with the production
        // uniform-random selectors, then update the sticky value to the new result. This mirrors Go
        // `suggestExitNodeLocked` (`ipn/ipnlocal/local.go`), which assigns `b.lastSuggestedExitNode =
        // res.ID` on **every** no-error return — INCLUDING the empty/no-candidate result, where it
        // clears the sticky id to "". So a successful suggestion sets stickiness, an empty result
        // CLEARS it (a peer that dropped out of candidacy stops being preferred), and only an `Err`
        // (`NoPreferredDerp` — no netcheck yet) returns before the assignment and leaves it untouched.
        let prev = self
            .prev_suggestion
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let outcome = exit_node_suggest::suggest_exit_node(
            report.preferred_derp,
            &region_latency,
            &candidates,
            prev.as_ref(),
            &exit_node_suggest::random_region,
            &exit_node_suggest::random_node,
        );
        *self
            .prev_suggestion
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            exit_node_suggest::next_sticky(prev, &outcome);
        Ok(outcome)
    }

    /// The stable id of the exit node traffic is currently egressing through, or `None` if none is
    /// engaged. This is the route updater's resolved + fail-closed answer (see
    /// [`Status::active_exit_node`](crate::status::Status::active_exit_node)): it differs from the
    /// configured [`exit_node`](Self::exit_node) selector, which may name a peer that is absent or
    /// no longer advertising a default route (in which case egress is dropped and this returns
    /// `None`).
    pub fn active_exit_node(&self) -> Option<ts_control::StableNodeId> {
        self.active_exit_rx.borrow().clone()
    }

    /// Log this node out of the tailnet: deregister it by expiring its current node key.
    ///
    /// Forwards to the control runner, which re-POSTs `/machine/register` with a past expiry over a
    /// fresh Noise channel. This is a control-plane state change only — it does NOT shut the runtime
    /// down (the caller follows with [`graceful_shutdown`](Self::graceful_shutdown)) and does not
    /// touch the on-disk node key. The actor delegated-reply send error is flattened: a handler error
    /// carries the real [`ts_control::LogoutError`]; any other send failure (actor shutdown / mailbox
    /// closed) is surfaced as [`ts_control::LogoutError::NetworkError`].
    pub async fn logout(&self) -> Result<(), ts_control::LogoutError> {
        self.control
            .ask(control_runner::Logout)
            .await
            .map_err(flatten_logout_send_err)
    }

    /// Resolve which node owns a tailnet source address.
    ///
    /// Maps the destination IP of `addr` to its owning node. Mirrors tsnet's `LocalClient::WhoIs`.
    /// Returns `None` if no peer holds that tailnet IP.
    ///
    /// The returned [`WhoIs`] additionally carries the **flow-scoped** peer-capability grants
    /// ([`WhoIs::cap_map`], Go `apitype.WhoIsResponse.CapMap`): the caps control's packet-filter
    /// application rules authorize for inbound traffic from the queried peer `addr` (the flow
    /// source) to THIS node (the flow destination). Empty when no grant matches. (The node-level
    /// cap map rides [`WhoIs::capabilities`].)
    /// Non-queuing lookup of an active peer by its WireGuard [`ts_keys::NodePublicKey`].
    ///
    /// Returns `Ok(None)` immediately if no netmap has arrived yet or the key is unknown.
    pub async fn peer_by_node_key(
        &self,
        key: ts_keys::NodePublicKey,
    ) -> Result<Option<ts_control::Node>, Error> {
        self.query_handle().peer_by_node_key(key).await
    }

    pub async fn whois(&self, addr: core::net::SocketAddr) -> Result<Option<WhoIs>, Error> {
        self.query_handle().whois(addr).await
    }

    /// Map a tailnet source `addr` to the owning peer or self node, returning `(WhoIs, is_self)`.
    pub async fn whois_or_self(
        &self,
        addr: core::net::SocketAddr,
    ) -> Result<Option<(WhoIs, bool)>, Error> {
        self.query_handle().whois_or_self(addr).await
    }

    /// The current direct-path status to the peer holding tailnet IP `dst`: its confirmed direct UDP
    /// endpoint and that path's last-measured RTT, or `None` when there is no direct path right now
    /// (the peer is relayed via DERP, is unknown, or has no disco key).
    ///
    /// The latency is the RTT of the most recent disco ping/pong that confirmed the path — a live
    /// snapshot up to one probe interval stale, NOT a fresh on-demand round-trip (that is a separate,
    /// heavier capability). Mirrors the direct-path latency Go surfaces for `ipnstate.PeerStatus`.
    pub async fn direct_path(
        &self,
        dst: core::net::IpAddr,
    ) -> Result<Option<(core::net::SocketAddr, Duration)>, Error> {
        let peer_tracker = self.peer_tracker.upgrade().ok_or(Error {
            kind: ErrorKind::ActorGone,
            target_actor: None,
            message_ty: None,
        })?;

        // Resolve the tailnet IP to its node, then to its disco key. No node / no disco key ⇒ no
        // direct path is possible (a peer with no disco key can only be reached via DERP).
        let Some(node) = peer_tracker
            .ask(peer_tracker::PeerByTailnetIp { ip: dst })
            .await?
        else {
            return Ok(None);
        };
        let Some(disco) = node.disco_key else {
            return Ok(None);
        };

        self.direct
            .ask(direct::DirectPathLatency { disco })
            .await
            .map_err(Into::into)
    }

    /// Send a disco ping to the peer holding tailnet IP `dst` **now** and await the pong, returning
    /// the fresh round-trip latency and the endpoint that answered, or `None` if no pong arrives
    /// within `timeout` (or the peer is unknown / has no disco key / no candidate path). This is the
    /// true on-demand `PingType::Disco` (Go `tailscale ping`), as opposed to
    /// [`direct_path`](Self::direct_path) which reports the last periodic probe's RTT.
    ///
    /// The ping round-trip is awaited OFF the direct manager's mailbox (we take a `MagicSock` handle
    /// and await on it directly), so a slow/timing-out ping never blocks the actor.
    pub async fn ping_disco(
        &self,
        dst: core::net::IpAddr,
        timeout: Duration,
    ) -> Result<Option<(core::net::SocketAddr, Duration)>, Error> {
        self.query_handle().ping_disco(dst, timeout).await
    }

    /// Re-publish peer state and, when `TransportMode::Tun` is active, synchronously wait for
    /// `TunActor` to program the updated host FIB / policy rules so failures surface to callers.
    async fn sync_route_prefs(&self) -> Result<(), Error> {
        self.peer_tracker
            .upgrade()
            .ok_or(Error {
                kind: ErrorKind::ActorGone,
                target_actor: None,
                message_ty: None,
            })?
            .ask(peer_tracker::RepublishState)
            .await?;
        #[cfg(feature = "tun")]
        if let Some(tun) = self.tun.as_ref().and_then(WeakActorRef::upgrade) {
            tun.ask(tun_actor::ApplyRoutesNow)
                .await
                .map_err(|e| Error::from(e).with_actor_info(&tun))?;
        }
        Ok(())
    }

    /// Change the selected exit node at runtime (the equivalent of Go `tsnet`'s
    /// `LocalClient.EditPrefs(ExitNodeID/ExitNodeIP)`), without recreating the device.
    ///
    /// Updates the live exit-node selector, then asks the peer tracker to re-broadcast the current
    /// peer set so the route updater and source filter re-resolve the new selector immediately.
    /// `None` clears the exit node (internet-bound traffic is then dropped, fail-closed, unless this
    /// node egresses directly). The selection is re-resolved against the live peer set, so passing a
    /// selector for a peer not yet in the netmap simply takes effect once that peer appears.
    pub async fn set_exit_node(
        &self,
        selector: Option<ts_control::ExitNodeSelector>,
    ) -> Result<(), Error> {
        // Update the live cell every reader borrows from, retaining previous value for rollback if
        // TUN route programming rejects the change.
        let prev = self.exit_node_tx.send_replace(selector);
        self.env.direct_path_changed.notify_one();
        if let Err(err) = self.sync_route_prefs().await {
            self.exit_node_tx.send_replace(prev);
            self.env.direct_path_changed.notify_one();
            let _ = self.sync_route_prefs().await;
            return Err(err);
        }
        Ok(())
    }

    /// Start, reconfigure, or stop the built-in Geneve UDP Peer Relay server at runtime and
    /// update `Hostinfo.PeerRelay` at control without tearing down active WireGuard tunnels.
    pub async fn set_relay_server(
        &self,
        port: Option<u16>,
        static_endpoints: Vec<core::net::SocketAddr>,
    ) -> Result<(), std::io::Error> {
        self.direct
            .ask(direct::ConfigureRelayServer {
                port,
                static_endpoints,
            })
            .await
            .map_err(|e| std::io::Error::other(e.to_string()))?
            .0?;
        let enabled = port.is_some_and(|p| p != 0);
        let _ = self
            .control
            .ask(control_runner::SetPeerRelay { enabled })
            .await;
        if enabled {
            let _ = self.env.publish(derp_latency::MeasureNow).await;
        }
        Ok(())
    }

    /// Update UDP leg selection policy, relay cost multiplier, and RFC 1918 private relay
    /// candidate admission at runtime, immediately triggering a route recompute.
    pub async fn set_path_policy(
        &self,
        policy: PathPolicy,
        relay_cost_permille: Option<u32>,
        allow_private_relay_addrs: bool,
    ) -> Result<(), Error> {
        self.direct
            .ask(direct::ConfigurePathPolicy {
                policy,
                relay_cost_permille,
                allow_private_relay_addrs,
            })
            .await?;
        self.env.direct_path_changed.notify_one();
        Ok(())
    }

    /// The currently-selected exit node, or `None` if none is selected.
    pub fn exit_node(&self) -> Option<ts_control::ExitNodeSelector> {
        self.env.exit_node()
    }

    /// Toggle whether direct local-LAN access remains permitted when an exit node is active.
    pub async fn set_exit_node_allow_lan_access(&self, allow: bool) -> Result<(), Error> {
        let prev = self.exit_node_allow_lan_access_tx.send_replace(allow);
        if let Err(err) = self.sync_route_prefs().await {
            self.exit_node_allow_lan_access_tx.send_replace(prev);
            let _ = self.sync_route_prefs().await;
            return Err(err);
        }
        Ok(())
    }

    /// Whether local-LAN access is currently permitted when an exit node is active.
    pub fn exit_node_allow_lan_access(&self) -> bool {
        self.env.exit_node_allow_lan_access()
    }

    /// Toggle whether this node accepts peer-advertised subnet routes at runtime (the equivalent of
    /// Go `tsnet`'s `LocalClient.EditPrefs(RouteAll)` / `tailscale set --accept-routes`), without
    /// recreating the device.
    ///
    /// `accept-routes` is a purely **local** preference — unlike advertised routes it is never
    /// reported to control (no `Hostinfo` / MapRequest side), so this only re-runs the local
    /// route/source-filter recompute, mirroring [`set_exit_node`](Self::set_exit_node) rather than
    /// [`set_advertise_routes`](Self::set_advertise_routes). Updates the live cell, then asks the peer
    /// tracker to re-broadcast the current peer set so the route updater (outbound routes) and the
    /// source filter (inbound validation) re-filter against the new value immediately: turning it on
    /// installs newly-accepted subnet routes (and widens the source filter to match); turning it off
    /// removes them from BOTH in lock-step (never accepting a source for a route no longer installed).
    /// Self routes and the exit-node default `/0` are unaffected (the latter is gated by the exit-node
    /// selection, not this flag).
    ///
    /// In TUN transport mode the host routing table is also re-steered synchronously via `ApplyRoutesNow`.
    pub async fn set_accept_routes(&self, accept: bool) -> Result<(), Error> {
        let prev = self.accept_routes_tx.send_replace(accept);
        if let Err(err) = self.sync_route_prefs().await {
            self.accept_routes_tx.send_replace(prev);
            let _ = self.sync_route_prefs().await;
            return Err(err);
        }
        Ok(())
    }

    /// Whether this node currently accepts peer-advertised subnet routes (`--accept-routes`).
    pub fn accept_routes(&self) -> bool {
        self.env.accept_routes()
    }

    /// Toggle whether this node accepts the tailnet's DNS configuration at runtime (the equivalent of
    /// Go `tsnet`'s `LocalClient.EditPrefs(CorpDNS)` / `tailscale set --accept-dns`), without
    /// recreating the device.
    ///
    /// Like [`set_accept_routes`](Self::set_accept_routes), `accept-dns` is a purely **local**
    /// preference — it is never reported to control (no `Hostinfo` / MapRequest side), so this only
    /// re-runs the local MagicDNS view rebuild. Updates the live cell, then asks the peer tracker to
    /// re-broadcast the current peer set; the resulting `PeerState` rebuild re-applies the gate on the
    /// MagicDNS responder (and the peerAPI DoH server that shares its view). When `false`, the
    /// responder ignores the control-pushed DNS config and answers every query `REFUSED`, mirroring Go
    /// applying an empty `dns.Config` when `CorpDNS` is off; flipping it back to `true` restores
    /// serving from the still-current config (the real config is never destroyed — only gated at the
    /// read site), so the OFF→ON restore is automatic.
    pub async fn set_accept_dns(&self, accept: bool) -> Result<(), Error> {
        // Update the live cell every reader borrows from (same primitive/rationale as set_accept_routes).
        self.accept_dns_tx.send_replace(accept);

        // Trigger an immediate view rebuild: the MagicDNS responder re-reads `Env::accept_dns()` when
        // it handles a `PeerState`, so a re-broadcast re-applies the gate on both the netstack
        // responder and the peerAPI DoH server (which share the view) without waiting for the next
        // control/peer update. Mirrors `set_accept_routes`'s republish.
        self.peer_tracker
            .upgrade()
            .ok_or(Error {
                kind: ErrorKind::ActorGone,
                target_actor: None,
                message_ty: None,
            })?
            .ask(peer_tracker::RepublishState)
            .await?;
        #[cfg(feature = "tun")]
        if let Some(tun) = self.tun.as_ref().and_then(WeakActorRef::upgrade)
            && let Err(e) = tun.ask(tun_actor::ApplyRoutesNow).await
        {
            tracing::warn!(error = %e, "re-applying TUN host DNS on set_accept_dns failed");
        }
        Ok(())
    }

    /// Whether this node currently accepts the tailnet's DNS configuration (`--accept-dns` / `CorpDNS`).
    pub fn accept_dns(&self) -> bool {
        self.env.accept_dns()
    }

    /// Update the host IPv4 fallback recursive resolvers consulted by TUN-mode MagicDNS when
    /// control pushes no catch-all resolvers. Takes effect on the next `DnsView` rebuild (e.g.
    /// `set_accept_dns`).
    pub fn set_host_fallback_resolvers(&self, resolvers: Vec<core::net::SocketAddr>) {
        self.host_fallback_resolvers_tx
            .send_replace(Arc::new(sanitize_host_fallback_resolvers(&resolvers)));
    }

    /// Change the set of subnet routes this node advertises at runtime (Go `tailscale set
    /// --advertise-routes`). Applies BOTH halves together so the wire and the data path agree:
    ///
    /// 1. **Wire** — re-advertise `Hostinfo.RoutableIPs` to control on the live map-poll connection
    ///    (so control grants the node the subnet-router role for exactly these prefixes).
    /// 2. **Local** — swap the forwarder's accept/dial route table (so the node actually forwards the
    ///    prefixes it advertises). New flows see the new set; in-flight flows keep their routing.
    ///
    /// `routes` is filtered to the IPv4-only, deduplicated set this fork can honor (IPv6 prefixes are
    /// dropped under the IPv6-off posture — we never advertise a route we won't forward), so the wire
    /// and forwarder are fed the identical final set. This sets the explicit subnet prefixes only; it
    /// does NOT touch the exit-node `0.0.0.0/0` advertisement (a separate concern).
    pub async fn set_advertise_routes(&self, routes: Vec<ipnet::IpNet>) -> Result<(), Error> {
        // Update the explicit-subnet part of the live preference, keep the exit-node flag, and
        // re-send the composed set. Composes with `set_advertise_exit_node` (neither clobbers the
        // other's contribution to `Hostinfo.RoutableIPs`).
        let _serial = self.advertise_apply.lock().await;
        let (prev_routes, prev_composed, composed) = {
            let mut adv = self.advertise.lock().unwrap_or_else(|p| p.into_inner());
            let prev_routes = adv.routes.clone();
            let prev_composed = compose_advertised_routes(prev_routes.clone(), adv.exit_node);
            adv.routes = routes;
            let composed = compose_advertised_routes(adv.routes.clone(), adv.exit_node);
            (prev_routes, prev_composed, composed)
        };
        if let Err(err) = self.apply_advertised_routes(composed).await {
            {
                let mut adv = self.advertise.lock().unwrap_or_else(|p| p.into_inner());
                adv.routes = prev_routes;
            }
            self.rollback_advertised_routes(prev_composed).await;
            return Err(err);
        }
        Ok(())
    }

    /// Advertise (or stop advertising) this node as an **exit node** — the `0.0.0.0/0` + `::/0`
    /// default-route pair (Go `tailscale set --advertise-exit-node`). Composes with
    /// [`set_advertise_routes`](Self::set_advertise_routes): toggling the exit node re-sends the
    /// explicit subnet routes plus (when `enable`) the default-route pair, so the two preferences are
    /// independent. Like `set_advertise_routes`, this both re-advertises `Hostinfo.RoutableIPs` to
    /// control AND updates the forwarder's accept/dial set, applied together. Control still gates
    /// whether the advertised exit node is actually *usable* by peers (this only advertises it).
    pub async fn set_advertise_exit_node(&self, enable: bool) -> Result<(), Error> {
        let _serial = self.advertise_apply.lock().await;
        let (prev_exit, prev_composed, composed) = {
            let mut adv = self.advertise.lock().unwrap_or_else(|p| p.into_inner());
            let prev_exit = adv.exit_node;
            let prev_composed = compose_advertised_routes(adv.routes.clone(), prev_exit);
            adv.exit_node = enable;
            let composed = compose_advertised_routes(adv.routes.clone(), adv.exit_node);
            (prev_exit, prev_composed, composed)
        };
        if let Err(err) = self.apply_advertised_routes(composed).await {
            {
                let mut adv = self.advertise.lock().unwrap_or_else(|p| p.into_inner());
                adv.exit_node = prev_exit;
            }
            self.rollback_advertised_routes(prev_composed).await;
            return Err(err);
        }
        Ok(())
    }

    /// Push a freshly-composed advertised-route set to BOTH halves: the forwarder's accept/dial
    /// table (local) FIRST — so the node forwards a prefix before control grants it or local
    /// actors read `forward_routes_tx`, never the reverse — then publish `forward_routes_tx`,
    /// refresh dataplane/route_updater, and re-advertise `Hostinfo.RoutableIPs` to control on the
    /// live map-poll connection (wire).
    async fn apply_advertised_routes(&self, composed: Vec<ipnet::IpNet>) -> Result<(), Error> {
        self.forwarder
            .ask(forwarder_actor::UpdateRoutes {
                routes: composed.clone(),
            })
            .await?;
        self.forward_routes_tx
            .send_replace(Arc::new(composed.clone()));
        self.dataplane
            .ask(dataplane::RefreshAdvertisedRoutes)
            .await?;
        self.route_updater
            .ask(route_updater::RefreshAdvertisedRoutes)
            .await?;
        self.control
            .ask(control_runner::SetAdvertiseRoutes { routes: composed })
            .await?;
        #[cfg(feature = "tun")]
        if let Some(tun) = self.tun.as_ref().and_then(WeakActorRef::upgrade) {
            tun.ask(tun_actor::ApplyRoutesNow)
                .await
                .map_err(|e| Error::from(e).with_actor_info(&tun))?;
        }
        Ok(())
    }

    /// Best-effort, non-short-circuiting rollback for [`set_advertise_routes`] /
    /// [`set_advertise_exit_node`] so an individual actor error (e.g. a failed lazy forwarder)
    /// never skips restoring `forward_routes_tx`, `dataplane.src_filter_out`, or `route_updater`.
    async fn rollback_advertised_routes(&self, prev_composed: Vec<ipnet::IpNet>) {
        self.forward_routes_tx
            .send_replace(Arc::new(prev_composed.clone()));
        if let Err(re) = self
            .forwarder
            .ask(forwarder_actor::UpdateRoutes {
                routes: prev_composed.clone(),
            })
            .await
        {
            tracing::warn!(error = %re, "rolling back forwarder routes failed");
        }
        if let Err(re) = self.dataplane.ask(dataplane::RefreshAdvertisedRoutes).await {
            tracing::warn!(error = %re, "rolling back dataplane advertised routes failed");
        }
        if let Err(re) = self
            .route_updater
            .ask(route_updater::RefreshAdvertisedRoutes)
            .await
        {
            tracing::warn!(error = %re, "rolling back route_updater advertised routes failed");
        }
        if let Err(re) = self
            .control
            .ask(control_runner::SetAdvertiseRoutes {
                routes: prev_composed,
            })
            .await
        {
            tracing::warn!(error = %re, "rolling back control advertised routes failed");
        }
        #[cfg(feature = "tun")]
        if let Some(tun) = self.tun.as_ref().and_then(WeakActorRef::upgrade)
            && let Err(re) = tun
                .ask(tun_actor::ApplyRoutesNow)
                .await
                .map_err(|e| Error::from(e).with_actor_info(&tun))
        {
            tracing::warn!(error = %re, "rolling back TUN routes failed");
        }
    }

    /// Change this node's hostname at runtime (Go `tailscale set --hostname`), re-reporting
    /// `Hostinfo.Hostname` to control on the live map-poll connection. Hostname is display-only
    /// (control reflects it in the netmap), so there is no dataplane half. The new value is also
    /// what a subsequent re-registration reports, so it persists across a reconnect.
    pub async fn set_hostname(&self, hostname: String) -> Result<(), Error> {
        self.control
            .ask(control_runner::SetHostname { hostname })
            .await
            .map_err(Into::into)
    }

    /// Subscribe to netmap peer-change events: the **narrow** peer-set view.
    ///
    /// Returns a [`watch::Receiver`] whose value is the current set of peer [`StatusNode`]s,
    /// updated on every netmap state update from control. Await
    /// [`watch::Receiver::changed`](tokio::sync::watch::Receiver::changed) to react to peers
    /// joining, leaving, or changing. For the unified Go-`WatchIPNBus` feed that merges this with
    /// device-state and the interactive-login URL, see [`watch_ipn_bus`](Self::watch_ipn_bus); this
    /// method is the peer-only projection of the same underlying cell.
    pub async fn watch_netmap(&self) -> Result<watch::Receiver<Vec<StatusNode>>, Error> {
        self.peer_tracker
            .upgrade()
            .ok_or(Error {
                kind: ErrorKind::ActorGone,
                target_actor: None,
                message_ty: None,
            })?
            .ask(peer_tracker::WatchNetmap)
            .await
            .map_err(Into::into)
    }

    /// The current device connection-[`DeviceState`].
    pub fn device_state(&self) -> DeviceState {
        self.state_rx.borrow().clone()
    }

    /// Watch the device connection-[`DeviceState`] (`Connecting` → `Running` / `NeedsLogin` /
    /// `Expired` / `Failed`).
    ///
    /// Returns a [`watch::Receiver`]; await
    /// [`changed`](tokio::sync::watch::Receiver::changed) to react push-style to control connection
    /// transitions instead of polling [`status`](Self::status). The initial value is the current
    /// state. Note: a transient per-reconnect dip back to `Connecting` is **not** currently
    /// emitted (control transparently reconnects below this layer); the state reflects registration
    /// outcome and node-key expiry.
    pub fn watch_state(&self) -> watch::Receiver<DeviceState> {
        self.state_rx.clone()
    }

    /// Wait until the device finishes registering, returning a typed outcome.
    ///
    /// Resolves `Ok(())` once the device reaches [`DeviceState::Running`]. Returns a typed
    /// [`RegistrationError`] otherwise — the actionable distinction between "retry", "re-pair", and
    /// "drive interactive login" that replaces polling the device's `ipv4_addr` in a loop:
    /// - `AuthRejected` — bad/expired/unknown auth key. **Permanent** (re-pair).
    /// - `NeedsLogin(url)` — interactive authorization required (no usable auth key). **Not
    ///   permanent**: the runtime keeps retrying and will reach `Running` once the user authorizes
    ///   the URL. An **auth-key** caller should treat this as a failure; an **interactive** caller
    ///   should ignore this return and instead drive the flow via [`watch_state`](Self::watch_state)
    ///   (this method returns the URL eagerly rather than blocking for the whole login).
    /// - `NetworkUnreachable` — control unreachable. **Transient** (retry).
    /// - `KeyExpired` — the persisted node key is already expired on control and no usable auth key
    ///   could rotate it during startup. **Permanent** (re-authenticate).
    /// - `Timeout` — no settled state within `timeout`.
    ///
    /// Observe post-startup expiry via [`watch_state`](Self::watch_state). `timeout` of `None`
    /// waits indefinitely for a settled state.
    pub async fn wait_until_running(
        &self,
        timeout: Option<Duration>,
    ) -> Result<(), RegistrationError> {
        device_state::wait_for_running(self.state_rx.clone(), timeout).await
    }

    /// Subscribe to the unified IPN notification bus (Go `ipn` `WatchIPNBus` /
    /// `LocalBackend.WatchNotifications`).
    ///
    /// Returns an [`IpnBusWatcher`]; await [`next`](IpnBusWatcher::next) to receive [`Notify`]
    /// events that coalesce device-[`DeviceState`] changes (including the interactive-login URL as
    /// `browse_to_url`) and netmap changes (the peer set, or this node alone) into one feed. `mask`
    /// ([`NotifyWatchOpt`]) selects which current-state fields are front-loaded as an initial
    /// snapshot on subscribe (`INITIAL_STATE` / `INITIAL_NETMAP`), exactly like Go's
    /// `NotifyInitialState` / `NotifyInitialNetMap`.
    ///
    /// This composes the same `watch` cells as [`watch_state`](Self::watch_state),
    /// [`watch_netmap`](Self::watch_netmap), and `pop_browser_url` — one source of truth, so the
    /// merged feed cannot diverge from those narrow views. Besides the registration-time login URL
    /// (carried by `NeedsLogin`), `browse_to_url` also streams the mid-session
    /// `MapResponse.PopBrowserURL` (re-auth / consent on an already-running node). Delivery is
    /// best-effort/lossy (a bounded per-watcher buffer; a notification is dropped rather than
    /// blocking the runtime if a slow consumer's buffer fills), matching Go's bus. The stream ends
    /// (`next` returns `None`) on runtime shutdown or when the watcher is dropped.
    pub async fn watch_ipn_bus(&self, mask: NotifyWatchOpt) -> Result<IpnBusWatcher, Error> {
        // The peer-set cell lives on the peer-tracker actor; obtain a receiver the same way
        // `watch_netmap` does. State + shutdown cells are held here.
        let peer_rx = self
            .peer_tracker
            .upgrade()
            .ok_or(Error {
                kind: ErrorKind::ActorGone,
                target_actor: None,
                message_ty: None,
            })?
            .ask(peer_tracker::WatchNetmap)
            .await?;
        // The running-node consent-URL cell lives on the control runner; obtain its receiver the
        // same way (the control actor ref is strong, so no upgrade needed).
        let browser_rx = self.control.ask(control_runner::WatchBrowserUrl).await?;
        // The self-node cell also lives on the control runner. A change to it alone (no peer
        // change) still ticks `net_map`, as Go's `Notify.SelfChange` does.
        let self_rx = self.control.ask(control_runner::WatchSelfNode).await?;
        Ok(ipn_bus::spawn_watcher(
            mask,
            self.state_rx.clone(),
            peer_rx,
            browser_rx,
            self_rx,
            self.shutdown.subscribe(),
        ))
    }

    /// Attempt to shut down the runtime gracefully.
    ///
    /// Returns false if the shutdown timed out. It is still shut down if it timed out, just
    /// more violently and with possible resource leaks.
    pub async fn graceful_shutdown(self, timeout: Option<Duration>) -> bool {
        self.shutdown.send_replace(true);
        // The port mapper's release is the first step of the timed shutdown (`close_portmap`):
        // `close` stops new mapping work before it awaits anything, then deletes its router rules
        // over its own LAN sockets (never the underlay socket). Its budget is at most 1 s and
        // never more than `timeout`, so the whole shutdown stays within `timeout`.
        async fn _shutdown_all(runtime: Runtime, timeout: Option<Duration>) {
            #[cfg(feature = "portmapper")]
            runtime.portmap.close(timeout).await;
            #[cfg(not(feature = "portmapper"))]
            let _ = timeout;

            // See the note in `Drop` for why we only need to stop these actors to bring down the
            // whole runtime.

            let _ignore = runtime.control.stop_gracefully().await;
            #[cfg(feature = "tun")]
            let tun_strong = runtime.tun.as_ref().and_then(|w| w.upgrade());
            #[cfg(feature = "tun")]
            if let Some(ref tun) = tun_strong {
                let _ignore = tun.stop_gracefully().await;
            }
            let _ignore = runtime.dataplane.stop_gracefully().await;
            let _ignore = runtime.env.bus.stop_gracefully().await;

            #[cfg(feature = "tun")]
            if let Some(ref tun) = tun_strong {
                tun.wait_for_shutdown().await;
            }
            tokio::join![
                runtime.control.wait_for_shutdown(),
                runtime.dataplane.wait_for_shutdown(),
                runtime.env.bus.wait_for_shutdown(),
            ];
        }

        let fut = _shutdown_all(self, timeout);

        match timeout {
            Some(timeout) => tokio::time::timeout(timeout, fut).await.is_ok(),
            None => {
                fut.await;
                true
            }
        }
    }
}

impl Drop for Runtime {
    fn drop(&mut self) {
        // Best-effort release of the port mapper's router rules first: one unacknowledged delete
        // per rule, no runtime and no reply wait. A no-op after `graceful_shutdown` closed it.
        // (The guard does the same when it is dropped, so no path out of here skips it.)
        #[cfg(feature = "portmapper")]
        self.portmap.release_now();

        // We must have already run `graceful_shutdown`: on the happy path, this does nothing, but
        // if it timed out, we need to make sure the actors are dead so we don't leak them and their
        // dependents.
        if *self.shutdown.borrow() {
            self.control.kill();
            self.dataplane.kill();
            self.env.bus.kill();
            return;
        }

        self.shutdown.send_replace(true);

        // The security guard retains supervised actors until it can kill them independently of
        // full mailboxes. Its Drop also aborts the packet pump and all remaining supervised actors.
        // Stop the control/dataplane/bus here for the graceful-shutdown path.

        // First shut down the actors we have an ActorRef to:
        try_shutdown(&self.control);
        try_shutdown(&self.dataplane);

        // Then shut down the message bus; the guard cancels its subscribers on Drop.
        try_shutdown(&self.env.bus);
    }
}

fn try_shutdown(a: &ActorRef<impl Actor>) {
    if let Err(e) = a.mailbox_sender().try_send(Signal::Stop) {
        tracing::error!(error = %e, "graceful shutdown failed, killing actor");
        a.kill();
    }
}

/// Tailscale's overlay MTU. The userspace netstacks MUST advertise an MSS that fits this so they
/// never hand the WireGuard encrypt path an IP packet larger than the tunnel can carry (the netstack
/// has no PMTU discovery and nothing re-segments between it and the 1280-MTU TUN). This is the same
/// default the TUN device uses (`tun_config_from_control`); both are derived from this value so the
/// netstack and the TUN always agree.
///
/// This is the **inner** IP-packet budget. The WireGuard transport header (a 16-byte
/// `TransportDataHeader` + the 16-byte AEAD tag = 32 bytes) is added by `TransmitSession::encrypt`
/// *after* the netstack produces the inner packet, and the outer UDP/IP headers ride on top of that.
/// So do NOT subtract the WireGuard overhead here — that would be a double-subtraction that
/// under-fills the tunnel and diverges from the TUN's MTU. The assert below documents that the outer
/// datagram still fits a conventional 1500-byte physical path with margin (1280 + 32 WG + 8 UDP +
/// 20 outer-IP = 1340).
const DEFAULT_OVERLAY_MTU: u16 = 1280;

const _: () = assert!(
    DEFAULT_OVERLAY_MTU as usize + 32 + 8 + 20 <= 1500,
    "inner overlay MTU + WireGuard(32) + UDP(8) + outer-IP(20) must fit a 1500-byte physical path"
);

/// Build the netstack config shared by both userspace netstacks (application + forwarder) from the
/// per-deployment `tcp_buffer_size` and `mtu` knobs.
///
/// `tcp_buffer_size`: `None` keeps the netstack default (256 KiB/direction); `Some(n)` overrides it
/// (e.g. a smaller window on a memory-constrained exit node forwarding many concurrent flows — see
/// [`netstack::netcore::Config::tcp_buffer_size`]).
///
/// `mtu`: the overlay/tunnel MTU. `None` (and a stray `0`) falls back to [`DEFAULT_OVERLAY_MTU`]
/// (1280), exactly as the TUN device does, so the netstack's advertised MSS fits the tunnel. Leaving
/// this at the netstack's generic 1500 default (the prior behavior) made smoltcp advertise MSS ~1460
/// and segment to ~1500 B, which then overflowed the 1280 TUN — a PMTU black-hole / throughput cliff.
///
/// Factored out of [`Runtime::spawn`] so the mapping is unit-testable without standing up the actors.
fn netstack_config_from(
    tcp_buffer_size: Option<usize>,
    mtu: Option<u16>,
) -> netstack::netcore::Config {
    let mut c = netstack::netcore::Config::default();
    if let Some(tcp_buffer_size) = tcp_buffer_size {
        c.tcp_buffer_size = tcp_buffer_size;
    }
    // `0` is not a usable MTU; treat it like `None` and fall back to the overlay default, mirroring
    // the TUN's `and_then(NonZeroU16::new).unwrap_or(1280)`.
    let mtu = mtu.filter(|&m| m != 0).unwrap_or(DEFAULT_OVERLAY_MTU);
    c.mtu = usize::from(mtu);
    c
}

/// Filter a requested advertise-route set to the IPv4-only, deduplicated set this fork can honor,
/// mirroring [`ts_control::Config::advertised_routes`] so a runtime `set_advertise_routes` feeds the
/// wire (control grant) and the forwarder (accept/dial table) the identical final set. IPv6 prefixes
/// are dropped under the IPv6-off posture — we never advertise a route we won't forward. Order is
/// preserved (first occurrence wins). Factored out so the filter is unit-testable without an actor.
fn filter_advertise_routes(routes: Vec<ipnet::IpNet>) -> Vec<ipnet::IpNet> {
    let mut filtered: Vec<ipnet::IpNet> = Vec::new();
    for net in routes {
        if net.prefix_len() == 1 || ts_control::is_forbidden_non_exit_prefix(&net) {
            tracing::warn!(
                prefix = %net,
                "dropping split-default /1 or forbidden host-local/infra advertise route"
            );
            continue;
        }
        if matches!(net, ipnet::IpNet::V4(_)) {
            if !filtered.contains(&net) {
                filtered.push(net);
            }
        } else {
            tracing::warn!(prefix = %net, "dropping IPv6 advertise route (IPv6-off posture)");
        }
    }
    filtered
}

/// Compose the final advertised-route set from the explicit subnet `routes` and the exit-node flag,
/// mirroring [`ts_control::Config::advertised_routes`]: the IPv4-only, deduplicated subnet prefixes,
/// plus the exit-node pair `0.0.0.0/0` + `::/0` appended when `exit_node` is set. This is the
/// single source of truth both runtime advertise mutators (`set_advertise_routes`,
/// `set_advertise_exit_node`) feed, so the two compose instead of clobbering. Factored out so the composition is unit-testable without an actor.
fn compose_advertised_routes(routes: Vec<ipnet::IpNet>, exit_node: bool) -> Vec<ipnet::IpNet> {
    let mut filtered = filter_advertise_routes(routes);
    if exit_node {
        for net in ts_control::exit_node_routes() {
            if !filtered.contains(&net) {
                filtered.push(net);
            }
        }
    }
    filtered
}

/// The runtime's live advertised-route preference: the explicit subnet routes plus whether this node
/// advertises itself as an exit node. Held behind a `Mutex` on the [`Runtime`] so
/// [`Runtime::set_advertise_routes`] and [`Runtime::set_advertise_exit_node`] each mutate their own
/// part and re-send the composed set — they compose rather than clobber (Go `EditPrefs` keeps
/// `AdvertiseRoutes` and the exit-node advertisement as independent prefs that both feed
/// `Hostinfo.RoutableIPs`).
#[derive(Debug, Default, Clone)]
struct AdvertiseState {
    /// The explicit subnet prefixes (pre-filter; the last value passed to `set_advertise_routes`).
    routes: Vec<ipnet::IpNet>,
    /// Whether this node advertises the exit-node default routes (`0.0.0.0/0` + `::/0`).
    exit_node: bool,
}

/// Flatten a [`SendError`](actor::SendError) from the `Logout` ask into a [`ts_control::LogoutError`].
///
/// A `HandlerError` carries the real `LogoutError` from the control RPC and is surfaced verbatim;
/// any other send failure (actor not running / stopped, mailbox full, send timeout) — a delivery
/// problem, not a logout result — collapses to the transient [`ts_control::LogoutError::NetworkError`]
/// (logout is idempotent, so a retry after a delivery failure is safe). Factored out of
/// [`Runtime::logout`] so the mapping is unit-testable without standing up an actor.
fn flatten_logout_send_err<M>(
    e: actor::SendError<M, ts_control::LogoutError>,
) -> ts_control::LogoutError {
    match e {
        actor::SendError::HandlerError(err) => err,
        _ => ts_control::LogoutError::NetworkError,
    }
}

fn peer_whois_caps(
    grants: &[ts_packetfilter::serde_state::CapGrant],
    peer_node: &ts_control::Node,
    peer_ip: core::net::IpAddr,
    self_node: &ts_control::Node,
) -> std::collections::BTreeMap<String, Vec<String>> {
    let self_ip: core::net::IpAddr = if peer_ip.is_ipv6() {
        self_node.tailnet_address.ipv6.addr().into()
    } else {
        self_node.tailnet_address.ipv4.addr().into()
    };
    ts_packetfilter::serde_state::caps_for(grants, peer_ip, self_ip, |cap| {
        peer_node.has_node_attr(cap)
    })
}

fn node_owns_single_ip(node: &ts_control::Node, dst: core::net::IpAddr) -> bool {
    node.addresses.iter().any(|prefix| {
        let single = match prefix {
            ipnet::IpNet::V4(_) => prefix.prefix_len() == 32,
            ipnet::IpNet::V6(_) => prefix.prefix_len() == 128,
        };
        single && prefix.addr() == dst
    })
}

fn build_whois_for_self_node(
    self_node: ts_control::Node,
    user_profile: Option<ts_control::UserProfile>,
    grants: &[ts_packetfilter::serde_state::CapGrant],
    dst: core::net::IpAddr,
) -> Option<WhoIs> {
    if !node_owns_single_ip(&self_node, dst) {
        return None;
    }
    let src: core::net::IpAddr = if dst.is_ipv6() {
        self_node.tailnet_address.ipv6.addr().into()
    } else {
        self_node.tailnet_address.ipv4.addr().into()
    };
    let cap_map = ts_packetfilter::serde_state::caps_for(grants, src, dst, |cap| {
        self_node.has_node_attr(cap)
    });
    let mut whois = WhoIs::from_node_with_profile(self_node, user_profile);
    whois.cap_map = cap_map;
    Some(whois)
}

fn sanitize_host_fallback_resolvers(
    addrs: &[core::net::SocketAddr],
) -> Vec<ts_control::DnsResolver> {
    let mut out: Vec<ts_control::DnsResolver> = Vec::new();
    for addr in addrs {
        let v4 = match addr.ip().to_canonical() {
            core::net::IpAddr::V4(ip) if addr.port() != 0 => {
                core::net::SocketAddrV4::new(ip, addr.port())
            }
            _ => continue,
        };
        let ip = *v4.ip();
        if ip.is_loopback()
            || ip.is_unspecified()
            || ip.is_multicast()
            || ip.is_broadcast()
            || ip == core::net::Ipv4Addr::new(100, 100, 100, 100)
        {
            continue;
        }
        let sock = core::net::SocketAddr::V4(v4);
        if out
            .iter()
            .any(|r| matches!(r.transport, ts_control::ResolverTransport::Udp(s) if s == sock))
        {
            continue;
        }
        out.push(ts_control::DnsResolver {
            transport: ts_control::ResolverTransport::Udp(sock),
            use_with_exit_node: false,
        });
        if out.len() == 3 {
            break;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `None` must leave the netstack's own default TCP window in place (the 256 KiB throughput
    /// default), and must not silently coerce to some other value.
    #[test]
    fn netstack_config_none_uses_netstack_default() {
        let default = netstack::netcore::Config::default();
        let built = netstack_config_from(None, None);
        assert_eq!(
            built.tcp_buffer_size, default.tcp_buffer_size,
            "None must inherit the netstack default TCP buffer size"
        );
    }

    #[test]
    fn netstack_config_mtu_defaults_to_overlay_not_generic_1500() {
        // The crux of the fix: with no explicit MTU, the netstack must use the 1280 overlay MTU, NOT
        // smoltcp's generic 1500 default — otherwise it advertises an MSS that overflows the tunnel.
        let built = netstack_config_from(None, None);
        assert_eq!(
            built.mtu,
            usize::from(DEFAULT_OVERLAY_MTU),
            "netstack MTU must default to the 1280 overlay MTU, not the 1500 netstack default"
        );
        assert_ne!(built.mtu, 1500, "must not leave the generic 1500 default");
    }

    #[test]
    fn netstack_config_honors_explicit_mtu_and_rejects_zero() {
        // An explicit (control-supplied) MTU is honored verbatim.
        assert_eq!(netstack_config_from(None, Some(1400)).mtu, 1400);
        // A stray 0 is not a usable MTU; fall back to the overlay default (mirrors the TUN).
        assert_eq!(
            netstack_config_from(None, Some(0)).mtu,
            usize::from(DEFAULT_OVERLAY_MTU)
        );
    }

    #[test]
    fn netstack_config_overlay_mtu_matches_tun_default() {
        // The netstack MTU default and the TUN MTU default must be the same value, or the two
        // netstacks and the TUN would disagree on the segment size budget.
        assert_eq!(
            DEFAULT_OVERLAY_MTU, 1280,
            "overlay MTU must match the TUN device default (tun_config_from_control)"
        );
    }

    /// `Some(n)` must override the TCP window (the memory-vs-throughput knob exit-node operators
    /// reach for), reaching the config that both netstacks are built from.
    #[test]
    fn netstack_config_some_overrides_buffer() {
        let built = netstack_config_from(Some(64 * 1024), None);
        assert_eq!(
            built.tcp_buffer_size,
            64 * 1024,
            "Some(n) must override the TCP buffer size that both netstacks use"
        );
    }

    /// `set_advertise_routes` must feed the wire and the forwarder the IDENTICAL filtered set:
    /// IPv4-only (IPv6 dropped under the IPv6-off posture), deduplicated, order preserved.
    #[test]
    fn filter_advertise_routes_keeps_v4_dedups_drops_v6() {
        let v4a: ipnet::IpNet = "10.0.0.0/24".parse().unwrap();
        let v4b: ipnet::IpNet = "192.168.1.0/24".parse().unwrap();
        let v6: ipnet::IpNet = "2001:db8::/32".parse().unwrap();

        // Mixed input with a duplicate v4 and a v6 prefix.
        let out = filter_advertise_routes(vec![v4a, v6, v4b, v4a]);

        assert_eq!(
            out,
            vec![v4a, v4b],
            "v6 dropped, duplicate v4 collapsed, first-occurrence order preserved"
        );

        // Split-default /1 and forbidden host-local / infra prefixes are dropped.
        let blocked: Vec<ipnet::IpNet> = [
            "0.0.0.0/1",
            "128.0.0.0/1",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "100.100.100.200/32",
            "100.64.0.0/10",
            "10.0.0.0/8",
        ]
        .into_iter()
        .map(|s| s.parse().unwrap())
        .collect();
        assert_eq!(
            filter_advertise_routes(blocked),
            vec!["10.0.0.0/8".parse().unwrap()]
        );
    }

    /// An all-IPv6 request filters to empty (we never advertise a route we won't forward) rather
    /// than erroring — clearing the advertised set is a legitimate outcome.
    #[test]
    fn filter_advertise_routes_all_v6_is_empty() {
        let v6: ipnet::IpNet = "2001:db8::/32".parse().unwrap();
        assert!(filter_advertise_routes(vec![v6]).is_empty());
    }

    /// `compose_advertised_routes` folds the exit-node default-route pair onto the filtered subnet routes
    /// when (and only when) the exit-node flag is set — so `set_advertise_routes` and
    /// `set_advertise_exit_node` compose. The two preferences are independent.
    #[test]
    fn compose_advertised_routes_folds_exit_node() {
        let subnet: ipnet::IpNet = "10.0.0.0/24".parse().unwrap();
        let default_v4: ipnet::IpNet = "0.0.0.0/0".parse().unwrap();
        let default_v6: ipnet::IpNet = "::/0".parse().unwrap();

        // Exit node off: just the (filtered) subnet routes.
        assert_eq!(
            compose_advertised_routes(vec![subnet], false),
            vec![subnet],
            "exit-node off ⇒ no default route"
        );
        // Exit node on: subnet routes PLUS the default-route pair.
        assert_eq!(
            compose_advertised_routes(vec![subnet], true),
            vec![subnet, default_v4, default_v6],
            "exit-node on ⇒ 0.0.0.0/0 + ::/0 appended"
        );
        // Exit node on with NO subnet routes: just the default route.
        assert_eq!(
            compose_advertised_routes(vec![], true),
            vec![default_v4, default_v6],
            "exit-node alone advertises only the default-route pair"
        );
        // Idempotent: an explicit 0.0.0.0/0 already in the routes isn't duplicated by the fold.
        assert_eq!(
            compose_advertised_routes(vec![default_v4], true),
            vec![default_v4, default_v6],
            "the exit-node fold dedups against an explicit default route"
        );
    }

    /// A `HandlerError` from the logout RPC carries the real `LogoutError` and must pass through
    /// verbatim. An `Internal(_)` payload (distinct from the `_ => NetworkError` fallback) makes the
    /// passthrough observable.
    #[test]
    fn flatten_logout_send_err_handler_error_passes_through() {
        let inner = ts_control::LogoutError::Internal(ts_control::LogoutInternalErrorKind::Http);
        assert!(matches!(inner, ts_control::LogoutError::Internal(_)));
        let e: actor::SendError<control_runner::Logout, ts_control::LogoutError> =
            actor::SendError::HandlerError(inner.clone());
        assert_eq!(flatten_logout_send_err(e), inner);
    }

    /// A non-handler send failure (actor stopped) is a delivery problem, not a logout result, and
    /// collapses to a transient `NetworkError` (logout is idempotent, so a retry is safe).
    #[test]
    fn flatten_logout_send_err_actor_stopped_is_network_error() {
        let e: actor::SendError<control_runner::Logout, ts_control::LogoutError> =
            actor::SendError::ActorStopped;
        assert_eq!(
            flatten_logout_send_err(e),
            ts_control::LogoutError::NetworkError
        );
    }

    #[test]
    fn build_whois_for_self_node_matches_single_ip_and_rejects_subnet_or_other_ip() {
        let node = ts_control::Node {
            id: 1,
            stable_id: ts_control::StableNodeId("self-1".to_owned()),
            hostname: "router-a".to_owned(),
            user_id: 7,
            tailnet: Some("tailnet.example.net".to_owned()),
            tags: vec!["tag:home".to_owned()],
            addresses: vec![
                "100.64.0.1/32".parse().unwrap(),
                "fd7a:115c:a1e0::1/128".parse().unwrap(),
            ],
            tailnet_address: ts_control::TailnetAddress {
                ipv4: "100.64.0.1/32".parse().unwrap(),
                ipv6: "fd7a:115c:a1e0::1/128".parse().unwrap(),
            },
            node_key: ts_keys::NodePublicKey::from([9u8; 32]),
            node_key_expiry: None,
            expired: false,
            online: Some(true),
            last_seen: None,
            machine_key: None,
            disco_key: None,
            accepted_routes: vec!["192.168.10.0/24".parse().unwrap()],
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
        let prof = ts_control::UserProfile {
            id: 7,
            login_name: "admin@example.com".to_owned(),
            display_name: None,
            groups: vec!["group:ops".to_owned()],
        };

        // Self v4/v6 single IPs resolve.
        let v4_who = build_whois_for_self_node(
            node.clone(),
            Some(prof.clone()),
            &[],
            "100.64.0.1".parse().unwrap(),
        )
        .expect("self IPv4 should resolve");
        assert_eq!(v4_who.node.hostname, "router-a");
        assert_eq!(v4_who.user().as_deref(), Some("admin@example.com"));
        assert_eq!(v4_who.user_groups(), ["group:ops"]);

        assert!(
            build_whois_for_self_node(
                node.clone(),
                Some(prof.clone()),
                &[],
                "fd7a:115c:a1e0::1".parse().unwrap(),
            )
            .is_some()
        );

        // Peer IP and self advertised LAN IP must NOT match self single-IP ownership.
        assert!(
            build_whois_for_self_node(
                node.clone(),
                Some(prof.clone()),
                &[],
                "100.64.0.2".parse().unwrap(),
            )
            .is_none()
        );
        assert!(
            build_whois_for_self_node(
                node.clone(),
                Some(prof),
                &[],
                "192.168.10.1".parse().unwrap()
            )
            .is_none()
        );

        // `[H-04]`: `peer_whois_caps` must evaluate `src = peer_ip -> dst = self_ip` and check
        // `peer_node.has_node_attr`, never granting reverse (`self -> peer`) or `self_node` attrs!
        let mut self_n = node.clone();
        self_n
            .cap_map
            .insert("cap/self-only".to_owned(), Vec::new());
        let mut peer_n = node;
        peer_n.tailnet_address.ipv4 = "100.64.0.2/32".parse().unwrap();
        peer_n.addresses = vec!["100.64.0.2/32".parse().unwrap()];
        peer_n
            .cap_map
            .insert("cap/peer-attr".to_owned(), Vec::new());

        let grants = vec![
            ts_packetfilter::serde_state::CapGrant {
                src_pfxs: vec!["100.64.0.1/32".parse().unwrap()],
                src_node_caps: vec!["cap/self-only".to_owned()],
                dst_pfxs: vec!["100.64.0.2/32".parse().unwrap()],
                caps: [("example.com/admin".to_owned(), vec!["true".to_owned()])].into(),
            },
            ts_packetfilter::serde_state::CapGrant {
                src_pfxs: Vec::new(),
                src_node_caps: vec!["cap/peer-attr".to_owned()],
                dst_pfxs: vec!["100.64.0.1/32".parse().unwrap()],
                caps: [("example.com/viewer".to_owned(), vec!["1".to_owned()])].into(),
            },
        ];
        let got = peer_whois_caps(&grants, &peer_n, "100.64.0.2".parse().unwrap(), &self_n);
        assert!(!got.contains_key("example.com/admin"));
        assert_eq!(got.get("example.com/viewer"), Some(&vec!["1".to_owned()]));
    }
}
