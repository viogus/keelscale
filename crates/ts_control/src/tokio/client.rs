use alloc::{collections::BTreeMap, sync::Arc};

use futures_util::{Stream, StreamExt};
use tokio::{
    sync::{Semaphore, broadcast, mpsc, watch},
    task::JoinSet,
};
use tokio_stream::wrappers::errors::BroadcastStreamRecvError;
use ts_http_util::{BytesBody, Http2};
use url::Url;

use crate::{
    ControlDialer, Error,
    map_request_builder::MapRequestBuilder,
    tokio::{
        map_stream::{StateUpdate, map_frames_with_watchdog, send_map_request},
        map_watchdog::{MapPollWatchdog, PollPhase},
        netmap_cache::NetmapCache,
        ping::{MAX_INFLIGHT_HEAD_PINGS, RecentPingUrls, dispatch_map_ping},
    },
};

/// The owned, run-loop-local mirror of the node's state that changes at runtime (its `NetInfo`,
/// endpoints, routes and hostname), carried across every map request the way Go's
/// `control/controlclient.Direct` keeps `netinfo`, `endpoints` and `hostinfo`.
///
/// Go keeps one persistent `c.netinfo`, mutates it incrementally (`SetNetInfo`), and attaches its
/// **whole** clone to every register/map request (`hostInfoLocked`: `hi.NetInfo = c.netinfo.Clone()`).
/// The fork instead builds a fresh `MapRequestBuilder` per command, so without a carried mirror each
/// request would carry only the one NetInfo facet that command knows about — and because every
/// `NetInfo` field is `skip_serializing_if = "Option::is_none"`, an omitted field is wire-absent and
/// decodes to its zero value at control. A `SetEndpoints` request carrying only `working_udp` would
/// therefore arrive with `PreferredDERP` absent → 0, transiently nulling the home region control had
/// stored. Carrying the full set on every request (this struct) is the only correct, Go-faithful
/// shape. Owned (not a borrowed `NetInfo<'a>`) so it can outlive a single `run_once` and survive
/// reconnects, exactly as `c.netinfo` survives Go's poll restarts.
///
/// All-`None` (the initial state, before any signal) applies nothing to the builder, so a node that
/// has not yet learned anything sends no `NetInfo` at all — byte-identical to the prior behavior.
///
/// The last advertised endpoints ride along for the same reason, although they are not part of
/// `NetInfo`: Go attaches `c.endpoints` to every map request too
/// (`control/controlclient/direct.go:1048-1104`).
///
/// So do the routes and hostname set at runtime. Control replaces a node's Hostinfo wholesale with
/// each non-streaming update, so a request that rebuilt them from the start-up `config` would revert
/// a runtime `SetRoutableIPs` or `SetHostname` at control. Go builds every request's Hostinfo from
/// one current `c.hostinfo` (`hostInfoLocked`, `control/controlclient/direct.go:575-579`), which
/// `SetHostinfo` replaces (`direct.go:441-457`). That includes the register request sent on every
/// reconnect (`doLogin`, `direct.go:644`).
#[derive(Debug, Clone, Default)]
pub(super) struct CarriedNodeState {
    /// Smoothed home DERP region (Go `NetInfo.PreferredDERP`), set by `SetDerpHomeRegion`.
    preferred_derp: Option<ts_derp::RegionId>,
    /// Per-region DERP latency map (Go `NetInfo.DERPLatency`), set by `SetDerpHomeRegion`.
    derp_latency: Option<BTreeMap<String, f64>>,
    /// Whether UDP works (a STUN reflexive was learned) — Go `NetInfo.WorkingUDP`. Set by
    /// `SetEndpoints` from the advertised endpoint set.
    working_udp: Option<bool>,
    /// Whether the NAT maps the socket to different reflexive addr:ports per destination (symmetric
    /// NAT) — Go `NetInfo.MappingVariesByDestIP`. Set by `SetEndpoints`.
    mapping_varies_by_dest_ip: Option<bool>,
    /// The port-mapping facets (Go `NetInfo.UPnP`/`PMP`/`PCP`/`HavePortMap`), set by
    /// `SetEndpoints` when the runtime runs a port mapper. `None` (no port mapper) sends none of
    /// them, like Go without a portmapper.
    port_map: Option<crate::PortMapFacets>,
    /// The endpoints from the last `SetEndpoints` (Go `MapRequest.Endpoints`/`EndpointTypes`),
    /// empty until the first one. Control treats a map request with `OmitPeers`, without `Stream`
    /// and without `ReadOnly` as an endpoint update (tailcfg `MapRequest.OmitPeers`), so such a
    /// request without them clears the node's endpoints. A peer that starts from a fresh netmap
    /// then has no candidate to ping, and Go sends a `CallMeMaybe` only after a ping
    /// (`wgengine/magicsock/endpoint.go:1446-1462`), so it cannot start a direct path to us.
    endpoints: Vec<ts_control_serde::Endpoint>,
    /// The routes from the last `SetRoutableIPs` (Go `Hostinfo.RoutableIPs`). `None` until the
    /// first one, which sends `config.advertised_routes()`; `Some` of an empty list withdraws them
    /// all.
    routes: Option<Vec<ipnet::IpNet>>,
    /// The hostname from the last `SetHostname` (Go `Hostinfo.Hostname`). `None` until the first
    /// one, which sends `config.hostname`.
    hostname: Option<String>,
    /// Runtime `Hostinfo.PeerRelay` override from `SetPeerRelay`, if updated mid-session.
    peer_relay: Option<bool>,
}

impl CarriedNodeState {
    /// Record a `SetEndpoints`: the endpoints and the NAT facets that come with them. Both ride on
    /// every later request, including those after a reconnect, so endpoints whose own request was
    /// lost are sent again.
    fn set_endpoints(
        &mut self,
        endpoints: Vec<ts_control_serde::Endpoint>,
        stun: crate::StunFacts,
        port_map: Option<crate::PortMapFacets>,
    ) {
        self.working_udp = Some(stun.working_udp);
        self.mapping_varies_by_dest_ip = Some(stun.mapping_varies);
        self.port_map = port_map;
        self.endpoints = endpoints;
    }

    /// Set the node's current routes and hostname on a [`MapRequestBuilder`]: the runtime ones when
    /// set, else the start-up ones from `config`. Then [`apply`](Self::apply) the rest. Every map
    /// request is built through here, so none of them reverts a runtime change at control.
    fn apply_hostinfo<'a>(
        &'a self,
        builder: MapRequestBuilder<'a>,
        config: &'a crate::Config,
    ) -> MapRequestBuilder<'a> {
        let mut builder = builder
            .routable_ips(self.current_routes(config))
            .peer_relay(self.current_peer_relay(config));
        if let Some(hostname) = self.current_hostname(config) {
            builder = builder.hostname(hostname);
        }
        self.apply(builder)
    }

    /// Whether this node currently advertises `Hostinfo.PeerRelay`.
    pub(super) fn current_peer_relay(&self, config: &crate::Config) -> bool {
        self.peer_relay
            .unwrap_or_else(|| !config.effective_relay_server_ports().is_empty())
    }

    /// The node's current routes: those from the last `SetRoutableIPs`, else the start-up ones.
    pub(super) fn current_routes(&self, config: &crate::Config) -> Vec<ipnet::IpNet> {
        match &self.routes {
            Some(routes) => routes.clone(),
            None => config.advertised_routes(),
        }
    }

    /// The node's current hostname: the one from the last `SetHostname`, else the start-up one.
    pub(super) fn current_hostname<'a>(&'a self, config: &'a crate::Config) -> Option<&'a str> {
        self.hostname.as_deref().or(config.hostname.as_deref())
    }

    /// Apply the carried NetInfo and endpoints to a [`MapRequestBuilder`], setting only the `Some`
    /// facets. An all-`None` carried state with no endpoints is a no-op (leaves
    /// `host_info.net_info == None`, wire-identical to sending no NetInfo). Called on EVERY map
    /// request so NetInfo and endpoints are always whole, never partial.
    fn apply<'a>(&'a self, mut builder: MapRequestBuilder<'a>) -> MapRequestBuilder<'a> {
        if let Some(derp) = self.preferred_derp {
            builder = builder.preferred_derp(derp);
        }
        if let Some(latencies) = &self.derp_latency {
            builder = builder.derp_latencies(latencies.iter().map(|(k, v)| (k.as_str(), *v)));
        }
        if let Some(working_udp) = self.working_udp {
            builder = builder.working_udp(working_udp);
        }
        if let Some(varies) = self.mapping_varies_by_dest_ip {
            builder = builder.mapping_varies_by_dest_ip(varies);
        }
        if let Some(pm) = self.port_map {
            if let Some(v) = pm.upnp {
                builder = builder.upnp(v);
            }
            if let Some(v) = pm.pmp {
                builder = builder.pmp(v);
            }
            if let Some(v) = pm.pcp {
                builder = builder.pcp(v);
            }
            // Go's `HavePortMap` is `omitzero`: false is never on the wire.
            if pm.have_port_map {
                builder = builder.have_port_map(true);
            }
        }
        builder.endpoints(self.endpoints.iter().copied())
    }
}

/// A client to communicate with control.
#[derive(Debug)]
pub struct AsyncControlClient {
    base_url: Url,
    state_tx: broadcast::Sender<Arc<StateUpdate>>,
    command_tx: mpsc::Sender<Command>,
    connected_rx: watch::Receiver<bool>,
    lagged_notify: Arc<tokio::sync::Notify>,
    _tasks: JoinSet<()>,
}

impl AsyncControlClient {
    /// Check whether it is possible to login with the given config, node keys, and auth
    /// key.
    pub async fn check_auth(
        config: &crate::Config,
        node_keys: &ts_keys::NodeState,
        auth_key: Option<&str>,
        followup: Option<&Url>,
    ) -> Result<(), Error> {
        Self::check_auth_with_expiry(config, node_keys, auth_key, followup)
            .await
            .map(|_| ())
    }

    /// [`check_auth`](Self::check_auth) returning `Ok(node_key_expired)` from control's
    /// `RegisterResponse`, allowing startup with an explicit `--auth-key` on an already-expired
    /// node to detect `NodeKeyExpired: true` and rotate cleanly.
    pub async fn check_auth_with_expiry(
        config: &crate::Config,
        node_keys: &ts_keys::NodeState,
        auth_key: Option<&str>,
        followup: Option<&Url>,
    ) -> Result<bool, Error> {
        let control_url = &config.server_url;

        let h2_client = crate::tokio::connect(
            control_url,
            &node_keys.machine_keys,
            config.allow_http_key_fetch,
        )
        .await?;

        const CONTROL_STARTUP_REGISTER_TIMEOUT: core::time::Duration =
            core::time::Duration::from_secs(20);

        let default_carried = CarriedNodeState::default();
        let register_fut = crate::tokio::register_with_expiry(
            config,
            &default_carried,
            control_url,
            auth_key,
            followup,
            node_keys,
            &h2_client,
        );
        let expired = if followup.is_some() {
            register_fut.await?
        } else {
            tokio::time::timeout(CONTROL_STARTUP_REGISTER_TIMEOUT, register_fut)
                .await
                .map_err(|_| {
                    tracing::error!(%control_url, "non-interactive control register probe timed out");
                    Error::NetworkError(crate::Operation::Registration)
                })??
        };

        Ok(expired)
    }

    /// Probe `/machine/register` and return the structured [`crate::AuthProbe`] outcome
    /// (`authorized`, `node_key_expired`, `auth_url`), preserving `node_key_expired` even when
    /// control also returns an interactive `AuthURL`.
    pub async fn check_auth_probe(
        config: &crate::Config,
        node_keys: &ts_keys::NodeState,
        auth_key: Option<&str>,
        followup: Option<&Url>,
    ) -> Result<crate::tokio::AuthProbe, Error> {
        const CONTROL_STARTUP_REGISTER_TIMEOUT: core::time::Duration =
            core::time::Duration::from_secs(20);

        let control_url = &config.server_url;

        let h2_client = crate::tokio::connect(
            control_url,
            &node_keys.machine_keys,
            config.allow_http_key_fetch,
        )
        .await?;

        let default_carried = CarriedNodeState::default();
        let probe_fut = crate::tokio::register_probe(
            config,
            &default_carried,
            control_url,
            auth_key,
            followup,
            node_keys,
            &h2_client,
        );
        let probe = if followup.is_some() {
            probe_fut.await?
        } else {
            tokio::time::timeout(CONTROL_STARTUP_REGISTER_TIMEOUT, probe_fut)
                .await
                .map_err(|_| {
                    tracing::error!(%control_url, "non-interactive control register_probe timed out");
                    Error::NetworkError(crate::Operation::Registration)
                })??
        };

        Ok(probe)
    }

    /// Connects to the control plane, registers this Tailscale node, and starts handling the
    /// message stream from control.
    ///
    /// The second element of the return value is a netmap stream which started listening
    /// _before_ the client connected, i.e. it will not miss any updates from control.
    ///
    /// `auth_url_tx` is the embedder-owned "current pending re-auth URL" cell: if the live
    /// map-poll loop hits a mid-session re-auth (control returns
    /// [`MachineNotAuthorized`](crate::Error::MachineNotAuthorized) on a re-register because the
    /// node key expired or was revoked), `run` publishes that URL here without tearing the loop
    /// down, so the embedder can prompt the user to re-authorize while registration keeps retrying.
    /// The caller creates the channel and keeps the [`Receiver`](watch::Receiver) (this crate must
    /// not depend on the embedder's device-state types, so the cell carries a bare `Option<Url>`).
    #[tracing::instrument(skip_all, fields(control_url = %config.server_url))]
    pub async fn connect(
        config: &crate::Config,
        node_keys: &ts_keys::NodeState,
        auth_key: Option<&str>,
        auth_url_tx: watch::Sender<Option<Url>>,
    ) -> Result<
        (
            Self,
            impl Stream<Item = Arc<StateUpdate>> + Send + Sync + use<>,
        ),
        Error,
    > {
        Self::connect_with_key_sinks(config, node_keys, auth_key, auth_url_tx, None).await
    }

    /// [`connect`](Self::connect) with optional [`KeyRotationSinks`] notified whenever the node
    /// key rotates (`persist`) or control accepts a rotated/anchored node key (`active_node_key`
    /// and `persist`).
    #[tracing::instrument(skip_all, fields(control_url = %config.server_url))]
    pub async fn connect_with_key_sinks(
        config: &crate::Config,
        node_keys: &ts_keys::NodeState,
        auth_key: Option<&str>,
        auth_url_tx: watch::Sender<Option<Url>>,
        key_sinks: Option<KeyRotationSinks>,
    ) -> Result<
        (
            Self,
            impl Stream<Item = Arc<StateUpdate>> + Send + Sync + use<>,
        ),
        Error,
    > {
        Self::connect_with_sinks_and_reauth(
            config,
            node_keys,
            auth_key,
            auth_key,
            auth_url_tx,
            key_sinks,
        )
        .await
    }

    /// [`connect_with_key_sinks`](Self::connect_with_key_sinks) splitting the initial bring-up
    /// `initial_auth_key` (omitted when an earlier `check_auth` already registered this node key)
    /// from `reauth_auth_key` (retained for a future expiry-triggered node-key rotation).
    #[tracing::instrument(skip_all, fields(control_url = %config.server_url))]
    pub async fn connect_with_sinks_and_reauth(
        config: &crate::Config,
        node_keys: &ts_keys::NodeState,
        initial_auth_key: Option<&str>,
        reauth_auth_key: Option<&str>,
        auth_url_tx: watch::Sender<Option<Url>>,
        key_sinks: Option<KeyRotationSinks>,
    ) -> Result<
        (
            Self,
            impl Stream<Item = Arc<StateUpdate>> + Send + Sync + use<>,
        ),
        Error,
    > {
        let control_url = &config.server_url;
        let mut tasks = JoinSet::new();
        let mut node_keys = node_keys.clone();

        let h2_client = crate::tokio::connect(
            control_url,
            &node_keys.machine_keys,
            config.allow_http_key_fetch,
        )
        .await?;
        tracing::info!("connected to control, registering");

        const CONTROL_STARTUP_REGISTER_TIMEOUT: core::time::Duration =
            core::time::Duration::from_secs(20);
        tokio::time::timeout(
            CONTROL_STARTUP_REGISTER_TIMEOUT,
            crate::tokio::register(
                config,
                &CarriedNodeState::default(),
                control_url,
                initial_auth_key,
                None,
                &node_keys,
                &h2_client,
            ),
        )
        .await
        .map_err(|_| {
            tracing::error!(%control_url, "initial control /machine/register timed out");
            Error::NetworkError(crate::Operation::Registration)
        })??;

        let had_old_node_key =
            node_keys.old_node_key.is_some() || node_keys.old_node_private_key.is_some();
        node_keys.clear_old_node_key();
        if let Some(ref sinks) = key_sinks {
            sinks.notify_confirmed(&node_keys, had_old_node_key);
        }

        tracing::info!("registered, starting netmap stream");

        let (state_tx, state_rx) = broadcast::channel(256);
        let (command_tx, command_rx) = mpsc::channel(32);
        let (connected_tx, connected_rx) = watch::channel(false);
        let lagged_notify = Arc::new(tokio::sync::Notify::new());

        tasks.spawn({
            let state_tx = state_tx.clone();
            let control_url = control_url.clone();
            let auth_key = reauth_auth_key.map(|k| zeroize::Zeroizing::new(k.to_owned()));
            let config = config.clone();
            let lagged_notify = Arc::clone(&lagged_notify);

            async move {
                run_with_lag_notify(
                    state_tx,
                    command_rx,
                    control_url.clone(),
                    node_keys,
                    auth_key,
                    config,
                    auth_url_tx,
                    connected_tx,
                    key_sinks,
                    Some(lagged_notify),
                )
                .await
            }
        });

        let lagged_notify_ret = Arc::clone(&lagged_notify);
        Ok((
            Self {
                base_url: control_url.clone(),
                state_tx,
                command_tx,
                connected_rx,
                lagged_notify: lagged_notify_ret,
                _tasks: tasks,
            },
            netmap_stream_with_lag_notify(state_rx, Some(lagged_notify)),
        ))
    }

    /// Whether the current map poll has received a response and has not disconnected.
    /// Reconnection attempts and registration do not count until a map response arrives.
    pub fn is_connected(&self) -> bool {
        self.connected_rx.has_changed().is_ok() && *self.connected_rx.borrow()
    }

    /// Set the DERP home region for this node.
    #[tracing::instrument(skip_all, fields(map_url = %self.map_url(), %region_id), level = "trace")]
    pub async fn set_home_region<'c>(
        &mut self,
        region_id: ts_derp::RegionId,
        latencies: impl IntoIterator<Item = (&'c str, f64)>,
    ) {
        tracing::trace!(region = %region_id, "reporting home derp to control server");

        if let Err(e) = self
            .command_tx
            .send(Command::SetDerpHomeRegion {
                id: region_id,
                latencies: latencies
                    .into_iter()
                    .map(|(name, sample)| (name.to_owned(), sample))
                    .collect(),
            })
            .await
        {
            tracing::error!(error = %e, "setting home derp region");
        }
    }

    /// Advertise this node's magicsock UDP endpoints (ip:port candidates) to the control server
    /// so peers can learn where to attempt direct connections, with the NetInfo facts that go with
    /// them: `stun` (computed from the reflexive set before de-duplication) and `port_map` (`None`
    /// when no port mapper runs).
    #[tracing::instrument(skip_all, fields(map_url = %self.map_url(), n_endpoints), level = "trace")]
    pub async fn set_endpoints(
        &mut self,
        endpoints: Vec<ts_control_serde::Endpoint>,
        stun: crate::StunFacts,
        port_map: Option<crate::PortMapFacets>,
    ) {
        tracing::Span::current().record("n_endpoints", endpoints.len());
        tracing::trace!("reporting magicsock endpoints to control server");

        if let Err(e) = self
            .command_tx
            .send(Command::SetEndpoints {
                endpoints,
                stun,
                port_map,
            })
            .await
        {
            tracing::error!(error = %e, "setting endpoints");
        }
    }

    /// Re-advertise this node's routable IP prefixes (`Hostinfo.RoutableIPs`) to control mid-session
    /// — the wire half of a runtime `set_advertise_routes`. `routes` is the final advertised set
    /// (already filtered); it is sent on the live map-poll connection without tearing down the
    /// long-poll, exactly like [`set_endpoints`](Self::set_endpoints).
    #[tracing::instrument(skip_all, fields(map_url = %self.map_url(), n_routes = routes.len()), level = "trace")]
    pub async fn set_routable_ips(&mut self, routes: Vec<ipnet::IpNet>) {
        tracing::trace!("reporting routable IPs to control server");

        if let Err(e) = self
            .command_tx
            .send(Command::SetRoutableIPs { routes })
            .await
        {
            tracing::error!(error = %e, "setting routable IPs");
        }
    }

    /// Update this node's `Hostinfo.Hostname` to `hostname` at control mid-session — the wire half of
    /// a runtime `set_hostname`. Sent on the live map-poll connection without tearing down the
    /// long-poll, exactly like [`set_routable_ips`](Self::set_routable_ips).
    #[tracing::instrument(skip_all, fields(map_url = %self.map_url()), level = "trace")]
    pub async fn set_hostname(&mut self, hostname: String) {
        tracing::trace!("reporting hostname to control server");

        if let Err(e) = self
            .command_tx
            .send(Command::SetHostname { hostname })
            .await
        {
            tracing::error!(error = %e, "setting hostname");
        }
    }

    /// Update this node's `Hostinfo.PeerRelay` flag at control mid-session without reconnecting.
    #[tracing::instrument(skip_all, fields(map_url = %self.map_url(), enabled), level = "trace")]
    pub async fn set_peer_relay(&mut self, enabled: bool) {
        if let Err(e) = self
            .command_tx
            .send(Command::SetPeerRelay { enabled })
            .await
        {
            tracing::error!(error = %e, "setting peer_relay");
        }
    }

    /// Request a node-key re-authentication on the live map-poll loop (Go `doLogin`): the loop
    /// rotates its node key (recording the prior key as `OldNodeKey`) and re-registers with the
    /// stored auth key, recovering a node whose key expired without tearing down the connection.
    ///
    /// Send this when control reports the self-node's key has expired (the runtime's
    /// `Reauthenticating` decision; `ts_control` cannot name the runtime's `DeviceState`). Best-effort
    /// like the `set_*` commands: if the channel is closed (the run loop ended) the error is logged
    /// and dropped — the runtime's terminal-state handling owns the final outcome.
    #[tracing::instrument(skip_all, fields(map_url = %self.map_url()))]
    pub async fn reauth(&mut self) {
        tracing::info!("requesting node-key reauth on the live map-poll loop");

        if let Err(e) = self.command_tx.send(Command::Reauth).await {
            // A closed channel here is a benign teardown race (the run loop already ended), so the
            // error is logged and dropped — the runtime's terminal-state handling owns the final
            // outcome. `debug!`, not `error!`: this is expected at shutdown, not a fault.
            tracing::debug!(error = %e, "requesting reauth");
        }
    }

    /// Construct the URL that should be used to fetch the netmap.
    pub fn map_url(&self) -> Url {
        self.base_url
            .join("machine/map")
            .expect("map_url was parsed without issue before")
    }

    /// Get a stream of all netmap updates.
    pub fn netmap_stream(&self) -> impl Stream<Item = Arc<StateUpdate>> + Send + Sync + use<> {
        netmap_stream_with_lag_notify(
            self.state_tx.subscribe(),
            Some(Arc::clone(&self.lagged_notify)),
        )
    }
}

/// A command sent to the live map-poll [`run`] loop over the [`AsyncControlClient`] command
/// channel. Most variants are a "set X on the next map request" mutation (each mirrors a
/// control-side field a side MapRequest carries); [`Reauth`](Command::Reauth) is the exception — it
/// drives a node-key rotation + re-register (Go `doLogin`), so it cannot be a side request and is
/// propagated up to [`run`] (which owns the key state) instead of handled in `run_once`.
#[derive(Debug)]
pub enum Command {
    SetDerpHomeRegion {
        id: ts_derp::RegionId,
        latencies: BTreeMap<String, f64>,
    },
    SetEndpoints {
        endpoints: Vec<ts_control_serde::Endpoint>,
        /// `WorkingUDP` / `MappingVariesByDestIP`, from the reflexive set.
        stun: crate::StunFacts,
        /// `UPnP` / `PMP` / `PCP` / `HavePortMap`, or `None` without a port mapper.
        port_map: Option<crate::PortMapFacets>,
    },
    /// Re-advertise this node's routable IP prefixes (`Hostinfo.RoutableIPs`) mid-session — the wire
    /// half of a runtime `set_advertise_routes`. The routes travel IN the command (not read from the
    /// run-loop's frozen `config` clone), already filtered to the final advertised set the caller
    /// wants control to see.
    /// Every later map request carries these routes too, including those after a reconnect.
    SetRoutableIPs { routes: Vec<ipnet::IpNet> },
    /// Update this node's `Hostinfo.Hostname` mid-session — the wire half of a runtime
    /// `set_hostname`. The hostname travels IN the command (the run-loop's `config` clone is frozen,
    /// so a runtime change can only reach here through the command). Hostname is display-only, so
    /// there is no local/dataplane half; control reflects the new name on the next netmap. Every
    /// later map request carries it too, including those after a reconnect.
    SetHostname { hostname: String },
    /// Update `Hostinfo.PeerRelay` mid-session (`keel set --relay-server-port`).
    SetPeerRelay { enabled: bool },
    /// Re-authenticate after a node-key expiry: rotate the node key (recording the prior key as
    /// `OldNodeKey`) and re-register over the live connection, mirroring Go's `doLogin` (a fresh node
    /// key re-registered against `/machine/register` with the stored auth key). Carries no fields —
    /// the rotation acts on the loop's owned key state. Unlike the `Set*` variants this cannot be
    /// applied as a side MapRequest in `run_once` (which only borrows the keys `&`): `run_once` breaks
    /// its poll loop and signals reauth back to [`run`], which owns the `NodeState` and performs the
    /// rotation, then reconnects immediately (skipping the backoff, as this is an intentional
    /// re-register).
    Reauth,
}

/// Identifies a map-poll session so a reconnect can resume the delta stream instead of
/// cold-restarting. Control assigns the `handle` in the first [`MapResponse`] of a session and
/// stamps each response with a monotonically increasing `seq`; on reconnect we offer the last
/// `(handle, seq)` we processed and control either resumes after `seq` or ignores it and starts a
/// fresh session with a full netmap (both are safe — see [`MapRequestBuilder::map_session`]).
#[derive(Clone, Default)]
struct MapSession {
    handle: String,
    seq: i64,
}

/// Upper bound on the control-supplied session handle we will store/echo. The handle is an opaque
/// token; anything beyond this is rejected to avoid unbounded memory growth and log injection.
const MAX_SESSION_HANDLE_LEN: usize = 256;

/// Advance the resume cursor from a freshly received [`StateUpdate`]. The handle is assigned once
/// (first response of a session); `seq` advances on substantive responses and is 0 on keep-alives.
///
/// If control issues a *new* handle (a fresh session), `seq` is reset to 0 so we never carry a
/// stale cursor from the prior session into the new one. A control-supplied handle that is empty,
/// over [`MAX_SESSION_HANDLE_LEN`], or contains non-`ascii_graphic` bytes is rejected (the cursor
/// is left unchanged) to bound memory and prevent log injection.
fn advance_session(session: &mut MapSession, update: &StateUpdate) {
    if let Some(handle) = &update.session_handle {
        let valid = !handle.is_empty()
            && handle.len() <= MAX_SESSION_HANDLE_LEN
            && handle.bytes().all(|b| b.is_ascii_graphic());
        if valid && *handle != session.handle {
            session.handle = handle.clone();
            session.seq = 0;
        } else if !valid {
            tracing::warn!(
                handle_len = handle.len(),
                "control sent an invalid map-session handle; ignoring it"
            );
        }
    }
    if update.seq != 0 {
        session.seq = update.seq;
    }
}

/// Whether a received [`StateUpdate`] is a **substantive** netmap response (not a bare keep-alive)
/// and so should reset the reconnect backoff. The discriminator is the `KeepAlive` flag, NOT `seq`:
/// `seq` is a map-session resume cursor that is only assigned within a named session and is left `0`
/// on *every* response by a control plane that doesn't implement resumption (e.g. Headscale), so a
/// substantive netmap can legitimately carry `seq == 0` — gating on `seq` would wrongly withhold the
/// reset against such a server and let the backoff climb to its cap against a perfectly healthy
/// control plane. This mirrors Go exactly: its map-poll backoff resets only in `UpdateFullNetmap`
/// (`controlclient/auto.go`), reached only from `HandleNonKeepAliveMapResponse`, while a keep-alive
/// is consumed with `metricMapResponseKeepAlives.Add(1); continue` (`direct.go`) and never resets —
/// classified solely by the `KeepAlive` bool, never by `seq`. So a keep-alive-only-then-close
/// control server escalates the backoff in both Go and this fork rather than pinning it at the
/// bottom.
fn frame_resets_backoff(update: &StateUpdate) -> bool {
    !update.keep_alive && !is_ping_only_frame(update)
}

/// Returns `true` when a frame carries *only* a `PingRequest` (plus optional `ControlTime`), with
/// no session handle or netmap content. Such a frame must not prematurely consume the opening
/// `seen_substantive_frame` slot or synthesize `PeerUpdate::Full([])` if it ever arrives ahead of
/// the first real netmap on a fresh stream.
fn is_ping_only_frame(u: &StateUpdate) -> bool {
    u.ping.is_some()
        && u.session_handle.is_none()
        && u.node.is_none()
        && u.derp.is_none()
        && u.peer_update.is_none()
        && u.peer_patches.is_empty()
        && u.user_profiles.is_empty()
        && u.packetfilter.is_none()
        && u.cap_grants.is_none()
        && !u.packetfilter_overflow
        && !u.cap_grants_overflow
        && u.pop_browser_url.is_none()
        && u.dial_plan.is_none()
        && u.dns_config.is_none()
        && u.online_change.is_empty()
        && u.peer_seen_change.is_empty()
        && u.health.is_none()
        && u.display_messages.is_empty()
}

fn is_empty_keep_alive_frame(u: &StateUpdate) -> bool {
    u.keep_alive
        && u.control_time.is_none()
        && u.ping.is_none()
        && u.session_handle.is_none()
        && u.node.is_none()
        && u.derp.is_none()
        && u.peer_update.is_none()
        && u.peer_patches.is_empty()
        && u.user_profiles.is_empty()
        && u.packetfilter.is_none()
        && u.cap_grants.is_none()
        && !u.packetfilter_overflow
        && !u.cap_grants_overflow
        && u.pop_browser_url.is_none()
        && u.dial_plan.is_none()
        && u.dns_config.is_none()
        && u.online_change.is_empty()
        && u.peer_seen_change.is_empty()
        && u.health.is_none()
        && u.display_messages.is_empty()
}

/// Reconnect backoff for the map-poll loop, mirroring Go's `util/backoff` (the schedule
/// `controlclient`'s `mapRoutine` uses): the delay grows as `n²·10ms`, is capped at
/// [`MAP_BACKOFF_MAX`], and is jittered to a uniform `[0.5×, 1.5×)` to avoid a thundering herd of
/// clients reconnecting in lock-step against a control server that just came back. `n` increments
/// on each consecutive failed poll and resets to 0 once a poll has delivered a **substantive**
/// (non-keep-alive) netmap response, so a flaky control plane is retried with increasing spacing
/// instead of a flat 2 Hz storm (or, on the clean-EOF path, an unthrottled hot loop).
///
/// This is the same shape as `ts_runtime`'s `DerpBackoff`; it is duplicated here (rather than
/// shared) because `ts_control` is an upstream crate that cannot depend on `ts_runtime`, and the
/// cap differs (Go passes `30*time.Second` to `NewBackoff` for `mapRoutine`, vs `5s` for the DERP
/// readers).
///
/// Reset granularity matches Go: a bare keep-alive does **not** reset the schedule. Go resets its
/// map-poll backoff only in `UpdateFullNetmap` (`controlclient/auto.go` `bo.Reset()`), which is
/// reached only from `HandleNonKeepAliveMapResponse`; a keep-alive frame is consumed with
/// `metricMapResponseKeepAlives.Add(1); continue` (`direct.go`) and never touches the backoff, after
/// which Go runs `bo.BackOff` on the poll's end (a non-paused poll always backs off). So a control
/// server that sends only keep-alives then closes the body escalates the `n²·10ms` schedule in both
/// Go and this fork — it cannot pin the backoff at the bottom. The reset is gated at the receive
/// site on [`frame_resets_backoff`], i.e. the `KeepAlive` flag — NOT on `seq` (which is a resume
/// cursor a non-resuming control plane like Headscale leaves `0` on every response, including real
/// netmaps; gating on `seq` would never reset against such a server). Go relies on the existing
/// machine-key relationship (no max-consecutive-reconnect cap), and so does this fork: a substantive
/// netmap resets and reconnects promptly, a keep-alive-only stream escalates.
#[derive(Debug, Default)]
struct ControlBackoff {
    n: u32,
}

/// Cap on the map-poll reconnect backoff delay (Go `controlclient` passes `30*time.Second` to
/// `NewBackoff` for `mapRoutine`).
const MAP_BACKOFF_MAX: core::time::Duration = core::time::Duration::from_secs(30);

impl ControlBackoff {
    /// Reset the backoff after a poll that actually received a response, so the next failure starts
    /// from the bottom of the schedule again. Crucially this is driven by *receiving a frame*, not
    /// by the poll merely ending: a control server that accepts the request then closes the body
    /// with zero frames never resets, so the clean-EOF path still backs off and escalates.
    fn reset(&mut self) {
        self.n = 0;
    }

    /// The next backoff delay, advancing the counter. `n²·10ms` capped at [`MAP_BACKOFF_MAX`], then
    /// scaled by a random factor in `[0.5, 1.5)` (matching Go's `rand.Float64()+0.5`).
    fn next_delay(&mut self, rng: &mut impl rand::RngExt) -> core::time::Duration {
        // n² growth on a 10ms base, saturating so a long outage can't overflow the multiply.
        let base_ms = u64::from(self.n)
            .saturating_mul(u64::from(self.n))
            .saturating_mul(10);
        let capped = core::time::Duration::from_millis(base_ms).min(MAP_BACKOFF_MAX);
        self.n = self.n.saturating_add(1);
        let factor = rng.random::<f64>() + 0.5;
        capped.mul_f64(factor)
    }
}

/// Decide how long to wait before the next map-poll reconnect, resetting the schedule when the poll
/// made progress. This is the **single, tested site of the load-bearing anti-DoS gate**: a poll
/// that delivered at least one frame (`received_frame`) proves the whole connect→register→poll path
/// works, so it resets the backoff and the next reconnect is immediate (Go resets its backoff on a
/// received netmap); a poll that delivered **zero** frames — a clean-EOF hot-loop, a watchdog kill,
/// or a frame the stream swallowed to `None` — does **not** reset, so a zero-progress control server
/// escalates up the `n²·10ms` schedule instead of being hammered at full speed.
///
/// The gate lives in this named function rather than as a bare `backoff.reset()` buried in the poll
/// loop precisely so it cannot be silently relocated: moving the reset onto the poll-*end* path
/// (e.g. resetting unconditionally on `Ok(())`) would reintroduce the clean-EOF hot loop, and
/// [`reconnect_delay_resets_only_when_a_frame_arrived`] would fail. The reset granularity is
/// observationally identical to resetting the instant a frame arrives: the backoff is only ever
/// read here (after the poll returns), so deferring the reset to this point changes nothing the
/// schedule can observe.
fn reconnect_delay_after_poll(
    received_frame: bool,
    backoff: &mut ControlBackoff,
    rng: &mut impl rand::RngExt,
) -> core::time::Duration {
    if received_frame {
        backoff.reset();
    }
    backoff.next_delay(rng)
}

/// Surface a mid-session re-auth URL to the embedder without disturbing the retry loop.
///
/// On a live map-poll re-register, control returning [`Error::MachineNotAuthorized`] means the
/// node key lapsed (expiry/revoke) and the user must re-authorize at the carried URL. Unlike the
/// initial-registration path (which the runtime's `check_auth` loop already surfaces), the live
/// `run` loop only logs and backs off, dropping the URL — so we publish it into the
/// embedder-owned `auth_url_tx` cell here (→ the runtime maps it to its "needs login" state). The
/// caller still propagates the error so `run` backs off and retries; a later successful
/// re-register clears the state for free (Go's `authRoutine` keeps `urlToVisit` and keeps polling).
///
/// **Only `MachineNotAuthorized` sets the cell.** `MachineNotAuthorized(None)` (no auth URL on
/// offer) maps upstream to [`Error::NeedsMachineAuth`], not this variant, so it correctly does
/// *not* set a (nonexistent) URL. The write is sticky via
/// [`send_if_modified`](watch::Sender::send_if_modified): the cell is updated only when the URL
/// actually differs from its current value, so a re-auth URL that persists across several failed
/// re-register attempts does not thrash the cell or wake the runtime's bridge spuriously.
///
/// Factored out of [`run_once`] so this classify-then-surface decision is unit-testable against a
/// plain `watch` channel without the real network round-trip [`crate::tokio::register`] performs.
fn surface_reauth_url(err: &Error, auth_url_tx: &watch::Sender<Option<Url>>) {
    if let Error::MachineNotAuthorized(url) = err {
        auth_url_tx.send_if_modified(|current| {
            if current.as_ref() == Some(url) {
                false
            } else {
                *current = Some(url.clone());
                true
            }
        });
    }
}

/// Clear any pending re-auth URL (set the cell back to `None`), used when a re-register succeeds or
/// a poll delivers a frame — both prove the node is authorized again so the surfaced URL is stale.
/// Sticky `send_if_modified` so an already-`None` cell never wakes the runtime bridge. Clearing at
/// register-success (rather than only at stream end) is what prevents a recovering poll from leaving
/// a stale `Some(url)` for the bridge to re-read and clobber the netmap's `Running` flip with.
fn clear_reauth_url(auth_url_tx: &watch::Sender<Option<Url>>) {
    auth_url_tx.send_if_modified(|current| {
        if current.is_some() {
            *current = None;
            true
        } else {
            false
        }
    });
}

/// Bounded wait for a durable-storage subscriber to `fsync` a rotated key state before
/// `/machine/register` goes out over the network.
const PERSIST_SYNC_TIMEOUT: core::time::Duration = core::time::Duration::from_secs(2);

const PERSIST_EVER_SUBSCRIBED_BIT: usize = 1;
const PERSIST_SUBSCRIBER_UNIT: usize = 2;

/// Coordination channel allowing [`KeyRotationSinks::notify_rotated`] to wait for a durable-storage
/// watcher (`keelscaled`'s `state.json` writer) to `fsync` a rotated [`ts_keys::PersistState`]
/// before `/machine/register` is sent to control. Zero overhead (`0ms`) when no subscriber is
/// attached.
///
/// Each published snapshot is atomically paired with a monotonically increasing sequence number
/// inside a single `watch` cell, eliminating any race between sequence assignment and snapshot
/// reads or acknowledgements.
#[derive(Clone, Debug)]
pub struct PersistSync {
    /// Packed atomic word: bit 0 (`PERSIST_EVER_SUBSCRIBED_BIT`) latches `1` once any subscriber
    /// attaches, and `state >> 1` holds the active subscriber count (`PERSIST_SUBSCRIBER_UNIT`
    /// per active guard), making `(count == 0, ever_subscribed == true)` strictly unreachable
    /// until all attached subscribers have actually cancelled/dropped.
    subscriber_state: Arc<core::sync::atomic::AtomicUsize>,
    seq_state_tx: watch::Sender<(u64, ts_keys::PersistState)>,
    outcome_tx: watch::Sender<(u64, u64)>,
}

impl Default for PersistSync {
    fn default() -> Self {
        Self::new(ts_keys::PersistState::default())
    }
}

impl PersistSync {
    /// Create an idle [`PersistSync`] seeded with `initial` at sequence `0`.
    pub fn new(initial: ts_keys::PersistState) -> Self {
        let (seq_state_tx, _seq_state_rx) = watch::channel((0u64, initial));
        let (outcome_tx, _outcome_rx) = watch::channel((0u64, 0u64));
        Self {
            subscriber_state: Arc::new(core::sync::atomic::AtomicUsize::new(0)),
            seq_state_tx,
            outcome_tx,
        }
    }

    /// Atomically advance the sequence number and store `snapshot` under one `watch` write lock.
    fn publish(&self, snapshot: ts_keys::PersistState) -> u64 {
        let mut assigned = 0u64;
        self.seq_state_tx.send_modify(|(seq, state)| {
            *seq = seq.saturating_add(1);
            *state = snapshot;
            assigned = *seq;
        });
        assigned
    }

    /// Attach a durable-storage subscriber, returning a sequenced receiver + RAII ack handle.
    pub fn subscribe_synced(&self) -> (PersistSyncedReceiver, PersistAckGuard) {
        let mut rx = self.seq_state_tx.subscribe();
        let mut cur = self
            .subscriber_state
            .load(core::sync::atomic::Ordering::Acquire);
        loop {
            let next = cur
                .checked_add(PERSIST_SUBSCRIBER_UNIT)
                .expect("PersistSync subscriber count overflow")
                | PERSIST_EVER_SUBSCRIBED_BIT;
            match self.subscriber_state.compare_exchange_weak(
                cur,
                next,
                core::sync::atomic::Ordering::AcqRel,
                core::sync::atomic::Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
        if rx.borrow().0 > 0 {
            rx.mark_changed();
        }
        let guard = PersistAckGuard {
            sync: self.clone(),
            cancelled: core::sync::atomic::AtomicBool::new(false),
        };
        (
            PersistSyncedReceiver {
                rx,
                outcome_tx: self.outcome_tx.clone(),
            },
            guard,
        )
    }
}

/// Sequenced [`ts_keys::PersistState`] receiver that atomically reads `(seq, state)` and
/// acknowledges (or negatively acknowledges on I/O failure) the exact sequence number.
#[derive(Clone, Debug)]
pub struct PersistSyncedReceiver {
    rx: watch::Receiver<(u64, ts_keys::PersistState)>,
    outcome_tx: watch::Sender<(u64, u64)>,
}

impl PersistSyncedReceiver {
    /// Wait for the next sequenced [`ts_keys::PersistState`] update.
    pub async fn changed(&mut self) -> Result<(), watch::error::RecvError> {
        self.rx.changed().await
    }

    /// Atomically mark the current value seen and return `(seq, PersistState)`.
    pub fn borrow_and_update(&mut self) -> (u64, ts_keys::PersistState) {
        self.rx.borrow_and_update().clone()
    }

    /// Acknowledge that the snapshot with sequence `seq` has been durably flushed to disk.
    pub fn ack_seq(&self, seq: u64) {
        self.outcome_tx.send_if_modified(|(acked, _)| {
            if *acked < seq {
                *acked = seq;
                true
            } else {
                false
            }
        });
    }

    /// Report that persisting sequence `seq` failed (`ENOSPC` / `EROFS` / I/O error) so any
    /// waiting [`KeyRotationSinks::notify_rotated`] aborts immediately without waiting 2s.
    pub fn nack_seq(&self, seq: u64) {
        self.outcome_tx.send_if_modified(|(_, nacked)| {
            if *nacked < seq {
                *nacked = seq;
                true
            } else {
                false
            }
        });
    }
}

/// RAII handle owned by a durable-storage watcher; dropping or calling [`Self::cancel`] detaches
/// this subscriber idempotently and immediately unblocks any pending [`KeyRotationSinks::notify_rotated`].
#[derive(Debug)]
pub struct PersistAckGuard {
    sync: PersistSync,
    cancelled: core::sync::atomic::AtomicBool,
}

impl PersistAckGuard {
    /// Detach this subscriber immediately (e.g. during daemon shutdown) so any waiting rotation
    /// proceeds without waiting for `PERSIST_SYNC_TIMEOUT`. Idempotent with [`Drop`].
    pub fn cancel(&self) {
        if !self
            .cancelled
            .swap(true, core::sync::atomic::Ordering::AcqRel)
        {
            self.sync.subscriber_state.fetch_sub(
                PERSIST_SUBSCRIBER_UNIT,
                core::sync::atomic::Ordering::AcqRel,
            );
            self.sync.outcome_tx.send_modify(|_| {});
        }
    }
}

impl Drop for PersistAckGuard {
    fn drop(&mut self) {
        self.cancel();
    }
}

/// Runtime channels notified when [`AsyncControlClient`] rotates, confirms, or rolls back
/// `NodeState`.
#[derive(Clone)]
pub struct KeyRotationSinks {
    /// Updated whenever `node_keys` mutates (`rotate_node_key`, `clear_old_node_key`, or
    /// `rollback_node_key`), allowing the embedder/daemon to atomically persist key state.
    pub persist: watch::Sender<ts_keys::PersistState>,
    /// Updated as soon as control accepts `node_keys.node_keys` (`register` returns `Ok(())`),
    /// driving in-place refresh of WireGuard, `MagicSock`, DERP clients, and control RPCs.
    pub active_node_key: watch::Sender<ts_keys::NodeKeyPair>,
    /// Optional durable-flush barrier awaited before sending `/machine/register` on rotation.
    pub persist_sync: Option<PersistSync>,
    /// Optional `(seq, permanent_auth_failure)` channel incremented when an in-flight `Reauth`
    /// rotation aborts and rolls back to the prior node key.
    pub reauth_aborted: Option<watch::Sender<(u64, bool)>>,
}

impl KeyRotationSinks {
    /// Publish a newly rotated `(node_key, old_node_key, old_node_private_key)` snapshot and wait
    /// (up to 2s) for an attached durable watcher to `fsync` it before `/machine/register` goes out
    /// over the network. Returns `true` iff no durable subscriber is attached or `fsync` succeeded;
    /// returns `false` on disk write error (`nack_seq`), timeout, or subscriber cancellation.
    pub async fn notify_rotated(&self, node_keys: &ts_keys::NodeState) -> bool {
        let snapshot = ts_keys::PersistState::from(node_keys);
        self.persist.send_replace(snapshot.clone());
        let seq = self
            .persist_sync
            .as_ref()
            .map(|sync| sync.publish(snapshot));
        let Some((sync, target_seq)) = self.persist_sync.as_ref().zip(seq) else {
            return true;
        };
        let state = sync
            .subscriber_state
            .load(core::sync::atomic::Ordering::Acquire);
        if (state >> 1) == 0 {
            return (state & PERSIST_EVER_SUBSCRIBED_BIT) == 0;
        }
        let mut rx = sync.outcome_tx.subscribe();
        let wait_res = tokio::time::timeout(PERSIST_SYNC_TIMEOUT, async {
            loop {
                let (acked, nacked) = *rx.borrow_and_update();
                if acked >= target_seq {
                    return true;
                }
                if nacked >= target_seq
                    || (sync
                        .subscriber_state
                        .load(core::sync::atomic::Ordering::Acquire)
                        >> 1)
                        == 0
                {
                    return false;
                }
                if rx.changed().await.is_err() {
                    return false;
                }
            }
        })
        .await;
        matches!(wait_res, Ok(true))
    }

    /// Publish confirmation of `node_keys` (advancing `active_node_key` if changed, and updating
    /// `persist` if an `old_node_key` / `old_node_private_key` anchor was cleared or rolled back).
    pub fn notify_confirmed(&self, node_keys: &ts_keys::NodeState, persist_changed: bool) {
        self.active_node_key.send_if_modified(|cur| {
            if cur.public != node_keys.node_keys.public {
                *cur = node_keys.node_keys.clone();
                true
            } else {
                false
            }
        });
        if persist_changed {
            let snapshot = ts_keys::PersistState::from(node_keys);
            self.persist.send_replace(snapshot.clone());
            if let Some(ref sync) = self.persist_sync {
                let _ = sync.publish(snapshot);
            }
        }
    }

    /// Restore `persist` and `persist_sync` to `node_keys` without advancing `active_node_key`
    /// (used when a pre-registration rotation aborts on a legacy state carrying no
    /// `old_node_private_key`, so `active_node_key` never observes an unconfirmed key while
    /// sequenced `persist_sync` subscribers coalesce onto the restored snapshot).
    pub fn restore_unconfirmed(&self, node_keys: &ts_keys::NodeState) {
        let snapshot = ts_keys::PersistState::from(node_keys);
        self.persist.send_replace(snapshot.clone());
        if let Some(ref sync) = self.persist_sync {
            let _ = sync.publish(snapshot);
        }
    }

    /// Persist a rolled-back prior node key and notify `ControlRunner` that automatic `Reauth`
    /// aborted (`permanent_auth_failure == true` when control rejected the auth key; `false` when
    /// local disk persistence failed before `/machine/register` was sent).
    pub fn notify_reauth_rollback(
        &self,
        node_keys: &ts_keys::NodeState,
        persist_changed: bool,
        permanent_auth_failure: bool,
    ) {
        if persist_changed {
            let snapshot = ts_keys::PersistState::from(node_keys);
            self.persist.send_replace(snapshot.clone());
            if let Some(ref sync) = self.persist_sync {
                let _ = sync.publish(snapshot);
            }
        }
        if let Some(ref aborted) = self.reauth_aborted {
            aborted.send_modify(|(n, perm)| {
                *n = n.wrapping_add(1);
                *perm = permanent_auth_failure;
            });
        }
    }
}

/// Whether a registration error during an automatic `Reauth` rotation proves that control parsed
/// the `RegisterRequest` and explicitly rejected authorization (as opposed to an indeterminate
/// transport/5xx failure where control may have already committed `K_new` in Window B).
fn is_reauth_auth_rejection(err: &Error) -> bool {
    matches!(err, Error::Registration(_) | Error::MachineNotAuthorized(_))
}

#[expect(clippy::too_many_arguments)]
async fn run_with_lag_notify(
    state_tx: broadcast::Sender<Arc<StateUpdate>>,
    mut command_rx: mpsc::Receiver<Command>,
    control_url: Url,
    mut node_keys: ts_keys::NodeState,
    mut auth_key: Option<zeroize::Zeroizing<String>>,
    config: crate::Config,
    auth_url_tx: watch::Sender<Option<Url>>,
    connected_tx: watch::Sender<bool>,
    key_sinks: Option<KeyRotationSinks>,
    lagged_notify: Option<Arc<tokio::sync::Notify>>,
) {
    let mut dialer = ControlDialer::default();
    let mut session = MapSession::default();
    let mut backoff = ControlBackoff::default();
    // The node's NetInfo, endpoints, routes and hostname, carried across reconnects so every map
    // request (including the post-reconnect streaming re-register) sends the WHOLE current state —
    // Go's `c.netinfo` / `c.endpoints` / `c.hostinfo` invariant. Mutated by the side commands in
    // `run_once`; persists here so a reconnect re-sends the last known state rather than reverting
    // to the start-up config.
    let mut carried = CarriedNodeState::default();
    let mut reauth_in_progress = node_keys.old_node_private_key.is_some();
    // Set whenever an earlier attempt may have transmitted `K_new` without receiving a definitive
    // HTTP 200 `RegisterResponse` (Window B ambiguity). Before re-submitting a potentially
    // one-shot `auth_key`, `poll_connection` probes `K_new` alone (`OldNodeKey = None, Auth = None`).
    let mut probe_k_new_before_auth = reauth_in_progress;
    let mut queued_reauth_from_sleep = false;

    loop {
        let mut pending_reauth = queued_reauth_from_sleep;
        queued_reauth_from_sleep = false;
        loop {
            match command_rx.try_recv() {
                Ok(Command::Reauth) => pending_reauth = true,
                Ok(other) => {
                    let _ = record_side_command(&other, &mut carried);
                }
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => return,
            }
        }
        if pending_reauth {
            let _ = attempt_reauth_rotation(
                &mut node_keys,
                auth_key.is_some(),
                &mut session,
                &mut reauth_in_progress,
                &mut probe_k_new_before_auth,
                &auth_url_tx,
                key_sinks.as_ref(),
            )
            .await;
        }

        // `run_once` sets this to `true` the moment it receives its first frame on this poll, so
        // the flag survives an error that occurs *after* frames flowed (a poll that worked then
        // dropped still counts as progress and reconnects promptly).
        let mut received_frame = false;
        // Set by `run_once` when a `Command::Reauth` breaks the poll loop: `run` owns `node_keys`,
        // so the node-key rotation must happen HERE. When true we rotate + reconnect IMMEDIATELY,
        // skipping the backoff sleep — an intentional re-register (Go `doLogin`), not a failure retry.
        let mut reauth_requested = false;
        let mut register_succeeded = false;
        let watchdog = MapPollWatchdog::new(connected_tx.clone());
        let outcome = if let Some(ref notify) = lagged_notify {
            let fut = watchdog.run(run_once(
                &state_tx,
                &mut command_rx,
                &control_url,
                &mut node_keys,
                auth_key.as_deref().map(String::as_str),
                &config,
                &mut dialer,
                &mut session,
                &mut carried,
                &mut received_frame,
                &mut reauth_requested,
                &mut register_succeeded,
                &mut probe_k_new_before_auth,
                &auth_url_tx,
                &watchdog,
                key_sinks.as_ref(),
            ));
            let notified = notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            tokio::select! {
                res = fut => res,
                () = notified => {
                    tracing::warn!("reconnecting map stream after broadcast consumer lagged to force full netmap resync");
                    connected_tx.send_replace(false);
                    session = MapSession::default();
                    Ok(())
                }
            }
        } else {
            watchdog
                .run(run_once(
                    &state_tx,
                    &mut command_rx,
                    &control_url,
                    &mut node_keys,
                    auth_key.as_deref().map(String::as_str),
                    &config,
                    &mut dialer,
                    &mut session,
                    &mut carried,
                    &mut received_frame,
                    &mut reauth_requested,
                    &mut register_succeeded,
                    &mut probe_k_new_before_auth,
                    &auth_url_tx,
                    &watchdog,
                    key_sinks.as_ref(),
                ))
                .await
        };

        if register_succeeded {
            node_keys.clear_old_node_key();
            reauth_in_progress = false;
            probe_k_new_before_auth = false;
        } else if reauth_in_progress {
            match &outcome {
                Err(err)
                    if is_reauth_auth_rejection(err)
                        && node_keys.old_node_private_key.is_some() =>
                {
                    let rolled_back = node_keys.rollback_node_key();
                    auth_key = None;
                    reauth_in_progress = false;
                    probe_k_new_before_auth = false;
                    // Discard any `AuthURL` minted for the rejected/destroyed `K_new` before
                    // notifying `ControlRunner` so `NeedsLogin` never exposes a dead key's URL.
                    clear_reauth_url(&auth_url_tx);
                    if let Some(ref sinks) = key_sinks {
                        sinks.notify_reauth_rollback(&node_keys, rolled_back, true);
                    }
                    tracing::warn!(
                        error = %err,
                        rolled_back,
                        "automatic reauth registration rejected by control (auth key likely one-shot \
                         or expired); rolled back to prior node key"
                    );
                }
                _ => {
                    // Indeterminate transport / 5xx / 429 / NeedsMachineAuth error: NEVER destroy
                    // `K_new` (which control may already have committed in Window B). Keep both
                    // keys intact and probe `K_new` without `Auth` on the next reconnect.
                    if node_keys.old_node_private_key.is_some() {
                        probe_k_new_before_auth = true;
                    } else {
                        // `probe_k_new_before_auth` already confirmed `K_new` on control (e.g.
                        // `NeedsMachineAuth` or `K_new` subsequently expired with `AuthURL`).
                        reauth_in_progress = false;
                        if let Err(err @ Error::MachineNotAuthorized(_)) = &outcome {
                            // `(K_new, OldNodeKey, Auth)` was already committed on control in
                            // Window B and control requires interactive auth at `url`: latch
                            // permanent abort (`true`) and drop `auth_key` BEFORE surfacing `url`
                            // so `ControlRunner` transitions `Reauthenticating -> Expired ->
                            // NeedsLogin(url)` without scheduling 60s re-rotations.
                            auth_key = None;
                            if let Some(ref sinks) = key_sinks {
                                sinks.notify_reauth_rollback(&node_keys, false, true);
                            }
                            surface_reauth_url(err, &auth_url_tx);
                        }
                    }
                }
            }
        } else if node_keys.old_node_private_key.is_none()
            && let Err(err @ Error::MachineNotAuthorized(_)) = &outcome
        {
            surface_reauth_url(err, &auth_url_tx);
        }

        // A `Command::Reauth` was received mid-poll: rotate the node key (preserving BOTH
        // `old_node_key` AND `old_node_private_key`), flush the two-key state to durable storage
        // before sending `/machine/register`, reset `MapSession` so the new key receives a full
        // netmap, and reconnect immediately. If durable persistence fails (`ENOSPC` / `EROFS` /
        // timeout), roll back immediately and NEVER send `/machine/register` for an unpersisted key.
        if reauth_requested
            && attempt_reauth_rotation(
                &mut node_keys,
                auth_key.is_some(),
                &mut session,
                &mut reauth_in_progress,
                &mut probe_k_new_before_auth,
                &auth_url_tx,
                key_sinks.as_ref(),
            )
            .await
        {
            continue;
        }

        // A poll that delivered any frame proves the connect→register→poll path works again, so a
        // re-auth URL surfaced by an earlier failed re-register is stale: clear the cell. The
        // primary clear is at register-success above (so the cell empties before the bridge can
        // re-read a stale `Some(url)` on recovery); this is a secondary clear for the case where the
        // stream itself delivered frames after a register that did not need re-auth. Sticky
        // `send_if_modified` so we never wake the bridge unless the cell actually changes.
        if received_frame {
            clear_reauth_url(&auth_url_tx);
        }

        // Decide how long to wait before reconnecting. A control-issued rate-limit (HTTP 429 →
        // `Error::RateLimited`) overrides the local backoff: wait EXACTLY the server-requested
        // cooldown and do NOT advance the backoff counter, mirroring Go's `authRoutine`, which sleeps
        // `time.After(rle.retryAfter)` *instead of* `bo.BackOff`. Otherwise back off before every
        // reconnect on BOTH the clean-EOF and error paths — Go's `mapRoutine` runs `bo.BackOff` after
        // every poll regardless of how it ended. The clean-EOF arm (`Ok(())`) previously reconnected
        // with ZERO delay: a control server that returns 200 then closes the body (or sends one frame
        // the stream swallows to `None`) would spin a full-speed connect→TLS→Noise→register loop,
        // hammering control and pinning CPU. The reset is gated on `received_frame` (see
        // `reconnect_delay_after_poll`), so a healthy long-lived poll that delivered frames reconnects
        // promptly while a zero-progress server escalates up the n²·10ms schedule.
        let delay = match &outcome {
            Err(Error::RateLimited(retry_after)) => *retry_after,
            _ => reconnect_delay_after_poll(received_frame, &mut backoff, &mut rand::rng()),
        };
        match outcome {
            Ok(()) => {
                tracing::warn!(
                    resume_handle = %session.handle,
                    resume_seq = session.seq,
                    backoff_ms = delay.as_millis() as u64,
                    "netmap stream ended without error, attempting restart"
                );
            }
            Err(Error::RateLimited(retry_after)) => {
                tracing::warn!(
                    ?retry_after,
                    resume_handle = %session.handle,
                    resume_seq = session.seq,
                    "control rate-limited the map-poll re-register; waiting the server-requested delay"
                );
            }
            Err(e) => {
                tracing::error!(
                    error = %e,
                    resume_handle = %session.handle,
                    resume_seq = session.seq,
                    backoff_ms = delay.as_millis() as u64,
                    "netmap stream failed, attempting restart"
                );
            }
        }
        let sleep = tokio::time::sleep(delay);
        tokio::pin!(sleep);
        loop {
            tokio::select! {
                () = &mut sleep => break,
                cmd = command_rx.recv() => {
                    match cmd {
                        Some(Command::Reauth) => {
                            if auth_key.is_some() {
                                queued_reauth_from_sleep = true;
                                break;
                            }
                            tracing::warn!(
                                "ignoring Command::Reauth during reconnect backoff because no usable auth key remains"
                            );
                            if let Some(ref sinks) = key_sinks {
                                sinks.notify_reauth_rollback(&node_keys, false, true);
                            }
                        }
                        Some(other) => {
                            let _ = record_side_command(&other, &mut carried);
                        }
                        None => return,
                    }
                }
            }
        }
    }
}

async fn attempt_reauth_rotation(
    node_keys: &mut ts_keys::NodeState,
    auth_key_present: bool,
    session: &mut MapSession,
    reauth_in_progress: &mut bool,
    probe_k_new_before_auth: &mut bool,
    auth_url_tx: &watch::Sender<Option<Url>>,
    key_sinks: Option<&KeyRotationSinks>,
) -> bool {
    if !auth_key_present {
        tracing::warn!(
            "ignoring Command::Reauth because no usable auth key remains; signalling abort"
        );
        if let Some(sinks) = key_sinks {
            sinks.notify_reauth_rollback(node_keys, false, true);
        }
        return false;
    }
    if *reauth_in_progress || node_keys.old_node_key.is_some() {
        clear_reauth_url(auth_url_tx);
        return true;
    }
    node_keys.rotate_node_key();
    let persisted_ok = match key_sinks {
        Some(sinks) => sinks.notify_rotated(node_keys).await,
        None => true,
    };
    if persisted_ok {
        clear_reauth_url(auth_url_tx);
        *session = MapSession::default();
        *reauth_in_progress = true;
        *probe_k_new_before_auth = false;
        tracing::info!("rotated node key for reauth; reconnecting to re-register (Go doLogin)");
        return true;
    }
    let rolled_back = node_keys.rollback_node_key();
    *reauth_in_progress = false;
    *probe_k_new_before_auth = false;
    // The URL minted for the discarded `K_new` is dead: clear it so a later rollback abort cannot
    // surface it as an interactive login for `K_old` (`Dual 3A H-2`, `RT3 #6`).
    clear_reauth_url(auth_url_tx);
    if let Some(sinks) = key_sinks {
        sinks.notify_reauth_rollback(node_keys, rolled_back, false);
    }
    tracing::warn!(
        rolled_back,
        "durable persistence of rotated node key failed; rolled back without \
         transmitting /machine/register"
    );
    false
}

async fn run_once(
    state_tx: &broadcast::Sender<Arc<StateUpdate>>,
    command_rx: &mut mpsc::Receiver<Command>,
    control_url: &Url,
    node_keys: &mut ts_keys::NodeState,
    auth_key: Option<&str>,
    config: &crate::Config,
    control_dialer: &mut ControlDialer,
    session: &mut MapSession,
    carried: &mut CarriedNodeState,
    received_frame: &mut bool,
    reauth_requested: &mut bool,
    register_succeeded: &mut bool,
    probe_k_new_before_auth: &mut bool,
    auth_url_tx: &watch::Sender<Option<Url>>,
    watchdog: &MapPollWatchdog,
    key_sinks: Option<&KeyRotationSinks>,
) -> Result<(), Error> {
    watchdog.set_phase(PollPhase::Connect);
    let h2_client = control_dialer
        .full_connect_next(
            control_url,
            &node_keys.machine_keys,
            config.allow_http_key_fetch,
        )
        .await?;

    poll_connection(
        &h2_client,
        state_tx,
        command_rx,
        control_url,
        node_keys,
        auth_key,
        config,
        control_dialer,
        session,
        carried,
        received_frame,
        reauth_requested,
        register_succeeded,
        probe_k_new_before_auth,
        auth_url_tx,
        watchdog,
        key_sinks,
    )
    .await
}

/// Register and run the map poll over an established control connection: the part of
/// [`run_once`] after the connect, split out so tests can drive it over a fake control connection
/// and read the requests it sends.
async fn poll_connection(
    h2_client: &Http2<BytesBody>,
    state_tx: &broadcast::Sender<Arc<StateUpdate>>,
    command_rx: &mut mpsc::Receiver<Command>,
    control_url: &Url,
    node_keys: &mut ts_keys::NodeState,
    auth_key: Option<&str>,
    config: &crate::Config,
    control_dialer: &mut ControlDialer,
    session: &mut MapSession,
    carried: &mut CarriedNodeState,
    received_frame: &mut bool,
    reauth_requested: &mut bool,
    register_succeeded: &mut bool,
    probe_k_new_before_auth: &mut bool,
    auth_url_tx: &watch::Sender<Option<Url>>,
    watchdog: &MapPollWatchdog,
    key_sinks: Option<&KeyRotationSinks>,
) -> Result<(), Error> {
    watchdog.set_phase(PollPhase::Register);

    // Window B recovery probe: if a previous rotation attempt transmitted `K_new` and ended in an
    // indeterminate transport/5xx error, probe `K_new` alone (`OldNodeKey = None, Auth = None`)
    // before re-sending `auth_key` (which may have been a one-shot key already consumed when
    // control committed `K_new`).
    let mut confirmed_by_probe = false;
    if *probe_k_new_before_auth && node_keys.old_node_key.is_some() {
        let mut probe_keys = node_keys.clone();
        probe_keys.clear_old_node_key();
        match crate::tokio::register_probe(
            config,
            carried,
            control_url,
            None,
            None,
            &probe_keys,
            h2_client,
        )
        .await
        {
            Ok(probe) if probe.authorized || probe.node_key_expired => {
                *probe_k_new_before_auth = false;
                if let Some(url) = probe.auth_url {
                    // Window B where `K_new` was committed on control and subsequently expired
                    // with an interactive `AuthURL`: confirm `K_new` now so `run` never rolls back
                    // to the superseded `K_old`; `run` surfaces `url` AFTER notifying
                    // `reauth_aborted` so `reauth_bridge` never drops `url` while in
                    // `Reauthenticating`.
                    node_keys.clear_old_node_key();
                    if let Some(sinks) = key_sinks {
                        sinks.notify_confirmed(node_keys, true);
                    }
                    return Err(Error::MachineNotAuthorized(url));
                }
                confirmed_by_probe = true;
            }
            Ok(_)
            | Err(super::register::RegistrationError::MachineNotAuthorized(Some(_)))
            | Err(super::register::RegistrationError::Rejected(_)) => {
                // Control explicitly answered that `K_new` is not registered yet (Window A);
                // proceed immediately with the full `(K_new, OldNodeKey, Auth)` registration.
                *probe_k_new_before_auth = false;
            }
            Err(super::register::RegistrationError::MachineNotAuthorized(None)) => {
                // Window B on an approval-gated tailnet: `K_new` is registered on control and
                // awaiting admin approval. Confirm `K_new` now so we never roll back to `K_old`.
                *probe_k_new_before_auth = false;
                node_keys.clear_old_node_key();
                if let Some(sinks) = key_sinks {
                    sinks.notify_confirmed(node_keys, true);
                }
                return Err(Error::NeedsMachineAuth);
            }
            Err(other) => {
                return Err(Error::from(other));
            }
        }
    }

    let registered = if confirmed_by_probe {
        Ok(())
    } else {
        // Only send `auth_key` when registering a newly-rotated node key (`old_node_key.is_some()`);
        // routine map-stream reconnects on an already-registered node key omit `Auth` so a consumed
        // one-shot preauth key cannot cause control to reject normal reconnects.
        let register_auth = if node_keys.old_node_key.is_some() {
            auth_key
        } else {
            None
        };
        crate::tokio::register(
            config,
            carried,
            control_url,
            register_auth,
            None,
            node_keys,
            h2_client,
        )
        .await
    };
    match registered {
        Ok(()) => {
            clear_reauth_url(auth_url_tx);
            let had_old_node_key =
                node_keys.old_node_key.is_some() || node_keys.old_node_private_key.is_some();
            node_keys.clear_old_node_key();
            if let Some(sinks) = key_sinks {
                sinks.notify_confirmed(node_keys, had_old_node_key);
            }
            *register_succeeded = true;
            *probe_k_new_before_auth = false;
            control_dialer.clear_attempted();
        }
        Err(e) => {
            let err = Error::from(e);
            // Do not surface an `AuthURL` minted for an unconfirmed rotation (`old_node_private_key`
            // set) when control rejects `K_new`: `run` will immediately roll back to `K_old` and
            // zeroize `K_new`, so publishing `K_new`'s `AuthURL` would point the user at a dead key.
            if !(node_keys.old_node_private_key.is_some() && is_reauth_auth_rejection(&err)) {
                surface_reauth_url(&err, auth_url_tx);
            }
            return Err(err);
        }
    }

    let requests = MapRequests::new(node_keys, config);
    // Carry the whole current state on the streaming re-register too (Go attaches `c.netinfo` and
    // `c.hostinfo` to every `sendMapRequest`), so a reconnect re-advertises the last-known
    // home/UDP/NAT facets, routes and hostname instead of the start-up ones.
    let request = requests.streaming(session, carried);

    let map_url = control_url.join("machine/map").map_err(|error| {
        tracing::error!(%error, "bad map URL");
        Error::Internal(crate::InternalErrorKind::Url, crate::Operation::MapRequest)
    })?;

    watchdog.set_phase(PollPhase::MapResponseHeaders);
    let reader = send_map_request(request, &map_url, h2_client).await?;

    // The netmap cache is maintained from inside the stream, on the raw frame bytes, because that
    // is the only place they still exist — a `StateUpdate` is the decoded netmap, not the wire
    // message. `None` when the embedder configured no cache directory, which makes the stream
    // byte-for-byte the pre-cache one.
    let cache = config.netmap_cache_dir.as_ref().map(NetmapCache::new);
    let mut stream = core::pin::pin!(map_frames_with_watchdog(reader, watchdog, cache.is_some()));
    tracing::info!("netmap stream started");
    let requested_handle = session.handle.clone();
    let mut seen_substantive_frame = false;

    // Publish this node's Hostinfo: control ignores it on the streaming request above, so without
    // this a node keeps whatever Hostinfo it registered with (Go sends the same non-streaming
    // update from `SendUpdate` once the map poll is up). Go sends it from its own update
    // goroutine, so it runs alongside the netmap loop here rather than before it: a slow control
    // server must not hold up the first netmap on every reconnect. It is dropped with the poll.
    // The carried state is cloned because the loop below mutates it.
    let startup_state = carried.clone();
    let startup_request = requests.update(&startup_state);
    let mut hostinfo_update = core::pin::pin!(async {
        watchdog.startup_request_started();
        if let Err(e) = send_map_request(startup_request, &map_url, h2_client).await {
            tracing::warn!(error = %e, "initial hostinfo update failed");
        }
        watchdog.startup_request_finished();
    });
    let mut hostinfo_sent = false;
    let mut recent_pings = RecentPingUrls::default();
    let mut head_ping_tasks = JoinSet::new();
    let head_ping_sem = Arc::new(Semaphore::new(MAX_INFLIGHT_HEAD_PINGS));

    loop {
        watchdog.resume_stream();
        tokio::select! {
            () = &mut hostinfo_update, if !hostinfo_sent => hostinfo_sent = true,

            _ = head_ping_tasks.join_next(), if !head_ping_tasks.is_empty() => {},

            state_update = stream.next() => {
                let Some((mut state_update, raw_decoded)) = state_update else {
                    break;
                };

                // Every complete response, including KeepAlive, proves poll liveness.
                // Do this before awaiting side work, which must not disable the watchdog.
                watchdog.response_received();

                if !state_update.keep_alive
                    && !seen_substantive_frame
                    && !is_ping_only_frame(&state_update)
                {
                    seen_substantive_frame = true;
                    let valid_handle = state_update.session_handle.as_deref().filter(|h| {
                        !h.is_empty()
                            && h.len() <= MAX_SESSION_HANDLE_LEN
                            && h.bytes().all(|b| b.is_ascii_graphic())
                    });
                    let resumed = !requested_handle.is_empty()
                        && valid_handle == Some(requested_handle.as_str());
                    if !resumed {
                        *session = MapSession::default();
                        state_update.new_map_session = true;
                        if state_update.peer_update.is_none() && state_update.peer_patches.is_empty() {
                            state_update.peer_update = Some(crate::PeerUpdate::Full(Vec::new()));
                        }
                    }
                }

                // A *substantive* (non-keep-alive) frame proves the full
                // connect→register→poll→netmap path works, so record it and `run` resets the
                // reconnect backoff. This mirrors Go, which resets its map-poll backoff only in
                // `UpdateFullNetmap` (control/controlclient/auto.go `bo.Reset()`), reached only via
                // `HandleNonKeepAliveMapResponse`; a bare keep-alive does
                // `metricMapResponseKeepAlives.Add(1); continue` in Go (direct.go) and never resets.
                // The discriminator is the `KeepAlive` flag, NOT `seq` (see `frame_resets_backoff`) —
                // a substantive netmap can carry `seq == 0` on a control plane without map-session
                // resumption (e.g. Headscale), so gating on `seq` would wrongly withhold the reset.
                // Gating on `!keep_alive` keeps a keep-alive-only-then-close control server from
                // pinning the backoff at the bottom while still resetting on every real netmap. The
                // reset decision itself lives in `reconnect_delay_after_poll` (the single tested
                // gate); here we only flag substantive progress.
                if frame_resets_backoff(&state_update) {
                    *received_frame = true;
                }

                // Track the session cursor so a reconnect can resume after the last processed
                // message instead of cold-restarting.
                advance_session(session, &state_update);

                if let Some(cache) = cache.as_ref() {
                    cache.observe(&state_update, &raw_decoded).await;
                }

                watchdog.set_phase(PollPhase::C2nPing);
                let _ = dispatch_map_ping(
                    &state_update,
                    control_url,
                    control_dialer.last_peer_ip(),
                    h2_client,
                    config,
                    &mut recent_pings,
                    &mut head_ping_tasks,
                    &head_ping_sem,
                )
                .await;
                watchdog.set_phase(PollPhase::ProcessingResponse);

                sanitize_state_update_for_control_url(&mut state_update, control_url);

                if let Some(dial_plan) = &state_update.dial_plan
                    && control_dialer.update_dial_plan(dial_plan)
                {
                    tracing::trace!(new_dial_plan = ?dial_plan);
                }

                // Skip broadcasting empty keep-alive frames so they never evict substantive
                // netmap deltas or overflow signals from the broadcast ring buffer (`[M-03]`).
                if !is_empty_keep_alive_frame(&state_update) {
                    let _ignore = state_tx.send(Arc::new(state_update));
                }
            }

            command = command_rx.recv() => {
                let Some(command) = command else {
                    break;
                };
                if !hostinfo_sent && !matches!(command, Command::Reauth) {
                    watchdog.set_phase(PollPhase::StartupMapRequest);
                }
                begin_side_command(&command, carried, hostinfo_update.as_mut(), &mut hostinfo_sent)
                    .await;
                let phase = match command {
                    Command::SetDerpHomeRegion { .. } => PollPhase::SetDerpHomeRegion,
                    Command::SetEndpoints { .. } => PollPhase::SetEndpoints,
                    Command::SetRoutableIPs { .. } => PollPhase::SetRoutableIps,
                    Command::SetHostname { .. } => PollPhase::SetHostname,
                    Command::SetPeerRelay { .. } => PollPhase::SetPeerRelay,
                    Command::Reauth => {
                        // A node-key rotation cannot be applied here: `run_once` only borrows
                        // `node_keys` `&`, while a rotation mutates it. Signal `run` (which OWNS the
                        // key state) to rotate + reconnect, and break the poll loop so the next
                        // `run_once` re-registers with the rotated key + `OldNodeKey` (Go `doLogin`).
                        // Return `Ok(())` (via the post-loop return) so `run` takes the immediate
                        // reauth reconnect path, not the error/backoff path.
                        tracing::info!("reauth requested; breaking poll loop to rotate node key");
                        *reauth_requested = true;
                        break;
                    },
                };
                // Every side update sends the WHOLE carried state that `begin_side_command` just
                // updated, so it also carries the previously learned NetInfo, endpoints, routes
                // and hostname rather than nulling or reverting them at control. Runtime routes and
                // hostname reach here only through their commands: `config` is a frozen clone.
                let req = requests.update(carried);
                watchdog.set_phase(phase);
                drop(send_map_request(req, &map_url, h2_client).await?);
            }
        }
    }

    Ok(())
}

/// Start a side command: record the state it carries, then finish the post-connect Hostinfo
/// update if it is still unsent or in flight. The caller then sends the command's own update.
///
/// The Hostinfo update carries the state from when the poll started; a side command sends newer
/// state. Both are separate requests on the same connection, so if they overlapped, the older one
/// could be applied last and undo the newer one, for example clearing endpoints the command had
/// just advertised. Go sends all of these from one `updateRoutine`, one at a time
/// (`control/controlclient/auto.go:61-109`).
///
/// The state is recorded first because the wait can end in a watchdog restart, which drops the
/// command. The carried state outlives the poll, so the next one sends it.
fn record_side_command(command: &Command, carried: &mut CarriedNodeState) -> bool {
    match command {
        Command::SetDerpHomeRegion { id, latencies } => {
            carried.preferred_derp = Some(*id);
            carried.derp_latency = Some(latencies.clone());
            true
        }
        // The NAT facets come with the endpoints, computed by the runtime from the reflexive set
        // before de-duplication (a reflexive address equal to the port-mapped one still counts):
        // working_udp = a STUN reflexive was learned; mapping_varies = >= 2 DISTINCT IPv4
        // reflexive addrs.
        Command::SetEndpoints {
            endpoints,
            stun,
            port_map,
        } => {
            carried.set_endpoints(endpoints.clone(), *stun, *port_map);
            true
        }
        Command::SetRoutableIPs { routes } => {
            carried.routes = Some(routes.clone());
            true
        }
        Command::SetHostname { hostname } => {
            carried.hostname = Some(hostname.clone());
            true
        }
        Command::SetPeerRelay { enabled } => {
            carried.peer_relay = Some(*enabled);
            true
        }
        Command::Reauth => false,
    }
}

async fn begin_side_command(
    command: &Command,
    carried: &mut CarriedNodeState,
    startup: core::pin::Pin<&mut impl core::future::Future<Output = ()>>,
    startup_sent: &mut bool,
) {
    if !record_side_command(command, carried) {
        return;
    }
    if !*startup_sent {
        startup.await;
        *startup_sent = true;
    }
}

pub(crate) fn sanitize_state_update_for_control_url(
    state_update: &mut StateUpdate,
    control_url: &Url,
) {
    let allow_loopback = control_url_is_loopback(control_url);
    if let Some(ref mut derp_map) = state_update.derp {
        for region in derp_map.values_mut() {
            for srv in &mut region.servers {
                srv.allow_loopback_host = allow_loopback;
            }
        }
        if !allow_loopback {
            sanitize_non_loopback_derp_map(derp_map);
        }
    }
}

pub fn control_url_is_loopback(url: &Url) -> bool {
    let Some(host_raw) = url.host_str() else {
        return false;
    };
    let trimmed = host_raw
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    trimmed.eq_ignore_ascii_case("localhost")
        || trimmed.eq_ignore_ascii_case("localhost.")
        || trimmed
            .parse::<core::net::IpAddr>()
            .is_ok_and(|ip| ip.to_canonical().is_loopback())
}

fn sanitize_non_loopback_derp_map(derp_map: &mut crate::DerpMap) {
    for region in derp_map.values_mut() {
        region.servers.retain_mut(|srv| {
            let trimmed = srv
                .hostname
                .trim()
                .trim_start_matches('[')
                .trim_end_matches(']');
            let host_is_loopback = trimmed.eq_ignore_ascii_case("localhost")
                || trimmed.eq_ignore_ascii_case("localhost.")
                || trimmed
                    .parse::<core::net::IpAddr>()
                    .is_ok_and(|ip| ip.to_canonical().is_loopback());
            if host_is_loopback {
                tracing::warn!(
                    hostname = %srv.hostname,
                    "dropping loopback DERP server pushed by non-loopback control plane"
                );
                return false;
            }
            if let ts_derp::IpUsage::FixedAddr(v4) = srv.ipv4
                && v4.is_loopback()
            {
                srv.ipv4 = ts_derp::IpUsage::Disable;
            }
            if let ts_derp::IpUsage::FixedAddr(v6) = srv.ipv6
                && core::net::IpAddr::V6(v6).to_canonical().is_loopback()
            {
                srv.ipv6 = ts_derp::IpUsage::Disable;
            }
            !matches!(
                (srv.ipv4, srv.ipv6),
                (ts_derp::IpUsage::Disable, ts_derp::IpUsage::Disable)
            )
        });
    }
    derp_map.retain(|_, region| !region.servers.is_empty());
}

fn netmap_stream_with_lag_notify(
    rx: broadcast::Receiver<Arc<StateUpdate>>,
    lagged_notify: Option<Arc<tokio::sync::Notify>>,
) -> impl Stream<Item = Arc<StateUpdate>> + Send + Sync {
    tokio_stream::wrappers::BroadcastStream::new(rx).filter_map(move |x| {
        let lagged_notify = lagged_notify.clone();
        async move {
            if let Err(BroadcastStreamRecvError::Lagged(n)) = &x {
                tracing::warn!(messages_missed = n, "map_stream lagged");
                if let Some(notify) = lagged_notify {
                    notify.notify_one();
                }
            }

            x.ok()
        }
    })
}

/// Builds the map requests a poll sends, each from the whole current [`CarriedNodeState`], so none
/// of them reverts a runtime change at control.
struct MapRequests<'a> {
    node_keys: &'a ts_keys::NodeState,
    config: &'a crate::Config,
    client_name: String,
    /// Host-environment facts advertised on every map poll, so control persistently sees a dense,
    /// genuine-looking Hostinfo (OS / version / arch / machine) rather than an empty shell.
    host: crate::hostinfo::HostInfoData,
    /// Advertise-side VIP services: the validated hosted-service set hashed into
    /// `HostInfo.ServicesHash`. Empty config -> empty hash -> wire field omitted.
    services_hash: String,
}

impl<'a> MapRequests<'a> {
    fn new(node_keys: &'a ts_keys::NodeState, config: &'a crate::Config) -> Self {
        Self {
            node_keys,
            config,
            client_name: config.format_client_name(),
            host: crate::hostinfo::HostInfoData::detect(),
            services_hash: crate::services_hash(&config.advertised_vip_services()),
        }
    }

    /// The streaming request that opens the netmap poll, resuming `session`.
    fn streaming<'b>(
        &'b self,
        session: &'b MapSession,
        carried: &'b CarriedNodeState,
    ) -> ts_control_serde::MapRequest<'b> {
        let builder = MapRequestBuilder::new(self.node_keys)
            .keep_alive(true)
            .omit_peers(false)
            .stream(true);
        let builder = self
            .with_hostinfo(builder)
            .map_session(&session.handle, session.seq);
        carried.apply_hostinfo(builder, self.config).build()
    }

    /// A non-streaming Hostinfo update: the one sent once the poll is up, and each side
    /// command's.
    fn update<'b>(&'b self, carried: &'b CarriedNodeState) -> ts_control_serde::MapRequest<'b> {
        let builder = MapRequestBuilder::new(self.node_keys)
            .keep_alive(false)
            .omit_peers(true)
            .stream(false);
        carried
            .apply_hostinfo(self.with_hostinfo(builder), self.config)
            .build()
    }

    /// Every map request carries the complete Hostinfo; see [`with_hostinfo`].
    fn with_hostinfo<'b>(&'b self, builder: MapRequestBuilder<'b>) -> MapRequestBuilder<'b> {
        with_hostinfo(
            builder,
            self.config,
            &self.client_name,
            &self.host,
            &self.services_hash,
        )
    }
}

/// Add this node's complete Hostinfo to a map request. Control replaces a node's Hostinfo
/// wholesale with each non-streaming update, so an update that leaves out a field (services,
/// client version, ...) erases it for every peer; and it ignores Hostinfo on a streaming request
/// (Go `MapRequest.Stream`, version >= 68). Routes and hostname are set per request.
fn with_hostinfo<'a>(
    b: MapRequestBuilder<'a>,
    config: &'a crate::Config,
    client_name: &'a str,
    host: &'a crate::hostinfo::HostInfoData,
    services_hash: &'a str,
) -> MapRequestBuilder<'a> {
    b.client_info(client_name, crate::PKG_VERSION)
        .host_environment(host)
        .request_tags(config.tags.iter().map(String::as_str))
        .services(config.advertised_services())
        .services_hash(services_hash)
        // App-connector advertise (Go `Prefs.AppConnector.Advertise` -> `Hostinfo.AppConnector`)
        // and auto-update-apply advertise (Go `Prefs.AutoUpdate.Apply` -> `Hostinfo.AllowsUpdate`).
        .app_connector(config.advertise_app_connector)
        .allows_update(config.auto_update_apply == Some(true))
}

#[cfg(test)]
mod tests;
