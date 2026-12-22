use crate::actor::{Context, DelegatedReply};

use super::*;

#[derive(Debug, Clone, Copy)]
#[allow(dead_code)]
pub struct ControlConnected;

#[derive(Debug, Clone, Copy)]
pub struct ControlHealthSnapshot;

#[derive(Debug, Clone, Copy)]
pub struct ControlNowUnix;

#[derive(Debug, Clone, Copy)]
pub struct Ipv4;

#[derive(Debug, Clone, Copy)]
pub struct Ipv6;

#[derive(Debug, Clone, Copy)]
pub struct SelfNode;

#[derive(Debug, Clone, Copy)]
pub struct CertDomains;

#[derive(Debug, Clone, Copy)]
pub struct DnsConfig;

#[derive(Debug, Clone, Copy)]
pub struct PopBrowserUrl;

#[derive(Debug, Clone, Copy)]
pub struct WatchBrowserUrl;

#[derive(Debug, Clone, Copy)]
pub struct WatchSelfNode;

#[derive(Debug, Clone, Copy)]
pub struct Netcheck;

#[derive(Debug, Clone, Copy)]
pub struct RecentRegionLatency;

#[derive(Debug, Clone, Copy)]
pub struct Logout;

impl ControlRunner {
    /// Whether the current map poll has received a response and is still live.
    pub fn control_connected(&self) -> bool {
        self.client.is_connected()
    }

    /// Fetch the IPv4 address for this tailscale device.
    pub fn ipv4(
        &self,
        ctx: &mut Context<Self, DelegatedReply<Option<Ipv4Addr>>>,
    ) -> DelegatedReply<Option<Ipv4Addr>> {
        let (deleg, replier) = ctx.reply_sender();

        if let Some(replier) = replier {
            let fut = self.with_self_node(|node| node.tailnet_address.ipv4.addr());

            tokio::spawn(async move {
                let ip = fut.await;
                replier.send(ip);
            });
        }

        deleg
    }

    /// Fetch the IPv6 address for this tailscale device.
    pub fn ipv6(
        &self,
        ctx: &mut Context<Self, DelegatedReply<Option<Ipv6Addr>>>,
    ) -> DelegatedReply<Option<Ipv6Addr>> {
        let (deleg, replier) = ctx.reply_sender();

        if let Some(replier) = replier {
            let fut = self.with_self_node(|node| node.tailnet_address.ipv6.addr());

            tokio::spawn(async move {
                let ip = fut.await;
                replier.send(ip);
            });
        }

        deleg
    }

    /// Fetch the self node for this tailscale device.
    pub fn self_node(
        &self,
        ctx: &mut Context<Self, DelegatedReply<Option<Node>>>,
    ) -> DelegatedReply<Option<Node>> {
        let (deleg, replier) = ctx.reply_sender();

        if let Some(replier) = replier {
            let node = self.with_self_node(|node| node.clone());

            tokio::spawn(async move {
                let node = node.await;
                replier.send(node)
            });
        }

        deleg
    }

    /// The cert-eligible DNS names from control's netmap DNS config (Go `nm.DNS.CertDomains`).
    ///
    /// Returns an empty `Vec` when control has sent no DNS config, or one carrying no cert
    /// domains (an empty list is a legitimate, immediate answer).
    pub fn cert_domains(&self) -> Vec<String> {
        self.cert_domains.borrow().clone()
    }

    /// The full DNS config from control's netmap (Go `netmap.NetworkMap.DNS`), or `None` when
    /// control has sent no DNS config yet. An immediate answer (does not block); the facade
    /// surfaces this for `Device::dns_config` (the daemon's `tnet dns status`).
    pub fn dns_config(&self) -> Option<ts_control::DnsConfig> {
        self.dns_config.borrow().clone()
    }

    /// The interactive-login / consent URL control last asked this node to open
    /// (`MapResponse.PopBrowserURL`), or `None` when control has sent none. An immediate answer
    /// (does not block); the facade surfaces this for `Device::pop_browser_url`.
    pub fn pop_browser_url(&self) -> Option<url::Url> {
        self.pop_browser_url.borrow().clone()
    }

    /// Subscribe to the interactive-login / consent URL cell (`MapResponse.PopBrowserURL`).
    ///
    /// Returns a [`watch::Receiver`] whose value is the latest running-node consent URL, used by
    /// [`Runtime::watch_ipn_bus`](crate::Runtime::watch_ipn_bus) to surface `browse_to_url`
    /// events mid-session. The cell is sticky (updated only on a new non-empty URL, never reset
    /// to `None` by an empty update — see the field docs), so a subscriber is not thrashed and a
    /// late subscriber sees the current URL. The initial value is `None` until control sends one.
    pub fn watch_browser_url(&self) -> watch::Receiver<Option<url::Url>> {
        self.pop_browser_url.subscribe()
    }

    /// Subscribe to the self-node cell: the latest self node control sent, `None` until the
    /// first one arrives. [`Runtime::watch_ipn_bus`](crate::Runtime::watch_ipn_bus) watches it
    /// so a netmap update that moves only this node (key-expiry extension, rename, reassigned
    /// addresses) still reaches bus watchers as a `net_map` tick, as Go's `Notify.SelfChange`
    /// does.
    pub fn watch_self_node(&self) -> watch::Receiver<Option<Node>> {
        self.self_node.subscribe()
    }

    /// The latest network-conditions report (preferred DERP region + per-region latencies). An
    /// immediate answer (does not block); empty before the first DERP-latency measurement. The
    /// facade surfaces this for `Device::netcheck` (the daemon's `tnet netcheck`).
    pub fn netcheck(&self) -> crate::status::NetcheckReport {
        self.netcheck.borrow().clone()
    }

    /// The lowest latency seen for each DERP region across the retained measurement history —
    /// the Rust analog of Go `netcheck.Client.RecentRegionLatency()`, and what
    /// [`Runtime::suggest_exit_node`](crate::Runtime::suggest_exit_node) ranks exit-node
    /// candidates on.
    ///
    /// Ranking on this rather than on the newest report is the whole point: every measurement
    /// this fork makes is *partial* (`ts_netcheck::Config::complete_threshold` ends it once
    /// three regions have answered), so the newest report names a handful of regions and a
    /// candidate homed anywhere else would be ranked against nothing — collapsing the
    /// suggestion to a uniform random pick. The union over the retained window gives every
    /// region a recent latency to be ranked on.
    ///
    /// The window (`DERP_HISTORY_MAX_AGE`) is re-applied *here*, at read time, not just when
    /// a measurement lands: the history is only pruned on arrival, so a node that has gone
    /// quiet must not serve latencies that have since aged out. An immediate answer (does not
    /// block); empty before the first DERP-latency measurement.
    pub fn recent_region_latency(&self) -> HashMap<ts_derp::RegionId, Duration> {
        best_recent(
            &self.derp_report_history,
            Instant::now(),
            DERP_HISTORY_MAX_AGE,
        )
    }

    /// Log this node out of the tailnet: deregister it by expiring its current node key.
    ///
    /// Clones the control config + node keys
    /// into a spawned task (delegated reply, so the round-trip doesn't block the mailbox) and
    /// re-POSTs `/machine/register` with a past expiry over a fresh Noise channel. This is a
    /// control-plane state change only — it does NOT stop this actor or tear down the datapath
    /// (the caller follows up with the normal runtime shutdown), and it does not touch the
    /// on-disk node key, so re-registering with the same key is the re-login path.
    pub fn logout(
        &self,
        ctx: &mut Context<Self, DelegatedReply<Result<(), LogoutError>>>,
    ) -> DelegatedReply<Result<(), LogoutError>> {
        let (deleg, replier) = ctx.reply_sender();

        if let Some(replier) = replier {
            let config = self.params.config.clone();
            let keys = self.params.env.current_keys();
            tokio::spawn(async move {
                let result = ts_control::logout(&config, &keys).await;
                replier.send(result);
            });
        }

        deleg
    }
}

impl Message<ControlConnected> for ControlRunner {
    type Reply = bool;

    async fn handle(
        &mut self,
        _: ControlConnected,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.control_connected()
    }
}

impl Message<ControlHealthSnapshot> for ControlRunner {
    type Reply = (bool, Vec<String>);

    async fn handle(
        &mut self,
        _: ControlHealthSnapshot,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        (self.control_connected(), self.control_health.warnings())
    }
}

impl Message<ControlNowUnix> for ControlRunner {
    type Reply = i64;

    async fn handle(
        &mut self,
        _: ControlNowUnix,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        if !self.control_clock.is_anchored() {
            return self
                .control_clock
                .unanchored_now_unix(Instant::now(), local_now_utc());
        }
        self.control_clock
            .now_utc(Instant::now(), local_now_utc())
            .timestamp()
    }
}

impl Message<Ipv4> for ControlRunner {
    type Reply = DelegatedReply<Option<Ipv4Addr>>;

    async fn handle(&mut self, _: Ipv4, ctx: &mut Context<Self, Self::Reply>) -> Self::Reply {
        self.ipv4(ctx)
    }
}

impl Message<Ipv6> for ControlRunner {
    type Reply = DelegatedReply<Option<Ipv6Addr>>;

    async fn handle(&mut self, _: Ipv6, ctx: &mut Context<Self, Self::Reply>) -> Self::Reply {
        self.ipv6(ctx)
    }
}

impl Message<SelfNode> for ControlRunner {
    type Reply = DelegatedReply<Option<Node>>;

    async fn handle(&mut self, _: SelfNode, ctx: &mut Context<Self, Self::Reply>) -> Self::Reply {
        self.self_node(ctx)
    }
}

impl Message<CertDomains> for ControlRunner {
    type Reply = Vec<String>;

    async fn handle(
        &mut self,
        _: CertDomains,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.cert_domains()
    }
}

impl Message<DnsConfig> for ControlRunner {
    type Reply = Option<ts_control::DnsConfig>;

    async fn handle(&mut self, _: DnsConfig, _ctx: &mut Context<Self, Self::Reply>) -> Self::Reply {
        self.dns_config()
    }
}

impl Message<PopBrowserUrl> for ControlRunner {
    type Reply = Option<url::Url>;

    async fn handle(
        &mut self,
        _: PopBrowserUrl,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.pop_browser_url()
    }
}

impl Message<WatchBrowserUrl> for ControlRunner {
    type Reply = watch::Receiver<Option<url::Url>>;

    async fn handle(
        &mut self,
        _: WatchBrowserUrl,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.watch_browser_url()
    }
}

impl Message<WatchSelfNode> for ControlRunner {
    type Reply = watch::Receiver<Option<Node>>;

    async fn handle(
        &mut self,
        _: WatchSelfNode,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.watch_self_node()
    }
}

impl Message<Netcheck> for ControlRunner {
    type Reply = crate::status::NetcheckReport;

    async fn handle(&mut self, _: Netcheck, _ctx: &mut Context<Self, Self::Reply>) -> Self::Reply {
        self.netcheck()
    }
}

impl Message<RecentRegionLatency> for ControlRunner {
    type Reply = HashMap<ts_derp::RegionId, Duration>;

    async fn handle(
        &mut self,
        _: RecentRegionLatency,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.recent_region_latency()
    }
}

impl Message<Logout> for ControlRunner {
    type Reply = DelegatedReply<Result<(), LogoutError>>;

    async fn handle(&mut self, _: Logout, ctx: &mut Context<Self, Self::Reply>) -> Self::Reply {
        self.logout(ctx)
    }
}

/// Re-advertise this node's routable IP prefixes (`Hostinfo.RoutableIPs`) to control — the wire
/// half of a runtime [`Runtime::set_advertise_routes`](crate::Runtime::set_advertise_routes). Sent
/// as a direct `ask` from the runtime (not over the bus), so the route change reaches the live
/// map-poll client. `routes` is the final advertised set the caller wants control to grant.
#[derive(Debug)]
pub struct SetAdvertiseRoutes {
    /// The prefixes to advertise to control (already filtered to the final set).
    pub routes: Vec<ipnet::IpNet>,
}

impl Message<SetAdvertiseRoutes> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, msg: SetAdvertiseRoutes, _ctx: &mut Context<Self, Self::Reply>) {
        tracing::debug!(n_routes = msg.routes.len(), "advertising routes to control");
        self.client.set_routable_ips(msg.routes).await;
    }
}

/// Update this node's `Hostinfo.Hostname` at control — the wire half of a runtime
/// [`Runtime::set_hostname`](crate::Runtime::set_hostname). A direct `ask` from the runtime, so the
/// change reaches the live map-poll client.
#[derive(Debug)]
pub struct SetHostname {
    /// The new hostname to report to control.
    pub hostname: String,
}

impl Message<SetHostname> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, msg: SetHostname, _ctx: &mut Context<Self, Self::Reply>) {
        tracing::debug!("updating hostname at control");
        self.client.set_hostname(msg.hostname).await;
    }
}

/// Update `Hostinfo.PeerRelay` at control mid-session (`keel set --relay-server-port`).
#[derive(Debug)]
pub struct SetPeerRelay {
    pub enabled: bool,
}

impl Message<SetPeerRelay> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, msg: SetPeerRelay, _ctx: &mut Context<Self, Self::Reply>) {
        tracing::debug!(enabled = msg.enabled, "updating peer_relay at control");
        self.client.set_peer_relay(msg.enabled).await;
    }
}
