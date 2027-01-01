//! Owns the inbound subnet-router / exit-node forwarder and its dedicated any-IP netstack.
//!
//! The forwarder netstack is *separate* from the application netstack ([`NetstackActor`]): it has
//! any-IP acceptance enabled so it captures inbound overlay flows addressed to destinations this
//! node does not own (the advertised subnet routes / exit-node default route), and splices them to
//! real OS sockets via [`ts_forwarder`]. Routing of inbound packets to this netstack's transport is
//! done in [`route_updater`](crate::route_updater): advertised prefixes resolve to this transport,
//! the node's own addresses to the application transport.
//!
//! [`NetstackActor`]: crate::netstack_actor::NetstackActor

use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU8, Ordering},
};

use netstack::{
    HasChannel,
    netcore::{Channel, NetstackControl},
};
use tokio::task::JoinSet;
use ts_forwarder::{
    Admit, DialError, DialedUdp, DirectDialer, ExitDnsDialer, FlowClass, Forwarder,
    FragShardDispatcher, HostExitDialer, PortGate, ProxyExitDialer, RealDialer, RouteTable,
    RouteUpdater, SharedForwarderQuotas,
};

use crate::{
    Error,
    actor::{Actor, ActorRef, Context, Message, WeakActorRef},
    dataplane::{OverlayFromDataplane, OverlayToDataplane},
    env::Env,
};

/// Single non-generic dialer enum wrapping the four concrete [`RealDialer`] implementations so
/// [`Forwarder::run`] and its TCP/UDP/all-port state machines are monomorphized once instead of
/// four times, while preserving each dialer's structural fail-closed anti-leak invariants.
#[derive(Clone)]
enum ForwarderDialer {
    Direct,
    HostExit,
    ExitDns(ExitDnsDialer<HostExitDialer>),
    Proxy(Arc<ProxyExitDialer>),
}

impl RealDialer for ForwarderDialer {
    fn refuses_direct_exit_dsts(&self) -> bool {
        match self {
            Self::Direct => DirectDialer.refuses_direct_exit_dsts(),
            Self::HostExit => HostExitDialer.refuses_direct_exit_dsts(),
            Self::ExitDns(d) => d.refuses_direct_exit_dsts(),
            Self::Proxy(d) => d.refuses_direct_exit_dsts(),
        }
    }

    fn redirects_exit_dns(&self) -> bool {
        match self {
            Self::Direct => DirectDialer.redirects_exit_dns(),
            Self::HostExit => HostExitDialer.redirects_exit_dns(),
            Self::ExitDns(d) => d.redirects_exit_dns(),
            Self::Proxy(d) => d.redirects_exit_dns(),
        }
    }

    fn refuses_exit_udp(&self) -> bool {
        match self {
            Self::Direct => DirectDialer.refuses_exit_udp(),
            Self::HostExit => HostExitDialer.refuses_exit_udp(),
            Self::ExitDns(d) => d.refuses_exit_udp(),
            Self::Proxy(d) => d.refuses_exit_udp(),
        }
    }

    async fn dial_tcp(
        &self,
        class: FlowClass,
        dst: core::net::SocketAddr,
    ) -> Result<tokio::net::TcpStream, DialError> {
        match self {
            Self::Direct => DirectDialer.dial_tcp(class, dst).await,
            Self::HostExit => HostExitDialer.dial_tcp(class, dst).await,
            Self::ExitDns(d) => d.dial_tcp(class, dst).await,
            Self::Proxy(d) => d.dial_tcp(class, dst).await,
        }
    }

    async fn dial_udp(
        &self,
        class: FlowClass,
        dst: core::net::SocketAddr,
    ) -> Result<DialedUdp, DialError> {
        match self {
            Self::Direct => DirectDialer.dial_udp(class, dst).await,
            Self::HostExit => HostExitDialer.dial_udp(class, dst).await,
            Self::ExitDns(d) => d.dial_udp(class, dst).await,
            Self::Proxy(d) => d.dial_udp(class, dst).await,
        }
    }
}

/// Active fail-closed task supervisor for a running sharded forwarder.
///
/// Polls the `JoinSet` owning every shard's `Netstack`, downlink pump, `Forwarder`, and the single
/// uplink dispatcher. If **any** child task terminates or panics while `!shutting_down`, the
/// supervisor immediately calls `actor.kill()` on `ForwarderActor` so `RunningForwarder` drops
/// (reclaiming `SharedPortBudget`) and `SecurityGuard` tears down forwarding fail-closed.
struct SupervisedTasks {
    shutting_down: Arc<AtomicBool>,
    supervisor: tokio::task::AbortHandle,
}

impl Drop for SupervisedTasks {
    fn drop(&mut self) {
        self.shutting_down.store(true, Ordering::Release);
        self.supervisor.abort();
    }
}

struct RunningForwarder {
    _tasks: SupervisedTasks,
    #[cfg(feature = "tun")]
    channel: Channel,
    #[cfg(test)]
    shard_channels: Vec<Channel>,
    /// Live handles to swap every shard forwarder's accept/dial route table at runtime (a
    /// `set_advertise_routes`). New flows see the new set; in-flight flows keep their classification.
    route_updaters: Vec<RouteUpdater>,
}

struct PendingForwarder {
    env: Env,
    config: netstack::netcore::Config,
    netstack_up: OverlayToDataplane,
    netstack_down: OverlayFromDataplane,
    routes: Vec<ipnet::IpNet>,
}

pub struct ForwarderActor {
    slf: WeakActorRef<Self>,
    running: Option<RunningForwarder>,
    pending: Option<PendingForwarder>,
    is_tun_mode: bool,
    shard_override: Option<usize>,
}

/// Lazy handle to the forwarder netstack's overlay [`Channel`].
///
/// Avoids starting the forwarder's `smoltcp` netstack (and its 4096-slot bounded ingress pipe)
/// until a TUN-mode consumer actually needs overlay egress (a recursive/split-DNS/DoH query, a
/// forwarded DNS-over-TCP query, or a forwarded `peerapi` DoH query).
#[cfg(feature = "tun")]
#[derive(Clone)]
#[allow(dead_code)]
pub struct LazyForwarderChannel {
    actor: Option<ActorRef<ForwarderActor>>,
    cached: std::sync::Arc<tokio::sync::OnceCell<Channel>>,
}

#[cfg(feature = "tun")]
impl LazyForwarderChannel {
    pub(crate) fn new(actor: ActorRef<ForwarderActor>) -> Self {
        Self {
            actor: Some(actor),
            cached: std::sync::Arc::new(tokio::sync::OnceCell::new()),
        }
    }

    #[cfg(test)]
    pub(crate) fn from_ready(channel: Channel) -> Self {
        Self {
            actor: None,
            cached: std::sync::Arc::new(tokio::sync::OnceCell::from(channel)),
        }
    }

    #[cfg(test)]
    pub(crate) fn empty_for_test() -> Self {
        Self {
            actor: None,
            cached: std::sync::Arc::new(tokio::sync::OnceCell::new()),
        }
    }

    #[cfg(test)]
    pub(crate) fn is_initialized(&self) -> bool {
        self.cached.initialized()
    }

    #[allow(dead_code)]
    pub(crate) async fn get(&self) -> Result<Channel, Error> {
        self.cached
            .get_or_try_init(async || {
                let actor = self.actor.as_ref().ok_or(Error {
                    kind: crate::ErrorKind::ActorGone,
                    message_ty: None,
                    target_actor: None,
                })?;
                let (channel,) = actor.ask(GetChannel).await?;
                Ok(channel)
            })
            .await
            .cloned()
    }
}

/// Unified overlay [`Channel`] provider supporting an already-running netstack [`Channel`]
/// (netstack mode and unit tests), a [`LazyForwarderChannel`], or a TUN host IPv4 bind address
/// (using unmarked host sockets routed through `keel0`).
#[derive(Clone)]
#[allow(dead_code)]
pub(crate) enum OverlayChannel {
    Ready(Channel),
    #[cfg(feature = "tun")]
    Lazy(LazyForwarderChannel),
    #[cfg(feature = "tun")]
    TunHost(std::net::Ipv4Addr),
}

impl From<Channel> for OverlayChannel {
    fn from(channel: Channel) -> Self {
        Self::Ready(channel)
    }
}

/// Whether the forwarder netstack must be started for the given config and advertised routes.
///
/// Matches [`crate::route_updater::split_inbound_routes`]: inbound packets are routed to the
/// forwarder transport only for locally advertised exit routes (`prefix_len <= 1`), or locally
/// advertised subnet routes whenever not using non-SNAT TUN forwarding. Explicit per-port
/// listeners (`forward_tcp_ports`/`forward_udp_ports`) also require the forwarder to be up.
fn should_start_forwarder(
    snat_subnet_routes: bool,
    is_tun_mode: bool,
    routes: &[ipnet::IpNet],
    has_explicit_ports: bool,
) -> bool {
    if has_explicit_ports {
        return true;
    }
    if routes.is_empty() {
        return false;
    }
    if !is_tun_mode || snat_subnet_routes {
        return true;
    }
    routes.iter().any(|r| r.prefix_len() <= 1)
}

/// Maximum `smoltcp` forwarder shards auto-selected from CPU parallelism (or `8` via explicit
/// `TS_FORWARDER_SHARDS` override, fitting in a 1-byte `dirty_shards` bitmask).
const DEFAULT_MAX_SHARDS: usize = 4;
const HARD_MAX_SHARDS: usize = 8;

fn parse_shard_count(env_override: Option<&str>, hw_parallelism: usize) -> usize {
    if let Some(raw) = env_override
        && let Ok(parsed) = raw.trim().parse::<usize>()
    {
        return parsed.clamp(1, HARD_MAX_SHARDS);
    }
    hw_parallelism.clamp(1, DEFAULT_MAX_SHARDS)
}

fn forwarder_shard_count(active_forwarding: bool) -> usize {
    if !active_forwarding {
        return 1;
    }
    let hw = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2);
    parse_shard_count(std::env::var("TS_FORWARDER_SHARDS").ok().as_deref(), hw)
}

/// Partition an aggregate integer ceiling `total` (`>= 1`) across `num_shards` so the sum across
/// `0..effective_shards` never exceeds `total.max(1)`. Callers clamp `num_shards` to `<= total`
/// when `total >= 1`.
fn split_total_quota(total: usize, shard_idx: usize, num_shards: usize) -> usize {
    let n = num_shards.max(1);
    let total = total.max(n);
    let base = total / n;
    let rem = total % n;
    base + usize::from(shard_idx < rem)
}

/// Build a [`Forwarder`] with the selected [`ForwarderDialer`] and shared [`SharedForwarderQuotas`],
/// spawning its run loop onto `joinset`.
#[allow(clippy::too_many_arguments)]
fn spawn_forwarder(
    joinset: &mut JoinSet<&'static str>,
    shard_idx: usize,
    channel: Channel,
    routes: RouteTable,
    dialer: ForwarderDialer,
    all_ports: bool,
    tcp_ports: Vec<u16>,
    udp_ports: Vec<u16>,
    ingress: netstack::WakingPipeSender,
    quotas: SharedForwarderQuotas,
) -> (RouteUpdater, Option<PortGate>) {
    let (forwarder, gate) = match forwarder_mode(all_ports) {
        ForwarderMode::AllPorts => {
            let (f, g) =
                Forwarder::all_ports_gated_with_quotas(channel, routes, dialer, ingress, quotas);
            (f, Some(g))
        }
        ForwarderMode::Ports => (
            Forwarder::new_with_quotas(channel, routes, dialer, tcp_ports, udp_ports, quotas),
            None,
        ),
    };
    let route_updater = forwarder.route_updater();
    joinset.spawn(async move {
        if let Err(e) = forwarder.run().await {
            tracing::error!(shard_idx, error = %e, "forwarder run loop exited");
        }
        "forwarder-listeners-shard"
    });
    (route_updater, gate)
}

/// Token bucket for IPv6 rejections (TCP RST / ICMPv6) the forwarder sends back to peers:
/// [`RejectBudget::PER_SEC`] per second, bursting to the same.
struct RejectBudget {
    tokens: f64,
    last: std::time::Instant,
}

impl RejectBudget {
    const PER_SEC: f64 = 1000.0;

    fn new() -> Self {
        Self {
            tokens: Self::PER_SEC,
            last: std::time::Instant::now(),
        }
    }

    fn take(&mut self) -> bool {
        let now = std::time::Instant::now();
        let refill = now.duration_since(self.last).as_secs_f64() * Self::PER_SEC;
        self.tokens = (self.tokens + refill).min(Self::PER_SEC);
        self.last = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Which concrete dialer the forwarder is wired with — the anti-leak gate's only output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DialerChoice {
    /// Fail-closed default: structurally refuses exit-node egress.
    Direct,
    /// Explicit opt-in: egresses exit-node flows via this host's real IP.
    HostExit,
    /// Explicit opt-in: egresses exit-node flows through an upstream proxy (fails closed).
    Proxy,
}

/// Pure selection of the forwarder dialer from the `forward_exit_egress` gate and whether an exit
/// proxy is configured, factored out of `on_start` so it can be unit-tested without a netstack.
///
/// - exit egress off => fail-closed `DirectDialer` (a proxy config is ignored unless egress is on).
/// - exit egress on, proxy configured => `ProxyExitDialer` (egress via the proxy IP, fail-closed).
/// - exit egress on, no proxy => `HostExitDialer` (egress via this host's real IP).
fn dialer_choice(forward_exit_egress: bool, has_exit_proxy: bool) -> DialerChoice {
    match (forward_exit_egress, has_exit_proxy) {
        (false, _) => DialerChoice::Direct,
        (true, true) => DialerChoice::Proxy,
        (true, false) => DialerChoice::HostExit,
    }
}

/// Whether the forwarder runs in all-port mode or forwards an explicit port set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ForwarderMode {
    /// All TCP/UDP ports per advertised route (gated on-demand listeners).
    AllPorts,
    /// Exactly the configured TCP/UDP port sets.
    Ports,
}

/// Pure selection of the forwarder port mode from the `forward_all_ports` flag. All-port mode is
/// chosen iff (and only iff) `forward_all_ports` is set; otherwise the explicit port sets.
fn forwarder_mode(forward_all_ports: bool) -> ForwarderMode {
    if forward_all_ports {
        ForwarderMode::AllPorts
    } else {
        ForwarderMode::Ports
    }
}

impl Actor for ForwarderActor {
    type Args = (
        Env,
        netstack::netcore::Config,
        OverlayToDataplane,
        OverlayFromDataplane,
        bool,
    );
    type Error = Error;

    async fn on_start(
        (env, config, netstack_up, netstack_down, is_tun_mode): Self::Args,
        slf: ActorRef<Self>,
    ) -> Result<Self, Self::Error> {
        Self::init(
            (env, config, netstack_up, netstack_down, is_tun_mode),
            None,
            slf.downgrade(),
        )
        .await
    }
}

impl ForwarderActor {
    async fn init(
        (env, config, netstack_up, netstack_down, is_tun_mode): <Self as Actor>::Args,
        shard_override: Option<usize>,
        slf: WeakActorRef<Self>,
    ) -> Result<Self, Error> {
        let routes = env.forward_routes.as_ref().clone();
        let has_explicit_ports =
            !env.forward_tcp_ports.is_empty() || !env.forward_udp_ports.is_empty();
        let start_eagerly = should_start_forwarder(
            env.snat_subnet_routes,
            is_tun_mode,
            &routes,
            has_explicit_ports,
        );
        let pending = PendingForwarder {
            env,
            config,
            netstack_up,
            netstack_down,
            routes,
        };
        if start_eagerly {
            let running = start_forwarder(pending, true, shard_override, slf.clone()).await?;
            Ok(Self {
                slf,
                running: Some(running),
                pending: None,
                is_tun_mode,
                shard_override,
            })
        } else {
            tracing::debug!(
                is_tun_mode,
                "forwarder dormant (lazy netstack; no active forwarding routes)"
            );
            Ok(Self {
                slf,
                running: None,
                pending: Some(pending),
                is_tun_mode,
                shard_override,
            })
        }
    }
}

struct ShardIngress {
    tx: netstack::WakingPipeSender,
    gate: Option<PortGate>,
}

async fn start_forwarder(
    pending: PendingForwarder,
    active_forwarding: bool,
    shard_override: Option<usize>,
    slf: WeakActorRef<ForwarderActor>,
) -> Result<RunningForwarder, Error> {
    let PendingForwarder {
        env,
        config,
        netstack_up,
        netstack_down,
        routes: forward_routes,
    } = pending;

    let raw_shards = match shard_override {
        Some(n) if active_forwarding => n.clamp(1, HARD_MAX_SHARDS),
        _ => forwarder_shard_count(active_forwarding),
    };
    // Never choose more shards than configured per-stack socket caps (`>= 1`), so partitioning
    // never rounds aggregate `max_unaccepted_tcp_sockets` or `max_pending_tcp_closes` upward.
    let num_shards = raw_shards
        .min(config.max_unaccepted_tcp_sockets.max(1))
        .min(config.max_pending_tcp_closes.max(1))
        .max(1);
    let routes = RouteTable::new(forward_routes.iter().copied());
    let all_ports = env.forward_all_ports;
    let tcp_ports = env.forward_tcp_ports.as_ref().clone();
    let udp_ports = env.forward_udp_ports.as_ref().clone();
    let n_routes = forward_routes.len();
    let n_tcp_ports = tcp_ports.len();
    let n_udp_ports = udp_ports.len();

    let choice = dialer_choice(env.forward_exit_egress, env.exit_proxy.is_some());
    let dialer = match choice {
        DialerChoice::Proxy => {
            let proxy_config = env
                .exit_proxy
                .clone()
                .expect("dialer_choice returned Proxy without an exit proxy configured");
            ForwarderDialer::Proxy(Arc::new(ProxyExitDialer::new(proxy_config)))
        }
        DialerChoice::HostExit => match env.exit_node_dns {
            Some(dns) => ForwarderDialer::ExitDns(ExitDnsDialer::new(HostExitDialer, dns)),
            None => ForwarderDialer::HostExit,
        },
        DialerChoice::Direct => ForwarderDialer::Direct,
    };

    let shared_quotas = SharedForwarderQuotas::new();
    let mut joinset: JoinSet<&'static str> = JoinSet::new();
    let mut route_updaters = Vec::with_capacity(num_shards);
    let mut shard_ingresses = Vec::with_capacity(num_shards);
    #[cfg(feature = "tun")]
    let mut primary_channel: Option<Channel> = None;
    #[cfg(test)]
    let mut shard_channels: Vec<Channel> = Vec::with_capacity(num_shards);

    for shard_idx in 0..num_shards {
        let shard_ingress_pkts = split_total_quota(
            crate::netstack_actor::INGRESS_QUEUE_PACKETS,
            shard_idx,
            num_shards,
        );
        let shard_max_unaccepted =
            split_total_quota(config.max_unaccepted_tcp_sockets.max(1), shard_idx, num_shards);
        let shard_max_pending_closes =
            split_total_quota(config.max_pending_tcp_closes.max(1), shard_idx, num_shards);
        let mut shard_cfg = config.clone();
        shard_cfg.max_unaccepted_tcp_sockets = shard_max_unaccepted;
        shard_cfg.max_pending_tcp_closes = shard_max_pending_closes;
        shard_cfg.tcp_listen_backlog = shard_cfg.tcp_listen_backlog.min(shard_max_unaccepted);

        let (
            mut netstack,
            netstack::WakingPipe {
                rx: mut shard_down_rx,
                tx: shard_down_tx,
            },
        ) = crate::netstack_actor::piped_ingress_bounded_with_cap(shard_cfg, shard_ingress_pkts);
        let channel = netstack.command_channel();
        #[cfg(feature = "tun")]
        if shard_idx == 0 {
            primary_channel = Some(channel.clone());
        }
        #[cfg(test)]
        shard_channels.push(channel.clone());

        joinset.spawn(async move {
            netstack.run_tokio().await;
            "forwarder-netstack-shard"
        });

        // Pump packets emitted by this shard's forwarder netstack down into the dataplane.
        let shard_up = netstack_up.clone();
        joinset.spawn(async move {
            while let Some(first) = shard_down_rx.recv_async().await {
                let mut batch =
                    ts_packet::pool::acquire_packet_vec(crate::netstack_actor::EGRESS_BATCH);
                batch.push(crate::netstack_actor::into_packet(first));
                while batch.len() < crate::netstack_actor::EGRESS_BATCH
                    && let Some(more) = shard_down_rx.try_recv()
                {
                    batch.push(crate::netstack_actor::into_packet(more));
                }
                if shard_up.send(batch).is_err() {
                    break;
                }
            }
            tracing::warn!(shard_idx, "forwarder netstack shard downlink shut down!");
            "forwarder-downlink-shard"
        });

        if let Err(e) = channel.set_any_ip(true).await {
            tracing::error!(shard_idx, error = %e, "enabling any-IP on forwarder netstack shard");
            return Err(Error {
                kind: crate::ErrorKind::ActorGone,
                message_ty: None,
                target_actor: None,
            });
        }

        let (route_updater, gate) = spawn_forwarder(
            &mut joinset,
            shard_idx,
            channel,
            routes.clone(),
            dialer.clone(),
            all_ports,
            tcp_ports.clone(),
            udp_ports.clone(),
            shard_down_tx.clone(),
            shared_quotas.clone(),
        );
        route_updaters.push(route_updater);
        shard_ingresses.push(ShardIngress {
            tx: shard_down_tx,
            gate,
        });
    }

    let reject_up = netstack_up;
    // Single uplink dispatcher: enforces the 1000/s process-wide IPv6 rejection budget, hashes
    // IPv4 flows (and quoted ICMP errors + IPv4 fragments) deterministically onto owning shards,
    // commits fragment affinity strictly AFTER `PortGate` admission, and coalesces wakeups to at
    // most 1 `notify_receive()` per touched shard per batch.
    joinset.spawn(async move {
        let mut reject_budget = RejectBudget::new();
        let mut dispatcher = FragShardDispatcher::with_random_seed(num_shards);
        let batching = ts_netstack_smoltcp::netcore::experiment::rx_batch_enabled();
        let dirty_shards = AtomicU8::new(0);
        let admit = |b: &[u8]| {
            if b.first().is_some_and(|v| v >> 4 == 6) {
                if reject_budget.take()
                    && let Some(reply) = ts_forwarder::reject_ipv6(b)
                    && reject_up.send(vec![reply.into()]).is_err()
                {
                    tracing::debug!("dataplane gone; IPv6 rejection not sent");
                }
                return true;
            }
            let (shard_idx, pending_frag) = dispatcher.classify_packet(b);
            let shard = &shard_ingresses[shard_idx];
            let bit = 1u8 << (shard_idx as u8);
            let pass = |pkt: &[u8]| {
                if batching {
                    let ok = shard.tx.try_send_deferred(pkt);
                    if ok && (dirty_shards.load(Ordering::Relaxed) & bit) == 0 {
                        dirty_shards.fetch_or(bit, Ordering::Relaxed);
                    }
                    ok
                } else {
                    shard.tx.try_send(pkt)
                }
            };
            let accepted = match &shard.gate {
                Some(gate) => {
                    (if batching {
                        gate.ingress_with(b, pass)
                    } else {
                        gate.ingress(b)
                    }) != Admit::Dropped
                }
                None => pass(b),
            };
            if accepted && let Some(pending) = pending_frag {
                dispatcher.commit_frag_affinity(pending);
            }
            accepted
        };
        crate::netstack_actor::pump_ingress_with_batch_wake(
            netstack_down,
            admit,
            || {
                if batching {
                    let mut mask = dirty_shards.swap(0, Ordering::Relaxed);
                    while mask != 0 {
                        let idx = mask.trailing_zeros() as usize;
                        shard_ingresses[idx].tx.notify_receive();
                        mask &= mask - 1;
                    }
                }
            },
            "forwarder",
            batching,
        )
        .await;

        tracing::warn!("forwarder netstack uplink shut down!");
        "forwarder-uplink-dispatcher"
    });

    let shutting_down = Arc::new(AtomicBool::new(false));
    let shutting_down_sup = Arc::clone(&shutting_down);
    let supervisor = tokio::spawn(async move {
        if let Some(outcome) = joinset.join_next().await
            && !shutting_down_sup.load(Ordering::Acquire)
        {
            match outcome {
                Ok(role) => {
                    tracing::error!(
                        role,
                        "forwarder worker exited unexpectedly; stopping ForwarderActor fail-closed"
                    );
                }
                Err(err) => {
                    tracing::error!(
                        error = %err,
                        "forwarder worker panicked/cancelled; stopping ForwarderActor fail-closed"
                    );
                }
            }
            if let Some(actor) = slf.upgrade() {
                // Immediate abort (`kill`) bypasses any queued mailbox messages so `SecurityGuard`
                // observes fail-closed termination without delay (`[R2-M1]`, `[R2-M2]`).
                actor.kill();
            }
        }
    })
    .abort_handle();

    tracing::debug!(
        num_shards,
        n_routes,
        n_tcp_ports,
        n_udp_ports,
        all_ports,
        exit_egress = env.forward_exit_egress,
        exit_proxy = env.exit_proxy.is_some(),
        exit_node_dns = ?env.exit_node_dns,
        dialer = ?choice,
        "forwarder started"
    );

    Ok(RunningForwarder {
        _tasks: SupervisedTasks {
            shutting_down,
            supervisor,
        },
        #[cfg(feature = "tun")]
        channel: primary_channel.expect("num_shards >= 1 guarantees shard 0 channel"),
        #[cfg(test)]
        shard_channels,
        route_updaters,
    })
}

#[cfg(feature = "tun")]
#[derive(Debug, Clone, Copy)]
pub struct GetChannel;

pub struct UpdateRoutes {
    pub routes: Vec<ipnet::IpNet>,
}

impl ForwarderActor {
    async fn ensure_started(&mut self, active_forwarding: bool) -> Result<&RunningForwarder, Error> {
        match self.running {
            Some(ref running) => Ok(running),
            None => {
                let pending = self.pending.take().ok_or(Error {
                    kind: crate::ErrorKind::ActorGone,
                    message_ty: None,
                    target_actor: None,
                })?;
                let running =
                    start_forwarder(pending, active_forwarding, self.shard_override, self.slf.clone())
                        .await?;
                Ok(self.running.insert(running))
            }
        }
    }

    #[cfg(feature = "tun")]
    pub async fn get_channel(&mut self) -> Result<(Channel,), Error> {
        let active = self.pending.as_ref().is_some_and(|p| {
            let has_ports =
                !p.env.forward_tcp_ports.is_empty() || !p.env.forward_udp_ports.is_empty();
            should_start_forwarder(
                p.env.snat_subnet_routes,
                self.is_tun_mode,
                &p.routes,
                has_ports,
            )
        });
        let running = self.ensure_started(active).await?;
        Ok((running.channel.clone(),))
    }

    /// Replace the forwarder's accept/dial route table with `routes` (a runtime
    /// `set_advertise_routes`). New flows are classified against the new set; in-flight flows keep
    /// their existing classification. The local half of advertising routes — paired with the wire
    /// half (re-advertising `Hostinfo.RoutableIPs` to control) so the node both forwards and is
    /// granted exactly the prefixes it advertises.
    pub async fn update_routes(&mut self, routes: Vec<ipnet::IpNet>) -> Result<(), Error> {
        if let Some(running) = &self.running {
            let table = RouteTable::new(routes);
            for updater in &running.route_updaters {
                updater.update(table.clone());
            }
            return Ok(());
        }
        let need_start = if let Some(pending) = &mut self.pending {
            pending.routes = routes;
            let has_explicit_ports = !pending.env.forward_tcp_ports.is_empty()
                || !pending.env.forward_udp_ports.is_empty();
            should_start_forwarder(
                pending.env.snat_subnet_routes,
                self.is_tun_mode,
                &pending.routes,
                has_explicit_ports,
            )
        } else {
            return Err(Error {
                kind: crate::ErrorKind::ActorGone,
                message_ty: None,
                target_actor: None,
            });
        };
        if need_start {
            let _ = self.ensure_started(true).await?;
        }
        Ok(())
    }

    fn is_permanently_failed(&self) -> bool {
        self.running.is_none() && self.pending.is_none()
    }
}

fn stop_self_async(actor: &ActorRef<ForwarderActor>) {
    let actor = actor.clone();
    tokio::spawn(async move {
        let _ = actor.stop_gracefully().await;
    });
}

#[cfg(feature = "tun")]
impl Message<GetChannel> for ForwarderActor {
    type Reply = Result<(Channel,), Error>;

    async fn handle(&mut self, _: GetChannel, ctx: &mut Context<Self, Self::Reply>) -> Self::Reply {
        let res = self.get_channel().await;
        if res.is_err() && self.is_permanently_failed() {
            // Mirror eager `on_start` failure: stop the actor (off-task so a full bounded mailbox
            // can never self-deadlock `handle`) so `SecurityGuard` aborts forwarding fail-closed.
            stop_self_async(ctx.actor_ref());
        }
        res
    }
}

impl Message<UpdateRoutes> for ForwarderActor {
    type Reply = Result<(), Error>;

    async fn handle(
        &mut self,
        msg: UpdateRoutes,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let res = self.update_routes(msg.routes).await;
        if res.is_err() && self.is_permanently_failed() {
            stop_self_async(ctx.actor_ref());
        }
        res
    }
}

#[cfg(test)]
mod tests {
    /// The IPv6 rejection budget allows a burst of `PER_SEC`, then refuses until it refills.
    #[test]
    fn reject_budget_caps_burst() {
        let mut b = super::RejectBudget::new();
        let allowed = (0..3000).filter(|_| b.take()).count();
        assert!((1000..1010).contains(&allowed), "allowed {allowed}");
    }

    use super::*;
    use crate::env::ForwarderConfig;

    /// Build a `ForwarderConfig` toggling only the two gate bools (the historically swap-prone
    /// adjacent params), leaving everything else fail-closed/empty.
    fn cfg(forward_all_ports: bool, forward_exit_egress: bool) -> ForwarderConfig {
        ForwarderConfig {
            accept_routes: false,
            snat_subnet_routes: true,
            accept_dns: true,
            exit_node: None,
            forward_routes: vec![],
            forward_tcp_ports: vec![],
            forward_udp_ports: vec![],
            forward_all_ports,
            forward_exit_egress,
            block_incoming: false,
            exit_node_allow_host_lan: false,
            exit_proxy: None,
            exit_node_dns: None,
            peerapi_port: None,
            enable_ipv6: false,
            wireguard_listen_port: None,
            wireguard_port_pinned: false,
            network_monitor: false,
            port_mapper: None,
            persistent_keepalive_interval: None,
        }
    }

    fn proxy_cfg() -> ts_forwarder::ProxyConfig {
        ts_forwarder::ProxyConfig {
            addr: "203.0.113.7:1080".parse().unwrap(),
            scheme: ts_forwarder::ProxyScheme::Socks5,
            auth: None,
        }
    }

    #[test]
    fn host_exit_dialer_iff_forward_exit_egress() {
        // Fail-closed default: no exit egress => the direct (refusing) dialer.
        assert_eq!(
            dialer_choice(cfg(false, false).forward_exit_egress, false),
            DialerChoice::Direct
        );
        // Opt-in: exit egress, no proxy => the host-exit dialer that egresses via the real IP.
        assert_eq!(
            dialer_choice(cfg(false, true).forward_exit_egress, false),
            DialerChoice::HostExit
        );
        // The all-ports flag is orthogonal: it must not affect the dialer gate.
        assert_eq!(
            dialer_choice(cfg(true, false).forward_exit_egress, false),
            DialerChoice::Direct
        );
        assert_eq!(
            dialer_choice(cfg(true, true).forward_exit_egress, false),
            DialerChoice::HostExit
        );
    }

    #[test]
    fn proxy_dialer_iff_exit_egress_and_proxy_configured() {
        // Exit egress on + proxy configured => proxy dialer (egress via the proxy IP).
        assert_eq!(
            dialer_choice(cfg(false, true).forward_exit_egress, true),
            DialerChoice::Proxy
        );
        // A configured proxy with exit egress OFF must NOT enable proxy egress — fail-closed wins,
        // so the real IP can never leak just because a proxy happens to be configured.
        assert_eq!(
            dialer_choice(cfg(false, false).forward_exit_egress, true),
            DialerChoice::Direct
        );
        // Exit egress on, no proxy => host-exit (real IP), proxy dialer only when one is set.
        assert_eq!(
            dialer_choice(cfg(false, true).forward_exit_egress, false),
            DialerChoice::HostExit
        );
    }

    #[test]
    fn exit_proxy_converts_through_control_config() {
        // The transport-only ts_control type round-trips into the ts_forwarder dialer config via
        // ForwarderConfig::from_control_config (the only place ts_control<->ts_forwarder cross).
        let control = ts_control::Config {
            forward_exit_egress: true,
            exit_proxy: Some(ts_control::ExitProxyConfig {
                addr: "198.51.100.9:8080".parse().unwrap(),
                scheme: ts_control::ExitProxyScheme::HttpConnect,
                auth: Some(("user".to_owned(), "pass".to_owned())),
            }),
            ..Default::default()
        };

        let fwd = ForwarderConfig::from_control_config(&control);
        // It selects the proxy dialer.
        assert_eq!(
            dialer_choice(fwd.forward_exit_egress, fwd.exit_proxy.is_some()),
            DialerChoice::Proxy
        );
        let proxy = fwd.exit_proxy.expect("proxy threaded through");
        assert_eq!(proxy.addr, "198.51.100.9:8080".parse().unwrap());
        assert_eq!(proxy.scheme, ts_forwarder::ProxyScheme::HttpConnect);
        assert_eq!(proxy.auth, Some(("user".to_owned(), "pass".to_owned())));
    }

    #[test]
    fn exit_proxy_absent_when_unconfigured() {
        let control = ts_control::Config::default();
        let fwd = ForwarderConfig::from_control_config(&control);
        assert!(fwd.exit_proxy.is_none());
        // Touch the helper constructor so it's covered and the unused-fn lint stays quiet.
        let cfg = proxy_cfg();
        assert_eq!(cfg.scheme, ts_forwarder::ProxyScheme::Socks5);
    }

    #[test]
    fn all_ports_mode_iff_forward_all_ports() {
        assert_eq!(
            forwarder_mode(cfg(false, false).forward_all_ports),
            ForwarderMode::Ports
        );
        assert_eq!(
            forwarder_mode(cfg(true, false).forward_all_ports),
            ForwarderMode::AllPorts
        );
        // Orthogonal to the exit-egress gate.
        assert_eq!(
            forwarder_mode(cfg(false, true).forward_all_ports),
            ForwarderMode::Ports
        );
        assert_eq!(
            forwarder_mode(cfg(true, true).forward_all_ports),
            ForwarderMode::AllPorts
        );
    }

    #[test]
    fn lazy_forwarder_starts_only_when_routes_or_ports_require_it() {
        let subnet: ipnet::IpNet = "192.168.100.0/24".parse().unwrap();
        let exit_v4: ipnet::IpNet = "0.0.0.0/0".parse().unwrap();

        // Ordinary VPS node (no routes, no explicit ports): dormant in both modes.
        assert!(!should_start_forwarder(true, true, &[], false));
        assert!(!should_start_forwarder(true, false, &[], false));

        // OpenWrt router with `--snat-subnet-routes=false`: kernel TUN forwards LAN subnets
        // directly, so userspace forwarder stays dormant unless exit-node is also advertised.
        assert!(!should_start_forwarder(false, true, &[subnet], false));
        assert!(should_start_forwarder(
            false,
            true,
            &[subnet, exit_v4],
            false
        ));

        // SNAT subnet router (or netstack-mode subnet router): must start eagerly.
        assert!(should_start_forwarder(true, true, &[subnet], false));
        assert!(should_start_forwarder(false, false, &[subnet], false));

        // Explicit port list: must start eagerly.
        assert!(should_start_forwarder(false, true, &[], true));
    }

    #[test]
    fn shard_count_and_quota_partitioning_conserve_global_ceilings() {
        assert_eq!(parse_shard_count(None, 1), 1);
        assert_eq!(parse_shard_count(None, 2), 2);
        assert_eq!(parse_shard_count(None, 12), 4);
        assert_eq!(parse_shard_count(Some("0"), 8), 1);
        assert_eq!(parse_shard_count(Some("6"), 2), 6);
        assert_eq!(parse_shard_count(Some("32"), 8), 8);

        for num_shards in 1..=8 {
            let sum_pkts: usize = (0..num_shards)
                .map(|i| {
                    split_total_quota(
                        crate::netstack_actor::INGRESS_QUEUE_PACKETS,
                        i,
                        num_shards,
                    )
                })
                .sum();
            assert_eq!(sum_pkts, crate::netstack_actor::INGRESS_QUEUE_PACKETS);

            let sum_unaccepted: usize = (0..num_shards)
                .map(|i| split_total_quota(512, i, num_shards))
                .sum();
            assert_eq!(sum_unaccepted, 512);

            let sum_pending_closes: usize = (0..num_shards)
                .map(|i| split_total_quota(512, i, num_shards))
                .sum();
            assert_eq!(sum_pending_closes, 512);
        }
    }

    #[derive(Debug, Clone, Copy)]
    struct InspectShardCount;

    impl Message<InspectShardCount> for ForwarderActor {
        type Reply = usize;

        async fn handle(
            &mut self,
            _: InspectShardCount,
            _ctx: &mut Context<Self, Self::Reply>,
        ) -> Self::Reply {
            self.running
                .as_ref()
                .map_or(0, |r| r.shard_channels.len())
        }
    }

    #[derive(Debug, Clone, Copy)]
    struct SetShardOverride(usize);

    impl Message<SetShardOverride> for ForwarderActor {
        type Reply = ();

        async fn handle(
            &mut self,
            SetShardOverride(shards): SetShardOverride,
            _ctx: &mut Context<Self, Self::Reply>,
        ) {
            self.shard_override = Some(shards);
        }
    }

    async fn spawn_for_test_with_shards(
        env: Env,
        config: netstack::netcore::Config,
        fwd_up: crate::dataplane::OverlayToDataplane,
        fwd_down: crate::dataplane::OverlayFromDataplane,
        routes: Vec<ipnet::IpNet>,
        shards: usize,
    ) -> ActorRef<ForwarderActor> {
        use crate::actor::Spawn as _;
        let actor = ForwarderActor::spawn((env, config, fwd_up, fwd_down, false));
        actor.ask(SetShardOverride(shards)).await.unwrap();
        actor.ask(UpdateRoutes { routes }).await.unwrap();
        actor
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn multi_shard_forwarder_actor_forwards_parallel_tcp_streams_and_updates_routes() {
        use core::net::{Ipv4Addr, SocketAddr};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;

        use netstack::{CreateSocket, WakingPipe, WakingPipeDev};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        use crate::dataplane::{DatapathActivity, OverlayToDataplane};

        let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let backend_hits = Arc::new(AtomicUsize::new(0));
        let hits_cl = Arc::clone(&backend_hits);
        let backend_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = backend.accept().await else {
                    break;
                };
                hits_cl.fetch_add(1, Ordering::Relaxed);
                tokio::spawn(async move {
                    let mut req = Vec::new();
                    if sock.read_to_end(&mut req).await.is_ok() {
                        drop(sock.write_all(&req).await);
                        drop(sock.shutdown().await);
                    }
                });
            }
        });

        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let fwd_cfg = cfg(true, false);
        let env = Env::new(ts_keys::NodeState::generate(), shutdown_rx, fwd_cfg);

        let (fwd_up, mut from_fwd) = OverlayToDataplane::for_test(DatapathActivity::new());
        let (to_fwd, fwd_down) = tokio::sync::mpsc::channel(512);

        // Explicitly force 4 shards regardless of host/CI CPU count (also exercises dormant ->
        // lazy multi-shard activation via `UpdateRoutes`).
        let actor = spawn_for_test_with_shards(
            env,
            netstack::netcore::Config::default(),
            fwd_up,
            fwd_down,
            vec!["127.0.0.0/8".parse().unwrap()],
            4,
        )
        .await;
        assert_eq!(actor.ask(InspectShardCount).await.unwrap(), 4);

        // Peer userspace netstack (`100.64.0.9`) exchanging raw IPv4 packets with `ForwarderActor`.
        let (peer_dev_pipe, mut peer_wire) = WakingPipe::unbounded();
        let mut peer_stack = netstack::Netstack::new(
            WakingPipeDev {
                pipe: peer_dev_pipe,
                mtu: 1280,
                medium: netstack::netcore::smoltcp::phy::Medium::Ip,
            },
            netstack::netcore::Config {
                mtu: 1280,
                ..Default::default()
            },
        );
        let peer_ch = peer_stack.command_channel();
        let peer_run = tokio::spawn(async move { peer_stack.run_tokio().await });
        peer_ch
            .set_ips([Ipv4Addr::new(100, 64, 0, 9).into()])
            .await
            .unwrap();

        let to_peer_tx = peer_wire.tx.clone();
        let pump_to_fwd = tokio::spawn(async move {
            while let Some(pkt) = peer_wire.rx.recv_async().await {
                let mut batch = vec![ts_packet::PacketMut::from(pkt.as_ref())];
                while batch.len() < 32
                    && let Some(more) = peer_wire.rx.try_recv()
                {
                    batch.push(ts_packet::PacketMut::from(more.as_ref()));
                }
                if to_fwd.send(batch.into()).await.is_err() {
                    break;
                }
            }
        });
        let pump_from_fwd = tokio::spawn(async move {
            while let Some(batch) = from_fwd.recv().await {
                for pkt in batch {
                    to_peer_tx.send_async(pkt.as_ref()).await;
                }
            }
        });

        // Drive 8 parallel TCP streams across the 4 shards simultaneously and verify payload echo.
        let mut handles = Vec::new();
        for idx in 0..8u16 {
            let ch = peer_ch.clone();
            handles.push(tokio::spawn(async move {
                let local = SocketAddr::from((Ipv4Addr::new(100, 64, 0, 9), 41_000 + idx));
                let mut stream = tokio::time::timeout(
                    Duration::from_secs(5),
                    ch.tcp_connect(local, backend_addr),
                )
                .await
                .expect("tcp_connect timeout")
                .expect("tcp_connect ok");
                let payload: Vec<u8> = (0..32_768)
                    .map(|b| ((b + usize::from(idx)) % 251) as u8)
                    .collect();
                stream.write_all(&payload).await.unwrap();
                stream.shutdown_write();
                let mut echoed = Vec::new();
                tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut echoed))
                    .await
                    .expect("echo timeout")
                    .unwrap();
                assert_eq!(echoed, payload);
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
        assert_eq!(backend_hits.load(Ordering::Relaxed), 8);

        // Revoke routes dynamically across ALL shards via `UpdateRoutes` and verify new flows drop.
        actor
            .ask(UpdateRoutes { routes: vec![] })
            .await
            .unwrap();
        let blocked = tokio::time::timeout(
            Duration::from_millis(250),
            peer_ch.tcp_connect(
                SocketAddr::from((Ipv4Addr::new(100, 64, 0, 9), 42_999)),
                backend_addr,
            ),
        )
        .await;
        assert!(
            blocked.is_err(),
            "revoked routes across all shards must prevent PortGate from admitting new cold/open flows"
        );

        pump_to_fwd.abort();
        pump_from_fwd.abort();
        peer_run.abort();
        backend_task.abort();
        drop(actor.stop_gracefully().await);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn worker_exit_triggers_fail_closed_forwarder_actor_shutdown() {
        use std::time::Duration;

        use crate::dataplane::{DatapathActivity, OverlayToDataplane};

        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let fwd_cfg = cfg(true, false);
        let env = Env::new(ts_keys::NodeState::generate(), shutdown_rx, fwd_cfg);

        let (fwd_up, _from_fwd) = OverlayToDataplane::for_test(DatapathActivity::new());
        let (to_fwd, fwd_down) = tokio::sync::mpsc::channel(16);

        let actor = spawn_for_test_with_shards(
            env,
            netstack::netcore::Config::default(),
            fwd_up,
            fwd_down,
            vec!["127.0.0.0/8".parse().unwrap()],
            4,
        )
        .await;
        assert_eq!(actor.ask(InspectShardCount).await.unwrap(), 4);

        // Simulate unexpected termination of the uplink pump (dataplane ingress channel dropped):
        // the supervisor must detect the worker exit and shut `ForwarderActor` down fail-closed
        // so `SecurityGuard` fires and all `PortGate`s drop cleanly.
        drop(to_fwd);
        tokio::time::timeout(Duration::from_secs(2), actor.wait_for_shutdown())
            .await
            .expect("ForwarderActor must shut down fail-closed when a supervised worker exits");

        // Also verify weak self-reference hygiene: dropping the sole external `ActorRef` of a
        // running multi-shard `ForwarderActor` closes its mailbox and terminates the actor cleanly
        // without any strong self-reference cycle (`[R2-M1]`).
        let (_shutdown_tx2, shutdown_rx2) = tokio::sync::watch::channel(false);
        let env2 = Env::new(ts_keys::NodeState::generate(), shutdown_rx2, cfg(true, false));
        let (fwd_up2, _from_fwd2) = OverlayToDataplane::for_test(DatapathActivity::new());
        let (_to_fwd2, fwd_down2) = tokio::sync::mpsc::channel(16);
        let actor2 = spawn_for_test_with_shards(
            env2,
            netstack::netcore::Config::default(),
            fwd_up2,
            fwd_down2,
            vec!["127.0.0.0/8".parse().unwrap()],
            4,
        )
        .await;
        let weak2 = actor2.downgrade();
        drop(actor2);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while weak2.upgrade().is_some() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            weak2.upgrade().is_none(),
            "dropping external ActorRef must shut down ForwarderActor without self-reference leak"
        );
    }
}
