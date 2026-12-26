//! The forwarder orchestrator: owns the listener/bind tasks, shared quotas, and route state.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, Weak},
};

use tokio::sync::Semaphore;
use ts_netstack_smoltcp::{WakingPipeSender, netcore::Channel};

use crate::{
    all_port::{
        MAX_GLOBAL_TCP_SPLICES, MAX_GLOBAL_UDP_FLOWS, MAX_PORTS, run_gated_all_ports,
        run_tcp_all_ports, run_udp_all_ports,
    },
    class::RouteTable,
    dialer::RealDialer,
    port_gate::{MAX_FLOWS_PER_SRC, OpenRequests, PerSrcFlowLimiter, PortGate, SharedPortBudget},
    tcp::{MAX_INFLIGHT_SPLICES, run_tcp_port},
    udp::{MAX_PENDING_BYTES_PER_PORT, MAX_PENDING_DIALS, MAX_UDP_FLOWS, UdpPortQuota, run_udp_port},
};

struct QuotasInner {
    global_tcp_splices: Arc<Semaphore>,
    global_udp_flows: Arc<Semaphore>,
    per_src_flows: Arc<PerSrcFlowLimiter>,
    port_budget: SharedPortBudget,
    per_port_tcp_limit: usize,
    per_port_udp_limit: usize,
    tcp_ports: Mutex<HashMap<u16, Weak<Semaphore>>>,
    udp_ports: Mutex<HashMap<u16, Weak<UdpPortQuota>>>,
}

/// Process-wide DoS and resource budgets shared across sharded [`Forwarder`] workers so running
/// `N` multi-core `smoltcp` shards never multiplies flow, port, or memory limits by `N`.
#[derive(Clone)]
pub struct SharedForwarderQuotas {
    inner: Arc<QuotasInner>,
}

impl Default for SharedForwarderQuotas {
    fn default() -> Self {
        Self::new()
    }
}

impl SharedForwarderQuotas {
    /// Construct a shared quota set with the standard process-wide forwarding ceilings.
    pub fn new() -> Self {
        Self::with_limits(
            MAX_GLOBAL_TCP_SPLICES,
            MAX_GLOBAL_UDP_FLOWS,
            MAX_INFLIGHT_SPLICES,
            MAX_UDP_FLOWS,
            MAX_FLOWS_PER_SRC,
            MAX_PORTS,
        )
    }

    pub(crate) fn with_limits(
        global_tcp: usize,
        global_udp: usize,
        per_port_tcp: usize,
        per_port_udp: usize,
        per_src_flows: usize,
        max_active_ports: usize,
    ) -> Self {
        Self {
            inner: Arc::new(QuotasInner {
                global_tcp_splices: Arc::new(Semaphore::new(global_tcp)),
                global_udp_flows: Arc::new(Semaphore::new(global_udp)),
                per_src_flows: Arc::new(PerSrcFlowLimiter::new(per_src_flows)),
                port_budget: SharedPortBudget::new(max_active_ports),
                per_port_tcp_limit: per_port_tcp,
                per_port_udp_limit: per_port_udp,
                tcp_ports: Mutex::new(HashMap::new()),
                udp_ports: Mutex::new(HashMap::new()),
            }),
        }
    }

    pub(crate) fn global_tcp_splices(&self) -> Arc<Semaphore> {
        Arc::clone(&self.inner.global_tcp_splices)
    }

    pub(crate) fn global_udp_flows(&self) -> Arc<Semaphore> {
        Arc::clone(&self.inner.global_udp_flows)
    }

    pub(crate) fn per_src_flows(&self) -> Arc<PerSrcFlowLimiter> {
        Arc::clone(&self.inner.per_src_flows)
    }

    pub(crate) fn port_budget(&self) -> SharedPortBudget {
        self.inner.port_budget.clone()
    }

    pub(crate) fn tcp_port_semaphore(&self, port: u16) -> Arc<Semaphore> {
        let mut map = self
            .inner
            .tcp_ports
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = map.get(&port).and_then(Weak::upgrade) {
            return existing;
        }
        if map.len() >= 128 {
            map.retain(|_, w| w.strong_count() > 0);
        }
        let fresh = Arc::new(Semaphore::new(self.inner.per_port_tcp_limit));
        map.insert(port, Arc::downgrade(&fresh));
        fresh
    }

    pub(crate) fn udp_port_quota(&self, port: u16) -> Arc<UdpPortQuota> {
        let mut map = self
            .inner
            .udp_ports
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = map.get(&port).and_then(Weak::upgrade) {
            return existing;
        }
        if map.len() >= 128 {
            map.retain(|_, w| w.strong_count() > 0);
        }
        let fresh = Arc::new(UdpPortQuota::new(
            self.inner.per_port_udp_limit,
            MAX_PENDING_DIALS.min(self.inner.per_port_udp_limit.max(1)),
            MAX_PENDING_BYTES_PER_PORT,
        ));
        map.insert(port, Arc::downgrade(&fresh));
        fresh
    }

    pub(crate) fn prune_dead_port_entries(&self) {
        self.inner
            .tcp_ports
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|_, w| w.strong_count() > 0);
        self.inner
            .udp_ports
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|_, w| w.strong_count() > 0);
    }
}

/// Which destination ports a [`Forwarder`] forwards for advertised routes.
///
/// # All-port parity vs smoltcp 0.14
///
/// Go `tsnet`'s gVisor forwarders demultiplex *every* destination port through a single accept
/// hook. smoltcp 0.14 has no such hook (see the crate-level docs for the exact source
/// references): a SYN to a port with no listener is RST'd inside the iface ingress loop before
/// our code runs, and a socket can only listen/bind a *fixed* port (port 0 is rejected). So
/// there is no single-socket all-port accept, and eagerly opening 65535 listeners would make
/// every packet's accept scan `O(65535)` — unusably slow.
///
/// [`PortSpec::All`] is the closest *usable* mechanism: a raw-socket observer suppresses the
/// unmatched-SYN RST and reveals each new destination port, and a per-port any-IP listener is
/// started **on demand** for that port (the private `all_port` module). Every port is forwarded
/// through the identical accept → classify → dial chokepoint; steady-state socket count is the
/// number of *active* ports, not the full range.
#[derive(Clone, Debug)]
pub enum PortSpec {
    /// Forward only this explicit set of ports (one eager listener/bind per port).
    Ports(Vec<u16>),
    /// Forward every port via the on-demand listener manager (see [`PortSpec`] docs).
    All,
}

/// Inbound subnet-router / exit-node forwarding dataplane.
///
/// Spawns one task per configured TCP and UDP port against a *dedicated any-IP netstack*
/// channel (see crate docs for why it must be dedicated). Each task accepts inbound overlay
/// flows to any destination IP on its port, classifies them against the current route table,
/// and dials a real OS socket through the injected [`RealDialer`] — the single anti-leak
/// chokepoint.
pub struct Forwarder<D: RealDialer> {
    channel: Channel,
    dialer: Arc<D>,
    routes_tx: tokio::sync::watch::Sender<RouteTable>,
    routes_rx: tokio::sync::watch::Receiver<RouteTable>,
    tcp: PortSpec,
    udp: PortSpec,
    quotas: SharedForwarderQuotas,
    /// Gated all-port mode: open requests from the [`PortGate`] in front of the netstack ingress.
    gated: Option<(PortGate, OpenRequests)>,
}

impl<D: RealDialer> Forwarder<D> {
    /// Construct a forwarder for an explicit set of TCP and UDP ports.
    pub fn new(
        channel: Channel,
        routes: RouteTable,
        dialer: D,
        tcp_ports: Vec<u16>,
        udp_ports: Vec<u16>,
    ) -> Self {
        Self::new_with_quotas(
            channel,
            routes,
            dialer,
            tcp_ports,
            udp_ports,
            SharedForwarderQuotas::new(),
        )
    }

    /// Construct an explicit-port forwarder sharing process-wide [`SharedForwarderQuotas`] across
    /// multi-core netstack shards.
    pub fn new_with_quotas(
        channel: Channel,
        routes: RouteTable,
        dialer: D,
        tcp_ports: Vec<u16>,
        udp_ports: Vec<u16>,
        quotas: SharedForwarderQuotas,
    ) -> Self {
        Self::new_with_spec_and_quotas(
            channel,
            routes,
            dialer,
            PortSpec::Ports(tcp_ports),
            PortSpec::Ports(udp_ports),
            quotas,
        )
    }

    /// Construct a forwarder that forwards **every** TCP and UDP port for advertised routes.
    pub fn all_ports(channel: Channel, routes: RouteTable, dialer: D) -> Self {
        Self::new_with_spec(channel, routes, dialer, PortSpec::All, PortSpec::All)
    }

    /// Construct a forwarder from explicit [`PortSpec`]s for TCP and UDP.
    pub fn new_with_spec(
        channel: Channel,
        routes: RouteTable,
        dialer: D,
        tcp: PortSpec,
        udp: PortSpec,
    ) -> Self {
        Self::new_with_spec_and_quotas(channel, routes, dialer, tcp, udp, SharedForwarderQuotas::new())
    }

    /// Construct a forwarder from explicit [`PortSpec`]s and shared [`SharedForwarderQuotas`].
    pub fn new_with_spec_and_quotas(
        channel: Channel,
        routes: RouteTable,
        dialer: D,
        tcp: PortSpec,
        udp: PortSpec,
        quotas: SharedForwarderQuotas,
    ) -> Self {
        let (routes_tx, routes_rx) = tokio::sync::watch::channel(routes);
        Self {
            channel,
            dialer: Arc::new(dialer),
            routes_tx,
            routes_rx,
            tcp,
            udp,
            quotas,
            gated: None,
        }
    }

    /// Construct an all-port forwarder whose ingress goes through a [`PortGate`].
    pub fn all_ports_gated(
        channel: Channel,
        routes: RouteTable,
        dialer: D,
        ingress: WakingPipeSender,
    ) -> (Self, PortGate) {
        Self::all_ports_gated_with_quotas(
            channel,
            routes,
            dialer,
            ingress,
            SharedForwarderQuotas::new(),
        )
    }

    /// Construct a gated all-port forwarder sharing process-wide [`SharedForwarderQuotas`] across
    /// multi-core netstack shards.
    pub fn all_ports_gated_with_quotas(
        channel: Channel,
        routes: RouteTable,
        dialer: D,
        ingress: WakingPipeSender,
        quotas: SharedForwarderQuotas,
    ) -> (Self, PortGate) {
        let refuses_exit = dialer.refuses_direct_exit_dsts();
        let redirects_exit_dns = dialer.redirects_exit_dns();
        let refuses_exit_udp = dialer.refuses_exit_udp();
        let (gate, requests) = PortGate::new_with_budget(ingress, quotas.port_budget());
        let mut fwd = Self::new_with_spec_and_quotas(
            channel,
            routes,
            dialer,
            PortSpec::Ports(vec![]),
            PortSpec::Ports(vec![]),
            quotas,
        );
        fwd.gated = Some((gate.clone(), requests));
        gate.set_routes(fwd.routes_rx.clone());
        gate.set_refuses_exit_dsts(refuses_exit);
        gate.set_redirects_exit_dns(redirects_exit_dns);
        gate.set_refuses_exit_udp(refuses_exit_udp);
        (fwd, gate)
    }

    /// A handle for updating the advertised route table while the forwarder runs.
    ///
    /// In-flight flows keep the dialer they were already classified for; only new flows see the
    /// updated routes.
    pub fn route_updater(&self) -> RouteUpdater {
        RouteUpdater {
            tx: self.routes_tx.clone(),
        }
    }

    /// Run the forwarder.
    pub async fn run(self) -> Result<(), ts_netstack_smoltcp::netcore::Error> {
        let mut tasks = tokio::task::JoinSet::new();
        let quotas = self.quotas;
        let shared_per_src = quotas.per_src_flows();

        if let Some((gate, requests)) = self.gated {
            let channel = self.channel.clone();
            let routes = self.routes_rx.clone();
            let dialer = self.dialer.clone();
            let q = quotas.clone();
            tasks.spawn(async move {
                run_gated_all_ports(channel, routes, dialer, gate, requests, q).await
            });
        }

        match self.tcp {
            PortSpec::Ports(ports) => {
                for port in ports {
                    let channel = self.channel.clone();
                    let routes = self.routes_rx.clone();
                    let dialer = self.dialer.clone();
                    let per_src = Arc::clone(&shared_per_src);
                    let port_sem = quotas.tcp_port_semaphore(port);
                    tasks.spawn(async move {
                        run_tcp_port(
                            channel,
                            port,
                            routes,
                            dialer,
                            None,
                            Some(port_sem),
                            Some(per_src),
                            None,
                            None,
                            None,
                        )
                        .await
                    });
                }
            }
            PortSpec::All => {
                let channel = self.channel.clone();
                let routes = self.routes_rx.clone();
                let dialer = self.dialer.clone();
                let q = quotas.clone();
                tasks.spawn(async move { run_tcp_all_ports(channel, routes, dialer, q).await });
            }
        }

        match self.udp {
            PortSpec::Ports(ports) => {
                for port in ports {
                    let channel = self.channel.clone();
                    let routes = self.routes_rx.clone();
                    let dialer = self.dialer.clone();
                    let per_src = Arc::clone(&shared_per_src);
                    let port_quota = quotas.udp_port_quota(port);
                    tasks.spawn(async move {
                        run_udp_port(
                            channel,
                            port,
                            routes,
                            dialer,
                            None,
                            Some(port_quota),
                            Some(per_src),
                            None,
                            None,
                            None,
                        )
                        .await
                    });
                }
            }
            PortSpec::All => {
                let channel = self.channel.clone();
                let routes = self.routes_rx.clone();
                let dialer = self.dialer.clone();
                let q = quotas.clone();
                tasks.spawn(async move { run_udp_all_ports(channel, routes, dialer, q).await });
            }
        }

        // Keep the route sender alive for the lifetime of the run so receivers don't see the
        // channel close while tasks are live.
        let _routes_tx = self.routes_tx;

        if let Some(res) = tasks.join_next().await {
            match res {
                Ok(task_result) => return task_result,
                Err(join_err) => {
                    tracing::error!(
                        error = %join_err,
                        "forwarder task failed unexpectedly (panic/cancel); aborting forwarder fail-closed"
                    );
                    return Err(ts_netstack_smoltcp::netcore::Error::Internal(
                        ts_netstack_smoltcp::netcore::InternalErrorKind::InternalChannelClosed,
                    ));
                }
            }
        }

        Ok(())
    }
}

/// Handle to update a running [`Forwarder`]'s advertised routes.
#[derive(Clone)]
pub struct RouteUpdater {
    tx: tokio::sync::watch::Sender<RouteTable>,
}

impl RouteUpdater {
    /// Replace the advertised route table seen by newly accepted flows.
    pub fn update(&self, routes: RouteTable) {
        let _result = self.tx.send(routes);
    }
}

#[cfg(test)]
mod tests {
    use core::net::{IpAddr, Ipv4Addr};

    use super::*;

    #[test]
    fn shared_quotas_share_per_port_global_and_per_src_limits_and_prune_weak_entries() {
        let q = SharedForwarderQuotas::with_limits(5, 5, 3, 2, 4, 8);
        let q_shard2 = q.clone();

        // Same TCP port across two shards returns the exact same `Arc<Semaphore>` capped at 3.
        let tcp_80_s1 = q.tcp_port_semaphore(80);
        let tcp_80_s2 = q_shard2.tcp_port_semaphore(80);
        assert!(Arc::ptr_eq(&tcp_80_s1, &tcp_80_s2));
        let p1 = tcp_80_s1.clone().try_acquire_owned().unwrap();
        let p2 = tcp_80_s2.clone().try_acquire_owned().unwrap();
        let p3 = tcp_80_s1.clone().try_acquire_owned().unwrap();
        assert!(
            tcp_80_s2.clone().try_acquire_owned().is_err(),
            "4th flow on port 80 across shards must hit per-port cap (3)"
        );
        drop((p1, p2, p3, tcp_80_s1, tcp_80_s2));

        // Same UDP port across two shards shares the exact same `UdpPortQuota` capped at 2.
        let udp_53_s1 = q.udp_port_quota(53);
        let udp_53_s2 = q_shard2.udp_port_quota(53);
        assert!(Arc::ptr_eq(&udp_53_s1, &udp_53_s2));
        let u1 = udp_53_s1.flows.clone().try_acquire_owned().unwrap();
        let u2 = udp_53_s2.flows.clone().try_acquire_owned().unwrap();
        assert!(
            udp_53_s1.flows.clone().try_acquire_owned().is_err(),
            "3rd UDP flow on port 53 across shards must hit per-port cap (2)"
        );
        drop((u1, u2, udp_53_s1, udp_53_s2));

        // Per-source flow limiter is shared across shards.
        let src = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 99));
        let g1 = q.per_src_flows().try_acquire(src).unwrap();
        let g2 = q_shard2.per_src_flows().try_acquire(src).unwrap();
        let g3 = q.per_src_flows().try_acquire(src).unwrap();
        let g4 = q_shard2.per_src_flows().try_acquire(src).unwrap();
        assert!(q.per_src_flows().try_acquire(src).is_none());
        drop((g1, g2, g3, g4));

        // Sweeping dead ports must prevent unbounded Weak map growth after a 512-port scan.
        for scanned_port in 1000..1512u16 {
            drop(q.tcp_port_semaphore(scanned_port));
            drop(q.udp_port_quota(scanned_port));
        }
        q.prune_dead_port_entries();
        assert_eq!(q.inner.tcp_ports.lock().unwrap().len(), 0);
        assert_eq!(q.inner.udp_ports.lock().unwrap().len(), 0);
    }
}
