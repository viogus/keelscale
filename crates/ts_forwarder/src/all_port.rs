//! On-demand all-port forwarding.
//!
//! See the crate-level "All-port forwarding and the smoltcp-0.14 constraint" docs for why a
//! single wildcard-port listener is impossible. This module implements the closest mechanism
//! smoltcp 0.14 supports: a manager that **lazily** materializes a per-port any-IP listener
//! the first time a flow to that port is observed, so steady-state socket count is the number
//! of *active* ports — not the full 1..=65535 range (which would make every packet's accept
//! scan `O(65535)` and is unusably slow).
//!
//! ## How the port is observed
//!
//! smoltcp RSTs an inbound SYN to a port with no matching listener *inside* its ingress loop,
//! before any of our code runs (`iface/interface/tcp.rs`), so we cannot react to the unmatched
//! SYN after the fact. The one lever smoltcp gives us: a `raw` socket that `accepts()` a packet
//! sets `handled_by_raw_socket = true`, which **suppresses that RST** (`process_tcp` returns
//! `None` instead of `rst_reply`). A raw `(Ipv4, Tcp)` socket therefore (a) stops the netstack
//! from RSTing SYNs to not-yet-listened ports and (b) hands us a copy of every inbound TCP
//! packet so we can read the destination port of each SYN and spin up the real listener. The
//! peer's SYN retransmit (or a SYN already buffered for re-processing) is then accepted by the
//! freshly created listener and spliced through the *same* classify → dial chokepoint as the
//! per-port path. UDP is handled analogously with a raw `(Ipv4, Udp)` observer.
//!
//! ## Anti-leak
//!
//! The raw observer never creates a host socket and never dials anything; it only learns ports.
//! Every actual flow is still accepted by an any-IP listener and routed through
//! [`run_tcp_port`] / [`run_udp_port`], i.e. the unchanged [`RouteTable`] classification and
//! [`RealDialer`] chokepoint. Opening a port on demand does not bypass exit-node refusal.

use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

#[cfg(test)]
use tokio::sync::Semaphore;
use ts_netstack_smoltcp::{
    CreateSocket,
    netcore::{
        Channel, NetstackControl as _,
        smoltcp::wire::{IpProtocol, Ipv4Packet, TcpPacket, UdpPacket},
    },
};

use crate::{
    class::RouteTable,
    dialer::RealDialer,
    forwarder::SharedForwarderQuotas,
    port_gate::{OpenRequests, PortGate, PortRef, Proto, SharedPortBudget},
    tcp::run_tcp_port,
    udp::run_udp_port,
};

/// Maximum number of distinct ports that may have a live on-demand listener at once.
///
/// Without a cap a remote could scan all 65,535 ports and permanently materialize that many
/// tasks + netstack sockets (remote FD/memory-exhaustion DoS). Once this many ports are active,
/// SYNs/datagrams to *new* ports are dropped (no listener spawned) until a port is evicted.
/// Dropping an over-cap port is fail-closed: nothing is dialed.
pub(crate) const MAX_PORTS: usize = 1024;
/// Maximum active all-port listeners attributed to a single source IP (`[M-10]`).
const MAX_PORTS_PER_SRC: usize = 256;
/// Stricter caps for UDP all-port listeners (each smoltcp UDP socket pins RX+TX buffers).
pub(crate) const MAX_UDP_PORTS: usize = 256;
pub(crate) const MAX_UDP_PORTS_PER_SRC: usize = 64;
pub(crate) const UDP_UNVALIDATED_PORT_IDLE: Duration = Duration::from_secs(15);
pub(crate) const UDP_PORT_REAP_INTERVAL: Duration = Duration::from_secs(10);

/// How long an on-demand per-port listener may go without any observed inbound packet before it
/// is reaped (its task aborted and the port freed so a later packet can re-trigger it). Bounds
/// dormant per-port listeners after a scan.
const PORT_IDLE: Duration = Duration::from_secs(120);

/// Process-wide cap on concurrent in-flight TCP splices summed across *all* on-demand ports and
/// shards.
///
/// The per-port [`MAX_INFLIGHT_SPLICES`](crate::tcp) (512) bounds one listener, but all-port mode
/// can spawn up to [`MAX_PORTS`] (1024) listeners across shards, so per-port caps alone would
/// multiply into `1024 × 512 ≈ 524,288` concurrent splices. This shared cap bounds the aggregate
/// across all ports and shards to `2048` (`~512 MiB` of `smoltcp` socket buffers at `128 KiB` per
/// direction, `~256 MiB` at `64 KiB` per direction, `256×` below the unbounded product).
pub(crate) const MAX_GLOBAL_TCP_SPLICES: usize = 2048;

/// Process-wide cap on concurrent UDP flows summed across *all* on-demand ports.
///
/// The UDP analogue of [`MAX_GLOBAL_TCP_SPLICES`]: the per-port [`MAX_UDP_FLOWS`](crate::udp) (512)
/// bounds one relay, but up to [`MAX_PORTS`] relays multiply it, so without a global cap a UDP
/// port-sweep could materialize ≈524,288 real OS sockets (process-wide fd exhaustion). Set to 2048
/// to match the TCP ceiling; the per-port 512 still applies underneath so a single port cannot hog
/// the whole global budget.
pub(crate) const MAX_GLOBAL_UDP_FLOWS: usize = 2048;

/// Maximum initial packets buffered per newly discovered port while its on-demand listener binds.
const MAX_PRE_READY_REPLAY_PKTS: usize = 4;

struct RawPortBudgetGuard {
    budget: SharedPortBudget,
    proto: Proto,
    port: u16,
    owner_src: core::net::Ipv4Addr,
}

impl Drop for RawPortBudgetGuard {
    fn drop(&mut self) {
        self.budget
            .release_port(self.proto, self.port, Some(self.owner_src));
    }
}

/// Bookkeeping for one on-demand per-port listener owned by an all-port manager.
struct PortEntry {
    /// Monotonic generation tag distinguishing this listener from a later replacement on the same
    /// port if an exiting task races with idle reaping.
    generation: u64,
    /// RAII reservation in the shared cross-shard port budget (`[M-10]`).
    _budget_guard: RawPortBudgetGuard,
    /// Live accepted flows currently served on this port.
    live_flows: Arc<AtomicUsize>,
    /// Monotonic count of completed TCP accepts or validated UDP packets (`[M-11]`).
    activity_count: Arc<core::sync::atomic::AtomicU64>,
    last_activity_count: u64,
    /// Initial packets captured before the listener finished registering in `Netstack`, replayed
    /// once via `inject_ingress_nonblocking` when `ready` fires and set to `None` thereafter.
    pending_replay: Option<Vec<ts_netstack_smoltcp::bytes::Bytes>>,
    /// Aborts the listener task on eviction / manager drop.
    handle: tokio::task::AbortHandle,
    /// Last time an accepted flow (TCP) or packet (UDP) kept this port active.
    last: Instant,
}

impl Drop for PortEntry {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

/// Run the TCP all-port manager: observe inbound SYNs via a raw socket and lazily start a
/// per-port any-IP listener for each new destination port.
///
/// Loops until the netstack channel closes.
pub(crate) async fn run_tcp_all_ports<D: RealDialer>(
    channel: Channel,
    routes: tokio::sync::watch::Receiver<RouteTable>,
    dialer: Arc<D>,
    quotas: SharedForwarderQuotas,
) -> Result<(), ts_netstack_smoltcp::netcore::Error> {
    run_tcp_all_ports_with_timeouts(
        channel,
        routes,
        dialer,
        quotas,
        UDP_UNVALIDATED_PORT_IDLE,
        UDP_PORT_REAP_INTERVAL,
        None,
    )
    .await
}

async fn run_tcp_all_ports_with_timeouts<D: RealDialer>(
    channel: Channel,
    routes: tokio::sync::watch::Receiver<RouteTable>,
    dialer: Arc<D>,
    quotas: SharedForwarderQuotas,
    unvalidated_port_idle: Duration,
    reap_interval: Duration,
    active_ports_gauge: Option<Arc<AtomicUsize>>,
) -> Result<(), ts_netstack_smoltcp::netcore::Error> {
    // The raw observer both suppresses the unmatched-SYN RST and reveals each SYN's dst port.
    let raw = channel.raw_open(true, IpProtocol::Tcp).await?;
    tracing::debug!("tcp all-port manager listening (raw SYN observer)");

    let global_inflight = quotas.global_tcp_splices();
    let per_src_flows = quotas.per_src_flows();
    let port_budget = quotas.port_budget();

    // (port, generation) channel: a per-port listener task sends its `(port, generation)` back when
    // it exits so the manager removes it from the active set without ever evicting a newer
    // generation spawned after an idle reap.
    let (exit_tx, mut exit_rx) = tokio::sync::mpsc::channel::<(u16, u64)>(MAX_PORTS * 4);
    let (ready_notify_tx, mut ready_notify_rx) =
        tokio::sync::mpsc::channel::<(u16, u64)>(MAX_PORTS * 4);
    let mut ports: HashMap<u16, PortEntry> = HashMap::new();
    let mut next_gen: u64 = 0;
    let mut reap = tokio::time::interval(reap_interval);
    reap.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            biased;
            Some((port, generation)) = ready_notify_rx.recv() => {
                if let Some(entry) = ports.get_mut(&port)
                    && entry.generation == generation
                    && let Some(queued) = entry.pending_replay.take()
                {
                    for pkt in queued {
                        let _ = channel.inject_ingress_nonblocking(pkt);
                    }
                }
            }
            packet = raw.recv_bytes() => {
                let packet = packet?;
                let Some((src_ip, port)) = syn_src_and_dst_port(&packet) else {
                    continue;
                };
                if let Some(existing) = ports.get_mut(&port) {
                    // While the listener is still binding, hold up to 4 initial SYNs for replay;
                    // once `pending_replay` is `None`, never re-queue or refresh idle TTL (`[M-10]`).
                    if let Some(buf) = existing.pending_replay.as_mut()
                        && buf.len() < MAX_PRE_READY_REPLAY_PKTS
                    {
                        buf.push(packet);
                    }
                    continue;
                }
                let src_key = crate::port_gate::src_quota_key(src_ip);
                if !port_budget.try_acquire_port(Proto::Tcp, port, src_key) {
                    tracing::warn!(%port, %src_ip, "all-port: tcp port budget reached ({MAX_PORTS} / {MAX_PORTS_PER_SRC} per-src); dropping new port");
                    continue;
                }
                let budget_guard = RawPortBudgetGuard {
                    budget: port_budget.clone(),
                    proto: Proto::Tcp,
                    port,
                    owner_src: src_key,
                };
                tracing::debug!(%port, "all-port: starting tcp listener on demand");
                next_gen = next_gen.wrapping_add(1);
                let generation = next_gen;
                let task_channel = channel.clone();
                let routes = routes.clone();
                let dialer = dialer.clone();
                let exit_tx = exit_tx.clone();
                let ready_notify = ready_notify_tx.clone();
                let global_inflight = global_inflight.clone();
                let port_inflight = quotas.tcp_port_semaphore(port);
                let per_src = per_src_flows.clone();
                let live_flows = Arc::new(AtomicUsize::new(0));
                let task_live = Arc::clone(&live_flows);
                let activity_count = Arc::new(core::sync::atomic::AtomicU64::new(0));
                let task_activity = Arc::clone(&activity_count);
                let handle = tokio::spawn(async move {
                    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
                    let run_fut = run_tcp_port(
                        task_channel,
                        port,
                        routes,
                        dialer,
                        Some(global_inflight),
                        Some(port_inflight),
                        Some(per_src),
                        Some(ready_tx),
                        Some(task_live),
                        Some(task_activity),
                    );
                    tokio::pin!(run_fut);
                    tokio::select! {
                        biased;
                        res = &mut run_fut => {
                            if let Err(e) = res {
                                tracing::warn!(%port, error = %e, "all-port tcp listener exited");
                            }
                            let _ = exit_tx.try_send((port, generation));
                            return;
                        }
                        ok = ready_rx => {
                            if ok.is_ok() {
                                let _ = ready_notify.try_send((port, generation));
                            }
                        }
                    }
                    if let Err(e) = run_fut.await {
                        // Listener bind/accept error: free the port so a retransmit re-triggers it.
                        tracing::warn!(%port, error = %e, "all-port tcp listener exited");
                    }
                    let _ = exit_tx.try_send((port, generation));
                })
                .abort_handle();
                ports.insert(
                    port,
                    PortEntry {
                        generation,
                        _budget_guard: budget_guard,
                        live_flows,
                        activity_count,
                        last_activity_count: 0,
                        pending_replay: Some(vec![packet]),
                        handle,
                        last: Instant::now(),
                    },
                );
                if let Some(ref g) = active_ports_gauge {
                    g.store(ports.len(), Ordering::Relaxed);
                }
            }
            Some((port, generation)) = exit_rx.recv() => {
                // Remove only if the exiting task matches the currently installed generation (#2).
                if ports.get(&port).is_some_and(|e| e.generation == generation)
                    && ports.remove(&port).is_some()
                    && let Some(ref g) = active_ports_gauge
                {
                    g.store(ports.len(), Ordering::Relaxed);
                }
            }
            _ = reap.tick(), if !ports.is_empty() => {
                let now = Instant::now();
                let before = ports.len();
                // Aborts each evicted listener and releases its SharedPortBudget slot via PortEntry::drop.
                ports.retain(|_, e| {
                    let cur_act = e.activity_count.load(Ordering::Relaxed);
                    if e.live_flows.load(Ordering::Relaxed) > 0 || cur_act != e.last_activity_count
                    {
                        e.last_activity_count = cur_act;
                        e.last = now;
                        return true;
                    }
                    let idle_limit = if e.last_activity_count > 0 {
                        PORT_IDLE
                    } else {
                        unvalidated_port_idle
                    };
                    e.last.elapsed() < idle_limit
                });
                if let Some(ref g) = active_ports_gauge {
                    g.store(ports.len(), Ordering::Relaxed);
                }
                let reaped = before - ports.len();
                if reaped > 0 {
                    tracing::debug!(reaped, "all-port: reaped idle tcp listeners");
                }
                quotas.prune_dead_port_entries();
            }
        }
    }
}

/// Run the UDP all-port manager: observe inbound datagrams via a raw socket and lazily bind a
/// per-port relay for each new destination port.
///
/// Loops until the netstack channel closes.
pub(crate) async fn run_udp_all_ports<D: RealDialer>(
    channel: Channel,
    routes: tokio::sync::watch::Receiver<RouteTable>,
    dialer: Arc<D>,
    quotas: SharedForwarderQuotas,
) -> Result<(), ts_netstack_smoltcp::netcore::Error> {
    let raw = channel.raw_open(true, IpProtocol::Udp).await?;
    tracing::debug!("udp all-port manager listening (raw datagram observer)");

    let global_flows = quotas.global_udp_flows();
    let per_src_flows = quotas.per_src_flows();
    let port_budget = quotas.port_budget();

    let (exit_tx, mut exit_rx) = tokio::sync::mpsc::channel::<(u16, u64)>(MAX_PORTS * 4);
    let (ready_notify_tx, mut ready_notify_rx) =
        tokio::sync::mpsc::channel::<(u16, u64)>(MAX_PORTS * 4);
    let mut ports: HashMap<u16, PortEntry> = HashMap::new();
    let mut next_gen: u64 = 0;
    let mut reap = tokio::time::interval(UDP_PORT_REAP_INTERVAL);
    reap.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            biased;
            Some((port, generation)) = ready_notify_rx.recv() => {
                if let Some(entry) = ports.get_mut(&port)
                    && entry.generation == generation
                    && let Some(queued) = entry.pending_replay.take()
                {
                    for pkt in queued {
                        let _ = channel.inject_ingress_nonblocking(pkt);
                    }
                }
            }
            packet = raw.recv_bytes() => {
                let packet = packet?;
                let Some((src_ip, port)) = udp_src_and_dst_port(&packet) else {
                    continue;
                };
                if let Some(existing) = ports.get_mut(&port) {
                    // Never refresh UDP idle TTL from raw unvalidated packets (`[M-11]`); only
                    // buffer up to 4 initial packets before `udp_bind` signals ready.
                    if let Some(buf) = existing.pending_replay.as_mut()
                        && buf.len() < MAX_PRE_READY_REPLAY_PKTS
                    {
                        buf.push(packet);
                    }
                    continue;
                }
                let src_key = crate::port_gate::src_quota_key(src_ip);
                if !port_budget.try_acquire_port(Proto::Udp, port, src_key) {
                    tracing::warn!(%port, %src_ip, "all-port: udp port budget reached ({MAX_UDP_PORTS} / {MAX_UDP_PORTS_PER_SRC} per-src); dropping new port");
                    continue;
                }
                let budget_guard = RawPortBudgetGuard {
                    budget: port_budget.clone(),
                    proto: Proto::Udp,
                    port,
                    owner_src: src_key,
                };
                tracing::debug!(%port, "all-port: binding udp relay on demand");
                next_gen = next_gen.wrapping_add(1);
                let generation = next_gen;
                let task_channel = channel.clone();
                let routes = routes.clone();
                let dialer = dialer.clone();
                let exit_tx = exit_tx.clone();
                let ready_notify = ready_notify_tx.clone();
                let global_flows = global_flows.clone();
                let port_quota = quotas.udp_port_quota(port);
                let per_src = per_src_flows.clone();
                let live_flows = Arc::new(AtomicUsize::new(0));
                let task_live = Arc::clone(&live_flows);
                let activity_count = Arc::new(core::sync::atomic::AtomicU64::new(0));
                let task_activity = Arc::clone(&activity_count);
                let handle = tokio::spawn(async move {
                    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
                    let run_fut = run_udp_port(
                        task_channel,
                        port,
                        routes,
                        dialer,
                        Some(global_flows),
                        Some(port_quota),
                        Some(per_src),
                        Some(ready_tx),
                        Some(task_live),
                        Some(task_activity),
                    );
                    tokio::pin!(run_fut);
                    tokio::select! {
                        biased;
                        res = &mut run_fut => {
                            if let Err(e) = res {
                                tracing::warn!(%port, error = %e, "all-port udp relay exited");
                            }
                            let _ = exit_tx.try_send((port, generation));
                            return;
                        }
                        ok = ready_rx => {
                            if ok.is_ok() {
                                let _ = ready_notify.try_send((port, generation));
                            }
                        }
                    }
                    if let Err(e) = run_fut.await {
                        // Relay bind error: free the port so a later datagram re-triggers it.
                        tracing::warn!(%port, error = %e, "all-port udp relay exited");
                    }
                    let _ = exit_tx.try_send((port, generation));
                })
                .abort_handle();
                ports.insert(
                    port,
                    PortEntry {
                        generation,
                        _budget_guard: budget_guard,
                        live_flows,
                        activity_count,
                        last_activity_count: 0,
                        pending_replay: Some(vec![packet]),
                        handle,
                        last: Instant::now(),
                    },
                );
            }
            Some((port, generation)) = exit_rx.recv() => {
                if ports.get(&port).is_some_and(|e| e.generation == generation) {
                    ports.remove(&port);
                }
            }
            _ = reap.tick(), if !ports.is_empty() => {
                let now = Instant::now();
                let before = ports.len();
                ports.retain(|_, e| {
                    let cur_act = e.activity_count.load(Ordering::Relaxed);
                    if e.live_flows.load(Ordering::Relaxed) > 0 || cur_act != e.last_activity_count
                    {
                        e.last_activity_count = cur_act;
                        e.last = now;
                        return true;
                    }
                    let idle_limit = if e.last_activity_count > 0 {
                        PORT_IDLE
                    } else {
                        UDP_UNVALIDATED_PORT_IDLE
                    };
                    e.last.elapsed() < idle_limit
                });
                let reaped = before - ports.len();
                if reaped > 0 {
                    tracing::debug!(reaped, "all-port: reaped idle udp relays");
                }
                quotas.prune_dead_port_entries();
            }
        }
    }
}

/// How long a gated port may stay opening (listener not yet registered) before it is torn down
/// and its held packets dropped. Registering a listener is one netstack round trip.
const PORT_OPEN_TIMEOUT: Duration = Duration::from_secs(10);

/// Run the gated all-port manager: open a per-port listener for each port the [`PortGate`] asks
/// for, tell the gate once it is registered (releasing the held packets), and tear down idle
/// ports.
///
/// Serves TCP and UDP together. The active-port cap ([`MAX_PORTS`]) and the global flow caps are
/// the same as in raw-observer mode; the gate enforces the port cap before asking.
///
/// Every listener is identified by a generation ([`PortRef`]) and owned by this function's
/// `JoinSet`: dropping or cancelling the manager aborts all of them, and every way a listener can
/// end (exit, error, panic, abort) is reported to the gate exactly once, for its own generation.
///
/// Returns when the netstack channel closes (a listener fails with `InternalChannelClosed`).
pub(crate) async fn run_gated_all_ports<D: RealDialer>(
    channel: Channel,
    routes: tokio::sync::watch::Receiver<RouteTable>,
    dialer: Arc<D>,
    gate: PortGate,
    mut requests: OpenRequests,
    quotas: SharedForwarderQuotas,
) -> Result<(), ts_netstack_smoltcp::netcore::Error> {
    use ts_netstack_smoltcp::netcore::{Error, InternalErrorKind};

    let global_tcp = quotas.global_tcp_splices();
    let global_udp = quotas.global_udp_flows();
    let per_src_flows = quotas.per_src_flows();
    let (ready_tx, mut ready_rx) = tokio::sync::mpsc::unbounded_channel::<PortRef>();

    // The current listener per port: its generation, abort handle and (UDP) live-flow count. A UDP
    // port's flows live in its task, so it is not torn down while it has any; TCP flows outlive
    // their listener.
    struct Listener {
        generation: u32,
        abort: tokio::task::AbortHandle,
        live_flows: Option<Arc<AtomicUsize>>,
        activity_count: Arc<core::sync::atomic::AtomicU64>,
        last_activity_count: core::sync::atomic::AtomicU64,
    }
    let mut listeners: HashMap<(Proto, u16), Listener> = HashMap::new();
    let mut tasks = tokio::task::JoinSet::new();
    let mut task_ports: HashMap<tokio::task::Id, PortRef> = HashMap::new();

    let start = |port_ref: PortRef,
                 tasks: &mut tokio::task::JoinSet<Result<(), Error>>,
                 task_ports: &mut HashMap<tokio::task::Id, PortRef>,
                 listeners: &mut HashMap<(Proto, u16), Listener>| {
        let (proto, port, generation) = port_ref;
        tracing::debug!(?proto, %port, generation, "all-port: opening listener for gated port");
        let live_flows = Some(Arc::new(AtomicUsize::new(0)));
        let activity_count = Arc::new(core::sync::atomic::AtomicU64::new(0));
        let (channel, routes, dialer) = (channel.clone(), routes.clone(), dialer.clone());
        let (global_tcp, global_udp, per_src) = (
            global_tcp.clone(),
            global_udp.clone(),
            per_src_flows.clone(),
        );
        let tcp_port_inflight = (proto == Proto::Tcp).then(|| quotas.tcp_port_semaphore(port));
        let udp_port_quota = (proto == Proto::Udp).then(|| quotas.udp_port_quota(port));
        let (port_live, port_act, ready_tx) = (
            live_flows.clone(),
            Arc::clone(&activity_count),
            ready_tx.clone(),
        );
        let abort = tasks.spawn(async move {
            let (registered_tx, registered_rx) = tokio::sync::oneshot::channel();
            let listener = async move {
                match proto {
                    Proto::Tcp => {
                        run_tcp_port(
                            channel,
                            port,
                            routes,
                            dialer,
                            Some(global_tcp),
                            tcp_port_inflight,
                            Some(per_src),
                            Some(registered_tx),
                            port_live,
                            Some(port_act),
                        )
                        .await
                    }
                    Proto::Udp => {
                        run_udp_port(
                            channel,
                            port,
                            routes,
                            dialer,
                            Some(global_udp),
                            udp_port_quota,
                            Some(per_src),
                            Some(registered_tx),
                            port_live,
                            Some(port_act),
                        )
                        .await
                    }
                }
            };
            tokio::pin!(listener);
            tokio::select! {
                biased;
                res = &mut listener => return res,
                registered = registered_rx => {
                    if registered.is_ok() {
                        let _ = ready_tx.send(port_ref);
                    }
                }
            }
            listener.await
        });
        task_ports.insert(abort.id(), port_ref);
        let old = listeners.insert(
            (proto, port),
            Listener {
                generation,
                abort,
                live_flows,
                activity_count,
                last_activity_count: core::sync::atomic::AtomicU64::new(0),
            },
        );
        // The gate only asks for a new generation once the previous one has ended.
        debug_assert!(old.is_none(), "port {port} opened twice");
    };

    let mut reap = tokio::time::interval(UDP_PORT_REAP_INTERVAL.min(PORT_OPEN_TIMEOUT));
    reap.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            req = requests.0.recv() => {
                // The gate keeps a sender while it exists, and we hold the gate.
                let Some(port_ref) = req else { return Ok(()) };
                if gate.is_opening(port_ref) {
                    start(port_ref, &mut tasks, &mut task_ports, &mut listeners);
                }
            }
            Some(port_ref) = ready_rx.recv() => {
                let refused = gate.mark_open(port_ref);
                if refused > 0 {
                    tracing::debug!(port = port_ref.1, refused, "all-port: ingress full; held packets dropped");
                }
            }
            Some(done) = tasks.join_next_with_id() => {
                let (id, outcome) = match done {
                    Ok((id, res)) => (id, Ok(res)),
                    Err(e) => (e.id(), Err(e)),
                };
                let Some(port_ref @ (proto, port, generation)) = task_ports.remove(&id) else {
                    continue;
                };
                if listeners.get(&(proto, port)).is_some_and(|l| l.generation == generation) {
                    listeners.remove(&(proto, port));
                }
                match outcome {
                    Ok(Err(e @ Error::Internal(InternalErrorKind::InternalChannelClosed))) => return Err(e),
                    Ok(Err(e)) => tracing::warn!(?proto, %port, error = %e, "all-port listener exited"),
                    Ok(Ok(())) => {}
                    Err(e) if e.is_cancelled() => {}
                    Err(e) => tracing::error!(?proto, %port, error = %e, "all-port listener panicked"),
                }
                if let Some(reopen) = gate.listener_ended(port_ref)
                    && gate.is_opening(reopen)
                {
                    start(reopen, &mut tasks, &mut task_ports, &mut listeners);
                }
            }
            _ = reap.tick(), if !listeners.is_empty() => {
                let status = |proto, port| {
                    listeners.get(&(proto, port)).map_or((false, false), |l| {
                        let cur_act = l.activity_count.load(Ordering::Relaxed);
                        let prev_act = l.last_activity_count.swap(cur_act, Ordering::Relaxed);
                        let busy = l
                            .live_flows
                            .as_ref()
                            .is_some_and(|n| n.load(Ordering::Relaxed) > 0)
                            || cur_act != prev_act;
                        (busy, cur_act > 0)
                    })
                };
                for port_ref @ (proto, port, generation) in gate.claim_for_teardown_by_activity(
                    PORT_IDLE,
                    UDP_UNVALIDATED_PORT_IDLE,
                    PORT_OPEN_TIMEOUT,
                    status,
                ) {
                    // Completion is reported through `join_next_with_id` above when a task was
                    // already spawned; if the open request timed out while still queued in
                    // `requests`, finish teardown directly so the slot never sticks in `Closing`.
                    if let Some(l) = listeners
                        .get(&(proto, port))
                        .filter(|l| l.generation == generation)
                    {
                        l.abort.abort();
                        tracing::debug!(?proto, %port, generation, "all-port: tearing down gated port");
                    } else {
                        tracing::debug!(?proto, %port, generation, "all-port: cancelling unstarted timed-out port");
                        if let Some(reopen) = gate.listener_ended(port_ref)
                            && gate.is_opening(reopen)
                        {
                            start(reopen, &mut tasks, &mut task_ports, &mut listeners);
                        }
                    }
                }
                quotas.prune_dead_port_entries();
            }
        }
    }
}

/// Parse a raw IPv4 packet and return its TCP destination port iff it is a connection-initiating
/// SYN (SYN set, ACK clear). Non-TCP, malformed, or non-SYN packets yield `None`.
fn syn_src_and_dst_port(packet: &[u8]) -> Option<(core::net::Ipv4Addr, u16)> {
    let ip = Ipv4Packet::new_checked(packet).ok()?;
    if ip.frag_offset() != 0 || ip.more_frags() || ip.next_header() != IpProtocol::Tcp {
        return None;
    }
    let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
    // A connection-initiating SYN has SYN set and ACK clear; only non-zero ports can listen.
    if tcp.syn() && !tcp.ack() && tcp.dst_port() != 0 {
        Some((ip.src_addr(), tcp.dst_port()))
    } else {
        None
    }
}

#[cfg(test)]
fn syn_dst_port(packet: &[u8]) -> Option<u16> {
    syn_src_and_dst_port(packet).map(|(_, port)| port)
}

/// Parse a raw IPv4 packet and return its source IP and non-zero UDP destination port.
fn udp_src_and_dst_port(packet: &[u8]) -> Option<(core::net::Ipv4Addr, u16)> {
    let ip = Ipv4Packet::new_checked(packet).ok()?;
    if ip.frag_offset() != 0 || ip.more_frags() || ip.next_header() != IpProtocol::Udp {
        return None;
    }
    let udp = UdpPacket::new_checked(ip.payload()).ok()?;
    (udp.dst_port() != 0).then_some((ip.src_addr(), udp.dst_port()))
}

#[cfg(test)]
fn udp_dst_port(packet: &[u8]) -> Option<u16> {
    udp_src_and_dst_port(packet).map(|(_, port)| port)
}

#[cfg(test)]
mod tests {
    use ts_netstack_smoltcp::netcore::smoltcp::wire::Ipv4Address;

    use super::*;

    /// Build a minimal IPv4 packet carrying `payload` for `proto`. Checksums are left zero — the
    /// parsers use `new_checked` (length validation), not checksum verification.
    fn ipv4(proto: IpProtocol, payload: &[u8]) -> Vec<u8> {
        const IHL: usize = 20;
        let total = IHL + payload.len();
        let mut buf = vec![0u8; total];
        let mut ip = Ipv4Packet::new_unchecked(&mut buf);
        ip.set_version(4);
        ip.set_header_len(IHL as u8);
        ip.set_total_len(total as u16);
        ip.set_hop_limit(64);
        ip.set_next_header(proto);
        ip.set_src_addr(Ipv4Address::new(10, 0, 0, 1));
        ip.set_dst_addr(Ipv4Address::new(10, 0, 0, 2));
        ip.payload_mut().copy_from_slice(payload);
        buf
    }

    fn tcp_segment(dst_port: u16, syn: bool, ack: bool) -> Vec<u8> {
        let mut seg = vec![0u8; 20];
        let mut tcp = TcpPacket::new_unchecked(&mut seg);
        tcp.set_src_port(12345);
        tcp.set_dst_port(dst_port);
        tcp.set_header_len(20);
        tcp.set_syn(syn);
        tcp.set_ack(ack);
        seg
    }

    fn udp_datagram(dst_port: u16) -> Vec<u8> {
        let mut dg = vec![0u8; 8];
        let mut udp = UdpPacket::new_unchecked(&mut dg);
        udp.set_src_port(12345);
        udp.set_dst_port(dst_port);
        udp.set_len(8);
        dg
    }

    #[test]
    fn syn_dst_port_reads_connection_initiating_syn() {
        let pkt = ipv4(IpProtocol::Tcp, &tcp_segment(443, true, false));
        assert_eq!(syn_dst_port(&pkt), Some(443));
    }

    #[test]
    fn syn_dst_port_ignores_syn_ack_and_non_syn() {
        // SYN+ACK is a handshake reply, not a new connection — no fresh listener needed.
        let synack = ipv4(IpProtocol::Tcp, &tcp_segment(443, true, true));
        assert_eq!(syn_dst_port(&synack), None);
        // A plain ACK (established traffic) also yields no new port.
        let ack = ipv4(IpProtocol::Tcp, &tcp_segment(443, false, true));
        assert_eq!(syn_dst_port(&ack), None);
    }

    #[test]
    fn syn_dst_port_ignores_non_tcp_and_malformed() {
        let udp = ipv4(IpProtocol::Udp, &udp_datagram(443));
        assert_eq!(syn_dst_port(&udp), None);
        assert_eq!(syn_dst_port(&[0u8; 4]), None);
    }

    #[test]
    fn post_644bda6_more_fragments_rejected() {
        let mut syn = ipv4(IpProtocol::Tcp, &tcp_segment(443, true, false));
        Ipv4Packet::new_unchecked(&mut syn).set_more_frags(true);
        assert_eq!(syn_dst_port(&syn), None);

        let mut udp = ipv4(IpProtocol::Udp, &udp_datagram(53));
        Ipv4Packet::new_unchecked(&mut udp).set_more_frags(true);
        assert_eq!(udp_dst_port(&udp), None);
    }

    #[test]
    fn udp_dst_port_reads_dst_and_rejects_non_udp() {
        let pkt = ipv4(IpProtocol::Udp, &udp_datagram(53));
        assert_eq!(udp_dst_port(&pkt), Some(53));
        let tcp = ipv4(IpProtocol::Tcp, &tcp_segment(53, true, false));
        assert_eq!(udp_dst_port(&tcp), None);
        assert_eq!(udp_dst_port(&[0u8; 4]), None);
    }

    /// Guard rails on the DoS caps: the active-port cap is bounded and the reaper runs at least
    /// twice per idle window so worst-case dormant lifetime stays near `PORT_IDLE`, not double it.
    #[test]
    fn port_caps_are_bounded() {
        // Cap must stay well below the full 1..=65535 range so a port scan can't materialize a
        // listener per port (the DoS this guards against).
        assert_eq!(MAX_PORTS, 1024);
        // Reaper must run at least twice per idle window so worst-case dormant lifetime stays
        // near PORT_IDLE rather than ~2x it.
        assert!(UDP_PORT_REAP_INTERVAL <= PORT_IDLE / 2);
    }

    /// Sizing rationale for the global (cross-port) caps. They must be:
    ///   - **bounded far below** the old per-port × MAX_PORTS product (the ≈524K / ≈256 GiB
    ///     ceiling this whole change exists to close), and
    ///   - **at least one per-port cap** (so a single busy port is never starved by the global
    ///     budget), yet
    ///   - **well under** that product (otherwise the global cap would be vacuous).
    #[test]
    fn global_caps_are_bounded_and_sized() {
        let old_tcp_product = crate::tcp::MAX_INFLIGHT_SPLICES * MAX_PORTS;
        let old_udp_product = crate::udp::MAX_UDP_FLOWS * MAX_PORTS;

        // Documented values (a regression guard on the chosen ≈1 GiB ceiling).
        assert_eq!(MAX_GLOBAL_TCP_SPLICES, 2048);
        assert_eq!(MAX_GLOBAL_UDP_FLOWS, 2048);

        // At least one per-port cap so a single port can fill its own 512 even when alone.
        // (Compile-time invariants: these are pure-const comparisons.)
        const { assert!(MAX_GLOBAL_TCP_SPLICES >= crate::tcp::MAX_INFLIGHT_SPLICES) };
        const { assert!(MAX_GLOBAL_UDP_FLOWS >= crate::udp::MAX_UDP_FLOWS) };

        // …but far below the unbounded per-port × MAX_PORTS product (256× headroom here).
        assert!(MAX_GLOBAL_TCP_SPLICES < old_tcp_product);
        assert!(MAX_GLOBAL_UDP_FLOWS < old_udp_product);
        assert_eq!(old_tcp_product / MAX_GLOBAL_TCP_SPLICES, 256);
        assert_eq!(old_udp_product / MAX_GLOBAL_UDP_FLOWS, 256);
    }

    /// The global semaphore caps the AGGREGATE flow count across ports, independently of the
    /// per-port cap. Models the exact admission logic of `run_tcp_port`/`run_udp_port` — per-port
    /// `try_acquire` first, then a shared global `try_acquire` — across two simulated ports, with
    /// the global cap set BELOW `2 × per_port` so it must bite before either port reaches its own
    /// per-port limit. Proves the global gate is what stops the (global+1)th flow, and that a flow
    /// on a fresh port is refused too once the global budget is spent.
    #[tokio::test]
    async fn global_cap_bites_across_ports_independently_of_per_port() {
        // Per-port cap is comfortably large; the global cap is the binding constraint here and is
        // set below 2× per-port so neither port could hit it on its own.
        const PER_PORT: usize = 4;
        const GLOBAL: usize = 6; // < 2 * PER_PORT (8): a single port (max 4) can't exhaust it.

        // One global semaphore shared across both ports (what the all-port manager creates once).
        let global = Arc::new(Semaphore::new(GLOBAL));
        // Each port owns its independent per-port semaphore (what `run_tcp_port` creates locally).
        let port_a = Arc::new(Semaphore::new(PER_PORT));
        let port_b = Arc::new(Semaphore::new(PER_PORT));

        // Admit one flow exactly as the accept loop does: per-port first, then global. Returns the
        // held permits on success (held = the flow is "in flight"); `None` models a dropped flow.
        fn admit(
            per_port: &Arc<Semaphore>,
            global: &Arc<Semaphore>,
        ) -> Option<(
            tokio::sync::OwnedSemaphorePermit,
            tokio::sync::OwnedSemaphorePermit,
        )> {
            let p = per_port.clone().try_acquire_owned().ok()?;
            let g = global.clone().try_acquire_owned().ok()?;
            Some((p, g))
        }

        let mut held = Vec::new();

        // Open 3 flows on port A and 3 on port B = 6 total. Each port stays within its per-port cap
        // (3 < 4), so every per-port acquire succeeds; all 6 fit the global budget exactly.
        for _ in 0..3 {
            held.push(admit(&port_a, &global).expect("port A flow within global budget"));
        }
        for _ in 0..3 {
            held.push(admit(&port_b, &global).expect("port B flow within global budget"));
        }
        assert_eq!(
            held.len(),
            GLOBAL,
            "global budget should be exactly full now"
        );

        // The 7th flow (global+1) on port A is refused by the GLOBAL gate, NOT the per-port gate:
        // port A has used only 3 of its 4 per-port slots, so per-port still has room. The drop is
        // purely the global cap biting — proving cross-port aggregation independent of per-port.
        assert!(
            port_a.clone().try_acquire_owned().is_ok(),
            "per-port A still has a free slot (3 of 4 used) — so a drop here is the GLOBAL cap, not per-port"
        );
        assert!(
            admit(&port_a, &global).is_none(),
            "global cap must drop the (global+1)th flow even though per-port A has room"
        );

        // A flow on a FRESH, fully-idle port is ALSO refused: its per-port semaphore is untouched
        // (all 4 slots free) yet the shared global budget is spent. Fail-closed at the global cap.
        let port_c = Arc::new(Semaphore::new(PER_PORT));
        assert!(
            admit(&port_c, &global).is_none(),
            "a flow on a fresh idle port must still be refused once the global budget is spent"
        );

        // Releasing one in-flight flow frees exactly one global slot, which a new flow can reuse —
        // the cap tracks live flows, it is not a permanent counter.
        held.pop();
        assert!(
            admit(&port_c, &global).is_some(),
            "after one flow ends, the freed global slot admits a new flow"
        );
    }

    /// No-regression: with `global = None` (the explicit-port path), admission falls through to the
    /// per-port cap alone — there is no global gate, so a port may fill its full per-port budget and
    /// nothing caps the aggregate beyond that. Mirrors how `forwarder.rs` passes `None`.
    #[test]
    fn no_global_cap_when_none_uses_per_port_only() {
        const PER_PORT: usize = 4;
        let port = Arc::new(Semaphore::new(PER_PORT));
        let global: Option<Arc<Semaphore>> = None;

        // Admit with an OPTIONAL global, exactly as `run_tcp_port` does: when `None`, only the
        // per-port acquire gates the flow.
        let admit = |per_port: &Arc<Semaphore>, global: &Option<Arc<Semaphore>>| {
            let p = per_port.clone().try_acquire_owned().ok()?;
            let g = match global {
                Some(sem) => Some(sem.clone().try_acquire_owned().ok()?),
                None => None,
            };
            Some((p, g))
        };

        // The port fills its full per-port budget with no global interference…
        let mut held = Vec::new();
        for _ in 0..PER_PORT {
            held.push(admit(&port, &global).expect("within per-port cap, no global gate"));
        }
        assert_eq!(held.len(), PER_PORT);
        // …and only the per-port cap stops the next flow (not any global gate).
        assert!(
            admit(&port, &global).is_none(),
            "per-port cap still bounds the port when global is None"
        );
    }

    async fn spawn_piped_test_pair() -> (Channel, Channel) {
        use ts_netstack_smoltcp::{
            HasChannel, Netstack, WakingPipe, WakingPipeDev,
            netcore::{Config, NetstackControl, smoltcp},
        };

        let config = Config::default();
        let (p1, p2) = WakingPipe::new(None);
        let dev1 = WakingPipeDev {
            pipe: p1,
            mtu: 1500,
            medium: smoltcp::phy::Medium::Ip,
        };
        let dev2 = WakingPipeDev {
            pipe: p2,
            mtu: 1500,
            medium: smoltcp::phy::Medium::Ip,
        };

        let mut peer_stack = Netstack::new(dev1, config.clone());
        let mut fwd_stack = Netstack::new(dev2, config);
        let peer_ch = peer_stack.command_channel();
        let fwd_ch = fwd_stack.command_channel();

        tokio::spawn(async move { peer_stack.run_tokio().await });
        tokio::spawn(async move { fwd_stack.run_tokio().await });

        peer_ch
            .set_ips([std::net::IpAddr::V4(std::net::Ipv4Addr::new(100, 64, 0, 1))])
            .await
            .expect("set peer ip");
        fwd_ch.set_any_ip(true).await.expect("set any_ip");
        (peer_ch, fwd_ch)
    }

    #[tokio::test]
    async fn cold_port_tcp_connect_completes_without_syn_retransmit_delay() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind echo");
        let echo_addr = listener.local_addr().expect("local_addr");
        tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 64];
                if let Ok(n) = s.read(&mut buf).await {
                    drop(s.write_all(&buf[..n]).await);
                }
            }
        });

        let (peer_ch, fwd_ch) = spawn_piped_test_pair().await;
        let routes = RouteTable::new(["127.0.0.0/8".parse().expect("cidr")]);
        let fwd = crate::Forwarder::all_ports(fwd_ch, routes, crate::DirectDialer);
        tokio::spawn(async move {
            let _ = fwd.run().await;
        });
        // Let the raw SYN observer finish opening on `fwd_stack`.
        tokio::time::sleep(Duration::from_millis(25)).await;

        let start = Instant::now();
        let peer_local = std::net::SocketAddr::from(([100, 64, 0, 1], 41001));
        let mut stream = tokio::time::timeout(
            Duration::from_millis(200),
            peer_ch.tcp_connect(peer_local, echo_addr),
        )
        .await
        .expect("cold-port TCP connect must complete via SYN replay without 1s RTO wait")
        .expect("tcp_connect");
        let connect_elapsed = start.elapsed();
        assert!(
            connect_elapsed < Duration::from_millis(200),
            "expected zero-retransmit cold-port connect < 200ms, took {connect_elapsed:?}"
        );

        stream.write_all(b"ping-replay").await.expect("write");
        let mut out = [0u8; 11];
        stream.read_exact(&mut out).await.expect("read");
        assert_eq!(&out, b"ping-replay");
    }

    #[tokio::test]
    async fn cold_port_single_udp_datagram_delivers_first_packet_without_retry() {
        let udp_echo = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind udp echo");
        let echo_addr = udp_echo.local_addr().expect("local_addr");
        tokio::spawn(async move {
            let mut buf = [0u8; 128];
            if let Ok((n, from)) = udp_echo.recv_from(&mut buf).await {
                drop(udp_echo.send_to(&buf[..n], from).await);
            }
        });

        let (peer_ch, fwd_ch) = spawn_piped_test_pair().await;
        let routes = RouteTable::new(["127.0.0.0/8".parse().expect("cidr")]);
        let fwd = crate::Forwarder::all_ports(fwd_ch, routes, crate::DirectDialer);
        tokio::spawn(async move {
            let _ = fwd.run().await;
        });
        tokio::time::sleep(Duration::from_millis(25)).await;

        let sock = peer_ch
            .udp_bind(std::net::SocketAddr::from(([100, 64, 0, 1], 41002)))
            .await
            .expect("udp_bind");
        // Send ONLY ONE UDP datagram to the cold port — no retry loop!
        sock.send_to(echo_addr, b"first-udp-pkt")
            .await
            .expect("send_to");

        let mut rx = [0u8; 64];
        let (from, n) = tokio::time::timeout(Duration::from_millis(250), sock.recv_from(&mut rx))
            .await
            .expect("first cold-port UDP datagram must be replayed and echoed without drop")
            .expect("recv_from");
        assert_eq!(from, echo_addr);
        assert_eq!(&rx[..n], b"first-udp-pkt");
    }

    #[tokio::test]
    async fn failed_dial_replayed_syn_keeps_zero_activity_and_reaps_idle_port() {
        struct RefusingDialer {
            tcp_dials: Arc<AtomicUsize>,
        }

        impl RealDialer for RefusingDialer {
            async fn dial_tcp(
                &self,
                _class: crate::FlowClass,
                _dst: std::net::SocketAddr,
            ) -> Result<tokio::net::TcpStream, crate::DialError> {
                self.tcp_dials.fetch_add(1, Ordering::Relaxed);
                Err(crate::DialError::Io(std::io::Error::new(
                    std::io::ErrorKind::ConnectionRefused,
                    "synthetic backend refused",
                )))
            }

            async fn dial_udp(
                &self,
                _class: crate::FlowClass,
                _dst: std::net::SocketAddr,
            ) -> Result<crate::DialedUdp, crate::DialError> {
                Err(crate::DialError::Io(std::io::Error::new(
                    std::io::ErrorKind::ConnectionRefused,
                    "unused",
                )))
            }
        }

        let (peer_ch, fwd_ch) = spawn_piped_test_pair().await;
        let (_routes_tx, routes_rx) =
            tokio::sync::watch::channel(RouteTable::new(["127.0.0.0/8".parse().expect("cidr")]));
        let tcp_dials = Arc::new(AtomicUsize::new(0));
        let active_ports = Arc::new(AtomicUsize::new(0));
        let dialer = Arc::new(RefusingDialer {
            tcp_dials: Arc::clone(&tcp_dials),
        });
        let active_ports_cl = Arc::clone(&active_ports);
        let quotas = SharedForwarderQuotas::with_limits(
            MAX_GLOBAL_TCP_SPLICES,
            MAX_GLOBAL_UDP_FLOWS,
            crate::tcp::MAX_INFLIGHT_SPLICES,
            crate::udp::MAX_UDP_FLOWS,
            64,
            MAX_PORTS,
        );
        tokio::spawn(async move {
            let _ = run_tcp_all_ports_with_timeouts(
                fwd_ch,
                routes_rx,
                dialer,
                quotas,
                Duration::from_millis(80),
                Duration::from_millis(25),
                Some(active_ports_cl),
            )
            .await;
        });
        tokio::time::sleep(Duration::from_millis(25)).await;

        // Cold-port connect triggers raw SYN capture -> 1 listener spawn -> 1 SYN replay -> 1 failed dial.
        let target: std::net::SocketAddr = "127.0.0.1:45123".parse().unwrap();
        let connect_task = tokio::spawn({
            let peer_ch = peer_ch.clone();
            async move {
                drop(
                    peer_ch
                        .tcp_connect(std::net::SocketAddr::from(([100, 64, 0, 1], 43001)), target)
                        .await,
                );
            }
        });

        let deadline = Instant::now() + Duration::from_millis(250);
        while tcp_dials.load(Ordering::Relaxed) == 0 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        connect_task.abort();
        assert_eq!(
            tcp_dials.load(Ordering::Relaxed),
            1,
            "held cold-port SYN must replay once into the single on-demand listener"
        );
        assert_eq!(
            active_ports.load(Ordering::Relaxed),
            1,
            "replayed SYN must not spawn a duplicate listener"
        );

        // Because `dial_tcp` failed, `activity_count` stayed 0, so the port uses `unvalidated_idle`
        // (80ms) rather than `PORT_IDLE` (120s) and reaps back to 0 active listeners promptly.
        let reap_deadline = Instant::now() + Duration::from_millis(400);
        while active_ports.load(Ordering::Relaxed) != 0 && Instant::now() < reap_deadline {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert_eq!(
            active_ports.load(Ordering::Relaxed),
            0,
            "failed-dial port with activity_count == 0 must reap after unvalidated_idle"
        );
    }
}
