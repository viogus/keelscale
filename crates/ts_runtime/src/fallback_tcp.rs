//! Fallback TCP handler registry (`tsnet.Server.RegisterFallbackTCPHandler` parity).
//!
//! Go `tsnet` lets an embedder register a callback consulted for every inbound TCP flow that
//! matches **no** explicit `Listener`. The callback inspects the `(src, dst)` tuple and either
//! declines (`intercept = false`, try the next handler) or claims the flow (`intercept = true`),
//! optionally returning a per-connection handler. This module is the faithful equivalent on the
//! **application** netstack.
//!
//! ## How an unmatched flow is observed
//!
//! smoltcp RSTs an inbound SYN to a port with no matching listener *inside* its ingress loop,
//! before any of our code runs. The single lever it gives us is the same one
//! `ts_forwarder::all_port` uses: a `raw` `(Ipv4, Tcp)` socket whose `accepts()` sets
//! `handled_by_raw_socket = true`, which **suppresses that RST** and hands us a copy of every
//! inbound TCP packet. We read each SYN's destination port and lazily materialize a per-port
//! any-IP listener; the peer's SYN retransmit is then accepted by that listener and dispatched to
//! the registered handlers.
//!
//! ## The observer runs **only** while a handler is registered
//!
//! Because the raw observer suppresses the unmatched-SYN RST for the whole netstack, it must not
//! be running when there are no fallback handlers — otherwise a node with zero handlers would stop
//! RSTing unrouted SYNs (silently swallowing them) instead of cleanly refusing. So the observer is
//! started on the *first* registration and torn down on the *last* deregistration, leaving the
//! default fail-closed RST behavior pristine whenever no handler is installed.
//!
//! ## Anti-leak
//!
//! The raw observer never creates a host socket and never dials anything; it only learns ports.
//! Every accepted flow is handed to the embedder's own handler over the overlay netstack — never a
//! host socket. Ports already owned by an explicit `tcp_listen`er are skipped (queried read-only
//! via `CreateSocket::bound_tcp_ports`) so a fallback listener never competes with a real one. A
//! flow no handler claims is closed (fail-closed), never direct-dialed. IPv4-only.

use std::{
    collections::{BTreeMap, HashMap},
    future::Future,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use netstack::{
    CreateSocket,
    netcore::{
        Channel,
        smoltcp::wire::{IpProtocol, Ipv4Packet, TcpPacket},
    },
    netsock::TcpStream,
};
use tokio::sync::Semaphore;

/// Maximum number of distinct ports that may have a live on-demand fallback listener at once.
///
/// Mirrors `ts_forwarder::all_port`'s cap: without it a remote could scan all 65,535 ports and
/// permanently materialize that many tasks + netstack sockets (remote FD/memory-exhaustion DoS).
/// Over the cap, SYNs to *new* ports are dropped (no listener spawned) until a port is evicted.
const MAX_PORTS: usize = 1024;
/// Maximum active fallback ports attributed to a single source IP (`[M-10]`).
const MAX_PORTS_PER_SRC: usize = 256;
/// Maximum unvalidated (`last_accepted_flows == 0`) fallback ports globally and per source.
const MAX_UNVALIDATED_PORTS: usize = 256;
const MAX_UNVALIDATED_PORTS_PER_SRC: usize = 64;
/// Maximum concurrent in-flight fallback TCP flows per source bucket.
const MAX_INFLIGHT_PER_SRC: usize = 256;

/// How long an on-demand per-port listener may go without any observed inbound packet before it is
/// reaped (its task aborted and the port freed so a later packet can re-trigger it).
const PORT_IDLE: Duration = Duration::from_secs(120);
/// Shorter idle timeout for listeners that have never completed a TCP accept (`RT3 M-4`).
const UNVALIDATED_PORT_IDLE: Duration = Duration::from_secs(15);

/// How often the idle-port reaper runs.
const PORT_REAP_INTERVAL: Duration = Duration::from_secs(10);

fn fallback_src_bucket(ip: Ipv4Addr) -> Ipv4Addr {
    let o = ip.octets();
    if o[0] == 100 && (o[1] & 0xc0) == 64 {
        ip
    } else {
        Ipv4Addr::new(o[0], o[1], o[2], 0)
    }
}

/// Per-source bucket for in-flight flow accounting. Mirrors
/// `ts_netstack_smoltcp::netcore::socket_impl::tcp::listener::tcp_backlog_src_bucket`:
/// Tailscale ULA `/128`, other IPv6 `/64`, CGNAT `/32`, other IPv4 `/24`.
fn fallback_src_bucket_ip(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(v4) => fallback_src_bucket(v4).into(),
        IpAddr::V6(v6) => {
            let s = v6.segments();
            if s[0] == 0xfd7a && s[1] == 0x115c && s[2] == 0xa1e0 {
                IpAddr::V6(v6)
            } else {
                IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
            }
        }
    }
}

fn port_unvalidated(accepted_flows: &std::sync::atomic::AtomicU64) -> bool {
    accepted_flows.load(Ordering::Acquire) == 0
}

/// Choose the oldest unvalidated port from the bucket that holds the most unvalidated ports.
/// Ties prefer the bucket whose entries have been unvalidated longest, then (last resort) the
/// lowest bucket, so the lowest IP is never systematically starved (`RT3-5`).
fn select_unvalidated_victim(
    entries: impl IntoIterator<Item = (u16, Ipv4Addr, Instant)>,
) -> Option<u16> {
    let entries: Vec<(u16, Ipv4Addr, Instant)> = entries.into_iter().collect();
    let mut agg: HashMap<Ipv4Addr, (usize, Instant)> = HashMap::new();
    for (_, owner, last) in &entries {
        let slot = agg.entry(*owner).or_insert((0, *last));
        slot.0 += 1;
        slot.1 = slot.1.min(*last);
    }
    let (&victim_bucket, _) = agg.iter().max_by_key(|(bucket, (count, oldest))| {
        (
            *count,
            core::cmp::Reverse(*oldest),
            core::cmp::Reverse(**bucket),
        )
    })?;
    entries
        .into_iter()
        .filter(|(_, owner, _)| *owner == victim_bucket)
        .min_by_key(|(port, _, last)| (*last, *port))
        .map(|(port, _, _)| port)
}

/// Max concurrent in-flight handled flows per fallback port listener. Bounds the per-flow spawn
/// fan-out so a flood of accepts cannot grow tasks without limit; saturated => drop (fail-closed).
const MAX_INFLIGHT: usize = 512;

/// The future returned by a [`FallbackConnHandler`]; spawned to service one accepted flow.
pub type FallbackConnFuture = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Per-connection handler returned by a fallback callback that claims a flow. Consumes the
/// accepted overlay [`TcpStream`] and returns a future the manager spawns. Mirrors the
/// `func(net.Conn)` Go `tsnet` returns from its fallback callback.
pub type FallbackConnHandler = Box<dyn FnOnce(TcpStream) -> FallbackConnFuture + Send>;

/// A fallback callback's decision for one `(src, dst)` flow: an optional per-connection handler
/// and whether this callback intercepts the flow. Matches Go's `(handler func(net.Conn), intercept
/// bool)`:
/// - `(_, false)` — decline; the manager tries the next registered callback.
/// - `(Some(h), true)` — claim the flow; `h` services the connection.
/// - `(None, true)` — claim the flow and reject it (the connection is closed).
pub type FallbackDecision = (Option<FallbackConnHandler>, bool);

/// A registered fallback callback. Invoked per unmatched inbound TCP flow with `(src, dst)`.
type Handler = Arc<dyn Fn(SocketAddr, SocketAddr) -> FallbackDecision + Send + Sync>;

/// Bookkeeping for one on-demand per-port fallback listener.
struct PortEntry {
    /// Monotonic generation tag distinguishing this listener from a later replacement on the same
    /// port if an exiting task races with idle reaping.
    generation: u64,
    /// Source IP that triggered opening this port (for per-source quota accounting, `[M-10]`).
    owner_src: Ipv4Addr,
    /// Live accepted flows currently served on this port (prevents idle reap while busy).
    live_flows: Arc<AtomicUsize>,
    /// Monotonic count of completed TCP accepts on this port (`[M-11]`).
    accepted_flows: Arc<std::sync::atomic::AtomicU64>,
    last_accepted_flows: u64,
    /// Aborts the listener task on eviction / observer drop.
    handle: tokio::task::AbortHandle,
    /// Last time an accepted flow was active on this port (never refreshed by bare SYNs).
    last: Instant,
}

impl Drop for PortEntry {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

/// Shared manager state behind a single lock.
struct Inner {
    /// Registered callbacks keyed by monotonic id. Iteration order (ascending id ≈ registration
    /// order) is the dispatch order; the first callback to intercept wins.
    handlers: BTreeMap<u64, Handler>,
    /// Next callback id to hand out.
    next_id: u64,
    /// The running raw-SYN observer task, present iff `handlers` is non-empty.
    observer: Option<tokio::task::AbortHandle>,
    /// Application-netstack channel the observer and per-port listeners run on.
    channel: Channel,
    /// Manager-scoped cap on concurrent fallback TCP connection handlers (`[L-07]`).
    global_inflight: Arc<Semaphore>,
}

/// Manages the fallback-TCP handler registry and the lifecycle of the raw-SYN observer.
///
/// Built once from the application netstack channel and held by the runtime. Registering the first
/// handler starts the observer; dropping the last [`FallbackTcpHandle`] stops it.
pub struct FallbackTcpManager {
    inner: Arc<Mutex<Inner>>,
}

impl FallbackTcpManager {
    /// Build a manager bound to the application netstack `channel`. The observer is not started
    /// until the first handler is registered.
    pub fn new(channel: Channel) -> Self {
        const MAX_GLOBAL_INFLIGHT: usize = 2048;
        Self {
            inner: Arc::new(Mutex::new(Inner {
                handlers: BTreeMap::new(),
                next_id: 0,
                observer: None,
                channel,
                global_inflight: Arc::new(Semaphore::new(MAX_GLOBAL_INFLIGHT)),
            })),
        }
    }

    /// Register a fallback callback, returning a RAII handle that deregisters it on drop.
    ///
    /// The first registration starts the raw-SYN observer; the last deregistration stops it.
    pub fn register(&self, cb: Handler) -> FallbackTcpHandle {
        // Recover from a poisoned lock rather than cascading a panic across flows (matches the
        // reliability posture of the rest of the dataplane).
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let id = inner.next_id;
        inner.next_id += 1;
        inner.handlers.insert(id, cb);

        if inner.observer.as_ref().is_none_or(|h| h.is_finished()) {
            let channel = inner.channel.clone();
            let weak = Arc::downgrade(&self.inner);
            let task = tokio::spawn(async move {
                if let Err(e) = run_observer(channel, weak).await {
                    tracing::warn!(error = %e, "fallback-tcp observer exited");
                }
            });
            inner.observer = Some(task.abort_handle());
            tracing::debug!("fallback-tcp: started raw SYN observer (first handler registered)");
        }

        FallbackTcpHandle {
            id,
            inner: Arc::downgrade(&self.inner),
        }
    }
}

/// RAII deregistration handle for a fallback callback (mirrors the `unregister func()` Go returns).
///
/// Dropping it removes the callback; dropping the last handle also tears down the raw observer, so
/// the netstack's default fail-closed RST behavior returns when no handler is installed.
#[must_use = "dropping the handle immediately deregisters the fallback handler"]
pub struct FallbackTcpHandle {
    id: u64,
    inner: Weak<Mutex<Inner>>,
}

impl FallbackTcpHandle {
    /// Explicitly deregister the handler now. Equivalent to dropping the handle.
    pub fn unregister(self) {
        // Drop runs the deregistration.
    }
}

impl Drop for FallbackTcpHandle {
    fn drop(&mut self) {
        let Some(inner) = self.inner.upgrade() else {
            return;
        };
        let mut g = inner.lock().unwrap_or_else(|e| e.into_inner());
        g.handlers.remove(&self.id);
        if g.handlers.is_empty()
            && let Some(observer) = g.observer.take()
        {
            // Last handler gone: stop suppressing the unmatched-SYN RST. Aborting the observer
            // drops its per-port `PortEntry`s, which abort the per-port listener tasks.
            observer.abort();
            tracing::debug!("fallback-tcp: stopped raw SYN observer (last handler deregistered)");
        }
    }
}

/// Observe inbound SYNs via a raw socket and lazily start a per-port any-IP listener for each new
/// destination port that is not already served by an explicit listener.
async fn run_observer(
    channel: Channel,
    inner: Weak<Mutex<Inner>>,
) -> Result<(), netstack::netcore::Error> {
    // The raw observer both suppresses the unmatched-SYN RST and reveals each SYN's dst port.
    let raw = channel.raw_open(true, IpProtocol::Tcp).await?;

    // A per-port listener task sends its `(port, generation)` back when it exits so the observer
    // removes it from the active set without evicting a newer generation spawned after reaping.
    let global_inflight = {
        let Some(arc) = inner.upgrade() else {
            return Ok(());
        };
        let g = arc.lock().unwrap_or_else(|e| e.into_inner());
        Arc::clone(&g.global_inflight)
    };
    let per_src_inflight: Arc<Mutex<HashMap<IpAddr, usize>>> = Arc::new(Mutex::new(HashMap::new()));
    let (exit_tx, mut exit_rx) = tokio::sync::mpsc::channel::<(u16, u64)>(MAX_PORTS * 4);
    let mut ports: HashMap<u16, PortEntry> = HashMap::new();
    let mut src_counts: HashMap<Ipv4Addr, usize> = HashMap::new();
    let mut next_gen: u64 = 0;
    let mut reap = tokio::time::interval(PORT_REAP_INTERVAL);
    reap.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            packet = raw.recv_bytes() => {
                let packet = packet?;
                let Some((src_ip, port)) = syn_src_and_dst_port(&packet) else {
                    continue;
                };
                let src_bucket = fallback_src_bucket(src_ip);
                if ports.contains_key(&port) {
                    // Do NOT refresh idle timer on bare SYNs so one peer cannot pin ports (`[M-10]`).
                    continue;
                }
                if src_counts.get(&src_bucket).copied().unwrap_or(0) >= MAX_PORTS_PER_SRC {
                    tracing::warn!(%port, %src_ip, "fallback-tcp: per-source port cap reached ({MAX_PORTS_PER_SRC})");
                    continue;
                }
                // Cold path BEFORE any eviction: skip ports an explicit listener already owns so a
                // fallback listener never competes with a real one — and a SYN aimed at an
                // already-bound port must not trigger a free eviction of an unvalidated fallback
                // port (`RT3-5`). Read-only registry query.
                match channel.bound_tcp_ports().await {
                    Ok(bound) if bound.contains(&port) => continue,
                    Ok(_) => {}
                    Err(e) => {
                        tracing::warn!(%port, error = %e, "fallback-tcp: bound-ports query failed; skipping port");
                        continue;
                    }
                }
                let unval_entries: Vec<(u16, Ipv4Addr, Instant)> = ports
                    .iter()
                    .filter(|(_, e)| port_unvalidated(&e.accepted_flows))
                    .map(|(&port, e)| (port, e.owner_src, e.last))
                    .collect();
                let unval_total = unval_entries.len();
                let unval_src = unval_entries
                    .iter()
                    .filter(|(_, owner, _)| *owner == src_bucket)
                    .count();
                if unval_src >= MAX_UNVALIDATED_PORTS_PER_SRC {
                    tracing::warn!(%port, %src_ip, unval_total, unval_src, "fallback-tcp: per-source unvalidated port cap reached");
                    continue;
                }
                // At the global port cap we still make room by evicting an unvalidated port;
                // only when no unvalidated victim exists do we drop the new port.
                let at_max = ports.len() >= MAX_PORTS;
                if at_max || unval_total >= MAX_UNVALIDATED_PORTS {
                    let Some(victim) = select_unvalidated_victim(unval_entries) else {
                        if at_max {
                            tracing::warn!(%port, "fallback-tcp: at max active ports ({MAX_PORTS}) with no unvalidated port to evict; dropping new port");
                        }
                        continue;
                    };
                    if let Some(removed) = ports.remove(&victim) {
                        if let Some(cnt) = src_counts.get_mut(&removed.owner_src) {
                            *cnt = cnt.saturating_sub(1);
                            if *cnt == 0 {
                                src_counts.remove(&removed.owner_src);
                            }
                        }
                        tracing::debug!(%victim, "fallback-tcp: evicted oldest unvalidated port");
                    }
                }
                let (unval_total2, unval_src2) = ports.values().fold((0usize, 0usize), |(tot, src), e| {
                    if port_unvalidated(&e.accepted_flows) {
                        (tot + 1, src + usize::from(e.owner_src == src_bucket))
                    } else {
                        (tot, src)
                    }
                });
                if ports.contains_key(&port)
                    || ports.len() >= MAX_PORTS
                    || src_counts.get(&src_bucket).copied().unwrap_or(0) >= MAX_PORTS_PER_SRC
                    || unval_total2 >= MAX_UNVALIDATED_PORTS
                    || unval_src2 >= MAX_UNVALIDATED_PORTS_PER_SRC
                {
                    continue;
                }
                let Some(inner) = inner.upgrade() else {
                    // Manager dropped; nothing left to serve.
                    return Ok(());
                };
                tracing::debug!(%port, "fallback-tcp: starting listener on demand");
                next_gen = next_gen.wrapping_add(1);
                let generation = next_gen;
                let channel = channel.clone();
                let exit_tx = exit_tx.clone();
                let global_inflight = global_inflight.clone();
                let per_src_inflight = per_src_inflight.clone();
                let live_flows = Arc::new(AtomicUsize::new(0));
                let task_live = Arc::clone(&live_flows);
                let accepted_flows = Arc::new(std::sync::atomic::AtomicU64::new(0));
                let task_accepted = Arc::clone(&accepted_flows);
                let handle = tokio::spawn(async move {
                    if let Err(e) = run_port(
                        channel,
                        port,
                        inner,
                        global_inflight,
                        per_src_inflight,
                        task_live,
                        task_accepted,
                    )
                    .await
                    {
                        tracing::warn!(%port, error = %e, "fallback-tcp listener exited");
                    }
                    let _ = exit_tx.try_send((port, generation));
                })
                .abort_handle();
                *src_counts.entry(src_bucket).or_insert(0) += 1;
                ports.insert(
                    port,
                    PortEntry {
                        generation,
                        owner_src: src_bucket,
                        live_flows,
                        accepted_flows,
                        last_accepted_flows: 0,
                        handle,
                        last: Instant::now(),
                    },
                );
            }
            Some((port, generation)) = exit_rx.recv() => {
                if ports.get(&port).is_some_and(|e| e.generation == generation)
                    && let Some(removed) = ports.remove(&port)
                    && let Some(cnt) = src_counts.get_mut(&removed.owner_src)
                {
                    *cnt = cnt.saturating_sub(1);
                    if *cnt == 0 {
                        src_counts.remove(&removed.owner_src);
                    }
                }
            }
            _ = reap.tick() => {
                let now = Instant::now();
                let before = ports.len();
                ports.retain(|_, e| {
                    let cur_acc = e.accepted_flows.load(Ordering::Acquire);
                    if e.live_flows.load(Ordering::Acquire) > 0 || cur_acc != e.last_accepted_flows
                    {
                        e.last_accepted_flows = cur_acc;
                        e.last = now;
                        return true;
                    }
                    let idle_limit = if cur_acc == 0 {
                        UNVALIDATED_PORT_IDLE
                    } else {
                        PORT_IDLE
                    };
                    let keep = e.last.elapsed() < idle_limit;
                    if !keep && let Some(cnt) = src_counts.get_mut(&e.owner_src) {
                        *cnt = cnt.saturating_sub(1);
                        if *cnt == 0 {
                            src_counts.remove(&e.owner_src);
                        }
                    }
                    keep
                });
                let reaped = before - ports.len();
                if reaped > 0 {
                    tracing::debug!(reaped, "fallback-tcp: reaped idle listeners");
                }
            }
        }
    }
}

/// Accept flows on `0.0.0.0:port` of the application netstack and dispatch each to the registered
/// fallback callbacks in order; the first to intercept wins.
async fn run_port(
    channel: Channel,
    port: u16,
    inner: Arc<Mutex<Inner>>,
    global_inflight: Arc<Semaphore>,
    per_src_inflight: Arc<Mutex<HashMap<IpAddr, usize>>>,
    live_flows: Arc<AtomicUsize>,
    accepted_flows: Arc<std::sync::atomic::AtomicU64>,
) -> Result<(), netstack::netcore::Error> {
    struct SrcInflightGuard {
        map: Arc<Mutex<HashMap<IpAddr, usize>>>,
        bucket: IpAddr,
    }
    impl Drop for SrcInflightGuard {
        fn drop(&mut self) {
            let mut m = self.map.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(cnt) = m.get_mut(&self.bucket) {
                *cnt = cnt.saturating_sub(1);
                if *cnt == 0 {
                    m.remove(&self.bucket);
                }
            }
        }
    }

    let listen_addr = SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), port);
    let listener = channel.tcp_listen(listen_addr).await?;
    tracing::debug!(%port, "fallback-tcp listener accepting");

    let inflight = Arc::new(Semaphore::new(MAX_INFLIGHT));

    loop {
        let overlay = listener.accept().await?;
        let Ok(permit) = inflight.clone().try_acquire_owned() else {
            tracing::warn!(
                %port,
                peer = %overlay.remote_addr(),
                "fallback-tcp drop: at max in-flight flows ({MAX_INFLIGHT})"
            );
            // Dropping `overlay` closes the flow; fail-closed, never direct-dialed.
            continue;
        };
        let Ok(global_permit) = global_inflight.clone().try_acquire_owned() else {
            tracing::warn!(
                %port,
                peer = %overlay.remote_addr(),
                "fallback-tcp drop: at max global in-flight flows"
            );
            continue;
        };
        let src_bucket = fallback_src_bucket_ip(overlay.remote_addr().ip());
        let src_guard = {
            let mut m = per_src_inflight.lock().unwrap_or_else(|e| e.into_inner());
            let cnt = m.entry(src_bucket).or_insert(0);
            if *cnt >= MAX_INFLIGHT_PER_SRC {
                tracing::warn!(
                    %port,
                    peer = %overlay.remote_addr(),
                    "fallback-tcp drop: per-source in-flight cap reached ({MAX_INFLIGHT_PER_SRC})"
                );
                None
            } else {
                *cnt += 1;
                Some(SrcInflightGuard {
                    map: Arc::clone(&per_src_inflight),
                    bucket: src_bucket,
                })
            }
        };
        let Some(src_guard) = src_guard else {
            continue;
        };

        // Snapshot the callbacks under the lock, then release it before invoking them.
        let handlers: Vec<Handler> = {
            let g = inner.lock().unwrap_or_else(|e| e.into_inner());
            g.handlers.values().cloned().collect()
        };

        let src = overlay.remote_addr();
        let dst = overlay.local_addr();

        match dispatch(&handlers, src, dst) {
            Some(conn_handler) => {
                accepted_flows.fetch_add(1, Ordering::Release);
                struct LiveGuard(Arc<AtomicUsize>);
                impl Drop for LiveGuard {
                    fn drop(&mut self) {
                        self.0.fetch_sub(1, Ordering::AcqRel);
                    }
                }
                live_flows.fetch_add(1, Ordering::AcqRel);
                let guard = LiveGuard(Arc::clone(&live_flows));
                tokio::spawn(async move {
                    let _permit = permit; // released when the handler future completes
                    let _global_permit = global_permit;
                    let _src_guard = src_guard;
                    let _live_guard = guard;
                    conn_handler(overlay).await;
                });
            }
            // No handler claimed with a connection handler: either every handler declined, or one
            // intercepted to reject (intercept=true, handler=None). Either way the flow is closed
            // by dropping `overlay`. Fail-closed.
            None => {
                drop(overlay);
            }
        }
    }
}

/// Consult `handlers` in order for the flow `(src, dst)` and return the per-connection handler of
/// the first callback that intercepts, if any.
///
/// Mirrors Go `tsnet`: the first callback returning `intercept = true` wins; a `true` with no
/// connection handler (reject) and an exhausted handler list (decline) both yield `None`, which the
/// caller treats as "close the flow".
fn dispatch(handlers: &[Handler], src: SocketAddr, dst: SocketAddr) -> Option<FallbackConnHandler> {
    for handler in handlers {
        let (conn_handler, intercept) = handler(src, dst);
        if intercept {
            return conn_handler;
        }
    }
    None
}

/// Parse a raw IPv4 packet and return its TCP destination port iff it is a connection-initiating
/// SYN (SYN set, ACK clear). Non-TCP, malformed, or non-SYN packets yield `None`.
fn syn_src_and_dst_port(packet: &[u8]) -> Option<(Ipv4Addr, u16)> {
    let ip = Ipv4Packet::new_checked(packet).ok()?;
    if ip.frag_offset() != 0 || ip.more_frags() || ip.next_header() != IpProtocol::Tcp {
        return None;
    }
    let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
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

#[cfg(test)]
mod tests {
    use netstack::netcore::smoltcp::wire::Ipv4Address;

    use super::*;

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

    #[test]
    fn syn_dst_port_reads_connection_initiating_syn() {
        let pkt = ipv4(IpProtocol::Tcp, &tcp_segment(8443, true, false));
        assert_eq!(syn_dst_port(&pkt), Some(8443));
    }

    #[test]
    fn syn_dst_port_ignores_syn_ack_and_non_syn() {
        let synack = ipv4(IpProtocol::Tcp, &tcp_segment(8443, true, true));
        assert_eq!(syn_dst_port(&synack), None);
        let ack = ipv4(IpProtocol::Tcp, &tcp_segment(8443, false, true));
        assert_eq!(syn_dst_port(&ack), None);
    }

    #[test]
    fn syn_dst_port_ignores_malformed() {
        assert_eq!(syn_dst_port(&[0u8; 4]), None);
    }

    #[test]
    fn caps_are_bounded() {
        assert_eq!(MAX_PORTS, 1024);
        assert!(PORT_REAP_INTERVAL <= PORT_IDLE / 2);
        assert_eq!(MAX_INFLIGHT, 512);
    }

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::new(Ipv4Addr::new(100, 64, 0, 1).into(), port)
    }

    /// A handler that returns the given decision and records that it was consulted.
    fn handler(decision: impl Fn() -> FallbackDecision + Send + Sync + 'static) -> Handler {
        Arc::new(move |_src, _dst| decision())
    }

    #[test]
    fn dispatch_declines_when_no_handler_intercepts() {
        let handlers = vec![handler(|| (None, false)), handler(|| (None, false))];
        assert!(dispatch(&handlers, addr(1), addr(8443)).is_none());
    }

    #[test]
    fn dispatch_empty_handler_list_yields_none() {
        assert!(dispatch(&[], addr(1), addr(8443)).is_none());
    }

    #[test]
    fn dispatch_intercept_with_handler_is_returned() {
        let handlers = vec![handler(|| {
            let h: FallbackConnHandler = Box::new(|_stream| Box::pin(async {}));
            (Some(h), true)
        })];
        assert!(dispatch(&handlers, addr(1), addr(8443)).is_some());
    }

    #[test]
    fn dispatch_intercept_reject_yields_none_and_stops() {
        // First handler intercepts to reject (handler=None, intercept=true). The second handler
        // would intercept-with-handler, but must NOT be consulted — first intercept wins.
        let second_consulted = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = second_consulted.clone();
        let handlers = vec![
            handler(|| (None, true)),
            Arc::new(move |_s: SocketAddr, _d: SocketAddr| {
                flag.store(true, std::sync::atomic::Ordering::SeqCst);
                let h: FallbackConnHandler = Box::new(|_stream| Box::pin(async {}));
                (Some(h), true)
            }) as Handler,
        ];
        assert!(
            dispatch(&handlers, addr(1), addr(8443)).is_none(),
            "intercept=true with no handler must reject (None)"
        );
        assert!(
            !second_consulted.load(std::sync::atomic::Ordering::SeqCst),
            "first intercept must win; later handlers must not be consulted"
        );
    }

    #[test]
    fn dispatch_first_interceptor_wins_over_later() {
        // A declining handler is skipped; the first that intercepts (here the second) wins.
        let handlers = vec![
            handler(|| (None, false)),
            handler(|| {
                let h: FallbackConnHandler = Box::new(|_stream| Box::pin(async {}));
                (Some(h), true)
            }),
        ];
        assert!(dispatch(&handlers, addr(1), addr(8443)).is_some());
    }

    #[test]
    fn post_644bda6_fallback_tcp_ipv6_source_buckets() {
        let ula: IpAddr = "fd7a:115c:a1e0::1".parse().unwrap();
        assert_eq!(fallback_src_bucket_ip(ula), ula);
        assert_ne!(
            fallback_src_bucket_ip(ula),
            fallback_src_bucket_ip("fd7a:115c:a1e0::2".parse().unwrap())
        );
        let v6a: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let v6b: IpAddr = "2001:db8:1:2::ffff".parse().unwrap();
        assert_eq!(fallback_src_bucket_ip(v6a), fallback_src_bucket_ip(v6b));
        assert_eq!(
            fallback_src_bucket_ip(v6a),
            "2001:db8:1:2::".parse::<IpAddr>().unwrap()
        );
        let cgnat_1: IpAddr = "100.64.0.1".parse().unwrap();
        let cgnat_2: IpAddr = "100.64.0.2".parse().unwrap();
        assert_ne!(
            fallback_src_bucket_ip(cgnat_1),
            fallback_src_bucket_ip(cgnat_2)
        );
        assert_eq!(
            fallback_src_bucket_ip("198.51.100.1".parse().unwrap()),
            "198.51.100.0".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            fallback_src_bucket_ip("198.51.100.200".parse().unwrap()),
            "198.51.100.0".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn post_644bda6_fallback_tcp_unvalidated_eviction_and_live_count() {
        let now = Instant::now();
        let a: Ipv4Addr = "198.51.100.0".parse().unwrap();
        let b: Ipv4Addr = "203.0.113.0".parse().unwrap();
        // Bucket B holds three unvalidated ports and A holds one (older). The victim must come
        // from B (most unvalidated), choosing B's oldest entry.
        let victim = select_unvalidated_victim([
            (1000, a, now - Duration::from_secs(100)),
            (2000, b, now - Duration::from_secs(30)),
            (2001, b, now - Duration::from_secs(5)),
            (2002, b, now - Duration::from_secs(10)),
        ]);
        assert_eq!(victim, Some(2000));

        let accepted = std::sync::atomic::AtomicU64::new(0);
        assert!(port_unvalidated(&accepted));
        accepted.store(1, Ordering::Release);
        assert!(!port_unvalidated(&accepted));
    }

    #[test]
    fn post_644bda6_fallback_tcp_victim_tiebreak_prefers_oldest_bucket() {
        // Equal per-bucket counts: the bucket whose entries were unvalidated longest loses one,
        // NOT the lowest-IP bucket (`RT3-5`).
        let now = Instant::now();
        let a: Ipv4Addr = "198.51.100.0".parse().unwrap();
        let b: Ipv4Addr = "203.0.113.0".parse().unwrap();
        let victim = select_unvalidated_victim([
            (1000, a, now - Duration::from_secs(100)),
            (2000, b, now - Duration::from_secs(30)),
        ]);
        assert_eq!(victim, Some(1000));
    }

    #[test]
    fn post_644bda6_fallback_tcp_victim_tiebreak_bucket_only_as_last_resort() {
        // Equal count AND equal oldest: the lowest-IP bucket is evicted only as the final
        // tie-break — a deterministic outcome, not systematic starvation of the lowest IP.
        let now = Instant::now();
        let a: Ipv4Addr = "198.51.100.0".parse().unwrap();
        let b: Ipv4Addr = "203.0.113.0".parse().unwrap();
        let victim = select_unvalidated_victim([
            (1000, a, now - Duration::from_secs(10)),
            (2000, b, now - Duration::from_secs(10)),
        ]);
        assert_eq!(victim, Some(1000));
    }

    #[test]
    fn post_644bda6_fallback_tcp_more_fragments_rejected() {
        let payload = tcp_segment(8443, true, false);
        let mut pkt = ipv4(IpProtocol::Tcp, &payload);
        {
            let mut ip = Ipv4Packet::new_unchecked(&mut pkt);
            ip.set_more_frags(true);
        }
        assert_eq!(syn_dst_port(&pkt), None);
    }
}
