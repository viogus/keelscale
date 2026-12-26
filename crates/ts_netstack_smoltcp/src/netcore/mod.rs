pub use flume;
pub use smoltcp;

#[doc(inline)]
pub use crate::try_response_as;

use alloc::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::Arc,
    vec,
    vec::Vec,
};
use core::{
    net::IpAddr,
    pin::Pin,
    task::{Context, Poll},
};

use smoltcp::{
    iface::{PollIngressSingleResult, PollResult, SocketHandle},
    wire::{HardwareAddress, IpAddress},
};

pub(crate) mod buf_pool;
mod command;
mod config;
pub mod experiment;
mod pipe;
pub mod pipeline_metrics;
mod registry;
mod socket_impl;
mod stack_control_impl;
mod targeted_replay;
mod util;
mod wake_device;

#[doc(inline)]
pub use command::{
    Channel, ChannelClosedError, Command, Error, HasChannel, InFlightRequest, InternalErrorKind,
    ReplyPool, ReplyReceiver, ReplySlot, ReplyState, Request, Response, ReusableReply, raw,
    reply_pair, request, request_blocking, request_nonblocking, stack_control, tcp, udp,
};
pub use config::Config;
pub use pipe::{Pipe, PipeDev};
use pipeline_metrics::{Metric, Metrics};
pub use registry::SocketId;
use registry::{RegisteredSocket, SocketEntry, SocketKind};
pub use socket_impl::tcp::ListenerHandle as TcpListenerHandle;
pub use stack_control_impl::NetstackControl;
use util::NoopCapDev;
pub use util::{DisplayExt, DisplayToDebug, OptionExt, ResultExt};
pub use wake_device::AsyncWakeDevice;

/// Default per-poll receive packet budget preventing an inbound packet flood from monopolizing
/// a single async executor turn or starving pending `drain_tcp_closes` reclamation.
pub const DEFAULT_INGRESS_BUDGET: usize = 128;

/// Maximum raw IP packets queued via [`stack_control::Command::InjectIngress`] awaiting ingress poll.
pub const MAX_INJECTED_INGRESS: usize = 256;

struct InjectedRxToken(bytes::Bytes);

impl smoltcp::phy::RxToken for InjectedRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct InjectedSingleDevice<'a, D> {
    injected: &'a mut VecDeque<bytes::Bytes>,
    inner: &'a mut D,
}

impl<D: smoltcp::phy::Device> smoltcp::phy::Device for InjectedSingleDevice<'_, D> {
    type RxToken<'t>
        = InjectedRxToken
    where
        Self: 't;
    type TxToken<'t>
        = D::TxToken<'t>
    where
        Self: 't;

    fn receive(
        &mut self,
        timestamp: smoltcp::time::Instant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        if self.injected.is_empty() {
            return None;
        }
        let tx = self.inner.transmit(timestamp)?;
        let pkt = self.injected.pop_front()?;
        Some((InjectedRxToken(pkt), tx))
    }

    fn transmit(&mut self, timestamp: smoltcp::time::Instant) -> Option<Self::TxToken<'_>> {
        self.inner.transmit(timestamp)
    }

    fn capabilities(&self) -> smoltcp::phy::DeviceCapabilities {
        self.inner.capabilities()
    }
}

/// Default ceiling on sockets awaiting graceful `FIN` teardown (`[H-06]`), used as the default for
/// [`Config::max_pending_tcp_closes`].
pub(crate) const MAX_PENDING_TCP_CLOSES: usize = 512;

/// Upper cap for mid-poll `reap_closed_pending_tcp` triggers during SYN/close floods.
const MAX_MID_POLL_REAP_THRESHOLD: usize = 64;

/// Maximum time a socket dropped by upper layers may remain in `FinWait1`/`FinWait2`/`LastAck`
/// before it is forcefully aborted and reclaimed (`[H-06]`).
const PENDING_TCP_CLOSE_TIMEOUT: smoltcp::time::Duration = smoltcp::time::Duration::from_secs(10);

/// Maximum delay from an rx-empty consumer socket reaching Closed to reclamation.
const ORPHAN_SWEEP_INTERVAL: smoltcp::time::Duration = smoltcp::time::Duration::from_millis(100);

/// Inclusive IANA dynamic/ephemeral port range used when `Bind` or `Connect` passes port `0`.
const EPHEMERAL_PORT_START: u16 = 49152;
const EPHEMERAL_PORT_END: u16 = u16::MAX;
const EPHEMERAL_PORT_COUNT: usize =
    (EPHEMERAL_PORT_END as usize) - (EPHEMERAL_PORT_START as usize) + 1;

/// Internally i/o free userspace network stack built around `smoltcp`.
pub struct Netstack {
    ingress_budget: Option<usize>,
    ingress_budget_exhausted: bool,
    metrics: Metrics,
    targeted_replay: Option<targeted_replay::TargetedReplay>,
    config: Config,

    iface: smoltcp::iface::Interface,
    socket_set: smoltcp::iface::SocketSet<'static>,

    command_rx: flume::Receiver<Request>,
    // Need to hold the sender to avoid closing the channel.
    command_tx: flume::Sender<Request>,

    /// Commands pending in a wouldblock state: to be processed again in the future for
    /// completion.
    ///
    /// Each socket-bearing [`Request::handle`] carries a generation-stamped [`SocketId`]. On replay
    /// (`pump_blocked_commands`) this is compared against the slot's current generation in
    /// [`Netstack::socket_registry`]: if the slot was freed and recycled to a *different* socket,
    /// the stored generation no longer matches and the stale command is dropped with
    /// `missing_socket` instead of being mis-delivered to the new socket.
    blocked_commands: VecDeque<Request>,

    /// Per-handle generation and socket kind, stamped on every `add` and cleared on every `remove` (see
    /// [`Netstack::add_socket`] / [`Netstack::remove_socket`]). A `SocketHandle` is just a slot
    /// index that smoltcp reuses on the next `add` after a `remove`, so the index alone cannot tell
    /// a recycled socket apart from the original; this map supplies the missing generation, checked
    /// on replay. Kind validates typed indexed access without walking socket storage.
    socket_registry: BTreeMap<SocketHandle, SocketEntry>,

    /// Monotonic source for the next handle generation. Wraps on overflow (see
    /// [`Netstack::add_socket`]).
    next_gen: u64,

    /// Count maintained by the socket wrappers; avoids a scan to arm maintenance.
    tcp_socket_count: usize,
    next_orphan_sweep: smoltcp::time::Instant,
    /// Whether `poll_at` reports `next_orphan_sweep`: set when the stack was driven or a TCP
    /// socket added while the sweep was rate-limited, cleared when a sweep runs. A socket only
    /// changes state while the stack is driven, so an idle stack sets no timer of its own.
    orphan_sweep_armed: bool,

    /// Set of TCP socket handles awaiting graceful teardown mapped to the instant close started
    /// (`[H-06]`), bounded by [`MAX_PENDING_TCP_CLOSES`] and [`PENDING_TCP_CLOSE_TIMEOUT`].
    pending_tcp_closes: BTreeMap<SocketId, smoltcp::time::Instant>,
    /// Aborted TCP sockets kept in `socket_set` until one egress pass transmits RST (`[M-06]`).
    aborted_tcp_reap: Vec<SocketId>,
    tx_backpressured: bool,
    last_now: smoltcp::time::Instant,
    /// Connects awaiting a result: reset connects retain prompt reclamation without a full sweep.
    connecting_tcp_sockets: BTreeSet<SocketId>,

    /// Active TCP listeners.
    ///
    /// These are registered here so that they can be polled to accept incoming connections
    /// without an explicit accept command: internally accepted connections are stored in
    /// a queue in the state, and the accept command just dequeues and returns the first
    /// ready one.
    tcp_listeners: BTreeMap<socket_impl::tcp::ListenerHandle, socket_impl::tcp::TcpListenerState>,
    next_tcp_listener_id: usize,
    next_half_open_seq: u64,
    /// Rotating cursor for collision-checked ephemeral port allocation (`49152..=65535`).
    next_ephemeral_port: u16,
    /// Socket/listener resources delivered to still-live callers awaiting confirmation (`TAKEN`)
    /// or cancellation (`CANCELLED` / dropped unread) (`[H-11]`).
    pending_ack: VecDeque<(Arc<ReplyState>, ReclaimResource)>,
    /// Set when control/lifecycle mutations could unblock a queued waiter before the next
    /// `SocketStateChanged` event; cleared whenever `pump_waiters` completes.
    waiters_dirty: bool,
    /// Set when a command may have queued outbound frames (`Send`, `Connect`, `Close`,
    /// `ShutdownWrite`); cleared once an egress pass runs.
    egress_dirty: bool,
    /// Bounded FIFO of raw IP packets re-injected for immediate ingress processing (e.g. cold
    /// all-port SYN / initial UDP packets after an on-demand listener finishes binding).
    injected_ingress: VecDeque<bytes::Bytes>,
}

#[derive(Debug, Clone, Copy)]
enum ReclaimResource {
    Tcp(SocketId),
    Listener(socket_impl::tcp::ListenerHandle),
    Socket(SocketId),
}

impl ReclaimResource {
    fn from_response(resp: &Response) -> Option<Self> {
        match resp {
            Response::TcpListen(tcp::listen::Response::Accepted { handle, .. })
            | Response::TcpStream(tcp::stream::Response::Connected { handle, .. }) => {
                Some(Self::Tcp(*handle))
            }
            Response::TcpListen(tcp::listen::Response::Listening { handle }) => {
                Some(Self::Listener(*handle))
            }
            Response::Udp(command::udp::Response::Bound { handle, .. })
            | Response::Raw(command::raw::Response::Opened { handle }) => {
                Some(Self::Socket(*handle))
            }
            _ => None,
        }
    }
}

impl Netstack {
    /// Construct a netstack with the given config and starting instant.
    ///
    /// # Panics
    ///
    /// If `ns_config.loopback` is set and smoltcp's `iface-max-addr-count` (feature flag)
    /// is less than 2.
    pub fn new(ns_config: Config, now: smoltcp::time::Instant) -> Netstack {
        let config = smoltcp::iface::Config::new(HardwareAddress::Ip);

        let mut iface = smoltcp::iface::Interface::new(
            config,
            &mut NoopCapDev::with_caps(|caps| {
                caps.max_transmission_unit = ns_config.mtu;
            }),
            now,
        );

        if ns_config.loopback {
            iface.update_ip_addrs(|addrs| {
                if !set_loopback(addrs) {
                    panic!();
                }
            });
        }

        let (tx, rx) = match ns_config.command_channel_capacity {
            Some(cap) => flume::bounded(cap),
            None => flume::unbounded(),
        };

        Netstack {
            ingress_budget: Some(DEFAULT_INGRESS_BUDGET),
            ingress_budget_exhausted: false,
            metrics: Metrics::new(),
            targeted_replay: targeted_replay::TargetedReplay::from_env(now),
            iface,
            socket_set: smoltcp::iface::SocketSet::new(vec![]),
            command_tx: tx,
            command_rx: rx,
            config: ns_config,
            blocked_commands: Default::default(),
            socket_registry: BTreeMap::new(),
            next_gen: 0,
            tcp_socket_count: 0,
            next_orphan_sweep: now + ORPHAN_SWEEP_INTERVAL,
            orphan_sweep_armed: false,
            pending_tcp_closes: Default::default(),
            aborted_tcp_reap: Vec::new(),
            tx_backpressured: false,
            last_now: now,
            connecting_tcp_sockets: Default::default(),
            tcp_listeners: Default::default(),
            next_tcp_listener_id: 0,
            next_half_open_seq: 1,
            next_ephemeral_port: EPHEMERAL_PORT_START,
            pending_ack: VecDeque::new(),
            waiters_dirty: false,
            egress_dirty: false,
            injected_ingress: VecDeque::new(),
        }
    }

    /// Number of raw IP packets currently queued for injected ingress processing.
    pub fn injected_ingress_len(&self) -> usize {
        self.injected_ingress.len()
    }

    /// Add a socket to the set, stamping it with a fresh generation.
    ///
    /// This is the single chokepoint for socket creation: it pairs the slot index smoltcp hands
    /// back with a monotonically-increasing generation in [`Netstack::socket_registry`], so a later
    /// `add` that reuses the same freed slot gets a *different* [`SocketId`].
    ///
    /// `next_gen` uses `wrapping_add`: a collision would require 2^64 intervening `add`s *and* the
    /// same slot to be reused with the exact same generation within a single handle's lifetime,
    /// which is not reachable in practice.
    pub(crate) fn add_socket<T: RegisteredSocket>(&mut self, sock: T) -> SocketId {
        let h = self.socket_set.add(sock);
        let g = self.next_gen;
        self.next_gen = self.next_gen.wrapping_add(1);
        self.socket_registry.insert(
            h,
            SocketEntry {
                generation: g,
                kind: T::KIND,
            },
        );
        if T::KIND == SocketKind::Tcp {
            self.tcp_socket_count += 1;
            self.orphan_sweep_armed = true;
        }
        SocketId {
            slot: h,
            generation: g,
        }
    }

    /// Remove a generation-verified socket from the set, clearing its registry entry.
    ///
    /// No-op if `id` is already gone or its slot has since been recycled to a newer generation.
    pub(crate) fn remove_socket(&mut self, id: SocketId) {
        if !self
            .socket_registry
            .get(&id.slot)
            .is_some_and(|entry| entry.generation == id.generation)
        {
            return;
        }
        self.remove_targeted_queue(id);
        if self
            .socket_registry
            .remove(&id.slot)
            .is_some_and(|entry| entry.kind == SocketKind::Tcp)
        {
            self.tcp_socket_count -= 1;
        }
        self.pending_tcp_closes.remove(&id);
        self.connecting_tcp_sockets.remove(&id);
        self.socket_set.remove(id.slot);
        self.waiters_dirty = true;
    }

    /// Current generation of `slot`, or `None` if no live socket occupies that slot.
    pub(crate) fn handle_gen(&self, slot: SocketHandle) -> Option<u64> {
        self.metrics.record(Metric::ValidationLookups, 1);
        self.socket_registry
            .get(&slot)
            .map(|entry| entry.generation)
    }

    /// O(log n) membership, generation, and type validation before smoltcp's panicking indexed getter.
    pub(crate) fn socket_matches<T: RegisteredSocket>(&self, id: SocketId) -> bool {
        self.metrics.record(Metric::ValidationLookups, 1);
        self.socket_registry
            .get(&id.slot)
            .is_some_and(|entry| entry.kind == T::KIND && entry.generation == id.generation)
    }

    /// Return `true` if `id` is currently owned by any active `TcpListenerState` (current listening
    /// socket, half-open queue, or unaccepted ready queue).
    pub(crate) fn is_tcp_listener_socket(&self, id: SocketId) -> bool {
        self.tcp_listeners.values().any(|l| {
            l.current_socket_handle == id
                || l.half_open_queue.iter().any(|(h, _)| *h == id)
                || l.accept_queue.contains(&id)
        })
    }

    /// Allocate an unused UDP ephemeral port (`49152..=65535`) for `local_ip` in `O(S + P)` using a
    /// stack bitmap (`[L-08]`).
    pub(crate) fn allocate_udp_ephemeral_port(&mut self, local_ip: IpAddr) -> Option<u16> {
        let mut busy = [0u64; EPHEMERAL_PORT_COUNT / 64];
        for (&slot, entry) in &self.socket_registry {
            if entry.kind != SocketKind::Udp {
                continue;
            }
            let sock = self.socket_set.get::<smoltcp::socket::udp::Socket>(slot);
            if !sock.is_open() {
                continue;
            }
            let port = sock.endpoint().port;
            if !(EPHEMERAL_PORT_START..=EPHEMERAL_PORT_END).contains(&port) {
                continue;
            }
            let conflicts = match sock.endpoint().addr {
                None => true,
                Some(bound_ip) => local_ip.is_unspecified() || IpAddr::from(bound_ip) == local_ip,
            };
            if conflicts {
                let idx = (port - EPHEMERAL_PORT_START) as usize;
                busy[idx / 64] |= 1u64 << (idx % 64);
            }
        }
        let start = self.next_ephemeral_port;
        for offset in 0..EPHEMERAL_PORT_COUNT {
            let candidate = EPHEMERAL_PORT_START
                + (((start - EPHEMERAL_PORT_START) as usize + offset) % EPHEMERAL_PORT_COUNT)
                    as u16;
            let idx = (candidate - EPHEMERAL_PORT_START) as usize;
            if (busy[idx / 64] & (1u64 << (idx % 64))) == 0 {
                self.next_ephemeral_port = if candidate == EPHEMERAL_PORT_END {
                    EPHEMERAL_PORT_START
                } else {
                    candidate + 1
                };
                return Some(candidate);
            }
        }
        None
    }

    /// Allocate an unused TCP ephemeral port (`49152..=65535`) for an outbound connection from
    /// `local_ip` to `remote_endpoint` in `O(S + P)` using stack bitmaps (`[L-08]`).
    pub(crate) fn allocate_tcp_ephemeral_port(
        &mut self,
        local_ip: IpAddr,
        remote_endpoint: core::net::SocketAddr,
    ) -> Option<u16> {
        let mut listener_busy = [0u64; EPHEMERAL_PORT_COUNT / 64];
        let mut local_busy = [0u64; EPHEMERAL_PORT_COUNT / 64];
        let mut tuple_busy = [0u64; EPHEMERAL_PORT_COUNT / 64];

        for l in self.tcp_listeners.values() {
            let port = l.local_endpoint.port();
            if (EPHEMERAL_PORT_START..=EPHEMERAL_PORT_END).contains(&port)
                && (local_ip.is_unspecified()
                    || l.local_endpoint.ip().is_unspecified()
                    || l.local_endpoint.ip() == local_ip)
            {
                let idx = (port - EPHEMERAL_PORT_START) as usize;
                listener_busy[idx / 64] |= 1u64 << (idx % 64);
                local_busy[idx / 64] |= 1u64 << (idx % 64);
            }
        }

        let remote_smol: smoltcp::wire::IpEndpoint = remote_endpoint.into();
        for (&slot, entry) in &self.socket_registry {
            if entry.kind != SocketKind::Tcp {
                continue;
            }
            let sock = self.socket_set.get::<smoltcp::socket::tcp::Socket>(slot);
            if sock.state() == smoltcp::socket::tcp::State::Closed {
                continue;
            }
            if let Some(le) = sock.local_endpoint()
                && (EPHEMERAL_PORT_START..=EPHEMERAL_PORT_END).contains(&le.port)
                && (local_ip.is_unspecified() || IpAddr::from(le.addr) == local_ip)
            {
                let idx = (le.port - EPHEMERAL_PORT_START) as usize;
                local_busy[idx / 64] |= 1u64 << (idx % 64);
                if sock.state() != smoltcp::socket::tcp::State::Listen
                    && sock.remote_endpoint() == Some(remote_smol)
                {
                    tuple_busy[idx / 64] |= 1u64 << (idx % 64);
                }
            }
        }

        let start = self.next_ephemeral_port;
        // First pass: prefer a local port not currently bound by any active TCP socket or listener.
        for offset in 0..EPHEMERAL_PORT_COUNT {
            let candidate = EPHEMERAL_PORT_START
                + (((start - EPHEMERAL_PORT_START) as usize + offset) % EPHEMERAL_PORT_COUNT)
                    as u16;
            let idx = (candidate - EPHEMERAL_PORT_START) as usize;
            if (local_busy[idx / 64] & (1u64 << (idx % 64))) == 0 {
                self.next_ephemeral_port = if candidate == EPHEMERAL_PORT_END {
                    EPHEMERAL_PORT_START
                } else {
                    candidate + 1
                };
                return Some(candidate);
            }
        }
        // Second pass: allow 4-tuple sharing across distinct remotes when no listener owns the port.
        for offset in 0..EPHEMERAL_PORT_COUNT {
            let candidate = EPHEMERAL_PORT_START
                + (((start - EPHEMERAL_PORT_START) as usize + offset) % EPHEMERAL_PORT_COUNT)
                    as u16;
            let idx = (candidate - EPHEMERAL_PORT_START) as usize;
            let bit = 1u64 << (idx % 64);
            if (listener_busy[idx / 64] & bit) == 0 && (tuple_busy[idx / 64] & bit) == 0 {
                self.next_ephemeral_port = if candidate == EPHEMERAL_PORT_END {
                    EPHEMERAL_PORT_START
                } else {
                    candidate + 1
                };
                return Some(candidate);
            }
        }
        None
    }

    /// Return `true` if a live non-`Closed`, non-`Listen` TCP socket already occupies the same
    /// 4-tuple `(local_ip, local_port, remote_endpoint)`.
    pub(crate) fn has_conflicting_tcp_4tuple(
        &self,
        local_ip: IpAddr,
        local_port: u16,
        remote_endpoint: core::net::SocketAddr,
    ) -> bool {
        let want_remote: smoltcp::wire::IpEndpoint = remote_endpoint.into();
        for (&slot, entry) in &self.socket_registry {
            if entry.kind != SocketKind::Tcp {
                continue;
            }
            let sock = self.socket_set.get::<smoltcp::socket::tcp::Socket>(slot);
            if matches!(
                sock.state(),
                smoltcp::socket::tcp::State::Closed | smoltcp::socket::tcp::State::Listen
            ) {
                continue;
            }
            if sock.remote_endpoint() != Some(want_remote) {
                continue;
            }
            if let Some(le) = sock.local_endpoint()
                && le.port == local_port
                && (local_ip.is_unspecified() || IpAddr::from(le.addr) == local_ip)
            {
                return true;
            }
        }
        false
    }

    /// Synchronize the netstack's cached timestamp before command handling (`[M-06]`).
    pub fn sync_now(&mut self, now: smoltcp::time::Instant) {
        self.last_now = now;
    }

    /// Report the next time the netstack should be polled.
    pub fn poll_at(&mut self, now: smoltcp::time::Instant) -> Option<smoltcp::time::Instant> {
        self.last_now = now;
        if !self.aborted_tcp_reap.is_empty() && !self.tx_backpressured {
            return Some(now);
        }
        let socket_deadline = self.iface.poll_at(now, &self.socket_set);
        let mut deadline = socket_deadline;
        if self.tx_backpressured && deadline.is_some_and(|d| d <= now) {
            deadline = Some(now + smoltcp::time::Duration::from_millis(1));
        }
        if self.tcp_socket_count > 0 && self.orphan_sweep_armed {
            deadline =
                Some(deadline.map_or(self.next_orphan_sweep, |d| d.min(self.next_orphan_sweep)));
        }
        if let Some(soonest_close) = self.pending_tcp_closes.values().min().copied() {
            let close_dl = soonest_close + PENDING_TCP_CLOSE_TIMEOUT;
            deadline = Some(deadline.map_or(close_dl, |d| d.min(close_dl)));
        }
        if let Some(replay) = &self.targeted_replay
            && replay.pending_queues > 0
            && replay.armed
        {
            deadline = Some(deadline.map_or(replay.next_sweep, |d| d.min(replay.next_sweep)));
        }
        if !self.pending_ack.is_empty() {
            let reclaim_at = now + smoltcp::time::Duration::from_millis(50);
            deadline = Some(deadline.map_or(reclaim_at, |d| d.min(reclaim_at)));
        }
        deadline
    }

    /// Report the amount of time until the netstack should next be polled.
    pub fn poll_delay(&mut self, now: smoltcp::time::Instant) -> Option<core::time::Duration> {
        self.poll_at(now).map(|deadline| {
            if deadline > now {
                (deadline - now).into()
            } else {
                core::time::Duration::ZERO
            }
        })
    }

    /// Limit receive work per async poll without limiting transmit tokens or egress passes.
    pub fn set_ingress_budget(&mut self, budget: Option<usize>) {
        self.ingress_budget = budget.map(|n| n.max(1));
    }
    /// Configured receive-only bound.
    pub fn ingress_budget(&self) -> Option<usize> {
        self.ingress_budget
    }
    /// Whether the async runner should yield after the last I/O poll. Receive-only budgeting
    /// yields on exhaustion, rather than on every short receive or socket command.
    pub fn should_yield(&self) -> bool {
        self.ingress_budget_exhausted
    }

    /// Process all commands available in the command queue.
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn process_cmds(&mut self) {
        self.reclaim_dropped_replies();
        while let Ok(cmd) = self.command_rx.try_recv() {
            self.process_one_cmd(cmd);
        }
    }

    #[inline]
    pub(crate) fn reclaim_dropped_replies(&mut self) {
        if self.pending_ack.is_empty() {
            return;
        }
        self.reclaim_dropped_replies_slow();
    }

    fn reclaim_dropped_replies_slow(&mut self) {
        let count = self.pending_ack.len();
        for _ in 0..count {
            let Some((state, resource)) = self.pending_ack.pop_front() else {
                break;
            };
            if state.is_taken() {
                continue;
            }
            if state.is_cancelled() {
                match resource {
                    ReclaimResource::Tcp(handle) => self.abort_and_reclaim_tcp(handle),
                    ReclaimResource::Listener(handle) => {
                        drop(self.process_tcp_listen(tcp::listen::Command::Close { handle }, None));
                    }
                    ReclaimResource::Socket(handle) => {
                        self.remove_socket(handle);
                    }
                }
                continue;
            }
            self.pending_ack.push_back((state, resource));
        }
    }

    /// Synchronously block for a single command over the channel.
    #[tracing::instrument(level = "trace", skip_all, fields(?timeout))]
    pub fn wait_for_cmd_blocking(
        &mut self,
        timeout: Option<core::time::Duration>,
    ) -> Result<Request, flume::RecvTimeoutError> {
        if let Some(timeout) = timeout {
            self.command_rx.recv_timeout(timeout)
        } else {
            self.command_rx
                .recv()
                .map_err(|flume::RecvError::Disconnected| flume::RecvTimeoutError::Disconnected)
        }
    }

    /// Asynchronously wait for a single command over the channel.
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn wait_for_cmd(&self) -> impl Future<Output = Option<Request>> + use<> {
        let rx = self.command_rx.clone();

        async move { rx.recv_async().await.ok() }
    }

    /// Whether an outbound-producing command completed since the last egress attempt.
    #[inline]
    pub(crate) fn egress_dirty(&self) -> bool {
        self.egress_dirty
    }

    /// Set the IP addresses for this interface.
    ///
    /// Loopback addresses are automatically appended if indicated by [`Config::loopback`].
    ///
    /// The return value reports whether the operation was successful: if not, it was
    /// because there wasn't enough storage configured in smoltcp's feature flags for the
    /// number of submitted interface IPs.
    pub fn direct_set_ips(&mut self, ips: impl IntoIterator<Item = IpAddr>) -> bool {
        const fn full_prefix_len(is_ipv4: bool) -> u8 {
            if is_ipv4 { 32 } else { 128 }
        }

        let mut ok = true;

        self.iface.update_ip_addrs(|stored_ips| {
            stored_ips.clear();

            for ip in ips.into_iter() {
                let cidr = smoltcp::wire::IpCidr::new(ip.into(), full_prefix_len(ip.is_ipv4()));

                if stored_ips.push(cidr).is_err() {
                    ok = false;
                    break;
                }
            }

            if ok && self.config.loopback {
                ok = ok && set_loopback(stored_ips);
            }
        });

        self.waiters_dirty = true;
        ok
    }

    /// Process a single command.
    pub fn process_one_cmd(&mut self, req: Request) {
        self.reclaim_dropped_replies();
        self.execute_cmd(req);
    }

    /// Returns whether the command completed rather than being requeued.
    #[tracing::instrument(name = "process_one_cmd", level = "trace", skip_all, fields(?command, ?handle))]
    fn execute_cmd(
        &mut self,
        Request {
            command,
            handle,
            resp,
        }: Request,
    ) -> bool {
        // Checked here, ahead of every run, so the first run and both replay paths are covered: a
        // caller can give up before the actor ever reaches its command.
        if resp.is_disconnected() && self.settle_abandoned(&command, handle) {
            return true;
        }

        let may_emit_egress = !command.is_receive()
            && !matches!(
                &command,
                Command::TcpListen(tcp::listen::Command::Accept { .. })
                    | Command::Udp(command::udp::Command::Bind { .. })
                    | Command::Raw(command::raw::Command::Open { .. })
            );
        let is_pure_data_io = matches!(
            &command,
            Command::TcpStream(
                tcp::stream::Command::Send { .. }
                    | tcp::stream::Command::Recv { .. }
                    | tcp::stream::Command::RecvCoalesced { .. }
            ) | Command::Udp(
                command::udp::Command::Send { .. } | command::udp::Command::Recv { .. }
            ) | Command::Raw(
                command::raw::Command::Send { .. } | command::raw::Command::Recv { .. }
            )
        );

        let cmd_resp = match command {
            Command::StackControl(cmd) => self.process_stack_control(cmd),
            Command::Udp(udp) => self.process_udp(udp, handle),
            Command::TcpStream(tcp) => self.process_tcp_stream(tcp, handle),
            Command::TcpListen(listen) => self.process_tcp_listen(listen, handle),
            Command::Raw(raw) => self.process_raw(raw, handle),
        };
        tracing::trace!(?cmd_resp, "command processed");

        match cmd_resp {
            Response::WouldBlock { command, handle } => {
                if matches!(
                    &command,
                    Command::TcpStream(tcp::stream::Command::Connect { .. })
                ) {
                    self.egress_dirty = true;
                }
                let req = Request {
                    command,
                    handle,
                    resp,
                };
                match self.enqueue_targeted(req) {
                    Ok(()) => {}
                    Err(req) => self.blocked_commands.push_back(req),
                }
                false
            }
            otherwise => {
                if may_emit_egress {
                    self.egress_dirty = true;
                }
                if !is_pure_data_io {
                    self.waiters_dirty = true;
                }
                if let Response::Error(e) = &otherwise {
                    tracing::debug!(error = %e, "command error");
                }

                let resource = ReclaimResource::from_response(&otherwise);
                match resp.send_tracked(otherwise, resource.is_some()) {
                    Ok(Some(state)) => {
                        if let Some(res) = resource {
                            self.pending_ack.push_back((state, res));
                        }
                    }
                    Ok(None) => {}
                    Err(undelivered) => {
                        tracing::debug!(resp = ?undelivered, "response channel closed");
                        self.reclaim_undelivered(&undelivered);
                    }
                }
                true
            }
        }
    }

    /// Settle a command whose caller has gone away (its future was dropped: a `select!` arm that
    /// lost, a `timeout` that fired) instead of running it, when running it would hand something
    /// to a closed response channel. Returns whether the command was settled.
    ///
    /// - A receive would take data off the socket and lose it. It is dropped; the data stays for
    ///   the next receive.
    /// - An `Accept` would dequeue a connection nobody serves. It is dropped; the connection stays
    ///   queued for the next `Accept`.
    /// - A `Connect` that already opened a socket would complete a connection nobody owns. The
    ///   socket is aborted (the peer gets a RST) and reclaimed. One that never ran opens nothing.
    ///
    /// Every other command still runs: fire-and-forget commands (`Close` on drop, `ShutdownWrite`)
    /// are sent with their response receiver already dropped and must take effect.
    ///
    /// A replayed command reaches this only after the generation guard, so `handle` is still the
    /// socket the command was queued against.
    fn settle_abandoned(&mut self, command: &Command, handle: Option<SocketId>) -> bool {
        match command {
            command if command.is_receive() => {
                tracing::trace!(?handle, "dropping abandoned receive");
                true
            }
            Command::TcpListen(tcp::listen::Command::Accept { handle: listener }) => {
                tracing::trace!(?listener, "dropping abandoned accept");
                true
            }
            Command::TcpListen(tcp::listen::Command::Listen { local_endpoint }) => {
                tracing::trace!(%local_endpoint, "dropping abandoned listen");
                true
            }
            Command::Udp(command::udp::Command::Bind { endpoint }) => {
                tracing::trace!(%endpoint, ?handle, "dropping abandoned udp bind");
                if let Some(handle) = handle {
                    self.remove_socket(handle);
                }
                true
            }
            Command::Raw(command::raw::Command::Open { .. }) => {
                tracing::trace!(?handle, "dropping abandoned raw open");
                if let Some(handle) = handle {
                    self.remove_socket(handle);
                }
                true
            }
            Command::TcpStream(tcp::stream::Command::Connect { .. }) => {
                tracing::trace!(?handle, "aborting abandoned connect");
                if let Some(handle) = handle {
                    self.abort_and_reclaim_tcp(handle);
                }
                true
            }
            _ => false,
        }
    }

    /// The caller went away between the check in [`Netstack::execute_cmd`] and the reply. Any
    /// newly created socket or listener in an undelivered reply has no owner, so it is aborted or
    /// removed immediately rather than leaked (`[H-07]`).
    fn reclaim_undelivered(&mut self, resp: &Response) {
        match resp {
            Response::TcpListen(tcp::listen::Response::Accepted { handle, .. })
            | Response::TcpStream(tcp::stream::Response::Connected { handle, .. }) => {
                self.abort_and_reclaim_tcp(*handle);
            }
            Response::TcpListen(tcp::listen::Response::Listening { handle }) => {
                drop(
                    self.process_tcp_listen(tcp::listen::Command::Close { handle: *handle }, None),
                );
            }
            Response::Udp(command::udp::Response::Bound { handle, .. })
            | Response::Raw(command::raw::Response::Opened { handle }) => {
                self.remove_socket(*handle);
            }
            _ => {}
        }
    }

    /// Configured cap on `pending_tcp_closes` and `aborted_tcp_reap` (`>= 1`).
    #[inline]
    pub(crate) fn max_pending_tcp_closes(&self) -> usize {
        self.config.max_pending_tcp_closes.max(1)
    }

    #[inline]
    fn mid_poll_reap_threshold(&self) -> usize {
        (self.max_pending_tcp_closes() / 8).clamp(1, MAX_MID_POLL_REAP_THRESHOLD)
    }

    /// Queue a forcibly aborted TCP socket to be removed after the next egress pass emits RST.
    pub(crate) fn defer_aborted_tcp_reap(&mut self, handle: SocketId) {
        if self.aborted_tcp_reap.len() >= self.max_pending_tcp_closes() {
            let victim = self.aborted_tcp_reap.remove(0);
            if self.socket_matches::<smoltcp::socket::tcp::Socket>(victim) {
                self.remove_socket(victim);
            }
        }
        self.aborted_tcp_reap.push(handle);
    }

    pub(crate) fn drain_aborted_tcp_reap(&mut self) {
        if self.aborted_tcp_reap.is_empty() {
            return;
        }
        let aborted = core::mem::take(&mut self.aborted_tcp_reap);
        for handle in aborted {
            if self.socket_matches::<smoltcp::socket::tcp::Socket>(handle) {
                self.remove_socket(handle);
            }
        }
    }

    /// Queue a TCP socket handle for bounded graceful close reclamation (`[H-06]`, `[M-06]`).
    pub(crate) fn queue_pending_tcp_close(&mut self, handle: SocketId) {
        if !self.pending_tcp_closes.contains_key(&handle)
            && self.pending_tcp_closes.len() >= self.max_pending_tcp_closes()
        {
            // Prefer evicting the oldest socket from the remote IP occupying the most slots so one
            // peer stalling `FinWait1` cannot evict unrelated peers' draining streams (`[M-06]`).
            let mut per_ip: BTreeMap<smoltcp::wire::IpAddress, usize> = BTreeMap::new();
            let mut entries = Vec::with_capacity(self.pending_tcp_closes.len());
            for (&id, &started) in &self.pending_tcp_closes {
                let ip = if self.socket_matches::<smoltcp::socket::tcp::Socket>(id) {
                    self.socket_set
                        .get::<smoltcp::socket::tcp::Socket>(id.slot)
                        .remote_endpoint()
                        .map(|ep| ep.addr)
                } else {
                    None
                };
                if let Some(ip) = ip {
                    *per_ip.entry(ip).or_insert(0) += 1;
                }
                entries.push((id, started, ip));
            }
            let max_ip = per_ip
                .into_iter()
                .filter(|&(_, cnt)| cnt > 1)
                .max_by_key(|&(_, cnt)| cnt)
                .map(|(ip, _)| ip);
            let victim = max_ip
                .and_then(|target| {
                    entries
                        .iter()
                        .filter(|(_, _, ip)| *ip == Some(target))
                        .min_by_key(|(_, started, _)| *started)
                        .map(|&(id, _, _)| id)
                })
                .or_else(|| {
                    entries
                        .iter()
                        .min_by_key(|(_, started, _)| *started)
                        .map(|&(id, _, _)| id)
                });
            if let Some(oldest) = victim {
                self.pending_tcp_closes.remove(&oldest);
                if self.socket_matches::<smoltcp::socket::tcp::Socket>(oldest)
                    && !self.is_tcp_listener_socket(oldest)
                {
                    self.socket_set
                        .get_mut::<smoltcp::socket::tcp::Socket>(oldest.slot)
                        .abort();
                    self.defer_aborted_tcp_reap(oldest);
                }
            }
        }
        self.pending_tcp_closes
            .entry(handle)
            .or_insert(self.last_now);
    }

    /// Abort a TCP socket, which sends the peer a RST on the next egress, and queue it for
    /// `drain_tcp_closes` to remove.
    fn abort_and_reclaim_tcp(&mut self, handle: SocketId) {
        if self.socket_matches::<smoltcp::socket::tcp::Socket>(handle) {
            self.socket_set
                .get_mut::<smoltcp::socket::tcp::Socket>(handle.slot)
                .abort();
            self.defer_aborted_tcp_reap(handle);
            self.waiters_dirty = true;
        }
    }

    /// Poll the lower device to send and receive packets, and attempt to complete any
    /// blocked socket commands.
    ///
    /// Returns whether there were any updates to socket state.
    #[tracing::instrument(level = "trace", skip_all, fields(%now))]
    pub fn poll_device_io(
        &mut self,
        now: smoltcp::time::Instant,
        dev: &mut impl smoltcp::phy::Device,
    ) -> bool {
        use smoltcp::iface::{PollIngressSingleResult, PollResult};

        // Goal of this function: complete all _synchronously_ available work given what is queued
        // in the underlying device and the netstack state. It may be a long time until this
        // function is called again, so leaving any available work for the next iteration could
        // potentially stall out sockets with I/O in flight until the next poll.
        //
        // It requires a bit of care to determine when it's possible that the netstack made
        // progress and should try to communicate with the lower dev. Specifically, while (as of
        // smoltcp 0.12) packet egress does not itself perform loopback (outgoing packets are always
        // emitted to the underlying device, even if the address belongs to this node or a route
        // points back at us), it's possible that `dev` could synchronously perform loopback after
        // egressing packets, i.e. they would immediately (synchronously) become available for
        // ingress again. This means that after we perform egress and any sockets make progress, we
        // need to try ingress. And after any ingress, TCP state machines may have (synchronously)
        // made progress and want to emit packets -- hence, we need to poll egress again.
        //
        // This is why this function is structured as a loop: we need to keep polling until both
        // ingress and egress report that they are done and no sockets have changed state.
        // Unfortunately poll_egress is O(n) in the number of sockets, but that's an unavoidable
        // cost of correctness given the design of smoltcp.

        self.last_now = now;
        self.reclaim_dropped_replies();
        self.service_replay_deadline(now);
        let mut changed = false;

        self.pump_waiters();

        'outer: loop {
            let mut changed_this_iter = false;

            let span_ingress = tracing::trace_span!("ingress");

            span_ingress.in_scope(|| {
                while !self.injected_ingress.is_empty() {
                    let mut inj_dev = InjectedSingleDevice {
                        injected: &mut self.injected_ingress,
                        inner: dev,
                    };
                    match self
                        .iface
                        .poll_ingress_single(now, &mut inj_dev, &mut self.socket_set)
                    {
                        PollIngressSingleResult::None => break,
                        PollIngressSingleResult::PacketProcessed => {}
                        PollIngressSingleResult::SocketStateChanged => {
                            changed = true;
                            changed_this_iter = true;
                            self.pump_tcp_accept();
                            if self.pending_tcp_closes.len() >= self.mid_poll_reap_threshold() {
                                self.reap_closed_pending_tcp();
                            }
                        }
                    }
                }
                loop {
                    match self
                        .iface
                        .poll_ingress_single(now, dev, &mut self.socket_set)
                    {
                        PollIngressSingleResult::None => {
                            break;
                        }
                        PollIngressSingleResult::PacketProcessed => {}
                        PollIngressSingleResult::SocketStateChanged => {
                            changed = true;
                            changed_this_iter = true;
                            self.pump_tcp_accept();
                            if self.pending_tcp_closes.len() >= self.mid_poll_reap_threshold() {
                                self.reap_closed_pending_tcp();
                            }

                            tracing::trace!("socket state changed");
                        }
                    }
                }
            });

            if changed_this_iter {
                // TODO(npry): need to validate through more thorough inspection of smoltcp
                //  source, but I don't _think_ the below comment is true: since receive()
                //  provides a TxToken, TCP devices should actually not need to be pumped. We
                //  may still want to call pump_blocked_commands to ready receives. Leaving
                //  this in for now as a conservative measure to ensure correctness, even if
                //  it costs a bit of performance.

                // Ingress can cause egress: TCP state machines may have advanced and want to send
                // packets now.
                //
                // Also unblocks any sockets that were waiting for a recv.
                self.pump_waiters();
            }

            let _span = tracing::trace_span!("egress").entered();

            match self.iface.poll_egress(now, dev, &mut self.socket_set) {
                PollResult::SocketStateChanged => {
                    changed = true;
                    tracing::trace!("socket state changed");

                    // Egress may have opened capacity in packet buffers for
                    // e.g. pending TCP or UDP sends, which we may be able to complete + send now.
                    //
                    // Need to fall through to the top of the loop in this case to ensure that
                    // if the underlying device synchronously looped back any packets, they're
                    // ingressed and processed by any waiting sockets.
                    self.pump_waiters();
                }
                PollResult::None => break 'outer,
            }
        }

        // Some smoltcp wake paths need replay even if the poll result reports no state change.
        self.drain_aborted_tcp_reap();
        self.pump_targeted_commands();
        self.reclaim_dropped_replies();
        let reclaimed = self.drain_tcp_closes(now);
        changed || reclaimed
    }

    /// Poll the device for all synchronously-available packets and process them.
    ///
    /// The return value indicates whether packets were consumed and if sockets made
    /// progress:
    ///
    /// - `Poll::Pending`: no packets were processed because we were waiting for them to
    ///   arrive from `dev.
    /// - `Poll::Ready(false)`: we received packets but socket state did not make progress
    /// - `Poll::Ready(true)`: socket state progressed, or a budgeted drain consumed packets
    ///
    /// With no receive budget all available packets are drained. A bounded call may return
    /// ready at the budget limit, requiring another driver turn.
    ///
    /// Unlike the synchronous [`poll_device_io`](Self::poll_device_io), this does **not** call
    /// `drain_tcp_closes`: the async driver loop (the netstack `Future`'s `poll`) owns that, calling
    /// it once per poll after ingress/egress, even without I/O progress. A future
    /// caller that drives this method outside that loop **must** call `drain_tcp_closes` itself, or
    /// Closed sockets may otherwise linger beyond the reclamation deadline.
    #[tracing::instrument(skip_all, fields(%now), ret, level = "trace")]
    pub fn poll_device_ingress_async(
        &mut self,
        cx: &mut core::task::Context<'_>,
        now: smoltcp::time::Instant,
        mut dev: Pin<&mut (impl AsyncWakeDevice + smoltcp::phy::Device + Unpin)>,
    ) -> Poll<bool> {
        self.last_now = now;
        let mut changed = false;
        let mut polled_successfully = false;
        let mut processed = false;
        let budget = self.ingress_budget;
        let budgeted = budget.is_some();
        self.ingress_budget_exhausted = false;

        let mut remaining = budget.unwrap_or(usize::MAX);
        let mut exhausted = false;
        loop {
            if remaining == 0 {
                exhausted = true;
                self.ingress_budget_exhausted = true;
                self.metrics.record(Metric::IngressBudgetHits, 1);
                break;
            }
            remaining -= 1;
            if !self.injected_ingress.is_empty() {
                match dev.as_mut().poll_tx(cx) {
                    Poll::Ready(()) => {
                        polled_successfully = true;
                    }
                    Poll::Pending => {
                        if polled_successfully {
                            break;
                        }
                        return Poll::Pending;
                    }
                }
                let mut inj_dev = InjectedSingleDevice {
                    injected: &mut self.injected_ingress,
                    inner: dev.as_mut().get_mut(),
                };
                match self
                    .iface
                    .poll_ingress_single(now, &mut inj_dev, &mut self.socket_set)
                {
                    PollIngressSingleResult::None => break,
                    PollIngressSingleResult::PacketProcessed => {
                        processed = true;
                    }
                    PollIngressSingleResult::SocketStateChanged => {
                        processed = true;
                        changed = true;
                        if !self.tcp_listeners.is_empty() {
                            self.pump_tcp_accept();
                        }
                        if self.pending_tcp_closes.len() >= self.mid_poll_reap_threshold() {
                            self.reap_closed_pending_tcp();
                        }
                        tracing::trace!("socket state changed from injected ingress");
                    }
                }
                continue;
            }
            match dev.as_mut().poll_rx(cx) {
                Poll::Ready(()) => {
                    polled_successfully = true;
                }
                Poll::Pending => {
                    // If we get a pending now but we have already polled successfully, finish
                    // running `pump_waiters()` below before reporting progress.
                    if polled_successfully {
                        break;
                    }
                    return Poll::Pending;
                }
            }

            let _span = tracing::trace_span!("poll_ingress_single").entered();
            match self
                .iface
                .poll_ingress_single(now, dev.as_mut().get_mut(), &mut self.socket_set)
            {
                PollIngressSingleResult::None => {
                    break;
                }
                PollIngressSingleResult::PacketProcessed => {
                    processed = true;
                }
                PollIngressSingleResult::SocketStateChanged => {
                    processed = true;
                    changed = true;
                    if !self.tcp_listeners.is_empty() {
                        self.pump_tcp_accept();
                    }
                    if self.pending_tcp_closes.len() >= self.mid_poll_reap_threshold() {
                        self.reap_closed_pending_tcp();
                    }
                    tracing::trace!("socket state changed");
                }
            }
        }

        if changed {
            // TODO(npry): need to validate through more thorough inspection of smoltcp
            //  source, but I don't _think_ the below comment is true: since receive()
            //  provides a TxToken, TCP devices should actually not need to be pumped. We may
            //  still want to call pump_blocked_commands to ready receives. Leaving this in
            //  for now as a conservative measure to ensure correctness, even if it costs a
            //  bit of performance.

            // Ingress can cause egress: TCP state machines may have advanced and want to send
            // packets now.
            //
            // Also unblocks any sockets that were waiting for a recv.
            self.pump_waiters();
        }

        Poll::Ready(changed || exhausted || (budgeted && processed))
    }

    /// Send all packets the netstack wants to transmit on the network.
    ///
    /// Returns:
    ///
    /// - `Poll::Pending` if _no_ packets could be sent because `dev` wasn't ready (if
    ///   [`AsyncWakeDevice::poll_tx`] returns `Poll::Pending`)
    /// - `Poll::Ready(false)` if `dev` was ready but no packets needed to be sent
    /// - `Poll::Ready(true)` if `dev` was ready and packets were sent
    #[tracing::instrument(skip_all, fields(%now), ret, level = "trace")]
    pub fn poll_device_egress_async(
        &mut self,
        cx: &mut core::task::Context<'_>,
        now: smoltcp::time::Instant,
        mut dev: Pin<&mut (impl AsyncWakeDevice + smoltcp::phy::Device + Unpin)>,
    ) -> Poll<bool> {
        self.egress_dirty = false;
        match dev.as_mut().poll_tx(cx) {
            Poll::Ready(()) => {
                self.tx_backpressured = false;
            }
            Poll::Pending => {
                self.tx_backpressured = true;
                return Poll::Pending;
            }
        }
        self.last_now = now;
        self.metrics.record(Metric::EgressPasses, 1);

        let result = self
            .iface
            .poll_egress(now, dev.as_mut().get_mut(), &mut self.socket_set);
        self.drain_aborted_tcp_reap();
        match result {
            PollResult::SocketStateChanged => {
                tracing::trace!("socket state changed");

                // Egress may have opened capacity in packet buffers for
                // e.g. pending TCP or UDP sends, which we may be able to complete + send now.
                self.pump_waiters();

                Poll::Ready(true)
            }
            PollResult::None => Poll::Ready(false),
        }
    }

    /// Attempt to make progress on internal state that is blocking on I/O.
    ///
    /// Calls [`Netstack::pump_blocked_commands`] and [`Netstack::pump_tcp_accept`].
    #[tracing::instrument(skip_all, level = "trace")]
    fn pump_waiters(&mut self) {
        // Pump accept first, then commands: blocked commands will have tried to run once, so they
        // will have created any listeners already (i.e. they can't affect the TCP accept loop).
        // Accepts however can unblock waiting commands.
        if !self.tcp_listeners.is_empty() {
            self.pump_tcp_accept();
        }
        if !self.blocked_commands.is_empty() {
            self.pump_blocked_commands();
        }
        self.pump_targeted_commands();
        self.waiters_dirty = false;
    }

    #[inline]
    fn has_disconnected_waiter(&self) -> bool {
        self.blocked_commands
            .iter()
            .any(|req| req.resp.is_disconnected())
    }

    /// Reprocess all blocked socket commands.
    ///
    /// This is `O(n)` in the number of socket commands in the queue: it attempts to run
    /// all of them. Any that return [`Command::WouldBlock`] are requeued as normal.
    #[tracing::instrument(skip_all, level = "trace")]
    fn pump_blocked_commands(&mut self) {
        // NB: we pop_front here and push_back in process_one_cmd: since we're taking len()
        // elements, we see everything that is currently in the deque exactly once, no matter
        // how many of them end up still blocked and pushed onto the back.
        for _ in 0..self.blocked_commands.len() {
            let Some(req) = self.blocked_commands.pop_front() else {
                break;
            };

            // Generation guard (the ABA fix): if this command's handle was freed and its slot
            // recycled to a *different* socket since it was queued, the slot's current generation
            // differs from (or is absent versus) `id.generation`.
            if let Some(id) = req.handle
                && self.handle_gen(id.slot) != Some(id.generation)
            {
                tracing::debug!(
                    handle = ?id,
                    current_gen = ?self.handle_gen(id.slot),
                    "blocked command's socket was closed/recycled before replay; dropping command"
                );

                if let Err(resp) = req
                    .resp
                    .send(crate::netcore::command::Error::missing_socket().into())
                {
                    tracing::debug!(?resp, "response channel closed");
                }

                continue;
            }

            // A command whose caller has gone away is settled without counting as a replay
            // attempt (see `settle_abandoned`). The caller's retry has usually queued a fresh
            // command behind this one; running the abandoned one would starve it of one item per
            // cancellation.
            if req.resp.is_disconnected() && self.settle_abandoned(&req.command, req.handle) {
                continue;
            }

            self.metrics.record(Metric::ReplayAttempts, 1);
            let before = self.blocked_commands.len();
            self.process_one_cmd(req);
            if self.blocked_commands.len() == before {
                self.metrics.record(Metric::ReplayCompletions, 1);
            }
        }
    }

    /// Attempt to send and receive packets on `dev`.
    ///
    /// The future becomes ready when `dev` sends or receives packets on the network. With no receive budget all synchronously-available network I/O is performed.
    ///
    /// Assumes that alarms are handled separately and that `now` does not advance
    /// over the course of the polled future.
    pub fn wait_io_async<'stack, 'dev, D>(
        &'stack mut self,
        now: smoltcp::time::Instant,
        dev: &'dev mut D,
    ) -> IoPoller<'stack, 'dev, D>
    where
        D: AsyncWakeDevice + smoltcp::phy::Device + Unpin,
    {
        IoPoller {
            stack: self,
            now,
            egress_done: false,
            dev: Pin::new(dev),
        }
    }
}

/// A future that becomes ready when the contained `smoltcp::phy::Device` sends or receives
/// packets on the network.
///
/// Without a receive budget the future completes all synchronously-available network I/O, polling
/// until `dev.poll_rx` and `dev.poll_tx` return `Poll::Pending`, and/or until the netstack
/// reports that there are no more packets to be sent.
/// A receive-only budget limits one ingress drain per poll while egress continues until idle.
///
/// # Cancel safety
///
/// This future is completely cancel-safe.
pub struct IoPoller<'stack, 'dev, D> {
    stack: &'stack mut Netstack,
    /// Whether egress has returned `Poll::Ready(false)`, indicating that it is not waiting
    /// for transmit capacity in `dev` but just has no more work to do with
    /// currently-available data.
    ///
    /// This state should not change with repeated calls to `poll` because socket commands
    /// are the only reason `smoltcp` calls `dev.transmit()`, and we don't expect any new
    /// commands to be processed while this future is being `poll`ed.
    ///
    /// We don't store a similar flag for ingress because ingress readiness is controlled
    /// by the network: if new packets arrive between calls to `poll`, `poll_ingress` may
    /// return `Poll::Ready(true)` where it had previously returned `Poll::Ready(false)`.
    ///
    /// By contrast, while send capacity may become available in the future
    /// (`Poll::Pending` -> `Poll::Ready(_)`), having _things to send_ (`Poll::Ready(true)`)
    /// will not arise from a `Poll::Ready(false)` state without commands being processed.
    egress_done: bool,

    /// The current instant to use while polling this future.
    ///
    /// Alarms (e.g. for TCP retransmit) must be set externally.
    now: smoltcp::time::Instant,

    dev: Pin<&'dev mut D>,
}

impl<D> Future for IoPoller<'_, '_, D>
where
    D: AsyncWakeDevice + smoltcp::phy::Device + Unpin,
{
    type Output = ();

    #[tracing::instrument(skip_all, fields(%self.now), ret, level = "trace")]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // Logic here: future resolves when _either_ egress or ingress has made progress.
        // If neither makes forward progress (either because pending or nothing to do), return
        // pending.

        let Self {
            now,
            stack,
            dev,
            egress_done,
            ..
        } = self.get_mut();

        stack.last_now = *now;
        stack.reclaim_dropped_replies();
        stack.service_replay_deadline(*now);
        stack.ingress_budget_exhausted = false;
        stack.metrics.record(Metric::IoPolls, 1);
        if stack.waiters_dirty || stack.has_disconnected_waiter() {
            stack.pump_waiters();
        }

        let now = *now;

        let mut ingress_pending = false;
        let mut egress_pending = false;
        let mut progress_made = false;

        let ingress_only = stack.ingress_budget.is_some();
        let mut ingress_polled = false;
        while !(ingress_pending && (*egress_done || egress_pending)) {
            tracing::trace_span!("poll_loop", ingress_pending, egress_done, egress_pending);

            if !ingress_pending {
                ingress_polled = true;
                match stack.poll_device_ingress_async(cx, now, dev.as_mut()) {
                    // `dev` doesn't have any packets to receive
                    Poll::Pending => ingress_pending = true,
                    // `dev` received packets but no sockets made progress. This means that
                    // `dev` is completely drained, so polling ingress again should return
                    // `Poll::Pending`.
                    Poll::Ready(false) => {
                        ingress_pending = true;
                        egress_pending = false;
                    }
                    // We received packets and socket state was updated as a result. Reset
                    // egress_pending as well to cover the possibility that successful receives
                    // made transmit capacity available (loopback case).
                    Poll::Ready(true) => {
                        ingress_pending = false;
                        egress_pending = false;
                        progress_made = true;
                    }
                }
            }

            // Only one bounded receive drain per poll, including on a loopback device. Keep
            // iterating egress so a single flow can publish several segments before returning.
            if ingress_only && ingress_polled {
                ingress_pending = true;
            }

            if !(*egress_done || egress_pending) {
                match stack.poll_device_egress_async(cx, now, dev.as_mut()) {
                    // `dev` isn't ready to accept transmits, don't bother trying egress again this
                    // poll.
                    Poll::Pending => egress_pending = true,
                    // Not blocked, we just have no packets to send. Don't bother polling egress
                    // again, we should not be able to make progress.
                    Poll::Ready(false) => {
                        *egress_done = true;
                        egress_pending = false;
                    }
                    // We successfully sent packet(s). Reset ingress_pending as well to cover
                    // possibility of synchronous loopback.
                    Poll::Ready(true) => {
                        egress_pending = false;
                        ingress_pending = ingress_only && ingress_polled;
                        progress_made = true;
                    }
                }
            }
        }

        stack.pump_targeted_commands();
        progress_made |= stack.drain_tcp_closes(now);
        if progress_made {
            stack.metrics.record(Metric::IoReady, 1);
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

fn set_loopback<const N: usize>(ips: &mut heapless::Vec<smoltcp::wire::IpCidr, N>) -> bool {
    if ips.capacity() < 2 {
        return false;
    }

    if ips
        .push(smoltcp::wire::IpCidr::new(IpAddress::v4(127, 0, 0, 1), 8))
        .is_err()
    {
        return false;
    }

    if ips
        .push(smoltcp::wire::IpCidr::new(
            IpAddress::v6(0, 0, 0, 0, 0, 0, 0, 1),
            128,
        ))
        .is_err()
    {
        return false;
    }

    true
}

#[cfg(test)]
mod handle_aba_tests {
    use crate::netcore::{ReplyReceiver, reply_pair};
    use bytes::Bytes;
    use smoltcp::time::Instant;

    use crate::netcore::{
        Command, Config, Error, InternalErrorKind, Netstack, Request, Response, SocketId,
        command::{Response as CmdResponse, udp},
    };

    fn global_stack(config: Config, now: Instant) -> Netstack {
        let mut stack = Netstack::new(config, now);
        stack.targeted_replay = None;
        stack
    }

    /// Build a `Request` plus the receiver that captures its single response, so a test driving
    /// `process_one_cmd` directly can both queue a command and later inspect what it was answered
    /// with (the production `request*` helpers own the receiver, so they aren't usable here).
    fn req(handle: Option<SocketId>, command: impl Into<Command>) -> (Request, ReplyReceiver) {
        let (resp, rx) = reply_pair();
        (
            Request {
                handle,
                command: command.into(),
                resp,
            },
            rx,
        )
    }

    /// Drive a command synchronously and return its response, asserting it produced one (i.e. did
    /// not block / get requeued).
    fn run(
        stack: &mut Netstack,
        handle: Option<SocketId>,
        command: impl Into<Command>,
    ) -> Response {
        let (request, rx) = req(handle, command);
        stack.process_one_cmd(request);
        rx.try_recv()
            .expect("command produced an immediate response")
    }

    fn bind_udp(stack: &mut Netstack, port: u16) -> SocketId {
        let ep = core::net::SocketAddr::from(([127, 0, 0, 1], port));
        match run(stack, None, udp::Command::Bind { endpoint: ep }) {
            Response::Udp(udp::Response::Bound { handle, .. }) => handle,
            other => panic!("expected Bound, got {other:?}"),
        }
    }

    /// Headline ABA regression (the forwarder splice bug): a `Recv` blocked on socket handle `H`
    /// must NOT be replayed against a *different* socket that later recycles slot `H`. With smoltcp
    /// 0.13's bare-index `SocketHandle`, closing `H` then binding a new socket reuses the exact same
    /// handle value; without the generation guard `pump_blocked_commands` would deliver the stale
    /// `Recv` to the new owner (consuming its RX). The guard must instead drop the stale command
    /// with `missing_socket` and leave the new socket untouched.
    #[test]
    fn recycled_handle_drops_stale_blocked_command_and_preserves_new_socket() {
        let mut stack = global_stack(Config::default(), Instant::ZERO);

        // Flow A: bind a UDP socket, capture its handle + generation.
        let handle_a = bind_udp(&mut stack, 1000);
        let gen_a = stack
            .handle_gen(handle_a.slot)
            .expect("flow A has a generation");

        // A `Recv` on the empty socket blocks and is queued (the pre-recycle behavior).
        let (recv_req, recv_rx) = req(Some(handle_a), udp::Command::Recv { max_len: None });
        stack.process_one_cmd(recv_req);
        assert!(
            recv_rx.try_recv().is_err(),
            "Recv should have blocked, not answered"
        );
        assert_eq!(stack.blocked_commands.len(), 1, "the Recv must be queued");

        // Consumer drops the socket: Close removes the slot, freeing handle `H`.
        assert!(matches!(
            run(&mut stack, Some(handle_a), udp::Command::Close),
            Response::Ok
        ));
        assert!(
            stack.handle_gen(handle_a.slot).is_none(),
            "closed handle has no live generation"
        );

        // Flow B: a fresh bind recycles the freed slot — the SAME slot value, a DIFFERENT socket.
        let handle_b = bind_udp(&mut stack, 2000);
        assert_eq!(
            handle_b.slot, handle_a.slot,
            "smoltcp must recycle the freed slot index (the ABA setup)"
        );
        let gen_b = stack
            .handle_gen(handle_b.slot)
            .expect("flow B has a generation");
        assert_ne!(
            gen_b, gen_a,
            "the recycled handle must carry a fresh generation"
        );

        // Replay the blocked commands. The queued Recv carries flow A's generation; the live socket
        // at that handle is now flow B (different generation) -> the command must be dropped.
        stack.pump_blocked_commands();

        // The stale Recv was answered with a clean missing-socket error, NOT delivered to flow B.
        match recv_rx.try_recv() {
            Ok(Response::Error(Error::Internal(InternalErrorKind::BadSocketHandle))) => {}
            other => panic!("stale Recv must be dropped with missing_socket, got {other:?}"),
        }
        assert!(
            stack.blocked_commands.is_empty(),
            "the dropped command must not be requeued"
        );

        // Flow B's socket is untouched: a fresh Recv on it still blocks (its RX was never consumed
        // by the stale command), proving no cross-flow delivery happened.
        let (recv_b_req, recv_b_rx) = req(Some(handle_b), udp::Command::Recv { max_len: None });
        stack.process_one_cmd(recv_b_req);
        assert!(
            recv_b_rx.try_recv().is_err(),
            "flow B's Recv should block on its own empty RX, proving the stale command never touched it"
        );
    }

    /// Focused replay-drop logic: a queued command whose handle's generation changed (slot recycled)
    /// is dropped with `missing_socket`; the matching-generation case is covered by
    /// [`benign_requeue_replays_when_gen_matches`]. This pins the guard independent of the full
    /// recycle dance above.
    #[test]
    fn gen_mismatch_on_replay_drops_command() {
        let mut stack = global_stack(Config::default(), Instant::ZERO);

        let handle = bind_udp(&mut stack, 1000);

        // Queue a Recv (blocks on the empty socket).
        let (recv_req, recv_rx) = req(Some(handle), udp::Command::Recv { max_len: None });
        stack.process_one_cmd(recv_req);
        assert_eq!(stack.blocked_commands.len(), 1);

        // Forcibly bump the live socket's generation in place, simulating "this slot now holds a
        // different socket" without going through close/rebind. The queued gen (captured at requeue)
        // no longer matches the map.
        let new_gen = stack.handle_gen(handle.slot).unwrap().wrapping_add(1);
        stack
            .socket_registry
            .get_mut(&handle.slot)
            .unwrap()
            .generation = new_gen;

        stack.pump_blocked_commands();

        match recv_rx.try_recv() {
            Ok(Response::Error(Error::Internal(InternalErrorKind::BadSocketHandle))) => {}
            other => {
                panic!("gen-mismatched command must be dropped with missing_socket, got {other:?}")
            }
        }
        assert!(stack.blocked_commands.is_empty());
    }

    /// No regression: a normal `WouldBlock` -> ready command still completes across a benign requeue.
    /// The Recv blocks (queued), a datagram arrives for the socket, and on the next pump the SAME
    /// socket (matching generation) is re-run and answers with the data — the generation guard must
    /// not interfere with the common case.
    #[test]
    fn benign_requeue_replays_when_gen_matches() {
        use smoltcp::phy::Medium;

        use crate::netcore::{HasChannel, Pipe, PipeDev};

        let mut stack = global_stack(
            Config {
                loopback: true,
                ..Default::default()
            },
            Instant::ZERO,
        );
        let channel = stack.command_channel();

        let ep = core::net::SocketAddr::from(([127, 0, 0, 1], 1000));

        // Bind directly (no device IO needed).
        let handle = bind_udp(&mut stack, 1000);
        let gen_before = stack.handle_gen(handle.slot).unwrap();

        // Queue a Recv: blocks on the empty socket.
        let (recv_req, recv_rx) = req(Some(handle), udp::Command::Recv { max_len: None });
        stack.process_one_cmd(recv_req);
        assert_eq!(stack.blocked_commands.len(), 1, "Recv must be queued");

        // Send a datagram to ourselves so the socket has something to receive. Use the command
        // channel + a driver thread mirroring the existing `udp_by_steps` harness.
        let jh = std::thread::spawn(move || -> Result<(), crate::netcore::ChannelClosedError> {
            channel.request_blocking(
                Some(handle),
                udp::Command::Send {
                    endpoint: ep,
                    local: None,
                    buf: Bytes::copy_from_slice(b"hello"),
                },
            )?;
            Ok(())
        });

        // Process the Send command, then drive the loopback so the datagram comes back in.
        let send_cmd = stack.wait_for_cmd_blocking(None).unwrap();
        stack.process_one_cmd(send_cmd);

        let (net, phy) = Pipe::unbounded();
        let mut net = PipeDev {
            pipe: net,
            medium: Medium::Ip,
            mtu: 1536,
        };

        stack.poll_device_io(Instant::ZERO, &mut net); // send egresses
        let pkt = phy.rx.try_recv().expect("the sent datagram");
        phy.tx.try_send(pkt).expect("loop the datagram back");
        // Ingress the looped datagram. `poll_device_io` calls `pump_waiters` ->
        // `pump_blocked_commands`, which re-runs the queued Recv against the SAME socket (gen
        // unchanged) and answers it.
        stack.poll_device_io(Instant::ZERO, &mut net);

        jh.join().unwrap().unwrap();

        // The generation is unchanged across the benign requeue.
        assert_eq!(
            stack.handle_gen(handle.slot),
            Some(gen_before),
            "a benign requeue must not change the socket's generation"
        );

        // The Recv completed with the data — not dropped, not still blocked.
        match recv_rx.try_recv() {
            Ok(CmdResponse::Udp(udp::Response::RecvFrom { buf, .. })) => {
                assert_eq!(
                    &buf[..],
                    b"hello",
                    "the benign requeue must deliver the datagram"
                );
            }
            other => panic!("benign requeue must complete the Recv, got {other:?}"),
        }
        assert!(
            stack.blocked_commands.is_empty(),
            "the completed command must not remain queued"
        );
    }

    /// A blocked receive whose caller went away (its future dropped by a `select!` or `timeout`)
    /// must not consume the next datagram: the caller's retry, queued behind it, gets the data.
    #[test]
    fn abandoned_blocked_recv_does_not_eat_the_next_datagram() {
        use smoltcp::phy::Medium;

        use crate::netcore::{HasChannel, Pipe, PipeDev};

        let mut stack = global_stack(
            Config {
                loopback: true,
                ..Default::default()
            },
            Instant::ZERO,
        );
        let channel = stack.command_channel();
        let ep = core::net::SocketAddr::from(([127, 0, 0, 1], 1000));
        let handle = bind_udp(&mut stack, 1000);

        // First receive blocks, then its caller gives up; the retry blocks behind it.
        let (abandoned, abandoned_rx) = req(Some(handle), udp::Command::Recv { max_len: None });
        stack.process_one_cmd(abandoned);
        drop(abandoned_rx);
        let (retry, retry_rx) = req(Some(handle), udp::Command::Recv { max_len: None });
        stack.process_one_cmd(retry);
        assert_eq!(stack.blocked_commands.len(), 2);

        let jh = std::thread::spawn(move || {
            channel.request_blocking(
                Some(handle),
                udp::Command::Send {
                    endpoint: ep,
                    local: None,
                    buf: Bytes::copy_from_slice(b"hello"),
                },
            )
        });
        let send_cmd = stack.wait_for_cmd_blocking(None).unwrap();
        stack.process_one_cmd(send_cmd);
        let (net, phy) = Pipe::unbounded();
        let mut net = PipeDev {
            pipe: net,
            medium: Medium::Ip,
            mtu: 1536,
        };
        stack.poll_device_io(Instant::ZERO, &mut net);
        let pkt = phy.rx.try_recv().expect("the sent datagram");
        phy.tx.try_send(pkt).expect("loop the datagram back");
        stack.poll_device_io(Instant::ZERO, &mut net);
        jh.join().unwrap().unwrap();

        match retry_rx.try_recv() {
            Ok(CmdResponse::Udp(udp::Response::RecvFrom { buf, .. })) => {
                assert_eq!(&buf[..], b"hello")
            }
            other => panic!("the live retry must get the datagram, got {other:?}"),
        }
        assert!(stack.blocked_commands.is_empty());
    }

    /// A receive whose caller went away before the actor first ran it must not take data that is
    /// already waiting on the socket: the next receive gets it. (The replay path had this check;
    /// the first run did not.)
    #[test]
    fn abandoned_recv_on_its_first_run_leaves_the_waiting_datagram() {
        use smoltcp::phy::Medium;

        use crate::netcore::{HasChannel, Pipe, PipeDev};

        let mut stack = global_stack(
            Config {
                loopback: true,
                ..Default::default()
            },
            Instant::ZERO,
        );
        let channel = stack.command_channel();
        let ep = core::net::SocketAddr::from(([127, 0, 0, 1], 1000));
        let handle = bind_udp(&mut stack, 1000);

        // Loop one datagram back into the socket while no receive is waiting.
        let jh = std::thread::spawn(move || {
            channel.request_blocking(
                Some(handle),
                udp::Command::Send {
                    endpoint: ep,
                    local: None,
                    buf: Bytes::copy_from_slice(b"hello"),
                },
            )
        });
        let send_cmd = stack.wait_for_cmd_blocking(None).unwrap();
        stack.process_one_cmd(send_cmd);
        jh.join().unwrap().unwrap();
        let (net, phy) = Pipe::unbounded();
        let mut net = PipeDev {
            pipe: net,
            medium: Medium::Ip,
            mtu: 1536,
        };
        stack.poll_device_io(Instant::ZERO, &mut net);
        let pkt = phy.rx.try_recv().expect("the sent datagram");
        phy.tx.try_send(pkt).expect("loop the datagram back");
        stack.poll_device_io(Instant::ZERO, &mut net);

        // The caller gives up after sending its receive, before the actor processes it.
        let (abandoned, abandoned_rx) = req(Some(handle), udp::Command::Recv { max_len: None });
        drop(abandoned_rx);
        stack.process_one_cmd(abandoned);
        assert!(stack.blocked_commands.is_empty());

        match run(
            &mut stack,
            Some(handle),
            udp::Command::Recv { max_len: None },
        ) {
            CmdResponse::Udp(udp::Response::RecvFrom { buf, .. }) => assert_eq!(&buf[..], b"hello"),
            other => panic!("the datagram must still be waiting, got {other:?}"),
        }
    }

    #[test]
    fn replay_metrics_count_attempts_and_terminal_responses() {
        let mut stack = global_stack(Config::default(), Instant::ZERO);
        let handle = bind_udp(&mut stack, 1000);
        let (recv_req, recv_rx) = req(Some(handle), udp::Command::Recv { max_len: None });
        stack.process_one_cmd(recv_req);
        stack.pump_blocked_commands();
        stack.pump_blocked_commands();
        assert_eq!(stack.metrics.counts().replay_attempts, 2);
        assert_eq!(stack.metrics.counts().replay_completions, 0);
        drop(recv_rx);
        stack.pump_blocked_commands();
        // Abandoned receives are skipped before execution and do not count as attempts.
        assert_eq!(stack.metrics.counts().replay_attempts, 2);

        let (connect, reply) = req(
            None,
            crate::netcore::tcp::stream::Command::Connect {
                local_endpoint: core::net::SocketAddr::from(([127, 0, 0, 1], 50000)),
                remote_endpoint: core::net::SocketAddr::from(([127, 0, 0, 1], 80)),
            },
        );
        stack.process_one_cmd(connect);
        let handle = stack.blocked_commands.front().unwrap().handle.unwrap();
        stack
            .socket_set
            .get_mut::<smoltcp::socket::tcp::Socket>(handle.slot)
            .abort();
        stack.pump_blocked_commands();
        assert!(matches!(
            reply.try_recv(),
            Ok(Response::Error(Error::ConnectionReset))
        ));
        assert_eq!(stack.metrics.counts().replay_attempts, 3);
        assert_eq!(stack.metrics.counts().replay_completions, 1);
    }

    /// tsr-ufm: repeated close requests must deduplicate before draining and reclaim once.
    #[test]
    fn duplicate_pending_close_handle_does_not_panic_and_is_reclaimed() {
        let mut stack = Netstack::new(Config::default(), Instant::ZERO);

        // A fresh TCP socket starts in `Closed` with empty rx — exactly the drain-reclaim case.
        // Built directly (not via the private `new_tcp_socket`) with tiny buffers; the reaping
        // policy under test only inspects state + rx-emptiness, not buffer sizing.
        let sock = smoltcp::socket::tcp::Socket::new(
            smoltcp::socket::tcp::SocketBuffer::new(alloc::vec![0u8; 64]),
            smoltcp::socket::tcp::SocketBuffer::new(alloc::vec![0u8; 64]),
        );
        assert_eq!(sock.state(), smoltcp::socket::tcp::State::Closed);
        let handle = stack.add_socket(sock);
        assert!(stack.handle_gen(handle.slot).is_some());

        // Insert the SAME handle twice, as overlapping close paths can do.
        stack.queue_pending_tcp_close(handle);
        stack.queue_pending_tcp_close(handle);

        assert_eq!(stack.pending_tcp_closes.len(), 1);

        // Drain the single pending close.
        stack.drain_tcp_closes(stack.next_orphan_sweep);

        assert!(
            !stack.socket_set.iter().any(|(h, _)| h == handle.slot),
            "the Closed socket must be reclaimed"
        );
        assert!(
            stack.handle_gen(handle.slot).is_none(),
            "remove_socket must clear the generation"
        );
        assert!(
            stack.pending_tcp_closes.is_empty(),
            "the deduplicated close must drain"
        );
    }

    /// Sibling of tsr-ufm for #297: a handle sitting in `pending_tcp_closes` can have its slot
    /// freed AND recycled by a socket of another type before the drain runs. An existence-only
    /// check then passes and the typed `get::<tcp::Socket>` panics, killing the netstack actor.
    #[test]
    fn pending_close_handle_recycled_by_other_type_does_not_panic() {
        use core::net::SocketAddr;

        let mut stack = Netstack::new(Config::default(), Instant::ZERO);
        let sock = smoltcp::socket::tcp::Socket::new(
            smoltcp::socket::tcp::SocketBuffer::new(alloc::vec![0u8; 64]),
            smoltcp::socket::tcp::SocketBuffer::new(alloc::vec![0u8; 64]),
        );
        let handle = stack.add_socket(sock);
        stack.queue_pending_tcp_close(handle);

        // The socket is reclaimed elsewhere (orphan reap, an explicit Close, ...) and a UDP bind
        // recycles the slot, handing back an EQUAL slot.
        stack.remove_socket(handle);
        let udp_handle = match stack.process_udp(
            crate::netcore::command::udp::Command::Bind {
                endpoint: SocketAddr::from(([127, 0, 0, 1], 9203)),
            },
            None,
        ) {
            Response::Udp(crate::netcore::command::udp::Response::Bound { handle, .. }) => handle,
            other => panic!("expected Bound, got {other:?}"),
        };
        assert_eq!(
            udp_handle.slot, handle.slot,
            "the freed TCP slot must be reused"
        );
        // Re-inject the stale TCP close to verify `reap_closed_pending_tcp` also ignores it.
        stack.queue_pending_tcp_close(handle);

        stack.drain_tcp_closes(stack.next_orphan_sweep);

        assert!(
            stack
                .socket_set
                .get::<smoltcp::socket::udp::Socket>(udp_handle.slot)
                .is_open(),
            "the drain must not touch the replacement UDP socket"
        );
        assert!(
            stack.pending_tcp_closes.is_empty(),
            "the stale entry must drain"
        );
    }
}

#[cfg(test)]
mod teardown_delivery_tests {
    use smoltcp::time::Instant;

    use crate::netcore::{Config, HasChannel, Netstack, command::tcp};

    /// Fire-and-forget teardown commands (`Close` on drop, `ShutdownWrite`) can't wait for channel
    /// space, so the default channel must never be full: with the old bound of 32, the 33rd
    /// concurrent FIN was silently dropped and its peer waited for the idle timeout.
    #[test]
    fn default_channel_never_drops_fire_and_forget_commands() {
        let stack = Netstack::new(Config::default(), Instant::ZERO);
        let channel = stack.command_channel();
        for _ in 0..1000 {
            crate::netcore::request_nonblocking(
                &channel,
                None,
                tcp::stream::Command::ShutdownWrite,
            )
            .expect("netstack alive");
        }
        assert_eq!(stack.command_rx.len(), 1000);
    }

    #[test]
    fn h11_dropped_unpolled_reply_reclaims_bound_socket() {
        let mut stack = Netstack::new(Config::default(), Instant::ZERO);
        let (resp, rx) = crate::netcore::reply_pair();
        stack.process_one_cmd(crate::netcore::Request {
            handle: None,
            command: crate::netcore::udp::Command::Bind {
                endpoint: "0.0.0.0:0".parse().unwrap(),
            }
            .into(),
            resp,
        });
        assert_eq!(stack.socket_registry.len(), 1);
        assert_eq!(stack.pending_ack.len(), 1);
        // Drop the unread receiver after `send()` already queued `Bound { handle }`.
        drop(rx);
        stack.process_cmds();
        assert!(stack.pending_ack.is_empty());
        assert!(stack.socket_registry.is_empty());
    }

    #[test]
    fn h06_pending_tcp_close_timeout_and_listener_close_reclaim_sockets() {
        use smoltcp::socket::tcp::{Socket as TcpSocket, SocketBuffer as TcpSocketBuffer};

        let mut stack = Netstack::new(Config::default(), Instant::ZERO);
        // Queue a TCP socket for close and verify `PENDING_TCP_CLOSE_TIMEOUT` (10s) aborts & removes it.
        let sock = TcpSocket::new(
            TcpSocketBuffer::new(alloc::vec![0u8; 64]),
            TcpSocketBuffer::new(alloc::vec![0u8; 64]),
        );
        let id = stack.add_socket(sock);
        stack.last_now = Instant::from_secs(0);
        stack.queue_pending_tcp_close(id);
        assert_eq!(stack.pending_tcp_closes.len(), 1);
        assert!(stack.drain_tcp_closes(Instant::from_secs(11)));
        // After abort removes or drains at timeout: verify socket slot removed immediately!
        assert!(
            stack.socket_registry.is_empty() && stack.pending_tcp_closes.is_empty(),
            "timed-out pending TCP close must abort and remove socket from socket_set"
        );

        // `TcpListenCommand::Close` must immediately reclaim the listener socket.
        let (resp, rx) = crate::netcore::reply_pair();
        stack.process_one_cmd(crate::netcore::Request {
            handle: None,
            command: crate::netcore::tcp::listen::Command::Listen {
                local_endpoint: "0.0.0.0:12345".parse().unwrap(),
            }
            .into(),
            resp,
        });
        let listener_id = match rx.try_recv().unwrap() {
            crate::netcore::Response::TcpListen(
                crate::netcore::tcp::listen::Response::Listening { handle },
            ) => handle,
            other => panic!("expected Listening, got {other:?}"),
        };
        assert_eq!(stack.socket_registry.len(), 1);
        let (close_resp, _close_rx) = crate::netcore::reply_pair();
        stack.process_one_cmd(crate::netcore::Request {
            handle: None,
            command: crate::netcore::tcp::listen::Command::Close {
                handle: listener_id,
            }
            .into(),
            resp: close_resp,
        });
        assert!(
            stack.socket_registry.is_empty() && stack.pending_tcp_closes.is_empty(),
            "TcpListenCommand::Close must reclaim listener socket immediately"
        );
    }

    #[test]
    fn ingress_async_pumps_blocked_recv_in_same_poll_without_spurious_replays() {
        use core::{future::Future, net::Ipv4Addr, pin::Pin, task::Context};
        use futures_util::task::noop_waker;
        use smoltcp::wire::{Ipv4Packet, Ipv4Repr, UdpPacket, UdpRepr};

        let mut stack = Netstack::new(Config::default(), Instant::ZERO);
        stack.targeted_replay = None;
        assert!(stack.direct_set_ips([Ipv4Addr::new(198, 51, 100, 10).into()]));

        let (pipe_dev, caller) = crate::WakingPipe::unbounded();
        let mut dev = crate::WakingPipeDev {
            pipe: pipe_dev,
            medium: smoltcp::phy::Medium::Ip,
            mtu: 1500,
        };

        let (bind_resp, bind_rx) = crate::netcore::reply_pair();
        stack.process_one_cmd(crate::netcore::Request {
            handle: None,
            command: crate::netcore::udp::Command::Bind {
                endpoint: "198.51.100.10:9000".parse().unwrap(),
            }
            .into(),
            resp: bind_resp,
        });
        let handle = match bind_rx.try_recv().unwrap() {
            crate::netcore::Response::Udp(crate::netcore::udp::Response::Bound {
                handle, ..
            }) => handle,
            other => panic!("expected Bound, got {other:?}"),
        };

        // Clear initial `waiters_dirty` via one idle poll, then enqueue a `Recv` that blocks.
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        {
            let mut poller = stack.wait_io_async(Instant::ZERO, &mut dev);
            assert!(Pin::new(&mut poller).poll(&mut cx).is_pending());
        }

        let (recv_resp, recv_rx) = crate::netcore::reply_pair();
        stack.process_one_cmd(crate::netcore::Request {
            handle: Some(handle),
            command: crate::netcore::udp::Command::Recv { max_len: None }.into(),
            resp: recv_resp,
        });
        assert!(recv_rx.is_empty());
        assert_eq!(stack.metrics.counts().replay_attempts, 0);

        // Idle `wait_io_async` with no state mutation must perform zero redundant replays.
        {
            let mut poller = stack.wait_io_async(Instant::from_millis(1), &mut dev);
            assert!(Pin::new(&mut poller).poll(&mut cx).is_pending());
        }
        assert_eq!(
            stack.metrics.counts().replay_attempts,
            0,
            "idle IoPoller::poll must not replay an unchanged blocked Recv"
        );

        // Emit one valid IPv4+UDP datagram into `dev` and verify the very first `wait_io_async`
        // poll both ingresses the packet and completes the blocked `Recv` in a single replay.
        let payload = b"hello-fast-ingress";
        let udp_repr = UdpRepr {
            src_port: 9001,
            dst_port: 9000,
        };
        let ip_repr = Ipv4Repr {
            src_addr: Ipv4Addr::new(198, 51, 100, 11),
            dst_addr: Ipv4Addr::new(198, 51, 100, 10),
            next_header: smoltcp::wire::IpProtocol::Udp,
            payload_len: udp_repr.header_len() + payload.len(),
            hop_limit: 64,
        };
        let mut frame =
            alloc::vec![0u8; ip_repr.buffer_len() + udp_repr.header_len() + payload.len()];
        let mut ip_pkt = Ipv4Packet::new_unchecked(&mut frame);
        ip_repr.emit(&mut ip_pkt, &smoltcp::phy::ChecksumCapabilities::default());
        let mut udp_pkt = UdpPacket::new_unchecked(ip_pkt.payload_mut());
        udp_repr.emit(
            &mut udp_pkt,
            &ip_repr.src_addr.into(),
            &ip_repr.dst_addr.into(),
            payload.len(),
            |dst| dst.copy_from_slice(payload),
            &smoltcp::phy::ChecksumCapabilities::default(),
        );
        caller.tx.send(&frame);

        {
            let mut poller = stack.wait_io_async(Instant::from_millis(2), &mut dev);
            assert!(Pin::new(&mut poller).poll(&mut cx).is_ready());
        }
        assert_eq!(stack.metrics.counts().replay_attempts, 1);
        assert_eq!(stack.metrics.counts().replay_completions, 1);
        match recv_rx.try_recv().expect("Recv must settle in same poll") {
            crate::netcore::Response::Udp(crate::netcore::udp::Response::RecvFrom {
                buf, ..
            }) => assert_eq!(&buf[..], payload),
            other => panic!("expected RecvFrom, got {other:?}"),
        }
    }
}
