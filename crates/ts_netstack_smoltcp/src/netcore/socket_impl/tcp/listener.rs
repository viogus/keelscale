use alloc::collections::VecDeque;
use core::net::SocketAddr;

use smoltcp::{socket::tcp, wire::IpListenEndpoint};

use crate::netcore::{
    Netstack, SocketId,
    command::{
        Error, Response,
        tcp::listen::{Command as TcpListenCommand, Response as TcpListenResponse},
    },
};

/// Translate a listen [`SocketAddr`] into a smoltcp [`IpListenEndpoint`].
///
/// A wildcard address (`0.0.0.0` / `::`) must become `addr: None` so smoltcp's `accepts()`
/// matches *any* destination IP. The blanket `From<SocketAddr>` instead yields
/// `addr: Some(0.0.0.0)`, which only matches a literal `0.0.0.0` destination and silently
/// breaks any-IP forwarding (every SYN gets RST). Keep the explicit address for non-wildcard
/// binds so a normal listener stays pinned to its own IP.
fn listen_endpoint(addr: SocketAddr) -> IpListenEndpoint {
    if addr.ip().is_unspecified() {
        IpListenEndpoint {
            addr: None,
            port: addr.port(),
        }
    } else {
        addr.into()
    }
}

/// Opaque handle to a TCP listener.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ListenerHandle(usize);

/// State for a particular TCP listener, supporting the abstraction of a single persistent
/// listener object that can spin off connections by calling `accept`.
///
/// `smoltcp` doesn't provide a TCP listener abstraction, just plain sockets. Each one has
/// its own state machine, which can be in the `LISTENING` state, i.e. waiting for a
/// connection. But once it's `ESTABLISHED`, you need to create a new `LISTENING` socket in
/// order to accept a new connection.
pub struct TcpListenerState {
    /// The local endpoint on which this listener is listening.
    pub(crate) local_endpoint: SocketAddr,

    /// Socket currently in listening state and waiting for a new connection.
    pub(crate) current_socket_handle: SocketId,

    /// Sockets which have transitioned from `LISTEN` to `SYN-RECEIVED` (half-open) paired with a
    /// global monotonic arrival sequence so multi-listener backlog shedding drops the globally
    /// oldest half-open connection first.
    pub(crate) half_open_queue: VecDeque<(SocketId, u64)>,

    /// Sockets which have transitioned from `SYN-RECEIVED` (half-open) to `ESTABLISHED`
    /// (full-open) and are waiting for an [`TcpListenCommand::Accept`] command.
    pub(crate) accept_queue: VecDeque<SocketId>,
}

impl Netstack {
    /// Process a TCP listener command.
    #[tracing::instrument(skip_all, fields(?cmd), level = "debug")]
    pub(crate) fn process_tcp_listen(
        &mut self,
        cmd: TcpListenCommand,
        handle: Option<SocketId>,
    ) -> Response {
        debug_assert!(handle.is_none());

        match cmd {
            TcpListenCommand::Listen { local_endpoint } => {
                if local_endpoint.port() == 0 {
                    return Response::Error(Error::unaddressable());
                }
                let mut listener = self.new_tcp_socket();

                if let Err(e) = listener.listen(listen_endpoint(local_endpoint)) {
                    return Response::Error(e.into());
                }

                let socket_handle = self.add_socket(listener);

                let listener_handle = ListenerHandle(self.next_tcp_listener_id);
                self.next_tcp_listener_id += 1;

                self.tcp_listeners.insert(
                    listener_handle,
                    TcpListenerState {
                        current_socket_handle: socket_handle,
                        local_endpoint,
                        half_open_queue: Default::default(),
                        accept_queue: Default::default(),
                    },
                );

                TcpListenResponse::Listening {
                    handle: listener_handle,
                }
                .into()
            }
            TcpListenCommand::Accept { handle } => {
                if !self.tcp_listeners.contains_key(&handle) {
                    tracing::error!(?handle, "listener does not exist");
                    return Error::missing_listener().into();
                }
                self.prune_reset_half_open(handle);

                let half_open_snapshot: alloc::vec::Vec<(SocketId, u64)> = self
                    .tcp_listeners
                    .get_mut(&handle)
                    .map(|l| l.half_open_queue.drain(..).collect())
                    .unwrap_or_default();
                for (half_open, seq) in half_open_snapshot {
                    if !self.socket_matches::<tcp::Socket>(half_open) {
                        tracing::warn!(?half_open, "dropping stale half-open socket id");
                        continue;
                    }
                    let state = self.socket_set.get::<tcp::Socket>(half_open.slot).state();
                    match state {
                        tcp::State::SynReceived => {
                            if let Some(l) = self.tcp_listeners.get_mut(&handle) {
                                l.half_open_queue.push_back((half_open, seq));
                            }
                        }
                        tcp::State::Established | tcp::State::CloseWait => {
                            if let Some(l) = self.tcp_listeners.get_mut(&handle) {
                                l.accept_queue.push_back(half_open);
                            }
                        }
                        tcp::State::Closed => {
                            self.queue_pending_tcp_close(half_open);
                        }
                        tcp::State::Listen
                        | tcp::State::SynSent
                        | tcp::State::FinWait1
                        | tcp::State::FinWait2
                        | tcp::State::Closing
                        | tcp::State::TimeWait
                        | tcp::State::LastAck => {
                            tracing::warn!(
                                ?half_open,
                                ?state,
                                "half-open socket in unexpected state; aborting and reclaiming"
                            );
                            self.socket_set
                                .get_mut::<tcp::Socket>(half_open.slot)
                                .abort();
                            self.queue_pending_tcp_close(half_open);
                        }
                    }
                }

                // De-queue a socket in ESTABLISHED or CLOSE-WAIT from the accept queue and
                // return it to become a `TcpStream`.
                loop {
                    let accept = self
                        .tcp_listeners
                        .get_mut(&handle)
                        .and_then(|l| l.accept_queue.pop_front());
                    let Some(accept) = accept else {
                        break;
                    };
                    if !self.socket_matches::<tcp::Socket>(accept) {
                        tracing::warn!(?accept, "dropping stale accept-queue socket id");
                        continue;
                    }
                    let sock = self.socket_set.get_mut::<tcp::Socket>(accept.slot);
                    let state = sock.state();

                    match state {
                        tcp::State::Established | tcp::State::CloseWait => {
                            tracing::trace!(?state, "accept socket accepted, returning");
                        }
                        tcp::State::Closed => {
                            tracing::debug!(?accept, ?state, "accept socket closed; reclaiming");
                            self.queue_pending_tcp_close(accept);
                            continue;
                        }
                        tcp::State::Listen
                        | tcp::State::SynSent
                        | tcp::State::SynReceived
                        | tcp::State::FinWait1
                        | tcp::State::FinWait2
                        | tcp::State::Closing
                        | tcp::State::TimeWait
                        | tcp::State::LastAck => {
                            tracing::warn!(
                                ?accept,
                                ?state,
                                "accept socket in unexpected state; aborting and reclaiming"
                            );
                            sock.abort();
                            self.queue_pending_tcp_close(accept);
                            continue;
                        }
                    }

                    let (Some(remote), Some(local)) =
                        (sock.remote_endpoint(), sock.local_endpoint())
                    else {
                        tracing::warn!(
                            ?accept,
                            "accepted tcp socket missing endpoints; aborting and reclaiming"
                        );
                        sock.abort();
                        self.queue_pending_tcp_close(accept);
                        continue;
                    };
                    // Under any-IP acceptance, `local_endpoint` is the original packet
                    // destination -- possibly an address the netstack doesn't own. A forwarder
                    // dials this to splice the flow to a real OS socket.
                    return TcpListenResponse::Accepted {
                        handle: accept,
                        remote: SocketAddr::new(remote.addr.into(), remote.port),
                        local: SocketAddr::new(local.addr.into(), local.port),
                    }
                    .into();
                }

                tracing::trace!("accept queue empty");

                Response::WouldBlock {
                    handle: None,
                    command: TcpListenCommand::Accept { handle }.into(),
                }
            }
            TcpListenCommand::Close { handle } => {
                let Some(listener) = self.tcp_listeners.remove(&handle) else {
                    tracing::error!(?handle, "listener does not exist");
                    return Error::missing_listener().into();
                };

                if self.socket_matches::<tcp::Socket>(listener.current_socket_handle) {
                    self.socket_set
                        .get_mut::<tcp::Socket>(listener.current_socket_handle.slot)
                        .abort();
                    self.remove_socket(listener.current_socket_handle);
                }

                let accept_handles = listener
                    .half_open_queue
                    .iter()
                    .map(|(h, _)| h)
                    .chain(listener.accept_queue.iter())
                    .copied();
                for pending_accept in accept_handles {
                    if self.socket_matches::<tcp::Socket>(pending_accept) {
                        self.socket_set
                            .get_mut::<tcp::Socket>(pending_accept.slot)
                            .abort();
                        self.remove_socket(pending_accept);
                    }
                }

                Response::Ok
            }
            TcpListenCommand::BoundPorts => {
                // Read-only: snapshot the local ports of every explicit listener. Never touches
                // the packet ingress / accept path, so it can't perturb the RST behavior the
                // fallback-handler manager relies on.
                let ports = self
                    .tcp_listeners
                    .values()
                    .map(|l| l.local_endpoint.port())
                    .collect();
                TcpListenResponse::BoundPorts { ports }.into()
            }
        }
    }

    /// Attempt to accept a TCP connection for all TCP listeners.
    #[tracing::instrument(level = "trace", skip_all)]
    pub(crate) fn pump_tcp_accept(&mut self) {
        // Iterate listener handles (not `values_mut()`) so the body holds a full `&mut self` and can
        // call `&self`/`&mut self` helpers (`new_tcp_socket`, the backlog enforcement). The listener
        // set isn't mutated during the loop (listeners are only added/removed by `process_tcp_listen`,
        // which never runs concurrently with a pump), so a snapshot of handles is stable.
        let handles: alloc::vec::Vec<ListenerHandle> = self.tcp_listeners.keys().copied().collect();
        for handle in handles {
            self.pump_one_tcp_listener(handle);
        }
    }

    /// Pump a single listener: promote its current socket out of `LISTEN`, enforce the accept
    /// backlog, and open a fresh `LISTEN` socket to replace it.
    fn pump_one_tcp_listener(&mut self, handle: ListenerHandle) {
        self.prune_reset_half_open(handle);
        let Some(listener) = self.tcp_listeners.get(&handle) else {
            return;
        };
        let current = listener.current_socket_handle;
        let local_endpoint = listener.local_endpoint;

        if !self.socket_matches::<tcp::Socket>(current) {
            tracing::warn!(?current, "listener current socket missing; reopening");
            let mut new_listener = self.new_tcp_socket();
            if new_listener.listen(listen_endpoint(local_endpoint)).is_ok() {
                let socket_handle = self.add_socket(new_listener);
                if let Some(l) = self.tcp_listeners.get_mut(&handle) {
                    l.current_socket_handle = socket_handle;
                }
            }
            return;
        }

        let sock = self.socket_set.get_mut::<tcp::Socket>(current.slot);
        let state = sock.state();
        let _span = tracing::trace_span!(
            "pump_one_tcp_listener",
            current_socket = ?current,
            current_socket_state = %state,
            listening_on = %local_endpoint,
        )
        .entered();

        match state {
            tcp::State::Listen => {
                tracing::trace!("listening");
                return;
            }

            tcp::State::SynReceived => {
                tracing::trace!("socket pending, not yet established");
                // Enforce the accept backlog BEFORE enqueuing: a SYN/handshake flood would otherwise
                // grow `half_open_queue` + the global socket set without bound. At the cap, abort
                // (RST) and drop the oldest half-open to make room — mirroring a kernel/gVisor accept
                // backlog. Established-but-unaccepted sockets count toward the same bound.
                self.enforce_listen_backlog(handle);
                self.enforce_global_unaccepted_backlog();
                let seq = self.next_half_open_seq;
                self.next_half_open_seq = self.next_half_open_seq.wrapping_add(1);
                let listener = self
                    .tcp_listeners
                    .get_mut(&handle)
                    .expect("listener present");
                listener.half_open_queue.push_back((current, seq));
            }

            // ESTABLISHED and CLOSE-WAIT cannot reach the current socket here. One segment moves a
            // LISTEN socket no further than SYN-RECEIVED (smoltcp rejects SYN together with FIN as
            // malformed), smoltcp 0.14 reports a state change for every received frame, and every
            // ingress path pumps the listeners after each one. So a connection is always seen in
            // SYN-RECEIVED first and moves on to ESTABLISHED/CLOSE-WAIT from the half-open queue.
            state => {
                tracing::warn!(
                    current_socket = ?current,
                    current_socket_state = %state,
                    listening_on = %local_endpoint,
                    "partially-established listening socket reset or closed");
                self.socket_set.get_mut::<tcp::Socket>(current.slot).abort();
                self.queue_pending_tcp_close(current);
            }
        }

        // fallthrough: socket has either closed or been established -- create a new listen socket
        let mut new_listener = self.new_tcp_socket();

        if let Err(e) = new_listener.listen(listen_endpoint(local_endpoint)) {
            // invariant failure: the only variants for ListenError are
            // InvalidState and Unaddressable. InvalidState isn't possible here because we just
            // created the socket. Unaddressable only occurs if local_endpoint has
            // an unspecified (zero) port and/or address. but we're currently replacing a socket
            // with the _same_ local_endpoint, and it clearly wasn't invalid before, so
            // Unaddressable shouldn't be possible either. this should always succeed.
            panic!("opening new listen socket for accept: {e}");
        }

        let socket_handle = self.add_socket(new_listener);
        self.tcp_listeners
            .get_mut(&handle)
            .expect("listener present")
            .current_socket_handle = socket_handle;
        tracing::trace!(new_handle = ?socket_handle, "replaced active listen socket");
    }

    /// Remove half-open sockets that a RST sent back to `LISTEN`.
    ///
    /// smoltcp returns a listener-born socket in `SYN-RECEIVED` to `LISTEN` when it gets a RST
    /// (RFC 793; the `(State::SynReceived, TcpControl::Rst)` arm of `Socket::process` in smoltcp
    /// 0.14.0, <https://github.com/smoltcp-rs/smoltcp/blob/v0.14.0/src/socket/tcp.rs>). Such a
    /// socket is no longer tracked as a connection, but it still listens on this port, and smoltcp
    /// hands each SYN to the first matching socket. If it stays in the socket set it completes
    /// later handshakes that no `Accept` ever returns: the client sees a connection that nobody
    /// serves. Every listener pump (after each socket-changing packet) removes them, before the
    /// next SYN can arrive.
    fn prune_reset_half_open(&mut self, handle: ListenerHandle) {
        let Some(queued) = self
            .tcp_listeners
            .get_mut(&handle)
            .filter(|l| !l.half_open_queue.is_empty() || !l.accept_queue.is_empty())
            .map(|l| l.half_open_queue.drain(..).collect::<alloc::vec::Vec<_>>())
        else {
            return;
        };
        let mut reset = alloc::vec::Vec::new();
        let mut closed = alloc::vec::Vec::new();
        for (h, seq) in queued {
            if !self.socket_matches::<tcp::Socket>(h) {
                continue;
            }
            match self.socket_set.get::<tcp::Socket>(h.slot).state() {
                tcp::State::Listen => reset.push(h),
                tcp::State::Established | tcp::State::CloseWait => {
                    if let Some(l) = self.tcp_listeners.get_mut(&handle) {
                        l.accept_queue.push_back(h);
                    }
                }
                tcp::State::Closed => closed.push(h),
                _ => {
                    if let Some(l) = self.tcp_listeners.get_mut(&handle) {
                        l.half_open_queue.push_back((h, seq));
                    }
                }
            }
        }
        for h in reset {
            tracing::trace!(?h, "half-open socket reset back to LISTEN; removing");
            self.remove_socket(h);
        }
        for h in closed {
            self.remove_socket(h);
        }
        let Some(accepted) = self
            .tcp_listeners
            .get_mut(&handle)
            .map(|l| l.accept_queue.drain(..).collect::<alloc::vec::Vec<_>>())
        else {
            return;
        };
        let mut stale_accept = alloc::vec::Vec::new();
        for h in accepted {
            if !self.socket_matches::<tcp::Socket>(h) {
                continue;
            }
            let sock = self.socket_set.get::<tcp::Socket>(h.slot);
            if sock.state() == tcp::State::Closed {
                stale_accept.push(h);
            } else if let Some(l) = self.tcp_listeners.get_mut(&handle) {
                l.accept_queue.push_back(h);
            }
        }
        for h in stale_accept {
            self.remove_socket(h);
        }
    }

    /// If the listener is at or over its accept backlog (half-open + established-unaccepted), abort
    /// (RST) and drop the oldest queued sockets until there is room for one more. Half-open sockets
    /// are shed first (they are the cheapest to discard and the SYN-flood vector); only if the
    /// half-open queue is empty are established-but-unaccepted sockets shed. Aborted sockets are
    /// pushed to `pending_tcp_closes` so `drain_tcp_closes` reclaims them once they reach `Closed`.
    fn tcp_backlog_src_bucket(ip: core::net::IpAddr) -> core::net::IpAddr {
        match ip {
            core::net::IpAddr::V4(v4) => {
                let o = v4.octets();
                if o[0] == 100 && (o[1] & 0xc0) == 64 {
                    core::net::IpAddr::V4(v4)
                } else {
                    core::net::IpAddr::V4(core::net::Ipv4Addr::new(o[0], o[1], o[2], 0))
                }
            }
            core::net::IpAddr::V6(v6) => {
                let s = v6.segments();
                if s[0] == 0xfd7a && s[1] == 0x115c && s[2] == 0xa1e0 {
                    core::net::IpAddr::V6(v6)
                } else {
                    core::net::IpAddr::V6(core::net::Ipv6Addr::new(
                        s[0], s[1], s[2], s[3], 0, 0, 0, 0,
                    ))
                }
            }
        }
    }

    fn enforce_listen_backlog(&mut self, handle: ListenerHandle) {
        use alloc::collections::BTreeMap;
        use core::net::IpAddr;

        let backlog = self.config.tcp_listen_backlog.max(1);
        loop {
            let (total, victim) = {
                let Some(listener) = self.tcp_listeners.get(&handle) else {
                    return;
                };
                let ho_len = listener.half_open_queue.len();
                let total = ho_len + listener.accept_queue.len();
                if total < backlog {
                    return;
                }
                // Balanced phase-aware shedding: once half-open sockets exceed half the backlog,
                // unconditionally shed from the largest half-open source bucket (oldest socket
                // first). Only when half-open sockets are at or below half the backlog may an
                // `accept_queue` source be shed, using an accept-bucket-only fair share so a
                // distributed half-open SYN sweep cannot dilute the established-connection share.
                let mut ho_counts: BTreeMap<IpAddr, usize> = BTreeMap::new();
                let mut acc_counts: BTreeMap<IpAddr, usize> = BTreeMap::new();
                let mut src_oldest_ho: BTreeMap<IpAddr, usize> = BTreeMap::new();
                let mut src_oldest_acc: BTreeMap<IpAddr, usize> = BTreeMap::new();
                for (idx, &(h, _)) in listener.half_open_queue.iter().enumerate() {
                    if self.socket_matches::<tcp::Socket>(h)
                        && let Some(ep) =
                            self.socket_set.get::<tcp::Socket>(h.slot).remote_endpoint()
                    {
                        let bucket = Self::tcp_backlog_src_bucket(ep.addr.into());
                        *ho_counts.entry(bucket).or_default() += 1;
                        src_oldest_ho.entry(bucket).or_insert(idx);
                    }
                }
                for (idx, &h) in listener.accept_queue.iter().enumerate() {
                    if self.socket_matches::<tcp::Socket>(h)
                        && let Some(ep) =
                            self.socket_set.get::<tcp::Socket>(h.slot).remote_endpoint()
                    {
                        let bucket = Self::tcp_backlog_src_bucket(ep.addr.into());
                        *acc_counts.entry(bucket).or_default() += 1;
                        src_oldest_acc.entry(bucket).or_insert(idx);
                    }
                }
                let picked = if ho_len > backlog / 2 {
                    ho_counts
                        .iter()
                        .max_by_key(|&(bucket, &cnt)| {
                            (cnt, core::cmp::Reverse(src_oldest_ho.get(bucket).copied()))
                        })
                        .and_then(|(bucket, _)| src_oldest_ho.get(bucket).copied())
                        .map(|idx| (true, idx))
                } else {
                    // The half-open fair share is half the backlog divided by ALL source buckets
                    // (half-open + accepted) so a single attacker bucket can never ride a
                    // per-class share that lets it consume the whole backlog; a lone legitimate
                    // SYN spread across buckets is protected. Established sockets are only shed
                    // when a single source bucket hogs more than half the backlog, so an
                    // accept-queue hog can never evict a legitimate half-open entry.
                    let total_buckets = (ho_counts.len() + acc_counts.len()).max(1);
                    let ho_fair_share = ((backlog / 2) / total_buckets).max(1);
                    let mut picked = None;
                    if ho_len > 0 {
                        picked = ho_counts
                            .iter()
                            .filter(|&(_, &cnt)| cnt > ho_fair_share)
                            .max_by_key(|&(bucket, &cnt)| {
                                (cnt, core::cmp::Reverse(src_oldest_ho.get(bucket).copied()))
                            })
                            .and_then(|(bucket, _)| src_oldest_ho.get(bucket).copied())
                            .map(|idx| (true, idx));
                    }
                    if picked.is_none()
                        && acc_counts.values().copied().max().unwrap_or(0) > backlog / 2
                    {
                        picked = acc_counts
                            .iter()
                            .filter(|&(_, &cnt)| cnt > 1)
                            .max_by_key(|&(bucket, &cnt)| {
                                (cnt, core::cmp::Reverse(src_oldest_acc.get(bucket).copied()))
                            })
                            .and_then(|(bucket, _)| src_oldest_acc.get(bucket).copied())
                            .map(|idx| (false, idx));
                    }
                    picked
                };
                (total, picked)
            };
            let _ = total;
            let Some(listener) = self.tcp_listeners.get_mut(&handle) else {
                return;
            };
            let victim = match victim {
                Some((true, idx)) => listener.half_open_queue.remove(idx).map(|(h, _)| h),
                Some((false, idx)) => listener.accept_queue.remove(idx),
                None => listener
                    .half_open_queue
                    .pop_front()
                    .map(|(h, _)| h)
                    .or_else(|| listener.accept_queue.pop_front()),
            };
            let Some(victim) = victim else {
                return;
            };
            tracing::debug!(
                ?victim,
                backlog,
                "accept backlog full; aborting pending connection to make room"
            );
            if self.socket_matches::<tcp::Socket>(victim) {
                self.socket_set.get_mut::<tcp::Socket>(victim.slot).abort();
                self.defer_aborted_tcp_reap(victim);
            }
            if self.pending_tcp_closes.len() > 10000 {
                tracing::warn!("large number of pending closes");
            }
        }
    }

    /// Enforce [`Config::max_unaccepted_tcp_sockets`] summed across *all* active TCP listeners so a
    /// multi-port SYN sweep cannot multiply per-listener backlogs into multi-GiB socket allocations.
    pub(crate) fn enforce_global_unaccepted_backlog(&mut self) {
        use alloc::collections::BTreeMap;
        use core::net::IpAddr;

        let global_cap = self.config.max_unaccepted_tcp_sockets.max(1);
        loop {
            let (ho_total, total): (usize, usize) =
                self.tcp_listeners.values().fold((0, 0), |(ho, tot), l| {
                    let h = l.half_open_queue.len();
                    (ho + h, tot + h + l.accept_queue.len())
                });
            if total < global_cap {
                return;
            }

            let mut ho_counts: BTreeMap<IpAddr, usize> = BTreeMap::new();
            let mut acc_counts: BTreeMap<IpAddr, usize> = BTreeMap::new();
            let mut src_oldest_ho: BTreeMap<IpAddr, (u64, ListenerHandle, SocketId)> =
                BTreeMap::new();
            let mut src_oldest_acc: BTreeMap<IpAddr, (ListenerHandle, SocketId)> = BTreeMap::new();
            for (&lh, l) in &self.tcp_listeners {
                for &(h, seq) in &l.half_open_queue {
                    if !self.socket_matches::<tcp::Socket>(h) {
                        continue;
                    }
                    if let Some(ep) = self.socket_set.get::<tcp::Socket>(h.slot).remote_endpoint() {
                        let bucket = Self::tcp_backlog_src_bucket(ep.addr.into());
                        *ho_counts.entry(bucket).or_default() += 1;
                        if src_oldest_ho
                            .get(&bucket)
                            .is_none_or(|&(old_seq, _, _)| seq < old_seq)
                        {
                            src_oldest_ho.insert(bucket, (seq, lh, h));
                        }
                    }
                }
                for &h in &l.accept_queue {
                    if !self.socket_matches::<tcp::Socket>(h) {
                        continue;
                    }
                    if let Some(ep) = self.socket_set.get::<tcp::Socket>(h.slot).remote_endpoint() {
                        let bucket = Self::tcp_backlog_src_bucket(ep.addr.into());
                        *acc_counts.entry(bucket).or_default() += 1;
                        src_oldest_acc.entry(bucket).or_insert((lh, h));
                    }
                }
            }

            let ho_forced = ho_total > global_cap / 2;
            let picked: Option<(ListenerHandle, SocketId)> = {
                let ho_pick = if ho_forced {
                    ho_counts
                        .iter()
                        .max_by_key(|&(b, &cnt)| {
                            let oldest_seq =
                                src_oldest_ho.get(b).map_or(u64::MAX, |&(seq, _, _)| seq);
                            (cnt, core::cmp::Reverse(oldest_seq))
                        })
                        .map(|(&b, _)| b)
                        .and_then(|b| src_oldest_ho.get(&b).copied())
                        .and_then(|(_, lh, h)| {
                            let l = self.tcp_listeners.get_mut(&lh)?;
                            let pos = l.half_open_queue.iter().position(|&(sid, _)| sid == h)?;
                            l.half_open_queue.remove(pos).map(|(sid, _)| (lh, sid))
                        })
                } else if ho_total > 0 {
                    let total_buckets = (ho_counts.len() + acc_counts.len()).max(1);
                    let ho_fair_share = ((global_cap / 2) / total_buckets).max(1);
                    let over_ho = ho_counts
                        .iter()
                        .filter(|&(_, &cnt)| cnt > ho_fair_share)
                        .max_by_key(|&(b, &cnt)| {
                            let oldest_seq =
                                src_oldest_ho.get(b).map_or(u64::MAX, |&(seq, _, _)| seq);
                            (cnt, core::cmp::Reverse(oldest_seq))
                        })
                        .map(|(&b, _)| b);
                    over_ho
                        .and_then(|b| src_oldest_ho.get(&b).copied())
                        .and_then(|(_, lh, h)| {
                            let l = self.tcp_listeners.get_mut(&lh)?;
                            let pos = l.half_open_queue.iter().position(|&(sid, _)| sid == h)?;
                            l.half_open_queue.remove(pos).map(|(sid, _)| (lh, sid))
                        })
                } else {
                    None
                };
                ho_pick.or_else(|| {
                    if ho_forced {
                        return None;
                    }
                    let max_acc_cnt = acc_counts.values().copied().max().unwrap_or(0);
                    // Shed an established connection only when a single source bucket hogs more
                    // than half the global cap, or when a single bucket holds every accepted
                    // socket while no half-open socket exists; otherwise fall through to
                    // listener-level shedding, which prefers half-open sockets.
                    if max_acc_cnt <= global_cap / 2
                        && !(acc_counts.len() == 1 && ho_total == 0 && max_acc_cnt > 0)
                    {
                        return None;
                    }
                    let acc_fair_share = (global_cap / acc_counts.len().max(1)).max(1);
                    let over_acc = acc_counts
                        .iter()
                        .filter(|&(_, &cnt)| {
                            cnt > acc_fair_share
                                || (acc_counts.len() == 1 && ho_total == 0 && cnt > 0)
                        })
                        .max_by_key(|&(_, &cnt)| cnt)
                        .map(|(&b, _)| b);
                    over_acc
                        .and_then(|b| src_oldest_acc.get(&b).copied())
                        .and_then(|(lh, h)| {
                            let l = self.tcp_listeners.get_mut(&lh)?;
                            let pos = l.accept_queue.iter().position(|&sid| sid == h)?;
                            l.accept_queue.remove(pos).map(|sid| (lh, sid))
                        })
                })
            };

            let victim = match picked {
                Some((_, v)) => v,
                None => {
                    let active_ho_listeners = self
                        .tcp_listeners
                        .values()
                        .filter(|l| !l.half_open_queue.is_empty())
                        .count()
                        .max(1);
                    let acc_holding_listeners = self
                        .tcp_listeners
                        .values()
                        .filter(|l| !l.accept_queue.is_empty())
                        .count();
                    let ho_listener_share = (ho_total / active_ho_listeners).max(1);
                    // Accept-queue capacity is shared among listeners actually holding
                    // established sockets (plus one slot for the half-open side), so listeners
                    // that only hold SYNs cannot dilute the established-connection share.
                    let total_listener_share = (global_cap
                        / (acc_holding_listeners + usize::from(ho_total > 0)).max(1))
                    .max(1);
                    let over_ho_lh = (ho_total > 0)
                        .then(|| {
                            self.tcp_listeners
                                .iter()
                                .filter(|(_, l)| l.half_open_queue.len() > ho_listener_share)
                                .filter_map(|(&lh, l)| {
                                    l.half_open_queue.front().map(|&(_, seq)| (lh, seq))
                                })
                                .min_by_key(|&(_, seq)| seq)
                                .map(|(lh, _)| lh)
                        })
                        .flatten();
                    if let Some(lh) = over_ho_lh {
                        let Some((v, _)) = self
                            .tcp_listeners
                            .get_mut(&lh)
                            .and_then(|l| l.half_open_queue.pop_front())
                        else {
                            return;
                        };
                        v
                    } else if !ho_forced
                        && let Some(lh) = self
                            .tcp_listeners
                            .iter()
                            .filter(|(_, l)| l.accept_queue.len() > total_listener_share)
                            .max_by_key(|(_, l)| l.accept_queue.len())
                            .map(|(&lh, _)| lh)
                    {
                        let Some(v) = self
                            .tcp_listeners
                            .get_mut(&lh)
                            .and_then(|l| l.accept_queue.pop_front())
                        else {
                            return;
                        };
                        v
                    } else if let Some(lh) = self
                        .tcp_listeners
                        .iter()
                        .filter_map(|(&lh, l)| l.half_open_queue.front().map(|&(_, seq)| (lh, seq)))
                        .min_by_key(|&(_, seq)| seq)
                        .map(|(lh, _)| lh)
                    {
                        let Some((v, _)) = self
                            .tcp_listeners
                            .get_mut(&lh)
                            .and_then(|l| l.half_open_queue.pop_front())
                        else {
                            return;
                        };
                        v
                    } else {
                        // No per-listener overflow trigger: shed the globally oldest accepted
                        // socket (lowest socket generation across all listener accept queues).
                        let Some((lh, h)) = self
                            .tcp_listeners
                            .iter()
                            .filter_map(|(&lh, l)| {
                                l.accept_queue.front().map(|&h| (h.generation, lh, h))
                            })
                            .min_by_key(|&(generation, _, _)| generation)
                            .map(|(_, lh, h)| (lh, h))
                        else {
                            return;
                        };
                        let Some(v) = self.tcp_listeners.get_mut(&lh).and_then(|l| {
                            l.accept_queue
                                .iter()
                                .position(|&sid| sid == h)
                                .and_then(|pos| l.accept_queue.remove(pos))
                        }) else {
                            return;
                        };
                        v
                    }
                }
            };

            if self.socket_matches::<tcp::Socket>(victim) {
                self.socket_set.get_mut::<tcp::Socket>(victim.slot).abort();
                self.defer_aborted_tcp_reap(victim);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;
    use core::net::SocketAddr;

    use smoltcp::time::Instant;

    use super::*;
    use crate::netcore::{Config, Netstack};

    /// Build a listener registered in the stack with an empty current listen socket, returning its
    /// handle. Mirrors what `process_tcp_listen(Listen)` does, without needing the command channel.
    fn register_listener(stack: &mut Netstack, port: u16) -> ListenerHandle {
        let local_endpoint = SocketAddr::from(([0, 0, 0, 0], port));
        let mut sock = stack.new_tcp_socket();
        sock.listen(listen_endpoint(local_endpoint)).unwrap();
        let current = stack.add_socket(sock);
        let lh = ListenerHandle(stack.next_tcp_listener_id);
        stack.next_tcp_listener_id += 1;
        stack.tcp_listeners.insert(
            lh,
            TcpListenerState {
                current_socket_handle: current,
                local_endpoint,
                half_open_queue: VecDeque::new(),
                accept_queue: VecDeque::new(),
            },
        );
        lh
    }

    /// Push `n` freshly-created sockets onto the listener's half-open queue and return their handles
    /// oldest-first, so a test can assert which one the backlog sheds.
    fn fill_half_open(stack: &mut Netstack, lh: ListenerHandle, n: usize) -> Vec<SocketId> {
        let mut handles = Vec::new();
        for _ in 0..n {
            let sock = stack.new_tcp_socket();
            let h = stack.add_socket(sock);
            let seq = stack.next_half_open_seq;
            stack.next_half_open_seq = stack.next_half_open_seq.wrapping_add(1);
            stack
                .tcp_listeners
                .get_mut(&lh)
                .unwrap()
                .half_open_queue
                .push_back((h, seq));
            handles.push(h);
        }
        handles
    }

    fn queue_len(stack: &Netstack, lh: ListenerHandle) -> usize {
        let l = &stack.tcp_listeners[&lh];
        l.half_open_queue.len() + l.accept_queue.len()
    }

    /// At the backlog bound, enqueuing one more sheds the OLDEST half-open socket (FIFO) and queues
    /// it for close, keeping the listener at `backlog - 1` so the caller's push lands at exactly
    /// `backlog`. This is the SYN/handshake-flood bound: the queue can never grow without limit.
    #[test]
    fn enforce_listen_backlog_sheds_oldest_half_open_at_the_bound() {
        let mut stack = Netstack::new(
            Config {
                tcp_listen_backlog: 4,
                ..Default::default()
            },
            Instant::ZERO,
        );
        let lh = register_listener(&mut stack, 8443);

        // Fill to exactly the bound (4). enforce makes room for one more → drops the oldest.
        let handles = fill_half_open(&mut stack, lh, 4);
        assert_eq!(queue_len(&stack, lh), 4);

        stack.enforce_listen_backlog(lh);

        // One shed (room for the incoming one), and it's the OLDEST (FIFO).
        assert_eq!(queue_len(&stack, lh), 3, "must leave room for one more");
        assert!(
            stack.aborted_tcp_reap.contains(&handles[0]),
            "the oldest half-open must be the one aborted + deferred for RST egress"
        );
        let remaining: Vec<_> = stack.tcp_listeners[&lh]
            .half_open_queue
            .iter()
            .map(|&(h, _)| h)
            .collect();
        assert_eq!(remaining, handles[1..].to_vec(), "newer sockets are kept");
    }

    /// Below the bound, enforce is a no-op: nothing is shed, nothing is queued for close.
    #[test]
    fn enforce_listen_backlog_is_noop_below_the_bound() {
        let mut stack = Netstack::new(
            Config {
                tcp_listen_backlog: 8,
                ..Default::default()
            },
            Instant::ZERO,
        );
        let lh = register_listener(&mut stack, 8443);
        fill_half_open(&mut stack, lh, 3);

        stack.enforce_listen_backlog(lh);

        assert_eq!(queue_len(&stack, lh), 3, "below bound: nothing shed");
        assert!(stack.pending_tcp_closes.is_empty());
        assert!(stack.aborted_tcp_reap.is_empty());
    }

    /// A wildly over-full queue (e.g. backlog lowered at runtime, or many arrivals between pumps) is
    /// drained back down to `backlog - 1` in one enforce call, not just by one.
    #[test]
    fn enforce_listen_backlog_drains_down_to_the_bound() {
        let mut stack = Netstack::new(
            Config {
                tcp_listen_backlog: 2,
                ..Default::default()
            },
            Instant::ZERO,
        );
        let lh = register_listener(&mut stack, 8443);
        fill_half_open(&mut stack, lh, 10);

        stack.enforce_listen_backlog(lh);

        assert_eq!(
            queue_len(&stack, lh),
            1,
            "drained to backlog-1 so the incoming push lands at the bound"
        );
        assert_eq!(
            stack.aborted_tcp_reap.len(),
            9,
            "every shed socket is deferred for RST egress before reap"
        );
    }

    /// When the half-open queue is empty, the backlog sheds the oldest *established-but-unaccepted*
    /// socket instead (the `.or_else(accept_queue)` branch) — the costlier drop, so it's the
    /// fallback, but it must still happen so an app that stops calling `accept()` can't grow the
    /// accept queue without bound either.
    #[test]
    fn enforce_listen_backlog_sheds_oldest_established_when_no_half_open() {
        let mut stack = Netstack::new(
            Config {
                tcp_listen_backlog: 3,
                ..Default::default()
            },
            Instant::ZERO,
        );
        let lh = register_listener(&mut stack, 8443);

        // Fill the ACCEPT queue (established-unaccepted) to the bound, leaving half-open empty.
        let mut established = Vec::new();
        for _ in 0..3 {
            let sock = stack.new_tcp_socket();
            let h = stack.add_socket(sock);
            stack
                .tcp_listeners
                .get_mut(&lh)
                .unwrap()
                .accept_queue
                .push_back(h);
            established.push(h);
        }
        assert_eq!(queue_len(&stack, lh), 3);

        stack.enforce_listen_backlog(lh);

        assert_eq!(queue_len(&stack, lh), 2, "one established socket shed");
        assert!(
            stack.aborted_tcp_reap.contains(&established[0]),
            "the OLDEST established-unaccepted socket is shed when no half-open remain"
        );
    }

    /// End-to-end reclamation: a socket aborted by the backlog reaches `Closed` synchronously, so
    /// the very next `drain_tcp_closes` removes it from the `socket_set` — proving the shed actually
    /// frees the socket's buffers, not just dequeues the handle. This pins the load-bearing
    /// `abort()`-not-`close()` invariant: `close()` transitions through `FinWait` (not `Closed`), so
    /// a future change to `close()` here would leave the victim un-reaped and this test would fail.
    #[test]
    fn shed_socket_is_reclaimed_from_socket_set_by_drain() {
        let mut stack = Netstack::new(
            Config {
                tcp_listen_backlog: 2,
                ..Default::default()
            },
            Instant::ZERO,
        );
        let lh = register_listener(&mut stack, 8443);
        let handles = fill_half_open(&mut stack, lh, 2);

        stack.enforce_listen_backlog(lh);

        // The oldest was shed and deferred for RST egress before reap...
        let victim = handles[0];
        assert!(stack.aborted_tcp_reap.contains(&victim));
        // ...and `abort()` put it in `Closed` synchronously, so the socket is still present now.
        assert_eq!(
            stack.socket_set.get::<tcp::Socket>(victim.slot).state(),
            tcp::State::Closed,
            "abort() reaches Closed synchronously"
        );

        assert!(
            stack.drain_tcp_closes(stack.next_orphan_sweep),
            "drain_tcp_closes signals pending post-egress abort reap"
        );
        assert!(
            stack.socket_set.iter().any(|(h, _)| h == victim.slot),
            "aborted socket must remain in socket_set until RST egress completes"
        );

        stack.drain_aborted_tcp_reap();

        assert!(
            !stack.aborted_tcp_reap.contains(&victim),
            "drain_aborted_tcp_reap removed the victim from the deferred list"
        );
        assert!(
            !stack.socket_set.iter().any(|(h, _)| h == victim.slot),
            "drain_aborted_tcp_reap removed the victim from the socket set (buffers freed)"
        );
    }

    const CLIENT: core::net::Ipv4Addr = core::net::Ipv4Addr::new(203, 0, 113, 2);
    const SERVER: core::net::Ipv4Addr = core::net::Ipv4Addr::new(203, 0, 113, 1);

    fn packet(
        control: smoltcp::wire::TcpControl,
        seq: u32,
        ack: Option<u32>,
        payload: &[u8],
    ) -> bytes::Bytes {
        use smoltcp::{
            phy::ChecksumCapabilities,
            wire::{IpProtocol, Ipv4Packet, Ipv4Repr, TcpPacket, TcpRepr, TcpSeqNumber},
        };
        let tcp = TcpRepr {
            src_port: 1000,
            dst_port: 80,
            control,
            seq_number: TcpSeqNumber(seq as i32),
            ack_number: ack.map(|n| TcpSeqNumber(n as i32)),
            window_len: 65535,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None; 3],
            timestamp: None,
            payload,
        };
        let ip = Ipv4Repr {
            src_addr: CLIENT,
            dst_addr: SERVER,
            next_header: IpProtocol::Tcp,
            payload_len: tcp.buffer_len(),
            hop_limit: 64,
        };
        let caps = ChecksumCapabilities::default();
        let mut buf = alloc::vec![0; ip.buffer_len() + tcp.buffer_len()];
        ip.emit(&mut Ipv4Packet::new_unchecked(&mut buf[..]), &caps);
        tcp.emit(
            &mut TcpPacket::new_unchecked(&mut buf[ip.buffer_len()..]),
            &CLIENT.into(),
            &SERVER.into(),
            &caps,
        );
        bytes::Bytes::from(buf)
    }

    struct PendingConnection {
        stack: Netstack,
        listener: ListenerHandle,
        handle: SocketId,
        phy: crate::netcore::Pipe,
        dev: crate::netcore::PipeDev,
        ack: u32,
    }

    impl PendingConnection {
        fn new() -> Self {
            use smoltcp::{
                phy::Medium,
                wire::{Ipv4Packet, TcpControl, TcpPacket},
            };
            let mut stack = Netstack::new(Config::default(), Instant::ZERO);
            assert!(stack.direct_set_ips([SERVER.into()]));
            let listener = register_listener(&mut stack, 80);
            let (net, phy) = crate::netcore::Pipe::unbounded();
            let mut dev = crate::netcore::PipeDev {
                pipe: net,
                medium: Medium::Ip,
                mtu: 1500,
            };
            phy.tx
                .try_send(packet(TcpControl::Syn, 100, None, &[]))
                .unwrap();
            stack.poll_device_io(Instant::ZERO, &mut dev);
            let syn_ack = phy.rx.try_recv().unwrap();
            let ip = Ipv4Packet::new_checked(&syn_ack[..]).unwrap();
            let ack = (TcpPacket::new_checked(ip.payload()).unwrap().seq_number().0 as u32)
                .wrapping_add(1);
            let handle = stack.tcp_listeners[&listener].half_open_queue[0].0;
            Self {
                stack,
                listener,
                handle,
                phy,
                dev,
                ack,
            }
        }

        fn send(&mut self, control: smoltcp::wire::TcpControl, ack: u32, payload: &[u8]) {
            self.phy
                .tx
                .try_send(packet(control, 101, Some(ack), payload))
                .unwrap();
            self.stack.poll_device_io(Instant::ZERO, &mut self.dev);
        }

        fn move_to_accept_queue(&mut self) {
            let listener = self.stack.tcp_listeners.get_mut(&self.listener).unwrap();
            if let Some(h) = listener.half_open_queue.pop_front().map(|(h, _)| h) {
                assert_eq!(h, self.handle);
                listener.accept_queue.push_back(self.handle);
            } else {
                assert!(
                    listener.accept_queue.contains(&self.handle),
                    "completed handshake must already have been promoted to accept_queue"
                );
            }
        }

        fn accept(&mut self) -> Response {
            self.stack.process_tcp_listen(
                TcpListenCommand::Accept {
                    handle: self.listener,
                },
                None,
            )
        }

        fn assert_reclaimed(&mut self) {
            assert!(matches!(self.accept(), Response::WouldBlock { .. }));
            self.stack.drain_tcp_closes(self.stack.next_orphan_sweep);
            assert!(
                !self
                    .stack
                    .socket_set
                    .iter()
                    .any(|(h, _)| h == self.handle.slot),
                "dequeued socket must release its buffers"
            );
        }
    }

    #[test]
    fn fin_before_accept_preserves_request_eof_and_reply() {
        use smoltcp::wire::TcpControl;
        for accept_queue in [false, true] {
            let mut c = PendingConnection::new();
            if accept_queue {
                c.send(TcpControl::None, c.ack, &[]);
                c.move_to_accept_queue();
            }
            // Also tests ACK + data + FIN completing the handshake directly into CLOSE-WAIT.
            c.send(TcpControl::Fin, c.ack, b"request");
            assert_eq!(
                c.stack.socket_set.get::<tcp::Socket>(c.handle.slot).state(),
                tcp::State::CloseWait
            );
            assert!(
                matches!(c.accept(), Response::TcpListen(TcpListenResponse::Accepted { handle, .. })
                if handle == c.handle),
                "CLOSE-WAIT must be accepted"
            );
            let sock = c.stack.socket_set.get_mut::<tcp::Socket>(c.handle.slot);
            let mut buf = [0; 32];
            let n = sock.recv_slice(&mut buf).unwrap();
            assert_eq!(&buf[..n], b"request");
            assert_eq!(sock.recv_slice(&mut buf), Err(tcp::RecvError::Finished));
            assert_eq!(sock.send_slice(b"response"), Ok(8));
        }
    }

    /// An Accept whose caller went away must not take a connection nobody will serve: the
    /// connection stays queued for the next Accept. Covers an Accept that blocked before the
    /// handshake completed (it is replayed) and one that first runs after it.
    #[test]
    fn abandoned_accept_leaves_the_connection_for_the_next_accept() {
        use smoltcp::wire::TcpControl;
        for blocked in [true, false] {
            let mut c = PendingConnection::new();
            let (resp, reply) = crate::netcore::reply_pair();
            let abandoned = crate::netcore::Request {
                handle: None,
                command: TcpListenCommand::Accept { handle: c.listener }.into(),
                resp,
            };
            if blocked {
                c.stack.process_one_cmd(abandoned);
                assert_eq!(c.stack.blocked_commands.len(), 1, "accept blocks");
                drop(reply);
                // The handshake completes and the abandoned Accept is replayed.
                c.send(TcpControl::None, c.ack, &[]);
            } else {
                c.send(TcpControl::None, c.ack, &[]);
                drop(reply);
                c.stack.process_one_cmd(abandoned);
            }
            assert!(c.stack.blocked_commands.is_empty());
            assert!(
                matches!(c.accept(), Response::TcpListen(TcpListenResponse::Accepted { handle, .. })
                if handle == c.handle),
                "the next Accept must get the connection (blocked: {blocked})"
            );
        }
    }

    #[test]
    fn reset_with_unread_data_is_reclaimed_from_both_queues() {
        use smoltcp::wire::TcpControl;
        for accept_queue in [false, true] {
            let mut c = PendingConnection::new();
            c.send(TcpControl::None, c.ack, b"unread");
            if accept_queue {
                c.move_to_accept_queue();
            }
            // Advance sequence beyond the buffered request for an in-window reset.
            c.phy
                .tx
                .try_send(packet(TcpControl::Rst, 107, Some(c.ack), &[]))
                .unwrap();
            c.stack.poll_device_io(Instant::ZERO, &mut c.dev);
            // `prune_reset_half_open` now reclaims Closed unaccepted sockets even when unread
            // buffered data remains, and `poll_device_io` runs `drain_tcp_closes` synchronously.
            c.assert_reclaimed();
        }
    }

    #[test]
    fn locally_closed_unaccepted_sockets_are_reclaimed_in_every_closing_state() {
        use smoltcp::wire::TcpControl;
        for state in [
            tcp::State::FinWait1,
            tcp::State::FinWait2,
            tcp::State::Closing,
            tcp::State::TimeWait,
            tcp::State::LastAck,
        ] {
            for accept_queue in [false, true] {
                let mut c = PendingConnection::new();
                c.send(TcpControl::None, c.ack, &[]);
                if accept_queue {
                    c.move_to_accept_queue();
                }
                if state == tcp::State::LastAck {
                    c.send(TcpControl::Fin, c.ack, &[]);
                }
                c.stack
                    .socket_set
                    .get_mut::<tcp::Socket>(c.handle.slot)
                    .close();
                match state {
                    tcp::State::FinWait2 => c.send(TcpControl::None, c.ack.wrapping_add(1), &[]),
                    tcp::State::Closing => c.send(TcpControl::Fin, c.ack, &[]),
                    tcp::State::TimeWait => c.send(TcpControl::Fin, c.ack.wrapping_add(1), &[]),
                    _ => {}
                }
                assert_eq!(
                    c.stack.socket_set.get::<tcp::Socket>(c.handle.slot).state(),
                    state
                );
                c.assert_reclaimed();
            }
        }
    }

    #[test]
    fn accidental_active_open_in_half_open_queue_is_reclaimed() {
        let mut stack = Netstack::new(Config::default(), Instant::ZERO);
        assert!(stack.direct_set_ips([SERVER.into()]));
        let listener = register_listener(&mut stack, 80);
        let mut sock = stack.new_tcp_socket();
        sock.connect(stack.iface.context(), (CLIENT, 443), (SERVER, 1000))
            .unwrap();
        assert_eq!(sock.state(), tcp::State::SynSent);
        let handle = stack.add_socket(sock);
        let seq = stack.next_half_open_seq;
        stack.next_half_open_seq = stack.next_half_open_seq.wrapping_add(1);
        stack
            .tcp_listeners
            .get_mut(&listener)
            .unwrap()
            .half_open_queue
            .push_back((handle, seq));
        assert!(matches!(
            stack.process_tcp_listen(TcpListenCommand::Accept { handle: listener }, None),
            Response::WouldBlock { .. }
        ));
        stack.drain_tcp_closes(stack.next_orphan_sweep);
        assert!(!stack.socket_set.iter().any(|(h, _)| h == handle.slot));
    }

    #[test]
    fn post_644bda6_smoltcp_equal_weight_syn_does_not_kill_accept_queue() {
        fn connect_from(stack: &mut Netstack, remote: core::net::Ipv4Addr) -> SocketId {
            let mut sock = stack.new_tcp_socket();
            sock.connect(stack.iface.context(), (remote, 443), (SERVER, 1000))
                .unwrap();
            stack.add_socket(sock)
        }

        let mut stack = Netstack::new(
            Config {
                tcp_listen_backlog: 6,
                max_unaccepted_tcp_sockets: 6,
                ..Default::default()
            },
            Instant::ZERO,
        );
        assert!(stack.direct_set_ips([SERVER.into()]));
        let lh = register_listener(&mut stack, 80);
        let mut half_open = Vec::new();
        for ip in [
            core::net::Ipv4Addr::new(198, 51, 100, 1),
            core::net::Ipv4Addr::new(198, 51, 101, 1),
            core::net::Ipv4Addr::new(198, 51, 102, 1),
            core::net::Ipv4Addr::new(198, 51, 103, 1),
        ] {
            let h = connect_from(&mut stack, ip);
            let seq = stack.next_half_open_seq;
            stack.next_half_open_seq = stack.next_half_open_seq.wrapping_add(1);
            stack
                .tcp_listeners
                .get_mut(&lh)
                .unwrap()
                .half_open_queue
                .push_back((h, seq));
            half_open.push(h);
        }
        let mut accepted = Vec::new();
        for ip in [
            core::net::Ipv4Addr::new(203, 0, 113, 20),
            core::net::Ipv4Addr::new(203, 0, 113, 21),
        ] {
            let h = connect_from(&mut stack, ip);
            stack
                .tcp_listeners
                .get_mut(&lh)
                .unwrap()
                .accept_queue
                .push_back(h);
            accepted.push(h);
        }
        assert_eq!(queue_len(&stack, lh), 6);

        stack.enforce_listen_backlog(lh);
        assert_eq!(queue_len(&stack, lh), 5);
        assert!(
            stack.aborted_tcp_reap.contains(&half_open[0]),
            "forced half-open eviction must pick the oldest socket in the largest bucket"
        );
        assert!(
            accepted.iter().all(|h| stack
                .tcp_listeners
                .get(&lh)
                .unwrap()
                .accept_queue
                .contains(h)),
            "established accept_queue sockets must survive equal-weight SYN spread"
        );

        let mut stack2 = Netstack::new(
            Config {
                tcp_listen_backlog: 32,
                max_unaccepted_tcp_sockets: 6,
                ..Default::default()
            },
            Instant::ZERO,
        );
        assert!(stack2.direct_set_ips([SERVER.into()]));
        let lh2 = register_listener(&mut stack2, 81);
        let mut half_open2 = Vec::new();
        for ip in [
            core::net::Ipv4Addr::new(198, 51, 110, 1),
            core::net::Ipv4Addr::new(198, 51, 111, 1),
            core::net::Ipv4Addr::new(198, 51, 112, 1),
            core::net::Ipv4Addr::new(198, 51, 113, 1),
        ] {
            let mut sock = stack2.new_tcp_socket();
            sock.connect(stack2.iface.context(), (ip, 443), (SERVER, 1000))
                .unwrap();
            let h = stack2.add_socket(sock);
            let seq = stack2.next_half_open_seq;
            stack2.next_half_open_seq = stack2.next_half_open_seq.wrapping_add(1);
            stack2
                .tcp_listeners
                .get_mut(&lh2)
                .unwrap()
                .half_open_queue
                .push_back((h, seq));
            half_open2.push(h);
        }
        let mut accepted2 = Vec::new();
        for ip in [
            core::net::Ipv4Addr::new(203, 0, 113, 30),
            core::net::Ipv4Addr::new(203, 0, 113, 31),
        ] {
            let mut sock = stack2.new_tcp_socket();
            sock.connect(stack2.iface.context(), (ip, 443), (SERVER, 1000))
                .unwrap();
            let h = stack2.add_socket(sock);
            stack2
                .tcp_listeners
                .get_mut(&lh2)
                .unwrap()
                .accept_queue
                .push_back(h);
            accepted2.push(h);
        }
        stack2.enforce_global_unaccepted_backlog();
        assert_eq!(half_open2.len(), 4);
        assert!(
            half_open2
                .iter()
                .any(|h| stack2.aborted_tcp_reap.contains(h)),
            "global cap over half must force half-open eviction"
        );
        assert!(
            accepted2.iter().all(|h| stack2
                .tcp_listeners
                .get(&lh2)
                .unwrap()
                .accept_queue
                .contains(h)),
            "global forced half-open eviction must preserve accept_queue"
        );
        let _ = &half_open;
        let _ = &accepted;
    }

    /// A client RST during the handshake sends smoltcp's half-open socket back to `LISTEN`. It
    /// must be removed, not left as a second, untracked listener on the port: that socket would
    /// complete the next client's handshake and no `Accept` would ever return it.
    #[test]
    fn reset_half_open_socket_does_not_capture_the_next_connection() {
        use core::net::{IpAddr, Ipv4Addr};

        use bytes::Bytes;
        use smoltcp::{
            phy::{ChecksumCapabilities, Medium},
            wire::{
                IpProtocol, Ipv4Packet, Ipv4Repr, TcpControl, TcpPacket, TcpRepr, TcpSeqNumber,
            },
        };

        use crate::netcore::{Pipe, PipeDev};

        const CLIENT: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
        const SERVER: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
        fn segment(src_port: u16, control: TcpControl, seq: u32, ack: Option<u32>) -> Bytes {
            let tcp = TcpRepr {
                src_port,
                dst_port: 80,
                control,
                seq_number: TcpSeqNumber(seq as i32),
                ack_number: ack.map(|a| TcpSeqNumber(a as i32)),
                window_len: 65535,
                window_scale: None,
                max_seg_size: None,
                sack_permitted: false,
                sack_ranges: [None; 3],
                timestamp: None,
                payload: &[],
            };
            let ip = Ipv4Repr {
                src_addr: CLIENT,
                dst_addr: SERVER,
                next_header: IpProtocol::Tcp,
                payload_len: tcp.buffer_len(),
                hop_limit: 64,
            };
            let caps = ChecksumCapabilities::default();
            let mut buf = alloc::vec![0u8; ip.buffer_len() + tcp.buffer_len()];
            ip.emit(&mut Ipv4Packet::new_unchecked(&mut buf[..]), &caps);
            tcp.emit(
                &mut TcpPacket::new_unchecked(&mut buf[ip.buffer_len()..]),
                &CLIENT.into(),
                &SERVER.into(),
                &caps,
            );
            Bytes::from(buf)
        }
        /// The server's sequence number from the next segment it sent.
        fn server_seq(phy: &Pipe) -> u32 {
            let pkt = phy.rx.try_recv().expect("server segment");
            let ip = Ipv4Packet::new_checked(&pkt[..]).unwrap();
            TcpPacket::new_checked(ip.payload()).unwrap().seq_number().0 as u32
        }

        let mut stack = Netstack::new(Config::default(), Instant::ZERO);
        assert!(stack.direct_set_ips([IpAddr::V4(SERVER)]));
        let lh = register_listener(&mut stack, 80);
        let (net, phy) = Pipe::unbounded();
        let mut dev = PipeDev {
            pipe: net,
            medium: Medium::Ip,
            mtu: 1500,
        };

        // Client A: SYN, then RST before completing the handshake.
        phy.tx
            .try_send(segment(1000, TcpControl::Syn, 100, None))
            .unwrap();
        stack.poll_device_io(Instant::ZERO, &mut dev);
        let _ = server_seq(&phy);
        phy.tx
            .try_send(segment(1000, TcpControl::Rst, 101, None))
            .unwrap();
        stack.poll_device_io(Instant::ZERO, &mut dev);

        let listening = stack
            .socket_set
            .iter()
            .filter_map(|(_, s)| <tcp::Socket as smoltcp::socket::AnySocket>::downcast(s))
            .filter(|s| s.state() == tcp::State::Listen)
            .count();
        assert_eq!(
            listening, 1,
            "a reset half-open socket must not stay listening"
        );

        // Client B connects normally and must be the connection `Accept` returns.
        phy.tx
            .try_send(segment(2000, TcpControl::Syn, 500, None))
            .unwrap();
        stack.poll_device_io(Instant::ZERO, &mut dev);
        let isn = server_seq(&phy);
        phy.tx
            .try_send(segment(
                2000,
                TcpControl::None,
                501,
                Some(isn.wrapping_add(1)),
            ))
            .unwrap();
        stack.poll_device_io(Instant::ZERO, &mut dev);
        match stack.process_tcp_listen(TcpListenCommand::Accept { handle: lh }, None) {
            Response::TcpListen(TcpListenResponse::Accepted { remote, .. }) => {
                assert_eq!(remote, SocketAddr::from((CLIENT, 2000)));
            }
            other => panic!("client B's connection must be accepted, got {other:?}"),
        }
    }

    #[test]
    fn p1_4_global_unaccepted_backlog_caps_multi_listener_syn_flood_and_reaps_closed() {
        let mut stack = Netstack::new(
            Config {
                tcp_listen_backlog: 32,
                max_unaccepted_tcp_sockets: 16,
                ..Default::default()
            },
            Instant::ZERO,
        );
        assert_eq!(
            stack.ingress_budget(),
            Some(crate::netcore::DEFAULT_INGRESS_BUDGET),
            "Netstack::new must install a bounded default ingress budget"
        );

        let listeners: Vec<ListenerHandle> = (0..8u16)
            .map(|i| register_listener(&mut stack, 9000 + i))
            .collect();

        // Simulate a multi-port SYN sweep queuing 6 half-open sockets across each of 8 listeners
        // (48 > global cap 16). Enforcing the global backlog + mid-poll reap must shed down below
        // 16 and immediately free the aborted `Closed` sockets from `socket_set`.
        for &lh in &listeners {
            fill_half_open(&mut stack, lh, 6);
            stack.enforce_global_unaccepted_backlog();
            stack.reap_closed_pending_tcp();
        }
        let total_queued: usize = listeners.iter().map(|&lh| queue_len(&stack, lh)).sum();
        assert!(
            total_queued < 16,
            "global unaccepted backlog ({total_queued}) must stay below max_unaccepted_tcp_sockets (16)"
        );
        assert!(
            stack.pending_tcp_closes.is_empty(),
            "reap_closed_pending_tcp must free aborted victims immediately"
        );
        assert!(
            stack.aborted_tcp_reap.len() <= crate::netcore::MAX_PENDING_TCP_CLOSES,
            "aborted_tcp_reap must stay bounded by MAX_PENDING_TCP_CLOSES"
        );
        assert_eq!(stack.aborted_tcp_reap.len(), 33);
        stack.drain_aborted_tcp_reap();
        assert!(stack.aborted_tcp_reap.is_empty());
        // Only the 8 active LISTEN sockets + `total_queued` half-open sockets remain in `socket_set`.
        assert_eq!(stack.socket_set.iter().count(), 8 + total_queued);
    }

    #[test]
    fn post_35f8b10_global_backlog_sheds_globally_oldest_seq_not_deepest_queue() {
        let mut stack = Netstack::new(
            Config {
                tcp_listen_backlog: 16,
                max_unaccepted_tcp_sockets: 4,
                ..Default::default()
            },
            Instant::ZERO,
        );
        let l_old = register_listener(&mut stack, 9100);
        let l_deep = register_listener(&mut stack, 9101);
        let oldest = fill_half_open(&mut stack, l_old, 2);
        let _newer = fill_half_open(&mut stack, l_deep, 2);
        stack.enforce_global_unaccepted_backlog();
        assert_eq!(
            stack.tcp_listeners[&l_old].half_open_queue.len(),
            1,
            "when neither listener exceeds fair share, globally oldest half-open socket is shed"
        );
        assert_eq!(stack.tcp_listeners[&l_deep].half_open_queue.len(), 2);
        assert!(stack.aborted_tcp_reap.contains(&oldest[0]));
    }

    #[test]
    fn post_44e71b3_established_promoted_and_fair_share_protects_low_depth_listener() {
        let mut stack = Netstack::new(
            Config {
                tcp_listen_backlog: 16,
                max_unaccepted_tcp_sockets: 4,
                ..Default::default()
            },
            Instant::ZERO,
        );
        let l_old = register_listener(&mut stack, 9110);
        let l_deep = register_listener(&mut stack, 9111);
        let _quiet = fill_half_open(&mut stack, l_old, 1);
        let deep = fill_half_open(&mut stack, l_deep, 3);
        stack.enforce_global_unaccepted_backlog();
        assert_eq!(
            stack.tcp_listeners[&l_old].half_open_queue.len(),
            1,
            "low-depth listener at or below fair share must be protected from deeper listener"
        );
        assert_eq!(stack.tcp_listeners[&l_deep].half_open_queue.len(), 2);
        assert!(stack.aborted_tcp_reap.contains(&deep[0]));

        let mut est_sock = stack.new_tcp_socket();
        est_sock.abort();
        let closed_h = stack.add_socket(est_sock);
        stack
            .tcp_listeners
            .get_mut(&l_old)
            .unwrap()
            .half_open_queue
            .push_back((closed_h, 99));
        stack.prune_reset_half_open(l_old);
        assert!(
            stack.tcp_listeners[&l_old]
                .half_open_queue
                .iter()
                .all(|&(h, _)| h != closed_h),
            "closed socket in half_open_queue must be reaped by prune_reset_half_open"
        );
        assert!(
            !stack.socket_set.iter().any(|(s, _)| s == closed_h.slot),
            "closed socket in half_open_queue must be removed immediately"
        );
    }

    #[test]
    fn post_d1d7da5_accept_queue_closed_pruned_and_fair_share_sheds_deep_accept_queue() {
        let mut stack = Netstack::new(
            Config {
                max_unaccepted_tcp_sockets: 4,
                ..Config::default()
            },
            Instant::ZERO,
        );
        let l_quiet = register_listener(&mut stack, 9200);
        let l_flood = register_listener(&mut stack, 9201);
        // Push 3 sockets into `l_flood.accept_queue` and 1 into `l_quiet.half_open_queue` (`ho_total == 1`).
        let _q = fill_half_open(&mut stack, l_quiet, 1);
        let mut flood_acc = alloc::vec::Vec::new();
        for _ in 0..3 {
            let s = stack.new_tcp_socket();
            let h = stack.add_socket(s);
            stack
                .tcp_listeners
                .get_mut(&l_flood)
                .unwrap()
                .accept_queue
                .push_back(h);
            flood_acc.push(h);
        }
        // Balanced phase-aware shedding: `l_flood` holds 3 of 4 global slots in `accept_queue`
        // (above listener fair share `4 / 2 = 2`) while `l_quiet` holds only 1 half-open handshake,
        // so `l_flood.accept_queue[0]` is evicted instead of starving `l_quiet`.
        stack.enforce_global_unaccepted_backlog();
        assert_eq!(stack.tcp_listeners[&l_quiet].half_open_queue.len(), 1);
        assert_eq!(stack.tcp_listeners[&l_flood].accept_queue.len(), 2);
        assert!(stack.aborted_tcp_reap.contains(&flood_acc[0]));

        // A 4th accept_queue entry sheds `flood_acc[1]` while still protecting `l_quiet`'s sole SYN.
        let s4 = stack.new_tcp_socket();
        let h4 = stack.add_socket(s4);
        stack
            .tcp_listeners
            .get_mut(&l_flood)
            .unwrap()
            .accept_queue
            .push_back(h4);
        stack.enforce_global_unaccepted_backlog();
        assert_eq!(stack.tcp_listeners[&l_quiet].half_open_queue.len(), 1);
        assert_eq!(stack.tcp_listeners[&l_flood].accept_queue.len(), 2);
        assert!(stack.aborted_tcp_reap.contains(&flood_acc[1]));

        // Closed socket with no unread data in accept_queue is reclaimed by prune_reset_half_open.
        let mut dead = stack.new_tcp_socket();
        dead.abort();
        let dead_h = stack.add_socket(dead);
        stack
            .tcp_listeners
            .get_mut(&l_quiet)
            .unwrap()
            .accept_queue
            .push_back(dead_h);
        stack.prune_reset_half_open(l_quiet);
        assert!(!stack.tcp_listeners[&l_quiet].accept_queue.contains(&dead_h));
        assert!(
            !stack.socket_set.iter().any(|(s, _)| s == dead_h.slot),
            "closed socket in accept_queue must be removed immediately"
        );
    }

    /// Connect a fresh socket from `(remote, port)` and queue it on `lh`'s half-open queue,
    /// returning its handle. Unlike `fill_half_open`, the socket has a real remote endpoint so
    /// backlog shedding can bucket it by source address; distinct `port`s keep same-IP sockets
    /// from colliding on one 4-tuple while sharing a source bucket.
    fn connect_half_open(
        stack: &mut Netstack,
        lh: ListenerHandle,
        remote: core::net::Ipv4Addr,
        port: u16,
    ) -> SocketId {
        let mut sock = stack.new_tcp_socket();
        sock.connect(stack.iface.context(), (remote, port), (SERVER, 1000))
            .unwrap();
        let h = stack.add_socket(sock);
        let seq = stack.next_half_open_seq;
        stack.next_half_open_seq = stack.next_half_open_seq.wrapping_add(1);
        stack
            .tcp_listeners
            .get_mut(&lh)
            .unwrap()
            .half_open_queue
            .push_back((h, seq));
        h
    }

    /// Connect a fresh socket from `(remote, port)` and queue it on `lh`'s accept queue, returning
    /// its handle, so backlog shedding can bucket established connections by source address.
    fn connect_accepted(
        stack: &mut Netstack,
        lh: ListenerHandle,
        remote: core::net::Ipv4Addr,
        port: u16,
    ) -> SocketId {
        let mut sock = stack.new_tcp_socket();
        sock.connect(stack.iface.context(), (remote, port), (SERVER, 1000))
            .unwrap();
        let h = stack.add_socket(sock);
        stack
            .tcp_listeners
            .get_mut(&lh)
            .unwrap()
            .accept_queue
            .push_back(h);
        h
    }

    /// A single attacker source bucket of 2 half-open sockets plus 5 established in one /24
    /// bucket and 1 in another: the old code's `ho_fair_share = ho_len` (2) never sheds ho while
    /// its `acc_fair_share = 8/2 = 4` sheds the 5-bucket of established connections; the fixed
    /// share `(8/2)/(1+2) = 1` sheds the attacker instead.
    #[test]
    fn single_listener_ho_bucket_over_total_bucket_share_sheds_attacker_not_established() {
        let mut stack = Netstack::new(
            Config {
                tcp_listen_backlog: 8,
                ..Default::default()
            },
            Instant::ZERO,
        );
        assert!(stack.direct_set_ips([SERVER.into()]));
        let lh = register_listener(&mut stack, 9300);
        let ho = connect_half_open(
            &mut stack,
            lh,
            core::net::Ipv4Addr::new(198, 51, 120, 1),
            2000,
        );
        let ho2 = connect_half_open(
            &mut stack,
            lh,
            core::net::Ipv4Addr::new(198, 51, 120, 1),
            2001,
        );
        // 5 established in one source /24 bucket (same IP, distinct ports) + 1 in another /24.
        let mut acc = Vec::new();
        for port in 3000..3005 {
            acc.push(connect_accepted(
                &mut stack,
                lh,
                core::net::Ipv4Addr::new(203, 0, 113, 40),
                port,
            ));
        }
        acc.push(connect_accepted(
            &mut stack,
            lh,
            core::net::Ipv4Addr::new(203, 0, 114, 40),
            3005,
        ));
        assert_eq!(queue_len(&stack, lh), 8);

        stack.enforce_listen_backlog(lh);

        assert_eq!(
            stack.tcp_listeners[&lh].half_open_queue.len(),
            1,
            "the attacker half-open bucket (2 > fair share 1) must be shed"
        );
        assert!(
            stack.aborted_tcp_reap.contains(&ho) || stack.aborted_tcp_reap.contains(&ho2),
            "the shed socket must come from the over-share half-open bucket"
        );
        assert!(
            acc.iter()
                .all(|h| stack.tcp_listeners[&lh].accept_queue.contains(h)),
            "established connections must survive a below-half half-open backlog"
        );
    }

    /// With a single accept-queue hog (`max_acc_cnt > backlog/2`), the backlog sheds the hog's
    /// established sockets instead of a legitimate lone SYN: a legit half-open entry must never be
    /// evicted by an accept hog that holds more than half the backlog in one source bucket.
    #[test]
    fn single_listener_accept_queue_hog_sheds_accepted_not_legit_syn() {
        let mut stack = Netstack::new(
            Config {
                tcp_listen_backlog: 6,
                ..Default::default()
            },
            Instant::ZERO,
        );
        assert!(stack.direct_set_ips([SERVER.into()]));
        let lh = register_listener(&mut stack, 9301);
        let syn = connect_half_open(
            &mut stack,
            lh,
            core::net::Ipv4Addr::new(198, 51, 130, 1),
            4000,
        );
        let mut acc = Vec::new();
        for port in 5000..5005 {
            acc.push(connect_accepted(
                &mut stack,
                lh,
                core::net::Ipv4Addr::new(203, 0, 113, 50),
                port,
            ));
        }
        assert_eq!(queue_len(&stack, lh), 6);

        stack.enforce_listen_backlog(lh);

        assert_eq!(
            stack.tcp_listeners[&lh].half_open_queue.len(),
            1,
            "a lone legitimate SYN must not be evicted by an accept-queue hog"
        );
        assert_eq!(
            stack.tcp_listeners[&lh]
                .half_open_queue
                .front()
                .map(|&(h, _)| h),
            Some(syn),
            "the surviving half-open entry must be the original SYN"
        );
        assert_eq!(
            stack.tcp_listeners[&lh].accept_queue.len(),
            4,
            "the hog (5 of 6 slots in one bucket) must shed one established socket"
        );
        assert!(
            acc.iter().any(|h| stack.aborted_tcp_reap.contains(h)),
            "the shed socket must come from the hog's accept bucket"
        );
    }

    /// With `0 < ho_len <= backlog/2` spread evenly and no accept hog, the backlog sheds the
    /// oldest half-open socket and never touches established connections.
    #[test]
    fn single_listener_below_half_no_hog_sheds_oldest_ho_and_protects_all_accepted() {
        let mut stack = Netstack::new(
            Config {
                tcp_listen_backlog: 6,
                ..Default::default()
            },
            Instant::ZERO,
        );
        assert!(stack.direct_set_ips([SERVER.into()]));
        let lh = register_listener(&mut stack, 9302);
        let ho0 = connect_half_open(
            &mut stack,
            lh,
            core::net::Ipv4Addr::new(198, 51, 140, 1),
            6000,
        );
        let _ho1 = connect_half_open(
            &mut stack,
            lh,
            core::net::Ipv4Addr::new(198, 51, 141, 1),
            6001,
        );
        let mut acc = Vec::new();
        for (ip, port) in [
            (core::net::Ipv4Addr::new(203, 0, 113, 60), 7000),
            (core::net::Ipv4Addr::new(203, 0, 114, 60), 7001),
            (core::net::Ipv4Addr::new(203, 0, 115, 60), 7002),
            (core::net::Ipv4Addr::new(203, 0, 116, 60), 7003),
        ] {
            acc.push(connect_accepted(&mut stack, lh, ip, port));
        }
        assert_eq!(queue_len(&stack, lh), 6);

        stack.enforce_listen_backlog(lh);

        assert_eq!(
            stack.tcp_listeners[&lh].half_open_queue.len(),
            1,
            "below-half spread: shed the oldest half-open"
        );
        assert!(
            stack.aborted_tcp_reap.contains(&ho0),
            "the oldest half-open socket is the victim"
        );
        assert!(
            acc.iter()
                .all(|h| stack.tcp_listeners[&lh].accept_queue.contains(h)),
            "no accept hog: established connections must all survive"
        );
    }

    /// Multi-listener dilution: half-open-only listeners must not count toward the per-listener
    /// accept share. With 6 half-open-only listeners and 2 accept-holding listeners under a global
    /// cap of 16, the accept share is 16/(2+1) = 5, so listeners holding 5 established connections
    /// are at (not above) share and the globally-oldest half-open SYN is shed instead.
    #[test]
    fn global_backlog_ho_only_listeners_do_not_dilute_accept_listener_share() {
        let mut stack = Netstack::new(
            Config {
                tcp_listen_backlog: 32,
                max_unaccepted_tcp_sockets: 16,
                ..Default::default()
            },
            Instant::ZERO,
        );
        let ho_listeners: Vec<ListenerHandle> = (0..6u16)
            .map(|i| register_listener(&mut stack, 9400 + i))
            .collect();
        for &lh in &ho_listeners {
            fill_half_open(&mut stack, lh, 1);
        }
        let acc_listeners: Vec<ListenerHandle> = (0..2u16)
            .map(|i| register_listener(&mut stack, 9500 + i))
            .collect();
        let mut acc = Vec::new();
        for &lh in &acc_listeners {
            for _ in 0..5 {
                let s = stack.new_tcp_socket();
                let h = stack.add_socket(s);
                stack
                    .tcp_listeners
                    .get_mut(&lh)
                    .unwrap()
                    .accept_queue
                    .push_back(h);
                acc.push((lh, h));
            }
        }
        let total: usize = stack
            .tcp_listeners
            .values()
            .map(|l| l.half_open_queue.len() + l.accept_queue.len())
            .sum();
        assert_eq!(total, 16);

        stack.enforce_global_unaccepted_backlog();

        for (lh, h) in &acc {
            assert!(
                stack.tcp_listeners[lh].accept_queue.contains(h),
                "established connections must survive a half-open-only listener sweep"
            );
        }
        assert_eq!(
            ho_listeners
                .iter()
                .map(|&lh| stack.tcp_listeners[&lh].half_open_queue.len())
                .sum::<usize>(),
            5,
            "the shed socket must be a half-open SYN, not an established connection"
        );
    }

    /// Global bucket-level share: a single attacker bucket of 4 half-open sockets (at a global cap
    /// of 16) exceeds its total-bucket fair share of 2 and is shed instead of any of the 12
    /// established connections spread across three buckets.
    #[test]
    fn global_backlog_ho_bucket_share_sheds_attacker_not_established() {
        let mut stack = Netstack::new(
            Config {
                tcp_listen_backlog: 32,
                max_unaccepted_tcp_sockets: 16,
                ..Default::default()
            },
            Instant::ZERO,
        );
        assert!(stack.direct_set_ips([SERVER.into()]));
        let lh = register_listener(&mut stack, 9600);
        let mut ho = Vec::new();
        for port in 8000..8004 {
            ho.push(connect_half_open(
                &mut stack,
                lh,
                core::net::Ipv4Addr::new(198, 51, 150, 1),
                port,
            ));
        }
        // 12 established: 7 + 3 + 2 across three source /24 buckets.
        let mut acc = Vec::new();
        for port in 9000..9007 {
            acc.push(connect_accepted(
                &mut stack,
                lh,
                core::net::Ipv4Addr::new(203, 0, 113, 70),
                port,
            ));
        }
        for port in 9000..9003 {
            acc.push(connect_accepted(
                &mut stack,
                lh,
                core::net::Ipv4Addr::new(203, 0, 114, 70),
                port,
            ));
        }
        for port in 9000..9002 {
            acc.push(connect_accepted(
                &mut stack,
                lh,
                core::net::Ipv4Addr::new(203, 0, 115, 70),
                port,
            ));
        }
        assert_eq!(queue_len(&stack, lh), 16);

        stack.enforce_global_unaccepted_backlog();

        assert_eq!(
            stack.tcp_listeners[&lh].half_open_queue.len(),
            3,
            "the attacker half-open bucket (4 > share 2) must be shed"
        );
        assert!(
            ho.iter().any(|h| stack.aborted_tcp_reap.contains(h)),
            "the shed socket must come from the attacker's half-open bucket"
        );
        assert!(
            acc.iter()
                .all(|h| stack.tcp_listeners[&lh].accept_queue.contains(h)),
            "established connections must all survive"
        );
    }

    #[test]
    fn post_d4ccb32_ipv6_tailscale_ula_uses_128_buckets() {
        let a: core::net::IpAddr = "fd7a:115c:a1e0::1".parse().unwrap();
        let b: core::net::IpAddr = "fd7a:115c:a1e0::2".parse().unwrap();
        assert_eq!(Netstack::tcp_backlog_src_bucket(a), a);
        assert_eq!(Netstack::tcp_backlog_src_bucket(b), b);
        assert_ne!(
            Netstack::tcp_backlog_src_bucket(a),
            Netstack::tcp_backlog_src_bucket(b)
        );
        let pub1: core::net::IpAddr = "2001:db8:1::1".parse().unwrap();
        let pub2: core::net::IpAddr = "2001:db8:1::2".parse().unwrap();
        assert_eq!(
            Netstack::tcp_backlog_src_bucket(pub1),
            Netstack::tcp_backlog_src_bucket(pub2)
        );
    }
}
