use core::time::Duration;

/// Netstack configuration.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Config {
    /// Capacity of the command channel.
    ///
    /// If `None` (the default), the channel is unbounded. That does not let commands pile up
    /// without limit: every `request` waits for its own response, so the commands in flight are
    /// bounded by the number of outstanding socket operations (about two per socket). A bound only
    /// matters for the fire-and-forget teardown commands (`Close` on drop, TCP `ShutdownWrite`),
    /// which cannot wait for space, so a full bounded channel drops them: a peer then never gets
    /// its FIN, and the socket lingers until the idle timeout reaps it.
    pub command_channel_capacity: Option<usize>,

    /// Maximum transmission unit of the underlying net device.
    pub mtu: usize,

    /// Assign the IPv4 and IPv6 loopback addresses to the interface.
    pub loopback: bool,

    /// The default size of buffer allocated for each UDP socket created.
    pub udp_buffer_size: usize,
    /// The default number of pending messages supported for each UDP socket created.
    pub udp_message_count: usize,

    /// The default size of buffer allocated (for both the rx and tx half) of each TCP socket
    /// created.
    ///
    /// This sizes the smoltcp send/receive window *per direction* — each socket allocates one
    /// buffer of this size for rx and another for tx, so a socket consumes roughly `2 ×
    /// tcp_buffer_size`. smoltcp 0.14 advertises RFC 7323 window scaling from this buffer size.
    /// Defaults to `64 KiB` per direction (`~128 KiB` per socket) so baseline memory stays compact;
    /// the forwarder netstack raises unconfigured deployments to `128 KiB` per direction (`~256 KiB`
    /// per socket, `win_shift = 1`), and memory-constrained exit nodes can explicitly pass
    /// `Some(64 * 1024)` (or smaller) to cap worst-case buffer memory.
    pub tcp_buffer_size: usize,

    /// TCP keep-alive probe interval applied to every TCP socket. When set, smoltcp sends a
    /// keep-alive probe after this much idle time, which (together with [`tcp_timeout`]) lets an
    /// idle or silently-dead connection be reaped instead of pinned forever.
    ///
    /// `None` disables keep-alive (smoltcp's default), which — combined with no timeout — means a
    /// peer that completes a handshake then goes silent holds its socket (and its ~`2 ×
    /// tcp_buffer_size` buffers) indefinitely. Defaults to 60s, comparable to Go's TCP keep-alive.
    ///
    /// [`tcp_timeout`]: Self::tcp_timeout
    pub tcp_keep_alive_interval: Option<Duration>,

    /// TCP timeout applied to every TCP socket — the socket aborts the connection if the remote
    /// fails to respond within this duration to a connect, to in-flight transmit data, or to a
    /// keep-alive probe (see smoltcp `Socket::set_timeout`). This is the backstop that actually
    /// reclaims a half-open or idle-but-dead connection: without it, smoltcp's `timed_out()` is
    /// always false and the socket lingers until the peer happens to send something.
    ///
    /// `None` disables the timeout (smoltcp's default — the leak described above). Defaults to
    /// 120s, comparable to a TCP user-timeout. Should be larger than [`tcp_keep_alive_interval`] so
    /// a probe has time to be answered before the timeout fires.
    ///
    /// [`tcp_keep_alive_interval`]: Self::tcp_keep_alive_interval
    pub tcp_timeout: Option<Duration>,

    /// Maximum number of not-yet-accepted connections per TCP listener — the sum of half-open
    /// (`SYN-RECEIVED`) and established-but-unaccepted sockets. When a listener is at this bound and
    /// a new connection arrives, the oldest **half-open** socket is aborted (RST) to make room;
    /// once no half-open remain, the oldest **established-but-unaccepted** socket is shed instead.
    /// This stops a SYN/handshake flood growing the per-listener queues (and the global socket set)
    /// without limit. Mirrors the accept-backlog bound a kernel / gVisor `tcpip` enforces.
    ///
    /// Defaults to 128. A value of `0` is treated as `1` (the backlog cannot be disabled — an
    /// unbounded accept queue is the exhaustion this knob exists to prevent); raise it for a
    /// high-fan-in listener, but note each queued half-open still holds a full `2 ×
    /// tcp_buffer_size` allocation, so a large backlog × the buffer size is the worst-case pin.
    pub tcp_listen_backlog: usize,

    /// Global ceiling on total not-yet-accepted TCP connections (half-open `SYN-RECEIVED` +
    /// established-but-unaccepted) summed across *all* active TCP listeners on this stack.
    ///
    /// Caps aggregate memory pinned by multi-port SYN floods (e.g. when up to 1,024 on-demand
    /// forwarder listeners exist simultaneously, preventing `1,024 × tcp_listen_backlog × 2 ×
    /// tcp_buffer_size` multi-GiB expansion before application `accept()` backpressure runs).
    /// Defaults to `512` (treated as `>= 1`).
    pub max_unaccepted_tcp_sockets: usize,

    /// Ceiling on TCP sockets awaiting graceful `FIN` teardown (`pending_tcp_closes`) or deferred
    /// post-egress `RST` reclamation (`aborted_tcp_reap`) on this stack (`[H-06]`, `[M-06]`).
    ///
    /// Partitioned across shards by sharded forwarders so `N` shards never multiply lingering
    /// `FinWait1` socket memory by `N`. Defaults to `512` (treated as `>= 1`).
    pub max_pending_tcp_closes: usize,

    /// The default size of buffer allocated for each raw socket.
    pub raw_buffer_size: usize,
    /// The default number of pending messages supported for each raw socket.
    pub raw_message_count: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            command_channel_capacity: None,

            mtu: 1500,

            loopback: false,

            udp_buffer_size: 1024 * 4,
            udp_message_count: 32,

            tcp_buffer_size: 1024 * 64,

            tcp_keep_alive_interval: Some(Duration::from_secs(60)),
            tcp_timeout: Some(Duration::from_secs(120)),
            tcp_listen_backlog: 128,
            max_unaccepted_tcp_sockets: 512,
            max_pending_tcp_closes: crate::netcore::MAX_PENDING_TCP_CLOSES,

            raw_buffer_size: 1024 * 4,
            raw_message_count: 32,
        }
    }
}
