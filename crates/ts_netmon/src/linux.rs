//! Linux `AF_NETLINK` (`NETLINK_ROUTE`) link-change watcher backend.

use std::io::{self, ErrorKind};
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::sync::{mpsc, watch};

use crate::linux_parse::{
    AF_INET, AF_INET6, AF_UNSPEC, IFADDRMSG_HDRLEN, IFINFOMSG_HDRLEN, NLM_F_DUMP, NLM_F_DUMP_INTR,
    NLM_F_REQUEST, NLMSG_DONE, NLMSG_ERROR, NLMSG_HDRLEN, NLMSG_NOOP, NetlinkStateFilter,
    RTM_GETADDR, RTM_GETLINK, RTM_GETROUTE, RTMSG_HDRLEN, parse_nlmsgs, read_i32_ne,
};
use crate::{
    CHANNEL_BOUND, DEBOUNCE_MAX_WAIT, DEBOUNCE_SETTLE, LinkChangeEvent, LinkMonitor,
    LinkMonitorHandle, debounce,
};

const SEED_TIMEOUT: Duration = Duration::from_millis(500);
const INITIAL_RX_BUF_CAP: usize = 32 * 1024;
const MAX_NETLINK_PACKET: usize = 1024 * 1024;
const MAX_DISCARDED_PACKETS: usize = 256;
const MAX_DUMP_FRAMES: usize = 8192;
const MAX_DUMP_RETRIES: usize = 3;
const MAX_PACKETS_PER_TURN: usize = 64;
const MAX_INITIAL_DRAIN_PACKETS: usize = 1024;
const MULTICAST_RCVBUF_BYTES: libc::c_int = 262_144;
const NETLINK_GROUPS: u32 = libc::RTMGRP_LINK as u32
    | libc::RTMGRP_IPV4_IFADDR as u32
    | libc::RTMGRP_IPV4_ROUTE as u32
    | libc::RTMGRP_IPV6_IFADDR as u32
    | libc::RTMGRP_IPV6_ROUTE as u32;

/// Native Linux [`LinkMonitor`] backed by an `AF_NETLINK` (`NETLINK_ROUTE`) multicast socket.
///
/// Binds multicast groups first, seeds link/address/default-route tables via initial dumps on the
/// blocking pool so periodic IPv6 RA refreshes do not fire false transitions and callers never block,
/// and filters out internal `keel*` / `tailscale*` / container interfaces plus `table 5280` routes
/// to prevent self-trigger loops.
#[derive(Debug, Default, Clone)]
pub struct LinuxLinkMonitor {
    ignore_if_name: Option<String>,
}

impl LinuxLinkMonitor {
    /// Construct a Linux netlink link monitor ignoring traffic/routes on `ignore_if_name` (alongside
    /// loopback, `keel*`, `tailscale*`, `utun*`, and container virtual bridges).
    pub fn new(ignore_if_name: Option<String>) -> Self {
        Self { ignore_if_name }
    }
}

fn open_netlink_socket(nonblocking: bool, groups: u32) -> io::Result<(OwnedFd, u32)> {
    let flags =
        libc::SOCK_RAW | libc::SOCK_CLOEXEC | if nonblocking { libc::SOCK_NONBLOCK } else { 0 };
    // SAFETY: Creating a fresh AF_NETLINK / NETLINK_ROUTE socket with SOCK_CLOEXEC.
    let raw_fd = unsafe { libc::socket(libc::AF_NETLINK, flags, libc::NETLINK_ROUTE) };
    if raw_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw_fd >= 0` is a freshly created fd owned uniquely here.
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    // SAFETY: `sockaddr_nl` is a POD struct; zeroing initializes `nl_pad` portably.
    let mut addr: libc::sockaddr_nl = unsafe { core::mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    addr.nl_pid = 0;
    addr.nl_groups = groups;

    // SAFETY: `addr` is properly initialized for `size_of::<sockaddr_nl>()` bytes.
    let rc = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            core::ptr::from_ref(&addr).cast::<libc::sockaddr>(),
            core::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: POD struct populated by `getsockname`.
    let mut bound: libc::sockaddr_nl = unsafe { core::mem::zeroed() };
    let mut bound_len = core::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
    // SAFETY: `bound` and `bound_len` match `sockaddr_nl`.
    if unsafe {
        libc::getsockname(
            fd.as_raw_fd(),
            core::ptr::from_mut(&mut bound).cast::<libc::sockaddr>(),
            &mut bound_len,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if (bound_len as usize) < core::mem::size_of::<libc::sockaddr_nl>()
        || bound.nl_family != libc::AF_NETLINK as libc::sa_family_t
        || (groups == 0 && bound.nl_pid == 0)
    {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "netlink getsockname returned invalid local address",
        ));
    }

    // SAFETY: `c_int` value valid for `SO_RCVBUF`.
    unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            core::ptr::from_ref(&MULTICAST_RCVBUF_BYTES).cast::<libc::c_void>(),
            core::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }

    Ok((fd, bound.nl_pid))
}

fn shrink_rx_buf(rx_buf: &mut Vec<u8>) {
    if rx_buf.capacity() > INITIAL_RX_BUF_CAP {
        rx_buf.truncate(INITIAL_RX_BUF_CAP);
        rx_buf.shrink_to(INITIAL_RX_BUF_CAP);
    }
    if rx_buf.len() < INITIAL_RX_BUF_CAP {
        rx_buf.resize(INITIAL_RX_BUF_CAP, 0);
    }
}

/// Receive one kernel-originated Netlink datagram non-blockingly using `MSG_PEEK | MSG_TRUNC` so
/// large SR-IOV link dumps never truncate and spoofed non-kernel (`nl_pid != 0`) or oversized
/// frames are drained cleanly.
fn recv_kernel_packet_nonblock(fd: &OwnedFd, rx_buf: &mut Vec<u8>) -> io::Result<Option<usize>> {
    // SAFETY: Zeroed POD `sockaddr_nl` for sender identity inspection.
    let mut peek_peer: libc::sockaddr_nl = unsafe { core::mem::zeroed() };
    let mut peek_len = core::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
    // SAFETY: Peeking datagram length non-blockingly (`MSG_PEEK | MSG_TRUNC | MSG_DONTWAIT`).
    let peeked = unsafe {
        libc::recvfrom(
            fd.as_raw_fd(),
            rx_buf.as_mut_ptr().cast::<libc::c_void>(),
            0,
            libc::MSG_PEEK | libc::MSG_TRUNC | libc::MSG_DONTWAIT,
            core::ptr::from_mut(&mut peek_peer).cast::<libc::sockaddr>(),
            &mut peek_len,
        )
    };
    if peeked < 0 {
        return Err(io::Error::last_os_error());
    }

    let valid_kernel_peer = (peek_len as usize) >= core::mem::size_of::<libc::sockaddr_nl>()
        && peek_peer.nl_family == libc::AF_NETLINK as libc::sa_family_t
        && peek_peer.nl_pid == 0;
    let pkt_len = peeked as usize;
    if !valid_kernel_peer || pkt_len == 0 || pkt_len > MAX_NETLINK_PACKET {
        let mut discard = [0u8; 64];
        // SAFETY: Draining single queued datagram into stack buffer with `MSG_TRUNC | MSG_DONTWAIT`.
        unsafe {
            libc::recvfrom(
                fd.as_raw_fd(),
                discard.as_mut_ptr().cast::<libc::c_void>(),
                discard.len(),
                libc::MSG_TRUNC | libc::MSG_DONTWAIT,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
            );
        }
        if pkt_len > MAX_NETLINK_PACKET {
            tracing::debug!(pkt_len, "discarded oversized netlink datagram");
        }
        return Ok(None);
    }

    if rx_buf.len() < pkt_len {
        rx_buf.resize(pkt_len, 0);
    }

    // SAFETY: Zeroed POD `sockaddr_nl` for sender verification on full recv.
    let mut src: libc::sockaddr_nl = unsafe { core::mem::zeroed() };
    let mut src_len = core::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
    // SAFETY: `rx_buf` has at least `pkt_len` writable bytes and `src`/`src_len` are valid.
    let n = unsafe {
        libc::recvfrom(
            fd.as_raw_fd(),
            rx_buf.as_mut_ptr().cast::<libc::c_void>(),
            rx_buf.len(),
            libc::MSG_TRUNC | libc::MSG_DONTWAIT,
            core::ptr::from_mut(&mut src).cast::<libc::sockaddr>(),
            &mut src_len,
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let valid_peer = (src_len as usize) >= core::mem::size_of::<libc::sockaddr_nl>()
        && src.nl_family == libc::AF_NETLINK as libc::sa_family_t
        && src.nl_pid == 0;
    let got_len = n as usize;
    if !valid_peer || got_len == 0 || got_len > rx_buf.len() {
        return Ok(None);
    }
    Ok(Some(got_len))
}

fn build_dump_msg(msg_type: u16, seq: u32, pid: u32, body_len: usize, family: u8) -> Vec<u8> {
    let total = (NLMSG_HDRLEN + body_len) as u32;
    let mut buf = Vec::with_capacity(NLMSG_HDRLEN + body_len);
    buf.extend_from_slice(&total.to_ne_bytes());
    buf.extend_from_slice(&msg_type.to_ne_bytes());
    buf.extend_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
    buf.extend_from_slice(&seq.to_ne_bytes());
    buf.extend_from_slice(&pid.to_ne_bytes());
    buf.resize(NLMSG_HDRLEN + body_len, 0);
    buf[NLMSG_HDRLEN] = family;
    buf
}

enum SeedAttemptOutcome {
    Ok,
    Interrupted,
    Failed,
}

fn run_seed_dump_attempt(
    fd: &OwnedFd,
    pid: u32,
    seq: u32,
    msg_type: u16,
    body_len: usize,
    family: u8,
    filter: &mut NetlinkStateFilter,
) -> SeedAttemptOutcome {
    let req = build_dump_msg(msg_type, seq, pid, body_len, family);
    // SAFETY: Zeroed `sockaddr_nl` targeting kernel (`nl_pid = 0`).
    let mut kernel_addr: libc::sockaddr_nl = unsafe { core::mem::zeroed() };
    kernel_addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;

    loop {
        // SAFETY: Valid `req` buffer and initialized `kernel_addr`.
        let sent = unsafe {
            libc::sendto(
                fd.as_raw_fd(),
                req.as_ptr().cast::<libc::c_void>(),
                req.len(),
                0,
                core::ptr::from_ref(&kernel_addr).cast::<libc::sockaddr>(),
                core::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if sent < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == ErrorKind::Interrupted {
                continue;
            }
            tracing::debug!(error = %err, msg_type, "netlink seed dump send failed");
            return SeedAttemptOutcome::Failed;
        }
        if (sent as usize) != req.len() {
            tracing::debug!(
                sent,
                expected = req.len(),
                msg_type,
                "short netlink seed dump send"
            );
            return SeedAttemptOutcome::Failed;
        }
        break;
    }

    let deadline = Instant::now() + SEED_TIMEOUT;
    let mut rx = vec![0u8; INITIAL_RX_BUF_CAP];
    let mut staged: Vec<(u16, u16, Vec<u8>)> = Vec::new();
    let mut interrupted = false;
    let mut discarded = 0usize;

    loop {
        let now = Instant::now();
        if now >= deadline {
            tracing::debug!(msg_type, "netlink seed dump timed out");
            return SeedAttemptOutcome::Failed;
        }
        let rem = deadline.saturating_duration_since(now);
        let timeout_ms = i32::try_from(rem.as_millis().max(1)).unwrap_or(i32::MAX);
        let mut pfd = libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` is a valid initialized `pollfd` struct of length 1.
        let ready = unsafe { libc::poll(&raw mut pfd, 1, timeout_ms) };
        if ready < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == ErrorKind::Interrupted {
                continue;
            }
            return SeedAttemptOutcome::Failed;
        }
        if ready == 0 {
            return SeedAttemptOutcome::Failed;
        }
        if (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0
            && (pfd.revents & libc::POLLIN) == 0
        {
            return SeedAttemptOutcome::Failed;
        }

        loop {
            if Instant::now() >= deadline {
                tracing::debug!(msg_type, "netlink seed dump timed out mid-drain");
                return SeedAttemptOutcome::Failed;
            }
            match recv_kernel_packet_nonblock(fd, &mut rx) {
                Ok(Some(n)) => {
                    let frames = parse_nlmsgs(&rx[..n]);
                    if frames.is_empty() {
                        shrink_rx_buf(&mut rx);
                        return SeedAttemptOutcome::Failed;
                    }
                    let mut saw_done = false;
                    for frame in frames {
                        if frame.seq != seq {
                            discarded += 1;
                            if discarded > MAX_DISCARDED_PACKETS {
                                shrink_rx_buf(&mut rx);
                                return SeedAttemptOutcome::Failed;
                            }
                            continue;
                        }
                        if (frame.flags & NLM_F_DUMP_INTR) != 0 {
                            interrupted = true;
                        }
                        match frame.msg_type {
                            NLMSG_NOOP => {}
                            NLMSG_DONE => {
                                if frame.payload.len() >= 4 && read_i32_ne(&frame.payload[0..4]) < 0
                                {
                                    shrink_rx_buf(&mut rx);
                                    return SeedAttemptOutcome::Failed;
                                }
                                saw_done = true;
                                break;
                            }
                            NLMSG_ERROR => {
                                shrink_rx_buf(&mut rx);
                                return SeedAttemptOutcome::Failed;
                            }
                            t => {
                                if staged.len() >= MAX_DUMP_FRAMES {
                                    shrink_rx_buf(&mut rx);
                                    return SeedAttemptOutcome::Failed;
                                }
                                staged.push((t, frame.flags, frame.payload.to_vec()));
                            }
                        }
                    }
                    if saw_done {
                        shrink_rx_buf(&mut rx);
                        if interrupted {
                            return SeedAttemptOutcome::Interrupted;
                        }
                        for (t, flags, payload) in staged {
                            filter.ingest_frame(t, flags, &payload, false);
                        }
                        return SeedAttemptOutcome::Ok;
                    }
                }
                Ok(None) => {
                    discarded += 1;
                    if discarded > MAX_DISCARDED_PACKETS {
                        shrink_rx_buf(&mut rx);
                        return SeedAttemptOutcome::Failed;
                    }
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) => {
                    tracing::debug!(error = %e, msg_type, "netlink seed dump recv failed");
                    return SeedAttemptOutcome::Failed;
                }
            }
        }
    }
}

fn run_seed_dump(
    fd: &OwnedFd,
    pid: u32,
    next_seq: &mut u32,
    msg_type: u16,
    body_len: usize,
    family: u8,
    filter: &mut NetlinkStateFilter,
) -> bool {
    for _ in 0..MAX_DUMP_RETRIES {
        let seq = *next_seq;
        *next_seq = next_seq.wrapping_add(1).max(1);
        match run_seed_dump_attempt(fd, pid, seq, msg_type, body_len, family, filter) {
            SeedAttemptOutcome::Ok => return true,
            SeedAttemptOutcome::Interrupted => continue,
            SeedAttemptOutcome::Failed => return false,
        }
    }
    false
}

fn seed_filter(filter: &mut NetlinkStateFilter) {
    filter.clear();
    let Ok((fd, pid)) = open_netlink_socket(true, 0) else {
        return;
    };
    // SAFETY: Zeroed `sockaddr_nl` (`nl_pid = 0`) + `timeval` POD structs.
    let mut kernel_peer: libc::sockaddr_nl = unsafe { core::mem::zeroed() };
    kernel_peer.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    // SAFETY: `kernel_peer` valid for `sockaddr_nl`.
    if unsafe {
        libc::connect(
            fd.as_raw_fd(),
            core::ptr::from_ref(&kernel_peer).cast::<libc::sockaddr>(),
            core::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    } != 0
    {
        return;
    }
    // SAFETY: Zeroed POD `timeval`.
    let mut tv: libc::timeval = unsafe { core::mem::zeroed() };
    tv.tv_usec = 500_000;
    // SAFETY: Valid `timeval` pointer for `SO_SNDTIMEO`.
    unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_SNDTIMEO,
            core::ptr::from_ref(&tv).cast::<libc::c_void>(),
            core::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }

    let mut next_seq = 1u32;
    if !run_seed_dump(
        &fd,
        pid,
        &mut next_seq,
        RTM_GETLINK,
        IFINFOMSG_HDRLEN,
        AF_UNSPEC,
        filter,
    ) {
        filter.clear();
        return;
    }
    if run_seed_dump(
        &fd,
        pid,
        &mut next_seq,
        RTM_GETADDR,
        IFADDRMSG_HDRLEN,
        AF_UNSPEC,
        filter,
    ) {
        filter.mark_addrs_seeded();
    }
    if run_seed_dump(
        &fd,
        pid,
        &mut next_seq,
        RTM_GETROUTE,
        RTMSG_HDRLEN,
        AF_INET,
        filter,
    ) {
        filter.mark_v4_routes_seeded();
    }
    if run_seed_dump(
        &fd,
        pid,
        &mut next_seq,
        RTM_GETROUTE,
        RTMSG_HDRLEN,
        AF_INET6,
        filter,
    ) {
        filter.mark_v6_routes_seeded();
    }
}

enum PacketStep {
    More,
    WouldBlock,
    Resync,
    Exit,
}

fn handle_recv_outcome(
    outcome: io::Result<Option<usize>>,
    rx: &[u8],
    filter: &mut NetlinkStateFilter,
    raw_tx: &mpsc::Sender<()>,
    phase: &str,
) -> PacketStep {
    match outcome {
        Ok(Some(n)) => {
            if filter.ingest_packet(&rx[..n], true)
                && raw_tx.try_send(()).is_err()
                && raw_tx.is_closed()
            {
                return PacketStep::Exit;
            }
            PacketStep::More
        }
        Ok(None) => PacketStep::More,
        Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => {
            tracing::debug!(
                phase,
                "netlink multicast ENOBUFS; triggering coalesced link event and state resync"
            );
            if raw_tx.try_send(()).is_err() && raw_tx.is_closed() {
                return PacketStep::Exit;
            }
            PacketStep::Resync
        }
        Err(e) if e.kind() == ErrorKind::Interrupted => PacketStep::More,
        Err(e) if e.kind() == ErrorKind::WouldBlock => PacketStep::WouldBlock,
        Err(e) => {
            tracing::warn!(error = %e, phase, "linux netmon recv failed; exiting");
            PacketStep::Exit
        }
    }
}

async fn resync_filter_blocking(
    mut filter: NetlinkStateFilter,
    shutdown: &mut watch::Receiver<bool>,
) -> Option<NetlinkStateFilter> {
    let join = tokio::task::spawn_blocking(move || {
        seed_filter(&mut filter);
        filter
    });
    let mut resync_fut = std::pin::pin!(join);
    loop {
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return None;
                }
            }
            res = &mut resync_fut => return res.ok(),
        }
    }
}

async fn reader_loop(
    async_fd: AsyncFd<OwnedFd>,
    filter: NetlinkStateFilter,
    raw_tx: mpsc::Sender<()>,
    mut shutdown: watch::Receiver<bool>,
) {
    if *shutdown.borrow() {
        return;
    }
    let Some(mut filter) = resync_filter_blocking(filter, &mut shutdown).await else {
        return;
    };

    let mut rx = vec![0u8; INITIAL_RX_BUF_CAP];

    // Drain events buffered between multicast bind() and AsyncFd registration so edge-triggered
    // epoll cannot strand an already-queued message, bounded so local floods cannot starve Tokio.
    let mut initial_resync = false;
    for count in 0..MAX_INITIAL_DRAIN_PACKETS {
        if *shutdown.borrow() {
            return;
        }
        match handle_recv_outcome(
            recv_kernel_packet_nonblock(async_fd.get_ref(), &mut rx),
            &rx,
            &mut filter,
            &raw_tx,
            "initial_drain",
        ) {
            PacketStep::More => {
                if (count + 1) % MAX_PACKETS_PER_TURN == 0 {
                    tokio::task::yield_now().await;
                }
                if count + 1 == MAX_INITIAL_DRAIN_PACKETS {
                    if raw_tx.try_send(()).is_err() && raw_tx.is_closed() {
                        return;
                    }
                    initial_resync = true;
                }
            }
            PacketStep::Resync => initial_resync = true,
            PacketStep::WouldBlock => break,
            PacketStep::Exit => return,
        }
    }
    shrink_rx_buf(&mut rx);
    if initial_resync {
        let Some(resynced) = resync_filter_blocking(filter, &mut shutdown).await else {
            return;
        };
        filter = resynced;
    }

    loop {
        if *shutdown.borrow() {
            break;
        }
        let mut guard = tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
                continue;
            }
            res = async_fd.readable() => match res {
                Ok(g) => g,
                Err(e) => {
                    tracing::warn!(error = %e, "linux netmon readable wait failed; exiting");
                    break;
                }
            }
        };

        let mut need_resync = false;
        let mut hit_turn_cap = false;
        for count in 0..MAX_PACKETS_PER_TURN {
            if *shutdown.borrow() {
                return;
            }
            let Ok(inner_res) =
                guard.try_io(|inner| recv_kernel_packet_nonblock(inner.get_ref(), &mut rx))
            else {
                break;
            };
            match handle_recv_outcome(inner_res, &rx, &mut filter, &raw_tx, "multicast") {
                PacketStep::More => {
                    if count + 1 == MAX_PACKETS_PER_TURN {
                        hit_turn_cap = true;
                    }
                }
                PacketStep::Resync => need_resync = true,
                PacketStep::WouldBlock => break,
                PacketStep::Exit => return,
            }
        }
        shrink_rx_buf(&mut rx);
        if need_resync {
            let Some(resynced) = resync_filter_blocking(filter, &mut shutdown).await else {
                return;
            };
            filter = resynced;
        } else if hit_turn_cap {
            // Keep AsyncFd readiness armed and yield so `debouncer_fut` & peer tasks run cleanly.
            tokio::task::yield_now().await;
        }
    }
}

impl LinkMonitor for LinuxLinkMonitor {
    fn watch(
        &self,
        shutdown: watch::Receiver<bool>,
    ) -> io::Result<(mpsc::Receiver<LinkChangeEvent>, LinkMonitorHandle)> {
        // Bind multicast BEFORE spawning the initial seed dumps so events occurring during seeding
        // are buffered in the kernel socket and not lost.
        let (mcast_fd, _pid) = open_netlink_socket(true, NETLINK_GROUPS)?;
        let filter = NetlinkStateFilter::new(self.ignore_if_name.clone());

        // SAFETY: `mcast_fd` is a valid open non-blocking `OwnedFd` kept uniquely owned by
        // `AsyncFd` until dropped.
        let async_fd = unsafe { AsyncFd::register_with_interest(mcast_fd, Interest::READABLE)? };
        let (raw_tx, raw_rx) = mpsc::channel(CHANNEL_BOUND);
        let (out_tx, out_rx) = mpsc::channel(CHANNEL_BOUND);

        let deb_shutdown = shutdown.clone();
        let task = tokio::spawn(async move {
            let reader_fut = reader_loop(async_fd, filter, raw_tx, shutdown);
            let debouncer_fut = debounce(
                raw_rx,
                out_tx,
                DEBOUNCE_SETTLE,
                DEBOUNCE_MAX_WAIT,
                deb_shutdown,
            );
            tokio::pin!(reader_fut);
            tokio::pin!(debouncer_fut);
            tokio::select! {
                () = &mut debouncer_fut => {}
                () = &mut reader_fut => {
                    debouncer_fut.await;
                }
            }
        });

        Ok((out_rx, LinkMonitorHandle::new(task)))
    }
}

/// Construct the platform default [`LinkMonitor`] (`LinuxLinkMonitor` on Linux).
pub fn default_os_monitor(ignore_if_name: Option<String>) -> Arc<dyn LinkMonitor> {
    Arc::new(LinuxLinkMonitor::new(ignore_if_name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::linux_parse::{
        IFA_ADDRESS, IFA_LABEL, IFA_LOCAL, IFF_LOOPBACK, IFF_LOWER_UP, IFF_RUNNING, IFF_UP,
        IFLA_IFNAME, NLA_HDRLEN, NLM_F_REPLACE, RT_SCOPE_LINK, RT_TABLE_DEFAULT, RT_TABLE_MAIN,
        RTA_GATEWAY, RTA_MULTIPATH, RTA_OIF, RTA_PRIORITY, RTA_SRC, RTA_TABLE, RTM_DELADDR,
        RTM_DELLINK, RTM_DELROUTE, RTM_F_CLONED, RTM_NEWADDR, RTM_NEWLINK, RTM_NEWROUTE,
        RTN_UNICAST,
    };

    #[test]
    fn abi_constants_match_libc() {
        assert_eq!(i32::from(AF_UNSPEC), libc::AF_UNSPEC);
        assert_eq!(i32::from(AF_INET), libc::AF_INET);
        assert_eq!(i32::from(AF_INET6), libc::AF_INET6);
        assert_eq!(NLMSG_HDRLEN, core::mem::size_of::<libc::nlmsghdr>());
        assert_eq!(IFINFOMSG_HDRLEN, core::mem::size_of::<libc::ifinfomsg>());
        assert_eq!(IFADDRMSG_HDRLEN, core::mem::size_of::<libc::ifaddrmsg>());
        assert_eq!(RTMSG_HDRLEN, 12);
        assert_eq!(NLA_HDRLEN, core::mem::size_of::<libc::nlattr>());
        assert_eq!(i32::from(NLMSG_NOOP), libc::NLMSG_NOOP);
        assert_eq!(i32::from(NLMSG_ERROR), libc::NLMSG_ERROR);
        assert_eq!(i32::from(NLMSG_DONE), libc::NLMSG_DONE);
        assert_eq!(i32::from(NLM_F_REQUEST), libc::NLM_F_REQUEST);
        assert_eq!(i32::from(NLM_F_DUMP_INTR), libc::NLM_F_DUMP_INTR);
        assert_eq!(i32::from(NLM_F_REPLACE), libc::NLM_F_REPLACE);
        assert_eq!(i32::from(NLM_F_DUMP), libc::NLM_F_DUMP);
        assert_eq!(RTM_NEWLINK, libc::RTM_NEWLINK);
        assert_eq!(RTM_DELLINK, libc::RTM_DELLINK);
        assert_eq!(RTM_GETLINK, libc::RTM_GETLINK);
        assert_eq!(RTM_NEWADDR, libc::RTM_NEWADDR);
        assert_eq!(RTM_DELADDR, libc::RTM_DELADDR);
        assert_eq!(RTM_GETADDR, libc::RTM_GETADDR);
        assert_eq!(RTM_NEWROUTE, libc::RTM_NEWROUTE);
        assert_eq!(RTM_DELROUTE, libc::RTM_DELROUTE);
        assert_eq!(RTM_GETROUTE, libc::RTM_GETROUTE);
        assert_eq!(IFLA_IFNAME, libc::IFLA_IFNAME);
        assert_eq!(IFA_ADDRESS, libc::IFA_ADDRESS);
        assert_eq!(IFA_LOCAL, libc::IFA_LOCAL);
        assert_eq!(IFA_LABEL, libc::IFA_LABEL);
        assert_eq!(RTA_SRC, libc::RTA_SRC);
        assert_eq!(RTA_OIF, libc::RTA_OIF);
        assert_eq!(RTA_GATEWAY, libc::RTA_GATEWAY);
        assert_eq!(RTA_PRIORITY, libc::RTA_PRIORITY);
        assert_eq!(RTA_MULTIPATH, libc::RTA_MULTIPATH);
        assert_eq!(RTA_TABLE, libc::RTA_TABLE);
        assert_eq!(IFF_UP, libc::IFF_UP as u32);
        assert_eq!(IFF_LOOPBACK, libc::IFF_LOOPBACK as u32);
        assert_eq!(IFF_RUNNING, libc::IFF_RUNNING as u32);
        assert_eq!(IFF_LOWER_UP, libc::IFF_LOWER_UP as u32);
        assert_eq!(RT_SCOPE_LINK, libc::RT_SCOPE_LINK);
        assert_eq!(RT_TABLE_DEFAULT, u32::from(libc::RT_TABLE_DEFAULT));
        assert_eq!(RT_TABLE_MAIN, u32::from(libc::RT_TABLE_MAIN));
        assert_eq!(RTN_UNICAST, libc::RTN_UNICAST);
        assert_eq!(RTM_F_CLONED, libc::RTM_F_CLONED);
    }

    #[tokio::test]
    async fn live_linux_link_monitor_binds_seeds_and_shuts_down_cleanly() {
        let monitor = LinuxLinkMonitor::new(Some("keel0".to_owned()));
        let (sd_tx, sd_rx) = watch::channel(false);
        let (mut events, handle) = monitor
            .watch(sd_rx)
            .expect("Linux AF_NETLINK watch must open unprivileged");
        sd_tx.send(true).unwrap();
        let recv_res = tokio::time::timeout(Duration::from_secs(2), events.recv())
            .await
            .expect("netmon shutdown must close event stream promptly");
        assert!(recv_res.is_none());
        drop(handle);
    }
}
