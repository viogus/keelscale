use std::ffi::CString;
use std::io::ErrorKind;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd as _, OwnedFd, RawFd};
use std::time::{Duration, Instant};

use super::{
    DumpedRoute, FibRuleSpec, IpFamily, IpPrefix, NLM_F_ACK_TLVS, NLM_F_DUMP_INTR, NLMSG_DONE,
    NLMSG_ERROR, NLMSG_NOOP, RT_TABLE_DEFAULT, RT_TABLE_LOCAL, RT_TABLE_MAIN, RTM_NEWADDR,
    RTM_NEWROUTE, RouteAction, RuleDump, TamperFilter, build_addr_del_v4_msg,
    build_addr_del_v6_msg, build_addr_dump_msg, build_addr_replace_v4_msg,
    build_addr_replace_v6_msg, build_dumped_route_del_msg, build_link_del_msg,
    build_link_set_up_msg, build_route_del_msg, build_route_dump_msg, build_route_replace_msg,
    build_rule_dump_msg, build_rule_msg, dumped_route_matches_keep, extract_extack_msg,
    parse_addr_msg_v4, parse_addr_msg_v6, parse_nlmsg_error, parse_nlmsgs, parse_route_msg,
    parse_rule_msg, read_i32_ne,
};
use crate::HostNetError;
use ipnet::{Ipv4Net, Ipv6Net};

const MAX_NETLINK_PACKET: usize = 4 * 1024 * 1024;
const MAX_DUMP_FRAMES_SCANNED: usize = 1_000_000;
const MAX_RETAINED_ROUTES: usize = 65_536;
const MAX_RETAINED_RULES: usize = 65_536;
const MAX_RETAINED_ADDRS: usize = 4_096;
const MAX_DUMP_INTR_RETRIES: usize = 5;
const INITIAL_RX_BUF_CAP: usize = 32 * 1024;
const TAMPER_INITIAL_RX_CAP: usize = 4 * 1024;
const TAMPER_MAX_PACKET: usize = 1024 * 1024;
const TAMPER_RCVBUF_BYTES: libc::c_int = 131_072;
const RTNLGRP_IPV4_RULE: libc::c_int = super::RTNLGRP_IPV4_RULE as libc::c_int;
const RTNLGRP_IPV6_RULE: libc::c_int = super::RTNLGRP_IPV6_RULE as libc::c_int;
const SOCKET_IO_TIMEOUT: Duration = Duration::from_secs(5);
const SOCKET_RCVBUF_BYTES: libc::c_int = 262_144;

fn ensure_custom_table(table: u32) -> Result<(), HostNetError> {
    if matches!(table, 0 | RT_TABLE_DEFAULT | RT_TABLE_MAIN | RT_TABLE_LOCAL) {
        return Err(HostNetError::Route(format!(
            "refusing to flush system routing table {table}"
        )));
    }
    Ok(())
}

fn format_nl_errno(op: &str, errno: i32, extack: Option<&str>) -> HostNetError {
    let os_err = std::io::Error::from_raw_os_error(errno);
    match extack {
        Some(msg) => HostNetError::Route(format!("netlink {op}: {os_err} ({msg})")),
        None => HostNetError::Route(format!("netlink {op}: {os_err}")),
    }
}

fn set_sockopt_val<T>(fd: libc::c_int, level: libc::c_int, name: libc::c_int, val: &T) {
    // SAFETY: `val` is a valid aligned `T` readable for `size_of::<T>()` bytes.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            core::ptr::from_ref(val).cast::<libc::c_void>(),
            core::mem::size_of::<T>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        tracing::debug!(
            level,
            name,
            error = %std::io::Error::last_os_error(),
            "ignoring optional netlink setsockopt failure"
        );
    }
}

struct LinuxNetlinkSocket {
    fd: OwnedFd,
    local_pid: u32,
    seq: u32,
    rx_buf: Vec<u8>,
}

impl LinuxNetlinkSocket {
    fn open() -> Result<Self, HostNetError> {
        // SAFETY: Creating a fresh AF_NETLINK/NETLINK_ROUTE raw datagram socket with SOCK_CLOEXEC.
        let raw_fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        };
        if raw_fd < 0 {
            return Err(HostNetError::Io(std::io::Error::last_os_error()));
        }
        // SAFETY: `raw_fd >= 0` is a newly created file descriptor solely owned here.
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        // SAFETY: `sockaddr_nl` is a POD struct (containing private `nl_pad`); zeroing initializes all fields.
        let mut local_addr: libc::sockaddr_nl = unsafe { core::mem::zeroed() };
        local_addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        local_addr.nl_pid = 0;
        local_addr.nl_groups = 0;

        // SAFETY: `local_addr` is initialized and valid for `size_of::<sockaddr_nl>()` bytes.
        let bind_rc = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&local_addr as *const libc::sockaddr_nl).cast::<libc::sockaddr>(),
                core::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if bind_rc != 0 {
            return Err(HostNetError::Io(std::io::Error::last_os_error()));
        }

        // SAFETY: Zeroed POD struct for kernel to populate assigned `nl_pid`.
        let mut bound_addr: libc::sockaddr_nl = unsafe { core::mem::zeroed() };
        let mut bound_len = core::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
        // SAFETY: `bound_addr` and `bound_len` are writable and match `sockaddr_nl`.
        let getsock_rc = unsafe {
            libc::getsockname(
                fd.as_raw_fd(),
                (&mut bound_addr as *mut libc::sockaddr_nl).cast::<libc::sockaddr>(),
                &mut bound_len,
            )
        };
        if getsock_rc != 0 {
            return Err(HostNetError::Io(std::io::Error::last_os_error()));
        }
        if (bound_len as usize) < core::mem::size_of::<libc::sockaddr_nl>()
            || bound_addr.nl_family != libc::AF_NETLINK as libc::sa_family_t
            || bound_addr.nl_pid == 0
        {
            return Err(HostNetError::Io(std::io::Error::new(
                ErrorKind::InvalidData,
                "netlink getsockname returned invalid local address",
            )));
        }

        // Connect the socket strictly to the kernel (`nl_pid = 0`, `nl_groups = 0`) so
        // same-netns unprivileged/privileged peers cannot inject datagrams into our rx queue.
        // SAFETY: Zeroed POD `sockaddr_nl` targeting kernel (`nl_pid = 0`, `nl_groups = 0`).
        let mut kernel_peer: libc::sockaddr_nl = unsafe { core::mem::zeroed() };
        kernel_peer.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        // SAFETY: `kernel_peer` is initialized and valid for `size_of::<sockaddr_nl>()` bytes.
        let conn_rc = unsafe {
            libc::connect(
                fd.as_raw_fd(),
                (&kernel_peer as *const libc::sockaddr_nl).cast::<libc::sockaddr>(),
                core::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if conn_rc != 0 {
            return Err(HostNetError::Io(std::io::Error::last_os_error()));
        }

        set_sockopt_val(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            &SOCKET_RCVBUF_BYTES,
        );
        // SAFETY: `timeval` is POD (all-zero initialization handles `tv_usec` and any padding portably).
        let mut tv: libc::timeval = unsafe { core::mem::zeroed() };
        tv.tv_sec = SOCKET_IO_TIMEOUT.as_secs().try_into().unwrap_or(5);
        set_sockopt_val(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVTIMEO, &tv);
        set_sockopt_val(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_SNDTIMEO, &tv);
        set_sockopt_val(
            fd.as_raw_fd(),
            libc::SOL_NETLINK,
            libc::NETLINK_EXT_ACK,
            &1i32,
        );
        set_sockopt_val(
            fd.as_raw_fd(),
            libc::SOL_NETLINK,
            libc::NETLINK_CAP_ACK,
            &1i32,
        );
        set_sockopt_val(
            fd.as_raw_fd(),
            libc::SOL_NETLINK,
            libc::NETLINK_GET_STRICT_CHK,
            &1i32,
        );

        Ok(Self {
            fd,
            local_pid: bound_addr.nl_pid,
            seq: 0,
            rx_buf: vec![0u8; INITIAL_RX_BUF_CAP],
        })
    }

    fn next_seq(&mut self) -> u32 {
        self.seq = self.seq.wrapping_add(1);
        if self.seq == 0 {
            self.seq = 1;
        }
        self.seq
    }

    fn shrink_rx_buf(&mut self) {
        if self.rx_buf.capacity() > INITIAL_RX_BUF_CAP {
            self.rx_buf.truncate(INITIAL_RX_BUF_CAP);
            self.rx_buf.shrink_to(INITIAL_RX_BUF_CAP);
            if self.rx_buf.len() < INITIAL_RX_BUF_CAP {
                self.rx_buf.resize(INITIAL_RX_BUF_CAP, 0);
            }
        }
    }

    fn send_all(&self, msg: &[u8]) -> Result<(), HostNetError> {
        // SAFETY: Zeroed `sockaddr_nl` with `nl_pid = 0` targets the Linux kernel.
        let mut kernel_addr: libc::sockaddr_nl = unsafe { core::mem::zeroed() };
        kernel_addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        loop {
            // SAFETY: Valid slice `msg` and initialized `kernel_addr` for `sendto`.
            let sent = unsafe {
                libc::sendto(
                    self.fd.as_raw_fd(),
                    msg.as_ptr().cast::<libc::c_void>(),
                    msg.len(),
                    0,
                    (&kernel_addr as *const libc::sockaddr_nl).cast::<libc::sockaddr>(),
                    core::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
                )
            };
            if sent < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == ErrorKind::Interrupted {
                    continue;
                }
                return Err(HostNetError::Io(err));
            }
            if (sent as usize) != msg.len() {
                return Err(HostNetError::Io(std::io::Error::new(
                    ErrorKind::WriteZero,
                    format!("short netlink send: wrote {sent} of {} bytes", msg.len()),
                )));
            }
            return Ok(());
        }
    }

    fn recv_kernel_packet(&mut self, deadline: Instant) -> Result<usize, HostNetError> {
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Err(HostNetError::Io(std::io::Error::new(
                    ErrorKind::TimedOut,
                    "netlink recv timed out",
                )));
            }
            let rem = deadline.saturating_duration_since(now);
            let timeout_ms = i32::try_from(rem.as_millis().max(1)).unwrap_or(i32::MAX);
            let mut pfd = libc::pollfd {
                fd: self.fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: `pfd` is a valid initialized `pollfd` struct of length 1.
            let ready = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
            if ready < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == ErrorKind::Interrupted {
                    continue;
                }
                return Err(HostNetError::Io(err));
            }
            if ready == 0 {
                return Err(HostNetError::Io(std::io::Error::new(
                    ErrorKind::TimedOut,
                    "netlink recv timed out",
                )));
            }
            if (pfd.revents & libc::POLLNVAL) != 0 {
                return Err(HostNetError::Io(std::io::Error::new(
                    ErrorKind::InvalidInput,
                    "netlink socket closed (POLLNVAL)",
                )));
            }

            // SAFETY: Zeroed POD `sockaddr_nl` for sender identity inspection.
            let mut peek_peer: libc::sockaddr_nl = unsafe { core::mem::zeroed() };
            let mut peek_len = core::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
            let peek_ptr = self.rx_buf.as_mut_ptr().cast::<libc::c_void>();
            // SAFETY: Peeking datagram length non-blockingly (`MSG_PEEK | MSG_TRUNC | MSG_DONTWAIT`).
            let peeked = unsafe {
                libc::recvfrom(
                    self.fd.as_raw_fd(),
                    peek_ptr,
                    0,
                    libc::MSG_PEEK | libc::MSG_TRUNC | libc::MSG_DONTWAIT,
                    (&mut peek_peer as *mut libc::sockaddr_nl).cast::<libc::sockaddr>(),
                    &mut peek_len,
                )
            };
            if peeked < 0 {
                let err = std::io::Error::last_os_error();
                if matches!(
                    err.kind(),
                    ErrorKind::Interrupted | ErrorKind::WouldBlock | ErrorKind::TimedOut
                ) {
                    continue;
                }
                return Err(HostNetError::Io(err));
            }
            let valid_kernel_peer = (peek_len as usize)
                >= core::mem::size_of::<libc::sockaddr_nl>()
                && peek_peer.nl_family == libc::AF_NETLINK as libc::sa_family_t
                && peek_peer.nl_pid == 0;
            if !valid_kernel_peer {
                // Drain and discard non-kernel packet non-blockingly (including 0-byte frames).
                let mut discard = [0u8; 64];
                // SAFETY: Draining single queued datagram into stack buffer with `MSG_TRUNC | MSG_DONTWAIT`.
                let _drained = unsafe {
                    libc::recvfrom(
                        self.fd.as_raw_fd(),
                        discard.as_mut_ptr().cast::<libc::c_void>(),
                        discard.len(),
                        libc::MSG_TRUNC | libc::MSG_DONTWAIT,
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                    )
                };
                continue;
            }
            if peeked == 0 {
                return Err(HostNetError::Io(std::io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "netlink socket returned empty datagram",
                )));
            }
            let pkt_len = peeked as usize;
            if pkt_len > MAX_NETLINK_PACKET {
                return Err(HostNetError::Route(format!(
                    "oversized netlink packet: {pkt_len} bytes"
                )));
            }
            if self.rx_buf.len() < pkt_len {
                self.rx_buf.resize(pkt_len, 0);
            }

            // SAFETY: Zeroed POD `sockaddr_nl` for actual recv peer verification.
            let mut peer: libc::sockaddr_nl = unsafe { core::mem::zeroed() };
            let mut peer_len = core::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
            // SAFETY: `self.rx_buf` has at least `pkt_len` writable bytes; `MSG_TRUNC | MSG_DONTWAIT`
            // prevents blocking past `deadline` and reports full datagram length.
            let got = unsafe {
                libc::recvfrom(
                    self.fd.as_raw_fd(),
                    self.rx_buf.as_mut_ptr().cast::<libc::c_void>(),
                    self.rx_buf.len(),
                    libc::MSG_TRUNC | libc::MSG_DONTWAIT,
                    (&mut peer as *mut libc::sockaddr_nl).cast::<libc::sockaddr>(),
                    &mut peer_len,
                )
            };
            if got < 0 {
                let err = std::io::Error::last_os_error();
                if matches!(
                    err.kind(),
                    ErrorKind::Interrupted | ErrorKind::WouldBlock | ErrorKind::TimedOut
                ) {
                    continue;
                }
                return Err(HostNetError::Io(err));
            }
            let valid_peer = (peer_len as usize) >= core::mem::size_of::<libc::sockaddr_nl>()
                && peer.nl_family == libc::AF_NETLINK as libc::sa_family_t
                && peer.nl_pid == 0;
            if !valid_peer {
                continue;
            }
            if got == 0 {
                return Err(HostNetError::Io(std::io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "netlink socket returned empty datagram",
                )));
            }
            let got_len = got as usize;
            if got_len > self.rx_buf.len() {
                return Err(HostNetError::Io(std::io::Error::new(
                    ErrorKind::InvalidData,
                    format!(
                        "netlink datagram truncated ({got_len} bytes > buffer {})",
                        self.rx_buf.len()
                    ),
                )));
            }
            return Ok(got_len);
        }
    }

    fn exchange_ack(
        &mut self,
        msg: &[u8],
        expected_seq: u32,
        op: &str,
    ) -> Result<(i32, Option<String>), HostNetError> {
        self.send_all(msg)?;
        let deadline = Instant::now() + SOCKET_IO_TIMEOUT;
        loop {
            let n = self.recv_kernel_packet(deadline)?;
            let frames = parse_nlmsgs(&self.rx_buf[..n])
                .map_err(|e| HostNetError::Route(format!("netlink {op} decode: {e}")))?;
            for frame in frames {
                if frame.seq != expected_seq || (frame.pid != self.local_pid && frame.pid != 0) {
                    continue;
                }
                if frame.msg_type == NLMSG_NOOP {
                    continue;
                }
                if frame.msg_type == NLMSG_ERROR {
                    let reply = parse_nlmsg_error(frame.flags, frame.payload).map_err(|e| {
                        HostNetError::Route(format!("netlink {op} error decode: {e}"))
                    })?;
                    if (reply.orig_seq != 0 && reply.orig_seq != expected_seq)
                        || (reply.orig_pid != 0 && reply.orig_pid != self.local_pid)
                    {
                        continue;
                    }
                    self.shrink_rx_buf();
                    return Ok((reply.errno, reply.extack));
                }
            }
        }
    }

    fn exchange_dump(
        &mut self,
        build_req: impl Fn(u32, u32) -> Vec<u8>,
        op: &str,
        mut on_event: impl FnMut(DumpEvent<'_>) -> Result<(), HostNetError>,
    ) -> Result<DumpStatus, HostNetError> {
        for attempt in 0..MAX_DUMP_INTR_RETRIES {
            if attempt > 0 {
                std::thread::sleep(Duration::from_millis(5 * (attempt as u64)));
            }
            on_event(DumpEvent::Reset)?;
            let seq = self.next_seq();
            let req = build_req(seq, self.local_pid);
            self.send_all(&req)?;

            let deadline = Instant::now() + SOCKET_IO_TIMEOUT;
            let mut scanned = 0usize;
            let mut intr = false;
            let mut done = false;

            while !done {
                let n = self.recv_kernel_packet(deadline)?;
                let frames = parse_nlmsgs(&self.rx_buf[..n])
                    .map_err(|e| HostNetError::Route(format!("netlink {op} decode: {e}")))?;
                for frame in frames {
                    if frame.seq != seq || (frame.pid != self.local_pid && frame.pid != 0) {
                        continue;
                    }
                    if (frame.flags & NLM_F_DUMP_INTR) != 0 {
                        intr = true;
                    }
                    match frame.msg_type {
                        NLMSG_NOOP => {}
                        NLMSG_DONE => {
                            if frame.payload.len() >= 4 {
                                let raw = read_i32_ne(&frame.payload[0..4]);
                                if raw < 0 {
                                    let extack = if (frame.flags & NLM_F_ACK_TLVS) != 0
                                        && frame.payload.len() > 4
                                    {
                                        extract_extack_msg(&frame.payload[4..])
                                    } else {
                                        None
                                    };
                                    self.shrink_rx_buf();
                                    return Ok(DumpStatus::Errno {
                                        errno: raw.checked_neg().unwrap_or(libc::EINVAL),
                                        extack,
                                    });
                                }
                            }
                            done = true;
                            break;
                        }
                        NLMSG_ERROR => {
                            let reply =
                                parse_nlmsg_error(frame.flags, frame.payload).map_err(|e| {
                                    HostNetError::Route(format!("netlink {op} error decode: {e}"))
                                })?;
                            if (reply.orig_seq != 0 && reply.orig_seq != seq)
                                || (reply.orig_pid != 0 && reply.orig_pid != self.local_pid)
                            {
                                continue;
                            }
                            if reply.errno != 0 {
                                self.shrink_rx_buf();
                                return Ok(DumpStatus::Errno {
                                    errno: reply.errno,
                                    extack: reply.extack,
                                });
                            }
                            done = true;
                            break;
                        }
                        other => {
                            scanned += 1;
                            if scanned > MAX_DUMP_FRAMES_SCANNED {
                                return Err(HostNetError::Route(format!(
                                    "netlink {op} scanned >{MAX_DUMP_FRAMES_SCANNED} frames"
                                )));
                            }
                            on_event(DumpEvent::Frame(other, frame.payload))?;
                        }
                    }
                }
            }

            if !intr {
                self.shrink_rx_buf();
                return Ok(DumpStatus::Done);
            }
            tracing::debug!(attempt, op, "retrying interrupted netlink dump");
        }
        Err(HostNetError::Route(format!(
            "netlink {op} dump interrupted repeatedly"
        )))
    }
}

enum DumpEvent<'a> {
    Reset,
    Frame(u16, &'a [u8]),
}

enum DumpStatus {
    Done,
    Errno { errno: i32, extack: Option<String> },
}

pub(crate) struct LinuxNetlinkBackend {
    sock: Option<LinuxNetlinkSocket>,
    own_pids: std::sync::Arc<super::OwnNetlinkPids>,
}

impl Drop for LinuxNetlinkBackend {
    fn drop(&mut self) {
        if let Some(old) = self.sock.take() {
            self.own_pids.remove(old.local_pid);
        }
    }
}

impl LinuxNetlinkBackend {
    pub(crate) fn new() -> Self {
        Self {
            sock: None,
            own_pids: std::sync::Arc::new(super::OwnNetlinkPids::new()),
        }
    }

    pub(crate) fn own_pids(&self) -> std::sync::Arc<super::OwnNetlinkPids> {
        std::sync::Arc::clone(&self.own_pids)
    }

    fn with_sock<T>(
        &mut self,
        f: impl FnOnce(&mut LinuxNetlinkSocket) -> Result<T, HostNetError>,
    ) -> Result<T, HostNetError> {
        let res = {
            let sock = match self.sock.as_mut() {
                Some(sock) => sock,
                None => {
                    let opened = LinuxNetlinkSocket::open()?;
                    self.own_pids.record(opened.local_pid);
                    self.sock.insert(opened)
                }
            };
            f(sock)
        };
        if res.is_err()
            && let Some(old) = self.sock.take()
        {
            // Always reset after any socket/framing/desync/limit error so stale receive-queue
            // packets or unfinished `nlk->cb_running` kernel dumps can never wedge future calls,
            // and evict the released port ID so another process reusing `nl_pid` cannot spoof
            // our tamper-suppression filter.
            self.own_pids.remove(old.local_pid);
        }
        res
    }

    fn dump_table_routes(
        &mut self,
        family: IpFamily,
        table: u32,
    ) -> Result<Vec<DumpedRoute>, HostNetError> {
        let mut routes = Vec::new();
        let status = self.with_sock(|sock| {
            sock.exchange_dump(
                |seq, pid| build_route_dump_msg(seq, pid, family, table),
                "route dump",
                |ev| match ev {
                    DumpEvent::Reset => {
                        routes.clear();
                        Ok(())
                    }
                    DumpEvent::Frame(msg_type, payload) => {
                        if msg_type != RTM_NEWROUTE {
                            return Ok(());
                        }
                        let Some(route) = parse_route_msg(payload).map_err(|e| {
                            HostNetError::Route(format!("netlink route parse: {e}"))
                        })?
                        else {
                            return Ok(());
                        };
                        if route.family == family && route.table == table {
                            if routes.len() >= MAX_RETAINED_ROUTES {
                                return Err(HostNetError::Route(format!(
                                    "netlink route dump for table {table} exceeded {MAX_RETAINED_ROUTES} routes"
                                )));
                            }
                            routes.push(route);
                        }
                        Ok(())
                    }
                },
            )
        })?;
        match status {
            DumpStatus::Done => Ok(routes),
            // Under `NETLINK_GET_STRICT_CHK`, Linux `inet_dump_fib`/`inet6_dump_fib` returns
            // `-ENOENT` when the requested custom routing table has not been created yet.
            DumpStatus::Errno {
                errno: libc::ENOENT,
                ..
            } => Ok(Vec::new()),
            DumpStatus::Errno { errno, extack } => {
                Err(format_nl_errno("route dump", errno, extack.as_deref()))
            }
        }
    }

    fn del_dumped_routes(&mut self, op: &str, routes: &[DumpedRoute]) -> Result<(), HostNetError> {
        for route in routes {
            let (errno, extack) = self.with_sock(|sock| {
                let seq = sock.next_seq();
                let msg = build_dumped_route_del_msg(seq, sock.local_pid, route);
                sock.exchange_ack(&msg, seq, op)
            })?;
            if !matches!(errno, 0 | libc::ESRCH | libc::ENOENT | libc::ENODEV) {
                return Err(format_nl_errno(op, errno, extack.as_deref()));
            }
        }
        Ok(())
    }

    fn delete_table_routes_where(
        &mut self,
        family: IpFamily,
        table: u32,
        op: &str,
        mut should_del: impl FnMut(&DumpedRoute) -> bool,
    ) -> Result<(), HostNetError> {
        ensure_custom_table(table)?;
        let initial_all = self.dump_table_routes(family, table)?;
        let mut total_before = initial_all.len();
        let mut matching: Vec<DumpedRoute> =
            initial_all.into_iter().filter(|r| should_del(r)).collect();
        for pass in 0..8 {
            if matching.is_empty() {
                return Ok(());
            }
            let del_op = format!("{op} del");
            self.del_dumped_routes(&del_op, &matching)?;
            let next_all = self.dump_table_routes(family, table)?;
            let total_after = next_all.len();
            let remaining: Vec<DumpedRoute> =
                next_all.into_iter().filter(|r| should_del(r)).collect();
            if remaining.is_empty() {
                return Ok(());
            }
            if pass == 7 || total_after >= total_before {
                return Err(HostNetError::Route(format!(
                    "netlink {op} table {table} left {} undeleted routes",
                    remaining.len()
                )));
            }
            total_before = total_after;
            matching = remaining;
        }
        Ok(())
    }
}

impl super::NetlinkBackend for LinuxNetlinkBackend {
    fn if_index(&mut self, if_name: &str) -> Result<u32, HostNetError> {
        let cname = CString::new(if_name).map_err(|_| {
            HostNetError::Route(format!("invalid interface name (NUL): {if_name:?}"))
        })?;
        // SAFETY: `cname.as_ptr()` is a valid NUL-terminated C string for `if_nametoindex`.
        let idx = unsafe { libc::if_nametoindex(cname.as_ptr()) };
        if idx == 0 {
            let err = std::io::Error::last_os_error();
            return Err(HostNetError::Route(format!(
                "if_nametoindex({if_name:?}) failed: {err}"
            )));
        }
        Ok(idx as u32)
    }

    fn link_set_up(&mut self, if_index: u32) -> Result<(), HostNetError> {
        let (errno, extack) = self.with_sock(|sock| {
            let seq = sock.next_seq();
            let msg = build_link_set_up_msg(seq, sock.local_pid, if_index)?;
            sock.exchange_ack(&msg, seq, "link set up")
        })?;
        if errno == 0 {
            Ok(())
        } else {
            Err(format_nl_errno("link set up", errno, extack.as_deref()))
        }
    }

    fn list_if_addrs_v4(&mut self, if_index: u32) -> Result<Vec<Ipv4Net>, HostNetError> {
        let mut addrs = Vec::new();
        let status = self.with_sock(|sock| {
            sock.exchange_dump(
                |seq, pid| build_addr_dump_msg(seq, pid, IpFamily::V4, if_index),
                "addr dump v4",
                |ev| match ev {
                    DumpEvent::Reset => {
                        addrs.clear();
                        Ok(())
                    }
                    DumpEvent::Frame(msg_type, payload) => {
                        if msg_type != RTM_NEWADDR {
                            return Ok(());
                        }
                        let Some(net) = parse_addr_msg_v4(payload, if_index).map_err(|e| {
                            HostNetError::Route(format!("netlink v4 addr parse: {e}"))
                        })?
                        else {
                            return Ok(());
                        };
                        if !addrs.contains(&net) {
                            if addrs.len() >= MAX_RETAINED_ADDRS {
                                return Err(HostNetError::Route(format!(
                                    "netlink v4 addr dump for ifindex {if_index} exceeded {MAX_RETAINED_ADDRS} addresses"
                                )));
                            }
                            addrs.push(net);
                        }
                        Ok(())
                    }
                },
            )
        })?;
        match status {
            DumpStatus::Done => Ok(addrs),
            DumpStatus::Errno { errno, extack } => {
                Err(format_nl_errno("addr dump v4", errno, extack.as_deref()))
            }
        }
    }

    fn list_if_addrs_v6(&mut self, if_index: u32) -> Result<Vec<Ipv6Net>, HostNetError> {
        let mut addrs = Vec::new();
        let status = self.with_sock(|sock| {
            sock.exchange_dump(
                |seq, pid| build_addr_dump_msg(seq, pid, IpFamily::V6, if_index),
                "addr dump v6",
                |ev| match ev {
                    DumpEvent::Reset => {
                        addrs.clear();
                        Ok(())
                    }
                    DumpEvent::Frame(msg_type, payload) => {
                        if msg_type != RTM_NEWADDR {
                            return Ok(());
                        }
                        let Some(net) = parse_addr_msg_v6(payload, if_index).map_err(|e| {
                            HostNetError::Route(format!("netlink v6 addr parse: {e}"))
                        })?
                        else {
                            return Ok(());
                        };
                        if !addrs.contains(&net) {
                            if addrs.len() >= MAX_RETAINED_ADDRS {
                                return Err(HostNetError::Route(format!(
                                    "netlink v6 addr dump for ifindex {if_index} exceeded {MAX_RETAINED_ADDRS} addresses"
                                )));
                            }
                            addrs.push(net);
                        }
                        Ok(())
                    }
                },
            )
        })?;
        match status {
            DumpStatus::Done => Ok(addrs),
            DumpStatus::Errno {
                errno: libc::EAFNOSUPPORT | libc::EOPNOTSUPP | libc::ENOPROTOOPT,
                ..
            } => Ok(Vec::new()),
            DumpStatus::Errno { errno, extack } => {
                Err(format_nl_errno("addr dump v6", errno, extack.as_deref()))
            }
        }
    }

    fn addr_replace_v4(&mut self, if_index: u32, net: Ipv4Net) -> Result<(), HostNetError> {
        let (errno, extack) = self.with_sock(|sock| {
            let seq = sock.next_seq();
            let msg = build_addr_replace_v4_msg(seq, sock.local_pid, if_index, net);
            sock.exchange_ack(&msg, seq, "addr replace v4")
        })?;
        if errno == 0 {
            Ok(())
        } else {
            Err(format_nl_errno("addr replace v4", errno, extack.as_deref()))
        }
    }

    fn addr_del_v4(&mut self, if_index: u32, net: Ipv4Net) -> Result<(), HostNetError> {
        let (errno, extack) = self.with_sock(|sock| {
            let seq = sock.next_seq();
            let msg = build_addr_del_v4_msg(seq, sock.local_pid, if_index, net);
            sock.exchange_ack(&msg, seq, "addr del v4")
        })?;
        if matches!(
            errno,
            0 | libc::EADDRNOTAVAIL | libc::ENOENT | libc::ENODEV | libc::ESRCH
        ) {
            Ok(())
        } else {
            Err(format_nl_errno("addr del v4", errno, extack.as_deref()))
        }
    }

    fn route_replace(
        &mut self,
        table: u32,
        prefix: IpPrefix,
        action: RouteAction,
    ) -> Result<(), HostNetError> {
        let (errno, extack) = self.with_sock(|sock| {
            let seq = sock.next_seq();
            let msg = build_route_replace_msg(seq, sock.local_pid, table, prefix, action);
            sock.exchange_ack(&msg, seq, "route replace")
        })?;
        if errno == 0 {
            Ok(())
        } else {
            Err(format_nl_errno("route replace", errno, extack.as_deref()))
        }
    }

    fn route_del(
        &mut self,
        table: u32,
        prefix: IpPrefix,
        action: RouteAction,
    ) -> Result<(), HostNetError> {
        let (errno, extack) = self.with_sock(|sock| {
            let seq = sock.next_seq();
            let msg = build_route_del_msg(seq, sock.local_pid, table, prefix, action);
            sock.exchange_ack(&msg, seq, "route del")
        })?;
        if matches!(errno, 0 | libc::ESRCH | libc::ENOENT | libc::ENODEV) {
            Ok(())
        } else {
            Err(format_nl_errno("route del", errno, extack.as_deref()))
        }
    }

    fn route_flush_table(&mut self, family: IpFamily, table: u32) -> Result<(), HostNetError> {
        self.delete_table_routes_where(family, table, "route flush", |_| true)
    }

    fn list_table_routes(
        &mut self,
        family: IpFamily,
        table: u32,
    ) -> Result<Vec<DumpedRoute>, HostNetError> {
        ensure_custom_table(table)?;
        self.dump_table_routes(family, table)
    }

    fn route_prune_stale(
        &mut self,
        family: IpFamily,
        table: u32,
        keep: &[(IpPrefix, RouteAction)],
    ) -> Result<(), HostNetError> {
        let mut saw_del = false;
        let res = self.delete_table_routes_where(family, table, "route prune", |r| {
            let del = !dumped_route_matches_keep(r, keep);
            if del {
                saw_del = true;
            }
            del
        });
        if saw_del && !keep.is_empty() {
            let post = self.dump_table_routes(family, table)?;
            for &(prefix, action) in keep {
                if !post
                    .iter()
                    .any(|r| dumped_route_matches_keep(r, &[(prefix, action)]))
                {
                    super::NetlinkBackend::route_replace(self, table, prefix, action)?;
                }
            }
        }
        res
    }

    fn addr_replace_v6(&mut self, if_index: u32, net: Ipv6Net) -> Result<(), HostNetError> {
        let (errno, extack) = self.with_sock(|sock| {
            let seq = sock.next_seq();
            let msg = build_addr_replace_v6_msg(seq, sock.local_pid, if_index, net);
            sock.exchange_ack(&msg, seq, "addr replace v6")
        })?;
        if errno == 0 {
            Ok(())
        } else {
            Err(format_nl_errno("addr replace v6", errno, extack.as_deref()))
        }
    }

    fn addr_del_v6(&mut self, if_index: u32, net: Ipv6Net) -> Result<(), HostNetError> {
        let (errno, extack) = self.with_sock(|sock| {
            let seq = sock.next_seq();
            let msg = build_addr_del_v6_msg(seq, sock.local_pid, if_index, net);
            sock.exchange_ack(&msg, seq, "addr del v6")
        })?;
        if matches!(
            errno,
            0 | libc::EADDRNOTAVAIL | libc::ENOENT | libc::ENODEV | libc::ESRCH
        ) {
            Ok(())
        } else {
            Err(format_nl_errno("addr del v6", errno, extack.as_deref()))
        }
    }

    fn list_rules(&mut self, family: IpFamily) -> Result<RuleDump, HostNetError> {
        let mut rules = Vec::new();
        let status = self.with_sock(|sock| {
            sock.exchange_dump(
                |seq, pid| build_rule_dump_msg(seq, pid, family),
                "rule dump",
                |ev| match ev {
                    DumpEvent::Reset => {
                        rules.clear();
                        Ok(())
                    }
                    DumpEvent::Frame(msg_type, payload) => {
                        if msg_type != super::RTM_NEWRULE {
                            return Ok(());
                        }
                        let rule = parse_rule_msg(payload)
                            .map_err(|e| HostNetError::Route(format!("netlink rule parse: {e}")))?;
                        if rule.family == family {
                            if rules.len() >= MAX_RETAINED_RULES {
                                return Err(HostNetError::Route(format!(
                                    "netlink rule dump exceeded {MAX_RETAINED_RULES} rules"
                                )));
                            }
                            rules.push(rule);
                        }
                        Ok(())
                    }
                },
            )
        })?;
        match status {
            DumpStatus::Done => Ok(RuleDump::Supported(rules)),
            DumpStatus::Errno {
                errno: libc::EOPNOTSUPP | libc::EAFNOSUPPORT | libc::ENOPROTOOPT,
                ..
            } => Ok(RuleDump::Unsupported),
            DumpStatus::Errno { errno, extack } => {
                Err(format_nl_errno("rule dump", errno, extack.as_deref()))
            }
        }
    }

    fn rule_add(&mut self, spec: &FibRuleSpec) -> Result<bool, HostNetError> {
        let (errno, extack) = self.with_sock(|sock| {
            let seq = sock.next_seq();
            let msg = build_rule_msg(seq, sock.local_pid, true, spec);
            sock.exchange_ack(&msg, seq, "rule add")
        })?;
        match errno {
            0 => Ok(true),
            libc::EEXIST => Ok(false),
            other => Err(format_nl_errno("rule add", other, extack.as_deref())),
        }
    }

    fn rule_del(&mut self, spec: &FibRuleSpec) -> Result<(), HostNetError> {
        let (errno, extack) = self.with_sock(|sock| {
            let seq = sock.next_seq();
            let msg = build_rule_msg(seq, sock.local_pid, false, spec);
            sock.exchange_ack(&msg, seq, "rule del")
        })?;
        if matches!(errno, 0 | libc::ENOENT | libc::ESRCH) {
            Ok(())
        } else {
            Err(format_nl_errno("rule del", errno, extack.as_deref()))
        }
    }

    fn link_del(&mut self, if_name: &str) -> Result<(), HostNetError> {
        let (errno, extack) = self.with_sock(|sock| {
            let seq = sock.next_seq();
            let msg = build_link_del_msg(seq, sock.local_pid, if_name)?;
            sock.exchange_ack(&msg, seq, "link del")
        })?;
        if matches!(errno, 0 | libc::ENODEV | libc::ENOENT)
            || (errno == libc::EOPNOTSUPP && clear_persistent_tun(if_name).is_ok())
        {
            Ok(())
        } else {
            Err(format_nl_errno("link del", errno, extack.as_deref()))
        }
    }
}

fn clear_persistent_tun(if_name: &str) -> Result<(), std::io::Error> {
    if if_name.is_empty() || if_name.len() >= libc::IFNAMSIZ || if_name.bytes().any(|b| b == 0) {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            "invalid persistent tun interface name",
        ));
    }
    // SAFETY: Valid NUL-terminated `/dev/net/tun` path.
    let raw_fd = unsafe { libc::open(c"/dev/net/tun".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if raw_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `raw_fd >= 0` is uniquely owned by `fd`.
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    // SAFETY: Zeroed POD `libc::ifreq`.
    let mut ifr: libc::ifreq = unsafe { core::mem::zeroed() };
    let name_bytes = if_name.as_bytes();
    // SAFETY: `name_bytes.len() < libc::IFNAMSIZ == ifr.ifr_name.len()` and does not overlap.
    unsafe {
        core::ptr::copy_nonoverlapping(
            name_bytes.as_ptr(),
            ifr.ifr_name.as_mut_ptr().cast::<u8>(),
            name_bytes.len(),
        );
    }
    ifr.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short;
    // SAFETY: `fd` is `/dev/net/tun` and `&raw mut ifr` points to initialized `ifreq`.
    if unsafe { libc::ioctl(fd.as_raw_fd(), libc::TUNSETIFF, &raw mut ifr) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let persist_off: libc::c_ulong = 0;
    // SAFETY: `fd` is attached to the target persistent TUN; `0` clears persistence on close.
    if unsafe { libc::ioctl(fd.as_raw_fd(), libc::TUNSETPERSIST, persist_off) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

fn resolve_if_index_best_effort(if_name: &str) -> Option<u32> {
    let cname = CString::new(if_name).ok()?;
    // SAFETY: `cname` is a valid NUL-terminated C string.
    let idx = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    (idx != 0).then_some(idx as u32)
}

/// Non-blocking Linux `AF_NETLINK` (`NETLINK_ROUTE`) multicast socket watching ONLY for
/// external removal/down events on the managed TUN interface, `table 5280`, or Keelscale
/// RPDB rules (`5240..=5267`). Kept runtime-agnostic (`AsRawFd` + `AsFd`) so `ts_host_net`
/// stays free of `tokio` while `ts_runtime` drives it via `AsyncFd`.
pub struct HostTamperSocket {
    fd: OwnedFd,
}

/// Mutable receive buffer and `TamperFilter` paired with [`HostTamperSocket`].
pub struct HostTamperState {
    filter: TamperFilter,
    rx_buf: Vec<u8>,
}

impl HostTamperState {
    fn shrink_rx_buf(&mut self) {
        if self.rx_buf.capacity() > TAMPER_INITIAL_RX_CAP {
            self.rx_buf.truncate(TAMPER_INITIAL_RX_CAP);
            self.rx_buf.shrink_to(TAMPER_INITIAL_RX_CAP);
        }
        if self.rx_buf.len() < TAMPER_INITIAL_RX_CAP {
            self.rx_buf.resize(TAMPER_INITIAL_RX_CAP, 0);
        }
    }

    fn resync_if_index(&mut self) {
        let idx = resolve_if_index_best_effort(self.filter.if_name());
        self.filter.set_if_index(idx);
    }
}

impl AsRawFd for HostTamperSocket {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

impl AsFd for HostTamperSocket {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

impl HostTamperSocket {
    /// Open a non-blocking `NETLINK_ROUTE` multicast watcher for `if_name`.
    pub fn open(if_name: &str) -> std::io::Result<(Self, HostTamperState)> {
        Self::open_with_own_pids(if_name, std::sync::Arc::new(super::OwnNetlinkPids::new()))
    }

    /// Open a non-blocking `NETLINK_ROUTE` multicast watcher paired with `host` so any
    /// `RTM_DEL*` notifications emitted by `host`'s own Netlink socket are ignored (`0 Hz`).
    pub fn open_for_host(
        if_name: &str,
        host: &dyn crate::HostNet,
    ) -> std::io::Result<(Self, HostTamperState)> {
        let own_pids = host
            .own_netlink_pids()
            .unwrap_or_else(|| std::sync::Arc::new(super::OwnNetlinkPids::new()));
        Self::open_with_own_pids(if_name, own_pids)
    }

    fn open_with_own_pids(
        if_name: &str,
        own_pids: std::sync::Arc<super::OwnNetlinkPids>,
    ) -> std::io::Result<(Self, HostTamperState)> {
        // SAFETY: Fresh non-blocking `AF_NETLINK` / `NETLINK_ROUTE` raw socket with `SOCK_CLOEXEC`.
        let raw_fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        };
        if raw_fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `raw_fd >= 0` is uniquely owned here.
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        let groups = libc::RTMGRP_LINK as u32
            | libc::RTMGRP_IPV4_IFADDR as u32
            | libc::RTMGRP_IPV4_ROUTE as u32
            | libc::RTMGRP_IPV6_IFADDR as u32
            | libc::RTMGRP_IPV6_ROUTE as u32;
        // SAFETY: Zeroed POD `sockaddr_nl`.
        let mut addr: libc::sockaddr_nl = unsafe { core::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        addr.nl_pid = 0;
        addr.nl_groups = groups;
        // SAFETY: `addr` is initialized for `size_of::<sockaddr_nl>()` bytes.
        if unsafe {
            libc::bind(
                fd.as_raw_fd(),
                core::ptr::from_ref(&addr).cast::<libc::sockaddr>(),
                core::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error());
        }

        set_sockopt_val(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            &TAMPER_RCVBUF_BYTES,
        );
        set_sockopt_val(
            fd.as_raw_fd(),
            libc::SOL_NETLINK,
            libc::NETLINK_ADD_MEMBERSHIP,
            &RTNLGRP_IPV4_RULE,
        );
        set_sockopt_val(
            fd.as_raw_fd(),
            libc::SOL_NETLINK,
            libc::NETLINK_ADD_MEMBERSHIP,
            &RTNLGRP_IPV6_RULE,
        );

        // Connect strictly to the kernel (`nl_pid = 0`, `nl_groups = 0`) so unprivileged
        // processes in the same netns cannot send unicast datagrams (`-ECONNREFUSED` in
        // `netlink_getsockbyportid`) to induce `ENOBUFS` reconcile storms, while kernel
        // multicast broadcasts (`do_one_broadcast`) continue to arrive normally.
        // SAFETY: Zeroed POD `sockaddr_nl` targeting kernel (`nl_pid = 0`, `nl_groups = 0`).
        let mut kernel_peer: libc::sockaddr_nl = unsafe { core::mem::zeroed() };
        kernel_peer.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        // SAFETY: `kernel_peer` is initialized for `size_of::<sockaddr_nl>()` bytes.
        if unsafe {
            libc::connect(
                fd.as_raw_fd(),
                core::ptr::from_ref(&kernel_peer).cast::<libc::sockaddr>(),
                core::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error());
        }

        // Resolve `if_index` AFTER `bind()` so any link change after this point is buffered.
        let initial_idx = resolve_if_index_best_effort(if_name);
        let state = HostTamperState {
            filter: TamperFilter::with_own_pids(if_name.to_owned(), initial_idx, own_pids),
            rx_buf: vec![0u8; TAMPER_INITIAL_RX_CAP],
        };
        Ok((Self { fd }, state))
    }

    /// Read and classify one queued Netlink datagram non-blockingly.
    ///
    /// Returns `Err(WouldBlock)` once the kernel queue is empty (clearing `AsyncFd` readiness),
    /// `Ok(true)` if external tamper/loss or `ENOBUFS` overflow occurred, or `Ok(false)` for
    /// benign/unrelated frames.
    pub fn recv_step(&self, state: &mut HostTamperState) -> std::io::Result<bool> {
        loop {
            // SAFETY: Zeroed POD `sockaddr_nl` for sender identity inspection.
            let mut peek_peer: libc::sockaddr_nl = unsafe { core::mem::zeroed() };
            let mut peek_len = core::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
            // SAFETY: Non-blocking zero-byte peek with `MSG_PEEK | MSG_TRUNC | MSG_DONTWAIT`.
            let peeked = unsafe {
                libc::recvfrom(
                    self.fd.as_raw_fd(),
                    state.rx_buf.as_mut_ptr().cast::<libc::c_void>(),
                    0,
                    libc::MSG_PEEK | libc::MSG_TRUNC | libc::MSG_DONTWAIT,
                    core::ptr::from_mut(&mut peek_peer).cast::<libc::sockaddr>(),
                    &mut peek_len,
                )
            };
            if peeked < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == ErrorKind::Interrupted {
                    continue;
                }
                if err.raw_os_error() == Some(libc::ENOBUFS) {
                    state.resync_if_index();
                    state.shrink_rx_buf();
                    return Ok(true);
                }
                return Err(err);
            }

            let valid_kernel_peer = (peek_len as usize)
                >= core::mem::size_of::<libc::sockaddr_nl>()
                && peek_peer.nl_family == libc::AF_NETLINK as libc::sa_family_t
                && peek_peer.nl_pid == 0;
            let pkt_len = peeked as usize;
            if !valid_kernel_peer || pkt_len == 0 || pkt_len > TAMPER_MAX_PACKET {
                let mut discard = [0u8; 64];
                loop {
                    // SAFETY: Draining single spoofed/empty/oversized datagram non-blockingly.
                    let rc = unsafe {
                        libc::recvfrom(
                            self.fd.as_raw_fd(),
                            discard.as_mut_ptr().cast::<libc::c_void>(),
                            discard.len(),
                            libc::MSG_TRUNC | libc::MSG_DONTWAIT,
                            core::ptr::null_mut(),
                            core::ptr::null_mut(),
                        )
                    };
                    if rc >= 0 {
                        break;
                    }
                    let err = std::io::Error::last_os_error();
                    if err.kind() == ErrorKind::Interrupted {
                        continue;
                    }
                    if err.raw_os_error() == Some(libc::ENOBUFS) {
                        state.resync_if_index();
                        state.shrink_rx_buf();
                        return Ok(true);
                    }
                    state.shrink_rx_buf();
                    return Err(err);
                }
                state.shrink_rx_buf();
                if valid_kernel_peer && pkt_len > TAMPER_MAX_PACKET {
                    state.resync_if_index();
                    return Ok(true);
                }
                return Ok(false);
            }

            if state.rx_buf.len() < pkt_len {
                state.rx_buf.resize(pkt_len, 0);
            }
            // SAFETY: Zeroed POD `sockaddr_nl` for sender verification on full recv.
            let mut src: libc::sockaddr_nl = unsafe { core::mem::zeroed() };
            let mut src_len = core::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
            // SAFETY: `state.rx_buf` has at least `pkt_len` writable bytes.
            let n = unsafe {
                libc::recvfrom(
                    self.fd.as_raw_fd(),
                    state.rx_buf.as_mut_ptr().cast::<libc::c_void>(),
                    state.rx_buf.len(),
                    libc::MSG_TRUNC | libc::MSG_DONTWAIT,
                    core::ptr::from_mut(&mut src).cast::<libc::sockaddr>(),
                    &mut src_len,
                )
            };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == ErrorKind::Interrupted {
                    continue;
                }
                if err.raw_os_error() == Some(libc::ENOBUFS) {
                    state.resync_if_index();
                    state.shrink_rx_buf();
                    return Ok(true);
                }
                state.shrink_rx_buf();
                return Err(err);
            }
            let valid_src = (src_len as usize) >= core::mem::size_of::<libc::sockaddr_nl>()
                && src.nl_family == libc::AF_NETLINK as libc::sa_family_t
                && src.nl_pid == 0;
            let got_len = n as usize;
            let tampered = if valid_src && got_len > 0 {
                if got_len <= state.rx_buf.len() {
                    state.filter.ingest_packet(&state.rx_buf[..got_len])
                } else {
                    state.resync_if_index();
                    true
                }
            } else {
                false
            };
            state.shrink_rx_buf();
            return Ok(tampered);
        }
    }
}
