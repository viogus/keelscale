//! Sticky local source-IP preservation (`IP_PKTINFO` / `IPV6_RECVPKTINFO` / `IPV6_PKTINFO`) for
//! wildcard-bound underlay UDP sockets on multi-homed hosts.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::io;

use tokio::net::UdpSocket;

/// Sized well above the combined IPv4/IPv6 `cmsghdr` + `in_pktinfo`/`in6_pktinfo` + `UDP_SEGMENT`/`UDP_GRO`
/// cmsgs (~72-88 B on 64-bit Linux dual-stack sockets).
pub(crate) const CMSG_BUF_LEN: usize = 128;

/// Maximum payload encodable in an IPv4 UDP datagram (`65_535 - 20 - 8 = 65_507` bytes).
pub(crate) const MAX_UDP_PAYLOAD_IPV4: usize = (u16::MAX as usize) - 20 - 8;

/// Maximum payload encodable in a standard IPv6 16-bit UDP header (`65_535 - 8 = 65_527` bytes).
/// Rejecting larger payloads up front prevents macOS XNU `flow_divert` (when `SO_SNDBUF` > 64 KiB)
/// from accepting an unencodable datagram and silently dropping it downstream without `EMSGSIZE`.
pub(crate) const MAX_UDP_PAYLOAD_IPV6: usize = (u16::MAX as usize) - 8;

pub(crate) fn max_udp_payload_for(dst: SocketAddr) -> usize {
    if crate::sock::canonical_socket_addr(dst).is_ipv4() {
        MAX_UDP_PAYLOAD_IPV4
    } else {
        MAX_UDP_PAYLOAD_IPV6
    }
}

pub(crate) fn emsgsize_error() -> io::Error {
    #[cfg(unix)]
    {
        io::Error::from_raw_os_error(libc::EMSGSIZE)
    }
    #[cfg(not(unix))]
    {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "UDP payload exceeds 65527 bytes",
        )
    }
}

fn eafnosupport_error() -> io::Error {
    #[cfg(unix)]
    {
        io::Error::from_raw_os_error(libc::EAFNOSUPPORT)
    }
    #[cfg(not(unix))]
    {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "cannot send IPv6 datagram from IPv4 socket",
        )
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) const SOL_UDP: libc::c_int = 17;
#[cfg(any(target_os = "linux", test))]
pub(crate) const UDP_SEGMENT: libc::c_int = 103;
#[cfg(any(target_os = "linux", test))]
pub(crate) const UDP_GRO: libc::c_int = 104;

/// Ancillary metadata parsed from a single `recvmsg` / `recvmmsg` control buffer.
#[cfg_attr(
    not(any(target_vendor = "apple", target_os = "linux", target_os = "freebsd")),
    allow(dead_code)
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct CmsgInfo {
    pub(crate) local_ip: Option<IpAddr>,
    pub(crate) gro_stride: Option<u16>,
}

/// Whether kernel `UDP_GRO` receive coalescing is allowed by environment configuration.
#[cfg(target_os = "linux")]
pub(crate) fn udp_gro_allowed() -> bool {
    std::env::var("KEEL_DISABLE_UDP_OFFLOAD").as_deref() != Ok("1")
        && std::env::var("KEEL_DISABLE_UDP_GRO").as_deref() != Ok("1")
}

/// Whether kernel `UDP_SEGMENT` (UDP GSO) transmit segmentation is allowed by environment configuration.
#[cfg(target_os = "linux")]
pub(crate) fn udp_gso_allowed() -> bool {
    std::env::var("KEEL_DISABLE_UDP_OFFLOAD").as_deref() != Ok("1")
        && std::env::var("KEEL_DISABLE_UDP_GSO").as_deref() != Ok("1")
}

/// Best-effort enable `SOL_UDP / UDP_GRO` on Linux sockets so kernel coalesces inbound UDP bursts
/// up to 64 KiB before delivering them to userspace. Never fails bind.
#[cfg(target_os = "linux")]
pub(crate) fn enable_udp_gro(sock: &UdpSocket) -> bool {
    use std::os::fd::AsRawFd;

    if !udp_gro_allowed() {
        return false;
    }
    let one: libc::c_int = 1;
    // SAFETY: `sock` is a live UDP socket fd for this call, and `one` is a valid `c_int`.
    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            SOL_UDP,
            UDP_GRO,
            (&raw const one).cast(),
            core::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        let err = io::Error::last_os_error();
        tracing::debug!(error = %err, "magicsock: setsockopt UDP_GRO skipped");
        false
    } else {
        true
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn enable_udp_gro(_sock: &UdpSocket) -> bool {
    false
}

/// Control-message buffer aligned for both `libc::cmsghdr` (which has 4-byte alignment on
/// 64-bit musl) and kernel word alignment (`usize`), used by `recvmsg`, `recvmmsg`, and `sendmsg`.
#[cfg(any(target_vendor = "apple", target_os = "linux", target_os = "freebsd"))]
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct AlignedCmsgBuf {
    _align_hdr: [libc::cmsghdr; 0],
    _align_word: [usize; 0],
    pub(crate) buf: [u8; CMSG_BUF_LEN],
}

#[cfg(any(target_vendor = "apple", target_os = "linux", target_os = "freebsd"))]
impl Default for AlignedCmsgBuf {
    fn default() -> Self {
        Self {
            _align_hdr: [],
            _align_word: [],
            buf: [0u8; CMSG_BUF_LEN],
        }
    }
}

/// Whether `ip` is a valid concrete unicast local IP to remember or pin via `PKTINFO`.
///
/// Loopback (`127.0.0.1` / `::1`) is excluded at `MagicSock`'s peer/PKTINFO gate unless the socket
/// itself is explicitly bound to loopback in tests; Tailscale ULA (`fd7a:115c:a1e0::/48`) and
/// IPv4/IPv6 link-local addresses are always rejected here.
pub(crate) fn usable_local_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            !(v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast() || v4.is_link_local())
        }
        IpAddr::V6(v6) => {
            !(v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unicast_link_local()
                || crate::local_addrs::is_tailscale_ula(v6))
        }
    }
}

/// Best-effort enable `IP_PKTINFO` / `IP_RECVDSTADDR` / `IPV6_RECVPKTINFO` on `sock` so received
/// datagrams expose the local interface IP they arrived on. Never fails bind.
#[cfg(any(target_vendor = "apple", target_os = "linux", target_os = "freebsd"))]
pub(crate) fn enable_pktinfo(sock: &UdpSocket, is_ipv6: bool) {
    use std::os::fd::AsRawFd;

    let set_one = |level: libc::c_int, opt: libc::c_int, name: &str| {
        let one: libc::c_int = 1;
        // SAFETY: `sock` is a live UDP socket fd for this call, and `one` is a valid `c_int`.
        let rc = unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                level,
                opt,
                (&raw const one).cast(),
                core::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            let err = io::Error::last_os_error();
            tracing::debug!(option = name, error = %err, "magicsock: setsockopt pktinfo skipped");
        }
    };

    if !is_ipv6 {
        #[cfg(not(target_os = "freebsd"))]
        set_one(libc::IPPROTO_IP, libc::IP_PKTINFO, "IP_PKTINFO");
        #[cfg(target_os = "freebsd")]
        set_one(libc::IPPROTO_IP, libc::IP_RECVDSTADDR, "IP_RECVDSTADDR");
    } else {
        set_one(
            libc::IPPROTO_IPV6,
            libc::IPV6_RECVPKTINFO,
            "IPV6_RECVPKTINFO",
        );
        #[cfg(target_os = "linux")]
        set_one(libc::IPPROTO_IP, libc::IP_PKTINFO, "IP_PKTINFO");
    }
}

#[cfg(not(any(target_vendor = "apple", target_os = "linux", target_os = "freebsd")))]
pub(crate) fn enable_pktinfo(_sock: &UdpSocket, _is_ipv6: bool) {}

/// Convert a raw kernel `sockaddr_storage` + `socklen_t` into a canonical [`SocketAddr`].
#[cfg(any(target_vendor = "apple", target_os = "linux", target_os = "freebsd"))]
pub(crate) fn sockaddr_to_socket_addr(
    storage: libc::sockaddr_storage,
    len: libc::socklen_t,
) -> io::Result<SocketAddr> {
    let len_usize = len as usize;
    if len_usize < core::mem::size_of::<libc::sa_family_t>()
        || len_usize > core::mem::size_of::<libc::sockaddr_storage>()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid UDP source address length",
        ));
    }
    let min_family_len = match storage.ss_family as libc::c_int {
        libc::AF_INET => core::mem::size_of::<libc::sockaddr_in>(),
        libc::AF_INET6 => core::mem::size_of::<libc::sockaddr_in6>(),
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "non-IP UDP source address family",
            ));
        }
    };
    if len_usize < min_family_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated UDP source address",
        ));
    }
    let mut wrapped = socket2::SockAddrStorage::zeroed();
    // SAFETY: `storage` is initialized up to `len` and `sockaddr_storage` matches `view_as`.
    unsafe {
        *wrapped.view_as::<libc::sockaddr_storage>() = storage;
    }
    // SAFETY: `wrapped` holds initialized kernel output with checked length `len`.
    let address = unsafe { socket2::SockAddr::new(wrapped, len) };
    address
        .as_socket()
        .map(crate::sock::canonical_socket_addr)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "non-IP UDP source address"))
}

/// Extract canonical local destination IP and optional `UDP_GRO` stride from ancillary control
/// messages on `hdr`. Walks the full control buffer without short-circuiting so both `PKTINFO` and
/// `UDP_GRO` are captured when attached to the same datagram.
///
/// # Safety
///
/// `hdr.msg_control` must either be null or point to a valid, initialized control buffer of at least
/// `hdr.msg_controllen` bytes aligned for `libc::cmsghdr` as returned by `recvmsg` / `recvmmsg`.
#[cfg(any(target_vendor = "apple", target_os = "linux", target_os = "freebsd"))]
pub(crate) unsafe fn parse_cmsg_info(hdr: &libc::msghdr) -> CmsgInfo {
    let mut info_out = CmsgInfo::default();
    if hdr.msg_control.is_null() || hdr.msg_controllen == 0 {
        return info_out;
    }
    if (hdr.msg_flags & libc::MSG_CTRUNC) != 0 {
        tracing::debug!("magicsock: ignoring ancillary control buffer with MSG_CTRUNC");
        return info_out;
    }
    let ctrl_start = hdr.msg_control as usize;
    #[allow(clippy::unnecessary_cast)]
    let ctrl_len = hdr.msg_controllen as usize;
    let Some(ctrl_end) = ctrl_start.checked_add(ctrl_len) else {
        return info_out;
    };
    let hdr_size = core::mem::size_of::<libc::cmsghdr>();

    // SAFETY: caller upholds `hdr.msg_control` / `hdr.msg_controllen` invariants.
    let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(hdr) };
    while !cmsg.is_null() {
        let cmsg_addr = cmsg as usize;
        if cmsg_addr < ctrl_start || ctrl_end.saturating_sub(cmsg_addr) < hdr_size {
            break;
        }
        // SAFETY: `cmsg_addr` is within `[ctrl_start, ctrl_end)` with at least `hdr_size` bytes left.
        let chdr = unsafe { &*cmsg };
        #[allow(clippy::unnecessary_cast)]
        let cmsg_len = chdr.cmsg_len as usize;
        // Reject tiny/zero `cmsg_len` (Apple `CMSG_NXTHDR` does not check `< sizeof(cmsghdr)` and
        // would loop forever) and truncated trailing control records that exceed `ctrl_end`.
        if cmsg_len < hdr_size || cmsg_len > ctrl_end - cmsg_addr {
            break;
        }
        // SAFETY: `cmsg` is a valid aligned `cmsghdr` within `hdr.msg_control`.
        let data_ptr = unsafe { libc::CMSG_DATA(cmsg) };
        let data_addr = data_ptr as usize;
        let Some(payload_end) = cmsg_addr.checked_add(cmsg_len) else {
            break;
        };
        if data_addr < cmsg_addr || data_addr > payload_end || payload_end > ctrl_end {
            break;
        }

        #[cfg(not(target_os = "freebsd"))]
        let matched_v4 = chdr.cmsg_level == libc::IPPROTO_IP && chdr.cmsg_type == libc::IP_PKTINFO;
        #[cfg(target_os = "freebsd")]
        let matched_v4 =
            chdr.cmsg_level == libc::IPPROTO_IP && chdr.cmsg_type == libc::IP_RECVDSTADDR;

        if matched_v4 {
            #[cfg(not(target_os = "freebsd"))]
            {
                let need = core::mem::size_of::<libc::in_pktinfo>();
                if payload_end - data_addr >= need && info_out.local_ip.is_none() {
                    // SAFETY: `payload_end <= ctrl_end` and `payload_end - data_addr >= sizeof(in_pktinfo)`.
                    let info: libc::in_pktinfo =
                        unsafe { core::ptr::read_unaligned(data_ptr.cast::<libc::in_pktinfo>()) };
                    let header_dst = IpAddr::V4(Ipv4Addr::from(info.ipi_addr.s_addr.to_ne_bytes()));
                    #[cfg(target_os = "linux")]
                    let ip = {
                        let routed_dst =
                            IpAddr::V4(Ipv4Addr::from(info.ipi_spec_dst.s_addr.to_ne_bytes()));
                        if usable_local_ip(routed_dst) {
                            routed_dst
                        } else {
                            header_dst
                        }
                    };
                    #[cfg(not(target_os = "linux"))]
                    let ip = header_dst;
                    if usable_local_ip(ip) {
                        info_out.local_ip = Some(ip);
                    }
                }
            }
            #[cfg(target_os = "freebsd")]
            {
                let need = core::mem::size_of::<libc::in_addr>();
                if payload_end - data_addr >= need && info_out.local_ip.is_none() {
                    // SAFETY: `payload_end <= ctrl_end` and `payload_end - data_addr >= sizeof(in_addr)`.
                    let addr: libc::in_addr =
                        unsafe { core::ptr::read_unaligned(data_ptr.cast::<libc::in_addr>()) };
                    let ip = IpAddr::V4(Ipv4Addr::from(addr.s_addr.to_ne_bytes()));
                    if usable_local_ip(ip) {
                        info_out.local_ip = Some(ip);
                    }
                }
            }
        } else if chdr.cmsg_level == libc::IPPROTO_IPV6 && chdr.cmsg_type == libc::IPV6_PKTINFO {
            let need = core::mem::size_of::<libc::in6_pktinfo>();
            if payload_end - data_addr >= need && info_out.local_ip.is_none() {
                // SAFETY: `payload_end <= ctrl_end` and `payload_end - data_addr >= sizeof(in6_pktinfo)`.
                let info: libc::in6_pktinfo =
                    unsafe { core::ptr::read_unaligned(data_ptr.cast::<libc::in6_pktinfo>()) };
                let ip = IpAddr::V6(Ipv6Addr::from(info.ipi6_addr.s6_addr)).to_canonical();
                if usable_local_ip(ip) {
                    info_out.local_ip = Some(ip);
                }
            }
        } else {
            #[cfg(any(target_os = "linux", test))]
            if chdr.cmsg_level == SOL_UDP && chdr.cmsg_type == UDP_GRO {
                let avail = payload_end - data_addr;
                if avail >= core::mem::size_of::<libc::c_int>() {
                    // Kernel `udp_cmsg_recv` emits `int gso_size` (4 bytes) on Linux.
                    // SAFETY: `payload_end <= ctrl_end` and `avail >= sizeof(c_int)`.
                    let val = unsafe { core::ptr::read_unaligned(data_ptr.cast::<libc::c_int>()) };
                    if let Ok(stride) = u16::try_from(val)
                        && stride > 0
                    {
                        info_out.gro_stride = Some(stride);
                    }
                } else if avail >= core::mem::size_of::<u16>() {
                    // SAFETY: `payload_end <= ctrl_end` and `avail >= sizeof(u16)`.
                    let stride = unsafe { core::ptr::read_unaligned(data_ptr.cast::<u16>()) };
                    if stride > 0 {
                        info_out.gro_stride = Some(stride);
                    }
                }
            }
        }

        // SAFETY: `hdr` and `cmsg` remain valid throughout iteration, and `cmsg_len >= hdr_size`.
        let next = unsafe { libc::CMSG_NXTHDR(hdr, cmsg) };
        if next as usize <= cmsg_addr {
            break;
        }
        cmsg = next;
    }
    info_out
}

/// Extract the canonical local destination IP from ancillary `PKTINFO` control messages on `hdr`.
///
/// # Safety
///
/// `hdr.msg_control` must either be null or point to a valid, initialized control buffer of at least
/// `hdr.msg_controllen` bytes aligned for `libc::cmsghdr` as returned by `recvmsg` / `recvmmsg`.
#[cfg(any(target_vendor = "apple", target_os = "linux", target_os = "freebsd"))]
#[allow(dead_code)]
pub(crate) unsafe fn parse_cmsg(hdr: &libc::msghdr) -> Option<IpAddr> {
    // SAFETY: same preconditions forwarded verbatim to `parse_cmsg_info`.
    unsafe { parse_cmsg_info(hdr) }.local_ip
}

/// Nonblocking single-datagram `recvmsg` returning
/// `(bytes_read, remote_from, cmsg_info, cmsg_truncated, payload_truncated)`.
#[cfg(any(target_vendor = "apple", target_os = "linux", target_os = "freebsd"))]
pub(crate) fn try_recv_from_info_flags(
    sock: &UdpSocket,
    buf: &mut [u8],
) -> io::Result<(usize, SocketAddr, CmsgInfo, bool, bool)> {
    use std::os::fd::AsRawFd;

    // SAFETY: zero-initialized output storage for kernel `recvmsg`.
    let mut from: libc::sockaddr_storage = unsafe { core::mem::zeroed() };
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let mut cmsg_buf = AlignedCmsgBuf::default();
    // SAFETY: zeroed `msghdr` avoids platform private padding fields (such as musl `__pad*`).
    let mut hdr: libc::msghdr = unsafe { core::mem::zeroed() };
    hdr.msg_name = (&raw mut from).cast();
    hdr.msg_namelen = core::mem::size_of_val(&from) as _;
    hdr.msg_iov = &raw mut iov;
    hdr.msg_iovlen = 1 as _;
    hdr.msg_control = cmsg_buf.buf.as_mut_ptr().cast();
    hdr.msg_controllen = core::mem::size_of_val(&cmsg_buf.buf) as _;

    // SAFETY: all pointers inside `hdr` refer to live writable buffers for this synchronous call.
    let n = unsafe { libc::recvmsg(sock.as_raw_fd(), &raw mut hdr, libc::MSG_DONTWAIT) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let cmsg_truncated = (hdr.msg_flags & libc::MSG_CTRUNC) != 0;
    let payload_truncated = (hdr.msg_flags & libc::MSG_TRUNC) != 0;
    let peer = sockaddr_to_socket_addr(from, hdr.msg_namelen)?;
    // SAFETY: `hdr` was just filled by `recvmsg` using `cmsg_buf`.
    let info = unsafe { parse_cmsg_info(&hdr) };
    Ok((
        (n as usize).min(buf.len()),
        peer,
        info,
        cmsg_truncated,
        payload_truncated,
    ))
}

/// Nonblocking single-datagram `recvmsg` returning `(bytes_read, remote_from, cmsg_info)`.
#[cfg(any(target_vendor = "apple", target_os = "linux", target_os = "freebsd"))]
pub(crate) fn try_recv_from_info(
    sock: &UdpSocket,
    buf: &mut [u8],
) -> io::Result<(usize, SocketAddr, CmsgInfo)> {
    let (n, peer, info, _, _) = try_recv_from_info_flags(sock, buf)?;
    Ok((n, peer, info))
}

/// Nonblocking single-datagram `recvmsg` returning `(bytes_read, remote_from, optional_local_ip)`.
#[cfg(any(target_vendor = "apple", target_os = "linux", target_os = "freebsd"))]
#[allow(dead_code)]
pub(crate) fn try_recv_from(
    sock: &UdpSocket,
    buf: &mut [u8],
) -> io::Result<(usize, SocketAddr, Option<IpAddr>)> {
    let (n, peer, info) = try_recv_from_info(sock, buf)?;
    Ok((n, peer, info.local_ip))
}

/// Async single-datagram receive returning
/// `(len, from, cmsg_info, cmsg_truncated, payload_truncated)` via `recvmsg`.
pub(crate) async fn recv_from_info_flags(
    sock: &UdpSocket,
    buf: &mut [u8],
) -> io::Result<(usize, SocketAddr, CmsgInfo, bool, bool)> {
    #[cfg(any(target_vendor = "apple", target_os = "linux", target_os = "freebsd"))]
    {
        sock.async_io(tokio::io::Interest::READABLE, || {
            try_recv_from_info_flags(sock, buf)
        })
        .await
    }
    #[cfg(not(any(target_vendor = "apple", target_os = "linux", target_os = "freebsd")))]
    {
        let (n, from) = sock.recv_from(buf).await?;
        Ok((
            n,
            crate::sock::canonical_socket_addr(from),
            CmsgInfo::default(),
            false,
            false,
        ))
    }
}

/// Async single-datagram receive returning `(len, from, cmsg_info)` via `recvmsg`.
#[allow(dead_code)]
pub(crate) async fn recv_from_info(
    sock: &UdpSocket,
    buf: &mut [u8],
) -> io::Result<(usize, SocketAddr, CmsgInfo)> {
    let (n, from, info, _, _) = recv_from_info_flags(sock, buf).await?;
    Ok((n, from, info))
}

/// Async single-datagram receive extracting `(len, from, local_ip)` via `recvmsg`.
#[allow(dead_code)]
pub(crate) async fn recv_from(
    sock: &UdpSocket,
    buf: &mut [u8],
) -> io::Result<(usize, SocketAddr, Option<IpAddr>)> {
    let (n, from, info) = recv_from_info(sock, buf).await?;
    Ok((n, from, info.local_ip))
}

/// Synchronous non-blocking connected-socket receive returning
/// `(bytes, cmsg_info, cmsg_truncated, payload_truncated)` without requiring `msg_name`.
pub(crate) fn try_recv_connected_cmsg_flags(
    sock: &UdpSocket,
    buf: &mut [u8],
) -> io::Result<(usize, CmsgInfo, bool, bool)> {
    #[cfg(any(target_vendor = "apple", target_os = "linux", target_os = "freebsd"))]
    {
        use std::os::fd::AsRawFd;
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        let mut cmsg_buf = AlignedCmsgBuf::default();
        // SAFETY: zeroed `msghdr` avoids platform private padding fields.
        let mut hdr: libc::msghdr = unsafe { core::mem::zeroed() };
        hdr.msg_iov = &raw mut iov;
        hdr.msg_iovlen = 1 as _;
        hdr.msg_control = cmsg_buf.buf.as_mut_ptr().cast();
        hdr.msg_controllen = core::mem::size_of_val(&cmsg_buf.buf) as _;
        // SAFETY: all pointers inside `hdr` refer to live buffers for this syscall.
        let n = unsafe { libc::recvmsg(sock.as_raw_fd(), &raw mut hdr, libc::MSG_DONTWAIT) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let cmsg_truncated = (hdr.msg_flags & libc::MSG_CTRUNC) != 0;
        let payload_truncated = (hdr.msg_flags & libc::MSG_TRUNC) != 0;
        // SAFETY: `hdr` was just filled by `recvmsg` using `cmsg_buf`.
        let info = unsafe { parse_cmsg_info(&hdr) };
        Ok((
            (n as usize).min(buf.len()),
            info,
            cmsg_truncated,
            payload_truncated,
        ))
    }
    #[cfg(not(any(target_vendor = "apple", target_os = "linux", target_os = "freebsd")))]
    {
        let n = sock.try_recv(buf)?;
        Ok((n.min(buf.len()), CmsgInfo::default(), false, false))
    }
}

/// Synchronous non-blocking connected-socket receive returning `(bytes, cmsg_info, cmsg_truncated)`
/// without requiring the kernel to populate `msg_name`.
#[allow(dead_code)]
pub(crate) fn try_recv_connected_cmsg(
    sock: &UdpSocket,
    buf: &mut [u8],
) -> io::Result<(usize, CmsgInfo, bool)> {
    let (n, info, cmsg_truncated, _) = try_recv_connected_cmsg_flags(sock, buf)?;
    Ok((n, info, cmsg_truncated))
}

/// Async connected-socket receive returning `(bytes, cmsg_info, cmsg_truncated, payload_truncated)`
/// without requiring `msg_name`.
#[cfg_attr(any(target_vendor = "apple", target_os = "linux"), allow(dead_code))]
pub(crate) async fn recv_connected_cmsg_flags(
    sock: &UdpSocket,
    buf: &mut [u8],
) -> io::Result<(usize, CmsgInfo, bool, bool)> {
    sock.async_io(tokio::io::Interest::READABLE, || {
        try_recv_connected_cmsg_flags(sock, buf)
    })
    .await
}

/// Async connected-socket receive returning `(bytes, cmsg_info, cmsg_truncated)` without requiring
/// `msg_name`.
#[allow(dead_code)]
pub(crate) async fn recv_connected_cmsg(
    sock: &UdpSocket,
    buf: &mut [u8],
) -> io::Result<(usize, CmsgInfo, bool)> {
    let (n, info, cmsg_truncated, _) = recv_connected_cmsg_flags(sock, buf).await?;
    Ok((n, info, cmsg_truncated))
}

/// Receive on a connected socket while preserving packet-info `local_ip` without requiring
/// `msg_name`, falling back to the kernel-pinned `local_addr()` only when no ancillary control
/// truncation occurred.
#[allow(dead_code)]
pub(crate) async fn recv_connected(
    sock: &UdpSocket,
    buf: &mut [u8],
) -> io::Result<(usize, Option<IpAddr>)> {
    #[cfg(any(target_vendor = "apple", target_os = "linux", target_os = "freebsd"))]
    {
        let (n, info, truncated) = recv_connected_cmsg(sock, buf).await?;
        let local_ip = info.local_ip.or_else(|| {
            if truncated {
                return None;
            }
            sock.local_addr()
                .ok()
                .map(|a| a.ip().to_canonical())
                .filter(|&ip| usable_local_ip(ip))
        });
        Ok((n, local_ip))
    }
    #[cfg(not(any(target_vendor = "apple", target_os = "linux", target_os = "freebsd")))]
    {
        let n = sock.recv(buf).await?;
        let local_ip = sock
            .local_addr()
            .ok()
            .map(|a| a.ip().to_canonical())
            .filter(|&ip| usable_local_ip(ip));
        Ok((n, local_ip))
    }
}

/// Map `dst` onto `::ffff:a.b.c.d` when targeting an IPv6 dual-stack socket with an IPv4 address.
pub(crate) fn map_dst_for_socket(dst: SocketAddr, v6_socket: bool) -> SocketAddr {
    if v6_socket {
        match dst {
            SocketAddr::V4(v4) => {
                SocketAddr::V6(SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0))
            }
            SocketAddr::V6(v6) => SocketAddr::V6(v6),
        }
    } else {
        dst
    }
}

/// Send `buf` to `dst` using a socket bound at `bound_addr`, mapping IPv4 destinations for Apple
/// dual-stack `[::]` sockets when needed.
pub(crate) fn try_send_to_dual_stack(
    sock: &UdpSocket,
    buf: &[u8],
    dst: SocketAddr,
    bound_addr: SocketAddr,
) -> io::Result<usize> {
    let dst = crate::sock::canonical_socket_addr(dst);
    if buf.len() > max_udp_payload_for(dst) {
        return Err(emsgsize_error());
    }
    if !bound_addr.is_ipv6() && dst.is_ipv6() {
        return Err(eafnosupport_error());
    }
    let wire_dst = map_dst_for_socket(dst, bound_addr.is_ipv6());
    sock.try_send_to(buf, wire_dst)
}

pub(crate) async fn send_to_dual_stack(
    sock: &UdpSocket,
    buf: &[u8],
    dst: SocketAddr,
    bound_addr: SocketAddr,
) -> io::Result<usize> {
    let dst = crate::sock::canonical_socket_addr(dst);
    if buf.len() > max_udp_payload_for(dst) {
        return Err(emsgsize_error());
    }
    // Reject IPv6 destinations on IPv4-bound sockets before invoking `sendto`: on macOS with a
    // NetworkExtension (`flow_divert`) active, `sendto(af_inet_fd, sockaddr_in6)` can be queued
    // into flow-divert and asynchronously poison `SO_ERROR = EHOSTUNREACH` for the next valid send.
    if !bound_addr.is_ipv6() && dst.is_ipv6() {
        return Err(eafnosupport_error());
    }
    let wire_dst = map_dst_for_socket(dst, bound_addr.is_ipv6());
    sock.send_to(buf, wire_dst).await
}

/// Populate `cmsg_buf` with optional `IP_PKTINFO`/`IP_SENDSRCADDR`/`IPV6_PKTINFO` and optional
/// `SOL_UDP`/`UDP_SEGMENT` control messages, returning `msg_controllen` for `msghdr`.
#[cfg(any(target_vendor = "apple", target_os = "linux", target_os = "freebsd"))]
pub(crate) fn encode_tx_cmsgs(
    cmsg_buf: &mut AlignedCmsgBuf,
    src_ip: Option<IpAddr>,
    gso_size: Option<u16>,
) -> usize {
    #[cfg(not(any(target_os = "linux", test)))]
    let gso_size: Option<u16> = {
        let _ = gso_size;
        None
    };

    // SAFETY: `CMSG_SPACE` bounds are checked against `CMSG_BUF_LEN` (128 bytes) before writing.
    unsafe {
        let space_pktinfo = match src_ip {
            None => 0usize,
            Some(IpAddr::V4(_)) => {
                #[cfg(not(target_os = "freebsd"))]
                let v4_size = core::mem::size_of::<libc::in_pktinfo>();
                #[cfg(target_os = "freebsd")]
                let v4_size = core::mem::size_of::<libc::in_addr>();
                libc::CMSG_SPACE(v4_size as _) as usize
            }
            Some(IpAddr::V6(_)) => {
                libc::CMSG_SPACE(core::mem::size_of::<libc::in6_pktinfo>() as _) as usize
            }
        };
        let space_gso = if gso_size.is_some() {
            libc::CMSG_SPACE(core::mem::size_of::<u16>() as _) as usize
        } else {
            0usize
        };
        let total = space_pktinfo + space_gso;
        if total == 0 {
            return 0;
        }
        assert!(total <= CMSG_BUF_LEN, "cmsg buffer overflow");
        cmsg_buf.buf[..total].fill(0);

        let mut hdr: libc::msghdr = core::mem::zeroed();
        hdr.msg_control = cmsg_buf.buf.as_mut_ptr().cast();
        hdr.msg_controllen = total as _;
        #[allow(unused_mut)]
        let mut cmsg = libc::CMSG_FIRSTHDR(&raw const hdr);

        if let Some(ip) = src_ip {
            assert!(!cmsg.is_null());
            match ip {
                IpAddr::V4(src_v4) => {
                    #[cfg(not(target_os = "freebsd"))]
                    {
                        let len =
                            libc::CMSG_LEN(core::mem::size_of::<libc::in_pktinfo>() as _) as usize;
                        (*cmsg).cmsg_level = libc::IPPROTO_IP;
                        (*cmsg).cmsg_type = libc::IP_PKTINFO;
                        (*cmsg).cmsg_len = len as _;
                        let mut info: libc::in_pktinfo = core::mem::zeroed();
                        info.ipi_ifindex = 0;
                        info.ipi_spec_dst.s_addr = u32::from_ne_bytes(src_v4.octets());
                        info.ipi_addr.s_addr = 0;
                        core::ptr::write_unaligned(
                            libc::CMSG_DATA(cmsg).cast::<libc::in_pktinfo>(),
                            info,
                        );
                    }
                    #[cfg(target_os = "freebsd")]
                    {
                        let len =
                            libc::CMSG_LEN(core::mem::size_of::<libc::in_addr>() as _) as usize;
                        (*cmsg).cmsg_level = libc::IPPROTO_IP;
                        (*cmsg).cmsg_type = libc::IP_SENDSRCADDR;
                        (*cmsg).cmsg_len = len as _;
                        let addr = libc::in_addr {
                            s_addr: u32::from_ne_bytes(src_v4.octets()),
                        };
                        core::ptr::write_unaligned(
                            libc::CMSG_DATA(cmsg).cast::<libc::in_addr>(),
                            addr,
                        );
                    }
                }
                IpAddr::V6(src_v6) => {
                    let len =
                        libc::CMSG_LEN(core::mem::size_of::<libc::in6_pktinfo>() as _) as usize;
                    (*cmsg).cmsg_level = libc::IPPROTO_IPV6;
                    (*cmsg).cmsg_type = libc::IPV6_PKTINFO;
                    (*cmsg).cmsg_len = len as _;
                    let mut info: libc::in6_pktinfo = core::mem::zeroed();
                    info.ipi6_addr.s6_addr = src_v6.octets();
                    info.ipi6_ifindex = 0;
                    core::ptr::write_unaligned(
                        libc::CMSG_DATA(cmsg).cast::<libc::in6_pktinfo>(),
                        info,
                    );
                }
            }
            #[cfg(any(target_os = "linux", test))]
            if gso_size.is_some() {
                cmsg = libc::CMSG_NXTHDR(&raw const hdr, cmsg);
            }
        }

        #[cfg(any(target_os = "linux", test))]
        if let Some(seg) = gso_size {
            assert!(!cmsg.is_null());
            let len = libc::CMSG_LEN(core::mem::size_of::<u16>() as _) as usize;
            (*cmsg).cmsg_level = SOL_UDP;
            (*cmsg).cmsg_type = UDP_SEGMENT;
            (*cmsg).cmsg_len = len as _;
            core::ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<u16>(), seg);
        }

        total
    }
}

/// Populate `cmsg_buf` with an `IP_PKTINFO` / `IP_SENDSRCADDR` / `IPV6_PKTINFO` control message
/// for `src_ip` and return the `msg_controllen` byte count to install on `msghdr`.
#[cfg(any(target_vendor = "apple", target_os = "linux", target_os = "freebsd"))]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn encode_pktinfo_cmsg(cmsg_buf: &mut AlignedCmsgBuf, src_ip: IpAddr) -> usize {
    encode_tx_cmsgs(cmsg_buf, Some(src_ip), None)
}

/// Whether `PKTINFO` source pinning may be used on a wildcard socket bound at `bound_addr` for
/// destination `dst` and canonical source `local_ip`.
#[cfg(any(target_vendor = "apple", target_os = "linux", target_os = "freebsd"))]
pub(crate) fn can_use_pktinfo(
    dst: SocketAddr,
    local_ip: Option<IpAddr>,
    bound_addr: SocketAddr,
) -> Option<IpAddr> {
    let src_ip = local_ip.map(|ip| ip.to_canonical())?;
    let allowed = bound_addr.ip().is_unspecified()
        && usable_local_ip(src_ip)
        && src_ip.is_ipv4() == dst.is_ipv4()
        && (!bound_addr.is_ipv4() || dst.is_ipv4())
        && !(cfg!(any(target_vendor = "apple", target_os = "freebsd"))
            && bound_addr.is_ipv6()
            && dst.is_ipv4());
    allowed.then_some(src_ip)
}

#[cfg(any(target_vendor = "apple", target_os = "linux", target_os = "freebsd"))]
fn try_sendmsg_with_pktinfo(
    sock: &UdpSocket,
    buf: &[u8],
    wire_dst: SocketAddr,
    src_ip: IpAddr,
) -> io::Result<usize> {
    use std::os::fd::AsRawFd;

    let raw_dst: socket2::SockAddr = wire_dst.into();
    let mut iov = libc::iovec {
        iov_base: buf.as_ptr().cast_mut().cast(),
        iov_len: buf.len(),
    };
    let mut cmsg_buf = AlignedCmsgBuf::default();
    let controllen = encode_pktinfo_cmsg(&mut cmsg_buf, src_ip);
    // SAFETY: zeroed `msghdr` avoids platform private padding fields (such as musl `__pad*`).
    let mut hdr: libc::msghdr = unsafe { core::mem::zeroed() };
    hdr.msg_name = raw_dst.as_ptr().cast_mut().cast();
    hdr.msg_namelen = raw_dst.len() as _;
    hdr.msg_iov = &raw mut iov;
    hdr.msg_iovlen = 1 as _;
    hdr.msg_control = cmsg_buf.buf.as_mut_ptr().cast();
    hdr.msg_controllen = controllen as _;

    for _ in 0..3 {
        // SAFETY: `hdr`, `iov`, `raw_dst`, and `cmsg_buf` outlive this synchronous nonblocking call.
        let n = unsafe { libc::sendmsg(sock.as_raw_fd(), &raw const hdr, libc::MSG_DONTWAIT) };
        if n >= 0 {
            return Ok(n as usize);
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EINTR) {
            return Err(err);
        }
    }
    Err(io::Error::from_raw_os_error(libc::EINTR))
}

#[cfg(any(target_vendor = "apple", target_os = "linux", target_os = "freebsd"))]
pub(crate) fn should_fallback_from_pktinfo_error(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(
            libc::EINVAL
                | libc::EADDRNOTAVAIL
                | libc::ENETUNREACH
                | libc::EHOSTUNREACH
                | libc::EAFNOSUPPORT
                | libc::EPERM
                | libc::EACCES
                | libc::ENETDOWN
                | libc::EHOSTDOWN
                | libc::ENODEV
                | libc::ENXIO
                | libc::EINTR
        )
    )
}

/// Send `buf` to `dst`, optionally pinning source address `local_ip` via `IP_PKTINFO` /
/// `IPV6_PKTINFO` when `sock` is wildcard-bound.
///
/// Returns `Ok(local_ip_invalidated)` where `true` means `sendmsg` with `local_ip` failed due to a
/// stale or unusable source IP (e.g., PPPoE reconnect) and succeeded via plain `send_to` fallback so
/// callers should clear the cached `local_ip` on that candidate.
pub(crate) fn try_send_to_from(
    sock: &UdpSocket,
    buf: &[u8],
    dst: SocketAddr,
    local_ip: Option<IpAddr>,
    bound_addr: SocketAddr,
) -> io::Result<bool> {
    let dst = crate::sock::canonical_socket_addr(dst);
    if buf.len() > max_udp_payload_for(dst) {
        return Err(emsgsize_error());
    }

    let mut invalidated = false;
    #[cfg(any(target_vendor = "apple", target_os = "linux", target_os = "freebsd"))]
    {
        if let Some(src_ip) = can_use_pktinfo(dst, local_ip, bound_addr) {
            let wire_dst = map_dst_for_socket(dst, bound_addr.is_ipv6());
            match sock.try_io(tokio::io::Interest::WRITABLE, || {
                try_sendmsg_with_pktinfo(sock, buf, wire_dst, src_ip)
            }) {
                Ok(_) => return Ok(false),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Err(e),
                Err(e) if should_fallback_from_pktinfo_error(&e) => {
                    tracing::debug!(
                        %dst,
                        %src_ip,
                        error = %e,
                        "magicsock: sendmsg with PKTINFO failed; falling back to plain send_to"
                    );
                    invalidated = true;
                }
                Err(e) => return Err(e),
            }
        }
    }

    #[cfg(not(any(target_vendor = "apple", target_os = "linux", target_os = "freebsd")))]
    let _ = local_ip;

    try_send_to_dual_stack(sock, buf, dst, bound_addr)?;
    Ok(invalidated)
}

pub(crate) async fn send_to_from(
    sock: &UdpSocket,
    buf: &[u8],
    dst: SocketAddr,
    local_ip: Option<IpAddr>,
    bound_addr: SocketAddr,
) -> io::Result<bool> {
    let dst = crate::sock::canonical_socket_addr(dst);
    if buf.len() > max_udp_payload_for(dst) {
        return Err(emsgsize_error());
    }

    let mut invalidated = false;
    #[cfg(any(target_vendor = "apple", target_os = "linux", target_os = "freebsd"))]
    {
        if let Some(src_ip) = can_use_pktinfo(dst, local_ip, bound_addr) {
            let wire_dst = map_dst_for_socket(dst, bound_addr.is_ipv6());
            match sock
                .async_io(tokio::io::Interest::WRITABLE, || {
                    try_sendmsg_with_pktinfo(sock, buf, wire_dst, src_ip)
                })
                .await
            {
                Ok(_) => return Ok(false),
                Err(e) if should_fallback_from_pktinfo_error(&e) => {
                    tracing::debug!(
                        %dst,
                        %src_ip,
                        error = %e,
                        "magicsock: sendmsg with PKTINFO failed; falling back to plain send_to"
                    );
                    invalidated = true;
                }
                Err(e) => return Err(e),
            }
        }
    }

    #[cfg(not(any(target_vendor = "apple", target_os = "linux", target_os = "freebsd")))]
    let _ = local_ip;

    send_to_dual_stack(sock, buf, dst, bound_addr).await?;
    Ok(invalidated)
}

#[cfg(all(
    test,
    any(target_vendor = "apple", target_os = "linux", target_os = "freebsd")
))]
mod tests {
    use super::*;

    #[test]
    fn usable_local_ip_filters_non_unicast_or_link_local() {
        assert!(usable_local_ip("192.168.10.1".parse().unwrap()));
        assert!(usable_local_ip("::ffff:192.168.10.1".parse().unwrap()));
        assert!(usable_local_ip("2001:db8::1".parse().unwrap()));
        assert!(usable_local_ip("fd12:3456:789a::1".parse().unwrap()));
        for rejected in [
            "0.0.0.0",
            "169.254.169.254",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "fe80::1",
            "ff02::1",
            "fd7a:115c:a1e0::1",
        ] {
            assert!(
                !usable_local_ip(rejected.parse().unwrap()),
                "{rejected} must not be usable"
            );
        }
    }

    #[test]
    fn parse_cmsg_rejects_ctrunc_zero_len_and_truncated_bounds() {
        let mut buf = AlignedCmsgBuf::default();
        // Zero-initialized header (`cmsg_len == 0`) must terminate immediately, never loop.
        // SAFETY: an all-zero `msghdr` is a valid value (null pointers, zero lengths, no flags); it has no
        // non-zero validity invariants, and no pointer is dereferenced.
        let mut hdr: libc::msghdr = unsafe { core::mem::zeroed() };
        hdr.msg_control = buf.buf.as_mut_ptr().cast();
        hdr.msg_controllen = core::mem::size_of::<libc::cmsghdr>() as _;
        // SAFETY: `hdr.msg_control` is `buf.buf` (live, zero-initialized, `cmsghdr`-aligned via `AlignedCmsgBuf`) and
        // `msg_controllen = size_of::<cmsghdr>()` <= `CMSG_BUF_LEN`, which is `parse_cmsg`'s contract.
        assert_eq!(unsafe { parse_cmsg(&hdr) }, None);

        // Build a valid IPv6 PKTINFO header, then shrink `msg_controllen` below payload end.
        // SAFETY: `CMSG_SPACE` is pure size arithmetic on a constant argument; it dereferences no pointer.
        let space =
            unsafe { libc::CMSG_SPACE(core::mem::size_of::<libc::in6_pktinfo>() as _) } as usize;
        // SAFETY: `CMSG_LEN` is pure size arithmetic on a constant argument; it dereferences no pointer.
        let len =
            unsafe { libc::CMSG_LEN(core::mem::size_of::<libc::in6_pktinfo>() as _) } as usize;
        hdr.msg_controllen = space as _;
        // SAFETY: `hdr` is a valid `msghdr` with `msg_control = buf.buf` and `msg_controllen = CMSG_SPACE(in6_pktinfo)`
        // >= `size_of::<cmsghdr>()`, so `CMSG_FIRSTHDR` returns a pointer to the start of `buf.buf`.
        let cmsg = unsafe { libc::CMSG_FIRSTHDR(&raw const hdr) };
        assert!(!cmsg.is_null());
        // SAFETY: `cmsg` is non-null (asserted) and is the start of `buf.buf` (`cmsghdr`-aligned, 128 bytes). `CMSG_SPACE(in6_pktinfo)`
        // <= `CMSG_BUF_LEN`, so the header and the `in6_pktinfo` at `CMSG_DATA(cmsg)` lie inside the buffer;
        // `write_unaligned` needs no payload alignment.
        unsafe {
            (*cmsg).cmsg_level = libc::IPPROTO_IPV6;
            (*cmsg).cmsg_type = libc::IPV6_PKTINFO;
            (*cmsg).cmsg_len = len as _;
            let mut info: libc::in6_pktinfo = core::mem::zeroed();
            info.ipi6_addr.s6_addr = "2001:db8::1".parse::<Ipv6Addr>().unwrap().octets();
            core::ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<libc::in6_pktinfo>(), info);
        }
        assert_eq!(
            // SAFETY: `hdr.msg_control` is `buf.buf` (live, initialized, `cmsghdr`-aligned) and `msg_controllen` is
            // `CMSG_SPACE(in6_pktinfo)` <= 128; the cmsg written above lies fully inside it, as `parse_cmsg` requires.
            unsafe { parse_cmsg(&hdr) },
            Some(IpAddr::V6("2001:db8::1".parse().unwrap()))
        );

        // Truncated buffer (`msg_controllen` smaller than `cmsg_len`) must return None safely.
        hdr.msg_controllen = (len - 4) as _;
        // SAFETY: `hdr.msg_control` is still the live, initialized, aligned `buf.buf`; shrinking `msg_controllen` to
        // `len - 4` only shortens the readable range, so the `parse_cmsg` contract holds.
        assert_eq!(unsafe { parse_cmsg(&hdr) }, None);

        // Explicit `MSG_CTRUNC` flag must be ignored safely.
        hdr.msg_controllen = space as _;
        hdr.msg_flags = libc::MSG_CTRUNC;
        // SAFETY: `hdr.msg_control` is still the live, initialized, aligned `buf.buf` and `msg_controllen` (`space`) <= 128;
        // with `MSG_CTRUNC` set `parse_cmsg` returns before touching the buffer.
        assert_eq!(unsafe { parse_cmsg(&hdr) }, None);
    }

    #[test]
    fn parse_cmsg_info_captures_combined_pktinfo_and_udp_gro() {
        let mut buf = AlignedCmsgBuf::default();
        #[cfg(not(target_os = "freebsd"))]
        let pkt_payload_size = core::mem::size_of::<libc::in_pktinfo>();
        #[cfg(target_os = "freebsd")]
        let pkt_payload_size = core::mem::size_of::<libc::in_addr>();
        // SAFETY: `CMSG_SPACE` is pure size arithmetic on a constant argument; it dereferences no pointer.
        let space_pkt = unsafe { libc::CMSG_SPACE(pkt_payload_size as _) } as usize;
        // SAFETY: `CMSG_LEN` is pure size arithmetic on a constant argument; it dereferences no pointer.
        let len_pkt = unsafe { libc::CMSG_LEN(pkt_payload_size as _) } as usize;
        // SAFETY: `CMSG_SPACE` is pure size arithmetic on a constant argument; it dereferences no pointer.
        let space_gro =
            unsafe { libc::CMSG_SPACE(core::mem::size_of::<libc::c_int>() as _) } as usize;
        // SAFETY: `CMSG_LEN` is pure size arithmetic on a constant argument; it dereferences no pointer.
        let len_gro = unsafe { libc::CMSG_LEN(core::mem::size_of::<libc::c_int>() as _) } as usize;

        // SAFETY: an all-zero `msghdr` is a valid value (null pointers, zero lengths, no flags); it has no
        // non-zero validity invariants, and no pointer is dereferenced.
        let mut hdr: libc::msghdr = unsafe { core::mem::zeroed() };
        hdr.msg_control = buf.buf.as_mut_ptr().cast();
        hdr.msg_controllen = (space_pkt + space_gro) as _;

        // SAFETY: `hdr.msg_control` is `buf.buf` (`cmsghdr`-aligned, 128 bytes) with `msg_controllen = space_pkt + space_gro`
        // (<= `CMSG_BUF_LEN`, >= 2 headers), so `CMSG_FIRSTHDR` is non-null and `c1` and its IPv4 pktinfo payload are in-bounds.
        // `c2` is asserted non-null and `CMSG_NXTHDR` keeps it within `msg_controllen`, which has room for the `c_int` payload;
        // `write_unaligned` needs no payload alignment.
        unsafe {
            let c1 = libc::CMSG_FIRSTHDR(&raw const hdr);
            (*c1).cmsg_level = libc::IPPROTO_IP;
            #[cfg(not(target_os = "freebsd"))]
            {
                (*c1).cmsg_type = libc::IP_PKTINFO;
                (*c1).cmsg_len = len_pkt as _;
                let mut info: libc::in_pktinfo = core::mem::zeroed();
                info.ipi_addr.s_addr = u32::from_ne_bytes([192, 0, 2, 10]);
                #[cfg(target_os = "linux")]
                {
                    info.ipi_spec_dst.s_addr = u32::from_ne_bytes([192, 0, 2, 10]);
                }
                core::ptr::write_unaligned(libc::CMSG_DATA(c1).cast::<libc::in_pktinfo>(), info);
            }
            #[cfg(target_os = "freebsd")]
            {
                (*c1).cmsg_type = libc::IP_RECVDSTADDR;
                (*c1).cmsg_len = len_pkt as _;
                let addr = libc::in_addr {
                    s_addr: u32::from_ne_bytes([192, 0, 2, 10]),
                };
                core::ptr::write_unaligned(libc::CMSG_DATA(c1).cast::<libc::in_addr>(), addr);
            }

            let c2 = libc::CMSG_NXTHDR(&raw const hdr, c1);
            assert!(!c2.is_null());
            (*c2).cmsg_level = SOL_UDP;
            (*c2).cmsg_type = UDP_GRO;
            (*c2).cmsg_len = len_gro as _;
            core::ptr::write_unaligned(
                libc::CMSG_DATA(c2).cast::<libc::c_int>(),
                1456 as libc::c_int,
            );
        }

        // SAFETY: `hdr.msg_control` is `buf.buf` (live, initialized, `cmsghdr`-aligned) and `msg_controllen`
        // (`space_pkt + space_gro`) <= 128 covers exactly the two cmsgs written above, as `parse_cmsg_info` requires.
        let parsed = unsafe { parse_cmsg_info(&hdr) };
        assert_eq!(
            parsed.local_ip,
            Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)))
        );
        assert_eq!(parsed.gro_stride, Some(1456));

        // Compatibility: 2-byte `u16` UDP_GRO payload also parses cleanly.
        let mut buf16 = AlignedCmsgBuf::default();
        // SAFETY: `CMSG_SPACE` is pure size arithmetic on a constant argument; it dereferences no pointer.
        let space_gro16 = unsafe { libc::CMSG_SPACE(core::mem::size_of::<u16>() as _) } as usize;
        // SAFETY: `CMSG_LEN` is pure size arithmetic on a constant argument; it dereferences no pointer.
        let len_gro16 = unsafe { libc::CMSG_LEN(core::mem::size_of::<u16>() as _) } as usize;
        // SAFETY: an all-zero `msghdr` is a valid value (null pointers, zero lengths, no flags); it has no
        // non-zero validity invariants, and no pointer is dereferenced.
        let mut hdr16: libc::msghdr = unsafe { core::mem::zeroed() };
        hdr16.msg_control = buf16.buf.as_mut_ptr().cast();
        hdr16.msg_controllen = space_gro16 as _;
        // SAFETY: `hdr16.msg_control` is `buf16.buf` (`cmsghdr`-aligned, 128 bytes) and `msg_controllen = CMSG_SPACE(u16)` >=
        // `size_of::<cmsghdr>()`, so `CMSG_FIRSTHDR` is non-null and the header and `u16` payload at `CMSG_DATA(c1)` are in-bounds.
        unsafe {
            let c1 = libc::CMSG_FIRSTHDR(&raw const hdr16);
            (*c1).cmsg_level = SOL_UDP;
            (*c1).cmsg_type = UDP_GRO;
            (*c1).cmsg_len = len_gro16 as _;
            core::ptr::write_unaligned(libc::CMSG_DATA(c1).cast::<u16>(), 1312u16);
        }
        // SAFETY: `hdr16.msg_control` is `buf16.buf` (live, initialized, aligned) and `msg_controllen = CMSG_SPACE(u16)` <= 128,
        // which holds the cmsg written above, as `parse_cmsg_info` requires.
        assert_eq!(unsafe { parse_cmsg_info(&hdr16) }.gro_stride, Some(1312));
    }

    #[test]
    fn encode_tx_cmsgs_packs_pktinfo_and_udp_segment_cleanly() {
        let mut buf = AlignedCmsgBuf::default();
        let total = encode_tx_cmsgs(&mut buf, Some("2001:db8::9".parse().unwrap()), Some(1456));
        assert!(total > 0 && total <= CMSG_BUF_LEN);

        // SAFETY: an all-zero `msghdr` is a valid value (null pointers, zero lengths, no flags); it has no
        // non-zero validity invariants, and no pointer is dereferenced.
        let mut hdr: libc::msghdr = unsafe { core::mem::zeroed() };
        hdr.msg_control = buf.buf.as_mut_ptr().cast();
        hdr.msg_controllen = total as _;

        // SAFETY: `hdr.msg_control` is `buf.buf` (`cmsghdr`-aligned) and `msg_controllen = total` (<= `CMSG_BUF_LEN`,
        // >= `size_of::<cmsghdr>()`) as returned by `encode_tx_cmsgs`, so `CMSG_FIRSTHDR` points at the first header.
        let c1 = unsafe { libc::CMSG_FIRSTHDR(&raw const hdr) };
        assert!(!c1.is_null());
        // SAFETY: `c1` is non-null (asserted) and points at the header `encode_tx_cmsgs` wrote at the start of the aligned `buf.buf`,
        // inside `total` bytes, so reading `cmsg_level` / `cmsg_type` is in-bounds and initialized.
        unsafe {
            assert_eq!((*c1).cmsg_level, libc::IPPROTO_IPV6);
            assert_eq!((*c1).cmsg_type, libc::IPV6_PKTINFO);
        }
        // SAFETY: `hdr` is valid as above, and `c1` is a non-null in-buffer `cmsghdr` whose `cmsg_len` was set by `encode_tx_cmsgs`,
        // so `CMSG_NXTHDR` computes the next header within `msg_controllen` or returns null.
        let c2 = unsafe { libc::CMSG_NXTHDR(&raw const hdr, c1) };
        assert!(!c2.is_null());
        // SAFETY: `c2` is non-null (asserted) and points at the `UDP_SEGMENT` header `encode_tx_cmsgs` wrote inside `total` bytes;
        // its `u16` payload at `CMSG_DATA(c2)` was written there (`CMSG_SPACE(u16)` reserved), so the unaligned read is in-bounds.
        unsafe {
            assert_eq!((*c2).cmsg_level, SOL_UDP);
            assert_eq!((*c2).cmsg_type, UDP_SEGMENT);
            let seg = core::ptr::read_unaligned(libc::CMSG_DATA(c2).cast::<u16>());
            assert_eq!(seg, 1456);
        }
    }

    #[tokio::test]
    async fn pktinfo_roundtrip_and_stale_source_fallback_ipv4() {
        let std_rx = {
            let s = socket2::Socket::new(
                socket2::Domain::IPV4,
                socket2::Type::DGRAM,
                Some(socket2::Protocol::UDP),
            )
            .unwrap();
            s.set_nonblocking(true).unwrap();
            s.bind(&SocketAddr::from(([0, 0, 0, 0], 0)).into()).unwrap();
            s
        };
        let server = UdpSocket::from_std(std_rx.into()).unwrap();
        let bound_addr = server.local_addr().unwrap();
        enable_pktinfo(&server, false);

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client.local_addr().unwrap();
        let server_loopback = SocketAddr::from(([127, 0, 0, 1], bound_addr.port()));

        client
            .send_to(b"hello-pktinfo", server_loopback)
            .await
            .unwrap();
        let mut buf = [0u8; 128];
        let (n, from, local_ip) = recv_from(&server, &mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"hello-pktinfo");
        assert_eq!(from, client_addr);
        assert_eq!(local_ip, Some(IpAddr::V4(Ipv4Addr::LOCALHOST)));

        let invalidated = send_to_from(&server, b"reply-sticky", from, local_ip, bound_addr)
            .await
            .unwrap();
        assert!(!invalidated);

        let (n, reply_from) = client.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"reply-sticky");
        assert_eq!(reply_from, server_loopback);

        // Passing an unowned source IP falls back cleanly to plain `send_to` without dropping data.
        let unowned: IpAddr = "198.51.100.99".parse().unwrap();
        let invalidated = send_to_from(&server, b"reply-fallback", from, Some(unowned), bound_addr)
            .await
            .unwrap();
        assert!(
            invalidated,
            "unowned source IP must trigger fallback and signal invalidation"
        );

        let (n, reply_from) = client.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"reply-fallback");
        assert_eq!(reply_from, server_loopback);
    }

    #[tokio::test]
    async fn pktinfo_roundtrip_dual_stack_ipv6_loopback() {
        let s = socket2::Socket::new(
            socket2::Domain::IPV6,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )
        .unwrap();
        s.set_only_v6(false).unwrap();
        s.set_nonblocking(true).unwrap();
        s.bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)).into())
            .unwrap();
        let server = UdpSocket::from_std(s.into()).unwrap();
        let bound_addr = server.local_addr().unwrap();
        enable_pktinfo(&server, true);

        let Ok(client) = UdpSocket::bind("[::1]:0").await else {
            return;
        };
        let client_addr = client.local_addr().unwrap();
        let server_v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, bound_addr.port()));

        client.send_to(b"hello-v6", server_v6).await.unwrap();
        let mut buf = [0u8; 128];
        let (n, from, local_ip) = recv_from(&server, &mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"hello-v6");
        assert_eq!(from, client_addr);
        assert_eq!(local_ip, Some(IpAddr::V6(Ipv6Addr::LOCALHOST)));

        let invalidated = send_to_from(&server, b"reply-v6", from, local_ip, bound_addr)
            .await
            .unwrap();
        assert!(!invalidated);

        let (n, reply_from) = client.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"reply-v6");
        assert_eq!(reply_from, server_v6);
    }

    #[tokio::test]
    async fn dual_stack_ipv6_socket_sends_and_receives_ipv4_loopback() {
        let s = socket2::Socket::new(
            socket2::Domain::IPV6,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )
        .unwrap();
        s.set_only_v6(false).unwrap();
        s.set_nonblocking(true).unwrap();
        let Ok(()) = s.bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)).into()) else {
            return;
        };
        let server = UdpSocket::from_std(s.into()).unwrap();
        let bound_addr = server.local_addr().unwrap();
        enable_pktinfo(&server, true);

        let client_v4 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client_v4.local_addr().unwrap();
        let server_v4 = SocketAddr::from(([127, 0, 0, 1], bound_addr.port()));

        client_v4.send_to(b"hello-ds-v4", server_v4).await.unwrap();
        let mut buf = [0u8; 128];
        let (n, from, local_ip) = recv_from(&server, &mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"hello-ds-v4");
        assert_eq!(from, client_addr);

        let invalidated = send_to_from(&server, b"reply-ds-v4", client_addr, local_ip, bound_addr)
            .await
            .unwrap();
        assert!(!invalidated);

        let (n, reply_from) = client_v4.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"reply-ds-v4");
        assert_eq!(reply_from, server_v4);
    }
}
