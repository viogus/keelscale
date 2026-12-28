//! Native Unix (`Linux`, `macOS`, `FreeBSD`) TUN device file descriptor & async Tokio wrapper.
//!
//! Opens `/dev/net/tun` (Linux), `PF_SYSTEM` `utun` sockets (macOS), or cloning `/dev/tun` with
//! `TUNSIFHEAD` + `SIOCSIFNAME` (FreeBSD) directly via `libc` and `tokio::io::unix::AsyncFd` with
//! zero `tun-rs` / `netconfig-rs` / `nix` dependencies.

use alloc::string::String;
use core::{
    mem, ptr,
    task::{Context, Poll},
};
use std::{
    io::{self, ErrorKind},
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
};

use tokio::io::{
    Interest,
    unix::{AsyncFd, AsyncFdReadyGuard},
};

use super::Error;

fn map_open_err(err: io::Error) -> Error {
    if err.kind() == ErrorKind::PermissionDenied {
        Error::RootUserRequired
    } else {
        Error::IoError(err)
    }
}

fn check_ret(rc: libc::c_int) -> io::Result<()> {
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Strict library-level validation of TUN interface names (`1..IFNAMSIZ` bytes, ASCII
/// `[A-Za-z0-9._-]`, no leading `-` / `.`, and no `..`).
#[cfg_attr(
    not(any(target_os = "linux", target_os = "macos", target_os = "freebsd", test)),
    allow(dead_code)
)]
fn validate_tun_ifname(name: &str) -> Result<(), Error> {
    let bytes = name.as_bytes();
    if bytes.is_empty()
        || bytes.len() >= libc::IFNAMSIZ
        || bytes[0] == b'-'
        || bytes[0] == b'.'
        || name.contains("..")
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'_' | b'-' | b'.'))
    {
        return Err(Error::IoError(io::Error::new(
            ErrorKind::InvalidInput,
            "invalid TUN interface name",
        )));
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
fn verify_chr_device(fd: RawFd, label: &str) -> Result<(), Error> {
    // SAFETY: `fd` is an open file descriptor and `st` is zero-initialized before `fstat`.
    let mut st: libc::stat = unsafe { mem::zeroed() };
    // SAFETY: `fstat` writes to `st` for the valid descriptor `fd`.
    if unsafe { libc::fstat(fd, &raw mut st) } < 0 {
        return Err(map_open_err(io::Error::last_os_error()));
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFCHR {
        return Err(Error::IoError(io::Error::new(
            ErrorKind::InvalidInput,
            alloc::format!("{label} is not a character device"),
        )));
    }
    Ok(())
}

fn set_fd_nonblocking(fd: RawFd, nonblocking: bool) -> io::Result<()> {
    // SAFETY: `fd` is an open file descriptor owned by `SyncTunDevice`.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    let next = if nonblocking {
        flags | libc::O_NONBLOCK
    } else {
        flags & !libc::O_NONBLOCK
    };
    if next != flags {
        // SAFETY: setting `O_NONBLOCK` on a valid open fd.
        check_ret(unsafe { libc::fcntl(fd, libc::F_SETFL, next) })?;
    }
    Ok(())
}

/// Upper bound on concurrent kernel TUN queues attached to a single interface (`IFF_MULTI_QUEUE`).
pub const MAX_TUN_QUEUES: usize = 8;

/// Synchronous Unix TUN device handle backed by a kernel file descriptor.
pub struct SyncTunDevice {
    fd: mem::ManuallyDrop<OwnedFd>,
    name: String,
    mtu: u16,
    vnet_hdr: bool,
    udp_gso: bool,
}

impl Drop for SyncTunDevice {
    fn drop(&mut self) {
        // SAFETY: `self.fd` is initialized at construction and dropped once here. Closing the TUN
        // descriptor BEFORE `platform::destroy_on_drop` is required on FreeBSD, where
        // `SIOCIFDESTROY` on a still-open `if_tun` clone fails with `EBUSY`.
        unsafe {
            mem::ManuallyDrop::drop(&mut self.fd);
        }
        platform::destroy_on_drop(&self.name);
    }
}

impl SyncTunDevice {
    /// Opens and configures an OS TUN interface, synchronously returning [`Error::RootUserRequired`]
    /// if the caller lacks `CAP_NET_ADMIN` / root privileges (without requiring a Tokio reactor).
    pub fn open(
        name: Option<&str>,
        mtu: u16,
        offload: bool,
        prefix: Option<ipnet::IpNet>,
        prefix_v6: Option<ipnet::Ipv6Net>,
    ) -> Result<Self, Error> {
        if mtu == 0 {
            return Err(Error::IoError(io::Error::new(
                ErrorKind::InvalidInput,
                "TUN MTU must be non-zero",
            )));
        }
        platform::open_tun(name, mtu, offload, prefix, prefix_v6)
    }

    /// Opens `1..=MAX_TUN_QUEUES` synchronous TUN queue descriptors attached to the same interface.
    ///
    /// On Linux when `queues > 1`, creates an `IFF_MULTI_QUEUE` TUN interface and attaches up to
    /// `queues` independent file descriptors with identical `IFF_VNET_HDR` / `TUNSETOFFLOAD`
    /// capabilities (falling back gracefully to a single-queue TUN if the kernel rejects
    /// `IFF_MULTI_QUEUE`). On non-Linux platforms, always returns a 1-element vector.
    pub fn open_queues(
        name: Option<&str>,
        mtu: u16,
        offload: bool,
        prefix: Option<ipnet::IpNet>,
        prefix_v6: Option<ipnet::Ipv6Net>,
        queues: usize,
    ) -> Result<alloc::vec::Vec<Self>, Error> {
        if mtu == 0 {
            return Err(Error::IoError(io::Error::new(
                ErrorKind::InvalidInput,
                "TUN MTU must be non-zero",
            )));
        }
        let queues = queues.clamp(1, MAX_TUN_QUEUES);
        #[cfg(target_os = "linux")]
        {
            platform::open_tun_queues(name, mtu, offload, prefix, prefix_v6, queues)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = queues;
            Self::open(name, mtu, offload, prefix, prefix_v6).map(|dev| alloc::vec![dev])
        }
    }

    /// Convenience constructor opening a plain TUN interface with an IPv4 CIDR address.
    pub fn open_ipv4(mtu: u16, addr: core::net::Ipv4Addr, prefix_len: u8) -> io::Result<Self> {
        let net = ipnet::Ipv4Net::new(addr, prefix_len)
            .map_err(|e| io::Error::new(ErrorKind::InvalidInput, e))?;
        Self::open(None, mtu, false, Some(ipnet::IpNet::V4(net)), None).map_err(|e| match e {
            Error::IoError(io) => io,
            Error::RootUserRequired => io::Error::from(ErrorKind::PermissionDenied),
        })
    }

    /// Returns the kernel-assigned interface name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the configured MTU of the device.
    pub fn mtu(&self) -> u16 {
        self.mtu
    }

    /// Returns whether Linux `IFF_VNET_HDR` TCP/checksum offload is enabled on this fd.
    pub fn vnet_hdr(&self) -> bool {
        self.vnet_hdr
    }

    /// Returns whether Linux UDP L4 GSO offload (`TUN_F_USO4 | TUN_F_USO6`) is enabled on this fd.
    pub fn udp_gso(&self) -> bool {
        self.udp_gso
    }

    /// Toggles `O_NONBLOCK` on the underlying file descriptor.
    pub fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        set_fd_nonblocking(self.fd.as_raw_fd(), nonblocking)
    }

    /// Non-blocking raw packet read into `buf`.
    ///
    /// On Linux with `vnet_hdr == true`, reads `[10B virtio_net_hdr][packet...]`.
    /// On macOS, strips the 4-byte `utun` address-family prefix header.
    pub fn try_recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        platform::try_recv_fd(self.fd.as_raw_fd(), buf)
    }

    /// Non-blocking raw packet write from `buf`.
    ///
    /// On Linux with `vnet_hdr == true`, `buf` must begin with the 10-byte `virtio_net_hdr`.
    /// On macOS, prepends the 4-byte `utun` address-family prefix header.
    pub fn try_send(&self, buf: &[u8]) -> io::Result<usize> {
        platform::try_send_fd(self.fd.as_raw_fd(), buf)
    }
}

impl AsRawFd for SyncTunDevice {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

/// Asynchronous Tokio wrapper around [`SyncTunDevice`].
pub struct AsyncTunDevice {
    inner: AsyncFd<SyncTunDevice>,
}

#[cfg(target_os = "linux")]
const READ_INTEREST: Interest = Interest::READABLE.add(Interest::ERROR);
#[cfg(not(target_os = "linux"))]
const READ_INTEREST: Interest = Interest::READABLE;

impl AsyncTunDevice {
    /// Registers an already-opened [`SyncTunDevice`] with the ambient Tokio reactor.
    ///
    /// # Panics
    ///
    /// Panics if called outside a Tokio reactor context.
    pub fn from_sync(dev: SyncTunDevice) -> io::Result<Self> {
        dev.set_nonblocking(true)?;
        // SAFETY: `dev` owns an `OwnedFd` kept open and immutable for the lifetime of `AsyncFd`.
        let inner = unsafe { AsyncFd::register(dev) }?;
        Ok(Self { inner })
    }

    /// Convenience helper combining [`SyncTunDevice::open`] and [`AsyncTunDevice::from_sync`].
    pub fn open(
        name: Option<&str>,
        mtu: u16,
        offload: bool,
        prefix: Option<ipnet::IpNet>,
        prefix_v6: Option<ipnet::Ipv6Net>,
    ) -> Result<Self, Error> {
        let sync = SyncTunDevice::open(name, mtu, offload, prefix, prefix_v6)?;
        Self::from_sync(sync).map_err(Error::IoError)
    }

    /// Opens `1..=MAX_TUN_QUEUES` async Tokio TUN queue handles attached to the same interface.
    ///
    /// Performs all privileged synchronous device opens first via [`SyncTunDevice::open_queues`]
    /// before registering descriptors with the ambient Tokio reactor so unprivileged callers
    /// deterministically receive [`Error::RootUserRequired`] even outside a runtime.
    pub fn open_queues(
        name: Option<&str>,
        mtu: u16,
        offload: bool,
        prefix: Option<ipnet::IpNet>,
        prefix_v6: Option<ipnet::Ipv6Net>,
        queues: usize,
    ) -> Result<alloc::vec::Vec<Self>, Error> {
        let sync_devs = SyncTunDevice::open_queues(name, mtu, offload, prefix, prefix_v6, queues)?;
        let mut out = alloc::vec::Vec::with_capacity(sync_devs.len());
        for sync in sync_devs {
            out.push(Self::from_sync(sync).map_err(Error::IoError)?);
        }
        Ok(out)
    }

    /// Convenience constructor opening an async plain TUN interface with an IPv4 CIDR address.
    pub fn open_ipv4(mtu: u16, addr: core::net::Ipv4Addr, prefix_len: u8) -> io::Result<Self> {
        let sync = SyncTunDevice::open_ipv4(mtu, addr, prefix_len)?;
        Self::from_sync(sync)
    }

    /// Returns a reference to the underlying synchronous TUN device.
    pub fn get_ref(&self) -> &SyncTunDevice {
        self.inner.get_ref()
    }

    /// Returns the kernel-assigned interface name.
    pub fn name(&self) -> &str {
        self.inner.get_ref().name()
    }

    /// Returns the configured MTU of the device.
    pub fn mtu(&self) -> u16 {
        self.inner.get_ref().mtu()
    }

    /// Returns whether Linux `IFF_VNET_HDR` offload is active.
    pub fn vnet_hdr(&self) -> bool {
        self.inner.get_ref().vnet_hdr()
    }

    /// Returns whether Linux UDP L4 GSO offload is active.
    pub fn udp_gso(&self) -> bool {
        self.inner.get_ref().udp_gso()
    }

    /// Waits for read/error readiness, returning the Tokio guard so callers can batch-drain via `try_io`.
    pub(crate) async fn wait_ready_read(&self) -> io::Result<AsyncFdReadyGuard<'_, SyncTunDevice>> {
        self.inner.ready(READ_INTEREST).await
    }

    /// Polls for read readiness (for `smoltcp` `AsyncWakeDevice` integration).
    pub fn poll_read_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.inner.poll_read_ready(cx) {
            Poll::Ready(Ok(mut guard)) => {
                guard.retain_ready();
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }

    /// Attempts a non-blocking read while keeping Tokio's readiness registration consistent.
    pub fn try_recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner
            .try_io(Interest::READABLE, |dev| dev.try_recv(buf))
    }

    /// Waits until the fd is writable.
    pub async fn writable(&self) -> io::Result<()> {
        self.inner.writable().await?.retain_ready();
        Ok(())
    }

    /// Attempts a non-blocking write while keeping Tokio's readiness registration consistent.
    pub fn try_send(&self, buf: &[u8]) -> io::Result<usize> {
        self.inner
            .try_io(Interest::WRITABLE, |dev| dev.try_send(buf))
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use core::ffi::CStr;
    use std::ffi::CString;

    use super::*;

    const _: () = {
        assert!(mem::size_of::<libc::sockaddr_in>() <= mem::size_of::<libc::sockaddr>());
    };

    fn copy_ifname(name: &str) -> Result<([libc::c_char; libc::IFNAMSIZ], CString), Error> {
        validate_tun_ifname(name)?;
        let cname = CString::new(name).map_err(|_| {
            Error::IoError(io::Error::new(ErrorKind::InvalidInput, "NUL in TUN name"))
        })?;
        let bytes = cname.as_bytes_with_nul();
        let mut buf = [0 as libc::c_char; libc::IFNAMSIZ];
        for (dst, &b) in buf.iter_mut().zip(bytes.iter()) {
            *dst = b as libc::c_char;
        }
        Ok((buf, cname))
    }

    fn sockaddr_v4(ip: core::net::Ipv4Addr) -> libc::sockaddr {
        // SAFETY: `sockaddr_in` is smaller than or equal to `sockaddr` (both 16 bytes on Linux)
        // and represents a valid AF_INET socket address initialized from big-endian octets.
        unsafe {
            let mut out: libc::sockaddr = mem::zeroed();
            let sin = (&raw mut out).cast::<libc::sockaddr_in>();
            ptr::write_unaligned(
                sin,
                libc::sockaddr_in {
                    sin_family: libc::AF_INET as libc::sa_family_t,
                    sin_port: 0,
                    sin_addr: libc::in_addr {
                        s_addr: u32::from(ip).to_be(),
                    },
                    sin_zero: [0; 8],
                },
            );
            out
        }
    }

    fn ioctl_ifreq(ctl: RawFd, code: libc::c_ulong, req: &mut libc::ifreq) -> io::Result<()> {
        // SAFETY: `ctl` is an open socket fd and `req` is a valid initialized `libc::ifreq`.
        check_ret(unsafe {
            libc::ioctl(
                ctl,
                code as libc::Ioctl,
                (&raw mut *req).cast::<libc::c_void>(),
            )
        })
    }

    fn configure_v6(if_cname: &CStr, v6: ipnet::Ipv6Net) -> Result<(), Error> {
        // SAFETY: opening an `AF_INET6` datagram socket for `SIOCSIFADDR`.
        let raw_ctl =
            unsafe { libc::socket(libc::AF_INET6, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        if raw_ctl < 0 {
            return Err(map_open_err(io::Error::last_os_error()));
        }
        // SAFETY: `raw_ctl` was just opened by `socket(2)` above.
        let ctl6 = unsafe { OwnedFd::from_raw_fd(raw_ctl) };
        // SAFETY: `if_cname` is a NUL-terminated C string.
        let idx = unsafe { libc::if_nametoindex(if_cname.as_ptr()) };
        if idx == 0 {
            return Err(map_open_err(io::Error::last_os_error()));
        }
        let ifindex = libc::c_int::try_from(idx).map_err(|_| {
            Error::IoError(io::Error::new(
                ErrorKind::InvalidInput,
                "interface index exceeds c_int",
            ))
        })?;
        let mut req6 = libc::in6_ifreq {
            ifr6_addr: libc::in6_addr {
                s6_addr: v6.addr().octets(),
            },
            ifr6_prefixlen: u32::from(v6.prefix_len()),
            ifr6_ifindex: ifindex,
        };
        // SAFETY: `ctl6` is an open `AF_INET6` socket and `req6` is a valid `in6_ifreq`.
        check_ret(unsafe {
            libc::ioctl(
                ctl6.as_raw_fd(),
                libc::SIOCSIFADDR as libc::Ioctl,
                (&raw mut req6).cast::<libc::c_void>(),
            )
        })
        .map_err(map_open_err)
    }

    /// Linux UAPI `<linux/if_tun.h>` `IFF_MULTI_QUEUE` flag (`0x0100`, stable since Linux 3.8).
    const LINUX_IFF_MULTI_QUEUE: libc::c_int = 0x0100;

    fn open_tun_char_fd() -> Result<OwnedFd, Error> {
        let open_flags = libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOFOLLOW;
        // SAFETY: the path is a NUL-terminated C-string literal valid for the call, and no
        // `O_CREAT`/`O_TMPFILE` is passed so the variadic `mode` argument is not read.
        let mut raw_fd = unsafe { libc::open(c"/dev/net/tun".as_ptr(), open_flags) };
        if raw_fd < 0 && io::Error::last_os_error().kind() == ErrorKind::NotFound {
            drop(std::fs::create_dir_all("/dev/net"));
            // SAFETY: best-effort creation of `/dev/net/tun` character node (10, 200) inside minimal rootfs.
            unsafe {
                let _ = libc::mknod(
                    c"/dev/net/tun".as_ptr(),
                    0o600 | libc::S_IFCHR,
                    libc::makedev(10, 200),
                );
            }
            // SAFETY: same call as above: NUL-terminated literal path, no `O_CREAT` so no `mode` needed.
            raw_fd = unsafe { libc::open(c"/dev/net/tun".as_ptr(), open_flags) };
        }
        if raw_fd < 0 {
            return Err(map_open_err(io::Error::last_os_error()));
        }
        // SAFETY: `raw_fd` was just returned >= 0 by `libc::open`.
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        verify_chr_device(fd.as_raw_fd(), "/dev/net/tun")?;
        Ok(fd)
    }

    fn open_tun_primary(
        name: Option<&str>,
        mtu: u16,
        offload: bool,
        prefix: Option<ipnet::IpNet>,
        prefix_v6: Option<ipnet::Ipv6Net>,
        multiqueue: bool,
    ) -> Result<SyncTunDevice, Error> {
        // Validate any caller-supplied interface name upfront so `InvalidInput` is never misread
        // as an `IFF_MULTI_QUEUE` kernel capability error.
        let requested_ifname = match name.filter(|s| !s.is_empty()) {
            Some(req_name) => Some(copy_ifname(req_name)?.0),
            None => None,
        };

        let fd = open_tun_char_fd()?;

        // SAFETY: zero-initialized `libc::ifreq` is valid before setting `ifr_name`/`ifru_flags`.
        let mut req: libc::ifreq = unsafe { mem::zeroed() };
        if let Some(buf) = requested_ifname {
            req.ifr_name = buf;
        }
        let vnet_flag = if offload { libc::IFF_VNET_HDR } else { 0 };
        let mq_flag = if multiqueue { LINUX_IFF_MULTI_QUEUE } else { 0 };
        req.ifr_ifru.ifru_flags =
            (libc::IFF_TUN | libc::IFF_NO_PI | vnet_flag | mq_flag) as libc::c_short;

        // SAFETY: `fd` is `/dev/net/tun` and `req` points to an initialized `ifreq`.
        check_ret(unsafe {
            libc::ioctl(
                fd.as_raw_fd(),
                libc::TUNSETIFF as libc::Ioctl,
                (&raw mut req).cast::<libc::c_void>(),
            )
        })
        .map_err(map_open_err)?;

        let assigned_name = {
            // SAFETY: `TUNSETIFF` NUL-terminates `req.ifr_name` within `IFNAMSIZ`.
            let cstr = unsafe { CStr::from_ptr(req.ifr_name.as_ptr()) };
            cstr.to_string_lossy().into_owned()
        };

        let (vnet_hdr, udp_gso) = if offload && libc::IFF_VNET_HDR != 0 {
            let tcp_mask = libc::TUN_F_CSUM | libc::TUN_F_TSO4 | libc::TUN_F_TSO6;
            // SAFETY: `fd` has `IFF_VNET_HDR` active; configure TCP offload capabilities.
            check_ret(unsafe {
                libc::ioctl(
                    fd.as_raw_fd(),
                    libc::TUNSETOFFLOAD as libc::Ioctl,
                    tcp_mask as libc::c_ulong,
                )
            })
            .map_err(map_open_err)?;
            let udp_mask = tcp_mask | libc::TUN_F_USO4 | libc::TUN_F_USO6;
            // SAFETY: optional Linux 6.2+ UDP L4 offload probe.
            let udp_ok = unsafe {
                libc::ioctl(
                    fd.as_raw_fd(),
                    libc::TUNSETOFFLOAD as libc::Ioctl,
                    udp_mask as libc::c_ulong,
                )
            } >= 0;
            (true, udp_ok)
        } else {
            // Clear stale device-wide GSO flags if attaching to a persistent TUN interface.
            // SAFETY: `fd` is the open TUN fd owned above; `TUNSETOFFLOAD` takes its flag mask by
            // value (not a pointer), so no memory is accessed. The result is deliberately ignored.
            let _ = unsafe {
                libc::ioctl(
                    fd.as_raw_fd(),
                    libc::TUNSETOFFLOAD as libc::Ioctl,
                    0 as libc::c_ulong,
                )
            };
            (false, false)
        };

        // Configure MTU, IP addresses, and bring link up via AF_INET control socket.
        // SAFETY: `socket(2)` takes only integer arguments; a negative return is checked below
        // before the descriptor is used.
        let raw_ctl =
            unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        if raw_ctl < 0 {
            return Err(map_open_err(io::Error::last_os_error()));
        }
        // SAFETY: `raw_ctl` was just opened by `socket(2)`.
        let ctl = unsafe { OwnedFd::from_raw_fd(raw_ctl) };
        let (ifname_buf, ifname_cstr) = copy_ifname(&assigned_name)?;

        // SAFETY: `ifreq` is a plain C struct of integers, byte arrays and a union of the same
        // (plus nullable pointers/sockaddr), so the all-zero bit pattern is a valid value.
        let mut mtu_req: libc::ifreq = unsafe { mem::zeroed() };
        mtu_req.ifr_name = ifname_buf;
        mtu_req.ifr_ifru.ifru_mtu = libc::c_int::from(mtu);
        ioctl_ifreq(ctl.as_raw_fd(), libc::SIOCSIFMTU, &mut mtu_req).map_err(map_open_err)?;

        match prefix {
            Some(ipnet::IpNet::V4(v4)) => {
                // SAFETY: all-zero is a valid `ifreq` (integers, arrays, union of the same).
                let mut addr_req: libc::ifreq = unsafe { mem::zeroed() };
                addr_req.ifr_name = ifname_buf;
                addr_req.ifr_ifru.ifru_addr = sockaddr_v4(v4.addr());
                ioctl_ifreq(ctl.as_raw_fd(), libc::SIOCSIFADDR, &mut addr_req)
                    .map_err(map_open_err)?;

                // SAFETY: all-zero is a valid `ifreq` (integers, arrays, union of the same).
                let mut mask_req: libc::ifreq = unsafe { mem::zeroed() };
                mask_req.ifr_name = ifname_buf;
                mask_req.ifr_ifru.ifru_netmask = sockaddr_v4(v4.netmask());
                ioctl_ifreq(ctl.as_raw_fd(), libc::SIOCSIFNETMASK, &mut mask_req)
                    .map_err(map_open_err)?;
            }
            Some(ipnet::IpNet::V6(v6)) => {
                configure_v6(&ifname_cstr, v6)?;
            }
            None => {}
        }
        if let Some(v6) = prefix_v6 {
            configure_v6(&ifname_cstr, v6)?;
        }

        // SAFETY: all-zero is a valid `ifreq` (integers, arrays, union of the same).
        let mut flags_req: libc::ifreq = unsafe { mem::zeroed() };
        flags_req.ifr_name = ifname_buf;
        ioctl_ifreq(ctl.as_raw_fd(), libc::SIOCGIFFLAGS, &mut flags_req).map_err(map_open_err)?;
        // SAFETY: `SIOCGIFFLAGS` populated `ifru_flags`.
        unsafe {
            flags_req.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
        }
        ioctl_ifreq(ctl.as_raw_fd(), libc::SIOCSIFFLAGS, &mut flags_req).map_err(map_open_err)?;

        Ok(SyncTunDevice {
            fd: mem::ManuallyDrop::new(fd),
            name: assigned_name,
            mtu,
            vnet_hdr,
            udp_gso,
        })
    }

    fn open_tun_sibling(
        assigned_name: &str,
        expected_ifindex: libc::c_uint,
        mtu: u16,
        vnet_hdr: bool,
        udp_gso: bool,
    ) -> Result<SyncTunDevice, Error> {
        let (ifname_buf, ifname_cstr) = copy_ifname(assigned_name)?;
        // Guard against an external `ip link del` deleting `assigned_name` between primary and
        // sibling `TUNSETIFF`, which would otherwise recreate an unconfigured interface (`[A-M4]`).
        if expected_ifindex != 0 {
            // SAFETY: `ifname_cstr` is a valid NUL-terminated C string.
            let before_idx = unsafe { libc::if_nametoindex(ifname_cstr.as_ptr()) };
            if before_idx != expected_ifindex {
                return Err(Error::IoError(io::Error::new(
                    ErrorKind::NotFound,
                    "primary TUN interface disappeared before sibling queue attach",
                )));
            }
        }
        let fd = open_tun_char_fd()?;

        // SAFETY: zero-initialized `libc::ifreq` is valid before setting `ifr_name`/`ifru_flags`.
        let mut req: libc::ifreq = unsafe { mem::zeroed() };
        req.ifr_name = ifname_buf;
        let vnet_flag = if vnet_hdr { libc::IFF_VNET_HDR } else { 0 };
        req.ifr_ifru.ifru_flags =
            (libc::IFF_TUN | libc::IFF_NO_PI | LINUX_IFF_MULTI_QUEUE | vnet_flag) as libc::c_short;

        // SAFETY: `fd` is `/dev/net/tun` and `req` attaches a sibling queue to `assigned_name`.
        check_ret(unsafe {
            libc::ioctl(
                fd.as_raw_fd(),
                libc::TUNSETIFF as libc::Ioctl,
                (&raw mut req).cast::<libc::c_void>(),
            )
        })
        .map_err(map_open_err)?;

        if expected_ifindex != 0 {
            // SAFETY: `ifname_cstr` is a valid NUL-terminated C string.
            let after_idx = unsafe { libc::if_nametoindex(ifname_cstr.as_ptr()) };
            if after_idx != expected_ifindex {
                return Err(Error::IoError(io::Error::new(
                    ErrorKind::NotFound,
                    "TUN interface index changed during sibling queue attach",
                )));
            }
        }

        if vnet_hdr {
            let mut mask = libc::TUN_F_CSUM | libc::TUN_F_TSO4 | libc::TUN_F_TSO6;
            if udp_gso {
                mask |= libc::TUN_F_USO4 | libc::TUN_F_USO6;
            }
            // SAFETY: `fd` has `IFF_VNET_HDR` enabled; enforce identical offload flags as queue 0.
            check_ret(unsafe {
                libc::ioctl(
                    fd.as_raw_fd(),
                    libc::TUNSETOFFLOAD as libc::Ioctl,
                    mask as libc::c_ulong,
                )
            })
            .map_err(map_open_err)?;
        } else {
            // SAFETY: `fd` is an open TUN descriptor; `TUNSETOFFLOAD` takes its mask by value.
            let _ = unsafe {
                libc::ioctl(
                    fd.as_raw_fd(),
                    libc::TUNSETOFFLOAD as libc::Ioctl,
                    0 as libc::c_ulong,
                )
            };
        }

        Ok(SyncTunDevice {
            fd: mem::ManuallyDrop::new(fd),
            name: String::from(assigned_name),
            mtu,
            vnet_hdr,
            udp_gso,
        })
    }

    pub(super) fn open_tun(
        name: Option<&str>,
        mtu: u16,
        offload: bool,
        prefix: Option<ipnet::IpNet>,
        prefix_v6: Option<ipnet::Ipv6Net>,
    ) -> Result<SyncTunDevice, Error> {
        open_tun_primary(name, mtu, offload, prefix, prefix_v6, false)
    }

    fn is_multiqueue_unsupported_err(err: &Error) -> bool {
        match err {
            Error::RootUserRequired => false,
            Error::IoError(e) => matches!(
                e.raw_os_error(),
                Some(
                    libc::EINVAL
                        | libc::EOPNOTSUPP
                        | libc::EBUSY
                        | libc::EEXIST
                        | libc::ENOSYS
                )
            ),
        }
    }

    pub(super) fn open_tun_queues(
        name: Option<&str>,
        mtu: u16,
        offload: bool,
        prefix: Option<ipnet::IpNet>,
        prefix_v6: Option<ipnet::Ipv6Net>,
        queues: usize,
    ) -> Result<alloc::vec::Vec<SyncTunDevice>, Error> {
        if queues <= 1 {
            return open_tun(name, mtu, offload, prefix, prefix_v6).map(|dev| alloc::vec![dev]);
        }
        if let Some(req_name) = name.filter(|s| !s.is_empty()) {
            validate_tun_ifname(req_name)?;
        }
        let primary = match open_tun_primary(name, mtu, offload, prefix, prefix_v6, true) {
            Ok(dev) => dev,
            Err(err) if is_multiqueue_unsupported_err(&err) => {
                tracing::warn!(
                    error = %err,
                    requested_queues = queues,
                    "TUN IFF_MULTI_QUEUE setup failed; falling back to single-queue TUN"
                );
                return open_tun(name, mtu, offload, prefix, prefix_v6)
                    .map(|dev| alloc::vec![dev]);
            }
            Err(err) => return Err(err),
        };
        let assigned_name = primary.name.clone();
        let (_, assigned_cstr) = copy_ifname(&assigned_name)?;
        // SAFETY: `assigned_cstr` is a valid NUL-terminated C string.
        let primary_ifindex = unsafe { libc::if_nametoindex(assigned_cstr.as_ptr()) };
        let vnet_hdr = primary.vnet_hdr;
        let udp_gso = primary.udp_gso;
        let mut devs = alloc::vec::Vec::with_capacity(queues);
        devs.push(primary);
        for _ in 1..queues {
            match open_tun_sibling(&assigned_name, primary_ifindex, mtu, vnet_hdr, udp_gso) {
                Ok(sib) => devs.push(sib),
                Err(err) => {
                    tracing::warn!(
                        tun = %assigned_name,
                        attached_queues = devs.len(),
                        requested_queues = queues,
                        error = %err,
                        "attaching additional IFF_MULTI_QUEUE TUN fd failed; continuing with attached queues"
                    );
                    break;
                }
            }
        }
        if devs.len() > 1 {
            crate::tun::linux_affinity::configure_linux_tun_queue_affinity(
                &assigned_name,
                devs.len(),
            );
        }
        Ok(devs)
    }

    pub(super) fn destroy_on_drop(_name: &str) {}

    pub(super) fn try_recv_fd(fd: RawFd, buf: &mut [u8]) -> io::Result<usize> {
        // SAFETY: `fd` is an open nonblocking TUN descriptor and `buf` is valid for writes.
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }

    pub(super) fn try_send_fd(fd: RawFd, buf: &[u8]) -> io::Result<usize> {
        // SAFETY: `fd` is an open nonblocking TUN descriptor and `buf` is valid for reads.
        let n = unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use alloc::format;
    use core::ffi::CStr;

    use super::*;

    const UTUN_CONTROL_NAME: &[u8] = b"com.apple.net.utun_control\0";
    const IN6_IFF_NODAD: libc::c_int = 0x0020;
    const ND6_INFINITE_LIFETIME: u32 = 0xffff_ffff;

    const IOCPARM_MASK: u32 = 0x1fff;
    const IOC_OUT: u32 = 0x4000_0000;
    const IOC_IN: u32 = 0x8000_0000;
    const IOC_INOUT: u32 = IOC_IN | IOC_OUT;

    const fn bsd_ioc<T>(inout: u32, group: u8, num: u8) -> libc::c_ulong {
        let len = (mem::size_of::<T>() as u32) & IOCPARM_MASK;
        (inout | (len << 16) | ((group as u32) << 8) | (num as u32)) as libc::c_ulong
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CtlInfo {
        ctl_id: libc::c_uint,
        ctl_name: [libc::c_char; 96],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct In6AddrLifetime {
        ia6t_expire: libc::time_t,
        ia6t_preferred: libc::time_t,
        ia6t_vltime: u32,
        ia6t_pltime: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct In6AliasReq {
        ifra_name: [libc::c_char; libc::IFNAMSIZ],
        ifra_addr: libc::sockaddr_in6,
        ifra_dstaddr: libc::sockaddr_in6,
        ifra_prefixmask: libc::sockaddr_in6,
        ifra_flags: libc::c_int,
        ifra_lifetime: In6AddrLifetime,
    }

    const _: () = {
        assert!(UTUN_CONTROL_NAME.len() <= 96);
        assert!(mem::size_of::<libc::sockaddr_in>() == mem::size_of::<libc::sockaddr>());
        assert!(mem::size_of::<libc::sockaddr_in6>() == 28);
        assert!(mem::size_of::<CtlInfo>() == 100);
        assert!(mem::align_of::<CtlInfo>() == 4);
        assert!(bsd_ioc::<CtlInfo>(IOC_INOUT, b'N', 3) == libc::CTLIOCGINFO);
        assert!(mem::size_of::<libc::sockaddr_ctl>() == 32);
        assert!(mem::size_of::<libc::ifreq>() == 32);
        assert!(bsd_ioc::<libc::ifreq>(IOC_IN, b'i', 52) == 0x8020_6934); // SIOCSIFMTU
        assert!(bsd_ioc::<libc::ifreq>(IOC_INOUT, b'i', 17) == 0xc020_6911); // SIOCGIFFLAGS
        assert!(bsd_ioc::<libc::ifreq>(IOC_IN, b'i', 16) == 0x8020_6910); // SIOCSIFFLAGS
        assert!(mem::size_of::<libc::ifaliasreq>() == 64);
        assert!(bsd_ioc::<libc::ifaliasreq>(IOC_IN, b'i', 26) == 0x8040_691a); // SIOCAIFADDR
        assert!(mem::size_of::<In6AddrLifetime>() == 24);
        assert!(mem::size_of::<In6AliasReq>() == 128);
        assert!(mem::offset_of!(In6AliasReq, ifra_flags) == 100);
        assert!(mem::offset_of!(In6AliasReq, ifra_lifetime) == 104);
        assert!(bsd_ioc::<In6AliasReq>(IOC_IN, b'i', 26) == 0x8080_691a); // SIOCAIFADDR_IN6
    };

    fn copy_ifname(name: &str) -> Result<[libc::c_char; libc::IFNAMSIZ], Error> {
        validate_tun_ifname(name)?;
        let bytes = name.as_bytes();
        let mut buf = [0 as libc::c_char; libc::IFNAMSIZ];
        for (dst, &b) in buf.iter_mut().zip(bytes.iter()) {
            *dst = b as libc::c_char;
        }
        Ok(buf)
    }

    fn sockaddr_v4(ip: core::net::Ipv4Addr) -> libc::sockaddr {
        // SAFETY: `sockaddr_in` and `sockaddr` are both 16 bytes on Darwin.
        unsafe {
            let mut out: libc::sockaddr = mem::zeroed();
            let sin = (&raw mut out).cast::<libc::sockaddr_in>();
            ptr::write_unaligned(
                sin,
                libc::sockaddr_in {
                    sin_len: mem::size_of::<libc::sockaddr_in>() as u8,
                    sin_family: libc::AF_INET as libc::sa_family_t,
                    sin_port: 0,
                    sin_addr: libc::in_addr {
                        s_addr: u32::from(ip).to_be(),
                    },
                    sin_zero: [0; 8],
                },
            );
            out
        }
    }

    fn sockaddr_v6(ip: core::net::Ipv6Addr) -> libc::sockaddr_in6 {
        // SAFETY: zeroed `sockaddr_in6` with Darwin `sin6_len` & `AF_INET6`.
        let mut sa: libc::sockaddr_in6 = unsafe { mem::zeroed() };
        sa.sin6_len = mem::size_of::<libc::sockaddr_in6>() as u8;
        sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
        sa.sin6_addr = libc::in6_addr {
            s6_addr: ip.octets(),
        };
        sa
    }

    fn ipv6_prefix_mask(prefix_len: u8) -> core::net::Ipv6Addr {
        let mask: u128 = if prefix_len == 0 {
            0
        } else {
            u128::MAX << (128 - u32::from(prefix_len.min(128)))
        };
        core::net::Ipv6Addr::from(mask)
    }

    fn parse_utun_unit(name: Option<&str>) -> Result<libc::c_uint, Error> {
        let Some(raw) = name.filter(|s| !s.is_empty()) else {
            return Ok(0);
        };
        if let Some(suffix) = raw.strip_prefix("utun") {
            if suffix.is_empty() {
                return Ok(0);
            }
            let num: u32 = suffix.parse().map_err(|_| {
                Error::IoError(io::Error::new(
                    ErrorKind::InvalidInput,
                    format!("invalid macOS utun unit name {raw:?}"),
                ))
            })?;
            return num.checked_add(1).ok_or_else(|| {
                Error::IoError(io::Error::new(
                    ErrorKind::InvalidInput,
                    "macOS utun unit overflow",
                ))
            });
        }
        // Generic names like `keel0` or `tsrs-itun0`: ask macOS kernel to auto-assign `utunN`.
        Ok(0)
    }

    fn configure_v6(
        ifname: [libc::c_char; libc::IFNAMSIZ],
        v6: ipnet::Ipv6Net,
    ) -> Result<(), Error> {
        // SAFETY: `socket(2)` takes only integer arguments; a negative return is checked below
        // before the descriptor is used.
        let raw_ctl = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_DGRAM, 0) };
        if raw_ctl < 0 {
            return Err(map_open_err(io::Error::last_os_error()));
        }
        // SAFETY: `raw_ctl` is a non-negative fd just returned by `socket(2)` and not owned by
        // anything else, so `OwnedFd` takes sole ownership.
        let ctl6 = unsafe { OwnedFd::from_raw_fd(raw_ctl) };
        // SAFETY: `ctl6` is an open fd; `F_SETFD` takes an integer flag argument. Failure is ignored.
        let _ = unsafe { libc::fcntl(ctl6.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) };

        let mut req = In6AliasReq {
            ifra_name: ifname,
            ifra_addr: sockaddr_v6(v6.addr()),
            // SAFETY: `sockaddr_in6` is a plain C struct of integers/arrays; all-zero is valid.
            ifra_dstaddr: unsafe { mem::zeroed() },
            ifra_prefixmask: sockaddr_v6(ipv6_prefix_mask(v6.prefix_len())),
            ifra_flags: IN6_IFF_NODAD,
            ifra_lifetime: In6AddrLifetime {
                ia6t_expire: 0,
                ia6t_preferred: 0,
                ia6t_vltime: ND6_INFINITE_LIFETIME,
                ia6t_pltime: ND6_INFINITE_LIFETIME,
            },
        };
        let cmd = bsd_ioc::<In6AliasReq>(IOC_IN, b'i', 26);
        // SAFETY: `ctl6` is an open socket; `req` is a fully initialized `#[repr(C)]` `In6AliasReq`
        // mirroring Darwin's `in6_aliasreq`, and `cmd` encodes `size_of::<In6AliasReq>()`, so the
        // kernel reads/writes exactly the size of `req`.
        check_ret(unsafe {
            libc::ioctl(ctl6.as_raw_fd(), cmd, (&raw mut req).cast::<libc::c_void>())
        })
        .map_err(map_open_err)
    }

    pub(super) fn open_tun(
        name: Option<&str>,
        mtu: u16,
        _offload: bool,
        prefix: Option<ipnet::IpNet>,
        prefix_v6: Option<ipnet::Ipv6Net>,
    ) -> Result<SyncTunDevice, Error> {
        let sc_unit = parse_utun_unit(name)?;

        // SAFETY: `socket(2)` takes only integer arguments; a negative return is checked below
        // before the descriptor is used.
        let raw_fd =
            unsafe { libc::socket(libc::PF_SYSTEM, libc::SOCK_DGRAM, libc::SYSPROTO_CONTROL) };
        if raw_fd < 0 {
            return Err(map_open_err(io::Error::last_os_error()));
        }
        // SAFETY: `raw_fd` is a non-negative fd just returned by `socket(2)` and not owned by
        // anything else, so `OwnedFd` takes sole ownership.
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        // SAFETY: `fd` is open (owned above); `F_SETFD` takes an integer flag argument.
        check_ret(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) })
            .map_err(map_open_err)?;
        set_fd_nonblocking(fd.as_raw_fd(), true).map_err(map_open_err)?;

        let mut info = CtlInfo {
            ctl_id: 0,
            ctl_name: [0; 96],
        };
        for (dst, &b) in info.ctl_name.iter_mut().zip(UTUN_CONTROL_NAME.iter()) {
            *dst = b as libc::c_char;
        }
        // SAFETY: `fd` is an open control socket; `info` is an initialized `#[repr(C)]` `CtlInfo`
        // (u32 + `[c_char; 96]`, 100 bytes) matching Darwin's `ctl_info` that `CTLIOCGINFO` fills
        // in, and its NUL-terminated name fits within the 96-byte buffer.
        check_ret(unsafe {
            libc::ioctl(
                fd.as_raw_fd(),
                libc::CTLIOCGINFO,
                (&raw mut info).cast::<libc::c_void>(),
            )
        })
        .map_err(map_open_err)?;

        let sctl = libc::sockaddr_ctl {
            sc_len: mem::size_of::<libc::sockaddr_ctl>() as u8,
            sc_family: libc::AF_SYSTEM as u8,
            ss_sysaddr: libc::AF_SYS_CONTROL as u16,
            sc_id: info.ctl_id,
            sc_unit,
            sc_reserved: [0; 5],
        };
        // SAFETY: `fd` is an open socket; the pointer is to the fully initialized local `sctl`
        // (`sockaddr_ctl`) and the length passed is exactly `size_of::<sockaddr_ctl>()`.
        check_ret(unsafe {
            libc::connect(
                fd.as_raw_fd(),
                (&raw const sctl).cast::<libc::sockaddr>(),
                mem::size_of::<libc::sockaddr_ctl>() as libc::socklen_t,
            )
        })
        .map_err(map_open_err)?;

        let mut name_buf = [0u8; 64];
        let mut name_len = name_buf.len() as libc::socklen_t;
        // SAFETY: `fd` is an open socket; `name_buf` is valid for writes of `name_len` (its full
        // 64-byte length, set above) bytes, and `&raw mut name_len` points to a live `socklen_t`.
        check_ret(unsafe {
            libc::getsockopt(
                fd.as_raw_fd(),
                libc::SYSPROTO_CONTROL,
                libc::UTUN_OPT_IFNAME,
                name_buf.as_mut_ptr().cast(),
                &raw mut name_len,
            )
        })
        .map_err(map_open_err)?;
        let assigned_name = {
            let valid = &name_buf[..(name_len as usize).min(name_buf.len())];
            match CStr::from_bytes_until_nul(valid) {
                Ok(cstr) => cstr.to_string_lossy().into_owned(),
                Err(_) => String::from_utf8_lossy(valid).into_owned(),
            }
        };

        // SAFETY: `socket(2)` takes only integer arguments; a negative return is checked below
        // before the descriptor is used.
        let raw_ctl = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
        if raw_ctl < 0 {
            return Err(map_open_err(io::Error::last_os_error()));
        }
        // SAFETY: `raw_ctl` is a non-negative fd just returned by `socket(2)` and not owned by
        // anything else, so `OwnedFd` takes sole ownership.
        let ctl = unsafe { OwnedFd::from_raw_fd(raw_ctl) };
        // SAFETY: `ctl` is an open fd; `F_SETFD` takes an integer flag argument. Failure is ignored.
        let _ = unsafe { libc::fcntl(ctl.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) };
        let ifname = copy_ifname(&assigned_name)?;

        // SAFETY: `ifreq` is a plain C struct of integers, byte arrays and a union of the same
        // (plus nullable pointers/sockaddr), so the all-zero bit pattern is a valid value.
        let mut mtu_req: libc::ifreq = unsafe { mem::zeroed() };
        mtu_req.ifr_name = ifname;
        mtu_req.ifr_ifru.ifru_mtu = libc::c_int::from(mtu);
        // SAFETY: `ctl` is an open socket; `mtu_req` is an initialized `ifreq` and the request code
        // (`SIOCSIFMTU`) encodes `size_of::<ifreq>()`, matching the pointed-to type.
        check_ret(unsafe {
            libc::ioctl(
                ctl.as_raw_fd(),
                bsd_ioc::<libc::ifreq>(IOC_IN, b'i', 52),
                (&raw mut mtu_req).cast::<libc::c_void>(),
            )
        })
        .map_err(map_open_err)?;

        match prefix {
            Some(ipnet::IpNet::V4(v4)) => {
                // SAFETY: `libc::ifaliasreq` contains plain C fields (`__non_exhaustive` zeroed).
                let mut alias: libc::ifaliasreq = unsafe { mem::zeroed() };
                alias.ifra_name = ifname;
                alias.ifra_addr = sockaddr_v4(v4.addr());
                // `ifaliasreq`'s union slot is `ifra_dstaddr` on `IFF_POINTOPOINT` utun interfaces.
                alias.ifra_broadaddr = sockaddr_v4(v4.addr());
                alias.ifra_mask = sockaddr_v4(v4.netmask());
                // SAFETY: `ctl` is an open socket; `alias` is a zero-initialized `ifaliasreq` with its
                // fields filled in, and the request code (`SIOCAIFADDR`) encodes
                // `size_of::<ifaliasreq>()`, matching the pointed-to type.
                check_ret(unsafe {
                    libc::ioctl(
                        ctl.as_raw_fd(),
                        bsd_ioc::<libc::ifaliasreq>(IOC_IN, b'i', 26),
                        (&raw mut alias).cast::<libc::c_void>(),
                    )
                })
                .map_err(map_open_err)?;
            }
            Some(ipnet::IpNet::V6(v6)) => {
                configure_v6(ifname, v6)?;
            }
            None => {}
        }
        if let Some(v6) = prefix_v6 {
            configure_v6(ifname, v6)?;
        }

        // SAFETY: all-zero is a valid `ifreq` (integers, arrays, union of the same).
        let mut flags_req: libc::ifreq = unsafe { mem::zeroed() };
        flags_req.ifr_name = ifname;
        // SAFETY: `ctl` is an open socket; `flags_req` is an initialized `ifreq` with `ifr_name` set,
        // and the request (`SIOCGIFFLAGS`, in/out) encodes `size_of::<ifreq>()`, so the kernel only
        // writes within `flags_req`.
        check_ret(unsafe {
            libc::ioctl(
                ctl.as_raw_fd(),
                bsd_ioc::<libc::ifreq>(IOC_INOUT, b'i', 17),
                (&raw mut flags_req).cast::<libc::c_void>(),
            )
        })
        .map_err(map_open_err)?;
        // SAFETY: `SIOCGIFFLAGS` above succeeded (checked via `?`), so `ifru_flags` is the
        // initialized active union member.
        unsafe {
            flags_req.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
        }
        // SAFETY: `ctl` is an open socket; `flags_req` is an initialized `ifreq` whose `ifru_flags`
        // was read back from the kernel, and the request (`SIOCSIFFLAGS`) encodes
        // `size_of::<ifreq>()`, matching the pointed-to type.
        check_ret(unsafe {
            libc::ioctl(
                ctl.as_raw_fd(),
                bsd_ioc::<libc::ifreq>(IOC_IN, b'i', 16),
                (&raw mut flags_req).cast::<libc::c_void>(),
            )
        })
        .map_err(map_open_err)?;

        Ok(SyncTunDevice {
            fd: mem::ManuallyDrop::new(fd),
            name: assigned_name,
            mtu,
            vnet_hdr: false,
            udp_gso: false,
        })
    }

    pub(super) fn destroy_on_drop(_name: &str) {}

    pub(super) fn try_recv_fd(fd: RawFd, buf: &mut [u8]) -> io::Result<usize> {
        let mut pi = [0u8; 4];
        let mut iovs = [
            libc::iovec {
                iov_base: pi.as_mut_ptr().cast(),
                iov_len: pi.len(),
            },
            libc::iovec {
                iov_base: buf.as_mut_ptr().cast(),
                iov_len: buf.len(),
            },
        ];
        // SAFETY: `fd` is a valid nonblocking `utun` socket and `iovs` points to valid buffers.
        let n = unsafe { libc::readv(fd, iovs.as_mut_ptr(), 2) };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok((n as usize).saturating_sub(4))
        }
    }

    pub(super) fn try_send_fd(fd: RawFd, buf: &[u8]) -> io::Result<usize> {
        let Some(&first) = buf.first() else {
            return Ok(0);
        };
        let af: u32 = match first >> 4 {
            4 => libc::AF_INET as u32,
            6 => libc::AF_INET6 as u32,
            ver => {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    format!("unsupported IP version {ver} for macOS utun write"),
                ));
            }
        };
        let pi = af.to_be_bytes();
        let iovs = [
            libc::iovec {
                iov_base: pi.as_ptr().cast_mut().cast(),
                iov_len: pi.len(),
            },
            libc::iovec {
                iov_base: buf.as_ptr().cast_mut().cast(),
                iov_len: buf.len(),
            },
        ];
        // SAFETY: `fd` is a valid nonblocking `utun` socket and `iovs` points to readable buffers.
        let n = unsafe { libc::writev(fd, iovs.as_ptr(), 2) };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok((n as usize).saturating_sub(4))
        }
    }
}

#[cfg(target_os = "freebsd")]
mod platform {
    use alloc::{format, vec};
    use core::ffi::CStr;
    use std::ffi::CString;

    use super::*;

    const IN6_IFF_NODAD: libc::c_int = 0x0020;
    const ND6_INFINITE_LIFETIME: u32 = 0xffff_ffff;

    const IOCPARM_MASK: u32 = 0x1fff;
    const IOC_OUT: u32 = 0x4000_0000;
    const IOC_IN: u32 = 0x8000_0000;
    const IOC_INOUT: u32 = IOC_IN | IOC_OUT;

    const fn bsd_ioc<T>(inout: u32, group: u8, num: u8) -> libc::c_ulong {
        let len = (mem::size_of::<T>() as u32) & IOCPARM_MASK;
        (inout | (len << 16) | ((group as u32) << 8) | (num as u32)) as libc::c_ulong
    }

    #[repr(C)]
    struct FiodgnameArg {
        len: libc::c_int,
        buf: *mut libc::c_void,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct In6AddrLifetime {
        ia6t_expire: libc::time_t,
        ia6t_preferred: libc::time_t,
        ia6t_vltime: u32,
        ia6t_pltime: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct In6AliasReq {
        ifra_name: [libc::c_char; libc::IFNAMSIZ],
        ifra_addr: libc::sockaddr_in6,
        ifra_dstaddr: libc::sockaddr_in6,
        ifra_prefixmask: libc::sockaddr_in6,
        ifra_flags: libc::c_int,
        ifra_lifetime: In6AddrLifetime,
        ifra_vhid: libc::c_int,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct IfgReq {
        ifgrq_group: [libc::c_char; libc::IFNAMSIZ],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    union IfgrIfgru {
        ifgru_group: [libc::c_char; libc::IFNAMSIZ],
        ifgru_groups: *mut IfgReq,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct IfGroupReq {
        ifgr_name: [libc::c_char; libc::IFNAMSIZ],
        ifgr_len: libc::c_uint,
        ifgr_ifgru: IfgrIfgru,
    }

    const _: () = {
        assert!(mem::size_of::<libc::sockaddr_in>() == mem::size_of::<libc::sockaddr>());
        assert!(mem::size_of::<libc::sockaddr_in6>() == 28);
        assert!(bsd_ioc::<FiodgnameArg>(IOC_IN, b'f', 120) == libc::FIODGNAME);
        assert!(bsd_ioc::<libc::ifreq>(IOC_INOUT, b'i', 33) == libc::SIOCGIFADDR);
        assert!(mem::size_of::<libc::ifaliasreq>() == 68);
        assert!(bsd_ioc::<libc::ifaliasreq>(IOC_IN, b'i', 43) == 0x8044_692b); // SIOCAIFADDR
        assert!(bsd_ioc::<libc::ifreq>(IOC_IN, b'i', 40) == 0x8020_6928); // SIOCSIFNAME
        assert!(bsd_ioc::<libc::ifreq>(IOC_IN, b'i', 121) == 0x8020_6979); // SIOCIFDESTROY
        assert!(mem::size_of::<IfgReq>() == 16);
        assert!(mem::offset_of!(In6AliasReq, ifra_flags) == 100);
        #[cfg(target_pointer_width = "64")]
        {
            assert!(mem::size_of::<In6AddrLifetime>() == 24);
            assert!(mem::size_of::<In6AliasReq>() == 136);
            assert!(mem::offset_of!(In6AliasReq, ifra_lifetime) == 104);
            assert!(mem::offset_of!(In6AliasReq, ifra_vhid) == 128);
            assert!(mem::size_of::<IfGroupReq>() == 40);
            assert!(bsd_ioc::<IfGroupReq>(IOC_INOUT, b'i', 136) == 0xc028_6988); // SIOCGIFGROUP
        }
    };

    fn copy_ifname(name: &str) -> Result<([libc::c_char; libc::IFNAMSIZ], CString), Error> {
        validate_tun_ifname(name)?;
        let cname = CString::new(name).map_err(|_| {
            Error::IoError(io::Error::new(
                ErrorKind::InvalidInput,
                "NUL in FreeBSD TUN interface name",
            ))
        })?;
        let bytes = cname.as_bytes_with_nul();
        let mut buf = [0 as libc::c_char; libc::IFNAMSIZ];
        for (dst, &b) in buf.iter_mut().zip(bytes.iter()) {
            *dst = b as libc::c_char;
        }
        Ok((buf, cname))
    }

    fn sockaddr_v4(ip: core::net::Ipv4Addr) -> libc::sockaddr {
        // SAFETY: `sockaddr_in` and `sockaddr` are both 16 bytes on FreeBSD.
        unsafe {
            let mut out: libc::sockaddr = mem::zeroed();
            let sin = (&raw mut out).cast::<libc::sockaddr_in>();
            ptr::write_unaligned(
                sin,
                libc::sockaddr_in {
                    sin_len: mem::size_of::<libc::sockaddr_in>() as u8,
                    sin_family: libc::AF_INET as libc::sa_family_t,
                    sin_port: 0,
                    sin_addr: libc::in_addr {
                        s_addr: u32::from(ip).to_be(),
                    },
                    sin_zero: [0; 8],
                },
            );
            out
        }
    }

    fn sockaddr_v6(ip: core::net::Ipv6Addr) -> libc::sockaddr_in6 {
        // SAFETY: zeroed `sockaddr_in6` with FreeBSD `sin6_len` & `AF_INET6`.
        let mut sa: libc::sockaddr_in6 = unsafe { mem::zeroed() };
        sa.sin6_len = mem::size_of::<libc::sockaddr_in6>() as u8;
        sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
        sa.sin6_addr = libc::in6_addr {
            s6_addr: ip.octets(),
        };
        sa
    }

    fn ipv6_prefix_mask(prefix_len: u8) -> core::net::Ipv6Addr {
        let mask: u128 = if prefix_len == 0 {
            0
        } else {
            u128::MAX << (128 - u32::from(prefix_len.min(128)))
        };
        core::net::Ipv6Addr::from(mask)
    }

    /// Verify that an existing interface colliding on `SIOCSIFNAME` is a closed (`!IFF_RUNNING`)
    /// `if_tun` clone (member of FreeBSD's `"tun"` interface group) before calling `SIOCIFDESTROY`,
    /// so we never destroy a live `keelscaled` TUN or a non-`if_tun` (`if_wg`, `vlan`, `bridge`) interface.
    fn is_reclaimable_tun_orphan(ctl_fd: RawFd, name: &str) -> bool {
        let Ok((ifname, _)) = copy_ifname(name) else {
            return false;
        };

        // 1. Refuse if `IFF_RUNNING` (`IFF_DRV_RUNNING`, cleared by FreeBSD `tunclose()`) is set.
        // SAFETY: all-zero is a valid `ifreq`.
        let mut flags_req: libc::ifreq = unsafe { mem::zeroed() };
        flags_req.ifr_name = ifname;
        // SAFETY: `SIOCGIFFLAGS` (`_IOWR('i', 17, ifreq)`) populates `ifru_flags` on `ctl_fd`.
        if unsafe {
            libc::ioctl(
                ctl_fd,
                bsd_ioc::<libc::ifreq>(IOC_INOUT, b'i', 17),
                (&raw mut flags_req).cast::<libc::c_void>(),
            )
        } < 0
        {
            return false;
        }
        // SAFETY: `SIOCGIFFLAGS` succeeded and initialized `ifru_flags`.
        let flags = unsafe { flags_req.ifr_ifru.ifru_flags[0] };
        if (flags & (libc::IFF_RUNNING as libc::c_short)) != 0 {
            return false;
        }

        // 2. Query `SIOCGIFGROUP` (`_IOWR('i', 136, ifgroupreq)`) and require group `"tun"`.
        let mut ifgr = IfGroupReq {
            ifgr_name: ifname,
            ifgr_len: 0,
            ifgr_ifgru: IfgrIfgru {
                ifgru_groups: ptr::null_mut(),
            },
        };
        let siocgifgroup = bsd_ioc::<IfGroupReq>(IOC_INOUT, b'i', 136);
        // SAFETY: first `SIOCGIFGROUP` call with `ifgr_len == 0` queries required buffer byte size.
        if unsafe { libc::ioctl(ctl_fd, siocgifgroup, (&raw mut ifgr).cast::<libc::c_void>()) } < 0
        {
            return false;
        }
        let elem_size = mem::size_of::<IfgReq>();
        let byte_len = ifgr.ifgr_len as usize;
        if byte_len == 0 || byte_len > 64 * elem_size || !byte_len.is_multiple_of(elem_size) {
            return false;
        }
        let count = byte_len / elem_size;
        let mut groups = vec![
            IfgReq {
                ifgrq_group: [0; libc::IFNAMSIZ]
            };
            count
        ];
        ifgr.ifgr_ifgru.ifgru_groups = groups.as_mut_ptr();
        // SAFETY: `groups` holds `count` (`ifgr_len / sizeof(IfgReq)`) initialized elements.
        if unsafe { libc::ioctl(ctl_fd, siocgifgroup, (&raw mut ifgr).cast::<libc::c_void>()) } < 0
        {
            return false;
        }
        let returned = (ifgr.ifgr_len as usize / elem_size).min(count);
        groups[..returned].iter().any(|entry| {
            // SAFETY: `c_char` and `u8` have identical layout (`size == align == 1`).
            let bytes: &[u8] = unsafe {
                core::slice::from_raw_parts(
                    entry.ifgrq_group.as_ptr().cast::<u8>(),
                    entry.ifgrq_group.len(),
                )
            };
            CStr::from_bytes_until_nul(bytes).is_ok_and(|s| s.to_bytes() == b"tun")
        })
    }

    fn destroy_clone_if(name: &str) -> io::Result<()> {
        let (ifname, _) = copy_ifname(name).map_err(|_| {
            io::Error::new(
                ErrorKind::InvalidInput,
                "invalid FreeBSD TUN interface name",
            )
        })?;
        // SAFETY: `socket(2)` takes integer constants; negative return is checked immediately.
        let raw_ctl =
            unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        if raw_ctl < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw_ctl` was just opened by `socket(2)`.
        let ctl = unsafe { OwnedFd::from_raw_fd(raw_ctl) };
        // SAFETY: all-zero is a valid `ifreq`.
        let mut req: libc::ifreq = unsafe { mem::zeroed() };
        req.ifr_name = ifname;
        // SAFETY: `SIOCIFDESTROY` reads `ifr_name` from `req` on an open `AF_INET` control socket.
        check_ret(unsafe {
            libc::ioctl(
                ctl.as_raw_fd(),
                bsd_ioc::<libc::ifreq>(IOC_IN, b'i', 121),
                (&raw mut req).cast::<libc::c_void>(),
            )
        })
    }

    struct CloneCleanupGuard {
        fd: Option<OwnedFd>,
        name: String,
    }

    impl Drop for CloneCleanupGuard {
        fn drop(&mut self) {
            // Close `/dev/tun` fd before issuing `SIOCIFDESTROY` so FreeBSD `tun_destroy` never
            // rejects teardown with `EBUSY`.
            drop(self.fd.take());
            if !self.name.is_empty() {
                drop(destroy_clone_if(&self.name));
            }
        }
    }

    fn configure_v6(
        ifname: [libc::c_char; libc::IFNAMSIZ],
        v6: ipnet::Ipv6Net,
    ) -> Result<(), Error> {
        // SAFETY: `socket(2)` takes integer constants; negative return is checked below.
        let raw_ctl =
            unsafe { libc::socket(libc::AF_INET6, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        if raw_ctl < 0 {
            return Err(map_open_err(io::Error::last_os_error()));
        }
        // SAFETY: `raw_ctl` was just opened by `socket(2)`.
        let ctl6 = unsafe { OwnedFd::from_raw_fd(raw_ctl) };

        let mut req = In6AliasReq {
            ifra_name: ifname,
            ifra_addr: sockaddr_v6(v6.addr()),
            // SAFETY: all-zero `sockaddr_in6` is valid for an unspecified point-to-point dst.
            ifra_dstaddr: unsafe { mem::zeroed() },
            ifra_prefixmask: sockaddr_v6(ipv6_prefix_mask(v6.prefix_len())),
            ifra_flags: IN6_IFF_NODAD,
            ifra_lifetime: In6AddrLifetime {
                ia6t_expire: 0,
                ia6t_preferred: 0,
                ia6t_vltime: ND6_INFINITE_LIFETIME,
                ia6t_pltime: ND6_INFINITE_LIFETIME,
            },
            ifra_vhid: 0,
        };
        let cmd = bsd_ioc::<In6AliasReq>(IOC_IN, b'i', 27); // SIOCAIFADDR_IN6 on FreeBSD
        // SAFETY: `ctl6` is an open `AF_INET6` socket and `req` matches FreeBSD's `in6_aliasreq`.
        check_ret(unsafe {
            libc::ioctl(ctl6.as_raw_fd(), cmd, (&raw mut req).cast::<libc::c_void>())
        })
        .map_err(map_open_err)
    }

    pub(super) fn open_tun(
        name: Option<&str>,
        mtu: u16,
        _offload: bool,
        prefix: Option<ipnet::IpNet>,
        prefix_v6: Option<ipnet::Ipv6Net>,
    ) -> Result<SyncTunDevice, Error> {
        let open_flags = libc::O_RDWR | libc::O_CLOEXEC | libc::O_NOFOLLOW;
        // SAFETY: NUL-terminated literal path, no `O_CREAT` so variadic mode argument is unused.
        let mut raw_fd = unsafe { libc::open(c"/dev/tun".as_ptr(), open_flags) };
        if raw_fd < 0 && io::Error::last_os_error().kind() == ErrorKind::NotFound {
            drop(
                std::process::Command::new("/sbin/kldload")
                    .env_remove("KEEL_AUTHKEY")
                    .env_remove("TS_AUTHKEY")
                    .args(["-n", "if_tun"])
                    .status(),
            );
            // SAFETY: retry `/dev/tun` open after best-effort `if_tun` kernel module load.
            raw_fd = unsafe { libc::open(c"/dev/tun".as_ptr(), open_flags) };
        }
        if raw_fd < 0 {
            return Err(map_open_err(io::Error::last_os_error()));
        }
        // SAFETY: `raw_fd` is a non-negative descriptor just returned by `open(2)`.
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        verify_chr_device(fd.as_raw_fd(), "/dev/tun")?;
        let mut guard = CloneCleanupGuard {
            fd: Some(fd),
            name: String::new(),
        };
        let tun_fd = guard.fd.as_ref().map_or(-1, AsRawFd::as_raw_fd);

        let mut dev_buf = [0u8; 64];
        let mut fgn = FiodgnameArg {
            len: dev_buf.len() as libc::c_int,
            buf: dev_buf.as_mut_ptr().cast::<libc::c_void>(),
        };
        // SAFETY: `tun_fd` is the open `/dev/tun` clone and `fgn` points to `dev_buf` (64 bytes).
        check_ret(unsafe {
            libc::ioctl(
                tun_fd,
                libc::FIODGNAME,
                (&raw mut fgn).cast::<libc::c_void>(),
            )
        })
        .map_err(map_open_err)?;

        let mut assigned_name = match CStr::from_bytes_until_nul(&dev_buf) {
            Ok(cstr) => cstr.to_string_lossy().into_owned(),
            Err(_) => {
                return Err(Error::IoError(io::Error::new(
                    ErrorKind::InvalidData,
                    "FreeBSD FIODGNAME returned unterminated device name",
                )));
            }
        };
        guard.name.clone_from(&assigned_name);

        set_fd_nonblocking(tun_fd, true).map_err(map_open_err)?;

        let zero: libc::c_int = 0;
        let p2p: libc::c_int = libc::IFF_POINTOPOINT;
        let one: libc::c_int = 1;
        // SAFETY: `TUNSLMODE` (`_IOW('t', 93, int)`) disables link-layer `sockaddr` prepending.
        check_ret(unsafe {
            libc::ioctl(
                tun_fd,
                bsd_ioc::<libc::c_int>(IOC_IN, b't', 93),
                (&raw const zero).cast_mut().cast::<libc::c_void>(),
            )
        })
        .map_err(map_open_err)?;
        // SAFETY: `TUNSIFMODE` (`_IOW('t', 94, int)`) pins point-to-point L3 mode.
        check_ret(unsafe {
            libc::ioctl(
                tun_fd,
                bsd_ioc::<libc::c_int>(IOC_IN, b't', 94),
                (&raw const p2p).cast_mut().cast::<libc::c_void>(),
            )
        })
        .map_err(map_open_err)?;
        // SAFETY: `TUNSIFHEAD` (`_IOW('t', 96, int)`) enables the 4-byte network-order AF header.
        check_ret(unsafe {
            libc::ioctl(
                tun_fd,
                bsd_ioc::<libc::c_int>(IOC_IN, b't', 96),
                (&raw const one).cast_mut().cast::<libc::c_void>(),
            )
        })
        .map_err(map_open_err)?;

        // SAFETY: `socket(2)` takes integer constants; negative return is checked below.
        let raw_ctl =
            unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        if raw_ctl < 0 {
            return Err(map_open_err(io::Error::last_os_error()));
        }
        // SAFETY: `raw_ctl` was just opened by `socket(2)`.
        let ctl = unsafe { OwnedFd::from_raw_fd(raw_ctl) };

        if let Some(req_name) = name.filter(|s| !s.is_empty() && *s != "tun" && *s != assigned_name)
        {
            let (cur_ifname, _) = copy_ifname(&assigned_name)?;
            let (_, new_cname) = copy_ifname(req_name)?;
            let try_rename = || -> io::Result<()> {
                // SAFETY: all-zero is a valid `ifreq`; `ifru_data` points to `new_cname` for the call.
                let mut rename_req: libc::ifreq = unsafe { mem::zeroed() };
                rename_req.ifr_name = cur_ifname;
                rename_req.ifr_ifru.ifru_data = new_cname.as_ptr().cast_mut();
                // SAFETY: `SIOCSIFNAME` (`_IOW('i', 40, ifreq)`) reads `new_cname` synchronously.
                check_ret(unsafe {
                    libc::ioctl(
                        ctl.as_raw_fd(),
                        bsd_ioc::<libc::ifreq>(IOC_IN, b'i', 40),
                        (&raw mut rename_req).cast::<libc::c_void>(),
                    )
                })
            };
            if let Err(err) = try_rename() {
                if err.raw_os_error() == Some(libc::EEXIST)
                    && (req_name.starts_with("keel") || req_name.starts_with("tailscale"))
                    && is_reclaimable_tun_orphan(ctl.as_raw_fd(), req_name)
                {
                    // Reclaim a closed (`!IFF_RUNNING`) crash-orphan `if_tun` clone confirmed via
                    // `SIOCGIFGROUP` `"tun"`, never touching live daemons or non-`if_tun` interfaces.
                    destroy_clone_if(req_name).map_err(map_open_err)?;
                    try_rename().map_err(map_open_err)?;
                } else {
                    return Err(map_open_err(err));
                }
            }
            assigned_name = String::from(req_name);
            guard.name.clone_from(&assigned_name);
        }

        let (ifname, _) = copy_ifname(&assigned_name)?;

        // SAFETY: all-zero is a valid `ifreq`.
        let mut mtu_req: libc::ifreq = unsafe { mem::zeroed() };
        mtu_req.ifr_name = ifname;
        mtu_req.ifr_ifru.ifru_mtu = libc::c_int::from(mtu);
        // SAFETY: `SIOCSIFMTU` (`_IOW('i', 52, ifreq)`) sets interface MTU on `ctl`.
        check_ret(unsafe {
            libc::ioctl(
                ctl.as_raw_fd(),
                bsd_ioc::<libc::ifreq>(IOC_IN, b'i', 52),
                (&raw mut mtu_req).cast::<libc::c_void>(),
            )
        })
        .map_err(map_open_err)?;

        match prefix {
            Some(ipnet::IpNet::V4(v4)) => {
                // SAFETY: all-zero is a valid `ifaliasreq`.
                let mut alias: libc::ifaliasreq = unsafe { mem::zeroed() };
                alias.ifra_name = ifname;
                alias.ifra_addr = sockaddr_v4(v4.addr());
                alias.ifra_broadaddr = sockaddr_v4(v4.addr());
                alias.ifra_mask = sockaddr_v4(v4.netmask());
                // SAFETY: `SIOCAIFADDR` (`_IOW('i', 43, ifaliasreq)`) configures IPv4 on FreeBSD.
                check_ret(unsafe {
                    libc::ioctl(
                        ctl.as_raw_fd(),
                        bsd_ioc::<libc::ifaliasreq>(IOC_IN, b'i', 43),
                        (&raw mut alias).cast::<libc::c_void>(),
                    )
                })
                .map_err(map_open_err)?;
            }
            Some(ipnet::IpNet::V6(v6)) => {
                configure_v6(ifname, v6)?;
            }
            None => {}
        }
        if let Some(v6) = prefix_v6 {
            configure_v6(ifname, v6)?;
        }

        // SAFETY: all-zero is a valid `ifreq`.
        let mut flags_req: libc::ifreq = unsafe { mem::zeroed() };
        flags_req.ifr_name = ifname;
        // SAFETY: `SIOCGIFFLAGS` (`_IOWR('i', 17, ifreq)`) populates `ifru_flags`.
        check_ret(unsafe {
            libc::ioctl(
                ctl.as_raw_fd(),
                bsd_ioc::<libc::ifreq>(IOC_INOUT, b'i', 17),
                (&raw mut flags_req).cast::<libc::c_void>(),
            )
        })
        .map_err(map_open_err)?;
        // SAFETY: `SIOCGIFFLAGS` above initialized `ifru_flags` (`[c_short; 2]` on FreeBSD).
        unsafe {
            flags_req.ifr_ifru.ifru_flags[0] |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
        }
        // SAFETY: `SIOCSIFFLAGS` (`_IOW('i', 16, ifreq)`) brings the interface administratively up.
        check_ret(unsafe {
            libc::ioctl(
                ctl.as_raw_fd(),
                bsd_ioc::<libc::ifreq>(IOC_IN, b'i', 16),
                (&raw mut flags_req).cast::<libc::c_void>(),
            )
        })
        .map_err(map_open_err)?;

        let Some(owned_fd) = guard.fd.take() else {
            return Err(Error::IoError(io::Error::other(
                "missing FreeBSD TUN file descriptor",
            )));
        };
        guard.name.clear();

        Ok(SyncTunDevice {
            fd: mem::ManuallyDrop::new(owned_fd),
            name: assigned_name,
            mtu,
            vnet_hdr: false,
            udp_gso: false,
        })
    }

    pub(super) fn destroy_on_drop(name: &str) {
        drop(destroy_clone_if(name));
    }

    pub(super) fn try_recv_fd(fd: RawFd, buf: &mut [u8]) -> io::Result<usize> {
        let mut pi = [0u8; 4];
        let mut iovs = [
            libc::iovec {
                iov_base: pi.as_mut_ptr().cast(),
                iov_len: pi.len(),
            },
            libc::iovec {
                iov_base: buf.as_mut_ptr().cast(),
                iov_len: buf.len(),
            },
        ];
        // SAFETY: `fd` is an open nonblocking FreeBSD `TUNSIFHEAD` descriptor; `iovs` are valid.
        let n = unsafe { libc::readv(fd, iovs.as_mut_ptr(), 2) };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok((n as usize).saturating_sub(4))
        }
    }

    pub(super) fn try_send_fd(fd: RawFd, buf: &[u8]) -> io::Result<usize> {
        let Some(&first) = buf.first() else {
            return Ok(0);
        };
        let af: u32 = match first >> 4 {
            4 => libc::AF_INET as u32,
            6 => libc::AF_INET6 as u32,
            ver => {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    format!("unsupported IP version {ver} for FreeBSD tun write"),
                ));
            }
        };
        let pi = af.to_be_bytes();
        let iovs = [
            libc::iovec {
                iov_base: pi.as_ptr().cast_mut().cast(),
                iov_len: pi.len(),
            },
            libc::iovec {
                iov_base: buf.as_ptr().cast_mut().cast(),
                iov_len: buf.len(),
            },
        ];
        // SAFETY: `fd` is an open nonblocking FreeBSD `TUNSIFHEAD` descriptor; `iovs` are valid.
        let n = unsafe { libc::writev(fd, iovs.as_ptr(), 2) };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok((n as usize).saturating_sub(4))
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "freebsd")))]
mod platform {
    use super::*;

    pub(super) fn open_tun(
        _name: Option<&str>,
        _mtu: u16,
        _offload: bool,
        _prefix: Option<ipnet::IpNet>,
        _prefix_v6: Option<ipnet::Ipv6Net>,
    ) -> Result<SyncTunDevice, Error> {
        Err(Error::IoError(io::Error::new(
            ErrorKind::Unsupported,
            "native TUN is only supported on Linux, macOS, and FreeBSD",
        )))
    }

    pub(super) fn destroy_on_drop(_name: &str) {}

    pub(super) fn try_recv_fd(_fd: RawFd, _buf: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::from(ErrorKind::Unsupported))
    }

    pub(super) fn try_send_fd(_fd: RawFd, _buf: &[u8]) -> io::Result<usize> {
        Err(io::Error::from(ErrorKind::Unsupported))
    }
}

#[cfg(test)]
mod ifname_tests {
    use super::validate_tun_ifname;

    #[test]
    fn validate_tun_ifname_enforces_strict_kernel_charset_and_length() {
        for ok in ["keel0", "tailscale0", "utun9", "ts_test.1", "keel-e2e0"] {
            assert!(validate_tun_ifname(ok).is_ok(), "{ok} should be valid");
        }
        for bad in [
            "",
            "-keel0",
            ".keel0",
            "keel..0",
            "keel/0",
            "keel 0",
            "keel\n0",
            "0123456789abcdef", // 16 bytes >= IFNAMSIZ (16)
        ] {
            assert!(
                validate_tun_ifname(bad).is_err(),
                "{bad:?} must be rejected"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_open_queues_attaches_multiqueue_fds_when_privileged() {
        use std::os::fd::AsRawFd as _;
        use super::{Error, SyncTunDevice};

        let prefix = "100.64.99.7/32".parse::<ipnet::IpNet>().unwrap();
        let devs = match SyncTunDevice::open_queues(
            Some("keelmqtest0"),
            1280,
            true,
            Some(prefix),
            None,
            4,
        ) {
            Ok(d) => d,
            Err(Error::RootUserRequired) => return,
            Err(Error::IoError(e)) => {
                std::eprintln!("skipping privileged Linux IFF_MULTI_QUEUE test: {e}");
                return;
            }
        };
        assert_eq!(devs.len(), 4, "Linux 6.x must attach all 4 IFF_MULTI_QUEUE fds");
        let name = alloc::string::String::from(devs[0].name());
        let vnet0 = devs[0].vnet_hdr();
        let uso0 = devs[0].udp_gso();
        for (idx, dev) in devs.iter().enumerate() {
            assert_eq!(dev.name(), name);
            assert_eq!(dev.vnet_hdr(), vnet0, "queue {idx} vnet_hdr mismatch");
            assert_eq!(dev.udp_gso(), uso0, "queue {idx} udp_gso mismatch");
            // Verify O_NONBLOCK and FD_CLOEXEC on every attached queue fd.
            // SAFETY: `dev` owns a live open fd.
            let fl = unsafe { libc::fcntl(dev.as_raw_fd(), libc::F_GETFL) };
            assert!(fl >= 0 && (fl & libc::O_NONBLOCK) != 0);
            // SAFETY: `dev` owns a live open fd.
            let fd_flags = unsafe { libc::fcntl(dev.as_raw_fd(), libc::F_GETFD) };
            assert!(fd_flags >= 0 && (fd_flags & libc::FD_CLOEXEC) != 0);
        }
        for q in 0..4 {
            assert!(
                std::path::Path::new(&alloc::format!("/sys/class/net/{name}/queues/tx-{q}")).exists(),
                "missing kernel sysfs tx-{q} queue for {name}"
            );
            assert!(
                std::path::Path::new(&alloc::format!("/sys/class/net/{name}/queues/rx-{q}")).exists(),
                "missing kernel sysfs rx-{q} queue for {name}"
            );
        }
        drop(devs);
    }
}
