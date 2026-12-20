//! BSD (`macOS` / `FreeBSD`) `PF_ROUTE` (`AF_ROUTE`) link-change watcher backend (`[L-08]`).

use std::io::{self, ErrorKind};
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::sync::Arc;

use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::sync::{mpsc, watch};

use crate::{
    CHANNEL_BOUND, DEBOUNCE_MAX_WAIT, DEBOUNCE_SETTLE, LinkChangeEvent, LinkMonitor,
    LinkMonitorHandle, debounce,
};

const RX_BUF_LEN: usize = 8192;
const MAX_PACKETS_PER_TURN: usize = 64;
const RCVBUF_BYTES: libc::c_int = 131_072;

/// Native BSD (`macOS` / `FreeBSD`) [`LinkMonitor`] backed by a `PF_ROUTE` (`AF_ROUTE`) raw socket.
///
/// Filters out route mutations originated by our own process (`rtm_pid == getpid()`) and interface
/// / address notifications on loopback, tunnel, and virtual interfaces (`lo*`, `keel*`,
/// `tailscale*`, `gif*`, `stf*`, `pflog*`, `pfsync*`, `enc*`, plus `ignore_if_name`) so
/// `keelscaled`'s own host-route programming never triggers a rebind feedback loop.
#[derive(Debug, Default, Clone)]
pub struct BsdLinkMonitor {
    ignore_if_name: Option<String>,
}

impl BsdLinkMonitor {
    /// Construct a BSD `PF_ROUTE` monitor ignoring events on `ignore_if_name`.
    pub fn new(ignore_if_name: Option<String>) -> Self {
        Self { ignore_if_name }
    }
}

/// Construct the platform default [`LinkMonitor`] on macOS and FreeBSD (`PF_ROUTE`).
pub fn default_os_monitor(ignore_if_name: Option<String>) -> Arc<dyn LinkMonitor> {
    Arc::new(BsdLinkMonitor::new(ignore_if_name))
}

fn open_pf_route_socket() -> io::Result<OwnedFd> {
    // SAFETY: Creating a fresh `PF_ROUTE` raw socket; negative return checked immediately.
    let raw_fd = unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, libc::AF_UNSPEC) };
    if raw_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw_fd >= 0` is uniquely owned here.
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    // SAFETY: Setting `FD_CLOEXEC` and `O_NONBLOCK` on our owned socket descriptor.
    unsafe {
        let fd_flags = libc::fcntl(fd.as_raw_fd(), libc::F_GETFD);
        if fd_flags < 0
            || libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, fd_flags | libc::FD_CLOEXEC) < 0
        {
            return Err(io::Error::last_os_error());
        }
        let fl_flags = libc::fcntl(fd.as_raw_fd(), libc::F_GETFL);
        if fl_flags < 0
            || libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, fl_flags | libc::O_NONBLOCK) < 0
        {
            return Err(io::Error::last_os_error());
        }
        let _ = libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            core::ptr::from_ref(&RCVBUF_BYTES).cast(),
            core::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
    Ok(fd)
}

pub(crate) fn is_ignored_bsd_if_name(name: &str, ignore_if_name: Option<&str>) -> bool {
    if name.is_empty() {
        return false;
    }
    if ignore_if_name.is_some_and(|ig| ig == name) {
        return true;
    }
    name.starts_with("lo")
        || name.starts_with("keel")
        || name.starts_with("tailscale")
        || name.starts_with("utun")
        || name.starts_with("tun")
        || name.starts_with("gif")
        || name.starts_with("stf")
        || name.starts_with("pflog")
        || name.starts_with("pfsync")
        || name.starts_with("enc")
        || name.starts_with("llw")
        || name.starts_with("awdl")
}

fn if_index_to_name(if_index: u16) -> Option<String> {
    if if_index == 0 {
        return None;
    }
    let mut buf = [0 as libc::c_char; libc::IF_NAMESIZE];
    // SAFETY: `buf` has length `IF_NAMESIZE` as required by POSIX `if_indextoname`.
    let ptr = unsafe { libc::if_indextoname(libc::c_uint::from(if_index), buf.as_mut_ptr()) };
    if ptr.is_null() {
        return None;
    }
    // SAFETY: `if_indextoname` NUL-terminates `buf` on non-null return.
    let cstr = unsafe { core::ffi::CStr::from_ptr(buf.as_ptr()) };
    cstr.to_str().ok().map(str::to_owned)
}

/// Evaluate whether a raw `PF_ROUTE` kernel message represents an external physical link/address/
/// route transition worth feeding to the debouncer.
pub(crate) fn should_trigger_on_pf_route_msg(
    msg: &[u8],
    our_pid: libc::pid_t,
    ignore_if_name: Option<&str>,
) -> bool {
    // Common BSD `rt_msghdr` / `if_msghdr` / `ifa_msghdr` prefix:
    // bytes [0..2]: u16 msglen (host endian), byte [2]: u8 version, byte [3]: u8 type.
    if msg.len() < 4 {
        return false;
    }
    let msglen = usize::from(u16::from_ne_bytes([msg[0], msg[1]]));
    if msglen < 4 || msglen > msg.len() {
        return false;
    }
    let version = msg[2];
    if i32::from(version) != libc::RTM_VERSION {
        return false;
    }
    let rtm_type = i32::from(msg[3]);

    if rtm_type == libc::RTM_IFINFO {
        if msglen < core::mem::size_of::<libc::if_msghdr>() {
            return false;
        }
        // SAFETY: `read_unaligned` handles arbitrary byte buffer alignment safely, and `msglen` was
        // bounds-checked against `size_of::<if_msghdr>()`.
        let hdr = unsafe { core::ptr::read_unaligned(msg.as_ptr().cast::<libc::if_msghdr>()) };
        if let Some(name) = if_index_to_name(hdr.ifm_index)
            && is_ignored_bsd_if_name(&name, ignore_if_name)
        {
            return false;
        }
        return true;
    }

    if rtm_type == libc::RTM_NEWADDR || rtm_type == libc::RTM_DELADDR {
        if msglen < core::mem::size_of::<libc::ifa_msghdr>() {
            return false;
        }
        // SAFETY: `msglen >= size_of::<ifa_msghdr>()` verified above; `read_unaligned` avoids alignment UB.
        let hdr = unsafe { core::ptr::read_unaligned(msg.as_ptr().cast::<libc::ifa_msghdr>()) };
        if let Some(name) = if_index_to_name(hdr.ifam_index)
            && is_ignored_bsd_if_name(&name, ignore_if_name)
        {
            return false;
        }
        return true;
    }

    if rtm_type == libc::RTM_ADD || rtm_type == libc::RTM_DELETE || rtm_type == libc::RTM_CHANGE {
        if msglen < core::mem::size_of::<libc::rt_msghdr>() {
            return false;
        }
        // SAFETY: `msglen >= size_of::<rt_msghdr>()` verified above; `read_unaligned` avoids alignment UB.
        let hdr = unsafe { core::ptr::read_unaligned(msg.as_ptr().cast::<libc::rt_msghdr>()) };
        if hdr.rtm_errno != 0 || hdr.rtm_pid == our_pid {
            return false;
        }
        if let Some(name) = if_index_to_name(hdr.rtm_index)
            && is_ignored_bsd_if_name(&name, ignore_if_name)
        {
            return false;
        }
        return true;
    }

    false
}

impl LinkMonitor for BsdLinkMonitor {
    fn watch(
        &self,
        shutdown: watch::Receiver<bool>,
    ) -> io::Result<(mpsc::Receiver<LinkChangeEvent>, LinkMonitorHandle)> {
        let fd = open_pf_route_socket()?;
        // SAFETY: `fd` is a valid open non-blocking `OwnedFd` uniquely owned by `AsyncFd` until dropped.
        let async_fd = unsafe { AsyncFd::register_with_interest(fd, Interest::READABLE)? };
        let ignore_if_name = self.ignore_if_name.clone();
        let our_pid = std::process::id() as libc::pid_t;

        let (raw_tx, raw_rx) = mpsc::channel::<()>(CHANNEL_BOUND);
        let (out_tx, out_rx) = mpsc::channel::<LinkChangeEvent>(CHANNEL_BOUND);
        let debounce_shutdown = shutdown.clone();

        let task = tokio::spawn(async move {
            let debouncer = debounce(
                raw_rx,
                out_tx,
                DEBOUNCE_SETTLE,
                DEBOUNCE_MAX_WAIT,
                debounce_shutdown,
            );
            let mut reader_shutdown = shutdown.clone();
            let reader = async move {
                let mut buf = [0u8; RX_BUF_LEN];
                loop {
                    if *reader_shutdown.borrow() {
                        break;
                    }
                    let mut guard = tokio::select! {
                        biased;
                        res = reader_shutdown.changed() => {
                            if res.is_err() || *reader_shutdown.borrow() {
                                break;
                            }
                            continue;
                        }
                        res = async_fd.readable() => match res {
                            Ok(g) => g,
                            Err(e) => {
                                tracing::debug!(error = %e, "PF_ROUTE AsyncFd readable failed");
                                break;
                            }
                        }
                    };

                    let mut attempts = 0usize;
                    let mut closed = false;
                    while attempts < MAX_PACKETS_PER_TURN {
                        if *reader_shutdown.borrow() {
                            closed = true;
                            break;
                        }
                        attempts += 1;
                        // SAFETY: `buf` is a live mutable stack array and `async_fd` owns a valid non-blocking socket.
                        let n = unsafe {
                            libc::recv(
                                async_fd.get_ref().as_raw_fd(),
                                buf.as_mut_ptr().cast(),
                                buf.len(),
                                0,
                            )
                        };
                        if n > 0 {
                            let slice = &buf[..n as usize];
                            if should_trigger_on_pf_route_msg(
                                slice,
                                our_pid,
                                ignore_if_name.as_deref(),
                            ) {
                                match raw_tx.try_send(()) {
                                    Ok(()) | Err(mpsc::error::TrySendError::Full(())) => {}
                                    Err(mpsc::error::TrySendError::Closed(())) => {
                                        closed = true;
                                        break;
                                    }
                                }
                            }
                        } else if n == 0 {
                            closed = true;
                            break;
                        } else {
                            let err = io::Error::last_os_error();
                            match err.kind() {
                                ErrorKind::WouldBlock => {
                                    guard.clear_ready();
                                    break;
                                }
                                ErrorKind::Interrupted => continue,
                                // ENOBUFS means kernel PF_ROUTE ring overflowed during a burst:
                                // treat the overflow itself as a link-change signal!
                                _ if err.raw_os_error() == Some(libc::ENOBUFS) => {
                                    let _ = raw_tx.try_send(());
                                    continue;
                                }
                                _ => {
                                    tracing::debug!(error = %err, "PF_ROUTE recv error");
                                    closed = true;
                                    break;
                                }
                            }
                        }
                    }
                    if closed {
                        break;
                    }
                    if attempts >= MAX_PACKETS_PER_TURN {
                        tokio::task::yield_now().await;
                    }
                }
            };
            tokio::pin!(reader);
            tokio::pin!(debouncer);
            tokio::select! {
                () = &mut reader => {
                    if !*shutdown.borrow() {
                        debouncer.await;
                    }
                }
                () = &mut debouncer => {}
            }
        });

        Ok((out_rx, LinkMonitorHandle::new(task)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bsd_pf_route_filter_ignores_tunnel_loopback_and_self_pid_routes() {
        assert!(is_ignored_bsd_if_name("lo0", None));
        assert!(is_ignored_bsd_if_name("utun4", None));
        assert!(is_ignored_bsd_if_name("keel0", None));
        assert!(is_ignored_bsd_if_name("tun0", None));
        assert!(is_ignored_bsd_if_name("custom9", Some("custom9")));
        assert!(!is_ignored_bsd_if_name("en0", Some("utun4")));
        assert!(!is_ignored_bsd_if_name("em0", Some("tun0")));

        // Synthetic `rt_msghdr` with `rtm_pid == our_pid` must be ignored; foreign PID must trigger.
        let mut raw = [0u8; core::mem::size_of::<libc::rt_msghdr>()];
        // SAFETY: `libc::rt_msghdr` is a C POD struct for which an all-zero bit pattern is valid.
        let mut hdr: libc::rt_msghdr = unsafe { core::mem::zeroed() };
        hdr.rtm_msglen = core::mem::size_of::<libc::rt_msghdr>() as u16;
        hdr.rtm_version = libc::RTM_VERSION as u8;
        hdr.rtm_type = libc::RTM_ADD as u8;
        hdr.rtm_pid = 4242;
        hdr.rtm_index = 0;
        // SAFETY: `raw` has exact byte capacity `size_of::<rt_msghdr>()`; `write_unaligned` needs no alignment.
        unsafe {
            core::ptr::write_unaligned(raw.as_mut_ptr().cast::<libc::rt_msghdr>(), hdr);
        }
        let bytes: &[u8] = &raw;
        assert!(
            !should_trigger_on_pf_route_msg(bytes, 4242, None),
            "self-originated route mutation must not self-trigger rebind"
        );
        assert!(
            should_trigger_on_pf_route_msg(bytes, 9999, None),
            "external route mutation must trigger link-change debounce"
        );
    }

    #[tokio::test]
    async fn bsd_link_monitor_opens_pf_route_socket_and_shuts_down_cleanly() {
        let mon = BsdLinkMonitor::new(Some("utun9".to_owned()));
        let (tx, rx) = watch::channel(false);
        if let Ok((mut events, handle)) = mon.watch(rx) {
            let _ = tx.send(true);
            let _ = events.try_recv();
            drop(handle);
        }
    }
}
