//! Hardened POSIX / socket / stream primitives for `keel-control`.

use std::{
    fs,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Component, Path, PathBuf},
    pin::Pin,
    task::{Context, Poll},
};

use bytes::{Buf as _, Bytes};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpListener,
};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

/// Maximum concurrent in-flight pre-auth handshakes per `/32` IPv4 or `/64` IPv6 bucket.
pub const MAX_HANDSHAKES_PER_IP: usize = 16;

/// Maximum concurrent unauthenticated post-`101` Noise HTTP/2 connections per `/32` or `/64` bucket.
pub const MAX_UNAUTH_H2_PER_IP: usize = 4;

/// Maximum concurrent authenticated Noise HTTP/2 sessions per `/32` IPv4 or `/64` IPv6 bucket.
pub const MAX_SESSIONS_PER_IP: usize = 64;

#[cfg(unix)]
pub fn current_euid() -> u32 {
    // SAFETY: `libc::geteuid()` takes no arguments, has no pointer preconditions,
    // and reads the calling process's effective UID from the kernel.
    unsafe { libc::geteuid() }
}

/// Deliver `SIGHUP` to a positive non-init, non-self daemon PID (`pid > 1`), refusing `<= 1` or
/// `self` so a malformed PID file can never signal PID 1, the caller's process group (`0`),
/// broadcast (`-1`), or trigger a self-`SIGHUP` reload loop.
#[cfg(unix)]
pub fn send_sighup_to_pid(pid: i32) -> Result<(), String> {
    if pid <= 1 {
        return Err(format!("refusing to send SIGHUP to unsafe pid {pid}"));
    }
    if u32::try_from(pid).ok() == Some(std::process::id()) {
        return Err(format!(
            "refusing to send SIGHUP to own keel-control pid {pid}"
        ));
    }
    // SAFETY: `libc::kill` takes two plain integer values (`pid > 1` and `SIGHUP`), has no memory
    // or pointer preconditions, and returns `0` on success or `-1` with `errno` set on failure.
    let rc = unsafe { libc::kill(pid, libc::SIGHUP) };
    if rc == 0 {
        Ok(())
    } else {
        Err(format!(
            "kill({pid}, SIGHUP) failed: {}",
            std::io::Error::last_os_error()
        ))
    }
}

/// Restore `SIG_DFL` for `SIGPIPE` on short-lived CLI commands (`check`, `export-headscale`)
/// strictly before spawning any worker threads so piping stdout into `head` exits cleanly.
#[cfg(unix)]
pub fn restore_default_sigpipe() {
    // SAFETY: Called on the single main thread of short-lived CLI subcommands before spawning
    // any threads; `SIG_DFL` is a standard async-signal-safe disposition constant.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
}

/// Best-effort disable Transparent Huge Pages (`PR_SET_THP_DISABLE`) on Linux to keep daemon RSS
/// tight and predictable on small cloud VPS instances.
#[cfg(target_os = "linux")]
pub fn disable_transparent_hugepages() {
    // SAFETY: `prctl(PR_SET_THP_DISABLE, ...)` is a C variadic syscall wrapper taking four
    // `libc::c_ulong` arguments on Linux. Kernel errors on older kernels/seccomp are ignored.
    unsafe {
        let _ = libc::prctl(
            libc::PR_SET_THP_DISABLE,
            1 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        );
    }
}

fn normalized_lexical_path(path: &Path) -> PathBuf {
    let mut parts: Vec<Component<'_>> = Vec::new();
    let mut has_root = false;
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::RootDir => {
                has_root = true;
                parts.clear();
            }
            Component::ParentDir => {
                if !parts.is_empty() {
                    parts.pop();
                }
            }
            Component::Normal(_) | Component::Prefix(_) => parts.push(comp),
        }
    }
    let mut out = PathBuf::new();
    if has_root {
        out.push(Component::RootDir.as_os_str());
    }
    for p in parts {
        out.push(p.as_os_str());
    }
    if out.as_os_str().is_empty() {
        path.to_path_buf()
    } else {
        out
    }
}

fn is_forbidden_shared_state_dir(dir: &Path) -> bool {
    const FORBIDDEN_SHARED_DIRS: &[&str] = &[
        "/",
        "/etc",
        "/var",
        "/var/db",
        "/var/lib",
        "/var/log",
        "/usr",
        "/usr/local",
        "/usr/local/etc",
        "/bin",
        "/sbin",
        "/lib",
        "/lib64",
        "/run",
        "/var/run",
        "/tmp",
        "/var/tmp",
        "/home",
        "/root",
        "/opt",
        "/srv",
        "/dev",
        "/proc",
        "/sys",
        "/private/etc",
        "/private/var",
        "/private/tmp",
    ];
    let norm = normalized_lexical_path(dir);
    FORBIDDEN_SHARED_DIRS
        .iter()
        .any(|p| dir == Path::new(p) || norm == Path::new(p))
}

fn is_keel_owned_dir_name(dir: &Path) -> bool {
    dir.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| {
            let lower = name.to_ascii_lowercase();
            lower.contains("keelscale") || lower.contains("tailscale")
        })
}

#[cfg(unix)]
fn fchmod_private_dir(dir: &Path) -> Result<(), String> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    opts.custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW);
    let handle = opts
        .open(dir)
        .map_err(|e| format!("open directory {} for fchmod 0700: {e}", dir.display()))?;
    handle
        .set_permissions(fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod 0700 {}: {e}", dir.display()))
}

/// Build an atomic staging sibling path `<target>.tmp.<pid>.<nonce>` without stripping multi-dot
/// extensions or using a predictable name.
pub fn atomic_sibling_tmp_path(target: &Path, nonce: u64) -> Result<PathBuf, String> {
    let Some(file_name) = target.file_name() else {
        return Err(format!(
            "target path {} has no file name component",
            target.display()
        ));
    };
    let mut tmp_name = file_name.to_os_string();
    tmp_name.push(format!(".tmp.{}.{nonce:016x}", std::process::id()));
    let parent = match target.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    Ok(parent.join(tmp_name))
}

pub fn ensure_safe_key_parent(path: &Path, create_if_missing: bool) -> Result<(), String> {
    if path.file_name().is_none() {
        return Err(format!(
            "refusing directory or root path {} as key file",
            path.display()
        ));
    }
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let check_shared = if parent == Path::new(".") {
        std::env::current_dir().unwrap_or_else(|_| parent.to_path_buf())
    } else {
        parent.to_path_buf()
    };
    match fs::symlink_metadata(parent) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing symlinked key directory {}",
                    parent.display()
                ));
            }
            if !meta.is_dir() {
                return Err(format!("path {} is not a directory", parent.display()));
            }
            if is_forbidden_shared_state_dir(&check_shared) {
                return Err(format!(
                    "refusing shared system directory {} as server key parent",
                    check_shared.display()
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt as _;

                let mode = meta.permissions().mode();
                if mode & 0o022 != 0 {
                    return Err(format!(
                        "refusing group- or world-writable key directory {} (mode {:04o})",
                        parent.display(),
                        mode & 0o7777
                    ));
                }
                let euid = current_euid();
                if meta.uid() != 0 && meta.uid() != euid {
                    return Err(format!(
                        "refusing key directory {} owned by untrusted uid {} (expected root or uid {})",
                        parent.display(),
                        meta.uid(),
                        euid
                    ));
                }
                if create_if_missing && is_keel_owned_dir_name(&check_shared) {
                    drop(fchmod_private_dir(parent));
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && create_if_missing => {
            if is_forbidden_shared_state_dir(&check_shared) {
                return Err(format!(
                    "refusing shared system directory {} as server key parent",
                    check_shared.display()
                ));
            }
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt as _;
                builder.mode(0o700);
            }
            builder
                .create(parent)
                .map_err(|e| format!("create directory {}: {e}", parent.display()))?;
            #[cfg(unix)]
            fchmod_private_dir(parent)?;
        }
        Err(e) => return Err(format!("stat key directory {}: {e}", parent.display())),
    }
    Ok(())
}

fn should_fallback_ipv6_to_v4(
    addr: SocketAddr,
    allow_fallback: bool,
    err: &std::io::Error,
) -> bool {
    #[cfg(unix)]
    {
        allow_fallback
            && addr.ip().is_ipv6()
            && addr.ip().is_unspecified()
            && matches!(
                err.raw_os_error(),
                Some(
                    libc::EAFNOSUPPORT | libc::EADDRNOTAVAIL | libc::EPROTONOSUPPORT | libc::EINVAL
                )
            )
    }
    #[cfg(not(unix))]
    {
        let _ = (addr, allow_fallback, err);
        false
    }
}

fn fallback_v4_addr(port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port)
}

pub fn bind_tcp_listener(
    addr: SocketAddr,
    allow_v4_fallback: bool,
) -> std::io::Result<(TcpListener, SocketAddr)> {
    match bind_tcp_once(addr) {
        Ok(ok) => Ok(ok),
        Err(err) if should_fallback_ipv6_to_v4(addr, allow_v4_fallback, &err) => {
            tracing::warn!(
                requested = %addr,
                error = %err,
                "IPv6 unavailable for control TCP listener; falling back to 0.0.0.0"
            );
            bind_tcp_once(fallback_v4_addr(addr.port()))
        }
        Err(err) => Err(err),
    }
}

fn bind_tcp_once(addr: SocketAddr) -> std::io::Result<(TcpListener, SocketAddr)> {
    let domain = Domain::for_address(addr);
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_reuse_address(true)?;
    if addr.is_ipv6() {
        drop(sock.set_only_v6(false));
    }
    sock.set_nonblocking(true)?;
    sock.bind(&SockAddr::from(addr))?;
    sock.listen(1024)?;
    let std_listener: std::net::TcpListener = sock.into();
    let local = std_listener.local_addr()?;
    let tokio_listener = TcpListener::from_std(std_listener)?;
    Ok((tokio_listener, local))
}

/// Wrapper preserving any unread post-header bytes returned alongside an HTTP/1.1 `101` upgrade.
#[derive(Debug)]
pub struct PrefixedIo<S> {
    inner: S,
    prefix: Bytes,
}

impl<S> PrefixedIo<S> {
    pub fn new(inner: S, prefix: Bytes) -> Self {
        Self { inner, prefix }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if !self.prefix.is_empty() {
            let n = self.prefix.len().min(buf.remaining());
            buf.put_slice(&self.prefix[..n]);
            self.prefix.advance(n);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}
