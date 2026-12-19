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

#[cfg(unix)]
pub fn current_egid() -> u32 {
    // SAFETY: `libc::getegid()` takes no arguments, has no pointer preconditions,
    // and reads the calling process's effective GID from the kernel.
    unsafe { libc::getegid() }
}

#[cfg(target_os = "macos")]
fn verify_keel_daemon_pid(pid: i32) -> Result<(), String> {
    unsafe extern "C" {
        fn proc_pidpath(
            pid: libc::c_int,
            buffer: *mut libc::c_void,
            buffersize: u32,
        ) -> libc::c_int;
    }
    // SAFETY: `libc::proc_bsdinfo` is a C POD struct for which an all-zero bit pattern is valid.
    let mut bsdinfo: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let bsd_size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    // SAFETY: `bsdinfo` is a writable stack `proc_bsdinfo` struct passed with its exact size.
    let info_len = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            (&raw mut bsdinfo).cast(),
            bsd_size,
        )
    };
    if info_len < bsd_size {
        return Err(format!(
            "proc_pidinfo(PROC_PIDTBSDINFO, {pid}) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let euid = current_euid();
    if bsdinfo.pbi_uid != 0 && bsdinfo.pbi_uid != euid {
        return Err(format!(
            "refusing to send SIGHUP to pid {pid} owned by untrusted uid {} (expected root or uid {euid})",
            bsdinfo.pbi_uid
        ));
    }

    let mut buf = [0u8; 4096];
    // SAFETY: `buf` is a valid 4096-byte writable stack buffer passed with its exact byte length.
    let len = unsafe { proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
    if len <= 0 {
        return Err(format!(
            "proc_pidpath({pid}) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let path_str = String::from_utf8_lossy(&buf[..(len as usize)]);
    let base = Path::new(path_str.as_ref())
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if !base.starts_with("keel") {
        return Err(format!(
            "refusing to send SIGHUP to non-keel process pid {pid} ('{base}')"
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn verify_keel_daemon_pid(pid: i32) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt as _;

    let proc_dir = format!("/proc/{pid}");
    let meta = fs::symlink_metadata(&proc_dir)
        .map_err(|e| format!("stat {proc_dir} before SIGHUP: {e}"))?;
    let euid = current_euid();
    if meta.uid() != 0 && meta.uid() != euid {
        return Err(format!(
            "refusing to send SIGHUP to pid {pid} owned by untrusted uid {} (expected root or uid {euid})",
            meta.uid()
        ));
    }
    let exe_base = fs::read_link(format!("{proc_dir}/exe"))
        .ok()
        .and_then(|p| {
            let s = p.to_string_lossy();
            let clean = s.strip_suffix(" (deleted)").unwrap_or(s.as_ref());
            Path::new(clean)
                .file_name()
                .and_then(|n| n.to_str())
                .map(str::to_ascii_lowercase)
        })
        .unwrap_or_default();
    if !exe_base.starts_with("keel") {
        return Err(format!(
            "refusing to send SIGHUP to non-keel process pid {pid} (exe='{exe_base}')"
        ));
    }
    Ok(())
}

#[cfg(target_os = "freebsd")]
fn verify_keel_daemon_pid(pid: i32) -> Result<(), String> {
    // SAFETY: `libc::kinfo_proc` is a C POD struct for which an all-zero bit pattern is valid.
    let mut kp: libc::kinfo_proc = unsafe { std::mem::zeroed() };
    let mut kp_len = std::mem::size_of::<libc::kinfo_proc>();
    let mib_proc = [libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_PID, pid];
    // SAFETY: `mib_proc` has 4 valid sysctl selectors and `kp`/`kp_len` describe a writable stack struct.
    let rc_proc = unsafe {
        libc::sysctl(
            mib_proc.as_ptr(),
            mib_proc.len() as libc::c_uint,
            (&raw mut kp).cast(),
            &mut kp_len,
            std::ptr::null(),
            0,
        )
    };
    if rc_proc != 0 || kp_len < std::mem::size_of::<libc::kinfo_proc>() {
        return Err(format!(
            "sysctl KERN_PROC_PID({pid}) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let euid = current_euid();
    if kp.ki_uid != 0 && kp.ki_uid != euid {
        return Err(format!(
            "refusing to send SIGHUP to pid {pid} owned by untrusted uid {} (expected root or uid {euid})",
            kp.ki_uid
        ));
    }

    let mib = [
        libc::CTL_KERN,
        libc::KERN_PROC,
        libc::KERN_PROC_PATHNAME,
        pid,
    ];
    let mut buf = [0u8; 2048];
    let mut len = buf.len();
    // SAFETY: `mib` has 4 valid sysctl selectors and `buf`/`len` describe a writable stack buffer.
    let rc = unsafe {
        libc::sysctl(
            mib.as_ptr(),
            mib.len() as libc::c_uint,
            buf.as_mut_ptr().cast(),
            &mut len,
            std::ptr::null(),
            0,
        )
    };
    if rc != 0 || len == 0 {
        return Err(format!(
            "sysctl KERN_PROC_PATHNAME({pid}) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let trimmed = buf[..len].split(|&b| b == 0).next().unwrap_or(&[]);
    let path_str = String::from_utf8_lossy(trimmed);
    let base = Path::new(path_str.as_ref())
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if !base.starts_with("keel") {
        return Err(format!(
            "refusing to send SIGHUP to non-keel process pid {pid} ('{base}')"
        ));
    }
    Ok(())
}

#[cfg(all(
    unix,
    not(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))
))]
fn verify_keel_daemon_pid(_pid: i32) -> Result<(), String> {
    Ok(())
}

/// Deliver `SIGHUP` to a positive non-init, non-self `keel*` daemon PID (`pid > 1`), verifying
/// process ownership and executable identity before signalling so a recycled or tampered PID file
/// can never signal unrelated system processes.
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
    #[cfg(target_os = "linux")]
    {
        struct OwnedFdGuard(libc::c_int);
        impl Drop for OwnedFdGuard {
            fn drop(&mut self) {
                // SAFETY: `self.0` is a valid open file descriptor owned exclusively by this guard.
                unsafe {
                    let _ = libc::close(self.0);
                }
            }
        }

        // Pin the target process via `pidfd_open(2)` BEFORE inspecting `/proc/<pid>` and send
        // `SIGHUP` via `pidfd_send_signal(2)` so PID recycling between check and kill is impossible.
        // SAFETY: `SYS_pidfd_open` takes `(pid_t, unsigned int)` integer arguments with no pointers.
        let raw_fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0 as libc::c_uint) };
        if raw_fd >= 0 {
            let pidfd = OwnedFdGuard(raw_fd as libc::c_int);
            verify_keel_daemon_pid(pid)?;
            // SAFETY: `SYS_pidfd_send_signal` takes `(int pidfd, int sig, siginfo_t *NULL, unsigned int 0)`.
            let sig_rc = unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    pidfd.0,
                    libc::SIGHUP,
                    std::ptr::null::<libc::siginfo_t>(),
                    0 as libc::c_uint,
                )
            };
            return if sig_rc == 0 {
                Ok(())
            } else {
                Err(format!(
                    "pidfd_send_signal({pid}, SIGHUP) failed: {}",
                    std::io::Error::last_os_error()
                ))
            };
        }
        let open_err = std::io::Error::last_os_error();
        if open_err.raw_os_error() != Some(libc::ENOSYS) {
            return Err(format!("pidfd_open({pid}) failed: {open_err}"));
        }
    }

    verify_keel_daemon_pid(pid)?;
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

/// Verify every existing ancestor directory above `dir` up to `/` so an unprivileged owner or
/// group member of a higher directory cannot rename/swap `dir` underneath `O_NOFOLLOW` opens.
#[cfg(unix)]
pub(crate) fn validate_ancestor_chain(dir: &Path) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt as _;

    let abs = if dir.is_absolute() {
        dir.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| format!("resolve current_dir for {}: {e}", dir.display()))?
            .join(dir)
    };
    let euid = current_euid();
    let egid = current_egid();

    let mut cur = Some(abs.as_path());
    while let Some(anc) = cur {
        if anc.as_os_str().is_empty() {
            break;
        }
        match fs::symlink_metadata(anc) {
            Ok(smeta) => {
                let dmeta = if smeta.file_type().is_symlink() {
                    if smeta.uid() != 0 {
                        return Err(format!(
                            "refusing non-root symlinked ancestor directory {} (uid {})",
                            anc.display(),
                            smeta.uid()
                        ));
                    }
                    fs::metadata(anc)
                        .map_err(|e| format!("stat resolved ancestor {}: {e}", anc.display()))?
                } else {
                    smeta
                };
                if !dmeta.is_dir() {
                    return Err(format!(
                        "ancestor path {} is not a directory",
                        anc.display()
                    ));
                }
                if dmeta.uid() != 0 && dmeta.uid() != euid {
                    return Err(format!(
                        "refusing ancestor directory {} owned by untrusted uid {} (expected root or uid {euid})",
                        anc.display(),
                        dmeta.uid()
                    ));
                }
                let mode = dmeta.permissions().mode();
                let is_root_sticky = dmeta.uid() == 0 && (mode & 0o1000 != 0);
                if (mode & 0o002 != 0 && !is_root_sticky)
                    || (mode & 0o020 != 0
                        && !is_root_sticky
                        && dmeta.gid() != 0
                        && dmeta.gid() != egid)
                {
                    return Err(format!(
                        "refusing unsafe writable ancestor directory {} (mode {:04o})",
                        anc.display(),
                        mode & 0o7777
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!("stat ancestor directory {}: {e}", anc.display()));
            }
        }
        cur = anc.parent();
    }
    Ok(())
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
    #[cfg(unix)]
    validate_ancestor_chain(&check_shared)?;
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
            {
                fchmod_private_dir(parent)?;
                validate_ancestor_chain(&check_shared)?;
            }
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
