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

/// Strip trailing `/` bytes from `path` (preserving root `"/"`).
pub(crate) fn strip_trailing_slashes(path: &Path) -> &Path {
    #[cfg(unix)]
    {
        use std::{ffi::OsStr, os::unix::ffi::OsStrExt as _};
        let bytes = path.as_os_str().as_bytes();
        let trimmed = match bytes.iter().rposition(|&b| b != b'/') {
            Some(pos) => &bytes[..=pos],
            None if !bytes.is_empty() => b"/",
            None => bytes,
        };
        Path::new(OsStr::from_bytes(trimmed))
    }
    #[cfg(not(unix))]
    {
        path
    }
}

/// Reject empty paths and any `.` or `..` path component after stripping trailing slashes.
pub(crate) fn validate_no_dot_components(path: &Path, label: &str) -> Result<(), String> {
    let trimmed = strip_trailing_slashes(path);
    if trimmed.as_os_str().is_empty() {
        return Err(format!("refusing empty {label} path"));
    }
    let has_raw_dot = trimmed
        .as_os_str()
        .as_encoded_bytes()
        .split(|&b| b == b'/' || (cfg!(windows) && b == b'\\'))
        .any(|seg| seg == b"." || seg == b"..");
    if has_raw_dot
        || trimmed
            .components()
            .any(|c| matches!(c, Component::CurDir | Component::ParentDir))
    {
        return Err(format!(
            "refusing {label} containing '.' or '..' segment: {}",
            path.display()
        ));
    }
    Ok(())
}

/// Reject empty paths and `.` / `..` components, joining relative paths onto `current_dir()`.
pub(crate) fn absolutize_checked_path(path: &Path, label: &str) -> Result<PathBuf, String> {
    if path.as_os_str().is_empty() {
        return Err(format!("refusing empty {label}"));
    }
    validate_no_dot_components(path, label)?;
    let trimmed = strip_trailing_slashes(path);
    if trimmed.is_relative() {
        Ok(std::env::current_dir()
            .map_err(|e| format!("resolve current dir for {}: {e}", path.display()))?
            .join(trimmed))
    } else {
        Ok(trimmed.to_path_buf())
    }
}

fn is_forbidden_shared_state_dir(dir: &Path) -> bool {
    let dir = strip_trailing_slashes(dir);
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
        "/private/var/run",
        "/private/var/tmp",
        "/private/var/db",
        "/private/var/log",
        "/private/tmp",
    ];
    let norm = normalized_lexical_path(dir);
    if FORBIDDEN_SHARED_DIRS
        .iter()
        .any(|p| dir == Path::new(p) || norm == Path::new(p))
    {
        return true;
    }
    if !dir.is_absolute()
        && let Ok(cwd) = std::env::current_dir()
    {
        let abs = cwd.join(dir);
        let abs_norm = normalized_lexical_path(&abs);
        if FORBIDDEN_SHARED_DIRS
            .iter()
            .any(|p| abs == Path::new(p) || abs_norm == Path::new(p))
        {
            return true;
        }
    }
    false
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
    use std::os::unix::fs::MetadataExt as _;

    validate_no_dot_components(dir, "directory")?;
    let dir = strip_trailing_slashes(dir);
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    opts.custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW);
    let handle = opts
        .open(dir)
        .map_err(|e| format!("open directory {} for fchmod 0700: {e}", dir.display()))?;
    let fmeta = handle
        .metadata()
        .map_err(|e| format!("fstat directory {}: {e}", dir.display()))?;
    let euid = current_euid();
    if fmeta.file_type().is_symlink() || !fmeta.is_dir() {
        return Err(format!(
            "refusing non-directory or symlinked key directory {}",
            dir.display()
        ));
    }
    if fmeta.uid() != 0 && fmeta.uid() != euid {
        return Err(format!(
            "refusing key directory {} owned by untrusted uid {} (expected root or uid {euid})",
            dir.display(),
            fmeta.uid()
        ));
    }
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

#[cfg(unix)]
fn is_allowed_os_symlink(cur: &Path, uid: u32) -> bool {
    if uid != 0 {
        return false;
    }
    let depth = cur.components().count();
    let is_std_top = depth == 2 && matches!(cur.to_str(), Some("/var" | "/tmp" | "/etc" | "/run"));
    let is_var_run_symlink = cur == Path::new("/var/run")
        && fs::read_link(cur).is_ok_and(|t| t == Path::new("/run") || t == Path::new("../run"));
    is_std_top || is_var_run_symlink
}

#[cfg(unix)]
fn validate_ancestor_stat(
    cur: &Path,
    uid: u32,
    gid: u32,
    is_dir: bool,
    mode: u32,
    euid: u32,
    egid: u32,
) -> Result<(), String> {
    if !is_dir {
        return Err(format!(
            "ancestor path {} is not a directory",
            cur.display()
        ));
    }
    if uid != 0 && uid != euid {
        return Err(format!(
            "refusing ancestor directory {} owned by untrusted uid {} (expected root or uid {euid})",
            cur.display(),
            uid
        ));
    }
    let is_root_sticky = uid == 0 && (mode & 0o1000 != 0);
    if mode & 0o002 != 0 && !is_root_sticky {
        return Err(format!(
            "refusing unsafe writable ancestor directory {} (mode {:04o})",
            cur.display(),
            mode & 0o7777
        ));
    }
    let is_macos_sip_var_run = cfg!(target_os = "macos")
        && (cur == Path::new("/var/run") || cur == Path::new("/private/var/run"))
        && uid == 0
        && gid == 1
        && (mode & 0o002) == 0;
    if mode & 0o020 != 0 && !is_root_sticky && gid != 0 && gid != egid && !is_macos_sip_var_run {
        return Err(format!(
            "refusing unsafe writable ancestor directory {} (mode {:04o})",
            cur.display(),
            mode & 0o7777
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn validate_ancestor_component(
    cur: &Path,
    meta: &fs::Metadata,
    euid: u32,
    egid: u32,
) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt as _;

    if meta.file_type().is_symlink() {
        if !is_allowed_os_symlink(cur, meta.uid()) {
            return Err(format!(
                "refusing symlinked ancestor directory {}",
                cur.display()
            ));
        }
        let target_meta = fs::metadata(cur)
            .map_err(|e| format!("stat target of symlinked ancestor {}: {e}", cur.display()))?;
        if !target_meta.is_dir() || target_meta.uid() != 0 {
            return Err(format!(
                "refusing symlinked ancestor {} whose target is not a root-owned directory",
                cur.display()
            ));
        }
        return Ok(());
    }
    validate_ancestor_stat(
        cur,
        meta.uid(),
        meta.gid(),
        meta.is_dir(),
        meta.permissions().mode(),
        euid,
        egid,
    )
}

/// Verify every existing ancestor directory above `dir` up to `/` so an unprivileged owner or
/// group member of a higher directory cannot rename/swap `dir` underneath `O_NOFOLLOW` opens.
#[cfg(unix)]
pub(crate) fn validate_ancestor_chain(dir: &Path) -> Result<(), String> {
    if dir.as_os_str().is_empty() {
        return Err("refusing empty path".to_string());
    }
    let resolved;
    let check_dir = if dir.is_absolute() {
        dir
    } else {
        resolved = std::env::current_dir()
            .map_err(|e| format!("resolve current_dir for {}: {e}", dir.display()))?
            .join(dir);
        &resolved
    };
    validate_no_dot_components(check_dir, "key path")?;
    let euid = current_euid();
    let egid = current_egid();
    let mut cur = PathBuf::new();
    for comp in check_dir.components() {
        match comp {
            Component::ParentDir | Component::CurDir => {
                return Err(format!(
                    "refusing non-normalized path component in {}",
                    dir.display()
                ));
            }
            _ => cur.push(comp.as_os_str()),
        }
        if cur == Path::new("/") {
            continue;
        }
        match fs::symlink_metadata(&cur) {
            Ok(meta) => validate_ancestor_component(&cur, &meta, euid, egid)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => {
                return Err(format!("stat ancestor directory {}: {e}", cur.display()));
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn create_dirs_private_stepwise(dir: &Path) -> Result<(), String> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt as _;

    struct FdGuard(libc::c_int);
    impl Drop for FdGuard {
        fn drop(&mut self) {
            // SAFETY: `self.0` is an owned open file descriptor from `open`/`openat`.
            unsafe {
                libc::close(self.0);
            }
        }
    }

    validate_no_dot_components(dir, "directory")?;
    let target = strip_trailing_slashes(dir);
    if !target.is_absolute() {
        return Err(format!(
            "refusing non-absolute directory path {}",
            dir.display()
        ));
    }
    let euid = current_euid();
    let egid = current_egid();
    // SAFETY: `c"/"` is a valid NUL-terminated path literal.
    let root_fd = unsafe {
        libc::open(
            c"/".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_fd < 0 {
        return Err(format!(
            "open root directory /: {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut cur_fd = FdGuard(root_fd);
    let mut cur = PathBuf::from("/");
    let comps: Vec<_> = target
        .components()
        .filter(|c| !matches!(c, Component::RootDir))
        .collect();
    if comps.is_empty() {
        return Err("refusing root directory / as private directory".to_string());
    }
    for (idx, comp) in comps.iter().enumerate() {
        let is_last = idx + 1 == comps.len();
        cur.push(comp.as_os_str());
        let name = CString::new(comp.as_os_str().as_bytes())
            .map_err(|_| format!("invalid NUL byte in path component {}", cur.display()))?;
        let mut created = false;
        let mut followed_os_symlink = false;
        // SAFETY: `cur_fd.0` is a valid open directory fd and `name` is NUL-terminated.
        let mut fd = unsafe {
            libc::openat(
                cur_fd.0,
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            let err = std::io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::ENOENT) => {
                    // SAFETY: `cur_fd.0` is a valid open directory fd and `name` is NUL-terminated.
                    if unsafe { libc::mkdirat(cur_fd.0, name.as_ptr(), 0o700) } != 0 {
                        let mk_err = std::io::Error::last_os_error();
                        if is_last || mk_err.raw_os_error() != Some(libc::EEXIST) {
                            return Err(format!("create directory {}: {mk_err}", cur.display()));
                        }
                    } else {
                        created = true;
                    }
                    // SAFETY: `cur_fd.0` is a valid open directory fd and `name` is NUL-terminated.
                    fd = unsafe {
                        libc::openat(
                            cur_fd.0,
                            name.as_ptr(),
                            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                        )
                    };
                    if fd < 0 {
                        return Err(format!(
                            "open directory {}: {}",
                            cur.display(),
                            std::io::Error::last_os_error()
                        ));
                    }
                }
                Some(libc::ELOOP) | Some(libc::ENOTDIR) | Some(libc::EMLINK) => {
                    // SAFETY: `lst` is initialized immediately by `fstatat` below.
                    let mut lst: libc::stat = unsafe { std::mem::zeroed() };
                    // SAFETY: `cur_fd.0` is valid, `name` is NUL-terminated, `lst` is writable.
                    if unsafe {
                        libc::fstatat(cur_fd.0, name.as_ptr(), &mut lst, libc::AT_SYMLINK_NOFOLLOW)
                    } != 0
                        || (lst.st_mode & libc::S_IFMT) != libc::S_IFLNK
                        || !is_allowed_os_symlink(&cur, lst.st_uid)
                    {
                        return Err(format!(
                            "refusing symlinked or non-directory component {}",
                            cur.display()
                        ));
                    }
                    // SAFETY: `cur` was verified to be an allowed root-owned OS symlink above.
                    fd = unsafe {
                        libc::openat(
                            cur_fd.0,
                            name.as_ptr(),
                            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                        )
                    };
                    if fd < 0 {
                        return Err(format!(
                            "open symlinked OS ancestor {}: {}",
                            cur.display(),
                            std::io::Error::last_os_error()
                        ));
                    }
                    followed_os_symlink = true;
                }
                _ => {
                    return Err(format!("open directory {}: {err}", cur.display()));
                }
            }
        }
        let next_fd = FdGuard(fd);
        // SAFETY: `st` is initialized immediately by `fstat` on the valid open `next_fd.0`.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `next_fd.0` is an open directory fd and `st` is writable.
        if unsafe { libc::fstat(next_fd.0, &mut st) } != 0 {
            return Err(format!(
                "fstat directory {}: {}",
                cur.display(),
                std::io::Error::last_os_error()
            ));
        }
        let is_dir = (st.st_mode & libc::S_IFMT) == libc::S_IFDIR;
        if followed_os_symlink && (!is_dir || st.st_uid != 0) {
            return Err(format!(
                "refusing symlinked OS ancestor {} whose target is not a root-owned directory",
                cur.display()
            ));
        }
        #[allow(clippy::useless_conversion)]
        let mode_u32: u32 = st.st_mode.into();
        if is_last {
            if followed_os_symlink {
                return Err(format!(
                    "refusing symlinked key directory {}",
                    cur.display()
                ));
            }
            if !is_dir || (st.st_uid != 0 && st.st_uid != euid) {
                return Err(format!(
                    "refusing key directory {} owned by untrusted uid {} (expected root or uid {euid})",
                    cur.display(),
                    st.st_uid
                ));
            }
            if !created && (mode_u32 & 0o002) != 0 {
                return Err(format!(
                    "refusing world-writable key directory {} (mode {:04o})",
                    cur.display(),
                    mode_u32 & 0o7777
                ));
            }
            if !created && (mode_u32 & 0o020) != 0 && st.st_gid != 0 && st.st_gid != egid {
                return Err(format!(
                    "refusing unsafe group-writable key directory {} (mode {:04o}, gid {})",
                    cur.display(),
                    mode_u32 & 0o7777,
                    st.st_gid
                ));
            }
            if created || is_keel_owned_dir_name(&cur) {
                // SAFETY: `next_fd.0` is a valid directory fd owned by `euid` or root, pinned
                // without following symlinks.
                if unsafe { libc::fchmod(next_fd.0, 0o700) } != 0 {
                    return Err(format!(
                        "fchmod 0700 {}: {}",
                        cur.display(),
                        std::io::Error::last_os_error()
                    ));
                }
            }
            return Ok(());
        }
        validate_ancestor_stat(&cur, st.st_uid, st.st_gid, is_dir, mode_u32, euid, egid)?;
        cur_fd = next_fd;
    }
    Ok(())
}

pub fn ensure_safe_key_parent(path: &Path, create_if_missing: bool) -> Result<PathBuf, String> {
    let abs_path = absolutize_checked_path(path, "key path")?;
    let path = abs_path.as_path();
    if path.file_name().is_none() {
        return Err(format!(
            "refusing directory or root path {} as key file",
            path.display()
        ));
    }
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("/"),
    };
    #[cfg(unix)]
    validate_ancestor_chain(parent)?;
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
            if is_forbidden_shared_state_dir(parent) {
                return Err(format!(
                    "refusing shared system directory {} as server key parent",
                    parent.display()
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
                if create_if_missing && is_keel_owned_dir_name(parent) {
                    drop(fchmod_private_dir(parent));
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && create_if_missing => {
            if is_forbidden_shared_state_dir(parent) {
                return Err(format!(
                    "refusing shared system directory {} as server key parent",
                    parent.display()
                ));
            }
            #[cfg(unix)]
            {
                create_dirs_private_stepwise(parent)?;
                fchmod_private_dir(parent)?;
                validate_ancestor_chain(parent)?;
            }
            #[cfg(not(unix))]
            {
                fs::DirBuilder::new()
                    .recursive(true)
                    .create(parent)
                    .map_err(|e| format!("create directory {}: {e}", parent.display()))?;
            }
        }
        Err(e) => return Err(format!("stat key directory {}: {e}", parent.display())),
    }
    Ok(abs_path)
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
