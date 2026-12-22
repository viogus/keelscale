//! Hardened POSIX / socket / stream primitives for `keel-control`.

use std::{
    fs,
    io::Write as _,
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
use std::os::unix::fs::PermissionsExt as _;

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

#[cfg(unix)]
/// True when `gid` names a group whose NSS-reported supplementary membership (`getgrgid_r`
/// `gr_mem`) contains no user other than `euid`. A group's primary member is implicit and is
/// typically NOT listed in `gr_mem`, so an empty or self-only member list, combined with the
/// directory being owned by `euid` and carrying the user's own primary gid, identifies a genuine
/// single-user-per-group (UPG) layout. This replaces the old `euid == egid` inference, which
/// wrongly accepted shared primary groups such as macOS `staff` (gid 20).
pub(crate) fn is_single_user_group(euid: u32, gid: u32) -> bool {
    use std::ffi::{CStr, CString};

    /// `getpwuid_r` user name lookup with dynamic ERANGE retry.
    fn user_name_for_uid(uid: u32) -> Option<CString> {
        let mut buf = vec![0u8; 1024];
        // SAFETY: zero-initializing a POD C struct has no preconditions.
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        loop {
            // SAFETY: `pwd` is writable, `buf` supplies `buf.len()` writable bytes, and
            // `result` is writable; `getpwuid_r` requires no other preconditions.
            let rc = unsafe {
                libc::getpwuid_r(
                    uid,
                    &mut pwd,
                    buf.as_mut_ptr() as *mut libc::c_char,
                    buf.len(),
                    &mut result,
                )
            };
            if rc == libc::ERANGE {
                buf.resize(buf.len() * 2, 0);
                continue;
            }
            if rc != 0 || result.is_null() {
                return None;
            }
            // SAFETY: `result` points at `pwd` whose strings are valid NUL-terminated C strings
            // owned by `buf` for as long as we use them.
            return unsafe { CString::new(CStr::from_ptr(pwd.pw_name).to_bytes()) }.ok();
        }
    }

    let Some(uname) = user_name_for_uid(euid) else {
        return false;
    };
    let mut buf = vec![0u8; 1024];
    // SAFETY: zero-initializing a POD C struct has no preconditions.
    let mut grp: libc::group = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::group = std::ptr::null_mut();
    loop {
        // SAFETY: `grp` is writable, `buf` supplies `buf.len()` writable bytes, and `result`
        // is writable; `getgrgid_r` requires no other preconditions.
        let rc = unsafe {
            libc::getgrgid_r(
                gid,
                &mut grp,
                buf.as_mut_ptr() as *mut libc::c_char,
                buf.len(),
                &mut result,
            )
        };
        if rc == libc::ERANGE {
            buf.resize(buf.len() * 2, 0);
            continue;
        }
        if rc != 0 || result.is_null() {
            return false;
        }
        break;
    }
    // SAFETY: `grp.gr_mem` is a NULL-terminated array of C string pointers owned by `buf`.
    let mut i = 0usize;
    loop {
        // SAFETY: `grp.gr_mem.add(i)` dereferences one element of the NULL-terminated array
        // filled by `getgrgid_r`; the loop terminates at the NULL sentinel.
        let ptr = unsafe { *grp.gr_mem.add(i) };
        if ptr.is_null() {
            return true;
        }
        // SAFETY: `ptr` is a valid NUL-terminated member name owned by `buf`.
        let member = unsafe { CStr::from_ptr(ptr) };
        if member.to_bytes() != uname.as_bytes() {
            return false;
        }
        i += 1;
    }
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
        "/private/var/lib",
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
    Ok(match target.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    })
}

#[cfg(unix)]
fn is_allowed_os_symlink_target(cur: &Path, link_target: &Path) -> bool {
    let depth = cur.components().count();
    let is_std_top = depth == 2 && matches!(cur.to_str(), Some("/var" | "/tmp" | "/etc" | "/run"));
    let is_var_run_symlink = cur == Path::new("/var/run")
        && (link_target == Path::new("/run") || link_target == Path::new("../run"));
    is_std_top || is_var_run_symlink
}

#[cfg(unix)]
fn is_allowed_os_symlink(cur: &Path, uid: u32) -> bool {
    if uid != 0 {
        return false;
    }
    let depth = cur.components().count();
    let is_std_top = depth == 2 && matches!(cur.to_str(), Some("/var" | "/tmp" | "/etc" | "/run"));
    let is_var_run_symlink = cur == Path::new("/var/run")
        && fs::read_link(cur).is_ok_and(|t| is_allowed_os_symlink_target(cur, &t));
    is_std_top || is_var_run_symlink
}

#[cfg(unix)]
fn is_allowed_os_symlink_at(
    cur: &Path,
    uid: u32,
    dir_fd: libc::c_int,
    name: *const libc::c_char,
) -> bool {
    use std::os::unix::ffi::OsStrExt as _;

    if uid != 0 {
        return false;
    }
    let depth = cur.components().count();
    let is_std_top = depth == 2 && matches!(cur.to_str(), Some("/var" | "/tmp" | "/etc" | "/run"));
    if is_std_top {
        return true;
    }
    if cur != Path::new("/var/run") {
        return false;
    }
    let mut buf = [0u8; 64];
    // SAFETY: `dir_fd` is an open directory fd, `name` is a valid NUL-terminated component,
    // and `buf` is a writable stack buffer of `buf.len()` bytes.
    let n = unsafe {
        libc::readlinkat(
            dir_fd,
            name,
            buf.as_mut_ptr().cast::<libc::c_char>(),
            buf.len(),
        )
    };
    if n < 0 || n as usize >= buf.len() {
        return false;
    }
    let target = Path::new(std::ffi::OsStr::from_bytes(&buf[..n as usize]));
    is_allowed_os_symlink_target(cur, target)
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
    let is_single_user_upg =
        uid == euid && gid == egid && euid == egid && is_single_user_group(euid, gid);
    if mode & 0o020 != 0 && !is_root_sticky && !is_macos_sip_var_run && !is_single_user_upg {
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
        return validate_ancestor_stat(
            cur,
            target_meta.uid(),
            target_meta.gid(),
            target_meta.is_dir(),
            target_meta.permissions().mode(),
            euid,
            egid,
        );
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
fn walk_verified_key_dir_fd(
    dir: &Path,
    create_if_missing: bool,
    allow_upg_group_write: bool,
) -> Result<std::os::fd::OwnedFd, String> {
    use std::ffi::CString;
    use std::os::fd::{FromRawFd as _, OwnedFd};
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
    if is_forbidden_shared_state_dir(target) {
        return Err(format!(
            "refusing shared system directory {} as key parent",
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
                Some(libc::ENOENT) if create_if_missing => {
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
                        || !is_allowed_os_symlink_at(&cur, lst.st_uid, cur_fd.0, name.as_ptr())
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
            let is_single_user_upg = allow_upg_group_write
                && st.st_uid == euid
                && st.st_gid == egid
                && euid == egid
                && is_single_user_group(euid, st.st_gid);
            if !created && (mode_u32 & 0o020) != 0 && !is_single_user_upg {
                return Err(format!(
                    "refusing unsafe group-writable key directory {} (mode {:04o}, gid {})",
                    cur.display(),
                    mode_u32 & 0o7777,
                    st.st_gid
                ));
            }
            if created || (is_keel_owned_dir_name(&cur) && st.st_uid == euid) {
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
            let raw = next_fd.0;
            std::mem::forget(next_fd);
            // SAFETY: `raw` is a validated open directory fd whose ownership transfers here.
            return Ok(unsafe { OwnedFd::from_raw_fd(raw) });
        }
        validate_ancestor_stat(&cur, st.st_uid, st.st_gid, is_dir, mode_u32, euid, egid)?;
        cur_fd = next_fd;
    }
    unreachable!("non-empty path components always return on last element")
}

/// Open a regular file by `name` under the pinned, verified directory fd `dir_fd` using
/// `openat(2)` with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK`, so no path component is
/// re-resolved and a symlink or directory swap cannot redirect the open.
#[cfg(unix)]
pub(crate) fn open_regular_file_at(
    dir_fd: std::os::fd::BorrowedFd<'_>,
    name: &std::ffi::OsStr,
) -> std::io::Result<fs::File> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd as _, FromRawFd as _};
    use std::os::unix::ffi::OsStrExt as _;
    let c_name = CString::new(name.as_bytes()).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "file name contains NUL")
    })?;
    // SAFETY: `dir_fd` is an open directory fd and `c_name` is a valid NUL-terminated component.
    let raw_fd = unsafe {
        libc::openat(
            dir_fd.as_raw_fd(),
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if raw_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `raw_fd` was just returned >= 0 by `openat(2)`.
    Ok(unsafe { fs::File::from_raw_fd(raw_fd) })
}

fn resolve_key_path(path: &Path) -> Result<PathBuf, String> {
    let abs_path = absolutize_checked_path(path, "key path")?;
    if abs_path.file_name().is_none() {
        return Err(format!(
            "refusing directory or root path {} as key file",
            abs_path.display()
        ));
    }
    Ok(abs_path)
}

fn key_parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("/"))
}

#[cfg(unix)]
pub(crate) fn ensure_safe_key_parent_fd_upg(
    path: &Path,
    create_if_missing: bool,
) -> Result<(PathBuf, std::os::fd::OwnedFd), String> {
    let abs_path = resolve_key_path(path)?;
    let parent = key_parent(&abs_path);
    let dir_fd = walk_verified_key_dir_fd(parent, create_if_missing, true)?;
    Ok((abs_path, dir_fd))
}

pub fn ensure_safe_key_parent(path: &Path, create_if_missing: bool) -> Result<PathBuf, String> {
    ensure_safe_key_parent_mode(path, create_if_missing, false)
}

/// Like [`ensure_safe_key_parent`] but also accepts a strictly single-user-per-group private
/// group (verified via `getgrgid_r` supplementary membership) on the final directory, for
/// control-state and key paths that legitimately live in the user's UPG home directory.
pub fn ensure_safe_key_parent_upg(path: &Path, create_if_missing: bool) -> Result<PathBuf, String> {
    ensure_safe_key_parent_mode(path, create_if_missing, true)
}

fn ensure_safe_key_parent_mode(
    path: &Path,
    create_if_missing: bool,
    allow_upg_group_write: bool,
) -> Result<PathBuf, String> {
    let abs_path = resolve_key_path(path)?;
    let parent = key_parent(&abs_path);
    #[cfg(unix)]
    {
        let _dir_fd = walk_verified_key_dir_fd(parent, create_if_missing, allow_upg_group_write)?;
    }
    #[cfg(not(unix))]
    {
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
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && create_if_missing => {
                if is_forbidden_shared_state_dir(parent) {
                    return Err(format!(
                        "refusing shared system directory {} as server key parent",
                        parent.display()
                    ));
                }
                fs::DirBuilder::new()
                    .recursive(true)
                    .create(parent)
                    .map_err(|e| format!("create directory {}: {e}", parent.display()))?;
            }
            Err(e) => return Err(format!("stat key directory {}: {e}", parent.display())),
        }
    }
    Ok(abs_path)
}

/// Atomically write `bytes` as `file_name` inside pinned directory `dir_fd` with final permissions
/// `mode`, fsyncing file data and directory metadata. When `replace_existing` is false, the final
/// name is installed with `linkat` + `unlinkat` so a concurrent creator cannot be overwritten.
#[cfg(unix)]
pub(crate) fn write_atomic_in_dir_fd(
    dir_fd: &std::os::fd::OwnedFd,
    file_name: &std::ffi::OsStr,
    bytes: &[u8],
    mode: u32,
    replace_existing: bool,
) -> Result<(), String> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd as _, FromRawFd as _};
    use std::os::unix::ffi::OsStrExt as _;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let name_bytes = file_name.as_bytes();
    if name_bytes.is_empty()
        || name_bytes == b"."
        || name_bytes == b".."
        || name_bytes.contains(&b'/')
        || name_bytes.contains(&0)
    {
        return Err(format!(
            "refusing unsafe file name {:?}",
            Path::new(file_name)
        ));
    }
    let c_name = CString::new(name_bytes)
        .map_err(|_| format!("invalid file name {}", Path::new(file_name).display()))?;
    let dir_raw = dir_fd.as_raw_fd();
    let mut st: libc::stat =
        // SAFETY: `libc::stat` is a plain-old-data C struct where all-zero bytes are a valid value.
        unsafe { std::mem::zeroed() };
    // SAFETY: `dir_raw` is an open directory fd, `c_name` is NUL-terminated, `st` is writable.
    let stat_rc =
        unsafe { libc::fstatat(dir_raw, c_name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) };
    if stat_rc == 0 {
        let kind = st.st_mode & libc::S_IFMT;
        if kind == libc::S_IFLNK {
            return Err(format!(
                "refusing symlinked output file {}",
                Path::new(file_name).display()
            ));
        }
        if kind != libc::S_IFREG {
            return Err(format!(
                "refusing non-regular output file {}",
                Path::new(file_name).display()
            ));
        }
        if !replace_existing {
            return Err(format!(
                "destination {} already exists",
                Path::new(file_name).display()
            ));
        }
    } else {
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::NotFound {
            return Err(format!(
                "stat output file {}: {err}",
                Path::new(file_name).display()
            ));
        }
    }

    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut rand_bytes = [0u8; 8];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut rand_bytes)
        .map_err(|_| "CSPRNG failure generating temp suffix".to_string())?;
    let mut tmp_bytes = Vec::with_capacity(name_bytes.len() + 48);
    tmp_bytes.extend_from_slice(name_bytes);
    tmp_bytes.extend_from_slice(
        format!(
            ".tmp.{}.{seq}.{:016x}",
            std::process::id(),
            u64::from_le_bytes(rand_bytes)
        )
        .as_bytes(),
    );
    let c_tmp = CString::new(tmp_bytes)
        .map_err(|_| format!("invalid temp name for {}", Path::new(file_name).display()))?;
    // SAFETY: `dir_raw` is an open directory fd, `c_tmp` is a NUL-terminated component, and
    // `O_CREAT | O_EXCL | O_NOFOLLOW` creates a fresh regular file in that directory.
    let raw_fd = unsafe {
        libc::openat(
            dir_raw,
            c_tmp.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            mode as libc::c_uint,
        )
    };
    if raw_fd < 0 {
        return Err(format!(
            "open temp file for {}: {}",
            Path::new(file_name).display(),
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: `raw_fd` was just returned >= 0 by `openat(2)`.
    let mut file = unsafe { fs::File::from_raw_fd(raw_fd) };
    let write_res = (|| -> Result<(), String> {
        file.write_all(bytes).map_err(|e| {
            format!(
                "write temp file for {}: {e}",
                Path::new(file_name).display()
            )
        })?;
        file.set_permissions(fs::Permissions::from_mode(mode))
            .map_err(|e| {
                format!(
                    "chmod {mode:04o} temp file for {}: {e}",
                    Path::new(file_name).display()
                )
            })?;
        file.sync_all().map_err(|e| {
            format!(
                "fsync temp file for {}: {e}",
                Path::new(file_name).display()
            )
        })?;
        Ok(())
    })();
    drop(file);
    if let Err(e) = write_res {
        // SAFETY: `dir_raw` is valid and `c_tmp` names the temp file just created.
        unsafe {
            libc::unlinkat(dir_raw, c_tmp.as_ptr(), 0);
        }
        return Err(e);
    }

    let install_rc = if replace_existing {
        // SAFETY: `dir_raw` is valid and both names are validated NUL-terminated components.
        unsafe { libc::renameat(dir_raw, c_tmp.as_ptr(), dir_raw, c_name.as_ptr()) }
    } else {
        // SAFETY: `dir_raw` is valid and both names are validated NUL-terminated components;
        // `linkat` fails atomically with EEXIST if the destination already exists.
        let rc = unsafe { libc::linkat(dir_raw, c_tmp.as_ptr(), dir_raw, c_name.as_ptr(), 0) };
        if rc == 0 {
            // SAFETY: `dir_raw` is valid and `c_tmp` still names the staging link.
            unsafe {
                libc::unlinkat(dir_raw, c_tmp.as_ptr(), 0);
            }
        }
        rc
    };
    if install_rc != 0 {
        let err = std::io::Error::last_os_error();
        // SAFETY: `dir_raw` is valid and `c_tmp` names the staging file.
        unsafe {
            libc::unlinkat(dir_raw, c_tmp.as_ptr(), 0);
        }
        return Err(format!(
            "install output file {}: {err}",
            Path::new(file_name).display()
        ));
    }
    // SAFETY: `dir_raw` is an open directory fd; `fsync` flushes directory entry updates.
    let sync_rc = unsafe { libc::fsync(dir_raw) };
    if sync_rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EINVAL) {
            return Err(format!(
                "fsync directory for {}: {err}",
                Path::new(file_name).display()
            ));
        }
    }
    Ok(())
}

/// Atomically write `bytes` to already-validated absolute `abs_path` with mode `0600` from a
/// pinned parent directory fd (Unix) or the legacy sibling temp/rename path elsewhere.
pub(crate) fn write_private_file_atomic(
    abs_path: &Path,
    bytes: &[u8],
    replace_existing: bool,
) -> Result<(), String> {
    #[cfg(unix)]
    {
        let (resolved, dir_fd) = ensure_safe_key_parent_fd_upg(abs_path, true)?;
        let name = resolved.file_name().ok_or_else(|| {
            format!(
                "refusing directory or root path {} as key file",
                resolved.display()
            )
        })?;
        write_atomic_in_dir_fd(&dir_fd, name, bytes, 0o600, replace_existing)
    }
    #[cfg(not(unix))]
    {
        use std::io::Write as _;

        let tmp_path = atomic_sibling_tmp_path(abs_path, super::random_tmp_nonce())?;
        drop(fs::remove_file(&tmp_path));
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        let mut file = opts
            .open(&tmp_path)
            .map_err(|e| format!("create temp file {}: {e}", tmp_path.display()))?;
        if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
            drop(file);
            drop(fs::remove_file(&tmp_path));
            return Err(format!("write temp file {}: {e}", tmp_path.display()));
        }
        drop(file);
        let install = if replace_existing {
            fs::rename(&tmp_path, abs_path)
        } else {
            fs::hard_link(&tmp_path, abs_path).and_then(|()| fs::remove_file(&tmp_path))
        };
        if let Err(e) = install {
            drop(fs::remove_file(&tmp_path));
            return Err(format!("install file {}: {e}", abs_path.display()));
        }
        super::server::sync_parent_dir(abs_path)
    }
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
