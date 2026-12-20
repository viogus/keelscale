//! Atomic Unix domain socket setup, flock serialization, liveness probing, and inode-checked
//! unlink for `keelscaled` and `keel cleanup-net` (`[M-08]`, `[L-02]`).

use std::{
    fs::File,
    io::ErrorKind,
    os::unix::{
        fs::{
            DirBuilderExt as _, FileTypeExt as _, MetadataExt as _, OpenOptionsExt as _,
            PermissionsExt as _,
        },
        io::AsRawFd as _,
    },
    path::Path,
};

use tokio::net::UnixListener;

use crate::ipc::{current_euid, is_authorized_ipc_uid};

/// Outcome of probing whether a Unix domain socket path is backed by a live listener.
pub(crate) enum SocketLiveness {
    Active,
    StaleOrAbsent,
    Unknown(std::io::Error),
}

/// Exclusive non-blocking advisory lock held for the full lifetime of a `keelscaled` instance so
/// startup, standby kill-switch arming, socket replacement, and teardown never race across two
/// concurrent daemon processes (`[M-08]`).
#[derive(Debug)]
pub(crate) struct DaemonSocketLock(File);

impl Drop for DaemonSocketLock {
    fn drop(&mut self) {
        // SAFETY: `self.0` owns an open valid file descriptor for the duration of `drop`.
        unsafe {
            libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

/// Validate `socket_path` has no dot components and has a non-empty parent directory (`[L-02]`),
/// returning the canonicalized-trailing-slash-stripped `(socket_path, parent, file_name)`.
pub(crate) fn validate_socket_path(
    socket_path: &Path,
) -> Result<(&Path, &Path, &std::ffi::OsStr), String> {
    crate::state::validate_no_dot_components(socket_path, "socket path")?;
    let socket_path = crate::state::strip_trailing_slashes(socket_path);
    let parent = socket_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            format!(
                "refusing socket path without parent directory: {}",
                socket_path.display()
            )
        })?;
    let file_name = socket_path
        .file_name()
        .filter(|n| !n.is_empty() && *n != "." && *n != "..")
        .ok_or_else(|| {
            format!(
                "refusing invalid socket file name: {}",
                socket_path.display()
            )
        })?;
    Ok((socket_path, parent, file_name))
}

/// Ensure `socket_path`'s parent directory exists with safe ownership and permissions (no symlinks,
/// no world-writable or sticky `0o1777` parent, no forbidden shared system directory).
pub(crate) fn validate_or_create_socket_parent(socket_path: &Path) -> Result<(), String> {
    let (_socket_path, parent, _file_name) = validate_socket_path(socket_path)?;
    let probe_stage = parent
        .join(format!(".kb.{}.{:016x}", std::process::id(), 0u64))
        .join("s");
    if probe_stage.as_os_str().len() >= 98 {
        return Err(format!(
            "socket path too long for atomic 0700 staging: {}",
            socket_path.display()
        ));
    }
    crate::state::check_no_symlink_ancestors(parent)?;
    if crate::state::is_forbidden_shared_state_dir(parent) {
        return Err(format!(
            "refusing shared system directory {} as socket parent",
            parent.display()
        ));
    }
    match std::fs::symlink_metadata(parent) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing symlinked socket parent {}",
                    parent.display()
                ));
            }
            if !meta.is_dir() {
                return Err(format!(
                    "socket parent {} is not a directory",
                    parent.display()
                ));
            }
            let mode = meta.permissions().mode();
            if mode & 0o002 != 0 {
                return Err(format!(
                    "refusing world-writable socket parent {} (mode {:o})",
                    parent.display(),
                    mode & 0o7777
                ));
            }
            // SAFETY: `getegid` has no preconditions and never fails.
            let egid = unsafe { libc::getegid() };
            if (mode & 0o020) != 0 && meta.gid() != 0 && meta.gid() != egid {
                return Err(format!(
                    "refusing group-writable socket parent {} (mode {:o}, gid {})",
                    parent.display(),
                    mode & 0o7777,
                    meta.gid()
                ));
            }
            let euid = current_euid();
            if !is_authorized_ipc_uid(meta.uid(), euid) {
                return Err(format!(
                    "refusing untrusted socket parent {} owned by uid {} (expected root or uid {})",
                    parent.display(),
                    meta.uid(),
                    euid
                ));
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            crate::state::create_dirs_private_stepwise(parent)?;
            crate::state::fchmod_private_dir(parent)?;
        }
        Err(e) => return Err(format!("stat socket parent {}: {e}", parent.display())),
    }
    if crate::state::is_keel_owned_dir_name(parent) {
        crate::state::fchmod_private_dir(parent)?;
    }
    Ok(())
}

/// Acquire the per-socket non-blocking exclusive `flock` for `cleanup-net` without ever creating
/// the socket parent directory (`[H-12]`). Returns `Ok(None)` when the parent directory does not
/// exist yet.
pub(crate) fn acquire_cleanup_socket_lock(
    socket_path: &Path,
) -> Result<Option<DaemonSocketLock>, String> {
    let (_socket_path, parent, file_name) = validate_socket_path(socket_path)?;
    match std::fs::symlink_metadata(parent) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("stat socket parent {}: {e}", parent.display())),
        Ok(meta) => {
            crate::state::check_no_symlink_ancestors(parent)?;
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing symlinked socket parent {}",
                    parent.display()
                ));
            }
            if !meta.is_dir() {
                return Err(format!(
                    "socket parent {} is not a directory",
                    parent.display()
                ));
            }
            if crate::state::is_forbidden_shared_state_dir(parent) {
                return Err(format!(
                    "refusing shared system directory {} as socket parent",
                    parent.display()
                ));
            }
            let mode = meta.permissions().mode();
            if mode & 0o002 != 0 {
                return Err(format!(
                    "refusing world-writable socket parent {} (mode {:o})",
                    parent.display(),
                    mode & 0o7777
                ));
            }
            // SAFETY: `getegid` has no preconditions and never fails.
            let egid = unsafe { libc::getegid() };
            if (mode & 0o020) != 0 && meta.gid() != 0 && meta.gid() != egid {
                return Err(format!(
                    "refusing group-writable socket parent {} (mode {:o}, gid {})",
                    parent.display(),
                    mode & 0o7777,
                    meta.gid()
                ));
            }
            let euid = current_euid();
            if !is_authorized_ipc_uid(meta.uid(), euid) {
                return Err(format!(
                    "refusing untrusted socket parent {} owned by uid {} (expected root or uid {})",
                    parent.display(),
                    meta.uid(),
                    euid
                ));
            }
        }
    }
    let lock_path = parent.join(format!(".{}.lock", file_name.to_string_lossy()));
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&lock_path)
        .map_err(|e| format!("open socket lock {}: {e}", lock_path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("stat socket lock {}: {e}", lock_path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "refusing non-regular socket lock {}",
            lock_path.display()
        ));
    }
    let euid = current_euid();
    if !is_authorized_ipc_uid(meta.uid(), euid) {
        return Err(format!(
            "refusing socket lock {} owned by untrusted uid {} (expected root or uid {})",
            lock_path.display(),
            meta.uid(),
            euid
        ));
    }
    drop(file.set_permissions(std::fs::Permissions::from_mode(0o600)));
    // SAFETY: `file` owns an open regular file descriptor; `LOCK_EX | LOCK_NB` never blocks.
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == ErrorKind::WouldBlock {
            return Err(format!(
                "refusing cleanup-net while keelscaled is active on {}",
                socket_path.display()
            ));
        }
        return Err(format!("lock socket guard {}: {err}", lock_path.display()));
    }
    Ok(Some(DaemonSocketLock(file)))
}

/// Acquire the per-socket non-blocking exclusive `flock` (`<parent>/.<socket_name>.lock`) after
/// validating `socket_path`'s parent directory.
pub(crate) fn acquire_socket_lock(socket_path: &Path) -> Result<DaemonSocketLock, String> {
    validate_or_create_socket_parent(socket_path)?;
    let (_socket_path, parent, file_name) = validate_socket_path(socket_path)?;
    let lock_path = parent.join(format!(".{}.lock", file_name.to_string_lossy()));
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&lock_path)
        .map_err(|e| format!("open socket lock {}: {e}", lock_path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("stat socket lock {}: {e}", lock_path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "refusing non-regular socket lock {}",
            lock_path.display()
        ));
    }
    let euid = current_euid();
    if !is_authorized_ipc_uid(meta.uid(), euid) {
        return Err(format!(
            "refusing socket lock {} owned by untrusted uid {} (expected root or uid {})",
            lock_path.display(),
            meta.uid(),
            euid
        ));
    }
    drop(file.set_permissions(std::fs::Permissions::from_mode(0o600)));
    // SAFETY: `file` owns an open regular file descriptor; `LOCK_EX | LOCK_NB` never blocks.
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == ErrorKind::WouldBlock {
            return Err(format!(
                "another keelscaled instance is already active on {}",
                socket_path.display()
            ));
        }
        return Err(format!("lock socket guard {}: {err}", lock_path.display()));
    }
    Ok(DaemonSocketLock(file))
}

/// Probe Unix socket liveness via `connect(2)`. Only `ConnectionRefused` and `NotFound` prove
/// the socket is stale or absent; permission/timeout/busy errors return `Unknown` fail-closed.
pub(crate) fn probe_unix_socket_liveness(socket_path: &Path) -> SocketLiveness {
    match std::os::unix::net::UnixStream::connect(socket_path) {
        Ok(stream) => {
            drop(stream);
            SocketLiveness::Active
        }
        Err(e) if matches!(e.kind(), ErrorKind::ConnectionRefused | ErrorKind::NotFound) => {
            SocketLiveness::StaleOrAbsent
        }
        Err(e) => SocketLiveness::Unknown(e),
    }
}

/// Validate `socket_path` and its parent directory, refusing live or unverifiable sockets and
/// removing only confirmed-stale trusted `S_IFSOCK` files.
pub(crate) async fn ensure_socket_available(socket_path: &Path) -> Result<(), String> {
    validate_or_create_socket_parent(socket_path)?;
    let (socket_path, _parent, _file_name) = validate_socket_path(socket_path)?;

    match std::fs::symlink_metadata(socket_path) {
        Ok(meta) => {
            if !meta.file_type().is_socket() {
                return Err(format!(
                    "refusing to replace non-socket path {}",
                    socket_path.display()
                ));
            }
            let euid = current_euid();
            if !is_authorized_ipc_uid(meta.uid(), euid) {
                return Err(format!(
                    "refusing existing socket {} owned by untrusted uid {} (expected root or uid {})",
                    socket_path.display(),
                    meta.uid(),
                    euid
                ));
            }
            match probe_unix_socket_liveness(socket_path) {
                SocketLiveness::Active => {
                    return Err(format!(
                        "another keelscaled instance is already active on {}",
                        socket_path.display()
                    ));
                }
                SocketLiveness::Unknown(e) => {
                    return Err(format!(
                        "refusing to replace socket {} with unknown liveness: {e}",
                        socket_path.display()
                    ));
                }
                SocketLiveness::StaleOrAbsent => {
                    std::fs::remove_file(socket_path).map_err(|e| {
                        format!("remove stale socket {}: {e}", socket_path.display())
                    })?;
                }
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(format!("stat socket {}: {e}", socket_path.display())),
    }
    Ok(())
}

/// Atomically bind `socket_path` inside a random `0700` staging directory, `chmod 0600`, rename
/// into place, and return `(listener, (dev, ino))` for safe inode-checked unlink on shutdown.
pub(crate) fn bind_unix_socket_with_inode(
    socket_path: &Path,
) -> Result<(UnixListener, (u64, u64)), String> {
    let (socket_path, parent, _file_name) = validate_socket_path(socket_path)?;
    let rng = ring::rand::SystemRandom::new();
    let (stage_dir, stage_sock) = {
        use ring::rand::SecureRandom as _;
        let mut chosen = None;
        for _ in 0..8 {
            let mut rnd = [0u8; 8];
            rng.fill(&mut rnd)
                .map_err(|_| "generate random Unix socket stage suffix".to_string())?;
            let sd = parent.join(format!(
                ".kb.{}.{:016x}",
                std::process::id(),
                u64::from_ne_bytes(rnd)
            ));
            let ss = sd.join("s");
            // Keep well below `sockaddr_un::sun_path` (~104 bytes on macOS / 108 on Linux).
            if ss.as_os_str().len() >= 98 {
                return Err(format!(
                    "socket path too long for atomic 0700 staging: {}",
                    socket_path.display()
                ));
            }
            match std::fs::DirBuilder::new().mode(0o700).create(&sd) {
                Ok(()) => {
                    chosen = Some((sd, ss));
                    break;
                }
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(format!(
                        "create atomic 0700 stage dir {}: {e}",
                        sd.display()
                    ));
                }
            }
        }
        chosen.ok_or_else(|| "exhausted random Unix socket stage dir attempts".to_string())?
    };
    let bind_res = (|| -> Result<(UnixListener, (u64, u64)), String> {
        std::fs::set_permissions(&stage_dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("chmod 0700 stage dir {}: {e}", stage_dir.display()))?;
        let listener = UnixListener::bind(&stage_sock)
            .map_err(|e| format!("bind Unix socket {}: {e}", stage_sock.display()))?;
        std::fs::set_permissions(&stage_sock, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod 0600 socket {}: {e}", stage_sock.display()))?;
        let meta = std::fs::symlink_metadata(&stage_sock)
            .map_err(|e| format!("stat staged socket {}: {e}", stage_sock.display()))?;
        let sock_id = (meta.dev(), meta.ino());
        std::fs::rename(&stage_sock, socket_path).map_err(|e| {
            format!(
                "publish socket {} -> {}: {e}",
                stage_sock.display(),
                socket_path.display()
            )
        })?;
        Ok((listener, sock_id))
    })();
    drop(std::fs::remove_file(&stage_sock));
    drop(std::fs::remove_dir(&stage_dir));
    bind_res
}

#[cfg(test)]
pub(crate) fn bind_unix_socket(socket_path: &Path) -> Result<UnixListener, String> {
    bind_unix_socket_with_inode(socket_path).map(|(listener, _)| listener)
}

/// Remove `socket_path` only if it is still a Unix socket matching our bound `(dev, ino)` (`[M-08]`).
pub(crate) fn unlink_socket_if_inode_matches(socket_path: &Path, expected: (u64, u64)) {
    if let Ok(meta) = std::fs::symlink_metadata(socket_path)
        && meta.file_type().is_socket()
        && (meta.dev(), meta.ino()) == expected
    {
        drop(std::fs::remove_file(socket_path));
    }
}

#[cfg(test)]
pub(crate) fn is_trusted_existing_ipc_socket(socket_path: &Path) -> Result<bool, String> {
    let meta = std::fs::symlink_metadata(socket_path)
        .map_err(|e| format!("stat socket {}: {e}", socket_path.display()))?;
    if !meta.file_type().is_socket() {
        return Ok(false);
    }
    Ok(is_authorized_ipc_uid(meta.uid(), current_euid()))
}
