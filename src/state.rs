//! Persistent `0600` node identity/preference store and read-only Go `tailscaled.state` importer.

use std::{
    collections::BTreeMap,
    fs,
    io::{Read as _, Write as _},
    os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _},
    path::{Component, Path, PathBuf},
    str::FromStr as _,
};

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use ts_keys::{MachinePrivateKey, MachinePublicKey, NodePrivateKey, NodePublicKey, PersistState};

pub const DEFAULT_STATE_DIR: &str = "/var/lib/keelscale";
pub const STATE_FILENAME: &str = "state.json";
pub const DEFAULT_TAILSCALED_STATE: &str = "/var/lib/tailscale/tailscaled.state";
pub const DEFAULT_CONTROL_URL: &str = "https://controlplane.tailscale.com";
pub const DEFAULT_TUN_NAME: &str = "keel0";
pub const DEFAULT_TUN_MTU: u16 = 1280;
pub const MIN_TUN_MTU: u16 = 1280;
/// Largest 16-byte-aligned overlay MTU (`88 * 16 = 1408`): WireGuard 16-byte padding never exceeds
/// `1408`, keeping outer datagrams at `<= 1468 B` (IPv4) / `<= 1488 B` (IPv6) — fitting both
/// 1492 B PPPoE and 1500 B Ethernet without fragmentation or Linux `UDP_SEGMENT` `EMSGSIZE`.
pub const MAX_TUN_MTU: u16 = 1408;
pub const DEFAULT_WG_PORT: u16 = 41641;
const STATE_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedPrefs {
    #[serde(default = "default_control_url")]
    pub control_url: String,
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub advertise_tags: Vec<String>,
    #[serde(default)]
    pub advertise_routes: Vec<ipnet::IpNet>,
    #[serde(default)]
    pub advertise_exit_node: bool,
    #[serde(default)]
    pub exit_node: Option<String>,
    #[serde(default)]
    pub exit_node_allow_lan_access: bool,
    #[serde(default)]
    pub accept_routes: bool,
    #[serde(default)]
    pub accept_dns: bool,
    #[serde(default = "default_true")]
    pub snat_subnet_routes: bool,
    #[serde(default)]
    pub shields_up: bool,
    #[serde(default = "default_true")]
    pub want_running: bool,
    #[serde(default)]
    pub preferred_derp: Option<u16>,
    #[serde(default = "default_tun_name")]
    pub tun_name: String,
    #[serde(default = "default_wg_port")]
    pub wg_port: u16,
    #[serde(default)]
    pub has_logged_in: bool,
    #[serde(default)]
    pub relay_server_port: Option<u16>,
    #[serde(default)]
    pub relay_server_static_endpoints: Vec<core::net::SocketAddr>,
    #[serde(default)]
    pub allow_private_relay_addrs: bool,
    #[serde(default)]
    pub path_policy: Option<String>,
    #[serde(default)]
    pub relay_cost_permille: Option<u32>,
}
fn default_control_url() -> String {
    DEFAULT_CONTROL_URL.to_string()
}
fn default_tun_name() -> String {
    DEFAULT_TUN_NAME.to_string()
}
fn default_wg_port() -> u16 {
    DEFAULT_WG_PORT
}
fn default_true() -> bool {
    true
}

impl Default for PersistedPrefs {
    fn default() -> Self {
        Self {
            control_url: default_control_url(),
            hostname: None,
            advertise_tags: Vec::new(),
            advertise_routes: Vec::new(),
            advertise_exit_node: false,
            exit_node: None,
            exit_node_allow_lan_access: false,
            accept_routes: false,
            accept_dns: false,
            snat_subnet_routes: true,
            shields_up: false,
            want_running: false,
            preferred_derp: None,
            tun_name: default_tun_name(),
            wg_port: default_wg_port(),
            has_logged_in: false,
            relay_server_port: None,
            relay_server_static_endpoints: Vec::new(),
            allow_private_relay_addrs: false,
            path_policy: None,
            relay_cost_permille: None,
        }
    }
}

/// Complete on-disk state for `keelscaled`. Never contains auth keys.
#[derive(Clone, Serialize, Deserialize)]
pub struct KeelState {
    #[serde(default = "default_version")]
    pub version: u32,
    pub keys: PersistState,
    #[serde(default)]
    pub prefs: PersistedPrefs,
}
fn default_version() -> u32 {
    STATE_VERSION
}

impl Default for KeelState {
    fn default() -> Self {
        Self {
            version: STATE_VERSION,
            keys: PersistState::default(),
            prefs: PersistedPrefs::default(),
        }
    }
}

impl std::fmt::Debug for KeelState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeelState")
            .field("version", &self.version)
            .field("machine_public_key", &self.keys.machine_key.public_key())
            .field("node_public_key", &self.keys.node_key.public_key())
            .field("prefs", &self.prefs)
            .finish()
    }
}

/// Secret-free summary returned by `keel migrate-state`.
#[derive(Debug, Clone, Serialize)]
pub struct MigratedSummary {
    pub profile_key: String,
    pub machine_public_key: String,
    pub node_public_key: String,
    pub has_old_node_key: bool,
    pub control_url: String,
    pub hostname: Option<String>,
    pub advertise_tags: Vec<String>,
    pub advertise_routes: Vec<ipnet::IpNet>,
    pub advertise_exit_node: bool,
    pub exit_node: Option<String>,
    pub exit_node_allow_lan_access: bool,
    pub accept_routes: bool,
    pub accept_dns: bool,
    pub snat_subnet_routes: bool,
    pub shields_up: bool,
}
pub fn state_file_path(state_dir: &Path) -> PathBuf {
    state_dir.join(STATE_FILENAME)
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

/// Strip trailing `/` bytes from `path` (preserving root `"/"`) so `O_NOFOLLOW` symlink checks and
/// shared-dir comparisons treat `/var/lib/keelscale/` identically to `/var/lib/keelscale` (`[L-06]`).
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
pub(crate) fn is_forbidden_shared_state_dir(dir: &Path) -> bool {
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
pub(crate) fn is_keel_owned_dir_name(dir: &Path) -> bool {
    dir.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| {
            let lower = name.to_ascii_lowercase();
            lower.contains("keelscale") || lower.contains("tailscale")
        })
}

/// Reject empty paths and any `.` or `..` path component after stripping trailing slashes (`[M-07]`).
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
pub(crate) fn fchmod_private_dir(dir: &Path) -> Result<(), String> {
    validate_no_dot_components(dir, "directory")?;
    let dir = strip_trailing_slashes(dir);
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW);
    let handle = opts
        .open(dir)
        .map_err(|e| format!("open directory {} for fchmod 0700: {e}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let fmeta = handle
            .metadata()
            .map_err(|e| format!("fstat directory {}: {e}", dir.display()))?;
        // SAFETY: `geteuid()` reads the process effective UID with no memory side effects.
        let euid = unsafe { libc::geteuid() };
        if fmeta.file_type().is_symlink() || !fmeta.is_dir() {
            return Err(format!(
                "refusing non-directory or symlinked state directory {}",
                dir.display()
            ));
        }
        if fmeta.uid() != euid && fmeta.uid() != 0 {
            return Err(format!(
                "refusing state directory {} owned by uid {} (expected uid {} or root)",
                dir.display(),
                fmeta.uid(),
                euid
            ));
        }
    }
    handle
        .set_permissions(fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod 0700 {}: {e}", dir.display()))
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
    // Allow only root-owned OS-standard top-level symlinks (`/var`, `/tmp`, `/etc`,
    // `/run` at depth 2) or Debian/Ubuntu/Alpine `/var/run -> /run` (`[M-16]`).
    fs::read_link(cur).is_ok_and(|target| is_allowed_os_symlink_target(cur, &target))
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
        return Err(format!("ancestor {} is not a directory", cur.display()));
    }
    if uid != 0 && uid != euid {
        return Err(format!(
            "refusing state directory ancestor {} owned by uid {} (expected root or uid {})",
            cur.display(),
            uid,
            euid
        ));
    }
    let is_root_sticky = uid == 0 && (mode & 0o1000 != 0);
    if mode & 0o002 != 0 && !is_root_sticky {
        return Err(format!(
            "refusing unsafe world-writable state directory ancestor {} (mode {:o}, uid {}, gid {})",
            cur.display(),
            mode & 0o7777,
            uid,
            gid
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
            "refusing unsafe group-writable state directory ancestor {} (mode {:o}, uid {}, gid {})",
            cur.display(),
            mode & 0o7777,
            uid,
            gid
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
                "refusing symlinked state directory ancestor {}",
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

#[cfg(unix)]
pub(crate) fn check_no_symlink_ancestors(dir: &Path) -> Result<(), String> {
    if dir.as_os_str().is_empty() {
        return Err("refusing empty path".to_string());
    }
    let resolved;
    let check_dir = if dir.is_absolute() {
        dir
    } else {
        resolved = std::env::current_dir()
            .map_err(|e| {
                format!(
                    "resolve current working directory for {}: {e}",
                    dir.display()
                )
            })?
            .join(dir);
        &resolved
    };
    validate_no_dot_components(check_dir, "state path")?;
    // SAFETY: `geteuid()` and `getegid()` read effective process IDs with no side effects.
    let (euid, egid) = unsafe { (libc::geteuid(), libc::getegid()) };
    let mut cur = PathBuf::new();
    for comp in check_dir.components() {
        match comp {
            std::path::Component::ParentDir | std::path::Component::CurDir => {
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
                return Err(format!("stat ancestor {}: {e}", cur.display()));
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn walk_verified_dir_fd(
    dir: &Path,
    create_if_missing: bool,
    allow_upg_group_write: bool,
    fchmod_keel_owned: bool,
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
    // SAFETY: `geteuid()` and `getegid()` read effective process IDs with no side effects.
    let (euid, egid) = unsafe { (libc::geteuid(), libc::getegid()) };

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
        if is_last {
            #[allow(clippy::useless_conversion)]
            let mode_u32: u32 = st.st_mode.into();
            if followed_os_symlink {
                return Err(format!(
                    "refusing symlinked state directory {}",
                    cur.display()
                ));
            }
            if !is_dir || !crate::ipc::is_authorized_ipc_uid(st.st_uid, euid) {
                return Err(format!(
                    "refusing directory {} owned by uid {} (expected uid {} or root)",
                    cur.display(),
                    st.st_uid,
                    euid
                ));
            }
            if !created && (mode_u32 & 0o002) != 0 {
                return Err(format!(
                    "refusing world-writable directory {} (mode {:o})",
                    cur.display(),
                    mode_u32 & 0o7777
                ));
            }
            let is_single_user_upg = st.st_uid == euid
                && st.st_gid == egid
                && euid == egid
                && is_single_user_group(euid, st.st_gid);
            if !created
                && (mode_u32 & 0o020) != 0
                && (!allow_upg_group_write || !is_single_user_upg)
            {
                return Err(format!(
                    "refusing unsafe group-writable directory {} (mode {:o}, gid {})",
                    cur.display(),
                    mode_u32 & 0o7777,
                    st.st_gid
                ));
            }
            if fchmod_keel_owned && (created || (is_keel_owned_dir_name(&cur) && st.st_uid == euid))
            {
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
            // SAFETY: `raw` is a newly validated open directory fd whose ownership transfers here.
            return Ok(unsafe { OwnedFd::from_raw_fd(raw) });
        }
        #[allow(clippy::useless_conversion)]
        let mode_u32: u32 = st.st_mode.into();
        validate_ancestor_stat(&cur, st.st_uid, st.st_gid, is_dir, mode_u32, euid, egid)?;
        cur_fd = next_fd;
    }
    unreachable!("non-empty path components always return on last element")
}

#[cfg(unix)]
pub(crate) fn create_dirs_private_stepwise(dir: &Path) -> Result<(), String> {
    let resolved;
    let target = if dir.is_absolute() {
        dir
    } else {
        resolved = std::env::current_dir()
            .map_err(|e| {
                format!(
                    "resolve current working directory for {}: {e}",
                    dir.display()
                )
            })?
            .join(dir);
        &resolved
    };
    walk_verified_dir_fd(target, true, true, true).map(|_| ())
}

/// Ensure `dir` exists, refusing shared system directories and symlinks. Newly created
/// directories and existing directories named `keelscale`/`tailscale` are tightened to `0700`
/// via `fchmod`; pre-existing operator-chosen directories keep their permissions.
pub fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    validate_no_dot_components(dir, "state directory")?;
    let dir = strip_trailing_slashes(dir);
    if dir.as_os_str().is_empty() {
        return Err("refusing empty state directory path".to_string());
    }
    if is_forbidden_shared_state_dir(dir) {
        return Err(format!(
            "refusing shared system directory {} as private state directory",
            dir.display()
        ));
    }
    #[cfg(unix)]
    {
        create_dirs_private_stepwise(dir)
    }
    #[cfg(not(unix))]
    {
        let created = match fs::symlink_metadata(dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!("refusing symlinked directory {}", dir.display()));
                }
                if !meta.is_dir() {
                    return Err(format!("path {} is not a directory", dir.display()));
                }
                false
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if let Some(parent) = dir.parent()
                    && !parent.as_os_str().is_empty()
                    && !parent.exists()
                {
                    fs::create_dir_all(parent).map_err(|e| {
                        format!("create parent directory {}: {e}", parent.display())
                    })?;
                }
                fs::DirBuilder::new()
                    .create(dir)
                    .map_err(|e| format!("create directory {}: {e}", dir.display()))?;
                true
            }
            Err(e) => return Err(format!("stat directory {}: {e}", dir.display())),
        };
        if created || is_keel_owned_dir_name(dir) {
            fchmod_private_dir(dir)?;
        }
        Ok(())
    }
}

/// Validate `state_dir` hygiene, ownership, and permissions when it exists, allowing absent paths
/// (`cleanup-net` and `restore_dns_checked` share this helper).
pub(crate) fn validate_existing_or_absent_state_dir(state_dir: &Path) -> Result<(), String> {
    validate_no_dot_components(state_dir, "state_dir")?;
    let dir = strip_trailing_slashes(state_dir);
    if is_forbidden_shared_state_dir(dir) {
        return Err(format!("refusing shared state_dir {}", state_dir.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        check_no_symlink_ancestors(dir)?;
        match fs::symlink_metadata(dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(format!(
                        "refusing cleanup-net: state directory {} is symlinked or not a directory",
                        state_dir.display()
                    ));
                }
                if (meta.mode() & 0o022) != 0 {
                    return Err(format!(
                        "state_dir {} is group- or world-writable (mode {:o})",
                        state_dir.display(),
                        meta.mode() & 0o7777
                    ));
                }
                let euid = crate::ipc::current_euid();
                if meta.uid() != euid {
                    return Err(format!(
                        "state_dir {} owned by uid {}, expected uid {euid}",
                        state_dir.display(),
                        meta.uid()
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!(
                    "cannot stat state_dir {}: {e}",
                    state_dir.display()
                ));
            }
        }
    }
    Ok(())
}

/// Walk `dir` stepwise from `/` via `openat(..., O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` validating
/// every ancestor and returning the pinned leaf directory fd directly (zero path-reopen TOCTOU).
#[cfg(unix)]
pub(crate) fn open_verified_private_dir_fd(
    dir: &Path,
    create_if_missing: bool,
    allow_upg_group_write: bool,
) -> Result<std::os::fd::OwnedFd, String> {
    if is_forbidden_shared_state_dir(strip_trailing_slashes(dir)) {
        return Err(format!(
            "refusing shared system directory {} as private state directory",
            dir.display()
        ));
    }
    walk_verified_dir_fd(
        dir,
        create_if_missing,
        allow_upg_group_write,
        create_if_missing,
    )
}

/// Non-creating directory check + exclusive `flock(2)` on `<state_dir>/.keelscaled.lock` for
/// `cleanup-net`. Returns `Ok(None)` if the directory itself does not exist; when it exists,
/// creates/opens `.keelscaled.lock` inside the verified dir fd and refuses if `keelscaled` holds
/// the lock.
pub(crate) fn try_lock_existing_state_dir(
    state_dir: &Path,
) -> Result<Option<StateDirLock>, String> {
    let abs_dir = absolutize_checked_path(state_dir, "state directory")?;
    let dir = strip_trailing_slashes(&abs_dir);
    #[cfg(unix)]
    {
        use std::os::fd::{AsRawFd as _, FromRawFd as _};
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        match fs::symlink_metadata(dir) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(format!(
                    "refusing cleanup-net: cannot stat state directory {}: {e}",
                    state_dir.display()
                ));
            }
        }
        let dir_fd = open_verified_private_dir_fd(dir, false, true)
            .map_err(|e| format!("refusing cleanup-net: {e}"))?;
        let euid = crate::ipc::current_euid();
        // SAFETY: static NUL-terminated ASCII filename; `O_NOFOLLOW | O_NONBLOCK` prevent symlink/FIFO hangs.
        let raw_lock = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                c".keelscaled.lock".as_ptr(),
                libc::O_RDWR
                    | libc::O_CREAT
                    | libc::O_NOFOLLOW
                    | libc::O_CLOEXEC
                    | libc::O_NONBLOCK,
                0o600 as libc::c_uint,
            )
        };
        if raw_lock < 0 {
            let err = std::io::Error::last_os_error();
            return Err(format!(
                "refusing cleanup-net: cannot open state dir lock {}/.keelscaled.lock: {err}",
                dir.display()
            ));
        }
        // SAFETY: `raw_lock` was just returned >= 0 by `openat(2)`.
        let file = unsafe { fs::File::from_raw_fd(raw_lock) };
        let lock_path = dir.join(".keelscaled.lock");
        let meta = file
            .metadata()
            .map_err(|e| format!("stat state dir lock {}: {e}", lock_path.display()))?;
        if !meta.file_type().is_file() {
            return Err(format!(
                "refusing non-regular state dir lock {}",
                lock_path.display()
            ));
        }
        if !crate::ipc::is_authorized_ipc_uid(meta.uid(), euid) {
            return Err(format!(
                "refusing state dir lock {} owned by untrusted uid {} (expected root or uid {})",
                lock_path.display(),
                meta.uid(),
                euid
            ));
        }
        drop(file.set_permissions(fs::Permissions::from_mode(0o600)));
        // SAFETY: `file` owns an open regular file descriptor; `LOCK_EX | LOCK_NB` never blocks.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::WouldBlock {
                return Err(format!(
                    "refusing cleanup-net while state directory {} is locked by keelscaled",
                    state_dir.display()
                ));
            }
            return Err(format!(
                "lock state dir guard {}: {err}",
                lock_path.display()
            ));
        }
        Ok(Some(StateDirLock(file)))
    }
    #[cfg(not(unix))]
    {
        match fs::symlink_metadata(dir) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(format!(
                    "refusing cleanup-net: cannot stat state directory {}: {e}",
                    state_dir.display()
                ));
            }
        }
        let lock_path = dir.join(".keelscaled.lock");
        match fs::OpenOptions::new().read(true).open(&lock_path) {
            Ok(f) => Ok(Some(StateDirLock(f))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!(
                "refusing cleanup-net: cannot open state dir lock {}: {e}",
                lock_path.display()
            )),
        }
    }
}

/// RAII handle owning an exclusive `flock(2)` on `<state_dir>/.keelscaled.lock`.
pub struct StateDirLock(#[allow(dead_code)] fs::File);

/// Acquire a non-blocking exclusive `flock(2)` on `<state_dir>/.keelscaled.lock` before reading or
/// initializing `state.json` so two `keelscaled` instances sharing a state dir (even on different
/// sockets) cannot race initialization or overwrite each other's keys (`Red-Team 4 #4`).
pub fn acquire_state_dir_lock(state_dir: &Path) -> Result<StateDirLock, String> {
    let abs_dir = absolutize_checked_path(state_dir, "state directory")?;
    let state_dir = abs_dir.as_path();
    let lock_path = state_dir.join(".keelscaled.lock");
    #[cfg(unix)]
    {
        use std::os::fd::{AsRawFd as _, FromRawFd as _};
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        let dir_fd = open_verified_private_dir_fd(state_dir, true, true)?;
        // SAFETY: static NUL-terminated ASCII filename; `O_NOFOLLOW | O_NONBLOCK` prevent symlink/FIFO hangs.
        let raw_lock = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                c".keelscaled.lock".as_ptr(),
                libc::O_RDWR
                    | libc::O_CREAT
                    | libc::O_NOFOLLOW
                    | libc::O_CLOEXEC
                    | libc::O_NONBLOCK,
                0o600 as libc::c_uint,
            )
        };
        if raw_lock < 0 {
            return Err(format!(
                "open state dir lock {}: {}",
                lock_path.display(),
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: `raw_lock` was just returned >= 0 by `openat(2)`.
        let file = unsafe { fs::File::from_raw_fd(raw_lock) };
        let meta = file
            .metadata()
            .map_err(|e| format!("stat state dir lock {}: {e}", lock_path.display()))?;
        if !meta.file_type().is_file() {
            return Err(format!(
                "refusing non-regular state dir lock {}",
                lock_path.display()
            ));
        }
        let euid = crate::ipc::current_euid();
        if !crate::ipc::is_authorized_ipc_uid(meta.uid(), euid) {
            return Err(format!(
                "refusing state dir lock {} owned by untrusted uid {} (expected root or uid {})",
                lock_path.display(),
                meta.uid(),
                euid
            ));
        }
        drop(file.set_permissions(fs::Permissions::from_mode(0o600)));
        // SAFETY: `file` owns an open regular file descriptor; `LOCK_EX | LOCK_NB` never blocks.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::WouldBlock {
                return Err(format!(
                    "another keelscaled instance is already locking state directory {}",
                    state_dir.display()
                ));
            }
            return Err(format!(
                "lock state dir guard {}: {err}",
                lock_path.display()
            ));
        }
        Ok(StateDirLock(file))
    }
    #[cfg(not(unix))]
    {
        ensure_private_dir(state_dir)?;
        let mut opts = fs::OpenOptions::new();
        opts.read(true).write(true).create(true);
        let file = opts
            .open(&lock_path)
            .map_err(|e| format!("open state dir lock {}: {e}", lock_path.display()))?;
        Ok(StateDirLock(file))
    }
}

/// Load existing state or initialize and atomically persist a fresh `0600` state file.
pub fn load_or_init_state(state_dir: &Path) -> Result<KeelState, String> {
    ensure_private_dir(state_dir)?;
    let path = state_file_path(state_dir);
    match fs::symlink_metadata(&path) {
        Ok(_) => return load_state_file(&path),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("stat state file {}: {e}", path.display())),
    }
    let state = KeelState::default();
    save_state_atomic(&path, &state)?;
    Ok(state)
}

/// Open a regular file by `name` under the pinned, verified directory fd `dir_fd` using
/// `openat(2)` with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK`, so no path component is
/// re-resolved and a symlink swap cannot redirect the open.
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

pub fn load_state_file(path: &Path) -> Result<KeelState, String> {
    let abs_path = absolutize_checked_path(path, "state file")?;
    let path = abs_path.as_path();
    #[cfg(unix)]
    let file = {
        use std::ffi::CString;
        use std::os::fd::{AsRawFd as _, FromRawFd as _};
        use std::os::unix::ffi::OsStrExt as _;
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("/"));
        let file_name = path
            .file_name()
            .ok_or_else(|| format!("state path {} missing file name", path.display()))?;
        let c_name = CString::new(file_name.as_bytes())
            .map_err(|_| format!("invalid state file name {}", path.display()))?;
        let dir_fd = open_verified_private_dir_fd(parent, false, true)?;
        // SAFETY: `dir_fd` is a valid directory fd and `c_name` is a valid NUL-terminated component.
        let raw_fd = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                c_name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            )
        };
        if raw_fd < 0 {
            return Err(format!(
                "read state file {}: {}",
                path.display(),
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: `raw_fd` was just returned >= 0 by `openat(2)`.
        let file = unsafe { fs::File::from_raw_fd(raw_fd) };
        let fd_meta = file
            .metadata()
            .map_err(|e| format!("stat opened state file {}: {e}", path.display()))?;
        if !fd_meta.is_file() {
            return Err(format!(
                "state path {} is not a regular file",
                path.display()
            ));
        }
        let euid = crate::ipc::current_euid();
        if !crate::ipc::is_authorized_ipc_uid(fd_meta.uid(), euid) {
            return Err(format!(
                "refusing state file {} owned by untrusted uid {} (expected root or uid {euid})",
                path.display(),
                fd_meta.uid()
            ));
        }
        let mode = fd_meta.permissions().mode();
        if mode & 0o7022 != 0 {
            return Err(format!(
                "refusing unsafe state file {} (mode {:04o} must not permit group/world write or carry setuid/setgid/sticky bits)",
                path.display(),
                mode & 0o7777
            ));
        }
        if mode & 0o077 != 0 {
            tracing::warn!(
                path = %path.display(),
                mode = format_args!("{:04o}", mode & 0o7777),
                "state file has group/world read bits; tightening to 0600"
            );
        }
        if fd_meta.nlink() != 1 {
            return Err(format!(
                "refusing state file {} with {} hardlinks (expected 1)",
                path.display(),
                fd_meta.nlink()
            ));
        }
        // Tighten permissions via the opened fd (`fchmod`) to avoid path-based TOCTOU races.
        // Group/world read bits are tolerated at open above only because this tightening is
        // mandatory; a failure must reject the state file rather than continue with lax modes.
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| {
                format!(
                    "failed to tighten state file {} to 0600: {e}",
                    path.display()
                )
            })?;
        file
    };
    #[cfg(not(unix))]
    let file = {
        let meta = fs::symlink_metadata(path)
            .map_err(|e| format!("stat state file {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!("refusing symlinked state file {}", path.display()));
        }
        if !meta.is_file() {
            return Err(format!(
                "state path {} is not a regular file",
                path.display()
            ));
        }
        fs::OpenOptions::new()
            .read(true)
            .open(path)
            .map_err(|e| format!("read state file {}: {e}", path.display()))?
    };

    const MAX_STATE_FILE_BYTES: u64 = 4 * 1024 * 1024;
    let mut raw_bytes = zeroize::Zeroizing::new(Vec::new());
    std::io::Read::take(file, MAX_STATE_FILE_BYTES + 1)
        .read_to_end(&mut raw_bytes)
        .map_err(|e| format!("read state file {}: {e}", path.display()))?;
    if raw_bytes.len() as u64 > MAX_STATE_FILE_BYTES {
        return Err(format!(
            "state file {} exceeds {} byte limit",
            path.display(),
            MAX_STATE_FILE_BYTES
        ));
    }
    serde_json::from_slice::<KeelState>(&raw_bytes)
        .map_err(|e| format!("parse state file {}: {e}", path.display()))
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

pub fn save_state_atomic(path: &Path, state: &KeelState) -> Result<(), String> {
    save_state_atomic_with_replace(path, state, true)
}

pub(crate) fn save_state_atomic_with_replace(
    path: &Path,
    state: &KeelState,
    replace_existing: bool,
) -> Result<(), String> {
    let abs_path = absolutize_checked_path(path, "state file")?;
    let path = abs_path.as_path();
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!("refusing symlinked state file {}", path.display()));
            }
            if !meta.is_file() {
                return Err(format!(
                    "state path {} is not a regular file",
                    path.display()
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("stat state file {}: {e}", path.display())),
    }

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("/"));
    let file_name = path
        .file_name()
        .ok_or_else(|| format!("state path {} missing file name", path.display()))?;
    let mut json = zeroize::Zeroizing::new(
        serde_json::to_string_pretty(state).map_err(|e| format!("serialize state: {e}"))?,
    );
    json.push('\n');

    #[cfg(unix)]
    {
        let dir_fd = open_verified_private_dir_fd(parent, true, true)?;
        write_atomic_in_dir_fd(&dir_fd, file_name, json.as_bytes(), 0o600, replace_existing)
            .map_err(|e| format!("write state file {}: {e}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        ensure_private_dir(parent)?;
        let tmp_path = path.with_extension("tmp");
        fs::write(&tmp_path, json.as_bytes())
            .map_err(|e| format!("write temp state {}: {e}", tmp_path.display()))?;
        if let Err(e) = fs::rename(&tmp_path, path) {
            drop(fs::remove_file(&tmp_path));
            return Err(format!("rename state file to {}: {e}", path.display()));
        }
    }
    Ok(())
}

/// Strictly read-only importer for Go `tailscaled.state` into `keelscale` `state.json`.
#[cfg(test)]
pub fn migrate_from_tailscaled_state(
    src: &Path,
    dst: &Path,
    force: bool,
) -> Result<MigratedSummary, String> {
    migrate_from_tailscaled_state_with_hostname(src, dst, force, None)
}

/// Strictly read-only importer for Go `tailscaled.state` with an optional `--hostname` override.
pub fn migrate_from_tailscaled_state_with_hostname(
    src: &Path,
    dst: &Path,
    force: bool,
    hostname_override: Option<&str>,
) -> Result<MigratedSummary, String> {
    let abs_src = absolutize_checked_path(src, "Go tailscaled state path")?;
    let abs_dst = absolutize_checked_path(dst, "keelscale destination state path")?;
    let src = abs_src.as_path();
    let dst = abs_dst.as_path();
    let src_parent = match src.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("/"),
    };
    let dst_parent = match dst.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("/"),
    };
    #[cfg(unix)]
    {
        check_no_symlink_ancestors(src_parent)?;
        if is_forbidden_shared_state_dir(src_parent) {
            return Err(format!(
                "refusing shared system directory {} as Go state parent",
                src_parent.display()
            ));
        }
        check_no_symlink_ancestors(dst_parent)?;
    }
    match fs::symlink_metadata(dst) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!("refusing symlinked destination {}", dst.display()));
            }
            if !force {
                return Err(format!(
                    "destination {} already exists (pass --force to overwrite)",
                    dst.display()
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("stat destination {}: {e}", dst.display())),
    }

    let go_meta = fs::symlink_metadata(src)
        .map_err(|e| format!("stat Go tailscaled state {}: {e}", src.display()))?;
    if go_meta.file_type().is_symlink() {
        return Err(format!("refusing symlinked Go state {}", src.display()));
    }
    if !go_meta.is_file() {
        return Err(format!(
            "Go state path {} is not a regular file",
            src.display()
        ));
    }

    const MAX_GO_STATE_BYTES: u64 = 4 * 1024 * 1024;
    #[cfg(unix)]
    let go_file = {
        use std::ffi::CString;
        use std::os::fd::{AsRawFd as _, FromRawFd as _};
        use std::os::unix::ffi::OsStrExt as _;
        use std::os::unix::fs::MetadataExt as _;

        let file_name = src
            .file_name()
            .ok_or_else(|| format!("Go state path {} missing file name", src.display()))?;
        let c_name = CString::new(file_name.as_bytes())
            .map_err(|_| format!("invalid Go state file name {}", src.display()))?;
        let dir_fd = open_verified_private_dir_fd(src_parent, false, true)?;
        // SAFETY: `dir_fd` is a validated directory fd and `c_name` is NUL-terminated.
        let raw_fd = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                c_name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            )
        };
        if raw_fd < 0 {
            let err = std::io::Error::last_os_error();
            if matches!(err.raw_os_error(), Some(libc::ELOOP) | Some(libc::ENOTDIR)) {
                return Err(format!(
                    "refusing symlinked or non-regular Go state {}: {err}",
                    src.display()
                ));
            }
            return Err(format!("read Go tailscaled state {}: {err}", src.display()));
        }
        // SAFETY: `raw_fd` was just returned >= 0 by `openat(2)`.
        let go_file = unsafe { fs::File::from_raw_fd(raw_fd) };
        let fd_meta = go_file
            .metadata()
            .map_err(|e| format!("stat opened Go state {}: {e}", src.display()))?;
        if !fd_meta.is_file() {
            return Err(format!(
                "opened Go state path {} is not a regular file",
                src.display()
            ));
        }
        let euid = crate::ipc::current_euid();
        if !crate::ipc::is_authorized_ipc_uid(fd_meta.uid(), euid) {
            return Err(format!(
                "refusing Go state {} owned by untrusted uid {} (expected root or uid {euid})",
                src.display(),
                fd_meta.uid()
            ));
        }
        let mode = fd_meta.permissions().mode();
        if (mode & 0o022) != 0 {
            return Err(format!(
                "refusing group- or world-writable Go state {} (mode {:04o})",
                src.display(),
                mode & 0o7777
            ));
        }
        if fd_meta.nlink() != 1 {
            return Err(format!(
                "refusing Go state {} with {} hardlinks (expected 1)",
                src.display(),
                fd_meta.nlink()
            ));
        }
        go_file
    };
    #[cfg(not(unix))]
    let go_file = fs::OpenOptions::new()
        .read(true)
        .open(src)
        .map_err(|e| format!("read Go tailscaled state {}: {e}", src.display()))?;
    let mut raw = zeroize::Zeroizing::new(String::new());
    go_file
        .take(MAX_GO_STATE_BYTES + 1)
        .read_to_string(&mut raw)
        .map_err(|e| format!("read Go tailscaled state {}: {e}", src.display()))?;
    if raw.len() as u64 > MAX_GO_STATE_BYTES {
        return Err(format!(
            "Go tailscaled state {} exceeds {MAX_GO_STATE_BYTES} byte limit",
            src.display()
        ));
    }

    let store: BTreeMap<String, String> = serde_json::from_str(&raw)
        .map_err(|e| format!("parse Go state JSON map in {}: {e}", src.display()))?;

    let machine_b64 = store
        .get("_machinekey")
        .ok_or_else(|| "Go state missing required '_machinekey' entry".to_string())?;
    let machine_bytes = decode_go_b64(machine_b64, "_machinekey")?;
    let machine_str = std::str::from_utf8(&machine_bytes)
        .map_err(|e| format!("'_machinekey' is not UTF-8: {e}"))?
        .trim()
        .trim_matches('"');
    let machine_key = MachinePrivateKey::from_str(machine_str)
        .map_err(|e| format!("parse '_machinekey': {e}"))?;

    let (profile_key, prefs) = select_go_profile(&store)?;

    let persist = prefs
        .config
        .ok_or_else(|| format!("Go profile '{profile_key}' has no Config/Persist block"))?;

    let node_key_str = persist
        .private_node_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !is_zero_key_str(s))
        .ok_or_else(|| format!("Go profile '{profile_key}' missing PrivateNodeKey"))?;
    let node_key = NodePrivateKey::from_str(node_key_str)
        .map_err(|e| format!("parse PrivateNodeKey in '{profile_key}': {e}"))?;

    // Migration preserves Go's existing `PrivateNodeKey` rather than rotating it, so never emit a
    // stale `OldPrivateNodeKey` from an earlier Go rotation.
    let old_node_key = None;

    let mut advertise_routes = Vec::new();
    let mut advertise_exit_node = false;
    for raw_route in prefs.advertise_routes.unwrap_or_default() {
        let net: ipnet::IpNet = raw_route
            .parse()
            .map_err(|e| format!("parse AdvertiseRoutes entry '{raw_route}': {e}"))?;
        if net.prefix_len() == 0 {
            advertise_exit_node = true;
        } else {
            advertise_routes.push(net);
        }
    }

    let control_url = prefs
        .control_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_CONTROL_URL)
        .to_string();

    let hostname = hostname_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            prefs
                .hostname
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .map(str::to_string);

    let advertise_tags = prefs.advertise_tags.unwrap_or_default();
    let snat_subnet_routes = !prefs.no_snat;
    fn non_empty(opt: Option<&str>) -> Option<&str> {
        opt.map(str::trim).filter(|s| !s.is_empty())
    }
    let exit_node = if advertise_exit_node {
        None
    } else {
        non_empty(prefs.exit_node_ip.as_deref())
            .or_else(|| non_empty(prefs.exit_node_id.as_deref()))
            .map(str::to_string)
    };
    let exit_node_allow_lan_access = prefs.exit_node_allow_lan_access;

    let keys = PersistState {
        machine_key,
        node_key,
        old_node_key,
        old_node_private_key: None,
    };

    let summary = MigratedSummary {
        profile_key,
        machine_public_key: keys.machine_key.public_key().to_string(),
        node_public_key: keys.node_key.public_key().to_string(),
        has_old_node_key: keys.old_node_key.is_some(),
        control_url: control_url.clone(),
        hostname: hostname.clone(),
        advertise_tags: advertise_tags.clone(),
        advertise_routes: advertise_routes.clone(),
        advertise_exit_node,
        exit_node: exit_node.clone(),
        exit_node_allow_lan_access,
        accept_routes: prefs.route_all,
        accept_dns: prefs.corp_dns,
        snat_subnet_routes,
        shields_up: prefs.shields_up,
    };

    let state = KeelState {
        version: STATE_VERSION,
        keys,
        prefs: PersistedPrefs {
            control_url,
            hostname,
            advertise_tags,
            advertise_routes,
            advertise_exit_node,
            exit_node,
            exit_node_allow_lan_access,
            accept_routes: prefs.route_all,
            accept_dns: prefs.corp_dns,
            snat_subnet_routes,
            shields_up: prefs.shields_up,
            want_running: prefs.want_running.unwrap_or(true),
            preferred_derp: None,
            tun_name: DEFAULT_TUN_NAME.to_string(),
            wg_port: DEFAULT_WG_PORT,
            has_logged_in: true,
            ..PersistedPrefs::default()
        },
    };

    save_state_atomic_with_replace(dst, &state, force)?;
    Ok(summary)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct GoPrefs {
    #[serde(default, alias = "ControlURL")]
    control_url: Option<String>,
    #[serde(default)]
    route_all: bool,
    #[serde(default, alias = "CorpDNS")]
    corp_dns: bool,
    #[serde(default, alias = "NoSNAT")]
    no_snat: bool,
    #[serde(default, alias = "ShieldsUp")]
    shields_up: bool,
    #[serde(default, alias = "WantRunning")]
    want_running: Option<bool>,
    #[serde(default)]
    hostname: Option<String>,
    #[serde(default)]
    advertise_tags: Option<Vec<String>>,
    #[serde(default)]
    advertise_routes: Option<Vec<String>>,
    #[serde(default, alias = "ExitNodeIP")]
    exit_node_ip: Option<String>,
    #[serde(default, alias = "ExitNodeID")]
    exit_node_id: Option<String>,
    #[serde(default, alias = "ExitNodeAllowLANAccess")]
    exit_node_allow_lan_access: bool,
    #[serde(default)]
    config: Option<GoPersist>,
}

#[derive(Debug, Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
#[serde(rename_all = "PascalCase")]
struct GoPersist {
    #[serde(default)]
    private_node_key: Option<String>,
    #[serde(default)]
    old_private_node_key: Option<String>,
}

fn select_go_profile(store: &BTreeMap<String, String>) -> Result<(String, GoPrefs), String> {
    let mut candidates = Vec::new();
    if let Some(current_b64) = store.get("_current-profile") {
        let bytes = decode_go_b64(current_b64, "_current-profile")?;
        if let Ok(raw_id) = std::str::from_utf8(&bytes) {
            let id = serde_json::from_str::<String>(raw_id)
                .unwrap_or_else(|_| raw_id.trim().trim_matches('"').to_string());
            if !id.is_empty() {
                candidates.push(id.clone());
                if !id.starts_with("profile-") {
                    candidates.push(format!("profile-{id}"));
                }
            }
        }
    }
    candidates.push("_daemon".to_string());
    for key in store.keys() {
        if key.starts_with("profile-") && !candidates.contains(key) {
            candidates.push(key.clone());
        }
    }

    for key in candidates {
        let Some(b64) = store.get(&key) else {
            continue;
        };
        let bytes = decode_go_b64(b64, &key)?;
        if let Ok(prefs) = serde_json::from_slice::<GoPrefs>(&bytes) {
            let has_node_key = prefs
                .config
                .as_ref()
                .and_then(|c| c.private_node_key.as_deref())
                .is_some_and(|s| !s.trim().is_empty() && !is_zero_key_str(s.trim()));
            if has_node_key {
                return Ok((key, prefs));
            }
        }
    }

    Err("no active Go profile with a valid Config.PrivateNodeKey found".to_string())
}

fn decode_go_b64(b64: &str, label: &str) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
    let trimmed = b64.trim();
    base64::engine::general_purpose::STANDARD
        .decode(trimmed)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(trimmed))
        .map(zeroize::Zeroizing::new)
        .map_err(|e| format!("base64 decode '{label}': {e}"))
}

fn is_zero_key_str(s: &str) -> bool {
    let Some(hex_part) = s.split_once(':').map(|(_, h)| h) else {
        return false;
    };
    !hex_part.is_empty() && hex_part.bytes().all(|b| b == b'0')
}

/// Best-effort conversion back into `MachinePublicKey` / `NodePublicKey` check helper.
#[allow(dead_code)]
fn _assert_pubkeys_parse(
    summary: &MigratedSummary,
) -> Result<(MachinePublicKey, NodePublicKey), String> {
    let mk = MachinePublicKey::from_str(&summary.machine_public_key).map_err(|e| e.to_string())?;
    let nk = NodePublicKey::from_str(&summary.node_public_key).map_err(|e| e.to_string())?;
    Ok((mk, nk))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::MetadataExt as _;

    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "keel_state_test_{name}_{}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn atomic_save_enforces_0600_and_roundtrips() {
        let dir = temp_dir("perm_0600");
        let state_dir = dir.join("lib");
        let created = load_or_init_state(&state_dir).unwrap();
        let dir_mode = fs::metadata(&state_dir).unwrap().mode() & 0o777;
        let file_mode = fs::metadata(state_file_path(&state_dir)).unwrap().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(file_mode, 0o600);

        let reloaded = load_or_init_state(&state_dir).unwrap();
        assert_eq!(
            created.keys.machine_key.public_key(),
            reloaded.keys.machine_key.public_key()
        );
        assert_eq!(
            created.keys.node_key.public_key(),
            reloaded.keys.node_key.public_key()
        );

        drop(fs::remove_dir_all(&dir));
    }

    #[test]
    fn migrate_from_go_tailscaled_state_preserves_keys_and_prefs_without_modifying_source() {
        let dir = temp_dir("go_migrate");
        let go_path = dir.join("tailscaled.state");
        let keel_dst = dir.join("keelscale").join("state.json");

        let mk = MachinePrivateKey::random();
        let nk = NodePrivateKey::random();
        let old_nk = NodePrivateKey::random();

        let profile_json = serde_json::json!({
            "ControlURL": "https://hs.example.com",
            "RouteAll": true,
            "CorpDNS": false,
            "NoSNAT": true,
            "ShieldsUp": true,
            "Hostname": "router-home",
            "AdvertiseTags": ["tag:home"],
            "AdvertiseRoutes": ["192.168.10.0/24", "0.0.0.0/0"],
            "ExitNodeIP": "",
            "ExitNodeID": "node-99",
            "ExitNodeAllowLANAccess": true,
            "Config": {
                "PrivateNodeKey": nk.to_string(),
                "OldPrivateNodeKey": old_nk.to_string(),
            }
        });

        let b64 = base64::engine::general_purpose::STANDARD;
        let mut go_map = BTreeMap::new();
        go_map.insert(
            "_machinekey".to_string(),
            b64.encode(mk.to_string().as_bytes()),
        );
        go_map.insert("_current-profile".to_string(), b64.encode(b"abcd"));
        go_map.insert(
            "profile-abcd".to_string(),
            b64.encode(serde_json::to_vec(&profile_json).unwrap()),
        );
        let original_go = serde_json::to_string_pretty(&go_map).unwrap();
        fs::write(&go_path, &original_go).unwrap();

        let summary = migrate_from_tailscaled_state(&go_path, &keel_dst, false).unwrap();
        assert_eq!(summary.profile_key, "profile-abcd");
        assert_eq!(summary.machine_public_key, mk.public_key().to_string());
        assert_eq!(summary.node_public_key, nk.public_key().to_string());
        assert!(!summary.has_old_node_key);
        assert_eq!(summary.control_url, "https://hs.example.com");
        assert_eq!(summary.hostname.as_deref(), Some("router-home"));
        assert_eq!(summary.advertise_tags, vec!["tag:home"]);
        assert_eq!(
            summary.advertise_routes,
            vec!["192.168.10.0/24".parse().unwrap()]
        );
        assert!(summary.advertise_exit_node);
        assert!(summary.accept_routes);
        assert!(!summary.accept_dns);
        assert!(!summary.snat_subnet_routes);
        assert!(summary.shields_up);
        assert!(
            summary.exit_node.is_none(),
            "exit node is omitted when node advertises exit"
        );
        assert!(summary.exit_node_allow_lan_access);

        // Also test empty ExitNodeIP ("") falling back to ExitNodeID when not advertising exit.
        let non_exit_json = serde_json::json!({
            "ControlURL": "https://hs.example.com",
            "ExitNodeIP": "",
            "ExitNodeID": "n123",
            "ExitNodeAllowLANAccess": true,
            "Config": { "PrivateNodeKey": nk.to_string() }
        });
        let non_exit_prefs: GoPrefs = serde_json::from_value(non_exit_json).unwrap();
        fn non_empty(opt: Option<&str>) -> Option<&str> {
            opt.map(str::trim).filter(|s| !s.is_empty())
        }
        assert_eq!(
            non_empty(non_exit_prefs.exit_node_ip.as_deref())
                .or_else(|| non_empty(non_exit_prefs.exit_node_id.as_deref())),
            Some("n123")
        );

        // Source Go state remains completely untouched.
        assert_eq!(fs::read_to_string(&go_path).unwrap(), original_go);

        // Destination permissions are strictly 0600 and overwrite is refused without --force.
        let dst_mode = fs::metadata(&keel_dst).unwrap().mode() & 0o777;
        assert_eq!(dst_mode, 0o600);
        assert!(migrate_from_tailscaled_state(&go_path, &keel_dst, false).is_err());

        let loaded = load_state_file(&keel_dst).unwrap();
        assert_eq!(loaded.keys.machine_key.public_key(), mk.public_key());
        assert_eq!(loaded.keys.node_key.public_key(), nk.public_key());
        assert!(loaded.keys.old_node_key.is_none());
        assert!(loaded.prefs.shields_up);
        assert!(loaded.prefs.has_logged_in);
        assert!(loaded.prefs.want_running);

        let override_dst = dir.join("keelscale").join("state_override.json");
        let summary2 = migrate_from_tailscaled_state_with_hostname(
            &go_path,
            &override_dst,
            false,
            Some("custom-host"),
        )
        .unwrap();
        assert_eq!(summary2.hostname.as_deref(), Some("custom-host"));
        assert_eq!(
            load_state_file(&override_dst)
                .unwrap()
                .prefs
                .hostname
                .as_deref(),
            Some("custom-host")
        );

        let mut empty_ctrl_json = profile_json;
        empty_ctrl_json["ControlURL"] = serde_json::json!("");
        let mut empty_ctrl_map = go_map;
        empty_ctrl_map.insert(
            "profile-abcd".to_string(),
            b64.encode(serde_json::to_vec(&empty_ctrl_json).unwrap()),
        );
        let empty_ctrl_go_path = dir.join("tailscaled_empty_ctrl.state");
        let empty_ctrl_dst = dir.join("keelscale").join("state_empty_ctrl.json");
        fs::write(
            &empty_ctrl_go_path,
            serde_json::to_string_pretty(&empty_ctrl_map).unwrap(),
        )
        .unwrap();
        let empty_ctrl_summary =
            migrate_from_tailscaled_state(&empty_ctrl_go_path, &empty_ctrl_dst, false).unwrap();
        assert_eq!(
            empty_ctrl_summary.control_url,
            "https://controlplane.tailscale.com"
        );
        assert_eq!(empty_ctrl_summary.control_url, DEFAULT_CONTROL_URL);

        drop(fs::remove_dir_all(&dir));
    }

    #[test]
    fn state_save_and_load_refuse_symlinks() {
        let dir = temp_dir("symlink_reject");
        let real_file = dir.join("decoy.json");
        fs::write(&real_file, b"{}").unwrap();
        let sym_state = dir.join("state.json");
        std::os::unix::fs::symlink(&real_file, &sym_state).unwrap();

        assert!(load_state_file(&sym_state).is_err());
        assert!(save_state_atomic(&sym_state, &KeelState::default()).is_err());

        drop(fs::remove_dir_all(&dir));
    }

    #[test]
    fn migrate_preserves_want_running_false_and_rejects_symlink_src() {
        let dir = temp_dir("migrate_want_running");
        let b64 = base64::engine::general_purpose::STANDARD;
        let mk = MachinePrivateKey::random();
        let nk = NodePrivateKey::random();

        let profile_json = serde_json::json!({
            "ControlURL": "https://hs.example.com",
            "WantRunning": false,
            "Config": { "PrivateNodeKey": nk.to_string() }
        });
        let mut go_map = BTreeMap::new();
        go_map.insert("_machinekey".to_string(), b64.encode(mk.to_string()));
        go_map.insert("_current-profile".to_string(), b64.encode("p1"));
        go_map.insert(
            "p1".to_string(),
            b64.encode(serde_json::to_vec(&profile_json).unwrap()),
        );

        let go_path = dir.join("tailscaled.state");
        fs::write(&go_path, serde_json::to_vec(&go_map).unwrap()).unwrap();
        let dst = dir.join("keelscale").join("state.json");
        migrate_from_tailscaled_state(&go_path, &dst, false).unwrap();
        let loaded = load_state_file(&dst).unwrap();
        assert!(!loaded.prefs.want_running);

        let sym_go = dir.join("sym.state");
        std::os::unix::fs::symlink(&go_path, &sym_go).unwrap();
        let sym_dst = dir.join("keelscale").join("state_sym.json");
        let err = migrate_from_tailscaled_state(&sym_go, &sym_dst, false).unwrap_err();
        assert!(err.contains("symlink"), "got: {err}");

        drop(fs::remove_dir_all(&dir));
    }

    #[test]
    fn ensure_private_dir_rejects_shared_system_dirs_and_preserves_unowned_dir_mode() {
        for forbidden in ["/", "/etc", "/etc/", "/var/lib", "/var/lib/.", "/tmp"] {
            let err = ensure_private_dir(Path::new(forbidden)).unwrap_err();
            assert!(
                err.contains("shared system directory") || err.contains("'.' or '..' segment"),
                "{forbidden}: {err}"
            );
        }

        let dir = temp_dir("private_dir_policy");

        let custom_existing = dir.join("custom_parent");
        fs::create_dir_all(&custom_existing).unwrap();
        fs::set_permissions(&custom_existing, fs::Permissions::from_mode(0o755)).unwrap();
        ensure_private_dir(&custom_existing).unwrap();
        assert_eq!(
            fs::metadata(&custom_existing).unwrap().mode() & 0o777,
            0o755,
            "existing custom-named directory mode must not be clobbered"
        );

        let newly_created = dir.join("new_sub");
        ensure_private_dir(&newly_created).unwrap();
        assert_eq!(
            fs::metadata(&newly_created).unwrap().mode() & 0o777,
            0o700,
            "newly created directory must get mode 0700"
        );

        let keel_existing = dir.join("keelscale");
        fs::create_dir_all(&keel_existing).unwrap();
        fs::set_permissions(&keel_existing, fs::Permissions::from_mode(0o755)).unwrap();
        ensure_private_dir(&keel_existing).unwrap();
        assert_eq!(
            fs::metadata(&keel_existing).unwrap().mode() & 0o777,
            0o700,
            "existing directory named keelscale must be tightened to 0700"
        );

        drop(fs::remove_dir_all(&dir));
    }

    #[test]
    fn l06_strip_trailing_slashes_normalizes_paths_preserving_root() {
        assert_eq!(strip_trailing_slashes(Path::new("/")), Path::new("/"));
        assert_eq!(strip_trailing_slashes(Path::new("///")), Path::new("/"));
        assert_eq!(
            strip_trailing_slashes(Path::new("/var/lib/keelscale///")),
            Path::new("/var/lib/keelscale")
        );
    }

    #[test]
    fn m07_validate_no_dot_components_rejects_dot_and_dotdot() {
        assert!(validate_no_dot_components(Path::new("/var/lib/keelscale"), "state").is_ok());
        assert!(validate_no_dot_components(Path::new("/var/lib/keelscale/."), "state").is_err());
        assert!(validate_no_dot_components(Path::new("/var/lib/../etc"), "state").is_err());
        assert!(validate_no_dot_components(Path::new(""), "state").is_err());
    }

    #[test]
    fn m17_check_no_symlink_ancestors_rejects_symlink_component() {
        let dir = temp_dir("state_m17_sym");
        let real = dir.join("real");
        fs::create_dir_all(&real).unwrap();
        let sym = dir.join("sym");
        std::os::unix::fs::symlink(&real, &sym).unwrap();
        let nested = sym.join("keelscale");
        assert!(check_no_symlink_ancestors(&nested).is_err());
        assert!(check_no_symlink_ancestors(&real.join("keelscale")).is_ok());
        let rel_sym = dir.join("rel_sym");
        std::os::unix::fs::symlink("real", &rel_sym).unwrap();
        assert!(check_no_symlink_ancestors(&rel_sym.join("keelscale")).is_err());
        assert!(check_no_symlink_ancestors(Path::new("relative/../keelscale")).is_err());
        if let Ok(t) = fs::read_link("/var/run")
            && (t == Path::new("/run") || t == Path::new("../run"))
        {
            assert!(check_no_symlink_ancestors(Path::new("/var/run/keelscale")).is_ok());
        }
        // `[H-12]`: World-writable non-sticky ancestor must be rejected.
        let writable_anc = dir.join("world_writable");
        fs::create_dir_all(&writable_anc).unwrap();
        fs::set_permissions(&writable_anc, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(check_no_symlink_ancestors(&writable_anc.join("keelscale")).is_err());
        assert!(create_dirs_private_stepwise(&writable_anc.join("keelscale")).is_err());
        drop(fs::remove_dir_all(&dir));
    }

    #[test]
    fn post_b9dc61e_open_verified_dir_fd_policies_and_symlink_ancestors() {
        let dir = temp_dir("state_post_b9dc61e_fd");
        let custom_0755 = dir.join("custom_state");
        fs::create_dir_all(&custom_0755).unwrap();
        fs::set_permissions(&custom_0755, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(open_verified_private_dir_fd(&custom_0755, false, false).is_ok());

        let upg_0775 = dir.join("upg_sock");
        fs::create_dir_all(&upg_0775).unwrap();
        fs::set_permissions(&upg_0775, fs::Permissions::from_mode(0o775)).unwrap();
        let upg_meta = fs::metadata(&upg_0775).unwrap();
        // SAFETY: `geteuid`/`getegid` take no pointers and are always safe to call.
        let (euid, egid) = unsafe { (libc::geteuid(), libc::getegid()) };
        let is_single_user_upg = upg_meta.uid() == euid
            && upg_meta.gid() == egid
            && euid == egid
            && is_single_user_group(euid, egid);
        assert_eq!(
            open_verified_private_dir_fd(&upg_0775, false, true).is_ok(),
            is_single_user_upg,
            "0o775 directory is allowed only for a true single-user UPG (uid == euid == gid == egid)"
        );
        assert!(open_verified_private_dir_fd(&upg_0775, false, false).is_err());

        let world_0777 = dir.join("world_bad");
        fs::create_dir_all(&world_0777).unwrap();
        fs::set_permissions(&world_0777, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(open_verified_private_dir_fd(&world_0777, false, true).is_err());

        let sym = dir.join("sym_anc");
        std::os::unix::fs::symlink(&custom_0755, &sym).unwrap();
        assert!(open_verified_private_dir_fd(&sym, false, true).is_err());
        assert!(open_verified_private_dir_fd(Path::new("relative/dir"), false, false).is_err());
        assert!(
            try_lock_existing_state_dir(Path::new("nonexistent-rel-keel-state-dir"))
                .unwrap()
                .is_none()
        );
        assert!(save_state_atomic(Path::new(""), &KeelState::default()).is_err());
        assert!(save_state_atomic(Path::new("."), &KeelState::default()).is_err());
        assert!(
            absolutize_checked_path(Path::new("rel.json"), "state")
                .unwrap()
                .is_absolute()
        );
        drop(fs::remove_dir_all(&dir));
    }

    #[test]
    fn post_644bda6_pinned_dir_fd_write_atomic_enforces_replace_and_rejects_symlink() {
        let dir = temp_dir("post_644bda6_dirfd");
        let dir_fd = open_verified_private_dir_fd(&dir, false, false).unwrap();
        let name = std::ffi::OsStr::new("state.json");

        write_atomic_in_dir_fd(&dir_fd, name, b"one\n", 0o600, false).unwrap();
        let target = dir.join("state.json");
        assert_eq!(fs::read(&target).unwrap(), b"one\n");
        assert_eq!(fs::metadata(&target).unwrap().mode() & 0o777, 0o600);

        let err = write_atomic_in_dir_fd(&dir_fd, name, b"two\n", 0o600, false).unwrap_err();
        assert!(err.contains("already exists"), "got: {err}");
        assert_eq!(fs::read(&target).unwrap(), b"one\n");

        write_atomic_in_dir_fd(&dir_fd, name, b"two\n", 0o600, true).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"two\n");

        let real = dir.join("real.json");
        fs::write(&real, b"real\n").unwrap();
        std::os::unix::fs::symlink(&real, dir.join("link.json")).unwrap();
        let err = write_atomic_in_dir_fd(
            &dir_fd,
            std::ffi::OsStr::new("link.json"),
            b"attacker\n",
            0o600,
            true,
        )
        .unwrap_err();
        assert!(err.contains("symlinked output file"), "got: {err}");
        assert_eq!(fs::read(&real).unwrap(), b"real\n");

        drop(dir_fd);
        drop(fs::remove_dir_all(&dir));
    }

    #[test]
    fn post_644bda6_migrate_rejects_hardlinked_or_writable_source_and_no_force_overwrite() {
        let dir = temp_dir("post_644bda6_migrate");
        let b64 = base64::engine::general_purpose::STANDARD;
        let mk = MachinePrivateKey::random();
        let nk = NodePrivateKey::random();
        let profile_json = serde_json::json!({
            "ControlURL": "https://hs.example.com",
            "Config": { "PrivateNodeKey": nk.to_string() }
        });
        let mut go_map = BTreeMap::new();
        go_map.insert("_machinekey".to_string(), b64.encode(mk.to_string()));
        go_map.insert("_current-profile".to_string(), b64.encode(b"p1"));
        go_map.insert(
            "p1".to_string(),
            b64.encode(serde_json::to_vec(&profile_json).unwrap()),
        );
        let go_path = dir.join("tailscaled.state");
        fs::write(&go_path, serde_json::to_vec(&go_map).unwrap()).unwrap();
        fs::set_permissions(&go_path, fs::Permissions::from_mode(0o600)).unwrap();

        let hard = dir.join("hardlinked.state");
        fs::hard_link(&go_path, &hard).unwrap();
        let dst = dir.join("keelscale").join("state.json");
        let err = migrate_from_tailscaled_state(&hard, &dst, false).unwrap_err();
        assert!(err.contains("hardlinks"), "got: {err}");
        drop(fs::remove_file(&hard));

        fs::set_permissions(&go_path, fs::Permissions::from_mode(0o666)).unwrap();
        let err = migrate_from_tailscaled_state(&go_path, &dst, false).unwrap_err();
        assert!(err.contains("group- or world-writable"), "got: {err}");
        fs::set_permissions(&go_path, fs::Permissions::from_mode(0o600)).unwrap();

        migrate_from_tailscaled_state(&go_path, &dst, false).unwrap();
        let before = fs::read(&dst).unwrap();
        let err = save_state_atomic_with_replace(&dst, &KeelState::default(), false).unwrap_err();
        assert!(err.contains("already exists"), "got: {err}");
        assert_eq!(fs::read(&dst).unwrap(), before);
        let err = migrate_from_tailscaled_state(&go_path, &dst, false).unwrap_err();
        assert!(err.contains("already exists"), "got: {err}");
        assert_eq!(fs::read(&dst).unwrap(), before);

        #[cfg(unix)]
        {
            let forbidden_dst = dir.join("keelscale_forbidden").join("state.json");
            let err = migrate_from_tailscaled_state(
                Path::new("/private/var/lib/tailscaled.state"),
                &forbidden_dst,
                false,
            )
            .unwrap_err();
            assert!(err.contains("shared system directory"), "got: {err}");
        }

        drop(fs::remove_dir_all(&dir));
    }

    #[test]
    fn post_644bda6_load_state_file_rejects_group_writable_and_hardlinked() {
        let dir = temp_dir("post_644bda6_load_state");
        let state_dir = dir.join("lib");
        load_or_init_state(&state_dir).unwrap();
        let f = state_file_path(&state_dir);

        fs::set_permissions(&f, fs::Permissions::from_mode(0o660)).unwrap();
        let err = load_state_file(&f).unwrap_err();
        assert!(err.contains("group/world"), "got: {err}");
        fs::set_permissions(&f, fs::Permissions::from_mode(0o664)).unwrap();
        let err = load_state_file(&f).unwrap_err();
        assert!(
            err.contains("group/world write") || err.contains("setuid"),
            "got: {err}"
        );
        fs::set_permissions(&f, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_state_file(&f).is_ok());
        assert_eq!(
            fs::metadata(&f).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::set_permissions(&f, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(load_state_file(&f).is_ok());

        let hard = dir.join("hard.json");
        fs::hard_link(&f, &hard).unwrap();
        let err = load_state_file(&f).unwrap_err();
        assert!(err.contains("hardlinks"), "got: {err}");
        let err = load_state_file(&hard).unwrap_err();
        assert!(err.contains("hardlinks"), "got: {err}");
        drop(fs::remove_file(&hard));

        drop(fs::remove_dir_all(&dir));
    }

    #[test]
    fn post_644bda6_open_verified_dir_rejects_forbidden_shared_dirs_even_without_create() {
        // `create_if_missing == false` must still fail-closed on forbidden shared dirs so an
        // attacker-supplied existing `/etc`-class directory can never be opened for keys/state.
        assert!(open_verified_private_dir_fd(Path::new("/etc"), false, false).is_err());
        assert!(
            open_verified_private_dir_fd(Path::new("/var/lib/keelscale"), false, false).is_err()
        );
        assert!(
            open_verified_private_dir_fd(Path::new("/tmp/keelscale-test"), false, false).is_err()
        );
        assert!(open_verified_private_dir_fd(Path::new("/etc"), true, true).is_err());
    }
}
