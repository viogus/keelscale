//! Hardened atomic `0600` (`O_NOFOLLOW`) persistence for `keel-control` dynamic `bootstrap_keys`
//! enrollments and TOFU `MachinePublicKey` bindings on unpinned static manifest nodes.
//!
//! `tailnet.hujson` remains the single declarative source of truth for static nodes, `bootstrap_keys`
//! authorization (removing a `bootstrap_keys` digest revokes its dynamic nodes on startup and
//! `SIGHUP`), DERP map, DNS, and ACL/Grant policy. Ephemeral nodes (`ephemeral: true`) are never
//! written to disk.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Read as _,
    net::{Ipv4Addr, Ipv6Addr},
    path::{Path, PathBuf},
};

use chrono::{DateTime, Utc};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use ts_keys::{DiscoPublicKey, MachinePublicKey, NodePublicKey};

use crate::sys::{
    ensure_safe_key_parent_fd_upg, ensure_safe_key_parent_upg, write_private_file_atomic,
};

pub const PERSISTED_STATE_VERSION: u32 = 1;
pub const DEFAULT_CONTROL_STATE_FILENAME: &str = "control-state.json";
pub const MAX_STATE_FILE_BYTES: u64 = 32 * 1024 * 1024;

/// Derive the default sibling state file path alongside `--noise-key-path`, scoping the filename
/// to the noise key's stem (`control-noise.key` -> `control-state.json`, `alpha.key` ->
/// `alpha.state.json`) so multiple `keel-control` instances sharing a directory never overwrite
/// each other's dynamic nodes or TOFU bindings.
pub fn default_state_path_for_noise_key(noise_key_path: &Path) -> PathBuf {
    let parent = noise_key_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty());
    let derived_name = match noise_key_path.file_name().and_then(|n| n.to_str()) {
        Some(name) => {
            if let Some(prefix) = name.strip_suffix("-noise.key")
                && !prefix.is_empty()
            {
                format!("{prefix}-state.json")
            } else if let Some(prefix) = name.strip_suffix(".key")
                && !prefix.is_empty()
            {
                format!("{prefix}.state.json")
            } else {
                format!("{name}.state.json")
            }
        }
        None => DEFAULT_CONTROL_STATE_FILENAME.to_string(),
    };
    let candidate = match parent {
        Some(parent) => parent.join(&derived_name),
        None => PathBuf::from(derived_name),
    };
    if candidate == noise_key_path {
        let mut alt = noise_key_path.as_os_str().to_os_string();
        alt.push(".state.json");
        PathBuf::from(alt)
    } else {
        candidate
    }
}

/// Format a 32-byte SHA-256 digest as canonical `sha256:<64 lowercase hex>`.
pub fn format_sha256_hex(digest: &[u8; 32]) -> String {
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256:");
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Minimal durable control-plane registration snapshot reconciled against `tailnet.hujson`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedControlState {
    pub version: u32,
    /// TOFU `MachinePublicKey` bindings for static manifest nodes declared without `machine_key`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub static_machine_bindings: BTreeMap<NodePublicKey, MachinePublicKey>,
    /// Non-ephemeral dynamic nodes onboarded via `bootstrap_keys`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dynamic_nodes: Vec<PersistedDynamicNode>,
    /// Digests of single-use bootstrap keys that have already consumed their enrollment.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub consumed_bootstrap_digests: BTreeSet<String>,
}

impl Default for PersistedControlState {
    fn default() -> Self {
        Self {
            version: PERSISTED_STATE_VERSION,
            static_machine_bindings: BTreeMap::new(),
            dynamic_nodes: Vec::new(),
            consumed_bootstrap_digests: BTreeSet::new(),
        }
    }
}

/// Durable record for one non-ephemeral `bootstrap_keys`-enrolled node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedDynamicNode {
    pub id: i64,
    pub name: String,
    pub node_key: NodePublicKey,
    pub machine_key: MachinePublicKey,
    pub bootstrap_key_sha256: String,
    pub ipv4: Ipv4Addr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6: Option<Ipv6Addr>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advertised_routes: Vec<IpNet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub home_derp: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disco_key: Option<DiscoPublicKey>,
    #[serde(default)]
    pub cap: u16,
    pub created: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<DateTime<Utc>>,
    #[serde(default)]
    pub expired: bool,
}

/// Parse and validate a `control-state.json` byte slice in memory (used by both disk loading and
/// libFuzzer targets).
pub fn parse_persisted_state_bytes(raw: &[u8]) -> Result<PersistedControlState, String> {
    if raw.len() as u64 > MAX_STATE_FILE_BYTES {
        return Err(format!(
            "control state payload exceeds {} bytes",
            MAX_STATE_FILE_BYTES
        ));
    }
    let parsed: PersistedControlState =
        serde_json::from_slice(raw).map_err(|e| format!("parse control state JSON: {e}"))?;
    if parsed.version != PERSISTED_STATE_VERSION {
        return Err(format!(
            "unsupported control state version {} (expected {})",
            parsed.version, PERSISTED_STATE_VERSION
        ));
    }
    for pd in &parsed.dynamic_nodes {
        if !(1..=super::manifest::MAX_SAFE_ENTITY_ID).contains(&pd.id) {
            return Err(format!(
                "invalid persisted dynamic node id {} (expected 1..={})",
                pd.id,
                super::manifest::MAX_SAFE_ENTITY_ID
            ));
        }
    }
    Ok(parsed)
}
pub fn load_persisted_state(path: &Path) -> Result<Option<PersistedControlState>, String> {
    #[cfg(unix)]
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let abs_path = crate::sys::absolutize_checked_path(path, "control state path")?;
    let path = abs_path.as_path();

    match fs::symlink_metadata(path) {
        Ok(meta) => {
            #[cfg(unix)]
            let (_resolved, dir_fd) = ensure_safe_key_parent_fd_upg(path, false)?;
            #[cfg(not(unix))]
            ensure_safe_key_parent_upg(path, false)?;
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing symlinked control state file {}",
                    path.display()
                ));
            }
            if !meta.is_file() {
                return Err(format!(
                    "control state path {} is not a regular file",
                    path.display()
                ));
            }
            if meta.len() > MAX_STATE_FILE_BYTES {
                return Err(format!(
                    "control state file {} exceeds {} bytes",
                    path.display(),
                    MAX_STATE_FILE_BYTES
                ));
            }

            #[cfg(unix)]
            let file = {
                use std::os::fd::AsFd as _;
                let name = path.file_name().ok_or_else(|| {
                    format!("control state path {} has no file name", path.display())
                })?;
                crate::sys::open_regular_file_at(dir_fd.as_fd(), name)
                    .map_err(|e| format!("open control state file {}: {e}", path.display()))?
            };
            #[cfg(not(unix))]
            let file = {
                let mut opts = fs::OpenOptions::new();
                opts.read(true);
                opts.open(path)
                    .map_err(|e| format!("open control state file {}: {e}", path.display()))?
            };
            let fd_meta = file
                .metadata()
                .map_err(|e| format!("stat open control state file {}: {e}", path.display()))?;
            if !fd_meta.is_file() {
                return Err(format!(
                    "open control state path {} is not a regular file",
                    path.display()
                ));
            }
            #[cfg(unix)]
            {
                if fd_meta.dev() != meta.dev() || fd_meta.ino() != meta.ino() {
                    return Err(format!(
                        "control state file {} changed inode during open (TOCTOU detected)",
                        path.display()
                    ));
                }
                let mode = fd_meta.permissions().mode();
                if mode & 0o7077 != 0 {
                    return Err(format!(
                        "control state file {} has unsafe mode {:04o} (expected 0600 without special bits)",
                        path.display(),
                        mode & 0o7777
                    ));
                }
                if fd_meta.nlink() != 1 {
                    return Err(format!(
                        "control state file {} has {} hardlinks (expected 1)",
                        path.display(),
                        fd_meta.nlink()
                    ));
                }
                let euid = crate::sys::current_euid();
                if fd_meta.uid() != 0 && fd_meta.uid() != euid {
                    return Err(format!(
                        "control state file {} owned by untrusted uid {} (expected root or uid {})",
                        path.display(),
                        fd_meta.uid(),
                        euid
                    ));
                }
            }

            let mut raw = Vec::new();
            let n = file
                .take(MAX_STATE_FILE_BYTES + 1)
                .read_to_end(&mut raw)
                .map_err(|e| format!("read control state file {}: {e}", path.display()))?;
            if n as u64 > MAX_STATE_FILE_BYTES {
                return Err(format!(
                    "control state file {} exceeds {} bytes",
                    path.display(),
                    MAX_STATE_FILE_BYTES
                ));
            }
            let parsed = parse_persisted_state_bytes(&raw)
                .map_err(|e| format!("{} ({})", e, path.display()))?;
            Ok(Some(parsed))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            ensure_safe_key_parent_upg(path, true)?;
            Ok(None)
        }
        Err(e) => Err(format!("stat control state file {}: {e}", path.display())),
    }
}

/// Atomically persist `state` to `path` (`0600`, `O_NOFOLLOW`, `sync_all` + `rename` + dir sync).
pub fn save_persisted_state(path: &Path, state: &PersistedControlState) -> Result<(), String> {
    let abs_path = ensure_safe_key_parent_upg(path, true)?;
    let path = abs_path.as_path();
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(format!(
            "refusing symlinked control state output path {}",
            path.display()
        ));
    }

    let mut rendered = serde_json::to_vec_pretty(state)
        .map_err(|e| format!("serialize control state {}: {e}", path.display()))?;
    rendered.push(b'\n');
    if rendered.len() as u64 > MAX_STATE_FILE_BYTES {
        return Err(format!(
            "serialized control state {} exceeds {} bytes",
            path.display(),
            MAX_STATE_FILE_BYTES
        ));
    }

    write_private_file_atomic(path, &rendered, true)
        .map_err(|e| format!("write control state file {}: {e}", path.display()))
}
