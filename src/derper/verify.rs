//! Fail-closed DERP client admission via `--authorized-keys-file` and/or `--verify-socket`.

use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    str::FromStr as _,
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant},
};

use ts_keys::NodePublicKey;

use super::{
    DerperError,
    tls::{FileStamp, read_regular_limited, read_stamp},
};
use crate::ipc::{IpcRequest, IpcResponse, ResponsePayload, send_request_with_timeout};

const DEFAULT_POSITIVE_CACHE_TTL: Duration = Duration::from_secs(5);
const MAX_CACHE_ENTRIES: usize = 4096;
const VERIFY_IPC_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_AUTHORIZED_KEYS_BYTES: u64 = 1024 * 1024;
const MAX_AUTHORIZED_KEYS_COUNT: usize = 16_384;

pub(crate) fn parse_authorized_keys(
    raw: &[u8],
    path: &Path,
) -> Result<HashSet<NodePublicKey>, DerperError> {
    let text = std::str::from_utf8(raw).map_err(|e| {
        DerperError::Policy(format!(
            "authorized keys file {} is not valid UTF-8: {e}",
            path.display()
        ))
    })?;
    let body = text.strip_prefix('\u{feff}').unwrap_or(text);

    let mut keys = HashSet::new();
    for (idx, line) in body.lines().enumerate() {
        let line_no = idx + 1;
        let token = line.split('#').next().unwrap_or("").trim();
        if token.is_empty() {
            continue;
        }
        let key = NodePublicKey::from_str(token).map_err(|e| {
            DerperError::Policy(format!(
                "invalid node public key in {}:{line_no}: {e}",
                path.display()
            ))
        })?;
        if key.to_bytes() == [0u8; 32] {
            return Err(DerperError::Policy(format!(
                "refusing all-zero node public key in {}:{line_no}",
                path.display()
            )));
        }
        if !keys.contains(&key) {
            if keys.len() >= MAX_AUTHORIZED_KEYS_COUNT {
                return Err(DerperError::Policy(format!(
                    "authorized keys file {} exceeds {MAX_AUTHORIZED_KEYS_COUNT} distinct key limit",
                    path.display()
                )));
            }
            keys.insert(key);
        }
    }
    if keys.is_empty() {
        return Err(DerperError::Policy(format!(
            "authorized keys file {} contains no node public keys",
            path.display()
        )));
    }
    Ok(keys)
}

/// Thread-safe, hot-reloadable client `NodePublicKey` allowlist keeping the last valid key set
/// if a mid-rotation reload fails.
#[derive(Debug)]
pub(crate) struct ReloadableAuthorizedKeys {
    path: PathBuf,
    current: RwLock<Arc<HashSet<NodePublicKey>>>,
    last_stamp: Mutex<FileStamp>,
}

impl ReloadableAuthorizedKeys {
    pub(crate) fn load(path: PathBuf) -> Result<Self, DerperError> {
        let stamp = read_stamp(&path, "authorized-keys")?;
        let raw = read_regular_limited(&path, stamp, MAX_AUTHORIZED_KEYS_BYTES, "authorized-keys")?;
        let keys = parse_authorized_keys(&raw, &path)?;
        Ok(Self {
            path,
            current: RwLock::new(Arc::new(keys)),
            last_stamp: Mutex::new(stamp),
        })
    }

    pub(crate) fn len(&self) -> usize {
        self.current
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    pub(crate) fn contains(&self, key: &NodePublicKey) -> bool {
        self.current
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(key)
    }

    pub(crate) fn force_reload(&self) -> Result<usize, DerperError> {
        self.reload_inner(true).map(|count| count.unwrap_or(0))
    }

    pub(crate) fn reload_if_changed(&self) -> Result<Option<usize>, DerperError> {
        self.reload_inner(false)
    }

    fn reload_inner(&self, force: bool) -> Result<Option<usize>, DerperError> {
        let stamp = read_stamp(&self.path, "authorized-keys")?;
        if !force {
            let guard = self
                .last_stamp
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if *guard == stamp {
                return Ok(None);
            }
        }

        let raw = read_regular_limited(
            &self.path,
            stamp,
            MAX_AUTHORIZED_KEYS_BYTES,
            "authorized-keys",
        )?;
        let keys = parse_authorized_keys(&raw, &self.path)?;
        let count = keys.len();

        {
            let mut cur = self
                .current
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *cur = Arc::new(keys);
        }
        {
            let mut last = self
                .last_stamp
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *last = stamp;
        }

        Ok(Some(count))
    }
}

/// Verifies connecting clients' WireGuard node keys via `--authorized-keys-file` and/or
/// `--verify-socket` (both must admit when both are configured).
pub(crate) struct PeerVerifier {
    authorized_keys: Option<Arc<ReloadableAuthorizedKeys>>,
    socket_path: Option<PathBuf>,
    positive_ttl: Duration,
    cache: Mutex<HashMap<NodePublicKey, Instant>>,
}

impl PeerVerifier {
    pub(crate) fn new(
        socket_path: Option<PathBuf>,
        authorized_keys: Option<Arc<ReloadableAuthorizedKeys>>,
    ) -> Self {
        Self::with_ttl(socket_path, authorized_keys, DEFAULT_POSITIVE_CACHE_TTL)
    }

    pub(crate) fn with_ttl(
        socket_path: Option<PathBuf>,
        authorized_keys: Option<Arc<ReloadableAuthorizedKeys>>,
        positive_ttl: Duration,
    ) -> Self {
        Self {
            authorized_keys,
            socket_path,
            positive_ttl,
            cache: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn has_verify_socket(&self) -> bool {
        self.socket_path.is_some()
    }

    pub(crate) fn clear_cache(&self) {
        self.cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }

    /// Synchronous allowlist check used before `SalsaBox` allocation and on post-reload eviction.
    pub(crate) fn check_static(&self, key: &NodePublicKey) -> bool {
        match self.authorized_keys {
            Some(ref ak) => ak.contains(key),
            None => true,
        }
    }

    /// Admit or reject `key`, enforcing `--authorized-keys-file` first and then `--verify-socket`
    /// IPC (caching positive IPC answers briefly while failing closed on any error/timeout).
    pub(crate) async fn is_admitted(&self, key: NodePublicKey) -> bool {
        if !self.check_static(&key) {
            return false;
        }

        let Some(ref socket_path) = self.socket_path else {
            return true;
        };

        let now = Instant::now();
        {
            let mut guard = self
                .cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(&cached_at) = guard.get(&key) {
                if now.saturating_duration_since(cached_at) < self.positive_ttl {
                    return true;
                }
                guard.remove(&key);
            }
        }

        let req = IpcRequest::VerifyPeerKey {
            node_key: key.to_bytes(),
        };
        let admitted = match send_request_with_timeout(socket_path, &req, VERIFY_IPC_TIMEOUT).await
        {
            Ok(IpcResponse::Ok(payload)) => {
                matches!(*payload, ResponsePayload::VerifyPeerKey { admitted: true })
            }
            Ok(IpcResponse::Error { message }) => {
                tracing::warn!(
                    peer = %key,
                    socket = %socket_path.display(),
                    error = %message,
                    "verify-socket returned IPC error"
                );
                false
            }
            Err(err) => {
                tracing::warn!(
                    peer = %key,
                    socket = %socket_path.display(),
                    error = %err,
                    "verify-socket IPC failed"
                );
                false
            }
        };

        if admitted && !self.positive_ttl.is_zero() {
            let now = Instant::now();
            let mut guard = self
                .cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.len() >= MAX_CACHE_ENTRIES {
                let ttl = self.positive_ttl;
                guard.retain(|_, ts| now.saturating_duration_since(*ts) < ttl);
                if guard.len() >= MAX_CACHE_ENTRIES {
                    guard.clear();
                }
            }
            guard.insert(key, now);
        }

        admitted
    }
}
