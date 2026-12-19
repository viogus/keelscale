//! Fail-closed DERP client admission via `--authorized-keys-file` and/or `--verify-socket`.

use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    str::FromStr as _,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use tokio::sync::Semaphore;
use ts_keys::NodePublicKey;

use super::{
    DerperError,
    tls::{FileStamp, read_regular_limited, read_stamp},
};
use crate::ipc::{IpcRequest, IpcResponse, ResponsePayload, send_request_with_timeout};

const DEFAULT_POSITIVE_CACHE_TTL: Duration = Duration::from_secs(5);
const MAX_CACHE_ENTRIES: usize = 4096;
const MAX_CONCURRENT_VERIFY_IPC: usize = 16;
const VERIFY_IPC_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_AUTHORIZED_KEYS_BYTES: u64 = 1024 * 1024;
const MAX_AUTHORIZED_KEYS_COUNT: usize = 16_384;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum VerifyOutcome {
    Admitted,
    Denied,
    TransientError,
}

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
    ipc_sem: Semaphore,
    generation: AtomicU64,
    cache: Mutex<HashMap<NodePublicKey, (Instant, u64)>>,
}

impl PeerVerifier {
    pub(crate) fn current_generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }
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
            ipc_sem: Semaphore::new(MAX_CONCURRENT_VERIFY_IPC),
            generation: AtomicU64::new(0),
            cache: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn has_verify_socket(&self) -> bool {
        self.socket_path.is_some()
    }

    pub(crate) fn clear_cache(&self) {
        let mut guard = self
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.generation.fetch_add(1, Ordering::AcqRel);
        guard.clear();
    }

    /// Synchronous allowlist check used before `SalsaBox` allocation and on post-reload eviction.
    pub(crate) fn check_static(&self, key: &NodePublicKey) -> bool {
        match self.authorized_keys {
            Some(ref ak) => ak.contains(key),
            None => true,
        }
    }

    /// Admit or reject `key` with explicit distinction between policy denial and transient IPC
    /// errors so live-session rechecks avoid mass-eviction on transient IPC hiccups.
    pub(crate) async fn verify_peer(
        &self,
        key: NodePublicKey,
        bypass_cache: bool,
    ) -> VerifyOutcome {
        if !self.check_static(&key) {
            return VerifyOutcome::Denied;
        }

        let Some(ref socket_path) = self.socket_path else {
            return VerifyOutcome::Admitted;
        };

        let gen_before = self.generation.load(Ordering::Acquire);
        if !bypass_cache {
            let now = Instant::now();
            let mut guard = self
                .cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(&(cached_at, cached_gen)) = guard.get(&key) {
                if cached_gen == gen_before
                    && now.saturating_duration_since(cached_at) < self.positive_ttl
                {
                    return VerifyOutcome::Admitted;
                }
                guard.remove(&key);
            }
        }

        let Ok(_permit) = tokio::time::timeout(VERIFY_IPC_TIMEOUT, self.ipc_sem.acquire()).await
        else {
            tracing::warn!(
                peer = %key,
                socket = %socket_path.display(),
                "verify-socket IPC concurrency queue timed out"
            );
            return VerifyOutcome::TransientError;
        };
        let Ok(permit) = _permit else {
            return VerifyOutcome::TransientError;
        };
        let _permit = permit;

        let req = IpcRequest::VerifyPeerKey {
            node_key: key.to_bytes(),
        };
        let outcome = match send_request_with_timeout(socket_path, &req, VERIFY_IPC_TIMEOUT).await {
            Ok(IpcResponse::Ok(payload)) => match *payload {
                ResponsePayload::VerifyPeerKey { admitted: true } => VerifyOutcome::Admitted,
                _ => VerifyOutcome::Denied,
            },
            Ok(IpcResponse::Error { message }) => {
                tracing::warn!(
                    peer = %key,
                    socket = %socket_path.display(),
                    error = %message,
                    "verify-socket returned IPC error"
                );
                VerifyOutcome::TransientError
            }
            Err(err) => {
                tracing::warn!(
                    peer = %key,
                    socket = %socket_path.display(),
                    error = %err,
                    "verify-socket IPC failed"
                );
                VerifyOutcome::TransientError
            }
        };

        match outcome {
            VerifyOutcome::Admitted if !self.positive_ttl.is_zero() => {
                let now = Instant::now();
                let mut guard = self
                    .cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if self.generation.load(Ordering::Acquire) == gen_before {
                    if guard.len() >= MAX_CACHE_ENTRIES {
                        let ttl = self.positive_ttl;
                        guard.retain(|_, (ts, g)| {
                            *g == gen_before && now.saturating_duration_since(*ts) < ttl
                        });
                        if guard.len() >= MAX_CACHE_ENTRIES {
                            guard.clear();
                        }
                    }
                    guard.insert(key, (now, gen_before));
                }
            }
            VerifyOutcome::Denied => {
                let mut guard = self
                    .cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.remove(&key);
            }
            VerifyOutcome::Admitted | VerifyOutcome::TransientError => {}
        }

        outcome
    }

    /// Admit or reject `key`, enforcing `--authorized-keys-file` first and then `--verify-socket`
    /// IPC (caching positive IPC answers briefly while failing closed on any error/timeout).
    pub(crate) async fn is_admitted(&self, key: NodePublicKey) -> bool {
        self.verify_peer(key, false).await == VerifyOutcome::Admitted
    }
}
