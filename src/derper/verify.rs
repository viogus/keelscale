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
const DEFAULT_NEGATIVE_CACHE_TTL: Duration = Duration::from_secs(2);
const MAX_CACHE_ENTRIES: usize = 4096;
const MAX_NEGATIVE_CACHE_ENTRIES: usize = 4096;
const MAX_CONCURRENT_ADMISSION_IPC: usize = 8;
const MAX_CONCURRENT_RECHECK_IPC: usize = 8;
const MAX_IP_VERIFY_BUCKETS: usize = 4096;
const IP_VERIFY_RATE_PER_SEC: f64 = 8.0;
const IP_VERIFY_BURST: f64 = 16.0;
const IP_SLASH48_VERIFY_RATE_PER_SEC: f64 = 16.0;
const IP_SLASH48_VERIFY_BURST: f64 = 32.0;
const CACHE_EVICT_BATCH: usize = 64;
const VERIFY_IPC_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_AUTHORIZED_KEYS_BYTES: u64 = 1024 * 1024;
const MAX_AUTHORIZED_KEYS_COUNT: usize = 16_384;

#[derive(Clone, Copy, Debug)]
struct IpVerifyBucket {
    tokens: f64,
    last_refill: Instant,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum VerifyOutcome {
    Admitted,
    Denied,
    RateLimited,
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
    let mut saw_empty_sentinel = false;
    for (idx, line) in body.lines().enumerate() {
        let line_no = idx + 1;
        if line.trim() == "# keel-control-empty-allowlist" {
            saw_empty_sentinel = true;
            continue;
        }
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
        if !ts_keys::is_contributory_x25519_public(&key.to_bytes()) {
            return Err(DerperError::Policy(format!(
                "refusing low-order Curve25519 node public key in {}:{line_no}",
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
    if keys.is_empty() && !saw_empty_sentinel {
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

/// Pin `--verify-socket` to an absolute path and verify no ancestor is a symlink or unsafe
/// writable directory before admission IPC connects to it.
pub(crate) fn pin_verify_socket_path(path: &Path) -> Result<PathBuf, DerperError> {
    let abs = crate::state::absolutize_checked_path(path, "verify-socket path")
        .map_err(DerperError::Policy)?;
    if abs == Path::new("/") {
        return Err(DerperError::Policy(
            "refusing root directory / as verify-socket path".to_string(),
        ));
    }
    let parent = abs
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| DerperError::Policy("verify-socket path has no parent".to_string()))?;
    if parent == Path::new("/") {
        return Err(DerperError::Policy(
            "refusing root directory / as verify-socket parent".to_string(),
        ));
    }
    if crate::state::is_forbidden_shared_state_dir(parent) {
        return Err(DerperError::Policy(format!(
            "refusing shared system directory {} as verify-socket parent",
            parent.display()
        )));
    }
    crate::state::check_no_symlink_ancestors(parent).map_err(DerperError::Policy)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        // The socket itself must never be a symlink; `check_no_symlink_ancestors` only covers
        // directories, so pin the leaf explicitly.
        match std::fs::symlink_metadata(&abs) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(DerperError::Policy(format!(
                    "refusing symlinked verify-socket path {}",
                    abs.display()
                )));
            }
            Ok(_) | Err(_) => {}
        }
        let pmeta = std::fs::symlink_metadata(parent).map_err(|source| DerperError::Io {
            context: "stat verify-socket parent",
            source,
        })?;
        let mode = pmeta.permissions().mode();
        if mode & 0o002 != 0 || (mode & 0o1000 != 0 && pmeta.uid() != 0) {
            return Err(DerperError::Policy(format!(
                "refusing world-writable or shared sticky verify-socket parent {} (mode {:04o})",
                parent.display(),
                mode & 0o7777
            )));
        }
        let euid = crate::ipc::current_euid();
        let egid = crate::ipc::current_egid();
        let single_user_upg = pmeta.uid() == euid
            && pmeta.gid() == egid
            && euid == egid
            && crate::state::is_single_user_group(euid, pmeta.gid());
        if (mode & 0o020) != 0 && !single_user_upg {
            return Err(DerperError::Policy(format!(
                "refusing group-writable verify-socket parent {} (mode {:04o}, gid {})",
                parent.display(),
                mode & 0o7777,
                pmeta.gid()
            )));
        }
    }
    Ok(abs)
}

impl ReloadableAuthorizedKeys {
    pub(crate) fn load(path: PathBuf) -> Result<Self, DerperError> {
        let path = crate::state::absolutize_checked_path(&path, "authorized-keys path")
            .map_err(DerperError::Policy)?;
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
    admission_ipc_sem: Semaphore,
    recheck_ipc_sem: Semaphore,
    generation: AtomicU64,
    cache: Mutex<HashMap<NodePublicKey, (Instant, u64)>>,
    negative_cache: Mutex<HashMap<NodePublicKey, (Instant, u64)>>,
    ip_verify_buckets: Mutex<HashMap<std::net::IpAddr, IpVerifyBucket>>,
    ip_slash48_verify_buckets: Mutex<HashMap<[u8; 6], IpVerifyBucket>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PrecheckOutcome {
    Admitted { charged_miss: bool },
    Denied,
    RateLimited,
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
            admission_ipc_sem: Semaphore::new(MAX_CONCURRENT_ADMISSION_IPC),
            recheck_ipc_sem: Semaphore::new(MAX_CONCURRENT_RECHECK_IPC),
            generation: AtomicU64::new(0),
            cache: Mutex::new(HashMap::new()),
            negative_cache: Mutex::new(HashMap::new()),
            ip_verify_buckets: Mutex::new(HashMap::new()),
            ip_slash48_verify_buckets: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn has_verify_socket(&self) -> bool {
        self.socket_path.is_some()
    }

    pub(crate) fn is_configured(&self) -> bool {
        self.authorized_keys.is_some() || self.socket_path.is_some()
    }

    pub(crate) fn clear_cache(&self) {
        let mut pos = self
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut neg = self
            .negative_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.generation.fetch_add(1, Ordering::AcqRel);
        pos.clear();
        neg.clear();
    }

    fn ipv6_slash48_prefix(ip: std::net::IpAddr) -> Option<[u8; 6]> {
        match ip.to_canonical() {
            std::net::IpAddr::V6(v6) if !v6.is_loopback() => {
                let oct = v6.octets();
                Some([oct[0], oct[1], oct[2], oct[3], oct[4], oct[5]])
            }
            _ => None,
        }
    }

    fn refill_bucket_has_token<K: Eq + std::hash::Hash + Copy>(
        map: &mut HashMap<K, IpVerifyBucket>,
        key: K,
        burst: f64,
        rate_per_sec: f64,
        now: Instant,
    ) -> bool {
        if !map.contains_key(&key) && map.len() >= MAX_IP_VERIFY_BUCKETS {
            map.retain(|_, b| {
                now.saturating_duration_since(b.last_refill) < Duration::from_secs(30)
            });
            if map.len() >= MAX_IP_VERIFY_BUCKETS
                && let Some(evict_key) = map
                    .iter()
                    .min_by_key(|(_, b)| b.last_refill)
                    .map(|(k, _)| *k)
            {
                map.remove(&evict_key);
            }
        }
        let entry = map.entry(key).or_insert(IpVerifyBucket {
            tokens: burst,
            last_refill: now,
        });
        let elapsed = now
            .saturating_duration_since(entry.last_refill)
            .as_secs_f64();
        entry.tokens = (entry.tokens + elapsed * rate_per_sec).min(burst);
        entry.last_refill = now;
        entry.tokens >= 1.0
    }

    fn take_bucket<K: Eq + std::hash::Hash + Copy>(
        map: &mut HashMap<K, IpVerifyBucket>,
        key: K,
        burst: f64,
        rate_per_sec: f64,
        now: Instant,
    ) -> bool {
        if Self::refill_bucket_has_token(map, key, burst, rate_per_sec, now)
            && let Some(entry) = map.get_mut(&key)
        {
            entry.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    fn evict_oldest_entries(
        map: &mut HashMap<NodePublicKey, (Instant, u64)>,
        ttl: Duration,
        gen_now: u64,
        now: Instant,
    ) {
        map.retain(|_, (ts, g)| *g == gen_now && now.saturating_duration_since(*ts) < ttl);
        if map.len() >= MAX_CACHE_ENTRIES {
            let mut entries: Vec<(NodePublicKey, Instant)> =
                map.iter().map(|(k, (ts, _))| (*k, *ts)).collect();
            entries.sort_by_key(|(_, ts)| *ts);
            for (k, _) in entries.into_iter().take(CACHE_EVICT_BATCH) {
                map.remove(&k);
            }
        }
    }

    fn allow_ip_verify_miss(&self, bucket_ip: std::net::IpAddr, now: Instant) -> bool {
        let mut ip_guard = self
            .ip_verify_buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(s48) = Self::ipv6_slash48_prefix(bucket_ip) else {
            return Self::take_bucket(
                &mut ip_guard,
                bucket_ip,
                IP_VERIFY_BURST,
                IP_VERIFY_RATE_PER_SEC,
                now,
            );
        };
        let mut s48_guard = self
            .ip_slash48_verify_buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Check and refill `/48` BEFORE inserting/evicting in `ip_verify_buckets` so an exhausted
        // `/48` cycling across `/64`s cannot flush throttled IPv4/`/64` buckets (`[H-07]`).
        let s48_ok = Self::refill_bucket_has_token(
            &mut s48_guard,
            s48,
            IP_SLASH48_VERIFY_BURST,
            IP_SLASH48_VERIFY_RATE_PER_SEC,
            now,
        );
        if !s48_ok {
            return false;
        }
        let ip_ok = Self::refill_bucket_has_token(
            &mut ip_guard,
            bucket_ip,
            IP_VERIFY_BURST,
            IP_VERIFY_RATE_PER_SEC,
            now,
        );
        if !ip_ok {
            return false;
        }
        if let Some(b) = ip_guard.get_mut(&bucket_ip) {
            b.tokens -= 1.0;
        }
        if let Some(b) = s48_guard.get_mut(&s48) {
            b.tokens -= 1.0;
        }
        true
    }

    /// Cheap cache/rate check run BEFORE X25519 `SalsaBox::new` on DERP handshakes (`[H-04]`) so
    /// known-denied keys and IPv6 `/48` uncached-key floods never burn DH CPU.
    ///
    /// Distinguishes static/negative-cache denial (`PrecheckOutcome::Denied`) from per-IP / `/48`
    /// verify-miss rate limiting (`PrecheckOutcome::RateLimited`) and admission
    /// (`PrecheckOutcome::Admitted { charged_miss }`).
    pub(crate) fn precheck_before_crypto_outcome(
        &self,
        key: &NodePublicKey,
        bucket_ip: std::net::IpAddr,
    ) -> PrecheckOutcome {
        if !self.check_static(key) {
            return PrecheckOutcome::Denied;
        }
        if self.socket_path.is_none() {
            return PrecheckOutcome::Admitted {
                charged_miss: false,
            };
        }
        let gen_before = self.generation.load(Ordering::Acquire);
        let now = Instant::now();
        {
            let guard = self
                .cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(&(cached_at, cached_gen)) = guard.get(key)
                && cached_gen == gen_before
                && now.saturating_duration_since(cached_at) < self.positive_ttl
            {
                return PrecheckOutcome::Admitted {
                    charged_miss: false,
                };
            }
        }
        {
            let neg = self
                .negative_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(&(cached_at, cached_gen)) = neg.get(key)
                && cached_gen == gen_before
                && now.saturating_duration_since(cached_at) < DEFAULT_NEGATIVE_CACHE_TTL
            {
                return PrecheckOutcome::Denied;
            }
        }
        if self.allow_ip_verify_miss(bucket_ip, now) {
            PrecheckOutcome::Admitted { charged_miss: true }
        } else {
            PrecheckOutcome::RateLimited
        }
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
        self.verify_peer_with_ip(key, None, bypass_cache, bypass_cache)
            .await
    }

    pub(crate) async fn verify_peer_with_ip(
        &self,
        key: NodePublicKey,
        source_bucket_ip: Option<std::net::IpAddr>,
        bypass_cache: bool,
        use_recheck_pool: bool,
    ) -> VerifyOutcome {
        if !self.check_static(&key) {
            return VerifyOutcome::Denied;
        }

        let Some(ref socket_path) = self.socket_path else {
            return VerifyOutcome::Admitted;
        };

        let gen_before = self.generation.load(Ordering::Acquire);
        let now = Instant::now();
        if !bypass_cache {
            {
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
            {
                let mut neg = self
                    .negative_cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(&(cached_at, cached_gen)) = neg.get(&key) {
                    if cached_gen == gen_before
                        && now.saturating_duration_since(cached_at) < DEFAULT_NEGATIVE_CACHE_TTL
                    {
                        return VerifyOutcome::Denied;
                    }
                    neg.remove(&key);
                }
            }
        }

        if !use_recheck_pool
            && let Some(bucket_ip) = source_bucket_ip
            && !self.allow_ip_verify_miss(bucket_ip, now)
        {
            tracing::debug!(
                peer = %key,
                %bucket_ip,
                "throttling uncached verify-socket IPC lookup for source IP bucket"
            );
            return VerifyOutcome::RateLimited;
        }

        let sem = if use_recheck_pool {
            &self.recheck_ipc_sem
        } else {
            &self.admission_ipc_sem
        };
        let Ok(_permit) = tokio::time::timeout(VERIFY_IPC_TIMEOUT, sem.acquire()).await else {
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
                        Self::evict_oldest_entries(&mut guard, self.positive_ttl, gen_before, now);
                    }
                    guard.insert(key, (now, gen_before));
                }
            }
            VerifyOutcome::Denied => {
                let now = Instant::now();
                {
                    let mut guard = self
                        .cache
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    guard.remove(&key);
                }
                let mut neg = self
                    .negative_cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if self.generation.load(Ordering::Acquire) == gen_before {
                    if neg.len() >= MAX_NEGATIVE_CACHE_ENTRIES {
                        Self::evict_oldest_entries(
                            &mut neg,
                            DEFAULT_NEGATIVE_CACHE_TTL,
                            gen_before,
                            now,
                        );
                    }
                    neg.insert(key, (now, gen_before));
                }
            }
            VerifyOutcome::Admitted
            | VerifyOutcome::RateLimited
            | VerifyOutcome::TransientError => {}
        }

        outcome
    }

    /// Admit or reject `key`, enforcing `--authorized-keys-file` first and then `--verify-socket`
    /// IPC (caching positive/negative IPC answers briefly while failing closed on any error/timeout).
    #[cfg(test)]
    pub(crate) async fn is_admitted(&self, key: NodePublicKey) -> bool {
        self.verify_peer(key, false).await == VerifyOutcome::Admitted
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::*;

    #[test]
    fn m03_exhausted_slash64_does_not_drain_shared_slash48_bucket() {
        let verifier = PeerVerifier::new(None, None);
        let t0 = Instant::now();
        let noisy: IpAddr = "2001:db8:abcd:0001::1".parse().unwrap();
        let sibling: IpAddr = "2001:db8:abcd:0002::1".parse().unwrap();

        // Drain the first /64 bucket (burst 16) and send 64 more rejected attempts (> /48 burst 32).
        for i in 0..80 {
            let ok = verifier.allow_ip_verify_miss(noisy, t0);
            assert_eq!(ok, i < 16, "noisy /64 attempt {i}");
        }

        // Sibling /64 in the same /48 must still have all 16 tokens remaining (32 - 16 = 16).
        for i in 0..16 {
            assert!(
                verifier.allow_ip_verify_miss(sibling, t0),
                "sibling /64 attempt {i} must not be starved by rejected attempts from noisy /64"
            );
        }
    }
}
