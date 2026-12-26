//! Pure-Rust DERP v2 server protocol loop, client registry, and packet forwarder.

use std::{
    collections::{HashMap, HashSet},
    fs,
    io::Read as _,
    net::{IpAddr, SocketAddr},
    path::Path,
    str::FromStr as _,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use futures::{SinkExt as _, StreamExt as _};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch},
};
use tokio_rustls::TlsAcceptor;
use tokio_util::codec::{FramedRead, FramedWrite};
use ts_derp::frame::{
    self, Codec, FrameType, NotePreferred, PeerGone, PeerGoneReason, Ping, Pong, RawFrame,
    RecvPacket, SendPacket, ServerCodec,
};
use ts_disco_protocol::is_disco_message;
use ts_keys::{DerpServerKeyPair, DerpServerPrivateKey, NodePublicKey};
use zeroize::Zeroizing;

use super::{
    DerperError, fallback_v4_addr,
    http::{HttpAction, PrefixedIo, handle_http_connection},
    should_fallback_ipv6_to_v4,
    verify::PeerVerifier,
};

const MAX_TLS_HANDSHAKES: usize = 256;
const MAX_TLS_HANDSHAKES_HARD: usize = 320;
const MAX_HANDSHAKES_PER_IPV6_SLASH48: usize = 32;
const MAX_HARD_HANDSHAKES_PER_IPV6_SLASH48: usize = MAX_HANDSHAKES_PER_IPV6_SLASH48 + 8;
#[cfg(not(test))]
const PREAUTH_MAX_RATE_BUCKETS: usize = 4096;
#[cfg(test)]
pub(super) const PREAUTH_MAX_RATE_BUCKETS: usize = 4096;
const PREAUTH_RATE_IDLE_TTL: Duration = Duration::from_secs(60);
const PREAUTH_V4_BURST_MT: u64 = 48_000;
const PREAUTH_V4_REFILL_PER_SEC: u64 = 16;
const PREAUTH_V6_S48_BURST_MT: u64 = 96_000;
const PREAUTH_V6_S48_REFILL_PER_SEC: u64 = 32;
const MIN_HANDSHAKE_EVICT_GRACE: Duration = Duration::from_millis(1500);
const TLS_ACCEPT_TIMEOUT: Duration = Duration::from_secs(4);
/// Maximum concurrent pre-auth handshakes (TLS + HTTP `/derp` upgrade + `ClientInfo` verification)
/// permitted from a single client source IP. Permits are released immediately once `ClientInfo`
/// completes (`< 1 RTT` in normal operation), preventing one source IP from starving the global
/// `MAX_TLS_HANDSHAKES` pool while accommodating normal tailnet NAT gateways. Synchronous mass
/// reconnects behind a single large CGNAT/corporate NAT exceeding 16 simultaneous in-flight
/// handshakes emit a rate-limited `WARN` log with cumulative drop count for operator visibility.
pub(crate) const MAX_HANDSHAKES_PER_IP: usize = 16;
const IP_HANDSHAKE_WARN_INTERVAL_SECS: u64 = 10;
const MAX_ACTIVE_CLIENTS: usize = 512;
const MAX_CONNS_PER_KEY: usize = 2;
const MAX_SENT_TO_TRACKED: usize = 1024;
const DATA_QUEUE_CAP: usize = 32;
const DISCO_QUEUE_CAP: usize = 32;
const CTRL_QUEUE_CAP: usize = 64;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
const WRITE_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_WRITE_COALESCE_FRAMES: usize = 32;
const MAX_WRITE_COALESCE_BYTES: usize = 16 * 1024;
const ROUTE_CACHE_SLOTS: usize = 4;
const RATE_SHARDS: usize = 64;
const CLIENT_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const SERVER_PING_ACK_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_CLIENT_INFO_CIPHERTEXT: usize = 4096;
const MAX_KEY_FILE_BYTES: u64 = 1024;

#[cfg(not(unix))]
use std::path::PathBuf;

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

#[cfg(unix)]
pub(crate) fn validate_ancestor_chain(dir: &Path) -> Result<(), String> {
    crate::state::check_no_symlink_ancestors(dir)
}

#[cfg(not(unix))]
pub(crate) fn ensure_safe_key_parent(
    path: &Path,
    create_if_missing: bool,
) -> Result<PathBuf, String> {
    let abs_path = crate::state::absolutize_checked_path(path, "server key path")?;
    let path = abs_path.as_path();
    if path.file_name().is_none() {
        return Err(format!(
            "refusing directory or root path {} as server key file",
            path.display()
        ));
    }
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("/"),
    };
    #[cfg(unix)]
    {
        drop(crate::state::open_verified_private_dir_fd(
            parent,
            create_if_missing,
            true,
        )?);
    }
    #[cfg(not(unix))]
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
            if crate::state::is_forbidden_shared_state_dir(parent) {
                return Err(format!(
                    "refusing shared system directory {} as server key parent",
                    parent.display()
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && create_if_missing => {
            if crate::state::is_forbidden_shared_state_dir(parent) {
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
    Ok(abs_path)
}

pub(crate) fn load_or_init_server_key(path: &Path) -> Result<DerpServerKeyPair, String> {
    let abs_path = crate::state::absolutize_checked_path(path, "server key path")?;
    let path = abs_path.as_path();
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            let parent = match path.parent() {
                Some(p) if !p.as_os_str().is_empty() => p,
                _ => Path::new("/"),
            };
            let file_name = path
                .file_name()
                .ok_or_else(|| format!("server key path {} missing file name", path.display()))?;
            #[cfg(unix)]
            let (dir_fd, file) = {
                use std::os::fd::AsFd as _;
                let dir_fd = crate::state::open_verified_private_dir_fd(parent, false, true)?;
                let file = crate::state::open_regular_file_at(dir_fd.as_fd(), file_name)
                    .map_err(|e| format!("open server key {}: {e}", path.display()))?;
                (dir_fd, file)
            };
            #[cfg(not(unix))]
            let file = {
                ensure_safe_key_parent(path, false)?;
                let mut opts = fs::OpenOptions::new();
                opts.read(true);
                opts.open(path)
                    .map_err(|e| format!("open server key {}: {e}", path.display()))?
            };
            if meta.file_type().is_symlink() {
                return Err(format!("refusing symlinked server key {}", path.display()));
            }
            if !meta.is_file() {
                return Err(format!(
                    "server key path {} is not a regular file",
                    path.display()
                ));
            }
            if meta.len() > MAX_KEY_FILE_BYTES {
                return Err(format!(
                    "server key file {} exceeds {} bytes",
                    path.display(),
                    MAX_KEY_FILE_BYTES
                ));
            }

            #[cfg(unix)]
            let _ = &dir_fd;
            let fd_meta = file
                .metadata()
                .map_err(|e| format!("stat open server key {}: {e}", path.display()))?;
            if !fd_meta.is_file() {
                return Err(format!(
                    "open server key {} is not a regular file",
                    path.display()
                ));
            }
            #[cfg(unix)]
            {
                if fd_meta.dev() != meta.dev() || fd_meta.ino() != meta.ino() {
                    return Err(format!(
                        "server key {} changed while opening",
                        path.display()
                    ));
                }
                let mode = fd_meta.permissions().mode();
                if mode & 0o7077 != 0 {
                    return Err(format!(
                        "server key {} has unsafe mode {:04o} (expected 0600 without special bits)",
                        path.display(),
                        mode & 0o7777
                    ));
                }
                if fd_meta.nlink() != 1 {
                    return Err(format!(
                        "server key {} has {} hardlinks (expected 1)",
                        path.display(),
                        fd_meta.nlink()
                    ));
                }
                let euid = crate::ipc::current_euid();
                if fd_meta.uid() != 0 && fd_meta.uid() != euid {
                    return Err(format!(
                        "server key {} owned by untrusted uid {} (expected root or uid {euid})",
                        path.display(),
                        fd_meta.uid()
                    ));
                }
            }

            let mut raw = Zeroizing::new(String::new());
            file.take(MAX_KEY_FILE_BYTES + 1)
                .read_to_string(&mut raw)
                .map_err(|e| format!("read server key {}: {e}", path.display()))?;
            if raw.len() as u64 > MAX_KEY_FILE_BYTES {
                return Err(format!(
                    "server key file {} exceeds {} bytes",
                    path.display(),
                    MAX_KEY_FILE_BYTES
                ));
            }
            let priv_key = DerpServerPrivateKey::from_str(raw.trim())
                .map_err(|e| format!("parse DERP server private key {}: {e}", path.display()))?;
            return Ok(DerpServerKeyPair::from(priv_key));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("stat server key {}: {e}", path.display())),
    }

    let keypair = DerpServerKeyPair::new();
    let encoded = Zeroizing::new(format!("{}\n", keypair.private));
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("/"));
    let file_name = path
        .file_name()
        .ok_or_else(|| format!("server key path {} missing file name", path.display()))?;
    #[cfg(unix)]
    {
        let dir_fd = crate::state::open_verified_private_dir_fd(parent, true, true)?;
        crate::state::write_atomic_in_dir_fd(&dir_fd, file_name, encoded.as_bytes(), 0o600, false)
            .map_err(|e| format!("write server key {}: {e}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        ensure_safe_key_parent(path, true)?;
        let tmp_path = path.with_extension("tmp");
        fs::write(&tmp_path, encoded.as_bytes())
            .map_err(|e| format!("write temp server key {}: {e}", tmp_path.display()))?;
        fs::rename(&tmp_path, path)
            .map_err(|e| format!("rename server key {}: {e}", path.display()))?;
    }
    drop(encoded);
    Ok(keypair)
}

pub(crate) fn bind_tcp_listener(
    addr: SocketAddr,
    allow_v4_fallback: bool,
) -> std::io::Result<(TcpListener, SocketAddr)> {
    match bind_tcp_once(addr) {
        Ok(ok) => Ok(ok),
        Err(err) if should_fallback_ipv6_to_v4(addr, allow_v4_fallback, &err) => {
            tracing::warn!(
                requested = %addr,
                error = %err,
                "IPv6 unavailable for DERP TCP listener; falling back to 0.0.0.0"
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

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum InflightKey {
    Sender(NodePublicKey),
    OpenIp(IpAddr),
    OpenS48([u8; 6]),
}

struct InflightTracker {
    counts: Mutex<HashMap<InflightKey, u8>>,
}

impl InflightTracker {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            counts: Mutex::new(HashMap::new()),
        })
    }

    fn try_acquire(self: &Arc<Self>, key: InflightKey, cap: u8) -> Option<InflightSlotGuard> {
        let mut counts = self
            .counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let cur = counts.get(&key).copied().unwrap_or(0);
        if cur >= cap {
            return None;
        }
        counts.insert(key, cur.saturating_add(1));
        Some(InflightSlotGuard {
            tracker: Arc::clone(self),
            key,
        })
    }
}

struct InflightSlotGuard {
    tracker: Arc<InflightTracker>,
    key: InflightKey,
}

impl Drop for InflightSlotGuard {
    fn drop(&mut self) {
        let mut counts = self
            .tracker
            .counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(cnt) = counts.get_mut(&self.key) {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                counts.remove(&self.key);
            }
        }
    }
}

struct OutboundPacket {
    src: NodePublicKey,
    data: Bytes,
    _slots: Vec<InflightSlotGuard>,
}

#[derive(Debug)]
enum ControlFrame {
    ServerPing([u8; 8]),
    Pong([u8; 8]),
    PeerGone {
        key: NodePublicKey,
        reason: PeerGoneReason,
    },
}

#[derive(Clone)]
struct TargetHandles {
    send_tx: mpsc::Sender<OutboundPacket>,
    data_inflight: Arc<InflightTracker>,
    disco_tx: mpsc::Sender<OutboundPacket>,
    disco_inflight: Arc<InflightTracker>,
}

impl TargetHandles {
    fn enqueue(
        &self,
        src: NodePublicKey,
        src_open_ip_bucket: Option<(IpAddr, Option<[u8; 6]>)>,
        is_disco: bool,
        data: &[u8],
    ) {
        let (tx, tracker, sender_cap, open_origin_cap) = if is_disco {
            (
                &self.disco_tx,
                &self.disco_inflight,
                MAX_DISCO_INFLIGHT_PER_SENDER,
                MAX_OPEN_ORIGIN_DISCO_INFLIGHT,
            )
        } else {
            (
                &self.send_tx,
                &self.data_inflight,
                MAX_DATA_INFLIGHT_PER_SENDER,
                MAX_OPEN_ORIGIN_DATA_INFLIGHT,
            )
        };
        let mut slots = Vec::with_capacity(3);
        let Some(sender_slot) = tracker.try_acquire(InflightKey::Sender(src), sender_cap) else {
            return;
        };
        slots.push(sender_slot);
        if let Some((ip_b, opt_s48)) = src_open_ip_bucket {
            let Some(ip_slot) = tracker.try_acquire(InflightKey::OpenIp(ip_b), open_origin_cap)
            else {
                return;
            };
            slots.push(ip_slot);
            if let Some(s48) = opt_s48 {
                let Some(s48_slot) =
                    tracker.try_acquire(InflightKey::OpenS48(s48), open_origin_cap)
                else {
                    return;
                };
                slots.push(s48_slot);
            }
        }
        drop(tx.try_send(OutboundPacket {
            src,
            data: Bytes::copy_from_slice(data),
            _slots: slots,
        }));
    }
}

#[derive(Clone)]
struct CachedRoute {
    dst: NodePublicKey,
    epoch: u64,
    handles: TargetHandles,
}

#[derive(Default)]
pub(super) struct RouteCache {
    slots: [Option<CachedRoute>; ROUTE_CACHE_SLOTS],
    cursor: usize,
    hits: u64,
}

impl RouteCache {
    #[inline]
    fn lookup(&mut self, dst: &NodePublicKey, cur_epoch: u64) -> Option<TargetHandles> {
        for slot in &mut self.slots {
            if let Some(entry) = slot {
                if entry.epoch != cur_epoch {
                    *slot = None;
                } else if entry.dst == *dst {
                    self.hits = self.hits.wrapping_add(1);
                    return Some(entry.handles.clone());
                }
            }
        }
        None
    }

    #[inline]
    fn insert(&mut self, dst: NodePublicKey, epoch: u64, handles: TargetHandles) {
        for slot in &mut self.slots {
            if let Some(entry) = slot
                && entry.dst == dst
            {
                entry.epoch = epoch;
                entry.handles = handles;
                return;
            }
        }
        for slot in &mut self.slots {
            if slot.is_none() {
                *slot = Some(CachedRoute {
                    dst,
                    epoch,
                    handles,
                });
                return;
            }
        }
        let idx = self.cursor % ROUTE_CACHE_SLOTS;
        self.cursor = self.cursor.wrapping_add(1);
        self.slots[idx] = Some(CachedRoute {
            dst,
            epoch,
            handles,
        });
    }

    #[cfg(test)]
    pub(super) fn hits(&self) -> u64 {
        self.hits
    }
}

#[derive(Default)]
struct RateShard {
    disco_sender_rates: HashMap<NodePublicKey, (u64, std::time::Instant)>,
    disco_ip_rates: HashMap<IpAddr, (u64, std::time::Instant)>,
    disco_s48_rates: HashMap<[u8; 6], (u64, std::time::Instant)>,
    data_sender_rates: HashMap<NodePublicKey, (u64, std::time::Instant)>,
    data_ip_rates: HashMap<IpAddr, (u64, std::time::Instant)>,
    data_s48_rates: HashMap<[u8; 6], (u64, std::time::Instant)>,
}

pub(super) struct ShardedRateTable {
    shards: [Mutex<RateShard>; RATE_SHARDS],
}

impl Default for ShardedRateTable {
    fn default() -> Self {
        Self {
            shards: core::array::from_fn(|_| Mutex::new(RateShard::default())),
        }
    }
}

impl ShardedRateTable {
    #[inline]
    fn shard_index(
        src: &NodePublicKey,
        src_open_ip_bucket: Option<(IpAddr, Option<[u8; 6]>)>,
    ) -> usize {
        // Co-locate open-mode `/48` + `IP` + sender into the same shard so the two-phase
        // `s48 -> IP -> sender` check-before-debit stays atomic under one shard lock, while
        // authenticated senders stripe evenly across all 64 shards by public key bytes.
        let mut h: u64 = 0xcbf29ce484222325;
        let feed = |h: &mut u64, bytes: &[u8]| {
            for &b in bytes {
                *h ^= u64::from(b);
                *h = h.wrapping_mul(0x100000001b3);
            }
        };
        match src_open_ip_bucket {
            Some((_, Some(s48))) => feed(&mut h, &s48),
            Some((IpAddr::V4(v4), None)) => feed(&mut h, &v4.octets()),
            Some((IpAddr::V6(v6), None)) => feed(&mut h, &v6.octets()),
            None => feed(&mut h, &src.to_bytes()),
        }
        (h as usize) & (RATE_SHARDS - 1)
    }

    fn check_and_debit(
        &self,
        src: NodePublicKey,
        src_open_ip_bucket: Option<(IpAddr, Option<[u8; 6]>)>,
        is_disco: bool,
        data_len: usize,
        now: std::time::Instant,
    ) -> bool {
        let idx = Self::shard_index(&src, src_open_ip_bucket);
        let mut shard = self.shards[idx]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if is_disco {
            // Two-phase ordered check-before-debit (s48 -> IP -> sender) so a throttled
            // upstream bucket never creates or mutates downstream maps (`post-35f8b10` Slice 1).
            if let Some((ip_bucket, opt_s48)) = src_open_ip_bucket {
                if let Some(s48) = opt_s48 {
                    prune_rate_map(&mut shard.disco_s48_rates, &s48);
                    let s48_st = shard
                        .disco_s48_rates
                        .entry(s48)
                        .or_insert((DERP_DISCO_S48_BURST_MT, now));
                    refill_disco_bucket_mt(
                        s48_st,
                        DERP_DISCO_S48_BURST_MT,
                        DERP_DISCO_S48_REFILL_PER_SEC,
                        now,
                    );
                    if s48_st.0 < 1_000 {
                        return false;
                    }
                }
                prune_rate_map(&mut shard.disco_ip_rates, &ip_bucket);
                let ip_st = shard
                    .disco_ip_rates
                    .entry(ip_bucket)
                    .or_insert((DERP_DISCO_TX_BURST_MT, now));
                refill_disco_bucket_mt(
                    ip_st,
                    DERP_DISCO_TX_BURST_MT,
                    DERP_DISCO_TX_REFILL_PER_SEC,
                    now,
                );
                if ip_st.0 < 1_000 {
                    return false;
                }
            }
            prune_rate_map(&mut shard.disco_sender_rates, &src);
            let src_st = shard
                .disco_sender_rates
                .entry(src)
                .or_insert((DERP_DISCO_TX_BURST_MT, now));
            refill_disco_bucket_mt(
                src_st,
                DERP_DISCO_TX_BURST_MT,
                DERP_DISCO_TX_REFILL_PER_SEC,
                now,
            );
            if src_st.0 < 1_000 {
                return false;
            }
            src_st.0 -= 1_000;
            if let Some((ip_b, opt_s48)) = src_open_ip_bucket {
                if let Some(st) = shard.disco_ip_rates.get_mut(&ip_b) {
                    st.0 -= 1_000;
                }
                if let Some(s48) = opt_s48
                    && let Some(st) = shard.disco_s48_rates.get_mut(&s48)
                {
                    st.0 -= 1_000;
                }
            }
            true
        } else {
            let billed = (data_len as u64)
                .saturating_add(DERP_DATA_MIN_FRAME_BYTES)
                .max(DERP_DATA_MIN_FRAME_BYTES);
            if let Some((ip_bucket, opt_s48)) = src_open_ip_bucket {
                if let Some(s48) = opt_s48 {
                    prune_rate_map(&mut shard.data_s48_rates, &s48);
                    let s48_st = shard
                        .data_s48_rates
                        .entry(s48)
                        .or_insert((DERP_DATA_TX_BURST_BYTES.saturating_mul(2), now));
                    refill_bucket(
                        s48_st,
                        DERP_DATA_TX_BURST_BYTES.saturating_mul(2),
                        DERP_DATA_TX_BYTES_PER_SEC.saturating_mul(2),
                        now,
                    );
                    if s48_st.0 < billed {
                        return false;
                    }
                }
                prune_rate_map(&mut shard.data_ip_rates, &ip_bucket);
                let ip_st = shard
                    .data_ip_rates
                    .entry(ip_bucket)
                    .or_insert((DERP_DATA_TX_BURST_BYTES, now));
                refill_bucket(
                    ip_st,
                    DERP_DATA_TX_BURST_BYTES,
                    DERP_DATA_TX_BYTES_PER_SEC,
                    now,
                );
                if ip_st.0 < billed {
                    return false;
                }
            }
            prune_rate_map(&mut shard.data_sender_rates, &src);
            let src_st = shard
                .data_sender_rates
                .entry(src)
                .or_insert((DERP_DATA_TX_BURST_BYTES, now));
            refill_bucket(
                src_st,
                DERP_DATA_TX_BURST_BYTES,
                DERP_DATA_TX_BYTES_PER_SEC,
                now,
            );
            if src_st.0 < billed {
                return false;
            }
            src_st.0 -= billed;
            if let Some((ip_b, opt_s48)) = src_open_ip_bucket {
                if let Some(st) = shard.data_ip_rates.get_mut(&ip_b) {
                    st.0 -= billed;
                }
                if let Some(s48) = opt_s48
                    && let Some(st) = shard.data_s48_rates.get_mut(&s48)
                {
                    st.0 -= billed;
                }
            }
            true
        }
    }

    #[cfg(test)]
    pub(super) fn set_disco_sender_for_test(
        &self,
        src: NodePublicKey,
        val: (u64, std::time::Instant),
    ) {
        let idx = Self::shard_index(&src, None);
        self.shards[idx]
            .lock()
            .unwrap()
            .disco_sender_rates
            .insert(src, val);
    }

    #[cfg(test)]
    pub(super) fn disco_sender_tokens_for_test(&self, src: &NodePublicKey) -> u64 {
        let idx = Self::shard_index(src, None);
        self.shards[idx].lock().unwrap().disco_sender_rates[src].0
    }

    #[cfg(test)]
    pub(super) fn data_sender_tokens_for_test(&self, src: &NodePublicKey) -> u64 {
        let idx = Self::shard_index(src, None);
        self.shards[idx].lock().unwrap().data_sender_rates[src].0
    }

    #[cfg(test)]
    pub(super) fn disco_ip_tokens_for_test(
        &self,
        ip: IpAddr,
        s48: Option<[u8; 6]>,
        src: &NodePublicKey,
    ) -> u64 {
        let idx = Self::shard_index(src, Some((ip, s48)));
        self.shards[idx].lock().unwrap().disco_ip_rates[&ip].0
    }

    #[cfg(test)]
    pub(super) fn disco_s48_tokens_for_test(&self, s48: [u8; 6], ip: IpAddr, src: &NodePublicKey) -> u64 {
        let idx = Self::shard_index(src, Some((ip, Some(s48))));
        self.shards[idx].lock().unwrap().disco_s48_rates[&s48].0
    }
}

pub(super) struct ClientSetLock(RwLock<ClientSet>);

impl ClientSetLock {
    fn new(set: ClientSet) -> Self {
        Self(RwLock::new(set))
    }

    #[inline]
    pub(super) fn read(&self) -> std::sync::RwLockReadGuard<'_, ClientSet> {
        self.0
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    #[inline]
    pub(super) fn write(&self) -> std::sync::RwLockWriteGuard<'_, ClientSet> {
        self.0
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    #[cfg(test)]
    pub(super) fn lock(&self) -> Result<std::sync::RwLockWriteGuard<'_, ClientSet>, ()> {
        Ok(self.write())
    }
}

struct ClientHandle {
    conn_id: u64,
    is_preferred: bool,
    open_ip_bucket: Option<(IpAddr, Option<[u8; 6]>)>,
    send_tx: mpsc::Sender<OutboundPacket>,
    disco_tx: mpsc::Sender<OutboundPacket>,
    data_inflight: Arc<InflightTracker>,
    disco_inflight: Arc<InflightTracker>,
    ctrl_tx: mpsc::Sender<ControlFrame>,
    evict_tx: watch::Sender<Option<&'static str>>,
    permit_handoff: Arc<Mutex<Option<tokio::sync::oneshot::Sender<OwnedSemaphorePermit>>>>,
}

#[derive(Default)]
struct NodeClients {
    conns: Vec<ClientHandle>,
    sent_to: HashSet<NodePublicKey>,
    pending_handoffs: usize,
}

pub(super) struct PendingHandoffGuard {
    pub(super) state: Arc<DerpServerState>,
    pub(super) key: NodePublicKey,
    pub(super) armed: bool,
}

impl PendingHandoffGuard {
    pub(super) fn disarm_locked(&mut self, set: &mut ClientSet) {
        if std::mem::replace(&mut self.armed, false)
            && let Some(entry) = set.by_key.get_mut(&self.key)
        {
            entry.pending_handoffs = entry.pending_handoffs.saturating_sub(1);
        }
    }
}

impl Drop for PendingHandoffGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let mut set = self.state.clients.write();
        set.release_pending_handoff(&self.key);
    }
}

pub(super) struct PendingOpenCountGuard {
    pub(super) state: Arc<DerpServerState>,
    pub(super) open_ip_bucket: Option<(IpAddr, Option<[u8; 6]>)>,
    pub(super) armed: bool,
}

impl PendingOpenCountGuard {
    pub(super) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for PendingOpenCountGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let mut set = self.state.clients.write();
        set.dec_open_counts(self.open_ip_bucket);
    }
}

pub(super) struct ClientSet {
    by_key: HashMap<NodePublicKey, NodeClients>,
    pub(super) rates: Arc<ShardedRateTable>,
    routing_epoch: Arc<AtomicU64>,
    open_ip_counts: HashMap<IpAddr, usize>,
    open_s48_counts: HashMap<[u8; 6], usize>,
}

impl Default for ClientSet {
    fn default() -> Self {
        Self::with_shared(Arc::new(ShardedRateTable::default()), Arc::new(AtomicU64::new(1)))
    }
}

#[cfg(test)]
impl ClientSet {
    pub(super) fn has_key(&self, key: &NodePublicKey) -> bool {
        self.by_key.contains_key(key)
    }
}

impl ClientSet {
    fn with_shared(rates: Arc<ShardedRateTable>, routing_epoch: Arc<AtomicU64>) -> Self {
        Self {
            by_key: HashMap::new(),
            rates,
            routing_epoch,
            open_ip_counts: HashMap::new(),
            open_s48_counts: HashMap::new(),
        }
    }

    #[inline]
    fn bump_epoch(&self) {
        self.routing_epoch.fetch_add(1, Ordering::Release);
    }

    fn pick_target_handles(&self, dst: &NodePublicKey) -> Option<TargetHandles> {
        let dst_entry = self.by_key.get(dst)?;
        let c = dst_entry
            .conns
            .iter()
            .rev()
            .filter(|c| c.evict_tx.borrow().is_none())
            .find(|c| c.is_preferred)
            .or_else(|| {
                dst_entry
                    .conns
                    .iter()
                    .rev()
                    .find(|c| c.evict_tx.borrow().is_none())
            })?;
        Some(TargetHandles {
            send_tx: c.send_tx.clone(),
            data_inflight: Arc::clone(&c.data_inflight),
            disco_tx: c.disco_tx.clone(),
            disco_inflight: Arc::clone(&c.disco_inflight),
        })
    }

    fn open_cap_allows(&self, bucket: IpAddr, s48: Option<[u8; 6]>) -> bool {
        if self.open_ip_counts.get(&bucket).copied().unwrap_or(0) >= MAX_OPEN_SESSIONS_PER_IP {
            return false;
        }
        if let Some(p) = s48
            && self.open_s48_counts.get(&p).copied().unwrap_or(0)
                >= MAX_OPEN_SESSIONS_PER_V6_SLASH48
        {
            return false;
        }
        true
    }

    fn inc_open_counts(&mut self, open_ip_bucket: Option<(IpAddr, Option<[u8; 6]>)>) {
        if let Some((bucket, s48)) = open_ip_bucket {
            *self.open_ip_counts.entry(bucket).or_insert(0) += 1;
            if let Some(p) = s48 {
                *self.open_s48_counts.entry(p).or_insert(0) += 1;
            }
        }
    }

    fn dec_open_counts(&mut self, open_ip_bucket: Option<(IpAddr, Option<[u8; 6]>)>) {
        if let Some((bucket, s48)) = open_ip_bucket {
            if let Some(cnt) = self.open_ip_counts.get_mut(&bucket) {
                *cnt = cnt.saturating_sub(1);
                if *cnt == 0 {
                    self.open_ip_counts.remove(&bucket);
                }
            }
            if let Some(p) = s48
                && let Some(cnt) = self.open_s48_counts.get_mut(&p)
            {
                *cnt = cnt.saturating_sub(1);
                if *cnt == 0 {
                    self.open_s48_counts.remove(&p);
                }
            }
        }
    }

    #[cfg(test)]
    fn register(&mut self, key: NodePublicKey, handle: ClientHandle) {
        self.register_inner(key, handle, true);
    }

    fn register_reserved(&mut self, key: NodePublicKey, handle: ClientHandle) {
        self.register_inner(key, handle, false);
    }

    fn register_inner(&mut self, key: NodePublicKey, handle: ClientHandle, inc_open: bool) {
        let open_ip = handle.open_ip_bucket;
        let evicted_open = {
            let entry = self.by_key.entry(key).or_default();
            let ev = if entry.conns.len() >= MAX_CONNS_PER_KEY {
                let evicted = entry.conns.remove(0);
                let _ = evicted.evict_tx.send(Some(
                    "evicted oldest connection after reaching per-key limit",
                ));
                evicted.open_ip_bucket
            } else {
                None
            };
            entry.conns.push(handle);
            ev
        };
        self.dec_open_counts(evicted_open);
        if inc_open {
            self.inc_open_counts(open_ip);
        }
        self.bump_epoch();
    }

    fn evict_oldest_for_key(
        &mut self,
        key: &NodePublicKey,
    ) -> Option<tokio::sync::oneshot::Receiver<OwnedSemaphorePermit>> {
        let (evicted_open, rx) = {
            let entry = self.by_key.get_mut(key)?;
            if entry.conns.is_empty() {
                return None;
            }
            let evicted = entry.conns.remove(0);
            let (tx, rx) = tokio::sync::oneshot::channel();
            *evicted
                .permit_handoff
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(tx);
            let _ = evicted
                .evict_tx
                .send(Some("evicted older session on same-key reconnect"));
            (evicted.open_ip_bucket, rx)
        };
        self.dec_open_counts(evicted_open);
        self.bump_epoch();
        Some(rx)
    }

    /// When `client_sem` is saturated and a newly authorized key holds zero active connections,
    /// reclaim a redundant connection from the key holding the most duplicate connections (`> 1`),
    /// preferring non-preferred older sessions (`[H-04]`).
    fn evict_excess_duplicate_conn(
        &mut self,
    ) -> Option<tokio::sync::oneshot::Receiver<OwnedSemaphorePermit>> {
        let victim_key = self
            .by_key
            .iter()
            .filter(|(_, entry)| entry.conns.len() > 1)
            .max_by_key(|(_, entry)| entry.conns.len())
            .map(|(k, _)| *k)?;
        let (evicted_open, rx) = {
            let entry = self.by_key.get_mut(&victim_key)?;
            let pos = entry
                .conns
                .iter()
                .position(|h| !h.is_preferred)
                .unwrap_or(0);
            let evicted = entry.conns.remove(pos);
            let (tx, rx) = tokio::sync::oneshot::channel();
            *evicted
                .permit_handoff
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(tx);
            let _ = evicted.evict_tx.send(Some(
                "evicted duplicate session under client capacity pressure",
            ));
            (evicted.open_ip_bucket, rx)
        };
        self.dec_open_counts(evicted_open);
        self.bump_epoch();
        Some(rx)
    }

    fn set_preferred(&mut self, key: NodePublicKey, conn_id: u64, is_preferred: bool) {
        let Some(entry) = self.by_key.get_mut(&key) else {
            return;
        };
        if is_preferred {
            for h in &mut entry.conns {
                h.is_preferred = h.conn_id == conn_id;
            }
        } else {
            for h in &mut entry.conns {
                if h.conn_id == conn_id {
                    h.is_preferred = false;
                }
            }
        }
        self.bump_epoch();
    }

    #[cfg(test)]
    fn route_packet(&mut self, src: NodePublicKey, dst: NodePublicKey, data: Bytes) {
        let (src_open_ip, src_ctrl) = self
            .by_key
            .get(&src)
            .and_then(|e| e.conns.last())
            .map(|c| (c.open_ip_bucket, c.ctrl_tx.clone()))
            .unwrap_or_else(|| {
                let (tx, _rx) = mpsc::channel(1);
                (None, tx)
            });
        self.route_packet_from_conn(src, src_open_ip, &src_ctrl, dst, &data);
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn route_packet_from_conn(
        &mut self,
        src: NodePublicKey,
        src_open_ip_bucket: Option<(IpAddr, Option<[u8; 6]>)>,
        src_ctrl_tx: &mpsc::Sender<ControlFrame>,
        dst: NodePublicKey,
        data: &[u8],
    ) -> bool {
        self.route_packet_from_conn_at(
            src,
            src_open_ip_bucket,
            src_ctrl_tx,
            dst,
            data,
            std::time::Instant::now(),
        )
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn route_packet_from_conn_at(
        &mut self,
        src: NodePublicKey,
        src_open_ip_bucket: Option<(IpAddr, Option<[u8; 6]>)>,
        src_ctrl_tx: &mpsc::Sender<ControlFrame>,
        dst: NodePublicKey,
        data: &[u8],
        now: std::time::Instant,
    ) -> bool {
        if data.is_empty() {
            return false;
        }
        let is_disco = data.len() <= MAX_PRIORITY_DISCO_BYTES && is_disco_message(data);
        if !self
            .rates
            .check_and_debit(src, src_open_ip_bucket, is_disco, data.len(), now)
        {
            return true;
        }
        let chosen = self.pick_target_handles(&dst);
        if chosen.is_some()
            && let Some(src_entry) = self.by_key.get_mut(&src)
            && src_entry.sent_to.len() < MAX_SENT_TO_TRACKED
        {
            src_entry.sent_to.insert(dst);
        }
        if let Some(handles) = chosen {
            handles.enqueue(src, src_open_ip_bucket, is_disco, data);
            return false;
        }

        drop(src_ctrl_tx.try_send(ControlFrame::PeerGone {
            key: dst,
            reason: PeerGoneReason::NotHere,
        }));
        false
    }

    pub(super) fn begin_pending_handoff(&mut self, key: NodePublicKey) -> (usize, usize) {
        let entry = self.by_key.entry(key).or_default();
        let active = entry.conns.len();
        let prior_pending = entry.pending_handoffs;
        entry.pending_handoffs = entry.pending_handoffs.saturating_add(1);
        (active, prior_pending)
    }

    fn notify_peer_gone_disconnected(&self, key: NodePublicKey, peers: HashSet<NodePublicKey>) {
        for peer_key in peers {
            if peer_key == key {
                continue;
            }
            if let Some(peer_entry) = self.by_key.get(&peer_key) {
                for conn in &peer_entry.conns {
                    drop(conn.ctrl_tx.try_send(ControlFrame::PeerGone {
                        key,
                        reason: PeerGoneReason::Disconnected,
                    }));
                }
            }
        }
    }

    pub(super) fn release_pending_handoff(&mut self, key: &NodePublicKey) {
        let sent_to_notify = {
            let Some(entry) = self.by_key.get_mut(key) else {
                return;
            };
            entry.pending_handoffs = entry.pending_handoffs.saturating_sub(1);
            if entry.conns.is_empty() && entry.pending_handoffs == 0 {
                self.by_key.remove(key).map(|e| e.sent_to)
            } else {
                None
            }
        };
        if let Some(peers) = sent_to_notify {
            self.bump_epoch();
            self.notify_peer_gone_disconnected(*key, peers);
        }
    }

    pub(super) fn unregister(&mut self, key: NodePublicKey, conn_id: u64) {
        let mut removed_open = Vec::new();
        let sent_to_notify = {
            let Some(entry) = self.by_key.get_mut(&key) else {
                return;
            };
            entry.conns.retain(|h| {
                if h.conn_id == conn_id {
                    removed_open.push(h.open_ip_bucket);
                    false
                } else {
                    true
                }
            });
            if !entry.conns.is_empty() || entry.pending_handoffs > 0 {
                None
            } else {
                self.by_key.remove(&key).map(|e| e.sent_to)
            }
        };
        for open in removed_open {
            self.dec_open_counts(open);
        }
        self.bump_epoch();

        if let Some(peers) = sent_to_notify {
            self.notify_peer_gone_disconnected(key, peers);
        }
    }

    fn evict_where<F>(&mut self, reason: &'static str, mut should_evict: F) -> usize
    where
        F: FnMut(&NodePublicKey) -> bool,
    {
        let mut evicted = 0usize;
        let mut any_marked = false;
        for (key, entry) in &self.by_key {
            if should_evict(key) {
                for handle in &entry.conns {
                    let was_closed = handle.evict_tx.is_closed();
                    if handle.evict_tx.send_replace(Some(reason)).is_none() {
                        any_marked = true;
                        if !was_closed {
                            evicted += 1;
                        }
                    }
                }
            }
        }
        if evicted > 0 || any_marked {
            self.bump_epoch();
        }
        evicted
    }
}

fn ipv6_slash48_bucket(ip: IpAddr) -> Option<[u8; 6]> {
    match ip.to_canonical() {
        IpAddr::V4(_) => None,
        IpAddr::V6(v6) => {
            let oct = v6.octets();
            let mut pfx = [0u8; 6];
            pfx.copy_from_slice(&oct[..6]);
            Some(pfx)
        }
    }
}

struct DerpHsSlotEntry {
    bucket: IpAddr,
    is_loopback: bool,
    inserted_at: std::time::Instant,
    cancel_tx: watch::Sender<bool>,
}

#[derive(Default)]
struct DerpHsPoolInner {
    next_id: u64,
    slots: std::collections::BTreeMap<u64, DerpHsSlotEntry>,
    bucket_counts: HashMap<IpAddr, usize>,
    slash48_counts: HashMap<[u8; 6], usize>,
    slash48_hard_counts: HashMap<[u8; 6], usize>,
}

pub(crate) struct DerpHsSlotGuard {
    state: Arc<DerpServerState>,
    slot_id: u64,
    hard_s48: Option<[u8; 6]>,
    _hard_permit: OwnedSemaphorePermit,
}

impl Drop for DerpHsSlotGuard {
    fn drop(&mut self) {
        let mut g = self
            .state
            .hs_pool
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(s48) = self.hard_s48
            && let Some(cnt) = g.slash48_hard_counts.get_mut(&s48)
        {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                g.slash48_hard_counts.remove(&s48);
            }
        }
        if let Some(removed) = g.slots.remove(&self.slot_id) {
            if let Some(cnt) = g.bucket_counts.get_mut(&removed.bucket) {
                *cnt = cnt.saturating_sub(1);
                if *cnt == 0 {
                    g.bucket_counts.remove(&removed.bucket);
                }
            }
            if let Some(s48) = ipv6_slash48_bucket(removed.bucket)
                && let Some(cnt) = g.slash48_counts.get_mut(&s48)
            {
                *cnt = cnt.saturating_sub(1);
                if *cnt == 0 {
                    g.slash48_counts.remove(&s48);
                }
            }
        }
    }
}

pub(crate) struct DerpHsCancelRx(watch::Receiver<bool>);

impl DerpHsCancelRx {
    #[cfg(test)]
    pub(crate) fn is_cancelled(&self) -> bool {
        *self.0.borrow()
    }
    async fn cancelled(&mut self) {
        if *self.0.borrow() {
            return;
        }
        while self.0.changed().await.is_ok() {
            if *self.0.borrow() {
                return;
            }
        }
        std::future::pending::<()>().await;
    }
}

struct IpHandshakeGuard {
    state: Arc<DerpServerState>,
    ip: IpAddr,
}

impl Drop for IpHandshakeGuard {
    fn drop(&mut self) {
        let mut map = self
            .state
            .ip_handshakes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(count) = map.get_mut(&self.ip) {
            if *count <= 1 {
                map.remove(&self.ip);
            } else {
                *count -= 1;
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum PreauthRateKey {
    V4([u8; 4]),
    V6Slash48([u8; 6]),
}

pub(crate) struct DerpServerState {
    keypair: DerpServerKeyPair,
    pub(crate) verifier: Arc<PeerVerifier>,
    handshake_hard_sem: Arc<Semaphore>,
    hs_pool: Mutex<DerpHsPoolInner>,
    preauth_rates: Mutex<HashMap<PreauthRateKey, (u64, std::time::Instant)>>,
    ip_handshakes: Mutex<HashMap<IpAddr, usize>>,
    pub(crate) ip_handshake_drops: AtomicU64,
    last_ip_drop_warn_secs: AtomicU64,
    pub(crate) client_sem: Arc<Semaphore>,
    next_conn_id: AtomicU64,
    pub(crate) recheck_cursor: std::sync::atomic::AtomicUsize,
    rates: Arc<ShardedRateTable>,
    routing_epoch: Arc<AtomicU64>,
    pub(super) clients: ClientSetLock,
}

impl DerpServerState {
    pub(crate) fn new(keypair: DerpServerKeyPair, verifier: Arc<PeerVerifier>) -> Self {
        let rates = Arc::new(ShardedRateTable::default());
        let routing_epoch = Arc::new(AtomicU64::new(1));
        let set = ClientSet::with_shared(Arc::clone(&rates), Arc::clone(&routing_epoch));
        Self {
            keypair,
            verifier,
            handshake_hard_sem: Arc::new(Semaphore::new(MAX_TLS_HANDSHAKES_HARD)),
            hs_pool: Mutex::new(DerpHsPoolInner {
                next_id: 1,
                ..DerpHsPoolInner::default()
            }),
            preauth_rates: Mutex::new(HashMap::new()),
            ip_handshakes: Mutex::new(HashMap::new()),
            ip_handshake_drops: AtomicU64::new(0),
            last_ip_drop_warn_secs: AtomicU64::new(0),
            client_sem: Arc::new(Semaphore::new(MAX_ACTIVE_CLIENTS)),
            next_conn_id: AtomicU64::new(1),
            recheck_cursor: std::sync::atomic::AtomicUsize::new(0),
            rates,
            routing_epoch,
            clients: ClientSetLock::new(set),
        }
    }

    pub(super) fn set_client_preferred(&self, key: NodePublicKey, conn_id: u64, is_preferred: bool) {
        self.clients.write().set_preferred(key, conn_id, is_preferred);
    }

    fn route_packet_cached(
        &self,
        src: NodePublicKey,
        src_open_ip_bucket: Option<(IpAddr, Option<[u8; 6]>)>,
        src_ctrl_tx: &mpsc::Sender<ControlFrame>,
        cache: &mut RouteCache,
        dst: NodePublicKey,
        data: &[u8],
    ) -> bool {
        if data.is_empty() {
            return false;
        }
        let is_disco = data.len() <= MAX_PRIORITY_DISCO_BYTES && is_disco_message(data);
        if !self.rates.check_and_debit(
            src,
            src_open_ip_bucket,
            is_disco,
            data.len(),
            std::time::Instant::now(),
        ) {
            return true;
        }

        let cur_epoch = self.routing_epoch.load(Ordering::Acquire);
        if let Some(handles) = cache.lookup(&dst, cur_epoch) {
            handles.enqueue(src, src_open_ip_bucket, is_disco, data);
            return false;
        }

        let read_probe = {
            let set = self.clients.read();
            let epoch = self.routing_epoch.load(Ordering::Acquire);
            match set.pick_target_handles(&dst) {
                None => Err(()),
                Some(handles) => {
                    let already_recorded = set.by_key.get(&src).is_none_or(|e| {
                        e.sent_to.contains(&dst) || e.sent_to.len() >= MAX_SENT_TO_TRACKED
                    });
                    let can_cache = set
                        .by_key
                        .get(&src)
                        .is_some_and(|e| e.sent_to.contains(&dst));
                    Ok((handles, epoch, already_recorded, can_cache))
                }
            }
        };

        let resolved = match read_probe {
            Err(()) => None,
            Ok((handles, epoch, true, can_cache)) => {
                if can_cache {
                    cache.insert(dst, epoch, handles.clone());
                }
                Some(handles)
            }
            Ok(_) => {
                let mut set = self.clients.write();
                let handles = set.pick_target_handles(&dst);
                let mut recorded = false;
                if handles.is_some()
                    && let Some(src_entry) = set.by_key.get_mut(&src)
                {
                    if src_entry.sent_to.contains(&dst) {
                        recorded = true;
                    } else if src_entry.sent_to.len() < MAX_SENT_TO_TRACKED {
                        src_entry.sent_to.insert(dst);
                        recorded = true;
                    }
                }
                let epoch = self.routing_epoch.load(Ordering::Acquire);
                if recorded && let Some(ref h) = handles {
                    cache.insert(dst, epoch, h.clone());
                }
                handles
            }
        };

        if let Some(handles) = resolved {
            handles.enqueue(src, src_open_ip_bucket, is_disco, data);
            return false;
        }

        drop(src_ctrl_tx.try_send(ControlFrame::PeerGone {
            key: dst,
            reason: PeerGoneReason::NotHere,
        }));
        false
    }

    #[cfg(test)]
    pub(super) fn preauth_rates_len(&self) -> usize {
        self.preauth_rates.lock().unwrap().len()
    }

    fn preauth_rate_key_and_caps(peer_ip: IpAddr) -> Option<(PreauthRateKey, u64, u64)> {
        let canon = peer_ip.to_canonical();
        if canon.is_loopback() {
            return None;
        }
        Some(match canon {
            IpAddr::V4(v4) => (
                PreauthRateKey::V4(v4.octets()),
                PREAUTH_V4_BURST_MT,
                PREAUTH_V4_REFILL_PER_SEC,
            ),
            IpAddr::V6(v6) => {
                let mut s48 = [0u8; 6];
                s48.copy_from_slice(&v6.octets()[..6]);
                (
                    PreauthRateKey::V6Slash48(s48),
                    PREAUTH_V6_S48_BURST_MT,
                    PREAUTH_V6_S48_REFILL_PER_SEC,
                )
            }
        })
    }

    pub(super) fn allow_preauth_accept(&self, peer_ip: IpAddr, now: std::time::Instant) -> bool {
        let Some((key, burst_mt, refill_per_sec)) = Self::preauth_rate_key_and_caps(peer_ip) else {
            return true;
        };
        let mut map = self
            .preauth_rates
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if map.len() >= PREAUTH_MAX_RATE_BUCKETS && !map.contains_key(&key) {
            map.retain(|_, (_, last)| now.saturating_duration_since(*last) < PREAUTH_RATE_IDLE_TTL);
            if map.len() >= PREAUTH_MAX_RATE_BUCKETS {
                Self::evict_oldest_preauth_bucket(&mut map);
            }
        }
        let entry = map.entry(key).or_insert((burst_mt, now));
        let raw_ms = now.saturating_duration_since(entry.1).as_millis();
        let elapsed_ms = raw_ms.min(60_000) as u64;
        if elapsed_ms > 0 {
            let added = elapsed_ms.saturating_mul(refill_per_sec);
            entry.0 = entry.0.saturating_add(added).min(burst_mt);
            if entry.0 >= burst_mt || raw_ms >= 60_000 {
                entry.1 = now;
            } else {
                entry.1 += Duration::from_millis(elapsed_ms);
            }
        }
        if entry.0 < 1_000 {
            return false;
        }
        entry.0 -= 1_000;
        true
    }

    pub(super) fn refund_preauth_accept(&self, peer_ip: IpAddr) {
        let Some((key, burst_mt, _)) = Self::preauth_rate_key_and_caps(peer_ip) else {
            return;
        };
        let mut map = self
            .preauth_rates
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = map.get_mut(&key) {
            entry.0 = entry.0.saturating_add(1_000).min(burst_mt);
        }
    }

    fn evict_oldest_preauth_bucket(map: &mut HashMap<PreauthRateKey, (u64, std::time::Instant)>) {
        if let Some(oldest) = map
            .iter()
            .min_by_key(|(_, (_, last))| *last)
            .map(|(&k, _)| k)
        {
            map.remove(&oldest);
        }
    }

    pub(crate) fn is_v6_slash48_handshake_hard_full(&self, peer_ip: IpAddr) -> bool {
        let is_loopback = peer_ip.to_canonical().is_loopback();
        if is_loopback {
            return false;
        }
        let Some(s48) = ipv6_slash48_bucket(handshake_rate_bucket(peer_ip)) else {
            return false;
        };
        let g = self
            .hs_pool
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.slash48_hard_counts.get(&s48).copied().unwrap_or(0)
            >= MAX_HARD_HANDSHAKES_PER_IPV6_SLASH48
    }

    pub(crate) fn try_acquire_handshake_slot_result(
        self: &Arc<Self>,
        peer_ip: IpAddr,
        now: std::time::Instant,
    ) -> Result<(DerpHsSlotGuard, DerpHsCancelRx), bool> {
        // Returns `Err(true)` when caller's own per-`/48` hard cap rejected (no refund),
        // and `Err(false)` when global pool saturation / grace window rejected (refund allowed).
        let is_loopback = peer_ip.to_canonical().is_loopback();
        let bucket = handshake_rate_bucket(peer_ip);
        let incoming_s48 = ipv6_slash48_bucket(bucket);
        let hard_s48 = if !is_loopback { incoming_s48 } else { None };
        let hard_permit = match Arc::clone(&self.handshake_hard_sem).try_acquire_owned() {
            Ok(p) => p,
            Err(_) => return Err(false),
        };
        let (slot_id, cancel_rx, evicted_tx) = {
            let mut g = self
                .hs_pool
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(s48) = hard_s48
                && g.slash48_hard_counts.get(&s48).copied().unwrap_or(0)
                    >= MAX_HARD_HANDSHAKES_PER_IPV6_SLASH48
            {
                return Err(true);
            }
            let mut victim_cancel = None;
            let caller_s48_full = !is_loopback
                && incoming_s48.is_some_and(|s48| {
                    g.slash48_counts.get(&s48).copied().unwrap_or(0)
                        >= MAX_HANDSHAKES_PER_IPV6_SLASH48
                });
            if caller_s48_full || g.slots.len() >= MAX_TLS_HANDSHAKES {
                let caller_s48_victim = if caller_s48_full {
                    g.slots.iter().find_map(|(&id, entry)| {
                        (!entry.is_loopback && ipv6_slash48_bucket(entry.bucket) == incoming_s48)
                            .then_some(id)
                    })
                } else {
                    None
                };
                let over_s48_non_loop = caller_s48_victim.or_else(|| {
                    g.slots.iter().find_map(|(&id, entry)| {
                        (!entry.is_loopback
                            && ipv6_slash48_bucket(entry.bucket).is_some_and(|s48| {
                                g.slash48_counts.get(&s48).copied().unwrap_or(0)
                                    >= MAX_HANDSHAKES_PER_IPV6_SLASH48
                            }))
                        .then_some(id)
                    })
                });
                let multi_non_loop = over_s48_non_loop.or_else(|| {
                    g.slots
                        .iter()
                        .filter_map(|(&id, entry)| {
                            if entry.is_loopback {
                                return None;
                            }
                            let b_cnt = g.bucket_counts.get(&entry.bucket).copied().unwrap_or(0);
                            let s48_cnt = ipv6_slash48_bucket(entry.bucket)
                                .and_then(|s48| g.slash48_counts.get(&s48).copied())
                                .unwrap_or(0);
                            let group_cnt = b_cnt.max(s48_cnt);
                            (group_cnt > 1).then_some((group_cnt, id))
                        })
                        .max_by_key(|&(cnt, id)| (cnt, std::cmp::Reverse(id)))
                        .map(|(_, id)| id)
                });
                let multi_any = multi_non_loop.or_else(|| {
                    g.slots.iter().find_map(|(&id, entry)| {
                        (g.bucket_counts.get(&entry.bucket).copied().unwrap_or(0) > 1).then_some(id)
                    })
                });
                let aged_non_loop = multi_any.or_else(|| {
                    g.slots.iter().find_map(|(&id, entry)| {
                        (!entry.is_loopback
                            && now.saturating_duration_since(entry.inserted_at)
                                >= MIN_HANDSHAKE_EVICT_GRACE)
                            .then_some(id)
                    })
                });
                let aged_any = aged_non_loop.or_else(|| {
                    g.slots.iter().find_map(|(&id, entry)| {
                        (now.saturating_duration_since(entry.inserted_at)
                            >= MIN_HANDSHAKE_EVICT_GRACE)
                            .then_some(id)
                    })
                });
                let loopback_emergency = if aged_any.is_none() && is_loopback {
                    g.slots
                        .iter()
                        .find_map(|(&id, entry)| (!entry.is_loopback).then_some(id))
                        .or_else(|| g.slots.keys().next().copied())
                } else {
                    None
                };
                let Some(vid) = aged_any.or(loopback_emergency) else {
                    return Err(false);
                };
                if let Some(evicted) = g.slots.remove(&vid) {
                    if let Some(cnt) = g.bucket_counts.get_mut(&evicted.bucket) {
                        *cnt = cnt.saturating_sub(1);
                        if *cnt == 0 {
                            g.bucket_counts.remove(&evicted.bucket);
                        }
                    }
                    if let Some(s48) = ipv6_slash48_bucket(evicted.bucket)
                        && let Some(cnt) = g.slash48_counts.get_mut(&s48)
                    {
                        *cnt = cnt.saturating_sub(1);
                        if *cnt == 0 {
                            g.slash48_counts.remove(&s48);
                        }
                    }
                    victim_cancel = Some(evicted.cancel_tx);
                }
            }
            let id = g.next_id;
            g.next_id = g.next_id.wrapping_add(1);
            let (cancel_tx, cancel_rx) = watch::channel(false);
            g.slots.insert(
                id,
                DerpHsSlotEntry {
                    bucket,
                    is_loopback,
                    inserted_at: now,
                    cancel_tx,
                },
            );
            *g.bucket_counts.entry(bucket).or_insert(0) += 1;
            if let Some(s48) = incoming_s48 {
                *g.slash48_counts.entry(s48).or_insert(0) += 1;
            }
            if let Some(s48) = hard_s48 {
                *g.slash48_hard_counts.entry(s48).or_insert(0) += 1;
            }
            (id, cancel_rx, victim_cancel)
        };
        if let Some(tx) = evicted_tx {
            tx.send_replace(true);
        }
        Ok((
            DerpHsSlotGuard {
                state: Arc::clone(self),
                slot_id,
                hard_s48,
                _hard_permit: hard_permit,
            },
            DerpHsCancelRx(cancel_rx),
        ))
    }

    #[cfg(test)]
    pub(crate) fn try_acquire_handshake_slot_at(
        self: &Arc<Self>,
        peer_ip: IpAddr,
        now: std::time::Instant,
    ) -> Option<(DerpHsSlotGuard, DerpHsCancelRx)> {
        self.try_acquire_handshake_slot_result(peer_ip, now).ok()
    }

    fn note_ip_handshake_drop(&self, peer_addr: SocketAddr) {
        let total_drops = self.ip_handshake_drops.fetch_add(1, Ordering::Relaxed) + 1;
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let prev_secs = self.last_ip_drop_warn_secs.load(Ordering::Relaxed);
        if now_secs >= prev_secs.saturating_add(IP_HANDSHAKE_WARN_INTERVAL_SECS)
            && self
                .last_ip_drop_warn_secs
                .compare_exchange(prev_secs, now_secs, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            tracing::warn!(
                client_ip = %peer_addr.ip(),
                limit = MAX_HANDSHAKES_PER_IP,
                total_drops,
                "DERP per-IP concurrent handshake cap reached (possible shared-NAT reconnect burst or flood)"
            );
        } else {
            tracing::debug!(
                %peer_addr,
                limit = MAX_HANDSHAKES_PER_IP,
                total_drops,
                "DERP per-IP handshake limit reached, dropping connection"
            );
        }
    }

    fn try_acquire_ip_handshake(self: &Arc<Self>, ip: IpAddr) -> Option<IpHandshakeGuard> {
        let bucket = handshake_rate_bucket(ip);
        let mut map = self
            .ip_handshakes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let count = map.entry(bucket).or_insert(0);
        if *count >= MAX_HANDSHAKES_PER_IP {
            return None;
        }
        *count += 1;
        Some(IpHandshakeGuard {
            state: Arc::clone(self),
            ip: bucket,
        })
    }

    fn alloc_conn_id(&self) -> u64 {
        self.next_conn_id.fetch_add(1, Ordering::Relaxed)
    }

    pub(crate) fn evict_unauthorized(&self) -> usize {
        let mut set = self.clients.write();
        set.evict_where("revoked from authorized-keys-file", |k| {
            !self.verifier.check_static(k)
        })
    }

    pub(crate) fn connected_keys(&self) -> Vec<NodePublicKey> {
        let mut keys: Vec<NodePublicKey> = {
            let set = self.clients.read();
            set.by_key.keys().copied().collect()
        };
        keys.sort_unstable_by_key(NodePublicKey::to_bytes);
        if keys.len() > 1 {
            let offset = self
                .recheck_cursor
                .load(std::sync::atomic::Ordering::Relaxed)
                % keys.len();
            keys.rotate_left(offset);
        }
        keys
    }

    pub(crate) fn evict_keys(&self, revoked: &[NodePublicKey], reason: &'static str) -> usize {
        if revoked.is_empty() {
            return 0;
        }
        let mut set = self.clients.write();
        set.evict_where(reason, |k| revoked.contains(k))
    }
}

pub(crate) async fn run_accept_loop(
    listener: TcpListener,
    tls_acceptor: TlsAcceptor,
    state: Arc<DerpServerState>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        let (tcp, peer_addr) = tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    return;
                }
                continue;
            }
            res = listener.accept() => match res {
                Ok(v) => v,
                Err(err) => {
                    tracing::debug!(error = %err, "DERP TCP accept error");
                    tokio::select! {
                        _ = shutdown_rx.changed() => {
                            if *shutdown_rx.borrow() {
                                return;
                            }
                        }
                        () = tokio::time::sleep(Duration::from_millis(50)) => {}
                    }
                    continue;
                }
            }
        };

        let Some(ip_permit) = state.try_acquire_ip_handshake(peer_addr.ip()) else {
            state.note_ip_handshake_drop(peer_addr);
            drop(tcp);
            continue;
        };
        if state.is_v6_slash48_handshake_hard_full(peer_addr.ip()) {
            tracing::debug!(%peer_addr, "DERP per-/48 hard handshake cap reached, dropping connection");
            drop(ip_permit);
            drop(tcp);
            continue;
        }
        if !state.allow_preauth_accept(peer_addr.ip(), std::time::Instant::now()) {
            tracing::debug!(%peer_addr, "DERP pre-auth rate limit reached, dropping connection");
            drop(ip_permit);
            drop(tcp);
            continue;
        }
        let (hs_permit, hs_cancel_rx) = match state
            .try_acquire_handshake_slot_result(peer_addr.ip(), std::time::Instant::now())
        {
            Ok(pair) => pair,
            Err(per_prefix_full) => {
                if !per_prefix_full {
                    state.refund_preauth_accept(peer_addr.ip());
                }
                tracing::debug!(%peer_addr, per_prefix_full, "DERP handshake pool rejected connection");
                drop(ip_permit);
                drop(tcp);
                continue;
            }
        };

        drop(tcp.set_nodelay(true));
        let tcp = match configure_derp_tcp_keepalive(tcp) {
            Ok(t) => t,
            Err(err) => {
                state.refund_preauth_accept(peer_addr.ip());
                tracing::debug!(%peer_addr, error = %err, "failed to configure DERP TCP keepalive");
                continue;
            }
        };
        let acceptor = tls_acceptor.clone();
        let st = Arc::clone(&state);
        let conn_shutdown = shutdown_rx.clone();

        tokio::spawn(async move {
            handle_tcp_conn(
                tcp,
                peer_addr,
                acceptor,
                st,
                hs_permit,
                hs_cancel_rx,
                ip_permit,
                conn_shutdown,
            )
            .await;
        });
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_tcp_conn(
    tcp: TcpStream,
    peer_addr: SocketAddr,
    tls_acceptor: TlsAcceptor,
    state: Arc<DerpServerState>,
    hs_permit: DerpHsSlotGuard,
    mut hs_cancel_rx: DerpHsCancelRx,
    ip_permit: IpHandshakeGuard,
    shutdown_rx: watch::Receiver<bool>,
) {
    let now = tokio::time::Instant::now();
    let tls_deadline = now + TLS_ACCEPT_TIMEOUT;
    let handshake_deadline = now + HANDSHAKE_TIMEOUT;
    let upgraded = tokio::select! {
        _ = hs_cancel_rx.cancelled() => {
            tracing::debug!(%peer_addr, "evicted stalled DERP pre-auth connection under handshake pool pressure");
            drop((hs_permit, ip_permit));
            return;
        }
        res = tokio::time::timeout_at(handshake_deadline, async {
            let tls = tokio::time::timeout_at(tls_deadline, tls_acceptor.accept(tcp))
                .await
                .map_err(|_| DerperError::Protocol("TLS ClientHello/handshake timed out".to_owned()))?
                .map_err(|source| DerperError::Io {
                    context: "TLS accept",
                    source,
                })?;
            handle_http_connection(tls).await
        }) => match res {
            Ok(Ok(HttpAction::UpgradedDerp(stream))) => *stream,
            Ok(Ok(HttpAction::Served)) => {
                drop((hs_permit, ip_permit));
                return;
            }
            Ok(Err(err)) => {
                tracing::debug!(%peer_addr, error = %err, "DERP TLS/HTTP connection closed");
                drop((hs_permit, ip_permit));
                return;
            }
            Err(_) => {
                tracing::debug!(%peer_addr, "DERP TLS/HTTP handshake timed out");
                drop((hs_permit, ip_permit));
                return;
            }
        }
    };

    let (rd, wr) = tokio::io::split(upgraded);
    let mut fr = FramedRead::new(
        rd,
        ServerCodec::pre_auth(32 + 24 + MAX_CLIENT_INFO_CIPHERTEXT),
    );
    let mut fw = FramedWrite::new(wr, Codec);

    // Keep pre-auth permits held through ClientInfo authentication under the same total
    // `handshake_deadline` so stalled clients cannot double-hold slots across two 10s timers.
    let verify_gen = state.verifier.current_generation();
    let (client_key, can_ack_pings) = tokio::select! {
        _ = hs_cancel_rx.cancelled() => {
            tracing::debug!(%peer_addr, "evicted stalled DERP ClientInfo handshake under pool pressure");
            drop((hs_permit, ip_permit));
            return;
        }
        res = tokio::time::timeout_at(
            handshake_deadline,
            perform_derp_handshake(&mut fr, &mut fw, &state, peer_addr.ip()),
        ) => match res {
            Ok(Ok(pair)) => pair,
            Ok(Err(err)) => {
                tracing::debug!(%peer_addr, error = %err, "DERP handshake rejected");
                drop((hs_permit, ip_permit));
                return;
            }
            Err(_) => {
                tracing::debug!(%peer_addr, "DERP handshake timed out");
                drop((hs_permit, ip_permit));
                return;
            }
        }
    };

    fr.decoder_mut().enter_established();
    drop((hs_permit, ip_permit));

    let open_ip_bucket = (!state.verifier.is_configured()
        && !peer_addr.ip().to_canonical().is_loopback())
    .then(|| {
        (
            handshake_rate_bucket(peer_addr.ip()),
            ipv6_slash48_bucket(peer_addr.ip()),
        )
    });
    if let Some((ip_b, s48)) = open_ip_bucket {
        let set = state.clients.read();
        if !set.open_cap_allows(ip_b, s48) {
            tracing::warn!(%peer_addr, %client_key, "open DERP per-IP/prefix session cap reached, rejecting client");
            return;
        }
    }

    let acquire_res = {
        let mut set = state.clients.write();
        if let Some((ip_b, s48)) = open_ip_bucket
            && !set.open_cap_allows(ip_b, s48)
        {
            tracing::warn!(%peer_addr, %client_key, "open DERP per-IP/prefix session cap reached, rejecting client");
            return;
        }
        // Reserve open-mode IP/prefix capacity atomically BEFORE evicting duplicate sessions so
        // concurrent handshakes at `cap - 1` cannot trigger excess evictions (`Red-Team 1 #7`).
        set.inc_open_counts(open_ip_bucket);
        let open_guard = PendingOpenCountGuard {
            state: Arc::clone(&state),
            open_ip_bucket,
            armed: open_ip_bucket.is_some(),
        };
        match Arc::clone(&state.client_sem).try_acquire_owned() {
            Ok(p) => {
                set.begin_pending_handoff(client_key);
                Ok((
                    p,
                    PendingHandoffGuard {
                        state: Arc::clone(&state),
                        key: client_key,
                        armed: true,
                    },
                    open_guard,
                ))
            }
            Err(_) => {
                // Track in-flight handoffs per key atomically with `try_acquire_owned` so
                // concurrent handshakes from one key cannot fall through into
                // `evict_excess_duplicate_conn()` and kick other clients (`[M-02]`, `[M-01]`, `[L-02]`).
                let (active, prior_pending) = set.begin_pending_handoff(client_key);
                let rx = set.evict_oldest_for_key(&client_key).or_else(|| {
                    if active == 0 && prior_pending == 0 {
                        set.evict_excess_duplicate_conn()
                    } else {
                        None
                    }
                });
                Err((
                    rx,
                    PendingHandoffGuard {
                        state: Arc::clone(&state),
                        key: client_key,
                        armed: true,
                    },
                    open_guard,
                ))
            }
        }
    };
    let (client_permit, pending_guard, pending_open_guard) = match acquire_res {
        Ok(triple) => triple,
        Err((handoff_rx, pending_guard, pending_open_guard)) => {
            let permit = if let Some(rx) = handoff_rx {
                match tokio::time::timeout(Duration::from_millis(250), rx).await {
                    Ok(Ok(p)) => p,
                    _ => match Arc::clone(&state.client_sem).try_acquire_owned() {
                        Ok(p) => p,
                        Err(_) => {
                            tracing::warn!(%peer_addr, %client_key, "DERP max active clients reached, rejecting authenticated client");
                            return;
                        }
                    },
                }
            } else {
                tracing::warn!(%peer_addr, %client_key, "DERP max active clients reached, rejecting authenticated client");
                return;
            };
            (permit, pending_guard, pending_open_guard)
        }
    };

    run_derp_session(
        fr,
        fw,
        client_key,
        can_ack_pings,
        peer_addr,
        open_ip_bucket,
        state,
        verify_gen,
        client_permit,
        pending_guard,
        pending_open_guard,
        shutdown_rx,
    )
    .await;
}

fn configure_derp_tcp_keepalive(tcp: TcpStream) -> std::io::Result<TcpStream> {
    let std_tcp = tcp.into_std()?;
    let sock = Socket::from(std_tcp);
    let ka = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(60))
        .with_interval(Duration::from_secs(15));
    drop(sock.set_tcp_keepalive(&ka));
    let std_tcp: std::net::TcpStream = sock.into();
    std_tcp.set_nonblocking(true)?;
    TcpStream::from_std(std_tcp)
}

#[allow(clippy::too_many_arguments)]
async fn run_derp_session(
    mut fr: FramedRead<
        tokio::io::ReadHalf<PrefixedIo<tokio_rustls::server::TlsStream<TcpStream>>>,
        ServerCodec,
    >,
    mut fw: FramedWrite<
        tokio::io::WriteHalf<PrefixedIo<tokio_rustls::server::TlsStream<TcpStream>>>,
        Codec,
    >,
    client_key: NodePublicKey,
    can_ack_pings: bool,
    peer_addr: SocketAddr,
    open_ip_bucket: Option<(IpAddr, Option<[u8; 6]>)>,
    state: Arc<DerpServerState>,
    mut verified_gen: u64,
    client_permit: OwnedSemaphorePermit,
    mut pending_guard: PendingHandoffGuard,
    mut pending_open_guard: PendingOpenCountGuard,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let conn_id = state.alloc_conn_id();
    let (send_tx, mut send_rx) = mpsc::channel::<OutboundPacket>(DATA_QUEUE_CAP);
    let (disco_tx, mut disco_rx) = mpsc::channel::<OutboundPacket>(DISCO_QUEUE_CAP);
    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<ControlFrame>(CTRL_QUEUE_CAP);
    let (evict_tx, mut evict_rx) = watch::channel::<Option<&'static str>>(None);
    let permit_handoff = Arc::new(Mutex::new(None));

    // Close the `SIGHUP` revocation race (`L-1`/`L-04`): if a reload bumped `verifier` generation
    // after `perform_derp_handshake` verified `client_key` and before registering in `clients`,
    // re-verify `verify-socket` bypassing cache before admitting the session.
    for _ in 0..2 {
        if !state.verifier.has_verify_socket()
            || state.verifier.current_generation() == verified_gen
        {
            break;
        }
        verified_gen = state.verifier.current_generation();
        if state.verifier.verify_peer(client_key, true).await
            != super::verify::VerifyOutcome::Admitted
        {
            tracing::debug!(%peer_addr, %client_key, "DERP client revoked on SIGHUP before session registration");
            return;
        }
    }

    {
        let mut set = state.clients.write();
        if !state.verifier.check_static(&client_key) {
            tracing::debug!(%peer_addr, %client_key, "DERP client revoked before session registration");
            return;
        }
        if state.verifier.has_verify_socket() && state.verifier.current_generation() != verified_gen
        {
            tracing::debug!(%peer_addr, %client_key, "concurrent SIGHUP during DERP session registration; failing closed");
            return;
        }
        set.register_reserved(
            client_key,
            ClientHandle {
                conn_id,
                is_preferred: false,
                open_ip_bucket,
                send_tx,
                disco_tx,
                data_inflight: InflightTracker::new(),
                disco_inflight: InflightTracker::new(),
                ctrl_tx: ctrl_tx.clone(),
                evict_tx,
                permit_handoff: Arc::clone(&permit_handoff),
            },
        );
        pending_open_guard.disarm();
        pending_guard.disarm_locked(&mut set);
    }

    tracing::debug!(%peer_addr, %client_key, conn_id, "DERP client connected");

    let (writer_done_tx, mut writer_done_rx) = watch::channel(false);
    let write_handle = tokio::spawn(async move {
        struct WriterExitGuard(watch::Sender<bool>);
        impl Drop for WriterExitGuard {
            fn drop(&mut self) {
                let _ = self.0.send(true);
            }
        }
        let _exit_guard = WriterExitGuard(writer_done_tx);

        let mut keepalive = tokio::time::interval(KEEPALIVE_INTERVAL);
        keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        keepalive.tick().await;

        let mut disco_streak: u8 = 0;
        loop {
            let next = if disco_streak >= MAX_DISCO_WRITE_STREAK {
                if let Ok(c) = ctrl_rx.try_recv() {
                    NextWrite::Ctrl(c)
                } else if let Ok(p) = send_rx.try_recv() {
                    disco_streak = 0;
                    NextWrite::Data(p)
                } else {
                    tokio::select! {
                        biased;
                        maybe_ctrl = ctrl_rx.recv() => match maybe_ctrl {
                            Some(c) => NextWrite::Ctrl(c),
                            None => NextWrite::Closed,
                        },
                        _ = keepalive.tick() => NextWrite::KeepAlive,
                        maybe_data = send_rx.recv() => match maybe_data {
                            Some(p) => {
                                disco_streak = 0;
                                NextWrite::Data(p)
                            }
                            None => NextWrite::Closed,
                        },
                        maybe_disco = disco_rx.recv() => match maybe_disco {
                            Some(p) => {
                                disco_streak = disco_streak.saturating_add(1);
                                NextWrite::Disco(p)
                            }
                            None => NextWrite::Closed,
                        },
                    }
                }
            } else {
                tokio::select! {
                    biased;
                    maybe_ctrl = ctrl_rx.recv() => match maybe_ctrl {
                        Some(c) => NextWrite::Ctrl(c),
                        None => NextWrite::Closed,
                    },
                    _ = keepalive.tick() => NextWrite::KeepAlive,
                    maybe_disco = disco_rx.recv() => match maybe_disco {
                        Some(p) => {
                            disco_streak = disco_streak.saturating_add(1);
                            NextWrite::Disco(p)
                        }
                        None => NextWrite::Closed,
                    },
                    maybe_data = send_rx.recv() => match maybe_data {
                        Some(p) => {
                            disco_streak = 0;
                            NextWrite::Data(p)
                        }
                        None => NextWrite::Closed,
                    },
                }
            };

            let write_res = tokio::time::timeout(
                WRITE_TIMEOUT,
                write_coalesced_derp_batch(
                    &mut fw,
                    next,
                    &mut disco_streak,
                    &mut ctrl_rx,
                    &mut disco_rx,
                    &mut send_rx,
                ),
            )
            .await;

            match write_res {
                Ok(Ok(true)) => {}
                Ok(Ok(false)) => return,
                Ok(Err(_)) | Err(_) => return,
            }
        }
    });

    struct ClientSessionGuard {
        state: Arc<DerpServerState>,
        client_key: NodePublicKey,
        conn_id: u64,
        write_handle: Option<tokio::task::JoinHandle<()>>,
        client_permit: Option<OwnedSemaphorePermit>,
        permit_handoff: Arc<Mutex<Option<tokio::sync::oneshot::Sender<OwnedSemaphorePermit>>>>,
    }

    impl Drop for ClientSessionGuard {
        fn drop(&mut self) {
            {
                let mut set = self.state.clients.write();
                set.unregister(self.client_key, self.conn_id);
            }
            if let Some(handle) = self.write_handle.take() {
                handle.abort();
            }
            if let Some(permit) = self.client_permit.take()
                && let Some(tx) = self
                    .permit_handoff
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take()
            {
                drop(tx.send(permit));
            }
        }
    }

    let mut session_guard = ClientSessionGuard {
        state: Arc::clone(&state),
        client_key,
        conn_id,
        write_handle: Some(write_handle),
        client_permit: Some(client_permit),
        permit_handoff,
    };

    let mut awaiting_ping_ack = false;
    let mut ping_seq = 0u64;
    let mut last_preferred: Option<bool> = None;
    let mut route_cache = RouteCache::default();
    let mut ctrl_bucket = (64_000u64, std::time::Instant::now());
    let mut conn_disco_rate = (DERP_DISCO_TX_BURST_MT, std::time::Instant::now());
    let mut conn_pkt_rate = (DERP_CONN_PKT_BURST_MT, std::time::Instant::now());
    let mut conn_data_rate = (DERP_DATA_TX_BURST_BYTES, std::time::Instant::now());

    loop {
        let read_wait = async {
            if can_ack_pings {
                let wait_dur = if awaiting_ping_ack {
                    SERVER_PING_ACK_TIMEOUT
                } else {
                    CLIENT_IDLE_TIMEOUT
                };
                tokio::time::timeout(wait_dur, fr.next()).await
            } else {
                // Clients declaring `CanAckPings: false` (e.g. standby leaf DERP sessions that do
                // not echo server `Ping`s) legitimately send zero frames while idle (`[M-05]`);
                // dead half-open peers are detected by `WRITE_TIMEOUT` on the 30s server
                // `KeepAlive` stream plus OS TCP keepalive probes.
                Ok(fr.next().await)
            }
        };

        let frame_res = tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            _ = evict_rx.changed() => {
                let reason = (*evict_rx.borrow()).unwrap_or("session evicted");
                tracing::debug!(%client_key, conn_id, reason, "DERP session evicted");
                break;
            }
            _ = writer_done_rx.changed() => {
                tracing::debug!(%client_key, conn_id, "DERP writer exited; closing session");
                break;
            }
            res = read_wait => res,
        };

        let owned = match frame_res {
            Ok(Some(Ok(frame))) => {
                awaiting_ping_ack = false;
                frame
            }
            Ok(Some(Err(err))) => {
                tracing::debug!(%client_key, error = %err, "DERP client read error");
                break;
            }
            Ok(None) => break,
            Err(_) => {
                if !awaiting_ping_ack {
                    ping_seq = ping_seq.wrapping_add(1);
                    if ctrl_tx
                        .try_send(ControlFrame::ServerPing(ping_seq.to_be_bytes()))
                        .is_ok()
                    {
                        awaiting_ping_ack = true;
                        continue;
                    }
                }
                tracing::debug!(%client_key, "DERP client missed server Ping liveness probe");
                break;
            }
        };

        let f = owned.get();
        let now_ctrl = std::time::Instant::now();
        let (skipped_frames, skipped_bytes) = fr.decoder_mut().take_skipped_unknown();
        if skipped_frames > 0 {
            let cost = (skipped_frames as u64).saturating_mul(1_000);
            refill_disco_bucket_mt(&mut ctrl_bucket, 64_000, 16, now_ctrl);
            refill_bucket(
                &mut conn_data_rate,
                DERP_DATA_TX_BURST_BYTES,
                DERP_DATA_TX_BYTES_PER_SEC,
                now_ctrl,
            );
            if ctrl_bucket.0 < cost || conn_data_rate.0 < skipped_bytes as u64 {
                tracing::debug!(%client_key, conn_id, skipped_frames, skipped_bytes, "closing DERP session: unknown-frame budget exceeded");
                break;
            }
            ctrl_bucket.0 -= cost;
            conn_data_rate.0 -= skipped_bytes as u64;
        }
        #[allow(deprecated)]
        match f.header.typ {
            FrameType::SendPacket => {
                if owned.raw_body.len() <= 32 {
                    if !refill_and_take_disco_tx_rate(&mut ctrl_bucket, 64_000, 16, now_ctrl) {
                        tracing::debug!(%client_key, conn_id, "closing DERP session: control-frame flood");
                        break;
                    }
                    continue;
                }
                if let Some((hdr, _)) = f.as_type::<SendPacket>() {
                    let raw_payload = &owned.raw_body[32..];
                    let is_disco = raw_payload.len() <= MAX_PRIORITY_DISCO_BYTES
                        && is_disco_message(raw_payload);
                    let mut throttled = !refill_and_take_disco_tx_rate(
                        &mut conn_pkt_rate,
                        DERP_CONN_PKT_BURST_MT,
                        DERP_CONN_PKT_REFILL_PER_SEC,
                        now_ctrl,
                    );
                    if !throttled && is_disco {
                        throttled = !refill_and_take_disco_tx_rate(
                            &mut conn_disco_rate,
                            DERP_DISCO_TX_BURST_MT,
                            DERP_DISCO_TX_REFILL_PER_SEC,
                            now_ctrl,
                        );
                    } else if !throttled {
                        let billed = (raw_payload.len() as u64)
                            .saturating_add(DERP_DATA_MIN_FRAME_BYTES)
                            .max(DERP_DATA_MIN_FRAME_BYTES);
                        refill_bucket(
                            &mut conn_data_rate,
                            DERP_DATA_TX_BURST_BYTES,
                            DERP_DATA_TX_BYTES_PER_SEC,
                            now_ctrl,
                        );
                        if conn_data_rate.0 < billed {
                            throttled = true;
                        } else {
                            conn_data_rate.0 -= billed;
                        }
                    }
                    if !throttled {
                        throttled = state.route_packet_cached(
                            client_key,
                            open_ip_bucket,
                            &ctrl_tx,
                            &mut route_cache,
                            hdr.dest,
                            raw_payload,
                        );
                    }
                    if throttled {
                        let stop = tokio::select! {
                            biased;
                            changed = shutdown_rx.changed() => changed.is_err() || *shutdown_rx.borrow(),
                            _ = evict_rx.changed() => true,
                            _ = writer_done_rx.changed() => true,
                            () = tokio::time::sleep(Duration::from_millis(10)) => false,
                        };
                        if stop {
                            break;
                        }
                    }
                }
            }
            FrameType::NotePreferred => {
                if !refill_and_take_disco_tx_rate(&mut ctrl_bucket, 64_000, 16, now_ctrl) {
                    tracing::debug!(%client_key, conn_id, "closing DERP session: NotePreferred flood");
                    break;
                }
                if owned.raw_body.len() != 1 {
                    tracing::debug!(%client_key, conn_id, len = owned.raw_body.len(), "closing DERP session: invalid NotePreferred length");
                    break;
                }
                if let Some((np, _)) = f.as_type::<NotePreferred>() {
                    let is_home = np.is_home != 0;
                    if last_preferred == Some(is_home) {
                        continue;
                    }
                    last_preferred = Some(is_home);
                    state.set_client_preferred(client_key, conn_id, is_home);
                }
            }
            FrameType::Ping => {
                if !refill_and_take_disco_tx_rate(&mut ctrl_bucket, 64_000, 16, now_ctrl) {
                    tracing::debug!(%client_key, conn_id, "closing DERP session: Ping flood");
                    break;
                }
                if owned.raw_body.len() != 8 {
                    tracing::debug!(%client_key, conn_id, len = owned.raw_body.len(), "closing DERP session: invalid Ping length");
                    break;
                }
                if let Some((ping, _)) = f.as_type::<Ping>() {
                    drop(ctrl_tx.try_send(ControlFrame::Pong(ping.payload)));
                }
            }
            FrameType::Pong | FrameType::KeepAlive => {
                if !refill_and_take_disco_tx_rate(&mut ctrl_bucket, 64_000, 16, now_ctrl) {
                    tracing::debug!(%client_key, conn_id, "closing DERP session: Pong/KeepAlive flood");
                    break;
                }
                let expected = if f.header.typ == FrameType::Pong {
                    8
                } else {
                    0
                };
                if owned.raw_body.len() != expected {
                    tracing::debug!(%client_key, conn_id, typ = ?f.header.typ, len = owned.raw_body.len(), "closing DERP session: invalid control frame length");
                    break;
                }
            }
            _ => {
                if !refill_and_take_disco_tx_rate(&mut ctrl_bucket, 64_000, 16, now_ctrl) {
                    tracing::debug!(%client_key, conn_id, "closing DERP session: unknown-frame flood");
                    break;
                }
                tracing::trace!(%client_key, typ = ?f.header.typ, "ignoring client frame type");
            }
        }
    }

    drop(ctrl_tx);
    if let Some(handle) = session_guard.write_handle.take() {
        handle.abort();
        drop(handle.await);
    }
    drop(session_guard);
    tracing::debug!(%peer_addr, %client_key, conn_id, "DERP client disconnected");
}

enum NextWrite {
    Ctrl(ControlFrame),
    Disco(OutboundPacket),
    Data(OutboundPacket),
    KeepAlive,
    Closed,
}

async fn feed_derp_write<W>(
    fw: &mut FramedWrite<W, Codec>,
    item: NextWrite,
) -> std::io::Result<Option<usize>>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    match item {
        NextWrite::Ctrl(ControlFrame::ServerPing(payload)) => {
            let body = Ping { payload };
            let raw = RawFrame::from_body(&body, 0).map_err(std::io::Error::other)?;
            fw.feed((raw, &[][..])).await?;
            Ok(Some(5 + 8))
        }
        NextWrite::Ctrl(ControlFrame::Pong(payload)) => {
            let body = Pong { payload };
            let raw = RawFrame::from_body(&body, 0).map_err(std::io::Error::other)?;
            fw.feed((raw, &[][..])).await?;
            Ok(Some(5 + 8))
        }
        NextWrite::Ctrl(ControlFrame::PeerGone { key, reason }) => {
            let body = PeerGone {
                key,
                raw_reason: reason.as_byte(),
            };
            let raw = RawFrame::from_body(&body, 0).map_err(std::io::Error::other)?;
            fw.feed((raw, &[][..])).await?;
            Ok(Some(5 + 33))
        }
        NextWrite::Disco(pkt) | NextWrite::Data(pkt) => {
            let body = RecvPacket { src: pkt.src };
            let len = pkt.data.len();
            let raw = RawFrame::from_body(&body, len).map_err(std::io::Error::other)?;
            fw.feed((raw, &pkt.data[..])).await?;
            Ok(Some(5 + 32 + len))
        }
        NextWrite::KeepAlive => {
            #[allow(deprecated)]
            let body = frame::KeepAlive;
            let raw = RawFrame::from_body(&body, 0).map_err(std::io::Error::other)?;
            fw.feed((raw, &[][..])).await?;
            Ok(Some(5))
        }
        NextWrite::Closed => Ok(None),
    }
}

fn try_pop_ready_write(
    disco_streak: &mut u8,
    ctrl_rx: &mut mpsc::Receiver<ControlFrame>,
    disco_rx: &mut mpsc::Receiver<OutboundPacket>,
    send_rx: &mut mpsc::Receiver<OutboundPacket>,
) -> Option<NextWrite> {
    if let Ok(c) = ctrl_rx.try_recv() {
        return Some(NextWrite::Ctrl(c));
    }
    if *disco_streak >= MAX_DISCO_WRITE_STREAK {
        if let Ok(p) = send_rx.try_recv() {
            *disco_streak = 0;
            return Some(NextWrite::Data(p));
        }
        if let Ok(p) = disco_rx.try_recv() {
            *disco_streak = disco_streak.saturating_add(1);
            return Some(NextWrite::Disco(p));
        }
    } else {
        if let Ok(p) = disco_rx.try_recv() {
            *disco_streak = disco_streak.saturating_add(1);
            return Some(NextWrite::Disco(p));
        }
        if let Ok(p) = send_rx.try_recv() {
            *disco_streak = 0;
            return Some(NextWrite::Data(p));
        }
    }
    None
}

async fn write_coalesced_derp_batch<W>(
    fw: &mut FramedWrite<W, Codec>,
    first: NextWrite,
    disco_streak: &mut u8,
    ctrl_rx: &mut mpsc::Receiver<ControlFrame>,
    disco_rx: &mut mpsc::Receiver<OutboundPacket>,
    send_rx: &mut mpsc::Receiver<OutboundPacket>,
) -> std::io::Result<bool>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    let Some(first_bytes) = feed_derp_write(fw, first).await? else {
        return Ok(false);
    };
    let mut frames = 1usize;
    let mut total_bytes = first_bytes;
    while frames < MAX_WRITE_COALESCE_FRAMES && total_bytes < MAX_WRITE_COALESCE_BYTES {
        let Some(next) = try_pop_ready_write(disco_streak, ctrl_rx, disco_rx, send_rx) else {
            break;
        };
        let Some(added) = feed_derp_write(fw, next).await? else {
            futures::SinkExt::<(RawFrame<'_>, &[u8])>::flush(fw).await?;
            return Ok(false);
        };
        frames += 1;
        total_bytes = total_bytes.saturating_add(added);
    }
    futures::SinkExt::<(RawFrame<'_>, &[u8])>::flush(fw).await?;
    Ok(true)
}

#[path = "rate.rs"]
mod rate;
use rate::*;

#[path = "handshake.rs"]
mod handshake;
pub(crate) use handshake::handshake_rate_bucket;
use handshake::perform_derp_handshake;

#[cfg(test)]
#[path = "server_tests.rs"]
mod rate_bucket_tests;
