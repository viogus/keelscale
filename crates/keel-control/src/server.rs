//! TS2021 outer HTTP/1.1 + TLS listener (`/health`, `/key`, `/ts2021` `Noise_IK` upgrade) and
//! inner authenticated HTTP/2 server (`/machine/register`, `/machine/map`, `/machine/ping-response`).

use std::{
    collections::{BTreeSet, HashMap},
    convert::Infallible,
    fs,
    io::{Read as _, Write as _},
    net::IpAddr,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::Bytes;
use futures::stream;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt as _, Full, Limited, StreamBody, combinators::BoxBody};
use hyper::body::{Frame, Incoming};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::{
    io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _},
    net::{TcpListener, TcpStream},
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch},
};
use tokio_rustls::TlsAcceptor;
use ts_keys::{MachineKeyPair, MachinePrivateKey, MachinePublicKey};
use zeroize::Zeroizing;

use crate::sys::{
    MAX_HANDSHAKES_PER_IP, MAX_SESSIONS_PER_IP, MAX_UNAUTH_H2_PER_IP, PrefixedIo,
    atomic_sibling_tmp_path, ensure_safe_key_parent,
};

use super::{
    state::{ControlState, MapReject, MapSessionGuard},
    wire::{
        MAX_CONTROL_RPC_BODY_BYTES, WireMapRequest, WireMapResponse, WireRegisterRequest,
        encode_map_frame,
    },
};

const MAX_KEY_FILE_BYTES: u64 = 1024;
pub const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_HTTP_HEADERS: usize = 64;
const MAX_KEEPALIVE_REQUESTS: usize = 16;
const MAX_PREAUTH_HANDSHAKES: usize = 256;
const MAX_UNAUTH_H2_SESSIONS: usize = 256;
pub const MAX_ACTIVE_NOISE_SESSIONS: usize = 1024;
const MAX_H2_STREAMS_PER_CONN: u32 = 8;
const MAX_TRACKED_IP_BUCKETS: usize = 4096;
const BUCKET_IDLE_TTL: Duration = Duration::from_secs(60);
const PREAUTH_BURST_PER_IP: u32 = 48;
const PREAUTH_REFILL_PER_SEC: u32 = 16;
const UNAUTH_H2_BURST_PER_IP: u32 = 16;
const UNAUTH_H2_REFILL_PER_SEC: u32 = 4;
const PREAUTH_TIMEOUT: Duration = Duration::from_secs(10);
pub const POST_UPGRADE_AUTH_TIMEOUT: Duration = Duration::from_secs(5);
const MAP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(50);
const BUCKET_WARN_INTERVAL_SECS: u64 = 10;

type RpcBody = BoxBody<Bytes, Infallible>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum IpBucket {
    V4([u8; 4]),
    V6Prefix64([u8; 8]),
}

impl IpBucket {
    fn from_ip(ip: IpAddr) -> Self {
        match ip.to_canonical() {
            IpAddr::V4(v4) => Self::V4(v4.octets()),
            IpAddr::V6(v6) => {
                let oct = v6.octets();
                let mut pfx = [0u8; 8];
                pfx.copy_from_slice(&oct[..8]);
                Self::V6Prefix64(pfx)
            }
        }
    }
}

struct BucketEntry {
    active: usize,
    millitokens: u64,
    last_refill: Instant,
}

#[derive(Default)]
struct HandshakeLimiterInner {
    per_bucket: HashMap<IpBucket, BucketEntry>,
    dropped_total: u64,
    last_warn: Option<Instant>,
}

pub(crate) struct HandshakeRateLimiter {
    limit: usize,
    max_millitokens: u64,
    refill_per_sec: u32,
    label: &'static str,
    inner: Mutex<HandshakeLimiterInner>,
}

pub(crate) struct BucketGuard {
    limiter: Arc<HandshakeRateLimiter>,
    bucket: IpBucket,
}

impl Drop for BucketGuard {
    fn drop(&mut self) {
        let mut g = self
            .limiter
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let remove_now = if let Some(entry) = g.per_bucket.get_mut(&self.bucket) {
            entry.active = entry.active.saturating_sub(1);
            entry.active == 0
                && (self.limiter.refill_per_sec == 0
                    || entry.millitokens >= self.limiter.max_millitokens)
        } else {
            false
        };
        if remove_now {
            g.per_bucket.remove(&self.bucket);
        }
    }
}

impl HandshakeRateLimiter {
    pub(crate) fn new(limit: usize, label: &'static str) -> Self {
        Self::with_token_bucket(limit, 0, 0, label)
    }

    pub(crate) fn with_token_bucket(
        limit: usize,
        burst: u32,
        refill_per_sec: u32,
        label: &'static str,
    ) -> Self {
        Self {
            limit,
            max_millitokens: u64::from(burst).saturating_mul(1000),
            refill_per_sec,
            label,
            inner: Mutex::new(HandshakeLimiterInner::default()),
        }
    }

    pub(crate) fn try_acquire(self: &Arc<Self>, peer_ip: IpAddr) -> Option<BucketGuard> {
        self.try_acquire_at(peer_ip, Instant::now())
    }

    pub(crate) fn try_acquire_at(
        self: &Arc<Self>,
        peer_ip: IpAddr,
        now: Instant,
    ) -> Option<BucketGuard> {
        let bucket = IpBucket::from_ip(peer_ip);
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        if !g.per_bucket.contains_key(&bucket) && g.per_bucket.len() >= MAX_TRACKED_IP_BUCKETS {
            g.per_bucket.retain(|_, st| {
                st.active > 0 || now.saturating_duration_since(st.last_refill) < BUCKET_IDLE_TTL
            });
            if g.per_bucket.len() >= MAX_TRACKED_IP_BUCKETS {
                if let Some(idle_key) = g
                    .per_bucket
                    .iter()
                    .find_map(|(&k, st)| (st.active == 0).then_some(k))
                {
                    g.per_bucket.remove(&idle_key);
                } else {
                    Self::note_drop(&mut g, peer_ip, self.limit, self.label, now);
                    return None;
                }
            }
        }

        let max_mt = self.max_millitokens;
        let refill_rate = self.refill_per_sec;
        let limit = self.limit;
        let entry = g.per_bucket.entry(bucket).or_insert(BucketEntry {
            active: 0,
            millitokens: max_mt,
            last_refill: now,
        });

        if refill_rate > 0 {
            let elapsed_ms = now
                .saturating_duration_since(entry.last_refill)
                .as_millis()
                .min(60_000) as u64;
            if elapsed_ms > 0 {
                let added = elapsed_ms.saturating_mul(u64::from(refill_rate));
                entry.millitokens = entry.millitokens.saturating_add(added).min(max_mt);
                entry.last_refill += Duration::from_millis(elapsed_ms);
            }
        }

        let over_concurrent = entry.active >= limit;
        let over_rate = refill_rate > 0 && entry.millitokens < 1000;
        if over_concurrent || over_rate {
            let drop_idle =
                entry.active == 0 && (refill_rate == 0 || entry.millitokens >= max_mt);
            if drop_idle {
                g.per_bucket.remove(&bucket);
            }
            Self::note_drop(&mut g, peer_ip, limit, self.label, now);
            return None;
        }

        if refill_rate > 0 {
            entry.millitokens -= 1000;
        }
        entry.active += 1;
        Some(BucketGuard {
            limiter: Arc::clone(self),
            bucket,
        })
    }

    fn note_drop(
        g: &mut HandshakeLimiterInner,
        peer_ip: IpAddr,
        limit: usize,
        label: &'static str,
        now: Instant,
    ) {
        g.dropped_total = g.dropped_total.saturating_add(1);
        let should_warn = g.last_warn.is_none_or(|t| {
            now.saturating_duration_since(t) >= Duration::from_secs(BUCKET_WARN_INTERVAL_SECS)
        });
        if should_warn {
            g.last_warn = Some(now);
            tracing::warn!(
                %peer_ip,
                dropped_total = g.dropped_total,
                limit,
                stage = label,
                "rate-limited TS2021 control connections from IP bucket"
            );
        }
    }
}

/// Load or atomically initialize the TS2021 `Noise_IK` static server `MachineKeyPair` (`0600`),
/// accepting both `privkey:<64hex>` (Headscale `noise_private.key` format) and raw `<64hex>`.
pub fn load_or_init_noise_key(path: &Path) -> Result<MachineKeyPair, String> {
    #[cfg(unix)]
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};

    match fs::symlink_metadata(path) {
        Ok(meta) => {
            ensure_safe_key_parent(path, false)?;
            if meta.file_type().is_symlink() {
                return Err(format!("refusing symlinked Noise key {}", path.display()));
            }
            if !meta.is_file() {
                return Err(format!(
                    "Noise key path {} is not a regular file",
                    path.display()
                ));
            }
            if meta.len() > MAX_KEY_FILE_BYTES {
                return Err(format!(
                    "Noise key file {} exceeds {} bytes",
                    path.display(),
                    MAX_KEY_FILE_BYTES
                ));
            }

            let mut opts = fs::OpenOptions::new();
            opts.read(true);
            #[cfg(unix)]
            opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
            let file = opts
                .open(path)
                .map_err(|e| format!("open Noise key {}: {e}", path.display()))?;
            let fd_meta = file
                .metadata()
                .map_err(|e| format!("stat open Noise key {}: {e}", path.display()))?;
            if !fd_meta.is_file() {
                return Err(format!(
                    "open Noise key {} is not a regular file",
                    path.display()
                ));
            }
            #[cfg(unix)]
            {
                if fd_meta.dev() != meta.dev() || fd_meta.ino() != meta.ino() {
                    return Err(format!(
                        "Noise key {} changed inode during open (TOCTOU detected)",
                        path.display()
                    ));
                }
                let mode = fd_meta.permissions().mode();
                if mode & 0o077 != 0 {
                    return Err(format!(
                        "Noise key {} has overly permissive mode {:04o} (expected 0600)",
                        path.display(),
                        mode & 0o7777
                    ));
                }
                let euid = crate::sys::current_euid();
                if fd_meta.uid() != 0 && fd_meta.uid() != euid {
                    return Err(format!(
                        "Noise key {} owned by untrusted uid {} (expected root or uid {})",
                        path.display(),
                        fd_meta.uid(),
                        euid
                    ));
                }
            }

            let mut raw = Zeroizing::new(String::new());
            file.take(MAX_KEY_FILE_BYTES + 1)
                .read_to_string(&mut raw)
                .map_err(|e| format!("read Noise key {}: {e}", path.display()))?;
            let trimmed = raw.trim();
            if trimmed.starts_with("mkey:") {
                return Err(format!(
                    "Noise key {} contains a public key ('mkey:...'); expected private key ('privkey:<64hex>')",
                    path.display()
                ));
            }
            let normalized = Zeroizing::new(if trimmed.starts_with("privkey:") {
                trimmed.to_string()
            } else {
                format!("privkey:{trimmed}")
            });
            let priv_key: MachinePrivateKey = normalized
                .parse()
                .map_err(|e| format!("parse Noise private key {}: {e}", path.display()))?;
            let raw_bytes = <[u8; 32]>::from(priv_key.clone());
            if raw_bytes.iter().all(|&b| b == 0) {
                return Err(format!("Noise key {} cannot be all zeros", path.display()));
            }
            Ok(MachineKeyPair::from(priv_key))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            ensure_safe_key_parent(path, true)?;
            let keypair = MachineKeyPair::new();
            let serialized = Zeroizing::new(format!("{}\n", keypair.private));
            let tmp_path = atomic_sibling_tmp_path(path, super::random_tmp_nonce())?;
            drop(fs::remove_file(&tmp_path));

            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                opts.mode(0o600);
                opts.custom_flags(libc::O_NOFOLLOW);
            }
            let mut file = opts
                .open(&tmp_path)
                .map_err(|err| format!("create temp Noise key {}: {err}", tmp_path.display()))?;
            if let Err(err) = file
                .write_all(serialized.as_bytes())
                .and_then(|()| file.sync_all())
            {
                drop(file);
                drop(fs::remove_file(&tmp_path));
                return Err(format!(
                    "write temp Noise key {}: {err}",
                    tmp_path.display()
                ));
            }
            drop(file);
            if let Err(err) = fs::rename(&tmp_path, path) {
                drop(fs::remove_file(&tmp_path));
                return Err(format!("rename Noise key {}: {err}", path.display()));
            }
            let sync_parent = match path.parent() {
                Some(p) if !p.as_os_str().is_empty() => p,
                _ => Path::new("."),
            };
            if let Ok(dir) = fs::File::open(sync_parent) {
                drop(dir.sync_all());
            }
            Ok(keypair)
        }
        Err(e) => Err(format!("stat Noise key {}: {e}", path.display())),
    }
}

#[derive(Clone)]
pub(crate) struct ConnectionPools {
    pub(crate) unauth_h2_sem: Arc<Semaphore>,
    pub(crate) unauth_h2_ip_limiter: Arc<HandshakeRateLimiter>,
    pub(crate) session_sem: Arc<Semaphore>,
    pub(crate) session_ip_limiter: Arc<HandshakeRateLimiter>,
}

impl ConnectionPools {
    pub(crate) fn new() -> Self {
        Self {
            unauth_h2_sem: Arc::new(Semaphore::new(MAX_UNAUTH_H2_SESSIONS)),
            unauth_h2_ip_limiter: Arc::new(HandshakeRateLimiter::with_token_bucket(
                MAX_UNAUTH_H2_PER_IP,
                UNAUTH_H2_BURST_PER_IP,
                UNAUTH_H2_REFILL_PER_SEC,
                "unauth-h2",
            )),
            session_sem: Arc::new(Semaphore::new(MAX_ACTIVE_NOISE_SESSIONS)),
            session_ip_limiter: Arc::new(HandshakeRateLimiter::new(
                MAX_SESSIONS_PER_IP,
                "authed-noise-h2",
            )),
        }
    }
}

enum ConnPermitStage {
    Unauthed {
        _unauth_permit: OwnedSemaphorePermit,
        _unauth_ip_guard: BucketGuard,
    },
    Authed {
        _session_permit: OwnedSemaphorePermit,
        _session_ip_guard: BucketGuard,
    },
}

enum AuthReservation {
    AlreadyAuthed,
    Reserved {
        session_permit: OwnedSemaphorePermit,
        session_ip_guard: BucketGuard,
    },
}

struct ConnAuthTracker {
    peer_ip: IpAddr,
    authed: AtomicBool,
    stage: Mutex<ConnPermitStage>,
    session_sem: Arc<Semaphore>,
    session_ip_limiter: Arc<HandshakeRateLimiter>,
}

impl ConnAuthTracker {
    /// Reserve capacity in the authenticated session pool *before* mutating or persisting
    /// control-plane state. If authentication fails, dropping `AuthReservation` returns the
    /// reserved permits without promoting the connection out of its `5s` unauth quarantine.
    fn try_reserve(&self) -> Option<AuthReservation> {
        if self.authed.load(Ordering::Acquire) {
            return Some(AuthReservation::AlreadyAuthed);
        }
        let session_ip_guard = self.session_ip_limiter.try_acquire(self.peer_ip)?;
        let Ok(session_permit) = Arc::clone(&self.session_sem).try_acquire_owned() else {
            tracing::warn!("active authenticated Noise HTTP/2 session cap reached");
            return None;
        };
        Some(AuthReservation::Reserved {
            session_permit,
            session_ip_guard,
        })
    }

    fn commit(&self, reservation: AuthReservation) {
        if self.authed.load(Ordering::Acquire) {
            return;
        }
        let mut stage = self
            .stage
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if matches!(*stage, ConnPermitStage::Authed { .. }) {
            self.authed.store(true, Ordering::Release);
            return;
        }
        if let AuthReservation::Reserved {
            session_permit,
            session_ip_guard,
        } = reservation
        {
            // Replacing `ConnPermitStage::Unauthed` immediately drops the unauthenticated semaphore
            // and IP-bucket permits once an inner Noise-decrypted RPC authenticates.
            *stage = ConnPermitStage::Authed {
                _session_permit: session_permit,
                _session_ip_guard: session_ip_guard,
            };
            self.authed.store(true, Ordering::Release);
        }
    }
}

/// Accept loop driving outer TCP (+ optional rustls TLS) connections into TS2021 HTTP/1.1 &
/// `Noise_IK` HTTP/2 sessions until `shutdown_rx` signals `true`.
pub(crate) async fn serve_accept_loop(
    listener: TcpListener,
    tls_acceptor: Option<TlsAcceptor>,
    noise_keys: Arc<MachineKeyPair>,
    state: Arc<ControlState>,
    pools: ConnectionPools,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), String> {
    let preauth_sem = Arc::new(Semaphore::new(MAX_PREAUTH_HANDSHAKES));
    let bucket_limiter = Arc::new(HandshakeRateLimiter::with_token_bucket(
        MAX_HANDSHAKES_PER_IP,
        PREAUTH_BURST_PER_IP,
        PREAUTH_REFILL_PER_SEC,
        "preauth",
    ));

    loop {
        let accepted = tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    return Ok(());
                }
                continue;
            }
            res = listener.accept() => res,
        };

        let (tcp, peer_addr) = match accepted {
            Ok(pair) => pair,
            Err(err) => {
                tracing::debug!(error = %err, "TCP accept transient error on control listener");
                continue;
            }
        };
        drop(tcp.set_nodelay(true));

        let Ok(preauth_permit) = Arc::clone(&preauth_sem).try_acquire_owned() else {
            continue;
        };
        let Some(bucket_guard) = bucket_limiter.try_acquire(peer_addr.ip()) else {
            continue;
        };

        let peer_ip = peer_addr.ip();
        let tls = tls_acceptor.clone();
        let keys = Arc::clone(&noise_keys);
        let st = Arc::clone(&state);
        let conn_pools = pools.clone();
        let conn_shutdown = shutdown_rx.clone();

        tokio::spawn(async move {
            handle_incoming_tcp(
                tcp,
                peer_ip,
                tls,
                keys,
                st,
                preauth_permit,
                bucket_guard,
                conn_pools,
                conn_shutdown,
            )
            .await;
        });
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_incoming_tcp(
    tcp: TcpStream,
    peer_ip: IpAddr,
    tls: Option<TlsAcceptor>,
    noise_keys: Arc<MachineKeyPair>,
    state: Arc<ControlState>,
    preauth_permit: OwnedSemaphorePermit,
    bucket_guard: BucketGuard,
    pools: ConnectionPools,
    shutdown_rx: watch::Receiver<bool>,
) {
    match tls {
        Some(acceptor) => {
            let Ok(Ok(tls_stream)) =
                tokio::time::timeout(PREAUTH_TIMEOUT, acceptor.accept(tcp)).await
            else {
                return;
            };
            handle_outer_stream(
                tls_stream,
                peer_ip,
                noise_keys,
                state,
                preauth_permit,
                bucket_guard,
                pools,
                shutdown_rx,
            )
            .await;
        }
        None => {
            handle_outer_stream(
                tcp,
                peer_ip,
                noise_keys,
                state,
                preauth_permit,
                bucket_guard,
                pools,
                shutdown_rx,
            )
            .await;
        }
    }
}

enum OuterOutcome<S> {
    Closed,
    Upgraded {
        transport: Box<ts_control::noise::WrappedIo<PrefixedIo<S>>>,
        client_machine_key: MachinePublicKey,
    },
}

#[allow(clippy::too_many_arguments)]
async fn handle_outer_stream<S>(
    stream: S,
    peer_ip: IpAddr,
    noise_keys: Arc<MachineKeyPair>,
    state: Arc<ControlState>,
    preauth_permit: OwnedSemaphorePermit,
    bucket_guard: BucketGuard,
    pools: ConnectionPools,
    mut shutdown_rx: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let outcome = tokio::time::timeout(
        PREAUTH_TIMEOUT,
        serve_outer_http1(stream, &noise_keys, &state),
    )
    .await;

    // Release pre-auth handshake permits as soon as `/key` finishes or `Noise_IK` succeeds.
    drop(bucket_guard);
    drop(preauth_permit);

    let Ok(Ok(OuterOutcome::Upgraded {
        transport,
        client_machine_key,
    })) = outcome
    else {
        return;
    };

    // Every post-101 connection starts strictly inside the unauthenticated quarantine pool
    // (`unauth_h2_sem` + `unauth_h2_ip_limiter`, `5s` deadline) regardless of the `MachinePublicKey`
    // claimed in `Noise_IK` message 1. A slot in `session_sem` (`1024`) is acquired ONLY when an
    // inner Noise-decrypted HTTP/2 RPC (proving live possession of `MachinePrivateKey` against our
    // fresh responder ephemeral key) succeeds in authenticating the node.
    let Some(unauth_ip_guard) = pools.unauth_h2_ip_limiter.try_acquire(peer_ip) else {
        return;
    };
    let Ok(unauth_permit) = Arc::clone(&pools.unauth_h2_sem).try_acquire_owned() else {
        tracing::warn!("unauthenticated post-101 Noise HTTP/2 cap reached; dropping connection");
        return;
    };
    let initial_stage = ConnPermitStage::Unauthed {
        _unauth_permit: unauth_permit,
        _unauth_ip_guard: unauth_ip_guard,
    };

    let auth_tracker = Arc::new(ConnAuthTracker {
        peer_ip,
        authed: AtomicBool::new(false),
        stage: Mutex::new(initial_stage),
        session_sem: pools.session_sem,
        session_ip_limiter: pools.session_ip_limiter,
    });
    let svc_tracker = Arc::clone(&auth_tracker);
    let svc_state = Arc::clone(&state);
    let svc_shutdown = shutdown_rx.clone();
    let service = hyper::service::service_fn(move |req: Request<Incoming>| {
        let st = Arc::clone(&svc_state);
        let sd = svc_shutdown.clone();
        let tracker = Arc::clone(&svc_tracker);
        async move {
            Ok::<_, Infallible>(
                handle_noise_h2_request(req, client_machine_key, st, sd, tracker).await,
            )
        }
    });

    let mut builder = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
    builder
        .timer(hyper_util::rt::TokioTimer::new())
        .max_concurrent_streams(MAX_H2_STREAMS_PER_CONN)
        .max_frame_size(65_536)
        .keep_alive_interval(Some(Duration::from_secs(45)))
        .keep_alive_timeout(Duration::from_secs(20));

    let conn_fut = builder.serve_connection(TokioIo::new(*transport), service);
    tokio::select! {
        _ = conn_fut => {}
        _ = async {
            tokio::time::sleep(POST_UPGRADE_AUTH_TIMEOUT).await;
            if auth_tracker.authed.load(Ordering::Acquire) {
                std::future::pending::<()>().await;
            }
        } => {
            tracing::debug!(%peer_ip, "closing unauthenticated post-101 Noise HTTP/2 session after deadline");
        }
        _ = async {
            while !*shutdown_rx.borrow() {
                if shutdown_rx.changed().await.is_err() {
                    break;
                }
            }
        } => {}
    }
}

/// Classification of outer HTTP/1.1 request head parse errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OuterH1ParseError {
    Malformed,
    HeadersTooLarge,
}

/// Parsed outer HTTP/1.1 request metadata extracted from a complete header block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedOuterH1 {
    pub header_end: usize,
    pub method: String,
    pub path: String,
    pub query: Option<String>,
    pub is_http10: bool,
    pub close_requested: bool,
    pub is_ts2021_upgrade: bool,
    pub init_hdr: Option<String>,
    pub bad_handshake_hdr: bool,
    pub bad_body: bool,
}

/// Parse one outer HTTP/1.1 request head from `buf` without side effects.
/// Returns `Ok(None)` when `buf` is a valid partial prefix shorter than [`MAX_HTTP_HEADER_BYTES`].
pub fn parse_outer_h1_head(buf: &[u8]) -> Result<Option<ParsedOuterH1>, OuterH1ParseError> {
    let mut headers = [httparse::EMPTY_HEADER; MAX_HTTP_HEADERS];
    let mut req = httparse::Request::new(&mut headers);
    let header_end = match req.parse(buf) {
        Ok(httparse::Status::Complete(offset)) => offset,
        Ok(httparse::Status::Partial) => {
            if buf.len() >= MAX_HTTP_HEADER_BYTES {
                return Err(OuterH1ParseError::HeadersTooLarge);
            }
            return Ok(None);
        }
        Err(_) => return Err(OuterH1ParseError::Malformed),
    };

    let method = req.method.unwrap_or("").to_string();
    let raw_target = req.path.unwrap_or("/");
    let origin_target = normalize_h1_request_target(raw_target);
    let (path, query) = match origin_target.split_once('?') {
        Some((p, q)) => (p.to_string(), Some(q.to_string())),
        None => (origin_target.to_string(), None),
    };
    let is_http10 = req.version == Some(0);
    let close_hdr = header_has_token(req.headers, "connection", "close");
    let keep_hdr = header_has_token(req.headers, "connection", "keep-alive");
    let close_requested = close_hdr || (is_http10 && !keep_hdr);
    let is_ts2021_upgrade = header_has_token(req.headers, "connection", "upgrade")
        && header_has_token(req.headers, "upgrade", "tailscale-control-protocol");

    let mut init_hdr: Option<String> = None;
    let mut bad_handshake_hdr = false;
    let mut saw_hs = false;
    for h in req
        .headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("x-tailscale-handshake"))
    {
        if saw_hs {
            init_hdr = None;
            bad_handshake_hdr = true;
            break;
        }
        saw_hs = true;
        match std::str::from_utf8(h.value) {
            Ok(s) => {
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    bad_handshake_hdr = true;
                } else {
                    init_hdr = Some(trimmed.to_owned());
                }
            }
            Err(_) => {
                bad_handshake_hdr = true;
            }
        }
    }
    let bad_body = has_nonzero_body(req.headers);

    Ok(Some(ParsedOuterH1 {
        header_end,
        method,
        path,
        query,
        is_http10,
        close_requested,
        is_ts2021_upgrade,
        init_hdr,
        bad_handshake_hdr,
        bad_body,
    }))
}

async fn serve_outer_http1<S>(
    mut stream: S,
    noise_keys: &MachineKeyPair,
    state: &ControlState,
) -> Result<OuterOutcome<S>, std::io::Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 2048];
    let mut served = 0usize;

    loop {
        let parsed = loop {
            match parse_outer_h1_head(&buf) {
                Ok(Some(head)) => break head,
                Ok(None) => {
                    let cap = (MAX_HTTP_HEADER_BYTES - buf.len()).min(tmp.len());
                    let n = stream.read(&mut tmp[..cap]).await?;
                    if n == 0 {
                        return Ok(OuterOutcome::Closed);
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                Err(OuterH1ParseError::HeadersTooLarge) => {
                    write_h1_simple(
                        &mut stream,
                        "431 Request Header Fields Too Large",
                        "text/plain",
                        b"",
                        true,
                    )
                    .await?;
                    return Ok(OuterOutcome::Closed);
                }
                Err(OuterH1ParseError::Malformed) => {
                    write_h1_simple(&mut stream, "400 Bad Request", "text/plain", b"", true)
                        .await?;
                    return Ok(OuterOutcome::Closed);
                }
            }
        };

        let header_end = parsed.header_end;
        let method = parsed.method;
        let path_owned = parsed.path;
        let path = path_owned.as_str();
        let query = parsed.query.as_deref();
        let is_http10 = parsed.is_http10;
        let close_requested = parsed.close_requested;
        let is_ts2021_upgrade = parsed.is_ts2021_upgrade;
        let init_hdr = parsed.init_hdr;
        let bad_handshake_hdr = parsed.bad_handshake_hdr;
        let bad_body = parsed.bad_body;

        if bad_body || bad_handshake_hdr {
            write_h1_simple(&mut stream, "400 Bad Request", "text/plain", b"", true).await?;
            return Ok(OuterOutcome::Closed);
        }

        if path == "/ts2021" {
            if is_http10 || !matches!(method.as_str(), "POST" | "GET") || !is_ts2021_upgrade {
                write_h1_simple(
                    &mut stream,
                    "426 Upgrade Required",
                    "text/plain",
                    b"Upgrade: tailscale-control-protocol required\n",
                    true,
                )
                .await?;
                return Ok(OuterOutcome::Closed);
            }

            let leftover = Bytes::copy_from_slice(&buf[header_end..]);
            match init_hdr {
                Some(ref b64) => {
                    if !leftover.is_empty() {
                        write_h1_simple(&mut stream, "400 Bad Request", "text/plain", b"", true)
                            .await?;
                        return Ok(OuterOutcome::Closed);
                    }
                    match ts_control::noise::Handshake::accept_base64(&noise_keys.private, b64) {
                        Ok(ok) => {
                            stream
                                .write_all(
                                    b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: tailscale-control-protocol\r\nConnection: Upgrade\r\n\r\n",
                                )
                                .await?;
                            stream.write_all(&ok.1).await?;
                            stream.flush().await?;
                            let upgraded = PrefixedIo::new(stream, Bytes::new());
                            let client_mk = ok.0.client_machine_key;
                            return Ok(OuterOutcome::Upgraded {
                                transport: Box::new(ok.0.into_transport(upgraded)),
                                client_machine_key: client_mk,
                            });
                        }
                        Err(_) => {
                            write_h1_simple(
                                &mut stream,
                                "400 Bad Request",
                                "text/plain",
                                b"",
                                true,
                            )
                            .await?;
                            return Ok(OuterOutcome::Closed);
                        }
                    }
                }
                None => {
                    stream
                        .write_all(
                            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: tailscale-control-protocol\r\nConnection: Upgrade\r\n\r\n",
                        )
                        .await?;
                    stream.flush().await?;
                    let mut upgraded = PrefixedIo::new(stream, leftover);
                    let mut init_raw = [0u8; ts_control::noise::INITIATION_WIRE_LEN];
                    upgraded.read_exact(&mut init_raw).await?;
                    match ts_control::noise::Handshake::accept_raw(&noise_keys.private, &init_raw) {
                        Ok((acc, resp_51)) => {
                            upgraded.write_all(&resp_51).await?;
                            upgraded.flush().await?;
                            let client_mk = acc.client_machine_key;
                            return Ok(OuterOutcome::Upgraded {
                                transport: Box::new(acc.into_transport(upgraded)),
                                client_machine_key: client_mk,
                            });
                        }
                        Err(_) => return Ok(OuterOutcome::Closed),
                    }
                }
            }
        }

        buf.drain(..header_end);
        served += 1;
        let force_close = close_requested || served >= MAX_KEEPALIVE_REQUESTS;
        let head_only = method == "HEAD";

        match (method.as_str(), path) {
            ("GET" | "HEAD", "/health") => {
                let (status, payload): (&str, &[u8]) = if state.is_persist_healthy() {
                    ("200 OK", b"{\"status\":\"pass\"}\n")
                } else {
                    (
                        "503 Service Unavailable",
                        b"{\"status\":\"fail\",\"reason\":\"state_persistence_failed\"}\n",
                    )
                };
                write_h1_response(
                    &mut stream,
                    status,
                    "application/json",
                    payload,
                    head_only,
                    force_close,
                )
                .await?;
            }
            ("GET" | "HEAD", "/key") => {
                let cap_v = query
                    .and_then(|q| extract_query_param(q, "v"))
                    .and_then(|v| v.parse::<u16>().ok())
                    .unwrap_or(0);
                let pub_str = noise_keys.public.to_string();
                if cap_v >= 28 {
                    let json = format!(
                        "{{\"publicKey\":\"{pub_str}\",\"legacyPublicKey\":\"{pub_str}\"}}\n"
                    );
                    write_h1_response(
                        &mut stream,
                        "200 OK",
                        "application/json",
                        json.as_bytes(),
                        head_only,
                        force_close,
                    )
                    .await?;
                } else {
                    write_h1_response(
                        &mut stream,
                        "200 OK",
                        "text/plain; charset=utf-8",
                        pub_str.as_bytes(),
                        head_only,
                        force_close,
                    )
                    .await?;
                }
            }
            ("HEAD" | "GET" | "POST", "/machine/ping-response")
                if state.external_base_url().is_some() =>
            {
                if let Some(id) = query.and_then(|q| extract_query_param(q, "id")) {
                    let _ = state.record_ha_pong(id, None);
                }
                write_h1_response(&mut stream, "200 OK", "text/plain", b"", true, force_close)
                    .await?;
            }
            _ => {
                write_h1_response(
                    &mut stream,
                    "404 Not Found",
                    "text/plain",
                    b"not found\n",
                    head_only,
                    force_close,
                )
                .await?;
            }
        }

        if force_close {
            drop(stream.shutdown().await);
            return Ok(OuterOutcome::Closed);
        }
    }
}

async fn handle_noise_h2_request(
    req: Request<Incoming>,
    client_machine_key: MachinePublicKey,
    state: Arc<ControlState>,
    shutdown_rx: watch::Receiver<bool>,
    auth_tracker: Arc<ConnAuthTracker>,
) -> Response<RpcBody> {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let query = req.uri().query().map(ToOwned::to_owned);

    match (&method, path.as_str()) {
        (&Method::HEAD | &Method::GET | &Method::POST, "/machine/ping-response") => {
            if let Some(ref q) = query
                && let Some(id) = extract_query_param(q, "id")
                && let Some(reservation) = auth_tracker.try_reserve()
                && state.record_ha_pong(id, Some(client_machine_key))
            {
                auth_tracker.commit(reservation);
            }
            empty_response(StatusCode::OK)
        }
        (&Method::POST, "/machine/register") => {
            let Ok(collected) = Limited::new(req.into_body(), MAX_CONTROL_RPC_BODY_BYTES)
                .collect()
                .await
            else {
                return text_response(StatusCode::PAYLOAD_TOO_LARGE, "request body too large");
            };
            let body_bytes = collected.to_bytes();
            let Ok(reg_req) = serde_json::from_slice::<WireRegisterRequest>(&body_bytes) else {
                return text_response(StatusCode::BAD_REQUEST, "invalid RegisterRequest JSON");
            };
            let Some(reservation) = auth_tracker.try_reserve() else {
                return text_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "authenticated session capacity reached",
                );
            };
            let (reg_resp, _) = state.handle_register(client_machine_key, reg_req);
            if reg_resp.machine_authorized
                && !reg_resp.node_key_expired
                && reg_resp.error.is_empty()
            {
                auth_tracker.commit(reservation);
            }
            match serde_json::to_vec(&reg_resp) {
                Ok(json) => json_response(StatusCode::OK, Bytes::from(json)),
                Err(_) => text_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "failed to encode RegisterResponse",
                ),
            }
        }
        (&Method::POST, "/machine/map") => {
            let Ok(collected) = Limited::new(req.into_body(), MAX_CONTROL_RPC_BODY_BYTES)
                .collect()
                .await
            else {
                return text_response(StatusCode::PAYLOAD_TOO_LARGE, "request body too large");
            };
            let body_bytes = collected.to_bytes();
            let Ok(map_req) = serde_json::from_slice::<WireMapRequest>(&body_bytes) else {
                return text_response(StatusCode::BAD_REQUEST, "invalid MapRequest JSON");
            };
            let Some(reservation) = auth_tracker.try_reserve() else {
                return text_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "authenticated session capacity reached",
                );
            };
            let compress_zstd = map_req.compress.eq_ignore_ascii_case("zstd");

            if !map_req.stream {
                let node_id = match state.apply_map_update(client_machine_key, &map_req) {
                    Ok(id) => id,
                    Err(MapReject::Unauthorized) => {
                        return text_response(StatusCode::UNAUTHORIZED, "unauthorized node");
                    }
                    Err(MapReject::BadRequest) => {
                        return text_response(StatusCode::BAD_REQUEST, "missing NodeKey");
                    }
                    Err(MapReject::TooManyStreams) => {
                        return text_response(
                            StatusCode::TOO_MANY_REQUESTS,
                            "too many concurrent map streams for node",
                        );
                    }
                };
                auth_tracker.commit(reservation);
                if map_req.omit_peers && map_req.read_only != Some(true) {
                    return empty_response(StatusCode::OK);
                }
                let mut seen = BTreeSet::new();
                let Some(resp) = state.build_map_response_for(node_id, &mut seen) else {
                    return text_response(StatusCode::UNAUTHORIZED, "node expired");
                };
                return match encode_map_frame(&resp, compress_zstd) {
                    Ok(frame) => octet_response(StatusCode::OK, frame),
                    Err(_) => text_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "failed to encode MapResponse",
                    ),
                };
            }

            let (session_guard, ping_rx, rev_rx) =
                match state.open_map_session(client_machine_key, &map_req) {
                    Ok(ok) => ok,
                    Err(MapReject::Unauthorized) => {
                        return text_response(StatusCode::UNAUTHORIZED, "unauthorized node");
                    }
                    Err(MapReject::BadRequest) => {
                        return text_response(StatusCode::BAD_REQUEST, "missing NodeKey");
                    }
                    Err(MapReject::TooManyStreams) => {
                        return text_response(
                            StatusCode::TOO_MANY_REQUESTS,
                            "too many concurrent map streams for node",
                        );
                    }
                };
            auth_tracker.commit(reservation);

            let stream_body = build_map_stream_body(
                Arc::clone(&state),
                session_guard,
                ping_rx,
                rev_rx,
                shutdown_rx,
                compress_zstd,
                map_req.keep_alive,
            );
            let mut resp = Response::new(stream_body);
            *resp.status_mut() = StatusCode::OK;
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                header::HeaderValue::from_static("application/octet-stream"),
            );
            resp
        }
        _ => text_response(StatusCode::NOT_FOUND, "not found"),
    }
}

struct MapStreamCtx {
    state: Arc<ControlState>,
    guard: MapSessionGuard,
    ping_rx: mpsc::UnboundedReceiver<String>,
    rev_rx: watch::Receiver<u64>,
    shutdown_rx: watch::Receiver<bool>,
    keepalive: tokio::time::Interval,
    want_keepalive: bool,
    compress_zstd: bool,
    sent_initial: bool,
    prev_peers: BTreeSet<i64>,
}

fn build_map_stream_body(
    state: Arc<ControlState>,
    guard: MapSessionGuard,
    ping_rx: mpsc::UnboundedReceiver<String>,
    rev_rx: watch::Receiver<u64>,
    shutdown_rx: watch::Receiver<bool>,
    compress_zstd: bool,
    want_keepalive: bool,
) -> RpcBody {
    let mut keepalive = tokio::time::interval_at(
        tokio::time::Instant::now() + MAP_KEEPALIVE_INTERVAL,
        MAP_KEEPALIVE_INTERVAL,
    );
    keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let ctx = MapStreamCtx {
        state,
        guard,
        ping_rx,
        rev_rx,
        shutdown_rx,
        keepalive,
        want_keepalive,
        compress_zstd,
        sent_initial: false,
        prev_peers: BTreeSet::new(),
    };

    let frame_stream = stream::unfold(ctx, async |mut ctx| {
        if !ctx.sent_initial {
            ctx.sent_initial = true;
            let _ = *ctx.rev_rx.borrow_and_update();
            let resp = ctx
                .state
                .build_map_response_for_session(&ctx.guard, &mut ctx.prev_peers)?;
            let encoded = encode_map_frame(&resp, ctx.compress_zstd).ok()?;
            return Some((Ok::<_, Infallible>(Frame::data(encoded)), ctx));
        }

        loop {
            if *ctx.shutdown_rx.borrow() {
                return None;
            }
            tokio::select! {
                _ = ctx.shutdown_rx.changed() => {
                    if *ctx.shutdown_rx.borrow() {
                        return None;
                    }
                }
                changed = ctx.rev_rx.changed() => {
                    if changed.is_err() {
                        return None;
                    }
                    let resp = ctx
                        .state
                        .build_map_response_for_session(&ctx.guard, &mut ctx.prev_peers)?;
                    let encoded = encode_map_frame(&resp, ctx.compress_zstd).ok()?;
                    return Some((Ok(Frame::data(encoded)), ctx));
                }
                maybe_probe = ctx.ping_rx.recv() => {
                    let probe_id = maybe_probe?;
                    let resp = WireMapResponse::ha_ping_frame(
                        &probe_id,
                        ctx.state.external_base_url(),
                    );
                    let encoded = encode_map_frame(&resp, ctx.compress_zstd).ok()?;
                    return Some((Ok(Frame::data(encoded)), ctx));
                }
                _ = ctx.keepalive.tick(), if ctx.want_keepalive => {
                    let resp = WireMapResponse::keep_alive_frame();
                    let encoded = encode_map_frame(&resp, ctx.compress_zstd).ok()?;
                    return Some((Ok(Frame::data(encoded)), ctx));
                }
            }
        }
    });

    StreamBody::new(frame_stream).boxed()
}

fn empty_response(status: StatusCode) -> Response<RpcBody> {
    let mut resp = Response::new(Full::new(Bytes::new()).boxed());
    *resp.status_mut() = status;
    resp
}

fn text_response(status: StatusCode, msg: &'static str) -> Response<RpcBody> {
    let mut resp = Response::new(Full::new(Bytes::from_static(msg.as_bytes())).boxed());
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp
}

fn json_response(status: StatusCode, payload: Bytes) -> Response<RpcBody> {
    let mut resp = Response::new(Full::new(payload).boxed());
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/json"),
    );
    resp
}

fn octet_response(status: StatusCode, payload: Bytes) -> Response<RpcBody> {
    let mut resp = Response::new(Full::new(payload).boxed());
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/octet-stream"),
    );
    resp
}

fn header_has_token(headers: &[httparse::Header<'_>], name: &str, token: &str) -> bool {
    headers.iter().any(|h| {
        h.name.eq_ignore_ascii_case(name)
            && std::str::from_utf8(h.value).is_ok_and(|val| {
                val.split(',')
                    .map(str::trim)
                    .any(|part| part.eq_ignore_ascii_case(token))
            })
    })
}

fn has_nonzero_body(headers: &[httparse::Header<'_>]) -> bool {
    headers.iter().any(|h| {
        if h.name.eq_ignore_ascii_case("transfer-encoding") {
            return true;
        }
        if h.name.eq_ignore_ascii_case("content-length") {
            let trimmed = std::str::from_utf8(h.value).map(str::trim).unwrap_or("");
            return trimmed != "0";
        }
        false
    })
}

fn normalize_h1_request_target(raw: &str) -> &str {
    if let Some(after_scheme) = raw
        .strip_prefix("http://")
        .or_else(|| raw.strip_prefix("https://"))
    {
        match after_scheme.find('/') {
            Some(slash_idx) => &after_scheme[slash_idx..],
            None => "/",
        }
    } else {
        raw
    }
}

fn extract_query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return Some(v);
        }
    }
    None
}

async fn write_h1_simple<W: AsyncWrite + Unpin>(
    writer: &mut W,
    status: &str,
    content_type: &str,
    body: &[u8],
    close: bool,
) -> std::io::Result<()> {
    write_h1_response(writer, status, content_type, body, false, close).await
}

async fn write_h1_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    status: &str,
    content_type: &str,
    body: &[u8],
    head_only: bool,
    close: bool,
) -> std::io::Result<()> {
    let conn_hdr = if close { "close" } else { "keep-alive" };
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: {conn_hdr}\r\n\r\n",
        body.len()
    );
    writer.write_all(head.as_bytes()).await?;
    if !head_only && !body.is_empty() {
        writer.write_all(body).await?;
    }
    writer.flush().await
}
